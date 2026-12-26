//! Port of internal/app/kernel_runtime_recovery_linux.go: the attachment
//! health of the TC, XDP and ordered runtimes and the self-heal that puts
//! missing program attachments back without a full reconcile.

use std::collections::BTreeMap;

use anyhow::anyhow;
use veer_gocompat::fmt::quote;

use crate::config::go_trim_space;
use crate::kernel_flow_purge_retry_linux::kernel_link_index_gone;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime;
use crate::kernel_runtime_hotrestart_linux::write_kernel_runtime_metadata;
use crate::kernel_runtime_linux::{
    desired_kernel_attachment_plans_for_rule_sets, kernel_attachment_delete_count, kernel_attachment_programs_for_prepared_rules,
    kernel_attachment_programs_from_pieces, kernel_prepared_rules_include_ipv6, lookup_kernel_collection_pieces, KernelAttachment,
    KernelAttachmentKey, LinuxKernelRuleRuntime,
};
use crate::kernel_runtime_recovery::{
    KernelAttachmentHealResult, KernelAttachmentHealRuntime, KernelAttachmentHealthRuntime, KernelAttachmentHealthSnapshot,
};
use crate::kernel_runtime_view_linux::{
    effective_kernel_attachment_rule_sets, kernel_attachment_expectation_for_plan, kernel_attachment_observation_matches_expectation,
    kernel_attachment_observations, kernel_attachments_healthy_for_rule_sets, xdp_attachments_healthy, KernelAttachmentExpectation,
};
use crate::kernel_runtime_xdp_linux::{
    collect_xdp_interfaces, kernel_program_id, without_gone_xdp_links, xdp_attachment_exists, xdp_prepared_rules_need_generic_offload_guard,
    XdpAttachment, XdpKernelRuleRuntime, KERNEL_XDP_PROGRAM_NAME,
};

impl KernelAttachmentHealthRuntime for LinuxKernelRuleRuntime {
    /// Go `attachmentHealthSnapshot`.
    fn attachment_health_snapshot(&self) -> Vec<KernelAttachmentHealthSnapshot> {
        let st = self.state.lock();
        let coll = st.coll.clone();
        let loaded = coll.is_some();
        let prepared_rules = st.prepared_rules.clone();
        let attachment_rule_sets = effective_kernel_attachment_rule_sets(&prepared_rules, &st.attachment_rule_sets);
        let attachments = st.attachments.clone();
        let mut programs = kernel_attachment_programs_for_prepared_rules(coll.as_deref(), &prepared_rules, st.attachment_mode, st.plugin_pipeline_active);
        match &coll {
            Some(coll) => st.complete_attachment_programs(&mut programs, coll),
            // Go's completeAttachmentPrograms reads no collection.
            None => programs.tcx = st.conf.use_tcx(),
        }
        drop(st);

        let mut healthy = true;
        if attachment_rule_sets.has_targets() {
            healthy = kernel_attachments_healthy_for_rule_sets(&attachment_rule_sets, &attachments, &programs);
            if !healthy {
                // A hook on an interface that is gone is not missing: no
                // packet arrives there, and the next reconcile drops it
                // from the sets.
                let live = attachment_rule_sets.without_gone_links(&kernel_link_index_gone);
                if live.vanished.len() > attachment_rule_sets.vanished.len() {
                    healthy = kernel_attachments_healthy_for_rule_sets(&live, &attachments, &programs);
                }
            }
        }
        vec![KernelAttachmentHealthSnapshot {
            engine: KERNEL_ENGINE_TC.to_string(),
            loaded,
            active_entries: prepared_rules.len() as i64,
            healthy,
        }]
    }
}

impl KernelAttachmentHealthRuntime for XdpKernelRuleRuntime {
    /// Go `attachmentHealthSnapshot`.
    fn attachment_health_snapshot(&self) -> Vec<KernelAttachmentHealthSnapshot> {
        let st = self.state.lock();
        let loaded = st.coll.is_some();
        let prepared_rules = st.prepared_rules.clone();
        let attachments = st.attachments.clone();
        let program_id = st.program_id;
        drop(st);

        let mut healthy = true;
        if !prepared_rules.is_empty() {
            let required_if_indices = collect_xdp_interfaces(&prepared_rules);
            healthy = xdp_attachments_healthy(&required_if_indices, &attachments, program_id);
            if !healthy {
                // An interface that is gone needs no attachment.
                let (live, vanished) = without_gone_xdp_links(&required_if_indices, &kernel_link_index_gone);
                if !vanished.is_empty() {
                    healthy = xdp_attachments_healthy(&live, &attachments, program_id);
                }
            }
        }
        vec![KernelAttachmentHealthSnapshot {
            engine: KERNEL_ENGINE_XDP.to_string(),
            loaded,
            active_entries: prepared_rules.len() as i64,
            healthy,
        }]
    }
}

impl KernelAttachmentHealthRuntime for OrderedKernelRuleRuntime {
    /// Go `attachmentHealthSnapshot`: every engine's, named after its entry
    /// when it has no engine name.
    fn attachment_health_snapshot(&self) -> Vec<KernelAttachmentHealthSnapshot> {
        let mut out = Vec::new();
        for entry in self.entries_snapshot() {
            let Some(aware) = entry.rt.as_attachment_health() else { continue };
            for mut item in aware.attachment_health_snapshot() {
                if go_trim_space(&item.engine).is_empty() {
                    item.engine = entry.name.clone();
                }
                out.push(item);
            }
        }
        out
    }
}

impl KernelAttachmentHealRuntime for LinuxKernelRuleRuntime {
    /// Go `healAttachments`: re-attaches the planned positions that lost
    /// their program and drops the positions no plan wants.
    fn heal_attachments(&self) -> (Vec<KernelAttachmentHealResult>, Option<anyhow::Error>) {
        let mut st = self.state.lock();
        let Some(coll) = st.coll.clone() else { return (Vec::new(), None) };
        let attachment_rule_sets =
            effective_kernel_attachment_rule_sets(&st.prepared_rules, &st.attachment_rule_sets).without_gone_links(&kernel_link_index_gone);
        if !attachment_rule_sets.has_targets() {
            return (Vec::new(), None);
        }

        let pieces = match lookup_kernel_collection_pieces(Some(&coll)) {
            Ok(pieces) => pieces,
            Err(err) => return (Vec::new(), Some(err)),
        };
        let mut programs = kernel_attachment_programs_from_pieces(&pieces, kernel_prepared_rules_include_ipv6(&st.prepared_rules), st.attachment_mode);
        st.complete_attachment_programs(&mut programs, &coll);
        if kernel_attachments_healthy_for_rule_sets(&attachment_rule_sets, &st.attachments, &programs) {
            return (Vec::new(), None);
        }
        let plans = desired_kernel_attachment_plans_for_rule_sets(&attachment_rule_sets, &programs);
        if plans.is_empty() {
            return (Vec::new(), None);
        }

        let old_attachments: Vec<KernelAttachment> = st.attachments.clone();
        let current_attachments: BTreeMap<KernelAttachmentKey, KernelAttachment> =
            old_attachments.iter().filter_map(|att| att.key().map(|key| (key, att.clone()))).collect();
        let planned_keys: Vec<KernelAttachmentKey> = plans.iter().map(|plan| plan.key).collect();
        let expected: BTreeMap<KernelAttachmentKey, KernelAttachmentExpectation> =
            plans.iter().map(|plan| (plan.key, kernel_attachment_expectation_for_plan(plan))).collect();
        let observed_attachments = kernel_attachment_observations(&planned_keys, &old_attachments);

        let mut new_attachments: Vec<KernelAttachment> = Vec::with_capacity(plans.len());
        let mut created_attachments: Vec<KernelAttachment> = Vec::with_capacity(plans.len());
        let mut reattached = 0;
        for plan in &plans {
            if let Some(current) = current_attachments.get(&plan.key) {
                let observed = observed_attachments.get(&plan.key).cloned().unwrap_or_default();
                if kernel_attachment_observation_matches_expectation(&observed, &expected[&plan.key]) {
                    new_attachments.push(current.clone());
                    continue;
                }
            }
            if let Err(err) = st.attach_program_locked(&mut created_attachments, plan, &old_attachments) {
                st.discard_attachments_locked(&created_attachments);
                return (Vec::new(), Some(err.context(format!("repair {} attachment on ifindex {}", plan.name, plan.ifindex))));
            }
            new_attachments.push(created_attachments[created_attachments.len() - 1].clone());
            reattached += 1;
        }

        let detached = kernel_attachment_delete_count(&old_attachments, &new_attachments) as i64;
        st.delete_stale_attachments_locked(&old_attachments, &new_attachments);
        st.attachments = new_attachments;
        st.unplanned_replies.clear();
        st.maintenance_state.request_full();
        if !st.attachments.is_empty() {
            if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_TC, &st.runtime_metadata()) {
                st.state_log.log(format!(
                    "kernel dataplane self-heal: refreshed tc attachments but failed to update runtime metadata: {err:#}"
                ));
            }
        }
        if reattached == 0 && detached == 0 {
            return (Vec::new(), None);
        }
        st.state_log.log(format!("kernel dataplane self-heal: repaired tc attachments reattach={reattached} detach={detached}"));
        (vec![KernelAttachmentHealResult { engine: KERNEL_ENGINE_TC.to_string(), reattached, detached }], None)
    }
}

impl KernelAttachmentHealRuntime for XdpKernelRuleRuntime {
    /// Go `healAttachments`.
    fn heal_attachments(&self) -> (Vec<KernelAttachmentHealResult>, Option<anyhow::Error>) {
        let mut st = self.state.lock();
        let Some(coll) = st.coll.clone() else { return (Vec::new(), None) };
        if st.prepared_rules.is_empty() {
            return (Vec::new(), None);
        }

        let (required_if_indices, _) = without_gone_xdp_links(&collect_xdp_interfaces(&st.prepared_rules), &kernel_link_index_gone);
        if xdp_attachments_healthy(&required_if_indices, &st.attachments, st.program_id) {
            return (Vec::new(), None);
        }

        let Some(prog) = coll.programs.get(KERNEL_XDP_PROGRAM_NAME) else {
            return (Vec::new(), Some(anyhow!("xdp object is missing program {}", quote(KERNEL_XDP_PROGRAM_NAME))));
        };
        if st.program_id == 0 {
            st.program_id = kernel_program_id(Some(prog));
        }

        let old_attachments: Vec<XdpAttachment> = st.attachments.clone();
        let current_attachments: BTreeMap<i64, XdpAttachment> = old_attachments.iter().map(|att| (att.ifindex, *att)).collect();
        let guard = xdp_prepared_rules_need_generic_offload_guard(&st.prepared_rules);

        let mut new_attachments: Vec<XdpAttachment> = Vec::with_capacity(required_if_indices.len());
        let mut created_attachments: Vec<XdpAttachment> = Vec::with_capacity(required_if_indices.len());
        let mut reattached = 0;
        for &ifindex in &required_if_indices {
            if let Some(current) = current_attachments.get(&ifindex) {
                if xdp_attachment_exists(current, st.program_id) {
                    new_attachments.push(*current);
                    continue;
                }
            }
            match st.attach_program_locked(ifindex, prog, Some(prog), &old_attachments, guard) {
                Err(err) => {
                    st.discard_attachments_locked(&created_attachments);
                    return (Vec::new(), Some(err.context(format!("repair xdp attachment on ifindex {ifindex}"))));
                }
                Ok(att) => {
                    created_attachments.push(att);
                    new_attachments.push(att);
                    reattached += 1;
                }
            }
        }

        let detached = xdp_attachment_delete_count(&old_attachments, &new_attachments);
        st.delete_stale_attachments_locked(&old_attachments, &new_attachments);
        st.attachments = new_attachments;
        st.maintenance_state.request_full();
        if !st.attachments.is_empty() {
            if let Err(err) = write_kernel_runtime_metadata(KERNEL_ENGINE_XDP, &st.runtime_metadata()) {
                st.state_log.log(format!(
                    "xdp dataplane self-heal: refreshed xdp attachments but failed to update runtime metadata: {err:#}"
                ));
            }
        }
        if reattached == 0 && detached == 0 {
            return (Vec::new(), None);
        }
        st.state_log.log(format!("xdp dataplane self-heal: repaired xdp attachments reattach={reattached} detach={detached}"));
        (vec![KernelAttachmentHealResult { engine: KERNEL_ENGINE_XDP.to_string(), reattached, detached }], None)
    }
}

impl KernelAttachmentHealRuntime for OrderedKernelRuleRuntime {
    /// Go `healAttachments`: every engine's repairs; the first error stops
    /// it, with what was repaired before.
    fn heal_attachments(&self) -> (Vec<KernelAttachmentHealResult>, Option<anyhow::Error>) {
        let mut out = Vec::new();
        for entry in self.entries_snapshot() {
            let Some(healer) = entry.rt.as_attachment_heal() else { continue };
            let (items, err) = healer.heal_attachments();
            if let Some(err) = err {
                return (out, Some(err.context(entry.name.clone())));
            }
            out.extend(items);
        }
        (out, None)
    }
}

/// Go `xdpAttachmentDeleteCount`: the old attachments on interfaces the new
/// set does not use.
pub fn xdp_attachment_delete_count(old_attachments: &[XdpAttachment], new_attachments: &[XdpAttachment]) -> i64 {
    if old_attachments.is_empty() {
        return 0;
    }
    old_attachments.iter().filter(|old| !new_attachments.iter().any(|new| new.ifindex == old.ifindex)).count() as i64
}
