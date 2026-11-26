//! Port of internal/app/kernel_runtime_handoff_linux.go: which kernel rules
//! of an owner (a rule, a range, an egress NAT) a reconcile may keep on
//! their engine (handoff retention), the candidate rules the rule ID
//! stabilization reads (`kernelRuleIDSnapshotRuntime`), and the rule state
//! a hot-restart handoff records.
//!
//! The Go interfaces are the [`KernelHandoffRetentionRuntime`] and
//! [`KernelRuleIdSnapshotRuntime`] traits; the TC, XDP and ordered runtimes
//! implement them here and expose them through the `as_handoff_retention`
//! and `as_rule_id_snapshot` accessors.

use std::collections::{BTreeMap, BTreeSet};

use crate::kernel_runtime::{KernelHandoffRetentionRuntime, KernelRuleIdSnapshotRuntime, KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::kernel_rule_id::kernel_rule_stable_owner_matches;
use crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime;
use crate::kernel_runtime_hotrestart_linux::{
    kernel_hot_restart_metadata_with_rule_state, kernel_hot_restart_state_exists, read_kernel_hot_restart_candidate_rules,
};
use crate::kernel_runtime_linux::{LinuxKernelRuleRuntime, PreparedKernelRule, TcRuntimeState};
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};
use crate::kernel_runtime_xdp_linux::{PreparedXDPKernelRule, XdpKernelRuleRuntime, XdpRuntimeState};
use crate::model::{EgressNAT, KernelHotRestartMetadata, PortRange, Rule};
use crate::procmgr::{WORKER_KIND_RANGE, WORKER_KIND_RULE};

pub use pending::*;

impl KernelHandoffRetentionRuntime for OrderedKernelRuleRuntime {
    /// Go `retainedKernelRuleCandidates`: the first engine that keeps the
    /// rule's kernel rules.
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool) {
        for entry in self.entries_snapshot() {
            let Some(retainer) = entry.rt.as_handoff_retention() else { continue };
            let (candidates, ok) = retainer.retained_kernel_rule_candidates(rule);
            if ok {
                return (candidates, true);
            }
        }
        (Vec::new(), false)
    }

    /// Go `retainedKernelRangeCandidates`.
    fn retained_kernel_range_candidates(&self, pr: &PortRange) -> (Vec<Rule>, bool) {
        for entry in self.entries_snapshot() {
            let Some(retainer) = entry.rt.as_handoff_retention() else { continue };
            let (candidates, ok) = retainer.retained_kernel_range_candidates(pr);
            if ok {
                return (candidates, true);
            }
        }
        (Vec::new(), false)
    }

    /// Go `retainedKernelEgressNATCandidates`.
    fn retained_kernel_egress_nat_candidates(&self, item: &EgressNAT) -> (Vec<Rule>, bool) {
        for entry in self.entries_snapshot() {
            let Some(retainer) = entry.rt.as_handoff_retention() else { continue };
            let (candidates, ok) = retainer.retained_kernel_egress_nat_candidates(item);
            if ok {
                return (candidates, true);
            }
        }
        (Vec::new(), false)
    }
}

impl KernelRuleIdSnapshotRuntime for OrderedKernelRuleRuntime {
    /// Go `snapshotKernelCandidateRules`: every engine's.
    fn snapshot_kernel_candidate_rules(&self) -> Vec<Rule> {
        let mut out = Vec::new();
        for entry in self.entries_snapshot() {
            if let Some(snapshotter) = entry.rt.as_rule_id_snapshot() {
                out.extend(snapshotter.snapshot_kernel_candidate_rules());
            }
        }
        out
    }
}

impl KernelRuleIdSnapshotRuntime for LinuxKernelRuleRuntime {
    /// Go `snapshotKernelCandidateRules`: the prepared rules, else the
    /// candidates a pinned handoff recorded.
    fn snapshot_kernel_candidate_rules(&self) -> Vec<Rule> {
        let items = prepared_kernel_candidate_rules(&self.state.lock().prepared_rules);
        if !items.is_empty() {
            return items;
        }
        if !kernel_hot_restart_state_exists(KERNEL_ENGINE_TC) {
            return Vec::new();
        }
        read_kernel_hot_restart_candidate_rules(KERNEL_ENGINE_TC)
    }
}

impl KernelRuleIdSnapshotRuntime for XdpKernelRuleRuntime {
    /// Go `snapshotKernelCandidateRules`.
    fn snapshot_kernel_candidate_rules(&self) -> Vec<Rule> {
        let items = prepared_xdp_kernel_candidate_rules(&self.state.lock().prepared_rules);
        if !items.is_empty() {
            return items;
        }
        if !kernel_hot_restart_state_exists(KERNEL_ENGINE_XDP) {
            return Vec::new();
        }
        read_kernel_hot_restart_candidate_rules(KERNEL_ENGINE_XDP)
    }
}

/// Go `preparedKernelCandidateRules`.
pub fn prepared_kernel_candidate_rules(items: &[PreparedKernelRule]) -> Vec<Rule> {
    items.iter().map(|item| item.rule.clone()).collect()
}

/// Go `preparedXDPKernelCandidateRules`.
pub fn prepared_xdp_kernel_candidate_rules(items: &[PreparedXDPKernelRule]) -> Vec<Rule> {
    items.iter().map(|item| item.rule.clone()).collect()
}

impl TcRuntimeState {
    /// Go `hotRestartMetadataWithRuleState`: the prepared rules and the
    /// pending flow purges a successor needs.
    pub fn hot_restart_metadata_with_rule_state(&self, meta: KernelHotRestartMetadata) -> KernelHotRestartMetadata {
        kernel_hot_restart_metadata_with_rule_state(meta, &prepared_kernel_candidate_rules(&self.prepared_rules), &self.pending_flow_purges_for_handoff_locked())
    }
}

impl XdpRuntimeState {
    /// Go `hotRestartMetadataWithRuleState`.
    pub fn hot_restart_metadata_with_rule_state(&self, meta: KernelHotRestartMetadata) -> KernelHotRestartMetadata {
        kernel_hot_restart_metadata_with_rule_state(
            meta,
            &prepared_xdp_kernel_candidate_rules(&self.prepared_rules),
            &self.pending_flow_purges_for_handoff_locked(),
        )
    }
}

impl KernelHandoffRetentionRuntime for LinuxKernelRuleRuntime {
    /// Go `retainedKernelRuleCandidates`: the rule's kernel rules, when they
    /// still match it.
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool) {
        let st = self.state.lock();
        let items = collect_prepared_kernel_rules_for_owner(&st.prepared_rules, rule);
        if !active_owner_rules_match_rule(&items, rule) {
            return (Vec::new(), false);
        }
        (clone_rule_slice(&items), true)
    }

    /// Go `retainedKernelRangeCandidates`.
    fn retained_kernel_range_candidates(&self, pr: &PortRange) -> (Vec<Rule>, bool) {
        let st = self.state.lock();
        let items = collect_prepared_kernel_owner_rules(&st.prepared_rules, WORKER_KIND_RANGE, pr.id);
        if !active_owner_rules_match_range(&items, pr) {
            return (Vec::new(), false);
        }
        (clone_rule_slice(&items), true)
    }

    /// Go `retainedKernelEgressNATCandidates`.
    fn retained_kernel_egress_nat_candidates(&self, item: &EgressNAT) -> (Vec<Rule>, bool) {
        let st = self.state.lock();
        let items = collect_prepared_kernel_owner_rules(&st.prepared_rules, WORKER_KIND_EGRESS_NAT, item.id);
        if !active_owner_rules_match_egress_nat(&items, item) {
            return (Vec::new(), false);
        }
        (clone_rule_slice(&items), true)
    }
}

impl KernelHandoffRetentionRuntime for XdpKernelRuleRuntime {
    /// Go `retainedKernelRuleCandidates`.
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool) {
        let st = self.state.lock();
        let items = collect_prepared_xdp_rules_for_owner(&st.prepared_rules, rule);
        if !active_owner_rules_match_rule(&items, rule) {
            return (Vec::new(), false);
        }
        (clone_rule_slice(&items), true)
    }

    /// Go `retainedKernelRangeCandidates`.
    fn retained_kernel_range_candidates(&self, pr: &PortRange) -> (Vec<Rule>, bool) {
        let st = self.state.lock();
        let items = collect_prepared_xdp_owner_rules(&st.prepared_rules, WORKER_KIND_RANGE, pr.id);
        if !active_owner_rules_match_range(&items, pr) {
            return (Vec::new(), false);
        }
        (clone_rule_slice(&items), true)
    }

    /// Go `retainedKernelEgressNATCandidates`: the XDP engine keeps none.
    fn retained_kernel_egress_nat_candidates(&self, _item: &EgressNAT) -> (Vec<Rule>, bool) {
        (Vec::new(), false)
    }
}

/// Go `collectPreparedKernelOwnerRules`.
pub fn collect_prepared_kernel_owner_rules(prepared: &[PreparedKernelRule], kind: &str, owner_id: i64) -> Vec<Rule> {
    if prepared.is_empty() || owner_id == 0 {
        return Vec::new();
    }
    prepared
        .iter()
        .filter(|item| kernel_rule_log_kind(&item.rule) == kind && kernel_rule_log_owner_id(&item.rule) == owner_id)
        .map(|item| item.rule.clone())
        .collect()
}

/// Go `collectPreparedKernelRulesForOwner`.
pub fn collect_prepared_kernel_rules_for_owner(prepared: &[PreparedKernelRule], rule: &Rule) -> Vec<Rule> {
    prepared
        .iter()
        .filter(|item| kernel_rule_log_kind(&item.rule) == WORKER_KIND_RULE && kernel_rule_stable_owner_matches(&item.rule, rule))
        .map(|item| item.rule.clone())
        .collect()
}

/// Go `collectPreparedXDPOwnerRules`.
pub fn collect_prepared_xdp_owner_rules(prepared: &[PreparedXDPKernelRule], kind: &str, owner_id: i64) -> Vec<Rule> {
    if prepared.is_empty() || owner_id == 0 {
        return Vec::new();
    }
    prepared
        .iter()
        .filter(|item| kernel_rule_log_kind(&item.rule) == kind && kernel_rule_log_owner_id(&item.rule) == owner_id)
        .map(|item| item.rule.clone())
        .collect()
}

/// Go `collectPreparedXDPRulesForOwner`.
pub fn collect_prepared_xdp_rules_for_owner(prepared: &[PreparedXDPKernelRule], rule: &Rule) -> Vec<Rule> {
    prepared
        .iter()
        .filter(|item| kernel_rule_log_kind(&item.rule) == WORKER_KIND_RULE && kernel_rule_stable_owner_matches(&item.rule, rule))
        .map(|item| item.rule.clone())
        .collect()
}

/// Go `sameKernelRuleDataplaneFields`.
pub fn same_kernel_rule_dataplane_fields(a: &Rule, b: &Rule) -> bool {
    crate::kernel_runtime_retry::same_kernel_rule_dataplane_config(a, b)
}

/// Go `cloneRuleSlice` (empty for Go's nil).
pub fn clone_rule_slice(src: &[Rule]) -> Vec<Rule> {
    src.to_vec()
}

/// Go `activeOwnerRulesMatchRule`: one kernel rule per protocol variant,
/// each the rule's dataplane.
pub fn active_owner_rules_match_rule(items: &[Rule], rule: &Rule) -> bool {
    let variants = kernel_protocol_variants(&rule.protocol);
    if items.is_empty() || variants.is_empty() || items.len() != variants.len() {
        return false;
    }
    let mut seen = BTreeSet::new();
    for item in items {
        let mut expected = rule.clone();
        expected.protocol = item.protocol.clone();
        if !same_kernel_rule_dataplane_fields(item, &expected) {
            return false;
        }
        seen.insert(item.protocol.clone());
    }
    variants.iter().all(|variant| seen.contains(*variant))
}

/// Go `activeOwnerRulesMatchRange`: one kernel rule per port and protocol
/// variant, each the range's dataplane.
pub fn active_owner_rules_match_range(items: &[Rule], pr: &PortRange) -> bool {
    let variants = kernel_protocol_variants(&pr.protocol);
    let port_count = pr.end_port - pr.start_port + 1;
    if items.is_empty() || variants.is_empty() || port_count <= 0 || items.len() as i64 != port_count * variants.len() as i64 {
        return false;
    }
    let mut seen: BTreeMap<&str, BTreeSet<i64>> = variants.iter().map(|variant| (*variant, BTreeSet::new())).collect();
    for item in items {
        let Some(ports) = seen.get_mut(item.protocol.as_str()) else { return false };
        if item.in_interface != pr.in_interface
            || item.in_ip != pr.in_ip
            || item.out_interface != pr.out_interface
            || item.out_ip != pr.out_ip
            || item.out_source_ip != pr.out_source_ip
            || item.transparent != pr.transparent
        {
            return false;
        }
        if item.in_port < pr.start_port || item.in_port > pr.end_port {
            return false;
        }
        let offset = item.in_port - pr.start_port;
        if item.out_port != pr.out_start_port + offset {
            return false;
        }
        if !ports.insert(item.in_port) {
            return false;
        }
    }
    variants.iter().all(|variant| (pr.start_port..=pr.end_port).all(|port| seen[*variant].contains(&port)))
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    use crate::model::{EgressNAT, Rule};

    /// RIIR-NEEDS(3b-7): egress_nat.go `workerKindEgressNAT` (faithful).
    pub const WORKER_KIND_EGRESS_NAT: &str = "egress_nat";

    /// RIIR-NEEDS(3b-7): egress_nat.go `activeOwnerRulesMatchEgressNAT`.
    pub fn active_owner_rules_match_egress_nat(items: &[Rule], item: &EgressNAT) -> bool {
        todo!("RIIR-NEEDS(3b-7): active_owner_rules_match_egress_nat")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `kernelProtocolVariants` (faithful).
    pub fn kernel_protocol_variants(protocol: &str) -> &'static [&'static str] {
        match protocol {
            "tcp" => &["tcp"],
            "udp" => &["udp"],
            "tcp+udp" => &["tcp", "udp"],
            _ => &[],
        }
    }
}

#[cfg(test)]
mod tests;
