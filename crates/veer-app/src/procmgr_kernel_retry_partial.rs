//! Port of internal/app/procmgr_kernel_retry_partial.go: the incremental
//! (owner-scoped) kernel retry after a netlink event. The owners whose
//! fallback the event may have ended are re-planned and reconciled while
//! every other kernel owner is retained in place; owners that fail again
//! get an escalating cooldown. A change it cannot handle in place falls back
//! to a full redistribute (the caller's job).
//!
//! The result and its `detail` text feed the runtime view and the
//! `kernel dataplane retry:` log lines.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::dataplane::{
    new_rule_dataplane_planner, normalize_kernel_transient_fallback_interface, normalize_transient_kernel_fallback_reason,
    RuleDataplanePlan, RULE_ENGINE_AUTO, RULE_ENGINE_KERNEL, RULE_ENGINE_USERSPACE,
};
use crate::host_network::InterfaceInfo;
use crate::kernel_rule_id::{kernel_rule_stable_owner_matches, snapshot_kernel_candidate_rules, stabilize_kernel_candidate_rule_ids};
use crate::kernel_runtime::{KernelHandoffRetentionRuntime, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot};
use crate::kernel_runtime_log::{kernel_rule_log_kind, kernel_rule_log_owner_id};
use crate::kernel_runtime_pressure::snapshot_kernel_runtime_pressure;
use crate::model::{EgressNAT, EgressNATStatsReport, PluginCatalog, PortRange, RangeStatsReport, Rule, RuleStatsReport};
use crate::network_inventory_stability::EgressNATInterfaceSnapshot;
use crate::procmgr::{KernelCandidateOwner, ProcessManager, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN_MAX, WORKER_KIND_RANGE, WORKER_KIND_RULE};
use crate::procmgr_kernel_netlink::{
    kernel_netlink_trigger_has_link_hints, kernel_netlink_trigger_matches_dynamic_egress_nat_parents,
    normalize_kernel_netlink_recovery_trigger, plan_reason_class, KernelNetlinkRecoveryTrigger,
};

pub use crate::kernel_rule_id::pending::KernelCandidateRule;
pub use crate::procmgr_kernel_netlink::is_netlink_triggered_kernel_fallback_plan;
pub use pending::*;

type Owner = KernelCandidateOwner;
type Plans = BTreeMap<i64, RuleDataplanePlan>;

/// Go `kernelIncrementalRetryResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelIncrementalRetryResult {
    pub attempted: bool,
    pub handled: bool,
    pub detail: String,
    pub matched_rule_owners: i64,
    pub matched_range_owners: i64,
    pub matched_egress_nats: i64,
    pub attempted_rule_owners: i64,
    pub attempted_range_owners: i64,
    pub attempted_egress_nats: i64,
    pub retained_rule_owners: i64,
    pub retained_range_owners: i64,
    pub retained_egress_nats: i64,
    pub recovered_rule_owners: i64,
    pub recovered_range_owners: i64,
    pub recovered_egress_nats: i64,
    pub deferred_egress_nats: i64,
    pub cooldown_rule_owners: i64,
    pub cooldown_range_owners: i64,
    pub cooldown_egress_nats: i64,
    pub cooldown_summary: String,
    pub cooldown_scope: String,
    pub backoff_rule_owners: i64,
    pub backoff_range_owners: i64,
    pub backoff_egress_nats: i64,
    pub backoff_summary: String,
    pub backoff_scope: String,
    pub backoff_max_failures: i64,
    pub backoff_max_duration: GoDuration,
}

impl KernelIncrementalRetryResult {
    /// Go `kernelIncrementalRetryResult{handled: true}`.
    pub fn handled() -> KernelIncrementalRetryResult {
        KernelIncrementalRetryResult { handled: true, ..Default::default() }
    }
}

/// Go `kernelNetlinkOwnerRetryCooldownState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNetlinkOwnerRetryCooldownState {
    pub until: GoTime,
    pub source: String,
}

type Cooldowns = BTreeMap<Owner, KernelNetlinkOwnerRetryCooldownState>;

/// Go `retainKernelRuleStatsReports`: the previous stats of the active
/// owners, empty ones for new owners.
pub fn retain_kernel_rule_stats_reports(prev: &BTreeMap<i64, RuleStatsReport>, active: &BTreeMap<i64, bool>) -> BTreeMap<i64, RuleStatsReport> {
    active
        .keys()
        .map(|&id| {
            let mut item = prev.get(&id).cloned().unwrap_or_default();
            item.rule_id = id;
            (id, item)
        })
        .collect()
}

/// Go `retainKernelRangeStatsReports`.
pub fn retain_kernel_range_stats_reports(prev: &BTreeMap<i64, RangeStatsReport>, active: &BTreeMap<i64, bool>) -> BTreeMap<i64, RangeStatsReport> {
    active
        .keys()
        .map(|&id| {
            let mut item = prev.get(&id).cloned().unwrap_or_default();
            item.range_id = id;
            (id, item)
        })
        .collect()
}

/// Go `retainKernelEgressNATStatsReports`.
pub fn retain_kernel_egress_nat_stats_reports(
    prev: &BTreeMap<i64, EgressNATStatsReport>,
    active: &BTreeMap<i64, bool>,
) -> BTreeMap<i64, EgressNATStatsReport> {
    active
        .keys()
        .map(|&id| {
            let mut item = prev.get(&id).cloned().unwrap_or_default();
            item.egress_natid = id;
            (id, item)
        })
        .collect()
}

/// Go `retainKernelStatsSnapshot`: the counters of kernel rule IDs that
/// still belong to the same owner.
pub fn retain_kernel_stats_snapshot(
    prev: &KernelRuleStatsSnapshot,
    previous_owners: &BTreeMap<u32, Owner>,
    next_owners: &BTreeMap<u32, Owner>,
) -> KernelRuleStatsSnapshot {
    let mut snapshot = KernelRuleStatsSnapshot::default();
    if prev.by_rule_id.is_empty() || previous_owners.is_empty() || next_owners.is_empty() {
        return snapshot;
    }
    for (rule_id, counts) in &prev.by_rule_id {
        let (Some(prev_owner), Some(next_owner)) = (previous_owners.get(rule_id), next_owners.get(rule_id)) else {
            continue;
        };
        if next_owner == prev_owner {
            snapshot.by_rule_id.insert(*rule_id, *counts);
        }
    }
    snapshot
}

impl ProcessManager {
    /// Go `snapshotUserspaceAssignments`: each worker's rules and ranges, by
    /// worker index.
    pub fn snapshot_userspace_assignments(&self) -> (Vec<Vec<Rule>>, Vec<Vec<PortRange>>) {
        let st = self.state.lock();
        let workers = &st.workers;
        let mut rule_assignments = vec![Vec::new(); (max_worker_index(&workers.rule_workers) + 1).max(0) as usize];
        for (&idx, wi) in &workers.rule_workers {
            if idx >= 0 {
                rule_assignments[idx as usize] = wi.rules.clone();
            }
        }
        let mut range_assignments = vec![Vec::new(); (max_worker_index(&workers.range_workers) + 1).max(0) as usize];
        for (&idx, wi) in &workers.range_workers {
            if idx >= 0 {
                range_assignments[idx as usize] = wi.ranges.clone();
            }
        }
        (rule_assignments, range_assignments)
    }
}

/// Go `maxWorkerIndex`: the highest worker index, -1 for none.
pub fn max_worker_index<T>(workers: &BTreeMap<i64, T>) -> i64 {
    workers.keys().next_back().copied().unwrap_or(-1)
}

/// Go `kernelIncrementalRetryCooldownDetailSuffix`.
pub fn kernel_incremental_retry_cooldown_detail_suffix(rule_owners: i64, range_owners: i64, egress_nats: i64) -> String {
    if rule_owners == 0 && range_owners == 0 && egress_nats == 0 {
        return String::new();
    }
    format!(" cooldown_rule_owners={rule_owners} cooldown_range_owners={range_owners} cooldown_egress_nat_owners={egress_nats}")
}

/// Go `kernelIncrementalRetryCooldownSummaryDetailSuffix`.
pub fn kernel_incremental_retry_cooldown_summary_detail_suffix(summary: &str) -> String {
    let summary = go_trim_space(summary);
    if summary.is_empty() {
        return String::new();
    }
    format!(" cooldown_reasons={summary}")
}

/// Go `kernelIncrementalRetryBackoffDetailSuffix`.
pub fn kernel_incremental_retry_backoff_detail_suffix(
    rule_owners: i64,
    range_owners: i64,
    egress_nats: i64,
    summary: &str,
    max_failures: i64,
    max_duration: GoDuration,
) -> String {
    let summary = go_trim_space(summary);
    if rule_owners == 0 && range_owners == 0 && egress_nats == 0 && summary.is_empty() && max_failures == 0 && max_duration.0 <= 0 {
        return String::new();
    }
    let mut suffix = format!(" backoff_rule_owners={rule_owners} backoff_range_owners={range_owners} backoff_egress_nat_owners={egress_nats}");
    if !summary.is_empty() {
        suffix.push_str(&format!(" backoff_reasons={summary}"));
    }
    if max_failures > 0 {
        suffix.push_str(&format!(" backoff_max_failures={max_failures}"));
    }
    if max_duration.0 > 0 {
        suffix.push_str(&format!(" backoff_max_delay={}", max_duration.go_string()));
    }
    suffix
}

/// Go `summarizeKernelIncrementalRetryOwnerIDs`.
pub fn summarize_kernel_incremental_retry_owner_ids(label: &str, ids: &BTreeSet<i64>) -> String {
    let values: Vec<i64> = ids.iter().copied().filter(|id| *id > 0).collect();
    if values.is_empty() {
        return String::new();
    }
    let limit = values.len().min(3);
    let mut parts: Vec<String> = values[..limit].iter().map(|id| id.to_string()).collect();
    if values.len() > limit {
        parts.push(format!("+{}", values.len() - limit));
    }
    format!("{label}={}", parts.join(","))
}

/// Go `summarizeKernelIncrementalRetryOwnerScope`.
pub fn summarize_kernel_incremental_retry_owner_scope(owners: &[Owner]) -> String {
    let (mut rule_ids, mut range_ids, mut egress_nat_ids) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for owner in owners {
        if owner.id <= 0 {
            continue;
        }
        match owner.kind.as_str() {
            WORKER_KIND_RULE => rule_ids.insert(owner.id),
            WORKER_KIND_RANGE => range_ids.insert(owner.id),
            WORKER_KIND_EGRESS_NAT => egress_nat_ids.insert(owner.id),
            _ => false,
        };
    }
    [
        summarize_kernel_incremental_retry_owner_ids("rule_ids", &rule_ids),
        summarize_kernel_incremental_retry_owner_ids("range_ids", &range_ids),
        summarize_kernel_incremental_retry_owner_ids("egress_nat_ids", &egress_nat_ids),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join("; ")
}

/// The bookkeeping of owners skipped for their cooldown or failing again.
#[derive(Default)]
struct OwnerTally {
    rule_owners: i64,
    range_owners: i64,
    summary_counts: BTreeMap<String, i64>,
    owners: Vec<Owner>,
}

impl ProcessManager {
    /// Go `retryNetlinkTriggeredKernelFallbackOwners`: every owner.
    pub fn retry_netlink_triggered_kernel_fallback_owners(&self) -> KernelIncrementalRetryResult {
        self.retry_netlink_triggered_kernel_fallback_owners_for_trigger(KernelNetlinkRecoveryTrigger::default())
    }

    /// Stores the cooldowns and failure counts that still apply to the
    /// plans (Go's repeated sync block).
    fn store_kernel_netlink_owner_retry_state(&self, cooldowns: &Cooldowns, failures: &BTreeMap<Owner, i64>, now: &GoTime, plans: Option<(&Plans, &Plans, &Plans)>) {
        let mut st = self.state.lock();
        let (rule_plans, range_plans, egress_plans) = match plans {
            Some((rules, ranges, egress)) => (rules.clone(), ranges.clone(), egress.clone()),
            None => (st.plans.rule_plans.clone(), st.plans.range_plans.clone(), st.plans.egress_nat_plans.clone()),
        };
        st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until = sync_kernel_netlink_owner_retry_cooldowns(cooldowns, now, &rule_plans, &range_plans, &egress_plans);
        st.kernel_netlink.kernel_netlink_owner_retry_failures = sync_kernel_netlink_owner_retry_failures(failures, &rule_plans, &range_plans, &egress_plans);
    }

    /// Go `retryNetlinkTriggeredKernelFallbackOwnersForTrigger`. It holds
    /// `redistribute_mu` for the whole retry and blocks (store, netlink,
    /// bpf): run it on a blocking thread.
    pub fn retry_netlink_triggered_kernel_fallback_owners_for_trigger(&self, trigger: KernelNetlinkRecoveryTrigger) -> KernelIncrementalRetryResult {
        let (Some(runtime), Some(db)) = (self.kernel_runtime.clone(), self.db.clone()) else {
            return KernelIncrementalRetryResult::handled();
        };
        let _redistribute = self.redistribute_mu.lock();

        let now = GoTime::now();
        let mut current_kernel_rules: BTreeMap<i64, bool> = BTreeMap::new();
        let mut current_kernel_ranges: BTreeMap<i64, bool> = BTreeMap::new();
        let mut current_kernel_egress_nats: BTreeMap<i64, bool> = BTreeMap::new();
        let mut matched_rule_owners: BTreeSet<i64> = BTreeSet::new();
        let mut matched_range_owners: BTreeSet<i64> = BTreeSet::new();
        let mut matched_egress_nat_owners: BTreeSet<i64> = BTreeSet::new();
        let mut cooldown_egress_nat_owners: BTreeSet<i64> = BTreeSet::new();
        let mut retry_owners: BTreeSet<Owner> = BTreeSet::new();
        let mut unmatched_rule_fallback_plans: Plans = BTreeMap::new();
        let mut unmatched_range_fallback_plans: Plans = BTreeMap::new();
        let mut unmatched_egress_nat_fallback_plans: Plans = BTreeMap::new();
        let mut previous_egress_nat_plans: Plans = BTreeMap::new();
        let mut cooldown = OwnerTally::default();
        let mut backoff = OwnerTally::default();
        let mut backoff_max_failures = 0i64;
        let mut backoff_max_duration = GoDuration(0);
        let mut result = KernelIncrementalRetryResult::default();
        let trigger = normalize_kernel_netlink_recovery_trigger(trigger);

        let (mut cooldown_until, mut failure_counts, stored_egress_nat_plans) = {
            let st = self.state.lock();
            let cooldown_until = clone_active_kernel_netlink_owner_retry_cooldowns(&st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until, &now);
            let failure_counts = clone_kernel_netlink_owner_retry_failures(&st.kernel_netlink.kernel_netlink_owner_retry_failures);
            for (map, current) in [
                (&st.kernel.kernel_rules, &mut current_kernel_rules),
                (&st.kernel.kernel_ranges, &mut current_kernel_ranges),
                (&st.kernel.kernel_egress_nats, &mut current_kernel_egress_nats),
            ] {
                current.extend(map.iter().filter(|(_, ok)| **ok).map(|(id, _)| (*id, true)));
            }
            for (kind, plans, current, matched, unmatched, tally_rule) in [
                (WORKER_KIND_RULE, &st.plans.rule_plans, &current_kernel_rules, &mut matched_rule_owners, &mut unmatched_rule_fallback_plans, true),
                (WORKER_KIND_RANGE, &st.plans.range_plans, &current_kernel_ranges, &mut matched_range_owners, &mut unmatched_range_fallback_plans, false),
            ] {
                for (&id, plan) in plans {
                    let owner = Owner { kind: kind.to_string(), id };
                    let is_matched = trigger.matches_plan(plan)
                        || (trigger_matches_addr_refresh_plan(&trigger, plan)
                            && (current.get(&id).copied().unwrap_or(false) || is_addr_triggered_kernel_fallback_plan(plan)));
                    if !is_matched {
                        if is_netlink_triggered_kernel_fallback_plan(plan) {
                            unmatched.insert(id, plan.clone());
                        }
                        continue;
                    }
                    if matched.insert(id) {
                        if tally_rule {
                            result.matched_rule_owners += 1;
                        } else {
                            result.matched_range_owners += 1;
                        }
                    }
                    match cooldown_until.get(&owner).filter(|state| state.until.after(&now)) {
                        Some(state) => {
                            if tally_rule {
                                cooldown.rule_owners += 1;
                            } else {
                                cooldown.range_owners += 1;
                            }
                            cooldown.owners.push(owner.clone());
                            let mut source = go_trim_space(&state.source).to_string();
                            if source.is_empty() {
                                source = kernel_netlink_owner_retry_cooldown_source_for_plan(&trigger, plan);
                            }
                            *cooldown.summary_counts.entry(source).or_default() += 1;
                        }
                        None => {
                            retry_owners.insert(owner);
                        }
                    }
                }
            }
            for (&id, plan) in &st.plans.egress_nat_plans {
                previous_egress_nat_plans.insert(id, plan.clone());
                let owner = Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id };
                let is_matched = trigger_matches_egress_nat_fallback_plan(&trigger, plan)
                    || (id > 0
                        && trigger_matches_addr_refresh_plan(&trigger, plan)
                        && (current_kernel_egress_nats.get(&id).copied().unwrap_or(false) || is_addr_triggered_kernel_fallback_plan(plan)));
                if !is_matched {
                    if is_netlink_triggered_kernel_fallback_plan(plan) {
                        unmatched_egress_nat_fallback_plans.insert(id, plan.clone());
                    }
                    continue;
                }
                if matched_egress_nat_owners.insert(id) {
                    result.matched_egress_nats += 1;
                }
                match cooldown_until.get(&owner).filter(|state| state.until.after(&now)) {
                    Some(state) => {
                        if cooldown_egress_nat_owners.insert(id) {
                            result.cooldown_egress_nats += 1;
                            cooldown.owners.push(owner.clone());
                            let mut source = go_trim_space(&state.source).to_string();
                            if source.is_empty() {
                                source = kernel_netlink_owner_retry_cooldown_source_for_plan(&trigger, plan);
                            }
                            *cooldown.summary_counts.entry(source).or_default() += 1;
                        }
                    }
                    None => {
                        retry_owners.insert(owner);
                    }
                }
            }
            (cooldown_until, failure_counts, st.plans.egress_nat_plans.clone())
        };

        let cooldown_only = |result: &mut KernelIncrementalRetryResult, cooldown: &OwnerTally| {
            result.attempted = true;
            result.handled = true;
            result.cooldown_rule_owners = cooldown.rule_owners;
            result.cooldown_range_owners = cooldown.range_owners;
            result.cooldown_summary = summarize_kernel_netlink_owner_retry_cooldown_source_counts(&cooldown.summary_counts);
            result.cooldown_scope = summarize_kernel_incremental_retry_owner_scope(&cooldown.owners);
            result.detail = format!(
                "incremental retry skipped due to owner cooldown{}{}",
                kernel_incremental_retry_cooldown_detail_suffix(result.cooldown_rule_owners, result.cooldown_range_owners, result.cooldown_egress_nats),
                kernel_incremental_retry_cooldown_summary_detail_suffix(&result.cooldown_summary),
            );
        };

        if retry_owners.is_empty() && !trigger.has_source("link") {
            if cooldown.rule_owners == 0 && cooldown.range_owners == 0 && result.cooldown_egress_nats == 0 {
                return KernelIncrementalRetryResult::handled();
            }
            cooldown_only(&mut result, &cooldown);
            self.store_kernel_netlink_owner_retry_state(&cooldown_until, &failure_counts, &now, None);
            return result;
        }

        result.attempted = true;
        result.handled = true;
        result.cooldown_rule_owners = cooldown.rule_owners;
        result.cooldown_range_owners = cooldown.range_owners;
        result.cooldown_summary = summarize_kernel_netlink_owner_retry_cooldown_source_counts(&cooldown.summary_counts);
        result.cooldown_scope = summarize_kernel_incremental_retry_owner_scope(&cooldown.owners);
        let cfg = self.cfg.clone();
        let plugin_cfg = plugin_catalog_config_for_process(self, cfg.as_deref());
        let plugin_catalog = self.plugin_catalog_with_control_surface(cfg.as_deref());

        let fail = |mut result: KernelIncrementalRetryResult, detail: String| {
            result.handled = false;
            result.detail = detail;
            result
        };
        let mut rules = match crate::db::db_get_rules(&db) {
            Ok(rules) => rules,
            Err(err) => return fail(result, format!("load rules: {err:#}")),
        };
        let ranges = match crate::db::db_get_ranges(&db) {
            Ok(ranges) => ranges,
            Err(err) => return fail(result, format!("load ranges: {err:#}")),
        };
        let sites = match crate::db::db_get_sites(&db) {
            Ok(sites) => sites,
            Err(err) => return fail(result, format!("load sites: {err:#}")),
        };
        let mut next_synthetic_rule_id = max_rule_id(&rules) + 1;
        let plugin_forward_rules =
            match load_plugin_forward_rules_with_catalog(&db, plugin_cfg.as_ref(), &plugin_catalog, &rules, &sites, &ranges, &mut next_synthetic_rule_id) {
                Ok((plugin_rules, _)) => plugin_rules,
                Err(err) => return fail(result, format!("load plugin forward rule plans: {err:#}")),
            };
        rules.extend(plugin_forward_rules);
        let mut egress_nats = match crate::db::db_get_egress_nats(&db) {
            Ok(items) => items,
            Err(err) => return fail(result, format!("load egress nats: {err:#}")),
        };
        let plugin_egress_nat_plan_records = match load_active_plugin_egress_nat_plan_records_with_catalog(&db, plugin_cfg.as_ref(), &plugin_catalog) {
            Ok(records) => records,
            Err(err) => return fail(result, format!("load plugin egress nat plans: {err:#}")),
        };
        let managed_networks = match crate::db::db_get_managed_networks(&db) {
            Ok(items) => items,
            Err(err) => return fail(result, format!("load managed networks: {err:#}")),
        };

        let (default_engine, max_workers, configured_kernel_rules_map_limit) = match cfg.as_deref() {
            Some(cfg) => (cfg.default_engine.clone(), cfg.max_workers, cfg.kernel_rules_map_limit),
            None => (RULE_ENGINE_AUTO.to_string(), 0, 0),
        };
        let planner = new_rule_dataplane_planner(Some(runtime.clone()), &default_engine);
        let kernel_pressure = snapshot_kernel_runtime_pressure(Some(runtime.as_ref()));
        let mut egress_nat_snapshot = EgressNATInterfaceSnapshot::default();
        let mut stable_egress_nat_snapshot = EgressNATInterfaceSnapshot::default();
        if !egress_nats.is_empty() || !managed_networks.is_empty() || !plugin_egress_nat_plan_records.is_empty() {
            egress_nat_snapshot = load_egress_nat_interface_snapshot();
            stable_egress_nat_snapshot = self.stabilize_network_interface_snapshot(egress_nat_snapshot.clone());
        }
        if !egress_nats.is_empty() {
            egress_nats = normalize_egress_nat_items_with_snapshot(egress_nats, &stable_egress_nat_snapshot);
        }
        if !managed_networks.is_empty() {
            let compiled = compile_managed_network_runtime(&managed_networks, &[], &egress_nats, &stable_egress_nat_snapshot.infos);
            egress_nats.extend(compiled.egress_nats);
        }
        if !plugin_egress_nat_plan_records.is_empty() {
            let (plugin_egress_nats, _) = compile_plugin_egress_nat_plans_with_warnings(&plugin_egress_nat_plan_records, &egress_nats, &stable_egress_nat_snapshot);
            egress_nats.extend(plugin_egress_nats);
        }
        let egress_nats = compile_egress_nat_subsets(egress_nats, &stable_egress_nat_snapshot);
        let dynamic_egress_nat_parents = collect_dynamic_egress_nat_parents_with_snapshot(&egress_nats, &egress_nat_snapshot);
        let dynamic_retry_egress_nat_owners = collect_dynamic_egress_nat_owners_for_trigger(&trigger, &egress_nats, &egress_nat_snapshot);
        for &id in &dynamic_retry_egress_nat_owners {
            let owner = Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id };
            if matched_egress_nat_owners.insert(id) {
                result.matched_egress_nats += 1;
            }
            if retry_owners.contains(&owner) {
                continue;
            }
            if let Some(state) = cooldown_until.get(&owner).filter(|state| state.until.after(&now)) {
                if !cooldown_egress_nat_owners.insert(id) {
                    continue;
                }
                result.cooldown_egress_nats += 1;
                cooldown.owners.push(owner.clone());
                let mut source = go_trim_space(&state.source).to_string();
                if source.is_empty() {
                    source = kernel_netlink_owner_retry_cooldown_source_for_plan(
                        &trigger,
                        &kernel_owner_dataplane_plan(&owner, &BTreeMap::new(), &BTreeMap::new(), &stored_egress_nat_plans),
                    );
                }
                *cooldown.summary_counts.entry(source).or_default() += 1;
                continue;
            }
            retry_owners.insert(owner);
        }

        if retry_owners.is_empty() && !trigger.has_source("link") {
            if cooldown.rule_owners == 0 && cooldown.range_owners == 0 && result.cooldown_egress_nats == 0 {
                return KernelIncrementalRetryResult::handled();
            }
            cooldown_only(&mut result, &cooldown);
            self.store_kernel_netlink_owner_retry_state(&cooldown_until, &failure_counts, &now, None);
            return result;
        }

        let current_kernel_assignments = runtime.snapshot_assignments();
        let (deferred_desired_by_owner, deferred_owners) = preserve_transient_dynamic_egress_nat_owners(
            &trigger,
            &egress_nats,
            &egress_nat_snapshot,
            &stable_egress_nat_snapshot,
            &current_kernel_egress_nats,
            &previous_egress_nat_plans,
            None,
            Some(runtime.as_ref()),
            &current_kernel_assignments,
        );
        let mut deferred_kernel_entry_count = 0i64;
        if !deferred_owners.is_empty() {
            result.deferred_egress_nats = deferred_owners.len() as i64;
            for (owner, candidates) in &deferred_desired_by_owner {
                deferred_kernel_entry_count += candidates.len() as i64;
                if matched_egress_nat_owners.insert(owner.id) {
                    result.matched_egress_nats += 1;
                }
                retry_owners.insert(owner.clone());
            }
        }

        let (mut candidates, mut rule_plans, mut range_plans) =
            build_kernel_candidate_rules_with_reserved_entries(&rules, &ranges, &planner, configured_kernel_rules_map_limit, deferred_kernel_entry_count);
        apply_kernel_owner_constraints(&candidates, &mut rule_plans, &mut range_plans);
        apply_kernel_pressure_policy(&kernel_pressure, &candidates, &current_kernel_rules, &current_kernel_ranges, &mut rule_plans, &mut range_plans);
        preserve_unmatched_netlink_fallback_plans(&unmatched_rule_fallback_plans, &unmatched_range_fallback_plans, &mut rule_plans, &mut range_plans);

        let active_rule_range_kernel_candidate_count = count_active_kernel_candidates(&candidates, &rule_plans, &range_plans, None);
        let max_candidate_rule_id = rules.iter().map(|rule| rule.id).chain(candidates.iter().map(|c| c.rule.id)).fold(0, i64::max);
        let mut next_synthetic_id = max_candidate_rule_id + 1;
        let planned_egress_nats = filter_egress_nat_items_excluding_owners(&egress_nats, &deferred_owners);
        let (egress_nat_candidates, mut egress_nat_plans) = build_egress_nat_kernel_candidates_with_snapshot(
            &planned_egress_nats,
            &planner,
            configured_kernel_rules_map_limit,
            deferred_kernel_entry_count + active_rule_range_kernel_candidate_count,
            &mut next_synthetic_id,
            &egress_nat_snapshot,
        );
        preserve_unmatched_netlink_fallback_egress_plans(&unmatched_egress_nat_fallback_plans, &mut egress_nat_plans);
        restore_retained_egress_nat_plans(&mut egress_nat_plans, &previous_egress_nat_plans, &deferred_owners);

        let mut all_kernel_candidates: Vec<KernelCandidateRule> = Vec::with_capacity(candidates.len() + egress_nat_candidates.len());
        all_kernel_candidates.append(&mut candidates);
        all_kernel_candidates.extend(egress_nat_candidates);
        let mut previous_kernel_candidates = snapshot_kernel_candidate_rules(Some(runtime.as_ref()));
        for retained in deferred_desired_by_owner.values() {
            previous_kernel_candidates.extend(retained.iter().map(|candidate| candidate.rule.clone()));
        }
        if let Err(err) = stabilize_kernel_candidate_rule_ids(&mut all_kernel_candidates, &previous_kernel_candidates) {
            return fail(result, format!("stabilize kernel candidate rule ids: {err:#}"));
        }
        let active_candidates = filter_active_kernel_candidates(&all_kernel_candidates, &rule_plans, &range_plans, &egress_nat_plans);
        let kernel_mutation_retry_owners = kernel_candidate_owner_set_excluding(&retry_owners, &deferred_owners);
        let matched_active_link_candidates =
            filter_link_triggered_active_kernel_candidates(&trigger, &active_candidates, &current_kernel_rules, &current_kernel_ranges, &current_kernel_egress_nats);
        if retry_owners.is_empty() {
            if !matched_active_link_candidates.is_empty() {
                result.attempted = true;
                result.handled = false;
                result.cooldown_rule_owners = cooldown.rule_owners;
                result.cooldown_range_owners = cooldown.range_owners;
                result.cooldown_summary = summarize_kernel_netlink_owner_retry_cooldown_source_counts(&cooldown.summary_counts);
                result.cooldown_scope = summarize_kernel_incremental_retry_owner_scope(&cooldown.owners);
                let (rule_owners, range_owners, egress_nats) = count_kernel_candidate_owners_by_kind(&matched_active_link_candidates);
                result.detail = format!(
                    "link change requires full kernel re-evaluation of impacted active owners (rule_owners={rule_owners} range_owners={range_owners} egress_nat_owners={egress_nats}){}{}",
                    kernel_incremental_retry_cooldown_detail_suffix(result.cooldown_rule_owners, result.cooldown_range_owners, result.cooldown_egress_nats),
                    kernel_incremental_retry_cooldown_summary_detail_suffix(&result.cooldown_summary),
                );
                return result;
            }
            if cooldown.rule_owners == 0 && cooldown.range_owners == 0 && result.cooldown_egress_nats == 0 {
                return KernelIncrementalRetryResult::handled();
            }
            cooldown_only(&mut result, &cooldown);
            self.store_kernel_netlink_owner_retry_state(&cooldown_until, &failure_counts, &now, Some((&rule_plans, &range_plans, &egress_nat_plans)));
            return result;
        }
        let retry_candidates = filter_kernel_candidates_by_owners(&active_candidates, &retry_owners, &rule_plans, &range_plans, &egress_nat_plans);
        (result.attempted_rule_owners, result.attempted_range_owners, result.attempted_egress_nats) = count_kernel_candidate_owners_by_kind(&retry_candidates);
        let retry_requires_kernel_mutation =
            has_active_kernel_owners_matching_retry_owners(&kernel_mutation_retry_owners, &current_kernel_rules, &current_kernel_ranges, &current_kernel_egress_nats);

        let mut retained_by_engine: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
        let mut retained_candidates: Vec<KernelCandidateRule> = Vec::new();
        let mut retained_summary = KernelRetainedAssignmentSummary::default();
        if !current_kernel_rules.is_empty() || !current_kernel_ranges.is_empty() || !current_kernel_egress_nats.is_empty() {
            let Some(retainer) = runtime.as_handoff_retention() else {
                return fail(result, "incremental kernel retry cannot retain current kernel owners".to_string());
            };
            let desired_by_owner = merge_kernel_candidate_groups(&group_kernel_candidates_by_owner(&active_candidates), &deferred_desired_by_owner);
            match build_retained_kernel_assignments(
                &rules,
                &ranges,
                &egress_nats,
                &filter_current_kernel_owner_ids_excluding(&current_kernel_rules, &kernel_mutation_retry_owners, WORKER_KIND_RULE),
                &filter_current_kernel_owner_ids_excluding(&current_kernel_ranges, &kernel_mutation_retry_owners, WORKER_KIND_RANGE),
                &filter_current_kernel_owner_ids_excluding(&current_kernel_egress_nats, &kernel_mutation_retry_owners, WORKER_KIND_EGRESS_NAT),
                &rule_plans,
                &range_plans,
                &egress_nat_plans,
                &desired_by_owner,
                retainer,
                &current_kernel_assignments,
            ) {
                Ok((by_engine, candidates, summary)) => {
                    retained_by_engine = by_engine;
                    retained_candidates = candidates;
                    retained_summary = summary;
                }
                Err(err) => return fail(result, format!("{err:#}")),
            }
            result.retained_rule_owners = retained_summary.rule_owners;
            result.retained_range_owners = retained_summary.range_owners;
            result.retained_egress_nats = retained_summary.egress_nat_owners;
        }
        let retained_kernel_owners = retained_summary.rule_owners > 0 || retained_summary.range_owners > 0 || retained_summary.egress_nat_owners > 0;

        if retry_candidates.is_empty() && !retry_requires_kernel_mutation {
            result.detail = format!(
                "incremental retry found no recoverable owners under current policy (retained_rule_owners={} retained_range_owners={} retained_egress_nat_owners={}){}{}{}",
                result.retained_rule_owners,
                result.retained_range_owners,
                result.retained_egress_nats,
                kernel_incremental_retry_cooldown_detail_suffix(result.cooldown_rule_owners, result.cooldown_range_owners, result.cooldown_egress_nats),
                kernel_incremental_retry_cooldown_summary_detail_suffix(&result.cooldown_summary),
                kernel_incremental_retry_deferred_egress_nat_detail_suffix(result.deferred_egress_nats),
            );
            self.store_kernel_netlink_owner_retry_state(&cooldown_until, &failure_counts, &GoTime::now(), Some((&rule_plans, &range_plans, &egress_nat_plans)));
            return result;
        }

        let mut active_retry_candidates = retry_candidates;
        loop {
            let results = match reconcile_incremental_kernel_retry(runtime.as_ref(), &retained_by_engine, &active_retry_candidates, Some(&plugin_catalog)) {
                Ok(results) => results,
                Err(err) => return fail(result, format!("{err:#}")),
            };
            let owner_failures = collect_kernel_owner_failures(&active_retry_candidates, &results, None);
            if owner_failures.is_empty() {
                break;
            }
            let failure_at = GoTime::now();
            let owner_metadata = collect_kernel_owner_fallback_metadata(&active_retry_candidates, &owner_failures);
            for (owner, reason) in &owner_failures {
                apply_kernel_owner_fallback_with_metadata(
                    owner,
                    reason,
                    owner_metadata.get(owner).cloned().unwrap_or_default(),
                    &mut rule_plans,
                    &mut range_plans,
                    &mut egress_nat_plans,
                );
                let failures = next_kernel_netlink_owner_retry_failure_count(failure_counts.get(owner).copied().unwrap_or(0));
                failure_counts.insert(owner.clone(), failures);
                let source = kernel_netlink_owner_retry_cooldown_source_for_plan(&trigger, &kernel_owner_dataplane_plan(owner, &rule_plans, &range_plans, &egress_nat_plans));
                *backoff.summary_counts.entry(source.clone()).or_default() += 1;
                backoff.owners.push(owner.clone());
                match owner.kind.as_str() {
                    WORKER_KIND_RULE => backoff.rule_owners += 1,
                    WORKER_KIND_RANGE => backoff.range_owners += 1,
                    WORKER_KIND_EGRESS_NAT => result.backoff_egress_nats += 1,
                    _ => {}
                }
                backoff_max_failures = backoff_max_failures.max(failures);
                let duration = kernel_netlink_owner_retry_cooldown_duration(failures);
                if duration > backoff_max_duration {
                    backoff_max_duration = duration;
                }
                cooldown_until.insert(owner.clone(), KernelNetlinkOwnerRetryCooldownState { until: failure_at.add(duration), source });
            }
            active_retry_candidates = filter_kernel_candidates_by_owners(&active_candidates, &retry_owners, &rule_plans, &range_plans, &egress_nat_plans);
            if active_retry_candidates.is_empty() {
                break;
            }
        }

        let mut final_active_candidates: Vec<KernelCandidateRule> = retained_candidates;
        final_active_candidates.extend(active_retry_candidates.iter().cloned());
        let kernel_assignments = runtime.snapshot_assignments();

        let mut kernel_applied_rule_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_range_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_egress_nat_engines: BTreeMap<i64, String> = BTreeMap::new();
        let mut kernel_applied_rules: BTreeMap<i64, bool> = BTreeMap::new();
        let mut kernel_applied_ranges: BTreeMap<i64, bool> = BTreeMap::new();
        let mut kernel_applied_egress_nats: BTreeMap<i64, bool> = BTreeMap::new();
        let mut kernel_flow_owners: BTreeMap<u32, Owner> = BTreeMap::new();
        for candidate in &final_active_candidates {
            if candidate.rule.id <= 0 || candidate.rule.id > u32::MAX as i64 {
                continue;
            }
            let Some(engine) = kernel_assignments.get(&candidate.rule.id).filter(|engine| !engine.is_empty()) else {
                continue;
            };
            kernel_flow_owners.insert(candidate.rule.id as u32, candidate.owner.clone());
            let (applied, engines) = match candidate.owner.kind.as_str() {
                WORKER_KIND_RULE => (&mut kernel_applied_rules, &mut kernel_applied_rule_engines),
                WORKER_KIND_EGRESS_NAT => (&mut kernel_applied_egress_nats, &mut kernel_applied_egress_nat_engines),
                _ => (&mut kernel_applied_ranges, &mut kernel_applied_range_engines),
            };
            applied.insert(candidate.owner.id, true);
            let merged = merge_kernel_engine_name(engines.get(&candidate.owner.id).map(String::as_str).unwrap_or(""), engine);
            engines.insert(candidate.owner.id, merged);
        }

        (result.recovered_rule_owners, result.recovered_range_owners, result.recovered_egress_nats) = count_kernel_candidate_owners_by_kind(&active_retry_candidates);
        let refresh_kernel_stats = result.recovered_rule_owners > 0 || result.recovered_range_owners > 0 || result.recovered_egress_nats > 0;
        for candidate in &active_retry_candidates {
            cooldown_until.remove(&candidate.owner);
            failure_counts.remove(&candidate.owner);
        }
        result.backoff_rule_owners = backoff.rule_owners;
        result.backoff_range_owners = backoff.range_owners;
        result.backoff_summary = summarize_kernel_netlink_owner_retry_cooldown_source_counts(&backoff.summary_counts);
        result.backoff_scope = summarize_kernel_incremental_retry_owner_scope(&backoff.owners);
        result.backoff_max_failures = backoff_max_failures;
        result.backoff_max_duration = backoff_max_duration;

        {
            let mut st = self.state.lock();
            let prev_kernel_rule_stats = st.kernel_stats.kernel_rule_stats.clone();
            let prev_kernel_range_stats = st.kernel_stats.kernel_range_stats.clone();
            let prev_kernel_egress_nat_stats = st.kernel_stats.kernel_egress_nat_stats.clone();
            let prev_kernel_flow_owners = st.kernel.kernel_flow_owners.clone();
            let preserved_kernel_stats_at = st.kernel_stats.kernel_stats_at.clone();
            let preserved_kernel_snapshot_at = st.kernel_stats.kernel_stats_snapshot_at.clone();
            let preserved_kernel_snapshot = retain_kernel_stats_snapshot(&st.kernel_stats.kernel_stats_snapshot, &prev_kernel_flow_owners, &kernel_flow_owners);

            st.plans.rule_plans = rule_plans.clone();
            st.plans.range_plans = range_plans.clone();
            st.plans.egress_nat_plans = egress_nat_plans.clone();
            st.plans.dynamic_egress_nat_parents = dynamic_egress_nat_parents;
            st.kernel_stats.kernel_rule_stats = retain_kernel_rule_stats_reports(&prev_kernel_rule_stats, &kernel_applied_rules);
            st.kernel_stats.kernel_range_stats = retain_kernel_range_stats_reports(&prev_kernel_range_stats, &kernel_applied_ranges);
            st.kernel_stats.kernel_egress_nat_stats = retain_kernel_egress_nat_stats_reports(&prev_kernel_egress_nat_stats, &kernel_applied_egress_nats);
            st.kernel.kernel_rules = kernel_applied_rules;
            st.kernel.kernel_ranges = kernel_applied_ranges;
            st.kernel.kernel_egress_nats = kernel_applied_egress_nats;
            st.kernel.kernel_rule_engines = kernel_applied_rule_engines;
            st.kernel.kernel_range_engines = kernel_applied_range_engines;
            st.kernel.kernel_egress_nat_engines = kernel_applied_egress_nat_engines;
            st.kernel.kernel_flow_owners = kernel_flow_owners;
            st.kernel_stats.kernel_stats_snapshot = preserved_kernel_snapshot;
            st.kernel_stats.kernel_stats_at = if retained_kernel_owners { preserved_kernel_stats_at } else { GoTime::default() };
            st.kernel_stats.kernel_stats_snapshot_at = if refresh_kernel_stats { GoTime::default() } else { preserved_kernel_snapshot_at };
            let now = GoTime::now();
            st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until =
                sync_kernel_netlink_owner_retry_cooldowns(&cooldown_until, &now, &rule_plans, &range_plans, &egress_nat_plans);
            st.kernel_netlink.kernel_netlink_owner_retry_failures = sync_kernel_netlink_owner_retry_failures(&failure_counts, &rule_plans, &range_plans, &egress_nat_plans);
        }

        let (current_rule_assignments, current_range_assignments) = self.snapshot_userspace_assignments();
        let (enabled_rules, enabled_ranges, mut rule_assignments, mut range_assignments) =
            build_userspace_assignments(&rules, &ranges, &rule_plans, &range_plans, max_workers);
        release_userspace_listen_interfaces(&mut rule_assignments, &mut range_assignments, &new_userspace_listen_scope(&rules, &ranges, &sites));
        let userspace_assignments_changed = !rule_assignment_slices_equal(&current_rule_assignments, &rule_assignments)
            || !range_assignment_slices_equal(&current_range_assignments, &range_assignments);
        if userspace_assignments_changed {
            self.update_transparent_routing(&enabled_rules, &enabled_ranges);
            self.apply_rule_assignments(rule_assignments);
            self.apply_range_assignments(range_assignments);
        }
        if refresh_kernel_stats {
            self.refresh_kernel_stats_cache();
        }
        let tail = format!(
            "{}{}{}{}",
            kernel_incremental_retry_cooldown_detail_suffix(result.cooldown_rule_owners, result.cooldown_range_owners, result.cooldown_egress_nats),
            kernel_incremental_retry_cooldown_summary_detail_suffix(&result.cooldown_summary),
            kernel_incremental_retry_backoff_detail_suffix(
                result.backoff_rule_owners,
                result.backoff_range_owners,
                result.backoff_egress_nats,
                &result.backoff_summary,
                result.backoff_max_failures,
                result.backoff_max_duration
            ),
            kernel_incremental_retry_deferred_egress_nat_detail_suffix(result.deferred_egress_nats),
        );
        if result.recovered_rule_owners == 0 && result.recovered_range_owners == 0 && result.recovered_egress_nats == 0 {
            if result.attempted_egress_nats > 0 {
                result.detail = format!(
                    "incremental retry refreshed egress_nat_owners={} entries={} retained_rule_owners={} retained_range_owners={} retained_egress_nat_owners={}{tail}",
                    result.attempted_egress_nats,
                    active_retry_candidates.len(),
                    result.retained_rule_owners,
                    result.retained_range_owners,
                    result.retained_egress_nats,
                );
                return result;
            }
            result.detail = format!(
                "incremental retry completed without recovered owners (retained_rule_owners={} retained_range_owners={} retained_egress_nat_owners={}){tail}",
                result.retained_rule_owners, result.retained_range_owners, result.retained_egress_nats,
            );
            return result;
        }
        result.detail = format!(
            "incremental retry recovered rule_owners={} range_owners={} egress_nat_owners={} entries={} retained_rule_owners={} retained_range_owners={} retained_egress_nat_owners={}{tail}",
            result.recovered_rule_owners,
            result.recovered_range_owners,
            result.recovered_egress_nats,
            active_retry_candidates.len(),
            result.retained_rule_owners,
            result.retained_range_owners,
            result.retained_egress_nats,
        );
        result
    }
}

/// Retained candidates by owner and the owners (Go's two return values).
pub type RetainedOwnerCandidates = (BTreeMap<Owner, Vec<KernelCandidateRule>>, BTreeSet<Owner>);

/// Go `preserveTransientDynamicEgressNATOwners`: an inventory read failure
/// is not evidence that any rule's interfaces disappeared; matching active
/// owners are kept for every event source until the scheduled stable
/// recheck can obtain a complete inventory.
#[allow(clippy::too_many_arguments)]
pub fn preserve_transient_dynamic_egress_nat_owners(
    trigger: &KernelNetlinkRecoveryTrigger,
    items: &[EgressNAT],
    raw_snapshot: &EgressNATInterfaceSnapshot,
    stable_snapshot: &EgressNATInterfaceSnapshot,
    current_kernel_egress_nats: &BTreeMap<i64, bool>,
    previous_plans: &Plans,
    next_plans: Option<&mut Plans>,
    runtime: Option<&dyn KernelRuleRuntime>,
    assignments: &BTreeMap<i64, String>,
) -> RetainedOwnerCandidates {
    if current_kernel_egress_nats.is_empty() || (!trigger.has_source("link") && raw_snapshot.err.is_none()) {
        return Default::default();
    }
    build_transient_egress_nat_retentions(items, raw_snapshot, stable_snapshot, current_kernel_egress_nats, previous_plans, next_plans, runtime, assignments)
}

/// Go `buildTransientEgressNATRetentions`.
#[allow(clippy::too_many_arguments)]
pub fn build_transient_egress_nat_retentions(
    items: &[EgressNAT],
    raw_snapshot: &EgressNATInterfaceSnapshot,
    stable_snapshot: &EgressNATInterfaceSnapshot,
    current_kernel_egress_nats: &BTreeMap<i64, bool>,
    previous_plans: &Plans,
    mut next_plans: Option<&mut Plans>,
    runtime: Option<&dyn KernelRuleRuntime>,
    assignments: &BTreeMap<i64, String>,
) -> RetainedOwnerCandidates {
    if items.is_empty() || current_kernel_egress_nats.is_empty() {
        return Default::default();
    }
    let Some(retainer) = runtime.and_then(|rt| rt.as_handoff_retention()) else {
        return Default::default();
    };
    let items_by_id: BTreeMap<i64, &EgressNAT> = items.iter().map(|item| (item.id, item)).collect();
    let mut preserved: BTreeMap<Owner, Vec<KernelCandidateRule>> = BTreeMap::new();
    let mut owners: BTreeSet<Owner> = BTreeSet::new();
    for (&id, &active) in current_kernel_egress_nats {
        let owner = Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id };
        if !active {
            continue;
        }
        let Some(item) = items_by_id.get(&id) else { continue };
        if !item.enabled || !egress_nat_interface_inventory_is_transient(item, raw_snapshot, stable_snapshot) {
            continue;
        }
        let Some(previous_plan) = previous_plans.get(&id).filter(|plan| plan.effective_engine == RULE_ENGINE_KERNEL) else {
            continue;
        };
        let (retained, ok) = retainer.retained_kernel_egress_nat_candidates(item);
        if !ok || !active_owner_rules_match_egress_nat(&retained, item) {
            continue;
        }
        let stable_desired = build_egress_nat_desired_candidate_shapes(item, stable_snapshot);
        if !stable_desired.is_empty() && !retained_kernel_candidates_match_desired(&retained, &stable_desired, &owner) {
            continue;
        }
        if stable_desired.is_empty() && raw_snapshot.err.is_none() {
            continue;
        }
        let valid = retained.iter().all(|rule| {
            assignments.get(&rule.id).is_some_and(|engine| !engine.is_empty())
                && kernel_rule_log_kind(rule) == WORKER_KIND_EGRESS_NAT
                && kernel_rule_log_owner_id(rule) == id
        });
        if !valid {
            continue;
        }
        if let Some(next) = next_plans.as_deref_mut() {
            next.insert(id, previous_plan.clone());
        }
        preserved.insert(owner.clone(), retained.into_iter().map(|rule| KernelCandidateRule { owner: owner.clone(), rule }).collect());
        owners.insert(owner);
    }
    (preserved, owners)
}

/// Go `egressNATInterfaceInventoryIsTransient`: the raw inventory lost
/// interfaces the stable one still has (or could not be read).
pub fn egress_nat_interface_inventory_is_transient(item: &EgressNAT, raw_snapshot: &EgressNATInterfaceSnapshot, stable_snapshot: &EgressNATInterfaceSnapshot) -> bool {
    if raw_snapshot.err.is_some() {
        return true;
    }
    let stable_targets = match resolve_egress_nat_target_interfaces(item, &stable_snapshot.infos) {
        Ok(targets) if !targets.is_empty() => targets,
        _ => return false,
    };
    match resolve_egress_nat_target_interfaces(item, &raw_snapshot.infos) {
        Ok(raw_targets) if same_egress_nat_target_interfaces(&raw_targets, &stable_targets) => {}
        _ => return true,
    }
    let out_interface = go_trim_space(&item.out_interface);
    if out_interface.is_empty() {
        return false;
    }
    egress_nat_snapshot_has_interface(stable_snapshot, out_interface) && !egress_nat_snapshot_has_interface(raw_snapshot, out_interface)
}

/// Go `egressNATSnapshotHasInterface`.
pub fn egress_nat_snapshot_has_interface(snapshot: &EgressNATInterfaceSnapshot, name: &str) -> bool {
    let name = go_trim_space(name);
    if name.is_empty() {
        return false;
    }
    snapshot.iface_by_name.contains_key(name) || snapshot.infos.iter().any(|info| go_trim_space(&info.name) == name)
}

/// Go `sameEgressNATTargetInterfaces`: the same names, counted.
pub fn same_egress_nat_target_interfaces(a: &[InterfaceInfo], b: &[InterfaceInfo]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut names: BTreeMap<&str, i64> = BTreeMap::new();
    for item in a {
        *names.entry(go_trim_space(&item.name)).or_default() += 1;
    }
    for item in b {
        let count = names.entry(go_trim_space(&item.name)).or_default();
        if *count == 0 {
            return false;
        }
        *count -= 1;
    }
    true
}

/// Go `buildEgressNATDesiredCandidateShapes`: the kernel entries the egress
/// NAT would have on the snapshot (IDs aside).
pub fn build_egress_nat_desired_candidate_shapes(item: &EgressNAT, snapshot: &EgressNATInterfaceSnapshot) -> Vec<KernelCandidateRule> {
    if !item.enabled || snapshot.err.is_some() {
        return Vec::new();
    }
    let Ok(targets) = resolve_egress_nat_target_interfaces(item, &snapshot.infos) else {
        return Vec::new();
    };
    let protocols = expand_egress_nat_protocols(&item.protocol);
    if protocols.is_empty() {
        return Vec::new();
    }
    let owner = Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id: item.id };
    let mut out = Vec::with_capacity(targets.len() * protocols.len());
    let mut next_id = 1i64;
    for target in &targets {
        for protocol in &protocols {
            if !egress_nat_target_protocol_enabled(item, &target.name, protocol) {
                continue;
            }
            let mut rule = build_egress_nat_synthetic_rule(item, &target.name, next_id, protocol);
            annotate_kernel_candidate_rule(&mut rule, &owner);
            out.push(KernelCandidateRule { owner: owner.clone(), rule });
            next_id += 1;
        }
    }
    out
}

/// Go `kernelCandidateOwnerSetExcluding`.
pub fn kernel_candidate_owner_set_excluding(src: &BTreeSet<Owner>, excluded: &BTreeSet<Owner>) -> BTreeSet<Owner> {
    src.difference(excluded).cloned().collect()
}

/// Go `filterKernelCandidatesExcludingOwners`.
pub fn filter_kernel_candidates_excluding_owners(items: &[KernelCandidateRule], excluded: &BTreeSet<Owner>) -> Vec<KernelCandidateRule> {
    items.iter().filter(|item| !excluded.contains(&item.owner)).cloned().collect()
}

/// Go `filterEgressNATItemsExcludingOwners`.
pub fn filter_egress_nat_items_excluding_owners(items: &[EgressNAT], excluded: &BTreeSet<Owner>) -> Vec<EgressNAT> {
    items
        .iter()
        .filter(|item| !excluded.contains(&Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id: item.id }))
        .cloned()
        .collect()
}

/// Go `restoreRetainedEgressNATPlans`.
pub fn restore_retained_egress_nat_plans(next_plans: &mut Plans, previous_plans: &Plans, owners: &BTreeSet<Owner>) {
    for owner in owners {
        if owner.kind != WORKER_KIND_EGRESS_NAT {
            continue;
        }
        if let Some(plan) = previous_plans.get(&owner.id) {
            next_plans.insert(owner.id, plan.clone());
        }
    }
}

/// Go `retainedKernelAssignmentsFromCandidateGroups`.
pub fn retained_kernel_assignments_from_candidate_groups(
    groups: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
    assignments: &BTreeMap<i64, String>,
) -> Result<(BTreeMap<String, Vec<Rule>>, Vec<KernelCandidateRule>)> {
    let mut retained_by_engine = BTreeMap::new();
    let mut retained_candidates = Vec::new();
    let mut seen_rule_ids = BTreeSet::new();
    for candidates in groups.values() {
        for candidate in candidates {
            append_retained_kernel_assignment(&mut retained_by_engine, assignments, &mut seen_rule_ids, &candidate.rule)?;
            retained_candidates.push(candidate.clone());
        }
    }
    Ok((retained_by_engine, retained_candidates))
}

/// Go `kernelIncrementalRetryDeferredEgressNATDetailSuffix`.
pub fn kernel_incremental_retry_deferred_egress_nat_detail_suffix(count: i64) -> String {
    if count <= 0 {
        return String::new();
    }
    format!(" deferred_egress_nat_owners={count} stable_recheck=pending")
}

/// Go `kernelRetainedAssignmentSummary`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelRetainedAssignmentSummary {
    pub rule_owners: i64,
    pub range_owners: i64,
    pub egress_nat_owners: i64,
}

/// Go `isAddrTriggeredKernelRefreshReason`.
pub fn is_addr_triggered_kernel_refresh_reason(reason: &str) -> bool {
    normalize_transient_kernel_fallback_reason(reason) == "source_ip_unassigned"
}

/// Go `isAddrTriggeredKernelFallbackPlan`: source-address checks run during
/// both preflight and application. Preflight cannot mark a rule eligible
/// while its selected source is absent, but the later address event must
/// still retry it under the configured engine policy. A pinned kernel plan
/// keeps EffectiveEngine=kernel even on preflight failure, so the recorded
/// failure decides whether recovery is needed.
pub fn is_addr_triggered_kernel_fallback_plan(plan: &RuleDataplanePlan) -> bool {
    plan.preferred_engine != RULE_ENGINE_USERSPACE && is_addr_triggered_kernel_refresh_reason(&plan.fallback_reason)
}

/// Go `isKernelIncrementalRetryCooldownPlan`.
pub fn is_kernel_incremental_retry_cooldown_plan(plan: &RuleDataplanePlan) -> bool {
    is_netlink_triggered_kernel_fallback_plan(plan) || is_addr_triggered_kernel_fallback_plan(plan)
}

/// Go `triggerMatchesAddrRefreshPlan`.
pub fn trigger_matches_addr_refresh_plan(trigger: &KernelNetlinkRecoveryTrigger, plan: &RuleDataplanePlan) -> bool {
    if !trigger.has_source("addr") {
        return false;
    }
    let out_interface = normalize_kernel_transient_fallback_interface(&plan.addr_refresh.out_interface);
    if out_interface.is_empty() {
        return false;
    }
    trigger.matches_out_interface(&out_interface) && trigger.matches_addr_family(&plan.addr_refresh.family)
}

/// Go `triggerMatchesActiveKernelCandidate`.
pub fn trigger_matches_active_kernel_candidate(trigger: &KernelNetlinkRecoveryTrigger, candidate: &KernelCandidateRule) -> bool {
    if !trigger.has_source("link") {
        return false;
    }
    if !kernel_netlink_trigger_has_link_hints(trigger) {
        return true;
    }
    [&candidate.rule.in_interface, &candidate.rule.out_interface].into_iter().any(|iface| {
        let name = normalize_kernel_transient_fallback_interface(iface);
        !name.is_empty() && (trigger.matches_out_interface(&name) || trigger.matches_link_neighbor_interface(&name) || trigger.matches_link_fdb_interface(&name))
    })
}

/// Go `filterLinkTriggeredActiveKernelCandidates`: the active kernel
/// candidates a link event concerns.
pub fn filter_link_triggered_active_kernel_candidates(
    trigger: &KernelNetlinkRecoveryTrigger,
    candidates: &[KernelCandidateRule],
    current_kernel_rules: &BTreeMap<i64, bool>,
    current_kernel_ranges: &BTreeMap<i64, bool>,
    current_kernel_egress_nats: &BTreeMap<i64, bool>,
) -> Vec<KernelCandidateRule> {
    if !trigger.has_source("link") {
        return Vec::new();
    }
    candidates
        .iter()
        .filter(|candidate| trigger_matches_active_kernel_candidate(trigger, candidate))
        .filter(|candidate| {
            let current = match candidate.owner.kind.as_str() {
                WORKER_KIND_RULE => current_kernel_rules,
                WORKER_KIND_RANGE => current_kernel_ranges,
                WORKER_KIND_EGRESS_NAT => current_kernel_egress_nats,
                _ => return false,
            };
            current.get(&candidate.owner.id).copied().unwrap_or(false)
        })
        .cloned()
        .collect()
}

/// Go `preserveUnmatchedNetlinkFallbackPlans`: owners the event did not
/// concern keep their fallback even if the new plan would pick the kernel.
pub fn preserve_unmatched_netlink_fallback_plans(prev_rule_plans: &Plans, prev_range_plans: &Plans, rule_plans: &mut Plans, range_plans: &mut Plans) {
    for (prev_plans, plans) in [(prev_rule_plans, rule_plans), (prev_range_plans, range_plans)] {
        preserve_unmatched_netlink_fallback_egress_plans(prev_plans, plans);
    }
}

/// Go `preserveUnmatchedNetlinkFallbackEgressPlans`.
pub fn preserve_unmatched_netlink_fallback_egress_plans(prev_plans: &Plans, plans: &mut Plans) {
    for (id, prev) in prev_plans {
        let Some(current) = plans.get(id) else { continue };
        if current.effective_engine != RULE_ENGINE_KERNEL || !current.kernel_eligible {
            continue;
        }
        plans.insert(*id, prev.clone());
    }
}

/// Go `collectDynamicEgressNATOwnersForTrigger`: the egress NATs a link
/// event concerns: those bound to a changed child, and those following
/// every child of a matched parent.
pub fn collect_dynamic_egress_nat_owners_for_trigger(
    trigger: &KernelNetlinkRecoveryTrigger,
    items: &[EgressNAT],
    snapshot: &EgressNATInterfaceSnapshot,
) -> BTreeSet<i64> {
    if items.is_empty() || !trigger.has_source("link") {
        return BTreeSet::new();
    }
    let matched_parents = kernel_netlink_trigger_matches_dynamic_egress_nat_parents(trigger, &collect_dynamic_egress_nat_parents_with_snapshot(items, snapshot));
    let named = normalize_kernel_netlink_recovery_trigger(trigger.clone());
    let child_changed = |name: &str| {
        let name = normalize_kernel_transient_fallback_interface(name);
        !name.is_empty() && (named.interface_names.contains(&name) || named.link_neighbor_interfaces.contains(&name))
    };
    let mut out = BTreeSet::new();
    for item in items {
        if !item.enabled {
            continue;
        }
        let item = if snapshot.err.is_none() { normalize_egress_nat_scope(item.clone(), &snapshot.iface_by_name) } else { item.clone() };
        if !go_trim_space(&item.child_interface).is_empty() {
            // A NAT bound to one child follows only that child's link
            // events. Without this, a child that is deleted or leaves its
            // bridge and later returns would stay unavailable until an
            // unrelated reload.
            if child_changed(&item.child_interface) {
                out.insert(item.id);
            }
            continue;
        }
        let parent = normalize_kernel_transient_fallback_interface(&item.parent_interface);
        if !parent.is_empty() && matched_parents.contains(&parent) {
            out.insert(item.id);
        }
    }
    out
}

/// Go `triggerMatchesEgressNATFallbackPlan`.
pub fn trigger_matches_egress_nat_fallback_plan(trigger: &KernelNetlinkRecoveryTrigger, plan: &RuleDataplanePlan) -> bool {
    if !is_netlink_triggered_kernel_fallback_plan(plan) {
        return false;
    }
    let reason_class = plan_reason_class(plan);
    let out_interface = &plan.transient_fallback.out_interface;
    if trigger.has_source("netlink") {
        return true;
    }
    if trigger.has_source("link") && reason_class == "neighbor_missing" {
        return trigger.matches_link_neighbor_interface(out_interface);
    }
    if trigger.has_source("link") && reason_class == "fdb_missing" {
        return trigger.matches_link_fdb_interface(out_interface);
    }
    if (trigger.has_source("neighbor") && reason_class == "neighbor_missing") || (trigger.has_source("fdb") && reason_class == "fdb_missing") {
        return trigger.matches_out_interface(out_interface);
    }
    trigger.sources.is_empty()
}

/// Go `kernelNetlinkOwnerRetryCooldownSourceForPlan`: what kind of event an
/// owner's cooldown waits for.
pub fn kernel_netlink_owner_retry_cooldown_source_for_plan(trigger: &KernelNetlinkRecoveryTrigger, plan: &RuleDataplanePlan) -> String {
    let reason_class = plan_reason_class(plan);
    let source = if trigger.has_source("addr") {
        "addr"
    } else if trigger.has_source("link") {
        "link"
    } else if trigger.has_source("neighbor") && reason_class == "neighbor_missing" {
        "neighbor"
    } else if trigger.has_source("fdb") && reason_class == "fdb_missing" {
        "fdb"
    } else if trigger.has_source("netlink") {
        match reason_class.as_str() {
            "neighbor_missing" => "neighbor",
            "fdb_missing" => "fdb",
            _ => "netlink",
        }
    } else {
        match reason_class.as_str() {
            "neighbor_missing" => "neighbor",
            "fdb_missing" => "fdb",
            _ if !trigger.sources.is_empty() => "mixed",
            _ => "unknown",
        }
    };
    source.to_string()
}

/// Go `summarizeKernelNetlinkOwnerRetryCooldownSourceCounts`: the known
/// sources in a fixed order, then the others sorted.
pub fn summarize_kernel_netlink_owner_retry_cooldown_source_counts(counts: &BTreeMap<String, i64>) -> String {
    const ORDER: [&str; 7] = ["addr", "neighbor", "fdb", "link", "netlink", "mixed", "unknown"];
    let mut parts: Vec<String> = ORDER
        .iter()
        .filter_map(|key| counts.get(*key).filter(|count| **count > 0).map(|count| format!("{key}={count}")))
        .collect();
    parts.extend(counts.iter().filter(|(key, count)| **count > 0 && !ORDER.contains(&key.as_str())).map(|(key, count)| format!("{key}={count}")));
    parts.join(",")
}

/// Go `kernelOwnerDataplanePlan`.
pub fn kernel_owner_dataplane_plan(owner: &Owner, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> RuleDataplanePlan {
    let plans = match owner.kind.as_str() {
        WORKER_KIND_RULE => rule_plans,
        WORKER_KIND_EGRESS_NAT => egress_nat_plans,
        _ => range_plans,
    };
    plans.get(&owner.id).cloned().unwrap_or_default()
}

/// Go `cloneActiveKernelNetlinkOwnerRetryCooldowns`.
pub fn clone_active_kernel_netlink_owner_retry_cooldowns(src: &Cooldowns, now: &GoTime) -> Cooldowns {
    src.iter().filter(|(_, state)| state.until.after(now)).map(|(owner, state)| (owner.clone(), state.clone())).collect()
}

/// Go `cloneKernelNetlinkOwnerRetryFailures`.
pub fn clone_kernel_netlink_owner_retry_failures(src: &BTreeMap<Owner, i64>) -> BTreeMap<Owner, i64> {
    src.iter().filter(|(_, failures)| **failures > 0).map(|(owner, failures)| (owner.clone(), *failures)).collect()
}

/// Whether the owner's plan still waits for a netlink or address event.
fn owner_keeps_retry_state(owner: &Owner, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> bool {
    let plans = match owner.kind.as_str() {
        WORKER_KIND_RULE => rule_plans,
        WORKER_KIND_RANGE => range_plans,
        WORKER_KIND_EGRESS_NAT => egress_nat_plans,
        _ => return false,
    };
    is_kernel_incremental_retry_cooldown_plan(&plans.get(&owner.id).cloned().unwrap_or_default())
}

/// Go `syncKernelNetlinkOwnerRetryCooldowns`: the running cooldowns of
/// owners that still wait for an event.
pub fn sync_kernel_netlink_owner_retry_cooldowns(cooldowns: &Cooldowns, now: &GoTime, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> Cooldowns {
    cooldowns
        .iter()
        .filter(|(owner, state)| state.until.after(now) && owner_keeps_retry_state(owner, rule_plans, range_plans, egress_nat_plans))
        .map(|(owner, state)| (owner.clone(), state.clone()))
        .collect()
}

/// Go `syncKernelNetlinkOwnerRetryFailures`.
pub fn sync_kernel_netlink_owner_retry_failures(failures: &BTreeMap<Owner, i64>, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> BTreeMap<Owner, i64> {
    failures
        .iter()
        .filter(|(owner, count)| **count > 0 && owner_keeps_retry_state(owner, rule_plans, range_plans, egress_nat_plans))
        .map(|(owner, count)| (owner.clone(), *count))
        .collect()
}

/// Go `nextKernelNetlinkOwnerRetryFailureCount`.
pub fn next_kernel_netlink_owner_retry_failure_count(prev: i64) -> i64 {
    if prev < 0 {
        1
    } else {
        prev + 1
    }
}

/// Go `kernelNetlinkOwnerRetryCooldownDuration`: 6 s doubling per failure,
/// at most 30 s.
pub fn kernel_netlink_owner_retry_cooldown_duration(failures: i64) -> GoDuration {
    if failures <= 1 {
        return KERNEL_NETLINK_OWNER_RETRY_COOLDOWN;
    }
    let max = KERNEL_NETLINK_OWNER_RETRY_COOLDOWN_MAX;
    let mut duration = KERNEL_NETLINK_OWNER_RETRY_COOLDOWN;
    for _ in 1..failures {
        if duration >= max {
            return max;
        }
        duration = GoDuration(duration.0 * 2);
        if duration >= max {
            return max;
        }
    }
    duration
}

/// Go `countActiveKernelNetlinkOwnerRetryCooldowns`: rule and range owners
/// in a cooldown.
pub fn count_active_kernel_netlink_owner_retry_cooldowns(cooldowns: &Cooldowns, now: &GoTime) -> (i64, i64) {
    let now = if now.is_zero() { GoTime::now() } else { now.clone() };
    let (mut rule_owners, mut range_owners) = (0, 0);
    for (owner, state) in cooldowns {
        if !state.until.after(&now) {
            continue;
        }
        match owner.kind.as_str() {
            WORKER_KIND_RULE => rule_owners += 1,
            WORKER_KIND_RANGE => range_owners += 1,
            _ => {}
        }
    }
    (rule_owners, range_owners)
}

/// Go `summarizeActiveKernelNetlinkOwnerRetryCooldowns`.
pub fn summarize_active_kernel_netlink_owner_retry_cooldowns(cooldowns: &Cooldowns, now: &GoTime) -> String {
    if cooldowns.is_empty() {
        return String::new();
    }
    let now = if now.is_zero() { GoTime::now() } else { now.clone() };
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for state in cooldowns.values() {
        if !state.until.after(&now) {
            continue;
        }
        let mut source = go_trim_space(&state.source).to_string();
        if source.is_empty() {
            source = "unknown".to_string();
        }
        *counts.entry(source).or_default() += 1;
    }
    summarize_kernel_netlink_owner_retry_cooldown_source_counts(&counts)
}

/// Go `activeKernelNetlinkOwnerRetryCooldownWindow`: (next expiry, when
/// the last one clears); zero when none runs.
pub fn active_kernel_netlink_owner_retry_cooldown_window(cooldowns: &Cooldowns, now: &GoTime) -> (GoTime, GoTime) {
    if cooldowns.is_empty() {
        return (GoTime::default(), GoTime::default());
    }
    let now = if now.is_zero() { GoTime::now() } else { now.clone() };
    let (mut next_expiry, mut clear_at) = (GoTime::default(), GoTime::default());
    for state in cooldowns.values() {
        if !state.until.after(&now) {
            continue;
        }
        if next_expiry.is_zero() || state.until.before(&next_expiry) {
            next_expiry = state.until.clone();
        }
        if clear_at.is_zero() || state.until.after(&clear_at) {
            clear_at = state.until.clone();
        }
    }
    (next_expiry, clear_at)
}

/// Go `groupKernelCandidatesByOwner`.
pub fn group_kernel_candidates_by_owner(candidates: &[KernelCandidateRule]) -> BTreeMap<Owner, Vec<KernelCandidateRule>> {
    let mut grouped: BTreeMap<Owner, Vec<KernelCandidateRule>> = BTreeMap::new();
    for candidate in candidates {
        grouped.entry(candidate.owner.clone()).or_default().push(candidate.clone());
    }
    grouped
}

/// Go `filterKernelCandidatesByOwners`: the owners' candidates whose plans
/// pick the kernel.
pub fn filter_kernel_candidates_by_owners(
    candidates: &[KernelCandidateRule],
    owners: &BTreeSet<Owner>,
    rule_plans: &Plans,
    range_plans: &Plans,
    egress_nat_plans: &Plans,
) -> Vec<KernelCandidateRule> {
    if owners.is_empty() {
        return Vec::new();
    }
    candidates
        .iter()
        .filter(|candidate| owners.contains(&candidate.owner))
        .filter(|candidate| kernel_owner_effective_engine(&candidate.owner, rule_plans, range_plans, egress_nat_plans) == RULE_ENGINE_KERNEL)
        .cloned()
        .collect()
}

/// Go `filterCurrentKernelOwnerIDsExcluding`.
pub fn filter_current_kernel_owner_ids_excluding(current: &BTreeMap<i64, bool>, owners: &BTreeSet<Owner>, kind: &str) -> BTreeMap<i64, bool> {
    current
        .iter()
        .filter(|(id, active)| **active && !owners.contains(&Owner { kind: kind.to_string(), id: **id }))
        .map(|(id, _)| (*id, true))
        .collect()
}

/// Go `hasActiveKernelOwnersMatchingRetryOwners`.
pub fn has_active_kernel_owners_matching_retry_owners(
    owners: &BTreeSet<Owner>,
    current_kernel_rules: &BTreeMap<i64, bool>,
    current_kernel_ranges: &BTreeMap<i64, bool>,
    current_kernel_egress_nats: &BTreeMap<i64, bool>,
) -> bool {
    owners.iter().any(|owner| {
        let current = match owner.kind.as_str() {
            WORKER_KIND_RULE => current_kernel_rules,
            WORKER_KIND_RANGE => current_kernel_ranges,
            WORKER_KIND_EGRESS_NAT => current_kernel_egress_nats,
            _ => return false,
        };
        current.get(&owner.id).copied().unwrap_or(false)
    })
}

/// Go `buildRetainedKernelAssignments`: every active owner the retry does
/// not touch must be retained in place with exactly its desired entries,
/// else the retry needs a full redistribute.
#[allow(clippy::too_many_arguments)]
pub fn build_retained_kernel_assignments(
    rules: &[Rule],
    ranges: &[PortRange],
    egress_nats: &[EgressNAT],
    current_kernel_rules: &BTreeMap<i64, bool>,
    current_kernel_ranges: &BTreeMap<i64, bool>,
    current_kernel_egress_nats: &BTreeMap<i64, bool>,
    rule_plans: &Plans,
    range_plans: &Plans,
    egress_nat_plans: &Plans,
    desired_by_owner: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
    retainer: &dyn KernelHandoffRetentionRuntime,
    assignments: &BTreeMap<i64, String>,
) -> Result<(BTreeMap<String, Vec<Rule>>, Vec<KernelCandidateRule>, KernelRetainedAssignmentSummary)> {
    let mut retained_by_engine: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
    let mut retained_candidates: Vec<KernelCandidateRule> = Vec::new();
    let mut seen_rule_ids: BTreeSet<i64> = BTreeSet::new();
    let mut summary = KernelRetainedAssignmentSummary::default();

    let rules_by_id: BTreeMap<i64, &Rule> = rules.iter().map(|rule| (rule.id, rule)).collect();
    let ranges_by_id: BTreeMap<i64, &PortRange> = ranges.iter().map(|pr| (pr.id, pr)).collect();
    let egress_nat_by_id: BTreeMap<i64, &EgressNAT> = egress_nats.iter().map(|item| (item.id, item)).collect();
    let full = |what: &str| anyhow!("incremental kernel retry requires full redistribute: {what}");
    let plan_engine = |plans: &Plans, id: i64| plans.get(&id).map(|plan| plan.effective_engine.clone()).unwrap_or_default();

    let mut retain = |owner: Owner, retained: Vec<Rule>, ok: bool, label: &str| -> Result<()> {
        let desired = desired_by_owner.get(&owner).map(Vec::as_slice).unwrap_or_default();
        if !ok || !retained_kernel_candidates_match_desired(&retained, desired, &owner) {
            return Err(full(&format!("active {label} owner {} cannot be retained in place", owner.id)));
        }
        for item in retained {
            append_retained_kernel_assignment(&mut retained_by_engine, assignments, &mut seen_rule_ids, &item)?;
            retained_candidates.push(KernelCandidateRule { owner: owner.clone(), rule: item });
        }
        Ok(())
    };

    for &id in current_kernel_rules.keys() {
        let Some(rule) = rules_by_id.get(&id) else {
            return Err(full(&format!("active rule owner {id} is no longer present")));
        };
        if plan_engine(rule_plans, id) != RULE_ENGINE_KERNEL {
            return Err(full(&format!("active rule owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_rule_candidates(rule);
        retain(Owner { kind: WORKER_KIND_RULE.to_string(), id }, retained, ok, "rule")?;
        summary.rule_owners += 1;
    }
    for &id in current_kernel_ranges.keys() {
        let Some(pr) = ranges_by_id.get(&id) else {
            return Err(full(&format!("active range owner {id} is no longer present")));
        };
        if plan_engine(range_plans, id) != RULE_ENGINE_KERNEL {
            return Err(full(&format!("active range owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_range_candidates(pr);
        retain(Owner { kind: WORKER_KIND_RANGE.to_string(), id }, retained, ok, "range")?;
        summary.range_owners += 1;
    }
    for &id in current_kernel_egress_nats.keys() {
        let Some(item) = egress_nat_by_id.get(&id) else {
            return Err(full(&format!("active egress nat owner {id} is no longer present")));
        };
        if plan_engine(egress_nat_plans, id) != RULE_ENGINE_KERNEL {
            return Err(full(&format!("active egress nat owner {id} changed target engine")));
        }
        let (retained, ok) = retainer.retained_kernel_egress_nat_candidates(item);
        retain(Owner { kind: WORKER_KIND_EGRESS_NAT.to_string(), id }, retained, ok, "egress nat")?;
        summary.egress_nat_owners += 1;
    }
    Ok((retained_by_engine, retained_candidates, summary))
}

/// Go `appendRetainedKernelAssignment`.
pub fn append_retained_kernel_assignment(
    retained_by_engine: &mut BTreeMap<String, Vec<Rule>>,
    assignments: &BTreeMap<i64, String>,
    seen_rule_ids: &mut BTreeSet<i64>,
    rule: &Rule,
) -> Result<()> {
    if seen_rule_ids.contains(&rule.id) {
        return Err(anyhow!("incremental kernel retry requires full redistribute: duplicate retained kernel rule id {}", rule.id));
    }
    let Some(engine) = assignments.get(&rule.id).filter(|engine| !engine.is_empty()) else {
        return Err(anyhow!("incremental kernel retry requires full redistribute: retained kernel rule {} lost its engine assignment", rule.id));
    };
    seen_rule_ids.insert(rule.id);
    retained_by_engine.entry(engine.clone()).or_default().push(rule.clone());
    Ok(())
}

/// Go `retainedKernelCandidatesMatchDesired`: the retained entries are the
/// desired ones of the owner, one to one, IDs aside.
pub fn retained_kernel_candidates_match_desired(retained: &[Rule], desired: &[KernelCandidateRule], owner: &Owner) -> bool {
    if retained.is_empty() || retained.len() != desired.len() {
        return false;
    }
    if desired.iter().any(|candidate| candidate.owner != *owner) {
        return false;
    }
    let mut matched_desired = vec![false; desired.len()];
    for item in retained {
        if kernel_rule_log_kind(item) != owner.kind {
            return false;
        }
        let found = desired.iter().enumerate().position(|(idx, want)| {
            !matched_desired[idx] && kernel_rule_stable_owner_matches(item, &want.rule) && same_retained_kernel_rule_dataplane_ignoring_id(item, &want.rule)
        });
        match found {
            Some(idx) => matched_desired[idx] = true,
            None => return false,
        }
    }
    true
}

/// Go `sameRetainedKernelRuleDataplaneIgnoringID`.
pub fn same_retained_kernel_rule_dataplane_ignoring_id(a: &Rule, b: &Rule) -> bool {
    a.in_interface == b.in_interface
        && a.in_ip == b.in_ip
        && a.in_port == b.in_port
        && a.out_interface == b.out_interface
        && a.out_ip == b.out_ip
        && a.out_source_ip == b.out_source_ip
        && a.out_port == b.out_port
        && a.protocol == b.protocol
        && a.transparent == b.transparent
        && a.kernel_mode == b.kernel_mode
        && a.kernel_nat_type == b.kernel_nat_type
        && a.kernel_redirect_mode == b.kernel_redirect_mode
        && kernel_rule_log_kind(a) == kernel_rule_log_kind(b)
}

/// Go `reconcileIncrementalKernelRetry`: the retry candidates, with the
/// retained assignments kept where they are.
pub fn reconcile_incremental_kernel_retry(
    runtime: &dyn KernelRuleRuntime,
    retained_by_engine: &BTreeMap<String, Vec<Rule>>,
    retry_candidates: &[KernelCandidateRule],
    plugin_catalog: Option<&PluginCatalog>,
) -> Result<KernelRuleApplyResults> {
    let retry_rules = kernel_candidate_rules(retry_candidates);
    if total_retained_kernel_assignments(retained_by_engine) == 0 {
        if let (Some(catalog), Some(with_catalog)) = (plugin_catalog, runtime.as_with_plugin_catalog()) {
            return with_catalog.reconcile_with_plugin_catalog(&retry_rules, catalog);
        }
        return runtime.reconcile(&retry_rules);
    }
    if let (Some(catalog), Some(retained_with_catalog)) = (plugin_catalog, runtime.as_retained_assignment_with_plugin_catalog()) {
        return retained_with_catalog.reconcile_retaining_assignments_with_plugin_catalog(retained_by_engine, &retry_rules, catalog);
    }
    let Some(retained_runtime) = runtime.as_retained_assignment() else {
        return Err(anyhow!("incremental kernel retry cannot retain current kernel assignments on this runtime"));
    };
    retained_runtime.reconcile_retaining_assignments(retained_by_engine, &retry_rules)
}

/// Go `totalRetainedKernelAssignments`.
pub fn total_retained_kernel_assignments(retained_by_engine: &BTreeMap<String, Vec<Rule>>) -> usize {
    retained_by_engine.values().map(Vec::len).sum()
}

/// Go `countKernelCandidateOwnersByKind`: distinct (rule, range, egress
/// NAT) owners.
pub fn count_kernel_candidate_owners_by_kind(candidates: &[KernelCandidateRule]) -> (i64, i64, i64) {
    let (mut rules, mut ranges, mut egress_nats) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for candidate in candidates {
        match candidate.owner.kind.as_str() {
            WORKER_KIND_RULE => rules.insert(candidate.owner.id),
            WORKER_KIND_EGRESS_NAT => egress_nats.insert(candidate.owner.id),
            WORKER_KIND_RANGE => ranges.insert(candidate.owner.id),
            _ => false,
        };
    }
    (rules.len() as i64, ranges.len() as i64, egress_nats.len() as i64)
}

/// Items of other groups' files this module uses. Plain functions Go keeps
/// in procmgr.go and egress_nat.go that are a few lines are faithful copies;
/// the rest are `todo!()` stubs.
#[allow(unused_variables, clippy::too_many_arguments)]
pub mod pending {
    use std::collections::{BTreeMap, BTreeSet};

    use anyhow::Result;
    use veer_store::{Db, PluginRecord};

    use super::{Owner, Plans};
    use crate::dataplane::{KernelTransientFallbackMetadata, RuleDataplanePlanner};
    use crate::host_network::InterfaceInfo;
    use crate::kernel_rule_id::pending::KernelCandidateRule;
    use crate::kernel_runtime::KernelRuleApplyResults;
    use crate::kernel_runtime_pressure::KernelRuntimePressureSnapshot;
    use crate::model::{Config, EgressNAT, ManagedNetwork, PluginCatalog, PortRange, Rule, Site};
    use crate::network_inventory_stability::EgressNATInterfaceSnapshot;
    use crate::procmgr::{ProcessManager, WORKER_KIND_RULE};

    /// RIIR-NEEDS(3b-7): egress_nat.go `workerKindEgressNAT` (faithful).
    pub const WORKER_KIND_EGRESS_NAT: &str = "egress_nat";

    /// RIIR-NEEDS(3d-1): procmgr.go `kernelOwnerEffectiveEngine` (faithful).
    pub fn kernel_owner_effective_engine(owner: &Owner, rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> String {
        let plans = if owner.kind == WORKER_KIND_RULE {
            rule_plans
        } else if owner.kind == WORKER_KIND_EGRESS_NAT {
            egress_nat_plans
        } else {
            range_plans
        };
        plans.get(&owner.id).map(|plan| plan.effective_engine.clone()).unwrap_or_default()
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `mergeKernelEngineName` (faithful).
    pub fn merge_kernel_engine_name(current: &str, next: &str) -> String {
        let (current, next) = (crate::config::go_trim_space(current), crate::config::go_trim_space(next));
        if current.is_empty() {
            return next.to_string();
        }
        if next.is_empty() || current == next {
            return current.to_string();
        }
        "mixed".to_string()
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `kernelCandidateRules` (faithful).
    pub fn kernel_candidate_rules(candidates: &[KernelCandidateRule]) -> Vec<Rule> {
        candidates.iter().map(|candidate| candidate.rule.clone()).collect()
    }

    /// RIIR-NEEDS(3b-7): procmgr_managed_network_reload.go
    /// `mergeKernelCandidateGroups` (faithful).
    pub fn merge_kernel_candidate_groups(
        base: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
        extra: &BTreeMap<Owner, Vec<KernelCandidateRule>>,
    ) -> BTreeMap<Owner, Vec<KernelCandidateRule>> {
        let mut merged = base.clone();
        merged.extend(extra.iter().map(|(owner, candidates)| (owner.clone(), candidates.clone())));
        merged
    }

    /// RIIR-NEEDS(3c-10): plugin_forward_rule_plan.go `maxRuleID` (faithful).
    pub fn max_rule_id(rules: &[Rule]) -> i64 {
        rules.iter().map(|rule| rule.id).fold(0, i64::max)
    }

    /// The egress NAT predicate of egress_nat.go (3b-7).
    #[cfg(target_os = "linux")]
    pub use crate::kernel_runtime_handoff_linux::pending::active_owner_rules_match_egress_nat;

    /// RIIR-NEEDS(3b-7): egress_nat.go `activeOwnerRulesMatchEgressNAT`.
    #[cfg(not(target_os = "linux"))]
    pub fn active_owner_rules_match_egress_nat(items: &[Rule], item: &EgressNAT) -> bool {
        todo!("RIIR-NEEDS(3b-7): active_owner_rules_match_egress_nat")
    }

    /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `pluginCatalogConfigForProcess`.
    pub fn plugin_catalog_config_for_process(pm: &ProcessManager, fallback: Option<&Config>) -> Option<Config> {
        todo!("RIIR-NEEDS(3c-3): plugin_catalog_config_for_process")
    }

    impl ProcessManager {
        /// RIIR-NEEDS(3c-10): plugin_dataplane.go `pluginCatalogWithControlSurface`.
        pub fn plugin_catalog_with_control_surface(&self, cfg: Option<&Config>) -> PluginCatalog {
            todo!("RIIR-NEEDS(3c-10): plugin_catalog_with_control_surface")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `updateTransparentRouting`.
        pub fn update_transparent_routing(&self, enabled_rules: &[Rule], enabled_ranges: &[PortRange]) {
            todo!("RIIR-NEEDS(3d-1): update_transparent_routing")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `applyRuleAssignments`.
        pub fn apply_rule_assignments(&self, assignments: Vec<Vec<Rule>>) {
            todo!("RIIR-NEEDS(3d-1): apply_rule_assignments")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `applyRangeAssignments`.
        pub fn apply_range_assignments(&self, assignments: Vec<Vec<PortRange>>) {
            todo!("RIIR-NEEDS(3d-1): apply_range_assignments")
        }

        /// RIIR-NEEDS(3d-1): procmgr.go `refreshKernelStatsCache`.
        pub fn refresh_kernel_stats_cache(&self) {
            todo!("RIIR-NEEDS(3d-1): refresh_kernel_stats_cache")
        }
    }

    /// RIIR-NEEDS(3c-10): plugin_forward_rule_plan.go `loadPluginForwardRulesWithCatalog`
    /// (rules, warnings).
    pub fn load_plugin_forward_rules_with_catalog(
        db: &Db,
        cfg: Option<&Config>,
        catalog: &PluginCatalog,
        existing_rules: &[Rule],
        existing_sites: &[Site],
        existing_ranges: &[PortRange],
        next_id: &mut i64,
    ) -> Result<(Vec<Rule>, Vec<String>)> {
        todo!("RIIR-NEEDS(3c-10): load_plugin_forward_rules_with_catalog")
    }

    /// RIIR-NEEDS(3c-10): plugin_egress_nat_plan.go `loadActivePluginEgressNATPlanRecordsWithCatalog`.
    pub fn load_active_plugin_egress_nat_plan_records_with_catalog(db: &Db, cfg: Option<&Config>, catalog: &PluginCatalog) -> Result<Vec<PluginRecord>> {
        todo!("RIIR-NEEDS(3c-10): load_active_plugin_egress_nat_plan_records_with_catalog")
    }

    /// RIIR-NEEDS(3c-10): plugin_egress_nat_plan.go `compilePluginEgressNATPlansWithWarnings`.
    pub fn compile_plugin_egress_nat_plans_with_warnings(
        records: &[PluginRecord],
        existing: &[EgressNAT],
        snapshot: &EgressNATInterfaceSnapshot,
    ) -> (Vec<EgressNAT>, Vec<String>) {
        todo!("RIIR-NEEDS(3c-10): compile_plugin_egress_nat_plans_with_warnings")
    }

    /// RIIR-NEEDS(3b-7): managed_network_runtime.go
    /// `managedNetworkRuntimeCompilation` (only the field this module reads).
    #[derive(Debug, Clone, Default)]
    pub struct ManagedNetworkRuntimeCompilation {
        pub egress_nats: Vec<EgressNAT>,
    }

    /// RIIR-NEEDS(3b-7): managed_network_runtime.go `compileManagedNetworkRuntime`.
    pub fn compile_managed_network_runtime(
        managed_networks: &[ManagedNetwork],
        explicit_ipv6: &[crate::model::IPv6Assignment],
        explicit_egress_nats: &[EgressNAT],
        infos: &[InterfaceInfo],
    ) -> ManagedNetworkRuntimeCompilation {
        todo!("RIIR-NEEDS(3b-7): compile_managed_network_runtime")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `loadEgressNATInterfaceSnapshot`.
    pub fn load_egress_nat_interface_snapshot() -> EgressNATInterfaceSnapshot {
        todo!("RIIR-NEEDS(3b-7): load_egress_nat_interface_snapshot")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `normalizeEgressNATItemsWithSnapshot`.
    pub fn normalize_egress_nat_items_with_snapshot(items: Vec<EgressNAT>, snapshot: &EgressNATInterfaceSnapshot) -> Vec<EgressNAT> {
        todo!("RIIR-NEEDS(3b-7): normalize_egress_nat_items_with_snapshot")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `compileEgressNATSubsets`.
    pub fn compile_egress_nat_subsets(items: Vec<EgressNAT>, snapshot: &EgressNATInterfaceSnapshot) -> Vec<EgressNAT> {
        todo!("RIIR-NEEDS(3b-7): compile_egress_nat_subsets")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `collectDynamicEgressNATParentsWithSnapshot`.
    pub fn collect_dynamic_egress_nat_parents_with_snapshot(items: &[EgressNAT], snapshot: &EgressNATInterfaceSnapshot) -> BTreeSet<String> {
        todo!("RIIR-NEEDS(3b-7): collect_dynamic_egress_nat_parents_with_snapshot")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `buildEgressNATKernelCandidatesWithSnapshot`.
    pub fn build_egress_nat_kernel_candidates_with_snapshot(
        items: &[EgressNAT],
        planner: &RuleDataplanePlanner,
        configured_kernel_rules_map_limit: i64,
        reserved_kernel_entries: i64,
        next_synthetic_id: &mut i64,
        snapshot: &EgressNATInterfaceSnapshot,
    ) -> (Vec<KernelCandidateRule>, Plans) {
        todo!("RIIR-NEEDS(3b-7): build_egress_nat_kernel_candidates_with_snapshot")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `resolveEgressNATTargetInterfaces`.
    pub fn resolve_egress_nat_target_interfaces(item: &EgressNAT, infos: &[InterfaceInfo]) -> Result<Vec<InterfaceInfo>> {
        todo!("RIIR-NEEDS(3b-7): resolve_egress_nat_target_interfaces")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `expandEgressNATProtocols`.
    pub fn expand_egress_nat_protocols(protocol: &str) -> Vec<String> {
        todo!("RIIR-NEEDS(3b-7): expand_egress_nat_protocols")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `egressNATTargetProtocolEnabled`.
    pub fn egress_nat_target_protocol_enabled(item: &EgressNAT, target: &str, protocol: &str) -> bool {
        todo!("RIIR-NEEDS(3b-7): egress_nat_target_protocol_enabled")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `buildEgressNATSyntheticRule`.
    pub fn build_egress_nat_synthetic_rule(item: &EgressNAT, target: &str, id: i64, protocol: &str) -> Rule {
        todo!("RIIR-NEEDS(3b-7): build_egress_nat_synthetic_rule")
    }

    /// RIIR-NEEDS(3b-7): egress_nat.go `normalizeEgressNATScope`.
    pub fn normalize_egress_nat_scope(item: EgressNAT, iface_by_name: &BTreeMap<String, InterfaceInfo>) -> EgressNAT {
        todo!("RIIR-NEEDS(3b-7): normalize_egress_nat_scope")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `annotateKernelCandidateRule`.
    pub fn annotate_kernel_candidate_rule(rule: &mut Rule, owner: &Owner) {
        todo!("RIIR-NEEDS(3d-1): annotate_kernel_candidate_rule")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `buildKernelCandidateRulesWithReservedEntries`.
    pub fn build_kernel_candidate_rules_with_reserved_entries(
        rules: &[Rule],
        ranges: &[PortRange],
        planner: &RuleDataplanePlanner,
        configured_kernel_rules_map_limit: i64,
        initial_reserved_kernel_entries: i64,
    ) -> (Vec<KernelCandidateRule>, Plans, Plans) {
        todo!("RIIR-NEEDS(3d-1): build_kernel_candidate_rules_with_reserved_entries")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `applyKernelOwnerConstraints`.
    pub fn apply_kernel_owner_constraints(candidates: &[KernelCandidateRule], rule_plans: &mut Plans, range_plans: &mut Plans) {
        todo!("RIIR-NEEDS(3d-1): apply_kernel_owner_constraints")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `applyKernelPressurePolicy`.
    pub fn apply_kernel_pressure_policy(
        snapshot: &KernelRuntimePressureSnapshot,
        candidates: &[KernelCandidateRule],
        previous_kernel_rules: &BTreeMap<i64, bool>,
        previous_kernel_ranges: &BTreeMap<i64, bool>,
        rule_plans: &mut Plans,
        range_plans: &mut Plans,
    ) {
        todo!("RIIR-NEEDS(3d-1): apply_kernel_pressure_policy")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `countActiveKernelCandidates`.
    pub fn count_active_kernel_candidates(candidates: &[KernelCandidateRule], rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: Option<&Plans>) -> i64 {
        todo!("RIIR-NEEDS(3d-1): count_active_kernel_candidates")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `filterActiveKernelCandidates`.
    pub fn filter_active_kernel_candidates(candidates: &[KernelCandidateRule], rule_plans: &Plans, range_plans: &Plans, egress_nat_plans: &Plans) -> Vec<KernelCandidateRule> {
        todo!("RIIR-NEEDS(3d-1): filter_active_kernel_candidates")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `collectKernelOwnerFailures`.
    pub fn collect_kernel_owner_failures(candidates: &[KernelCandidateRule], results: &KernelRuleApplyResults, err: Option<&anyhow::Error>) -> BTreeMap<Owner, String> {
        todo!("RIIR-NEEDS(3d-1): collect_kernel_owner_failures")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `collectKernelOwnerFallbackMetadata`.
    pub fn collect_kernel_owner_fallback_metadata(
        candidates: &[KernelCandidateRule],
        reasons: &BTreeMap<Owner, String>,
    ) -> BTreeMap<Owner, KernelTransientFallbackMetadata> {
        todo!("RIIR-NEEDS(3d-1): collect_kernel_owner_fallback_metadata")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `applyKernelOwnerFallbackWithMetadata`.
    pub fn apply_kernel_owner_fallback_with_metadata(
        owner: &Owner,
        reason: &str,
        metadata: KernelTransientFallbackMetadata,
        rule_plans: &mut Plans,
        range_plans: &mut Plans,
        egress_nat_plans: &mut Plans,
    ) {
        todo!("RIIR-NEEDS(3d-1): apply_kernel_owner_fallback_with_metadata")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `buildUserspaceAssignments` (enabled
    /// rules, enabled ranges, rule and range assignments by worker).
    pub fn build_userspace_assignments(
        rules: &[Rule],
        ranges: &[PortRange],
        rule_plans: &Plans,
        range_plans: &Plans,
        total_workers: i64,
    ) -> (Vec<Rule>, Vec<PortRange>, Vec<Vec<Rule>>, Vec<Vec<PortRange>>) {
        todo!("RIIR-NEEDS(3d-1): build_userspace_assignments")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `ruleAssignmentSlicesEqual`.
    pub fn rule_assignment_slices_equal(a: &[Vec<Rule>], b: &[Vec<Rule>]) -> bool {
        todo!("RIIR-NEEDS(3d-1): rule_assignment_slices_equal")
    }

    /// RIIR-NEEDS(3d-1): procmgr.go `rangeAssignmentSlicesEqual`.
    pub fn range_assignment_slices_equal(a: &[Vec<PortRange>], b: &[Vec<PortRange>]) -> bool {
        todo!("RIIR-NEEDS(3d-1): range_assignment_slices_equal")
    }

    /// RIIR-NEEDS(3b-8): userspace_listen_scope.go `userspaceListenScope`.
    #[derive(Debug, Default)]
    pub struct UserspaceListenScope {}

    /// RIIR-NEEDS(3b-8): userspace_listen_scope.go `newUserspaceListenScope`.
    pub fn new_userspace_listen_scope(rules: &[Rule], ranges: &[PortRange], sites: &[Site]) -> UserspaceListenScope {
        todo!("RIIR-NEEDS(3b-8): new_userspace_listen_scope")
    }

    /// RIIR-NEEDS(3b-8): userspace_listen_scope.go `releaseUserspaceListenInterfaces`.
    pub fn release_userspace_listen_interfaces(rule_assignments: &mut [Vec<Rule>], range_assignments: &mut [Vec<PortRange>], scope: &UserspaceListenScope) {
        todo!("RIIR-NEEDS(3b-8): release_userspace_listen_interfaces")
    }
}

#[cfg(test)]
mod tests;
