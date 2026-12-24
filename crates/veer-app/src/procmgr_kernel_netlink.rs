//! Port of internal/app/procmgr_kernel_netlink.go: the recovery trigger a
//! netlink event becomes (which interfaces, neighbours, FDB entries,
//! address families and backends changed), how it matches the plans of
//! rules that fell back to user space, the debounce, the queue the
//! recovery loop drains and the incremental retry's bookkeeping.
//!
//! Go's `map[...]struct{}` hint sets are `BTreeSet`s. The trigger is
//! [`KernelNetlinkRecoveryTrigger`] (in `PmState.kernel_netlink`); the queue
//! fields live in [`crate::procmgr::KernelNetlinkState`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::sync::Notify;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::dataplane_policy::EgressTargetRefresh;
use crate::dataplane::{
    normalize_kernel_transient_fallback_backend_ip, normalize_kernel_transient_fallback_backend_mac, normalize_kernel_transient_fallback_interface,
    normalize_transient_kernel_fallback_reason, RuleDataplanePlan, RULE_ENGINE_KERNEL,
};
use crate::ip_family::{IP_FAMILY_IPV4, IP_FAMILY_IPV6};
use crate::procmgr::{Latch, PmState, ProcessManager, KERNEL_NETLINK_RETRY_DEBOUNCE};
use crate::procmgr_kernel_retry_partial::{is_addr_triggered_kernel_fallback_plan, trigger_matches_addr_refresh_plan, KernelIncrementalRetryResult};

#[cfg(target_os = "linux")]
pub use crate::procmgr_kernel_netlink_linux::normalize_kernel_netlink_recovery_trigger;
#[cfg(not(target_os = "linux"))]
pub use crate::kernel_runtime::normalize_kernel_netlink_recovery_trigger;

/// Go `kernelNetlinkRecoveryTrigger`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNetlinkRecoveryTrigger {
    pub interface_names: BTreeSet<String>,
    pub link_indexes: BTreeSet<i64>,
    pub link_neighbor_interfaces: BTreeSet<String>,
    pub link_neighbor_indexes: BTreeSet<i64>,
    pub link_fdb_interfaces: BTreeSet<String>,
    pub link_fdb_indexes: BTreeSet<i64>,
    pub addr_families: BTreeSet<String>,
    pub backend_ips: BTreeSet<String>,
    pub backend_macs: BTreeSet<String>,
    pub sources: BTreeSet<String>,
}

/// Go `kernelNetlinkLinkSnapshot`: what of a link matters to the kernel
/// dataplane recovery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelNetlinkLinkSnapshot {
    pub name: String,
    pub link_type: String,
    pub master_index: i64,
    pub admin_up: bool,
    pub lower_up: bool,
    pub oper_state: String,
}

/// Go `newKernelNetlinkRecoveryTrigger`.
pub fn new_kernel_netlink_recovery_trigger(source: &str) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = KernelNetlinkRecoveryTrigger::default();
    trigger.add_source(source);
    trigger
}

fn insert_name(set: &mut BTreeSet<String>, name: &str) {
    let name = normalize_kernel_transient_fallback_interface(name);
    if !name.is_empty() {
        set.insert(name);
    }
}

fn insert_index(set: &mut BTreeSet<i64>, index: i64) {
    if index > 0 {
        set.insert(index);
    }
}

impl KernelNetlinkRecoveryTrigger {
    /// Go `addSource`.
    pub fn add_source(&mut self, source: &str) {
        let source = go_trim_space(source);
        if !source.is_empty() {
            self.sources.insert(source.to_string());
        }
    }

    /// Go `addInterfaceName`.
    pub fn add_interface_name(&mut self, name: &str) {
        insert_name(&mut self.interface_names, name);
    }

    /// Go `addLinkIndex`.
    pub fn add_link_index(&mut self, index: i64) {
        insert_index(&mut self.link_indexes, index);
    }

    /// Go `addLinkNeighborInterface`.
    pub fn add_link_neighbor_interface(&mut self, name: &str) {
        insert_name(&mut self.link_neighbor_interfaces, name);
    }

    /// Go `addLinkNeighborIndex`.
    pub fn add_link_neighbor_index(&mut self, index: i64) {
        insert_index(&mut self.link_neighbor_indexes, index);
    }

    /// Go `addLinkFDBInterface`.
    pub fn add_link_fdb_interface(&mut self, name: &str) {
        insert_name(&mut self.link_fdb_interfaces, name);
    }

    /// Go `addLinkFDBIndex`.
    pub fn add_link_fdb_index(&mut self, index: i64) {
        insert_index(&mut self.link_fdb_indexes, index);
    }

    /// Go `addAddrFamily`.
    pub fn add_addr_family(&mut self, family: &str) {
        let family = go_trim_space(family).to_lowercase();
        if family == IP_FAMILY_IPV4 || family == IP_FAMILY_IPV6 {
            self.addr_families.insert(family);
        }
    }

    /// Go `addBackendIP`.
    pub fn add_backend_ip(&mut self, value: &str) {
        let ip = normalize_kernel_transient_fallback_backend_ip(value);
        if !ip.is_empty() {
            self.backend_ips.insert(ip);
        }
    }

    /// Go `addBackendMAC`.
    pub fn add_backend_mac(&mut self, value: &str) {
        let mac = normalize_kernel_transient_fallback_backend_mac(value);
        if !mac.is_empty() {
            self.backend_macs.insert(mac);
        }
    }

    /// Go `merge`: every hint of `other`, normalized again.
    pub fn merge(&mut self, other: &KernelNetlinkRecoveryTrigger) {
        for name in &other.interface_names {
            self.add_interface_name(name);
        }
        for &index in &other.link_indexes {
            self.add_link_index(index);
        }
        for name in &other.link_neighbor_interfaces {
            self.add_link_neighbor_interface(name);
        }
        for &index in &other.link_neighbor_indexes {
            self.add_link_neighbor_index(index);
        }
        for name in &other.link_fdb_interfaces {
            self.add_link_fdb_interface(name);
        }
        for &index in &other.link_fdb_indexes {
            self.add_link_fdb_index(index);
        }
        for family in &other.addr_families {
            self.add_addr_family(family);
        }
        for ip in &other.backend_ips {
            self.add_backend_ip(ip);
        }
        for mac in &other.backend_macs {
            self.add_backend_mac(mac);
        }
        for source in &other.sources {
            self.add_source(source);
        }
    }

    /// Go `clone`: a copy built by merging, so its hints are normalized.
    pub fn normalized_clone(&self) -> KernelNetlinkRecoveryTrigger {
        let mut out = KernelNetlinkRecoveryTrigger::default();
        out.merge(self);
        out
    }

    /// Go `hasSource`.
    pub fn has_source(&self, source: &str) -> bool {
        !self.sources.is_empty() && self.sources.contains(go_trim_space(source))
    }

    /// Go `hasInterfaceHints`.
    pub fn has_interface_hints(&self) -> bool {
        !self.interface_names.is_empty() || !self.link_indexes.is_empty()
    }

    /// Go `matchesOutInterface`.
    pub fn matches_out_interface(&self, name: &str) -> bool {
        if !self.has_interface_hints() {
            return true;
        }
        let name = normalize_kernel_transient_fallback_interface(name);
        if name.is_empty() {
            return true;
        }
        self.interface_names.contains(&name)
    }

    /// Go `hasLinkNeighborHints`.
    pub fn has_link_neighbor_hints(&self) -> bool {
        !self.link_neighbor_interfaces.is_empty() || !self.link_neighbor_indexes.is_empty()
    }

    /// Go `matchesLinkNeighborInterface`.
    pub fn matches_link_neighbor_interface(&self, name: &str) -> bool {
        if !self.has_link_neighbor_hints() {
            return self.matches_out_interface(name);
        }
        let name = normalize_kernel_transient_fallback_interface(name);
        if name.is_empty() {
            return true;
        }
        self.link_neighbor_interfaces.contains(&name)
    }

    /// Go `hasLinkFDBHints`.
    pub fn has_link_fdb_hints(&self) -> bool {
        !self.link_fdb_interfaces.is_empty() || !self.link_fdb_indexes.is_empty()
    }

    /// Go `matchesLinkFDBInterface`.
    pub fn matches_link_fdb_interface(&self, name: &str) -> bool {
        if !self.has_link_fdb_hints() {
            return self.matches_out_interface(name);
        }
        let name = normalize_kernel_transient_fallback_interface(name);
        if name.is_empty() {
            return true;
        }
        self.link_fdb_interfaces.contains(&name)
    }

    /// Go `matchesBackendIP`.
    pub fn matches_backend_ip(&self, ip: &str) -> bool {
        if self.backend_ips.is_empty() {
            return true;
        }
        let ip = normalize_kernel_transient_fallback_backend_ip(ip);
        if ip.is_empty() {
            return true;
        }
        self.backend_ips.contains(&ip)
    }

    /// Go `matchesBackendMAC`: an unknown MAC does not match MAC hints.
    pub fn matches_backend_mac(&self, mac: &str) -> bool {
        if self.backend_macs.is_empty() {
            return true;
        }
        let mac = normalize_kernel_transient_fallback_backend_mac(mac);
        if mac.is_empty() {
            return false;
        }
        self.backend_macs.contains(&mac)
    }

    /// Go `matchesAddrFamily`.
    pub fn matches_addr_family(&self, family: &str) -> bool {
        if self.addr_families.is_empty() {
            return true;
        }
        let family = go_trim_space(family).to_lowercase();
        if family.is_empty() {
            return true;
        }
        self.addr_families.contains(&family)
    }

    /// Go `matchesPlan`: whether the event can end the plan's transient
    /// (neighbour or FDB) fallback.
    pub fn matches_plan(&self, plan: &RuleDataplanePlan) -> bool {
        if !is_netlink_triggered_kernel_fallback_plan(plan) {
            return false;
        }
        let reason_class = plan_reason_class(plan);
        let fallback = &plan.transient_fallback;
        if self.has_source("netlink") {
            return true;
        }
        if self.has_source("link") && reason_class == "neighbor_missing" {
            return self.matches_link_neighbor_interface(&fallback.out_interface);
        }
        if self.has_source("link") && reason_class == "fdb_missing" {
            return self.matches_link_fdb_interface(&fallback.out_interface);
        }
        if self.has_source("neighbor") && reason_class == "neighbor_missing" {
            return self.matches_out_interface(&fallback.out_interface) && self.matches_backend_ip(&fallback.backend_ip);
        }
        if self.has_source("fdb") && reason_class == "fdb_missing" {
            return self.matches_out_interface(&fallback.out_interface) && self.matches_backend_mac(&fallback.backend_mac);
        }
        self.sources.is_empty()
    }
}

/// The plan's transient reason class: the recorded one, else derived from
/// the fallback reason.
pub fn plan_reason_class(plan: &RuleDataplanePlan) -> String {
    let reason_class = go_trim_space(&plan.transient_fallback.reason_class);
    if reason_class.is_empty() {
        return normalize_transient_kernel_fallback_reason(&plan.fallback_reason);
    }
    reason_class.to_string()
}

/// Go `isNetlinkTriggeredKernelFallbackPlan`.
pub fn is_netlink_triggered_kernel_fallback_plan(plan: &RuleDataplanePlan) -> bool {
    plan.kernel_eligible && plan.effective_engine != RULE_ENGINE_KERNEL && is_netlink_triggered_kernel_fallback_reason(&plan.fallback_reason)
}

/// Go `kernelNetlinkLinkSnapshotChanged`.
pub fn kernel_netlink_link_snapshot_changed(prev: &KernelNetlinkLinkSnapshot, next: &KernelNetlinkLinkSnapshot) -> bool {
    prev != next
}

/// Go `applyKernelNetlinkLinkStateUpdate`: records the link's state; true
/// when the event matters (a new, deleted or changed link, or one without
/// an index).
pub fn apply_kernel_netlink_link_state_update(
    states: &mut BTreeMap<i64, KernelNetlinkLinkSnapshot>,
    index: i64,
    snapshot: KernelNetlinkLinkSnapshot,
    deleted: bool,
) -> bool {
    if index <= 0 {
        return true;
    }
    if deleted {
        states.remove(&index);
        return true;
    }
    match states.insert(index, snapshot.clone()) {
        None => true,
        Some(prev) => kernel_netlink_link_snapshot_changed(&prev, &snapshot),
    }
}

/// Go `isNetlinkTriggeredKernelFallbackReason`: a missing neighbour or FDB
/// entry, which a netlink event can resolve.
pub fn is_netlink_triggered_kernel_fallback_reason(reason: &str) -> bool {
    matches!(normalize_transient_kernel_fallback_reason(reason).as_str(), "neighbor_missing" | "fdb_missing")
}

impl PmState {
    /// Go `summarizeNetlinkTriggeredKernelFallbacksLocked`.
    pub fn summarize_netlink_triggered_kernel_fallbacks_locked(&self) -> String {
        let mut reason_counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut count = |plans: &BTreeMap<i64, RuleDataplanePlan>| -> i64 {
            let mut n = 0;
            for plan in plans.values() {
                if plan.effective_engine == RULE_ENGINE_KERNEL || !plan.kernel_eligible {
                    continue;
                }
                if !is_netlink_triggered_kernel_fallback_reason(&plan.fallback_reason) {
                    continue;
                }
                n += 1;
                *reason_counts.entry(normalize_transient_kernel_fallback_reason(&plan.fallback_reason)).or_default() += 1;
            }
            n
        };
        let rule_count = count(&self.plans.rule_plans);
        let range_count = count(&self.plans.range_plans);
        if rule_count == 0 && range_count == 0 {
            return String::new();
        }
        let reasons: Vec<String> = reason_counts.iter().map(|(reason, count)| format!("{reason}={count}")).collect();
        format!("rules={rule_count} ranges={range_count} reasons={}", reasons.join(","))
    }

    /// Go `summarizeActiveKernelLinkRecoveryLocked`.
    pub fn summarize_active_kernel_link_recovery_locked(&self) -> String {
        let count = |owners: &BTreeMap<i64, bool>| owners.values().filter(|ok| **ok).count();
        let rule_count = count(&self.kernel.kernel_rules);
        let range_count = count(&self.kernel.kernel_ranges);
        let egress_nat_count = count(&self.kernel.kernel_egress_nats);
        let total = rule_count + range_count + egress_nat_count;
        if total == 0 {
            return String::new();
        }
        format!("active_kernel_entries={total}(rule_owners={rule_count} range_owners={range_count} egress_nat_owners={egress_nat_count})")
    }

    /// Go `summarizeKernelAddrRefreshLocked`: the owners an address event
    /// concerns, active in the kernel or waiting for a source address.
    pub fn summarize_kernel_addr_refresh_locked(&self, trigger: &KernelNetlinkRecoveryTrigger) -> String {
        if !trigger.has_source("addr") {
            return String::new();
        }
        let count = |plans: &BTreeMap<i64, RuleDataplanePlan>, active: &BTreeMap<i64, bool>, skip_nonpositive: bool| -> (i64, i64) {
            let (mut active_owners, mut fallback_owners) = (0, 0);
            for (id, plan) in plans {
                if (skip_nonpositive && *id <= 0) || !trigger_matches_addr_refresh_plan(trigger, plan) {
                    continue;
                }
                if active.get(id).copied().unwrap_or(false) {
                    active_owners += 1;
                    continue;
                }
                if is_addr_triggered_kernel_fallback_plan(plan) {
                    fallback_owners += 1;
                }
            }
            (active_owners, fallback_owners)
        };
        let (active_rules, fallback_rules) = count(&self.plans.rule_plans, &self.kernel.kernel_rules, false);
        let (active_ranges, fallback_ranges) = count(&self.plans.range_plans, &self.kernel.kernel_ranges, false);
        let (active_egress, fallback_egress) = count(&self.plans.egress_nat_plans, &self.kernel.kernel_egress_nats, true);
        let mut parts = Vec::new();
        for (label, value) in [
            ("addr_active_rule_owners", active_rules),
            ("addr_fallback_rule_owners", fallback_rules),
            ("addr_active_range_owners", active_ranges),
            ("addr_fallback_range_owners", fallback_ranges),
            ("addr_active_egress_nat_owners", active_egress),
            ("addr_fallback_egress_nat_owners", fallback_egress),
        ] {
            if value > 0 {
                parts.push(format!("{label}={value}"));
            }
        }
        parts.join(" ")
    }

    /// Go `queueKernelNetlinkRecoveryLocked`: queues the trigger for the
    /// recovery loop, coalescing with pending work; the loop's wake, or
    /// `None` when no monitor runs.
    pub fn queue_kernel_netlink_recovery_locked(
        &mut self,
        source: &str,
        summary: &str,
        trigger: &KernelNetlinkRecoveryTrigger,
        requested_at: GoTime,
    ) -> Option<Arc<Notify>> {
        let netlink = &mut self.kernel_netlink;
        let wake = netlink.kernel_netlink_recover_wake.clone()?;
        netlink.kernel_netlink_recover_pending = true;
        netlink.kernel_netlink_recover_source = merge_kernel_netlink_recovery_sources(&netlink.kernel_netlink_recover_source, source);
        netlink.kernel_netlink_recover_trigger.merge(trigger);
        let trimmed = go_trim_space(summary);
        if !trimmed.is_empty() {
            netlink.kernel_netlink_recover_summary = trimmed.to_string();
        }
        if netlink.kernel_netlink_recover_requested_at.is_zero()
            || (!requested_at.is_zero() && requested_at.before(&netlink.kernel_netlink_recover_requested_at))
        {
            netlink.kernel_netlink_recover_requested_at = requested_at;
        }
        Some(wake)
    }
}

/// Go `nextKernelNetlinkRetryState`: whether to retry now (outside the
/// debounce window), and the new last-retry time.
pub fn next_kernel_netlink_retry_state(last_retry_at: &GoTime, now: &GoTime, summary: &str) -> (bool, GoTime) {
    if go_trim_space(summary).is_empty() {
        return (false, last_retry_at.clone());
    }
    let now = if now.is_zero() { GoTime::now() } else { now.clone() };
    if last_retry_at.is_zero() || now.sub(last_retry_at) >= KERNEL_NETLINK_RETRY_DEBOUNCE {
        return (true, now);
    }
    (false, last_retry_at.clone())
}

/// Go `mergeKernelNetlinkRecoverySummaries`.
pub fn merge_kernel_netlink_recovery_summaries(parts: &[&str]) -> String {
    parts.iter().map(|part| go_trim_space(part)).filter(|part| !part.is_empty()).collect::<Vec<_>>().join("; ")
}

/// Go `mergeKernelNetlinkRecoverySources`: a comma-separated list without
/// duplicates.
pub fn merge_kernel_netlink_recovery_sources(existing: &str, next: &str) -> String {
    let (existing, next) = (go_trim_space(existing), go_trim_space(next));
    if existing.is_empty() {
        return next.to_string();
    }
    if next.is_empty() || existing == next || existing.split(',').any(|part| go_trim_space(part) == next) {
        return existing.to_string();
    }
    format!("{existing},{next}")
}

/// Go `summarizeKernelNetlinkRecoveryStringHints`: at most three sorted
/// values and a `+N` for the rest.
pub fn summarize_kernel_netlink_recovery_string_hints(label: &str, values: &BTreeSet<String>) -> String {
    let mut items: Vec<String> = values.iter().map(|v| go_trim_space(v).to_string()).filter(|v| !v.is_empty()).collect();
    if items.is_empty() {
        return String::new();
    }
    items.sort();
    if items.len() > 3 {
        let rest = items.len() - 3;
        items.truncate(3);
        items.push(format!("+{rest}"));
    }
    format!("{label}={}", items.join(","))
}

/// Go `summarizeKernelNetlinkRecoveryIndexHints`.
pub fn summarize_kernel_netlink_recovery_index_hints(label: &str, values: &BTreeSet<i64>) -> String {
    let items: Vec<i64> = values.iter().copied().filter(|v| *v > 0).collect();
    if items.is_empty() {
        return String::new();
    }
    let limit = items.len().min(3);
    let mut labels: Vec<String> = items[..limit].iter().map(|v| v.to_string()).collect();
    if items.len() > limit {
        labels.push(format!("+{}", items.len() - limit));
    }
    format!("{label}={}", labels.join(","))
}

/// Go `summarizeDynamicEgressNATParentInterfaces`.
pub fn summarize_dynamic_egress_nat_parent_interfaces(parents: &BTreeSet<String>) -> String {
    summarize_kernel_netlink_recovery_string_hints("egress_nat_parents", parents)
}

/// Go `cloneKernelStringHintSet`: the normalized names.
pub fn clone_kernel_string_hint_set(values: &BTreeSet<String>) -> BTreeSet<String> {
    values.iter().map(|v| normalize_kernel_transient_fallback_interface(v)).filter(|v| !v.is_empty()).collect()
}

/// Go `kernelNetlinkTriggerHasLinkHints`.
pub fn kernel_netlink_trigger_has_link_hints(trigger: &KernelNetlinkRecoveryTrigger) -> bool {
    !trigger.interface_names.is_empty()
        || !trigger.link_indexes.is_empty()
        || !trigger.link_neighbor_interfaces.is_empty()
        || !trigger.link_neighbor_indexes.is_empty()
        || !trigger.link_fdb_interfaces.is_empty()
        || !trigger.link_fdb_indexes.is_empty()
}

/// Whether the event concerns the egress targets that leave by `exit` (a
/// normalized interface name; `running`: every target on it runs). A link
/// and its IPv4 addresses decide whether a target can run and with which
/// address. Preparing a target reads no neighbour or FDB entry (the program
/// looks the next hop up per packet), so those events only retry an exit
/// whose targets do not all run.
pub fn trigger_matches_egress_target_exit(trigger: &KernelNetlinkRecoveryTrigger, exit: &str, running: bool) -> bool {
    if trigger.sources.is_empty() || trigger.has_source("netlink") {
        return true;
    }
    if trigger.has_source("link")
        && (!kernel_netlink_trigger_has_link_hints(trigger)
            || trigger.matches_out_interface(exit)
            || trigger.matches_link_neighbor_interface(exit)
            || trigger.matches_link_fdb_interface(exit))
    {
        return true;
    }
    if trigger.has_source("addr") && trigger.matches_addr_family(IP_FAMILY_IPV4) && trigger.matches_out_interface(exit) {
        return true;
    }
    !running && (trigger.has_source("neighbor") || trigger.has_source("fdb")) && trigger.matches_out_interface(exit)
}

/// The exits of egress targets the event concerns.
pub fn kernel_netlink_trigger_egress_target_exits(trigger: &KernelNetlinkRecoveryTrigger, exits: &BTreeMap<String, bool>) -> BTreeSet<String> {
    exits.iter().filter(|(exit, running)| trigger_matches_egress_target_exit(trigger, exit, **running)).map(|(exit, _)| exit.clone()).collect()
}

/// Whether matching the event against these exits needs the names of the
/// links it gives by index (a netlink lookup each): neighbour and FDB
/// events give only an index, and concern only exits that are not all
/// running.
pub fn egress_target_exits_need_link_names(trigger: &KernelNetlinkRecoveryTrigger, exits: &BTreeMap<String, bool>) -> bool {
    if exits.is_empty() || (trigger.link_indexes.is_empty() && trigger.link_neighbor_indexes.is_empty() && trigger.link_fdb_indexes.is_empty()) {
        return false;
    }
    trigger.has_source("link") || ((trigger.has_source("neighbor") || trigger.has_source("fdb")) && exits.values().any(|running| !running))
}

/// Go `kernelNetlinkTriggerMatchesDynamicEgressNATParents`: the parents of
/// parent-scope egress NATs a link event may concern. It resolves link
/// indexes (netlink on Linux).
pub fn kernel_netlink_trigger_matches_dynamic_egress_nat_parents(
    trigger: &KernelNetlinkRecoveryTrigger,
    parents: &BTreeSet<String>,
) -> BTreeSet<String> {
    if parents.is_empty() {
        return BTreeSet::new();
    }
    if clone_kernel_string_hint_set(parents).is_empty() {
        return BTreeSet::new();
    }
    let normalized_trigger = normalize_kernel_netlink_recovery_trigger(trigger.clone());
    kernel_netlink_trigger_matches_dynamic_egress_nat_parents_normalized(trigger, &normalized_trigger, parents)
}

/// [`kernel_netlink_trigger_matches_dynamic_egress_nat_parents`] with the
/// trigger already normalized (so it can run under the manager's lock).
pub fn kernel_netlink_trigger_matches_dynamic_egress_nat_parents_normalized(
    trigger: &KernelNetlinkRecoveryTrigger,
    normalized_trigger: &KernelNetlinkRecoveryTrigger,
    parents: &BTreeSet<String>,
) -> BTreeSet<String> {
    let normalized_parents = clone_kernel_string_hint_set(parents);
    if normalized_parents.is_empty() {
        return BTreeSet::new();
    }
    let mut matches = BTreeSet::new();
    for hints in [&normalized_trigger.interface_names, &normalized_trigger.link_neighbor_interfaces, &normalized_trigger.link_fdb_interfaces] {
        for name in hints {
            let name = normalize_kernel_transient_fallback_interface(name);
            if normalized_parents.contains(&name) {
                matches.insert(name);
            }
        }
    }
    if !matches.is_empty() {
        return matches;
    }
    if !kernel_netlink_trigger_has_link_hints(trigger) {
        return normalized_parents;
    }
    // Link delete/update notifications can arrive with only ifindex hints,
    // and the master relationship may already be gone by the time we
    // attempt resolution.
    if !trigger.link_indexes.is_empty() && normalized_trigger.interface_names.is_empty() {
        return normalized_parents;
    }
    if !trigger.link_neighbor_indexes.is_empty() && normalized_trigger.link_neighbor_interfaces.is_empty() {
        return normalized_parents;
    }
    if !trigger.link_fdb_indexes.is_empty() && normalized_trigger.link_fdb_interfaces.is_empty() {
        return normalized_parents;
    }
    BTreeSet::new()
}

/// Go `summarizeKernelNetlinkRecoveryTrigger`.
pub fn summarize_kernel_netlink_recovery_trigger(trigger: &KernelNetlinkRecoveryTrigger) -> String {
    [
        summarize_kernel_netlink_recovery_string_hints("if", &trigger.interface_names),
        summarize_kernel_netlink_recovery_index_hints("ifindex", &trigger.link_indexes),
        summarize_kernel_netlink_recovery_string_hints("neigh_if", &trigger.link_neighbor_interfaces),
        summarize_kernel_netlink_recovery_index_hints("neigh_ifindex", &trigger.link_neighbor_indexes),
        summarize_kernel_netlink_recovery_string_hints("fdb_if", &trigger.link_fdb_interfaces),
        summarize_kernel_netlink_recovery_index_hints("fdb_ifindex", &trigger.link_fdb_indexes),
        summarize_kernel_netlink_recovery_string_hints("family", &trigger.addr_families),
        summarize_kernel_netlink_recovery_string_hints("backend_ip", &trigger.backend_ips),
        summarize_kernel_netlink_recovery_string_hints("backend_mac", &trigger.backend_macs),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join("; ")
}

/// Go `triggerSourceLabel`: the sorted sources, comma-separated.
pub fn trigger_source_label(trigger: &KernelNetlinkRecoveryTrigger) -> String {
    trigger.sources.iter().cloned().collect::<Vec<_>>().join(",")
}

/// Go `shouldLogKernelNetlinkRecoveryResult`: a clean recovery is not
/// logged.
pub fn should_log_kernel_netlink_recovery_result(result: &KernelIncrementalRetryResult) -> bool {
    if !result.handled {
        return true;
    }
    if result.backoff_rule_owners > 0 || result.backoff_range_owners > 0 || result.backoff_egress_nats > 0 {
        return true;
    }
    if result.cooldown_rule_owners > 0 || result.cooldown_range_owners > 0 || result.cooldown_egress_nats > 0 {
        return true;
    }
    if result.deferred_egress_nats > 0 {
        return true;
    }
    result.recovered_rule_owners == 0 && result.recovered_range_owners == 0 && result.recovered_egress_nats == 0
}

/// A pending netlink recovery (Go's five return values of
/// `takePendingKernelNetlinkRecovery`).
#[derive(Debug, Clone, Default)]
pub struct PendingKernelNetlinkRecovery {
    pub source: String,
    pub summary: String,
    pub trigger: KernelNetlinkRecoveryTrigger,
    pub requested_at: GoTime,
}

impl ProcessManager {
    /// Go `takePendingKernelNetlinkRecovery`: the queued recovery, clearing
    /// the queue.
    pub fn take_pending_kernel_netlink_recovery(&self) -> Option<PendingKernelNetlinkRecovery> {
        let mut st = self.state.lock();
        let netlink = &mut st.kernel_netlink;
        if !netlink.kernel_netlink_recover_pending {
            return None;
        }
        let pending = PendingKernelNetlinkRecovery {
            source: go_trim_space(&netlink.kernel_netlink_recover_source).to_string(),
            summary: go_trim_space(&netlink.kernel_netlink_recover_summary).to_string(),
            trigger: netlink.kernel_netlink_recover_trigger.normalized_clone(),
            requested_at: netlink.kernel_netlink_recover_requested_at.clone(),
        };
        netlink.kernel_netlink_recover_pending = false;
        netlink.kernel_netlink_recover_source.clear();
        netlink.kernel_netlink_recover_summary.clear();
        netlink.kernel_netlink_recover_trigger = KernelNetlinkRecoveryTrigger::default();
        netlink.kernel_netlink_recover_requested_at = GoTime::default();
        Some(pending)
    }

    /// Go `runKernelNetlinkRecoveryLoop` (a tokio task): drains the queue
    /// each time it is woken, one recovery at a time on a blocking thread,
    /// until `stop` closes.
    pub async fn run_kernel_netlink_recovery_loop(self: Arc<Self>, stop: Arc<Latch>, wake: Arc<Notify>) {
        loop {
            tokio::select! {
                _ = stop.wait() => return,
                _ = wake.notified() => {}
            }
            while let Some(pending) = self.take_pending_kernel_netlink_recovery() {
                let pm = self.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    pm.run_kernel_netlink_recovery(&pending.source, &pending.summary, pending.trigger, pending.requested_at)
                })
                .await;
                if stop.is_closed() {
                    return;
                }
            }
        }
    }

    /// Go `runKernelNetlinkRecovery`: the incremental retry for the
    /// trigger, falling back to a full redistribute. It blocks.
    pub fn run_kernel_netlink_recovery(&self, source: &str, summary: &str, trigger: KernelNetlinkRecoveryTrigger, requested_at: GoTime) {
        let mut source = go_trim_space(source).to_string();
        if source.is_empty() {
            source = "netlink".to_string();
        }
        let summary = go_trim_space(summary);
        let summary_suffix = if summary.is_empty() { String::new() } else { format!(" ({summary})") };
        let targets = self.refresh_kernel_egress_targets_for_trigger(&trigger);
        if !targets.changed.is_empty() {
            log::printf!("kernel dataplane retry: {source} change observed, {}{summary_suffix}", targets.changed.join("; "));
        }
        let result = self.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
        self.observe_kernel_incremental_retry(requested_at, &result);
        if result.handled {
            if !result.detail.is_empty() && should_log_kernel_netlink_recovery_result(&result) {
                log::printf!("kernel dataplane retry: {source} change observed, {}{summary_suffix}", result.detail);
            }
            if targets.needs_reconcile {
                // Every event on the exit until the redistribute runs asks
                // again; say it once.
                if !self.state.lock().redistribute.redistribute_pending {
                    log::printf!(
                        "kernel dataplane retry: {source} change observed, an egress target needs new reply attachments; falling back to full re-evaluation{summary_suffix}"
                    );
                }
                self.request_redistribute_workers(veer_gocompat::time::GoDuration(0));
            }
            return;
        }
        if !result.detail.is_empty() {
            log::printf!(
                "kernel dataplane retry: {source} change observed, incremental recovery unavailable: {}; falling back to full re-evaluation{summary_suffix}",
                result.detail
            );
        } else {
            log::printf!("kernel dataplane retry: {source} change observed, incremental recovery unavailable; falling back to full re-evaluation{summary_suffix}");
        }
        self.request_redistribute_workers(veer_gocompat::time::GoDuration(0));
    }

    /// Go `handleKernelNetlinkRecoveryEvent`.
    pub fn handle_kernel_netlink_recovery_event(&self, source: &str) {
        self.handle_kernel_netlink_recovery_trigger(new_kernel_netlink_recovery_trigger(source));
    }

    /// Go `handleKernelNetlinkRecoveryTrigger`: decides whether the event
    /// concerns kernel fallbacks or active owners, debounces, and queues the
    /// recovery for the loop (or runs it here when no loop runs, which
    /// blocks).
    pub fn handle_kernel_netlink_recovery_trigger(&self, trigger: KernelNetlinkRecoveryTrigger) {
        let now = GoTime::now();
        let source = trigger_source_label(&trigger);
        let egress_target_exits = self.kernel_egress_target_exits();
        // Go resolved the link indexes under its lock; they are netlink
        // lookups, done before taking it here.
        let normalized = ((trigger.has_source("link") && !self.state.lock().plans.dynamic_egress_nat_parents.is_empty())
            || egress_target_exits_need_link_names(&trigger, &egress_target_exits))
            .then(|| normalize_kernel_netlink_recovery_trigger(trigger.clone()));
        let mut summary = String::new();
        let mut should_retry = false;
        let mut wake = None;
        let mut redistribute_in = None;
        {
            let mut st = self.state.lock();
            if trigger.has_source("link") {
                // A link that changed may have lost its attachments; a
                // neighbour, FDB or address change cannot detach a program.
                st.kernel.kernel_attachment_check_at = GoTime::default();
                // A plugin hook on it may filter: the check comes now, not
                // with the monitor's next pass.
                let hooked = |name: &String| trigger.link_neighbor_interfaces.contains(&normalize_kernel_transient_fallback_interface(name));
                if st.kernel.plugin_hook_links.iter().any(hooked) {
                    self.wake_monitor();
                }
            }
            if self.kernel_runtime.is_some() {
                redistribute_in = st.redistribute_for_host_change_locked(&trigger, &now);
                let mut force_retry = false;
                if !trigger.has_source("addr") || trigger.sources.len() > 1 {
                    summary = st.summarize_netlink_triggered_kernel_fallbacks_locked();
                }
                if trigger.has_source("addr") {
                    let addr_summary = st.summarize_kernel_addr_refresh_locked(&trigger);
                    summary = merge_kernel_netlink_recovery_summaries(&[&summary, &addr_summary]);
                    // Address removal and restoration often occur within the
                    // debounce window. Queue both relevant transitions so the
                    // worker can coalesce them; dropping the final
                    // restoration can strand a source-IP failure.
                    force_retry = !addr_summary.is_empty();
                }
                if trigger.has_source("link") {
                    // Parent-scope egress NAT depends on live child-interface
                    // inventory. Link changes on tracked parents enter the
                    // incremental recovery queue so only the affected egress
                    // owners are refreshed in place.
                    let dynamic_parents = kernel_netlink_trigger_matches_dynamic_egress_nat_parents_normalized(
                        &trigger,
                        normalized.as_ref().unwrap_or(&trigger),
                        &st.plans.dynamic_egress_nat_parents,
                    );
                    let dynamic_summary = summarize_dynamic_egress_nat_parent_interfaces(&dynamic_parents);
                    if !dynamic_summary.is_empty() {
                        summary = merge_kernel_netlink_recovery_summaries(&[&summary, &dynamic_summary]);
                        force_retry = true;
                    }
                    let active_summary = st.summarize_active_kernel_link_recovery_locked();
                    if !active_summary.is_empty() {
                        summary = merge_kernel_netlink_recovery_summaries(&[&summary, &active_summary]);
                    }
                }
                // Egress targets: an exit that only targets use has no owner
                // above. Its refresh bypasses the debounce like the address
                // transitions: a lost and a restored exit often come within
                // the window, and dropping the second would strand the
                // target down.
                let target_exits = kernel_netlink_trigger_egress_target_exits(normalized.as_ref().unwrap_or(&trigger), &egress_target_exits);
                let target_summary = summarize_kernel_netlink_recovery_string_hints("egress_target_exits", &target_exits);
                if !target_summary.is_empty() {
                    summary = merge_kernel_netlink_recovery_summaries(&[&summary, &target_summary]);
                    force_retry = true;
                }
                let retry_at;
                (should_retry, retry_at) = next_kernel_netlink_retry_state(&st.kernel_netlink.kernel_netlink_retry_at, &now, &summary);
                st.kernel_netlink.kernel_netlink_retry_at = retry_at;
                if force_retry && !go_trim_space(&summary).is_empty() {
                    should_retry = true;
                    st.kernel_netlink.kernel_netlink_retry_at = now.clone();
                }
                if should_retry {
                    let retry = &mut st.kernel_retry;
                    retry.kernel_retry_at = now.clone();
                    retry.kernel_retry_count += 1;
                    retry.last_kernel_retry_at = now.clone();
                    retry.last_kernel_retry_reason = summary.clone();
                    wake = st.queue_kernel_netlink_recovery_locked(&source, &summary, &trigger, now.clone());
                }
            }
        }
        if let Some(delay) = redistribute_in {
            self.request_redistribute_workers(delay);
        }
        if should_retry {
            if let Some(wake) = wake {
                wake.notify_one();
                return;
            }
            self.run_kernel_netlink_recovery(&source, &summary, trigger, now);
        }
    }

    /// The exits of the kernel runtime's egress targets
    /// (KernelPolicyRuntime::egress_target_exits).
    pub fn kernel_egress_target_exits(&self) -> BTreeMap<String, bool> {
        self.kernel_runtime.as_deref().and_then(|runtime| runtime.as_policy()).map(|policy| policy.egress_target_exits()).unwrap_or_default()
    }

    /// Prepares again the egress targets whose exits the event concerns
    /// and writes what changed (not in Go). It blocks (netlink, bpf).
    pub fn refresh_kernel_egress_targets_for_trigger(&self, trigger: &KernelNetlinkRecoveryTrigger) -> EgressTargetRefresh {
        let Some(policy) = self.kernel_runtime.as_deref().and_then(|runtime| runtime.as_policy()) else {
            return EgressTargetRefresh::default();
        };
        let exits = policy.egress_target_exits();
        let named;
        let trigger = if egress_target_exits_need_link_names(trigger, &exits) {
            named = normalize_kernel_netlink_recovery_trigger(trigger.clone());
            &named
        } else {
            trigger
        };
        let matched = kernel_netlink_trigger_egress_target_exits(trigger, &exits);
        if matched.is_empty() {
            return EgressTargetRefresh::default();
        }
        // Not while a reconcile sets and applies new targets.
        let _redistribute = self.redistribute_mu.lock();
        policy.refresh_egress_targets(&matched)
    }

    /// An IPv6 default route changed: the egress targets that route IPv6
    /// look their next hops up again (not in Go). It blocks (netlink, bpf)
    /// only while a target routes IPv6.
    pub fn refresh_kernel_egress_routes_v6(&self) {
        let Some(policy) = self.kernel_runtime.as_deref().and_then(|runtime| runtime.as_policy()) else {
            return;
        };
        if !policy.routes_egress_ipv6() {
            return;
        }
        // Not while a reconcile sets and applies new targets.
        let refresh = {
            let _redistribute = self.redistribute_mu.lock();
            policy.refresh_egress_routes_v6()
        };
        if !refresh.changed.is_empty() {
            log::printf!("kernel dataplane retry: route change observed, {}", refresh.changed.join("; "));
        }
        if refresh.needs_reconcile {
            // A target in mode "nptv6" came up on an exit without its
            // programs.
            if !self.state.lock().redistribute.redistribute_pending {
                log::printf!("kernel dataplane retry: route change observed, an egress target needs NPTv6 programs; falling back to full re-evaluation");
            }
            self.request_redistribute_workers(veer_gocompat::time::GoDuration(0));
        }
    }

    /// Go `observeKernelIncrementalRetry`: records an attempted incremental
    /// retry for the runtime view.
    pub fn observe_kernel_incremental_retry(&self, now: GoTime, result: &KernelIncrementalRetryResult) {
        if !result.attempted {
            return;
        }
        let now = if now.is_zero() { GoTime::now() } else { now };
        let mut st = self.state.lock();
        let r = &mut st.kernel_retry;
        r.kernel_incremental_retry_count += 1;
        r.last_kernel_incremental_retry_at = now;
        r.last_kernel_incremental_retry_result = result.detail.clone();
        r.last_kernel_incremental_retry_matched_rule_owners = result.matched_rule_owners;
        r.last_kernel_incremental_retry_matched_range_owners = result.matched_range_owners;
        r.last_kernel_incremental_retry_attempted_rule_owners = result.attempted_rule_owners;
        r.last_kernel_incremental_retry_attempted_range_owners = result.attempted_range_owners;
        r.last_kernel_incremental_retry_retained_rule_owners = result.retained_rule_owners;
        r.last_kernel_incremental_retry_retained_range_owners = result.retained_range_owners;
        r.last_kernel_incremental_retry_recovered_rule_owners = result.recovered_rule_owners;
        r.last_kernel_incremental_retry_recovered_range_owners = result.recovered_range_owners;
        r.last_kernel_incremental_retry_cooldown_rule_owners = result.cooldown_rule_owners;
        r.last_kernel_incremental_retry_cooldown_range_owners = result.cooldown_range_owners;
        r.last_kernel_incremental_retry_cooldown_summary = result.cooldown_summary.clone();
        r.last_kernel_incremental_retry_cooldown_scope = result.cooldown_scope.clone();
        r.last_kernel_incremental_retry_backoff_rule_owners = result.backoff_rule_owners;
        r.last_kernel_incremental_retry_backoff_range_owners = result.backoff_range_owners;
        r.last_kernel_incremental_retry_backoff_summary = result.backoff_summary.clone();
        r.last_kernel_incremental_retry_backoff_scope = result.backoff_scope.clone();
        r.last_kernel_incremental_retry_backoff_max_failures = result.backoff_max_failures;
        r.last_kernel_incremental_retry_backoff_max_delay = result.backoff_max_duration;
        if !result.handled {
            r.kernel_incremental_retry_fallback_count += 1;
        }
    }
}

// procmgr.go's `requestRedistributeWorkers` is in procmgr_redistribute.rs.

#[cfg(test)]
mod tests;
