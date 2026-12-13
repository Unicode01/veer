//! Port of internal/app/kernel_runtime_degraded_linux.go: when an engine
//! runs with smaller flow/NAT maps than its configuration wants (a hot
//! restart or a live update kept them to keep sessions), the degraded
//! reason it reports, and when an idle engine may rebuild with fresh,
//! larger maps.

use veer_ebpf::Collection;
use veer_gocompat::log;
use veer_gocompat::time::GoTime;

use crate::kernel_capacity::{
    desired_kernel_map_capacities_with_occupancy, kernel_egress_nat_auto_map_floors, normalize_kernel_flows_map_limit,
    normalize_kernel_nat_map_limit, to_kernel_cap_count_snapshot, KernelMapCapacities, KERNEL_OLD_BANK_PLACEHOLDER_ENTRIES,
};
use crate::kernel_runtime_linux::{
    is_kernel_egress_nat_passthrough_rule, is_kernel_egress_nat_rule, PreparedKernelRule, TcRuntimeState, KERNEL_FLOWS_MAP_NAME,
    KERNEL_NAT_PORTS_MAP_NAME, KERNEL_RULES_MAP_NAME,
};
use crate::kernel_dualstack_maps_linux::KERNEL_FLOWS_MAP_NAME_V6;
use crate::kernel_runtime_view_linux::{
    count_kernel_runtime_flow_entries_exact, count_kernel_runtime_nat_entries_exact, kernel_collection_ipv6_maps_sized,
    kernel_runtime_map_refs_from_collection, KernelRuntimeMapCountSnapshot, KernelRuntimeMapRefs,
};
use crate::kernel_runtime_xdp_linux::XdpRuntimeState;
use crate::model::KernelEngineRuntimeView;

/// Go `kernelRuntimeDegradedState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimeDegradedState {
    pub active: bool,
    pub reason: String,
}

/// Go `kernelRuntimeDegradedSourceNone`.
pub const KERNEL_RUNTIME_DEGRADED_SOURCE_NONE: &str = "";
/// Go `kernelRuntimeDegradedSourceHotRestart`.
pub const KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART: &str = "hot_restart";
/// Go `kernelRuntimeDegradedSourceLivePreserve`.
pub const KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE: &str = "live_preserve";

impl XdpRuntimeState {
    /// Go `currentMapCapacitiesLocked`: the capacities of the loaded maps,
    /// else the recorded ones.
    pub fn current_map_capacities_locked(&self) -> KernelMapCapacities {
        let mut capacities =
            KernelMapCapacities { rules: self.rules_map_capacity, flows: self.flows_map_capacity, nat_ports: self.nat_map_capacity, ipv6: true };
        let Some(coll) = self.coll.as_deref() else { return capacities };
        capacities.ipv6 = kernel_collection_ipv6_maps_sized(coll).unwrap_or(true);
        if let Some(m) = coll.maps.get(KERNEL_RULES_MAP_NAME) {
            capacities.rules = m.max_entries() as i64;
        }
        if let Some(m) = coll.maps.get(KERNEL_FLOWS_MAP_NAME) {
            capacities.flows = m.max_entries() as i64;
        }
        if let Some(m) = coll.maps.get(KERNEL_NAT_PORTS_MAP_NAME) {
            capacities.nat_ports = m.max_entries() as i64;
        }
        capacities
    }

    /// Go `shouldPreferFreshMapGrowthLocked`: the flow (and NAT) maps are
    /// below the desired capacity and empty, so a rebuild with fresh maps
    /// drops nothing.
    pub fn should_prefer_fresh_map_growth_locked(&mut self, desired: &KernelMapCapacities) -> bool {
        let actual = self.current_map_capacities_locked();
        let include_nat = desired.nat_ports > 0;
        if !kernel_runtime_needs_map_growth(&actual, desired, include_nat) {
            return false;
        }
        let mut counts = self.current_runtime_map_counts_locked(&GoTime::now());
        if let Some(coll) = self.coll.clone() {
            counts = kernel_runtime_counts_for_idle_growth_decision(
                &kernel_runtime_map_refs_from_collection(Some(&coll)),
                counts,
                include_nat,
                "xdp dataplane map growth",
            );
        }
        kernel_runtime_can_grow_maps_when_idle(&actual, desired, &counts, include_nat)
    }
}

impl TcRuntimeState {
    /// Go `shouldPreferFreshMapGrowthLocked`.
    pub fn should_prefer_fresh_map_growth_locked(&mut self, desired: &KernelMapCapacities) -> bool {
        let actual = self.current_map_capacities_locked();
        if !kernel_runtime_needs_map_growth(&actual, desired, true) {
            return false;
        }
        let mut counts = self.current_runtime_map_counts_locked(&GoTime::now());
        if let Some(coll) = self.coll.clone() {
            counts = kernel_runtime_counts_for_idle_growth_decision(
                &kernel_runtime_map_refs_from_collection(Some(&coll)),
                counts,
                true,
                "kernel dataplane map growth",
            );
        }
        kernel_runtime_can_grow_maps_when_idle(&actual, desired, &counts, true)
    }
}

/// Go `preparedKernelRulesNeedEgressNATAutoMapFloors`.
pub fn prepared_kernel_rules_need_egress_nat_auto_map_floors(prepared: &[PreparedKernelRule]) -> bool {
    prepared.iter().any(|item| is_kernel_egress_nat_rule(&item.rule) || is_kernel_egress_nat_passthrough_rule(&item.rule))
}

/// Go `tcKernelRuntimeConfiguredMapLimits`: the configured limits with the
/// egress NAT floors.
pub fn tc_kernel_runtime_configured_map_limits(
    rules_configured_limit: i64,
    flows_configured_limit: i64,
    nat_configured_limit: i64,
    use_egress_nat_auto_floors: bool,
) -> (i64, i64, i64) {
    let (flows_configured_limit, nat_configured_limit) =
        kernel_egress_nat_auto_map_floors(flows_configured_limit, nat_configured_limit, use_egress_nat_auto_floors);
    (rules_configured_limit, flows_configured_limit, nat_configured_limit)
}

/// Go `tcKernelRuntimeDegradedState`. `ipv6_maps`: the engine wants its
/// IPv6 maps sized (crate::kernel_capacity::kernel_ipv6_maps_wanted).
#[allow(clippy::too_many_arguments)]
pub fn tc_kernel_runtime_degraded_state(
    prepared_entries: i64,
    actual: &KernelMapCapacities,
    counts: &KernelRuntimeMapCountSnapshot,
    rules_configured_limit: i64,
    flows_configured_limit: i64,
    nat_configured_limit: i64,
    use_egress_nat_auto_floors: bool,
    ipv6_maps: bool,
    source: &str,
) -> KernelRuntimeDegradedState {
    let (rules_configured_limit, flows_configured_limit, nat_configured_limit) =
        tc_kernel_runtime_configured_map_limits(rules_configured_limit, flows_configured_limit, nat_configured_limit, use_egress_nat_auto_floors);
    let desired = desired_kernel_map_capacities_with_occupancy(
        rules_configured_limit,
        flows_configured_limit,
        nat_configured_limit,
        prepared_entries,
        to_kernel_cap_count_snapshot(counts),
        true,
        normalize_kernel_flows_map_limit(flows_configured_limit) == 0 || use_egress_nat_auto_floors,
        normalize_kernel_nat_map_limit(nat_configured_limit) == 0 || use_egress_nat_auto_floors,
        ipv6_maps,
    );
    build_kernel_runtime_degraded_state(prepared_entries, actual, &desired, true, source)
}

/// Go `xdpKernelRuntimeDegradedState`.
#[allow(clippy::too_many_arguments)]
pub fn xdp_kernel_runtime_degraded_state(
    prepared_entries: i64,
    actual: &KernelMapCapacities,
    counts: &KernelRuntimeMapCountSnapshot,
    rules_configured_limit: i64,
    flows_configured_limit: i64,
    nat_configured_limit: i64,
    include_nat: bool,
    ipv6_maps: bool,
    source: &str,
) -> KernelRuntimeDegradedState {
    let desired = desired_kernel_map_capacities_with_occupancy(
        rules_configured_limit,
        flows_configured_limit,
        nat_configured_limit,
        prepared_entries,
        to_kernel_cap_count_snapshot(counts),
        include_nat,
        normalize_kernel_flows_map_limit(flows_configured_limit) == 0,
        include_nat && normalize_kernel_nat_map_limit(nat_configured_limit) == 0,
        ipv6_maps,
    );
    build_kernel_runtime_degraded_state(prepared_entries, actual, &desired, include_nat, source)
}

/// Go `buildKernelRuntimeDegradedState`.
pub fn build_kernel_runtime_degraded_state(
    prepared_entries: i64,
    actual: &KernelMapCapacities,
    desired: &KernelMapCapacities,
    include_nat: bool,
    source: &str,
) -> KernelRuntimeDegradedState {
    if prepared_entries <= 0 {
        return KernelRuntimeDegradedState::default();
    }
    let parts = kernel_runtime_map_growth_details(actual, desired, include_nat);
    if parts.is_empty() {
        return KernelRuntimeDegradedState::default();
    }
    let suffix = match source {
        KERNEL_RUNTIME_DEGRADED_SOURCE_HOT_RESTART => {
            "hot restart preserved smaller flow maps to keep existing sessions alive; a cold restart is required to grow capacity"
        }
        KERNEL_RUNTIME_DEGRADED_SOURCE_LIVE_PRESERVE => {
            "live updates kept smaller flow maps to avoid breaking active sessions; the runtime can self-heal after flows drain or via a cold restart"
        }
        _ => "restart is required to apply larger preserved maps without breaking active sessions",
    };
    KernelRuntimeDegradedState { active: true, reason: format!("degraded: {}; {suffix}", parts.join(", ")) }
}

/// Go `kernelRuntimeMapGrowthDetails`, and the IPv6 maps that are still
/// placeholders while IPv6 rules need them (not in Go).
pub fn kernel_runtime_map_growth_details(actual: &KernelMapCapacities, desired: &KernelMapCapacities, include_nat: bool) -> Vec<String> {
    let mut parts = Vec::with_capacity(3);
    if actual.flows > 0 && desired.flows > actual.flows {
        parts.push(format!("{KERNEL_FLOWS_MAP_NAME} capacity={} below desired={}", actual.flows, desired.flows));
    }
    if include_nat && actual.nat_ports > 0 && desired.nat_ports > actual.nat_ports {
        parts.push(format!("{KERNEL_NAT_PORTS_MAP_NAME} capacity={} below desired={}", actual.nat_ports, desired.nat_ports));
    }
    if kernel_runtime_ipv6_maps_need_growth(actual, desired) {
        parts.push(format!("{KERNEL_FLOWS_MAP_NAME_V6} capacity={KERNEL_OLD_BANK_PLACEHOLDER_ENTRIES} below desired={}", desired.flows));
    }
    parts
}

/// The engine runs with IPv6 placeholders while it wants its IPv6 maps
/// sized (unknown capacities never need growth).
pub fn kernel_runtime_ipv6_maps_need_growth(actual: &KernelMapCapacities, desired: &KernelMapCapacities) -> bool {
    actual.flows > 0 && desired.ipv6 && !actual.ipv6
}

/// The engine wants sized IPv6 maps, runs with placeholders it kept while
/// its old IPv6 bank held flows, and that bank holds none now: a rebuild
/// sizes the IPv6 maps, whatever the IPv4 banks hold (the old bank is what
/// the rebuild itself looks at). A bank that cannot be read is not ready.
pub fn kernel_runtime_ipv6_maps_growth_ready(coll: Option<&Collection>, actual: &KernelMapCapacities, ipv6_wanted: bool) -> bool {
    let Some(coll) = coll else { return false };
    if !ipv6_wanted || actual.flows <= 0 || actual.ipv6 {
        return false;
    }
    match kernel_runtime_map_refs_from_collection(Some(coll)).flows_old_v6 {
        None => true,
        Some(old) => matches!(old.next_key_bytes(None), Ok(None)),
    }
}

/// Go `kernelRuntimeNeedsMapGrowth`.
pub fn kernel_runtime_needs_map_growth(actual: &KernelMapCapacities, desired: &KernelMapCapacities, include_nat: bool) -> bool {
    !kernel_runtime_map_growth_details(actual, desired, include_nat).is_empty()
}

/// Go `kernelRuntimeCanGrowMapsWhenIdle`.
pub fn kernel_runtime_can_grow_maps_when_idle(
    actual: &KernelMapCapacities,
    desired: &KernelMapCapacities,
    counts: &KernelRuntimeMapCountSnapshot,
    include_nat: bool,
) -> bool {
    let flows_need_growth = actual.flows > 0 && desired.flows > actual.flows;
    let nat_need_growth = include_nat && actual.nat_ports > 0 && desired.nat_ports > actual.nat_ports;
    // Fresh IPv6 maps come with fresh IPv4 maps: only when both are empty.
    let ipv6_need_growth = kernel_runtime_ipv6_maps_need_growth(actual, desired);
    if !flows_need_growth && !nat_need_growth && !ipv6_need_growth {
        return false;
    }
    if (flows_need_growth || ipv6_need_growth) && counts.flows_entries > 0 {
        return false;
    }
    if (nat_need_growth || (ipv6_need_growth && include_nat)) && counts.nat_entries > 0 {
        return false;
    }
    true
}

/// Go `kernelRuntimeCountsForIdleGrowthDecision`: the exact flow (and NAT)
/// entry counts when the cache says the maps are empty.
pub fn kernel_runtime_counts_for_idle_growth_decision(
    refs: &KernelRuntimeMapRefs<'_>,
    mut counts: KernelRuntimeMapCountSnapshot,
    include_nat: bool,
    context: &str,
) -> KernelRuntimeMapCountSnapshot {
    if counts.flows_entries <= 0 {
        match count_kernel_runtime_flow_entries_exact(refs) {
            Err(err) => log::printf!("{context}: exact flow entry count failed, using cached flow count={}: {err:#}", counts.flows_entries),
            Ok(exact) => counts.flows_entries = exact,
        }
    }
    if include_nat && counts.nat_entries <= 0 {
        match count_kernel_runtime_nat_entries_exact(refs) {
            Err(err) => log::printf!("{context}: exact nat entry count failed, using cached nat count={}: {err:#}", counts.nat_entries),
            Ok(exact) => counts.nat_entries = exact,
        }
    }
    counts
}

/// Go `kernelRuntimeIdleDegradedRebuildReason`.
pub fn kernel_runtime_idle_degraded_rebuild_reason(view: &KernelEngineRuntimeView) -> String {
    if !view.degraded || !view.loaded || view.active_entries <= 0 || view.pressure_active {
        return String::new();
    }
    // Sized IPv6 maps do not wait for the IPv4 banks: the rebuild keeps
    // those (not in Go).
    if view.ipv6_maps_growth_ready {
        return format!("{} degraded runtime's old IPv6 bank is empty and its IPv6 maps can be sized", view.name);
    }
    if view.flows_map_entries > 0 || view.nat_map_entries > 0 {
        return String::new();
    }
    format!("{} degraded runtime is idle and eligible for fresh map growth", view.name)
}

#[cfg(test)]
mod tests;
