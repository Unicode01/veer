//! Port of internal/app/kernel_capacity.go and kernel_capacity_linux.go:
//! thin wrappers over internal/kernelcap (veer_sys::kernelcap), plus the
//! adaptive map profile the process detects once.
//!
//! The profile is process state (Go's `sync.Once` and the test override);
//! the override is a `RwLock` so tests can swap it under a test lock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use crate::gosync::RwLock;

use veer_sys::kernelcap::capacity as kernelcap;

pub use kernelcap::{
    ADAPTIVE_MAP_PROFILE_CUSTOM as KERNEL_ADAPTIVE_MAP_PROFILE_CUSTOM, ADAPTIVE_MAP_PROFILE_DEFAULT as KERNEL_ADAPTIVE_MAP_PROFILE_DEFAULT,
    ADAPTIVE_MAP_PROFILE_LARGE as KERNEL_ADAPTIVE_MAP_PROFILE_LARGE, ADAPTIVE_MAP_PROFILE_MEDIUM as KERNEL_ADAPTIVE_MAP_PROFILE_MEDIUM,
    ADAPTIVE_MAP_PROFILE_LOW as KERNEL_ADAPTIVE_MAP_PROFILE_LOW, ADAPTIVE_MAP_PROFILE_SMALL as KERNEL_ADAPTIVE_MAP_PROFILE_SMALL,
    ADAPTIVE_MAP_PROFILE_TINY as KERNEL_ADAPTIVE_MAP_PROFILE_TINY, ADAPTIVE_MAP_TARGET_USAGE_PCT as KERNEL_ADAPTIVE_MAP_TARGET_USAGE_PCT,
    EGRESS_NAT_AUTO_MAP_FLOOR as KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR, FLOWS_MAP_ADAPTIVE_MAX_LIMIT as KERNEL_FLOWS_MAP_ADAPTIVE_MAX_LIMIT,
    FLOWS_MAP_BASE_LIMIT as KERNEL_FLOWS_MAP_BASE_LIMIT, FLOWS_MAP_PER_ENTRY_FACTOR as KERNEL_FLOWS_MAP_PER_ENTRY_FACTOR,
    NAT_MAP_ADAPTIVE_MAX_LIMIT as KERNEL_NAT_MAP_ADAPTIVE_MAX_LIMIT, NAT_MAP_BASE_LIMIT as KERNEL_NAT_MAP_BASE_LIMIT,
    FLOW_ENTRIES_PER_NAT_MAPPING as KERNEL_FLOW_ENTRIES_PER_NAT_MAPPING, RULES_MAP_ADAPTIVE_MAX_LIMIT as KERNEL_RULES_MAP_ADAPTIVE_MAX_LIMIT,
    RULES_MAP_BASE_LIMIT as KERNEL_RULES_MAP_BASE_LIMIT,
};

/// Go `kernelAdaptiveMapProfile` (Go copies kernelcap.AdaptiveMapProfile
/// field by field; here it is the same type).
pub type KernelAdaptiveMapProfile = kernelcap::AdaptiveMapProfile;

static KERNEL_ADAPTIVE_MAP_PROFILE_CACHED: OnceLock<KernelAdaptiveMapProfile> = OnceLock::new();
/// Go `kernelAdaptiveMapProfileOverride` / `...OverrideSet` (tests only).
static KERNEL_ADAPTIVE_MAP_PROFILE_OVERRIDE: RwLock<Option<KernelAdaptiveMapProfile>> = RwLock::new(None);

/// Go `defaultKernelAdaptiveMapProfile`.
pub fn default_kernel_adaptive_map_profile() -> KernelAdaptiveMapProfile {
    kernelcap::default_adaptive_map_profile()
}

/// Go `kernelAdaptiveMapProfileForTotalMemory`.
pub fn kernel_adaptive_map_profile_for_total_memory(total_memory_bytes: u64) -> KernelAdaptiveMapProfile {
    kernelcap::adaptive_map_profile_for_total_memory(total_memory_bytes)
}

/// Go `currentKernelAdaptiveMapProfile`: the profile of this host's
/// memory, detected once per process, with the map allocation
/// [`configure_kernel_map_allocation`] decided.
pub fn current_kernel_adaptive_map_profile() -> KernelAdaptiveMapProfile {
    if let Some(profile) = *KERNEL_ADAPTIVE_MAP_PROFILE_OVERRIDE.read() {
        return profile;
    }
    let profile = *KERNEL_ADAPTIVE_MAP_PROFILE_CACHED
        .get_or_init(|| kernel_adaptive_map_profile_for_total_memory(detect_kernel_adaptive_map_total_memory()));
    KernelAdaptiveMapProfile { on_demand: KERNEL_MAPS_ON_DEMAND.load(Ordering::Relaxed), ..profile }
}

/// Whether the flow and NAT maps allocate per entry (kernelcap's
/// `AdaptiveMapProfile::on_demand`); off until the daemon decides at start.
static KERNEL_MAPS_ON_DEMAND: AtomicBool = AtomicBool::new(false);

/// Decides at the daemon's start how its flow and NAT maps take memory: per
/// entry on Linux 6.6 and later (`release`, uname's) unless config
/// `kernel_maps_preallocate` asks for every entry up front, as before.
/// Returns the decision. Not in Go.
pub fn configure_kernel_map_allocation(preallocate: bool, release: &str) -> bool {
    let on_demand = kernel_maps_on_demand(preallocate, release);
    KERNEL_MAPS_ON_DEMAND.store(on_demand, Ordering::Relaxed);
    on_demand
}

/// What [`configure_kernel_map_allocation`] decides.
pub fn kernel_maps_on_demand(preallocate: bool, release: &str) -> bool {
    !preallocate && kernelcap::on_demand_maps_supported(crate::kernel_memory::kernel_release_version(release))
}

/// MemAvailable for the growth of the flow and NAT maps (0: unknown); tests
/// set it with [`with_kernel_available_memory_for_test`]. Not in Go.
pub fn kernel_available_memory() -> u64 {
    if let Some(available) = *KERNEL_AVAILABLE_MEMORY_OVERRIDE.read() {
        return available;
    }
    veer_sys::kernelcap::detect_available_memory()
}

static KERNEL_AVAILABLE_MEMORY_OVERRIDE: RwLock<Option<u64>> = RwLock::new(None);

/// Runs `f` with MemAvailable at `available` bytes. Tests that grow maps
/// serialize on the returned lock.
#[cfg(test)]
pub fn with_kernel_available_memory_for_test<R>(available: u64, f: impl FnOnce() -> R) -> R {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let previous = std::mem::replace(&mut *KERNEL_AVAILABLE_MEMORY_OVERRIDE.write(), Some(available));
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *KERNEL_AVAILABLE_MEMORY_OVERRIDE.write() = self.0;
        }
    }
    let _restore = Restore(previous);
    f()
}

/// Go `kernelAdaptiveMapProfileName`.
pub fn kernel_adaptive_map_profile_name(profile: &KernelAdaptiveMapProfile) -> &'static str {
    kernelcap::adaptive_map_profile_name(profile)
}

/// Go `kernelAdaptiveMapProfileLogFields`.
pub fn kernel_adaptive_map_profile_log_fields(profile: &KernelAdaptiveMapProfile) -> String {
    kernelcap::adaptive_map_profile_log_fields(profile)
}

/// Go `kernelAdaptiveEgressNATAutoMapFloor`.
pub fn kernel_adaptive_egress_nat_auto_map_floor() -> i64 {
    current_kernel_adaptive_map_profile().egress_nat_auto_floor
}

/// Go `normalizeKernelRulesMapLimit`.
pub fn normalize_kernel_rules_map_limit(limit: i64) -> i64 {
    kernelcap::normalize_rules_map_limit(limit)
}

/// Go `normalizeKernelFlowsMapLimit`.
pub fn normalize_kernel_flows_map_limit(limit: i64) -> i64 {
    kernelcap::normalize_flows_map_limit(limit)
}

/// Go `normalizeKernelNATMapLimit`.
pub fn normalize_kernel_nat_map_limit(limit: i64) -> i64 {
    kernelcap::normalize_nat_map_limit(limit)
}

/// Go `kernelEgressNATAutoMapFloors`.
pub fn kernel_egress_nat_auto_map_floors(flows_configured_limit: i64, nat_configured_limit: i64, enabled: bool) -> (i64, i64) {
    kernelcap::egress_nat_auto_map_floors(flows_configured_limit, nat_configured_limit, enabled, current_kernel_adaptive_map_profile())
}

/// Go `effectiveKernelRulesMapLimit`.
pub fn effective_kernel_rules_map_limit(configured_limit: i64, requested_entries: i64) -> i64 {
    kernelcap::effective_rules_map_limit(configured_limit, requested_entries)
}

/// Go `effectiveKernelFlowsMapLimit`.
pub fn effective_kernel_flows_map_limit(configured_limit: i64, requested_entries: i64) -> i64 {
    kernelcap::effective_flows_map_limit(configured_limit, requested_entries, current_kernel_adaptive_map_profile())
}

/// Go `effectiveKernelNATMapLimit`: half of `flows_limit`, the flow map's
/// capacity, unless a limit is configured.
pub fn effective_kernel_nat_map_limit(configured_limit: i64, flows_limit: i64, requested_entries: i64) -> i64 {
    kernelcap::effective_nat_map_limit(configured_limit, flows_limit, requested_entries, current_kernel_adaptive_map_profile())
}

/// Go `adaptiveKernelMapLimitForLiveEntries`.
pub fn adaptive_kernel_map_limit_for_live_entries(entries: i64, base: i64, max: i64) -> i64 {
    kernelcap::adaptive_map_limit_for_live_entries(entries, base, max)
}

/// Go `kernelRulesMapCapacityMode`.
pub fn kernel_rules_map_capacity_mode(configured_limit: i64) -> &'static str {
    kernelcap::rules_map_capacity_mode(configured_limit)
}

/// Go `kernelFlowsMapCapacityMode`.
pub fn kernel_flows_map_capacity_mode(configured_limit: i64) -> &'static str {
    kernelcap::flows_map_capacity_mode(configured_limit)
}

/// Go `kernelNATMapCapacityMode`.
pub fn kernel_nat_map_capacity_mode(configured_limit: i64) -> &'static str {
    kernelcap::nat_map_capacity_mode(configured_limit)
}

/// Go `kernelRulesCapacityReason`.
pub fn kernel_rules_capacity_reason(configured_limit: i64, requested_entries: i64) -> String {
    kernelcap::rules_capacity_reason(configured_limit, requested_entries)
}

/// Go `detectKernelAdaptiveMapTotalMemory`.
pub fn detect_kernel_adaptive_map_total_memory() -> u64 {
    veer_sys::kernelcap::detect_adaptive_map_total_memory()
}

/// Go `withKernelAdaptiveMapProfileForTest`: runs `f` with the profile
/// overridden. Tests that read the profile serialize on the returned lock.
#[cfg(test)]
pub fn with_kernel_adaptive_map_profile_for_test<R>(profile: KernelAdaptiveMapProfile, f: impl FnOnce() -> R) -> R {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let previous = std::mem::replace(&mut *KERNEL_ADAPTIVE_MAP_PROFILE_OVERRIDE.write(), Some(profile));
    struct Restore(Option<KernelAdaptiveMapProfile>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *KERNEL_ADAPTIVE_MAP_PROFILE_OVERRIDE.write() = self.0;
        }
    }
    let _restore = Restore(previous);
    f()
}

// ---- the IPv6 maps on demand (not in Go) ----

/// Whether a map of `max_entries` is a one-entry placeholder
/// (kernelcap::OLD_BANK_PLACEHOLDER_ENTRIES).
pub fn kernel_map_is_placeholder(max_entries: u32) -> bool {
    max_entries as i64 <= kernelcap::OLD_BANK_PLACEHOLDER_ENTRIES
}

/// Whether an engine's IPv6 flow and NAT maps are the placeholders of a
/// runtime without IPv6 rules (config `kernel_ipv6_maps` off): flows_v6
/// and every other IPv6 flow and NAT map present (`other_v6`, active and
/// old banks) hold one entry while flows_v4 holds more. Arguments are
/// max_entries, None for a map the object lacks.
pub fn kernel_ipv6_maps_are_placeholders(flows_v4: Option<u32>, flows_v6: Option<u32>, other_v6: &[Option<u32>]) -> bool {
    let Some(flows_v6) = flows_v6 else { return false };
    kernel_map_is_placeholder(flows_v6)
        && other_v6.iter().flatten().all(|c| kernel_map_is_placeholder(*c))
        && flows_v4.is_none_or(|c| !kernel_map_is_placeholder(c))
}

/// Whether an engine's IPv6 maps are sized for IPv6 rules: rules_v6 and
/// flows_v6 hold more than a placeholder, and nat_ports_v6 too unless
/// nat_ports_v4 is a placeholder as well (an engine without NAT). None for
/// an object without rules_v6 or flows_v6. Arguments are max_entries.
pub fn kernel_ipv6_maps_sized(rules_v6: Option<u32>, flows_v6: Option<u32>, nat_v4: Option<u32>, nat_v6: Option<u32>) -> Option<bool> {
    let (rules_v6, flows_v6) = (rules_v6?, flows_v6?);
    let nat_sized = nat_v6.is_none_or(|c| !kernel_map_is_placeholder(c)) || nat_v4.is_none_or(kernel_map_is_placeholder);
    Some(!kernel_map_is_placeholder(rules_v6) && !kernel_map_is_placeholder(flows_v6) && nat_sized)
}

/// The maintenance budget of each family (IPv4, IPv6): split in half when
/// both have flow maps to walk, else all to the one that has. The IPv6
/// maps count only when they are not placeholders (the walks see them
/// through KernelRuntimeMapRefs::without_ipv6_placeholders).
pub fn kernel_flow_maintenance_family_budgets(base_budget: i64, have_v4: bool, have_v6: bool) -> (i64, i64) {
    match (have_v4, have_v6) {
        (true, true) => {
            let v4_budget = (base_budget / 2).max(1);
            (v4_budget, base_budget - v4_budget)
        }
        (false, true) => (0, base_budget),
        _ => (base_budget, 0),
    }
}

// ---- kernel_capacity_linux.go ----

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use anyhow::Result;
    use veer_ebpf::{CollectionSpec, Map};
    use veer_sys::kernelcap::capacity as kernelcap;

    use super::current_kernel_adaptive_map_profile;
    use crate::kernel_runtime_linux::{
        KernelRuntimeMapCountSnapshot, KERNEL_FLOWS_MAP_NAME, KERNEL_NAT_PORTS_MAP_NAME, KERNEL_RULES_MAP_NAME, KERNEL_STATS_MAP_NAME,
        KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
    };
    use crate::kernel_dualstack_maps_linux::{
        KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6,
        KERNEL_RULES_MAP_NAME_V6,
    };

    pub use pending::*;

    /// Go `kernelMapCapacities` (an alias of kernelcap.MapCapacities).
    pub type KernelMapCapacities = kernelcap::MapCapacities;

    /// The live entry counts the adaptive capacities follow (kernelcap.CountSnapshot;
    /// Go passed the whole `kernelRuntimeMapCountSnapshot` and converted it inside,
    /// here callers convert with [`to_kernel_cap_count_snapshot`]).
    pub type KernelMapCountSnapshot = kernelcap::CountSnapshot;

    /// Go `kernelOldBankPlaceholderEntries`: keeps old-bank map symbols
    /// loadable without reserving a full spare bank in steady state.
    pub const KERNEL_OLD_BANK_PLACEHOLDER_ENTRIES: i64 = kernelcap::OLD_BANK_PLACEHOLDER_ENTRIES;

    /// The maps of a spec as kernelcap's `MapSpecs` (Go passed the
    /// `*ebpf.CollectionSpec` itself).
    struct SpecMaps<'a>(&'a mut CollectionSpec);

    impl kernelcap::MapSpecs for SpecMaps<'_> {
        fn max_entries_mut(&mut self, name: &str) -> Option<&mut u32> {
            self.0.max_entries_mut(name)
        }
        fn hash_map_flags_mut(&mut self, name: &str) -> Option<&mut u32> {
            self.0.maps.get_mut(name).filter(|m| m.map_type == veer_ebpf::MapType::HASH).map(|m| &mut m.flags)
        }
    }

    /// Go `desiredKernelMapCapacitiesWithOccupancy`. `ipv6_maps`: the
    /// IPv6 rule, flow and NAT maps are sized (an IPv6 rule needs them, or
    /// config `kernel_ipv6_maps`), else they are placeholders.
    #[allow(clippy::too_many_arguments)]
    pub fn desired_kernel_map_capacities_with_occupancy(
        rules_configured_limit: i64,
        flows_configured_limit: i64,
        nat_configured_limit: i64,
        requested_entries: i64,
        counts: KernelMapCountSnapshot,
        include_nat: bool,
        adaptive_flows: bool,
        adaptive_nat: bool,
        ipv6_maps: bool,
    ) -> KernelMapCapacities {
        kernelcap::desired_map_capacities_with_occupancy(
            rules_configured_limit,
            flows_configured_limit,
            nat_configured_limit,
            requested_entries,
            counts,
            include_nat,
            adaptive_flows,
            adaptive_nat,
            ipv6_maps,
            current_kernel_adaptive_map_profile(),
        )
    }

    /// Go `applyKernelMapCapacitiesWithOccupancy`.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_kernel_map_capacities_with_occupancy(
        spec: &mut CollectionSpec,
        rules_configured_limit: i64,
        flows_configured_limit: i64,
        nat_configured_limit: i64,
        requested_entries: i64,
        counts: KernelMapCountSnapshot,
        include_nat: bool,
        adaptive_flows: bool,
        adaptive_nat: bool,
        ipv6_maps: bool,
    ) -> Result<KernelMapCapacities> {
        kernelcap::apply_map_capacities_with_occupancy(
            &mut SpecMaps(spec),
            rules_configured_limit,
            flows_configured_limit,
            nat_configured_limit,
            requested_entries,
            counts,
            include_nat,
            adaptive_flows,
            adaptive_nat,
            ipv6_maps,
            current_kernel_adaptive_map_profile(),
            &kernel_cap_map_names(),
        )
    }

    /// Writes capacities worked out before into the spec's maps, and how the
    /// flow and NAT maps take memory (not in Go).
    pub fn apply_kernel_map_capacities(spec: &mut CollectionSpec, c: &KernelMapCapacities, include_nat: bool) -> Result<()> {
        let names = kernel_cap_map_names();
        kernelcap::apply_map_capacities(&mut SpecMaps(spec), c, include_nat, &names)?;
        kernelcap::apply_map_allocation(&mut SpecMaps(spec), current_kernel_adaptive_map_profile().on_demand, &names);
        Ok(())
    }

    /// A growth of the flow and NAT maps the memory did not give
    /// (kernelcap::MapGrowthMemory). Not in Go.
    pub type KernelMapGrowthMemory = kernelcap::MapGrowthMemory;

    /// kernelcap::hold_map_growth_to_memory with this host's MemAvailable and
    /// memory: `desired`, or the flow and NAT capacities of `actual` when the
    /// maps of `desired` would not leave enough memory available. `layout`
    /// gives the layouts of the maps to create (from the spec, or the loaded
    /// collection). Not in Go.
    pub fn hold_kernel_map_growth_to_memory(
        actual: &KernelMapCapacities,
        desired: KernelMapCapacities,
        include_nat: bool,
        layout: &dyn Fn(&str) -> Option<kernelcap::MapLayout>,
    ) -> (KernelMapCapacities, Option<KernelMapGrowthMemory>) {
        let profile = current_kernel_adaptive_map_profile();
        // The new bank allocates as the profile says, whatever the maps it
        // replaces do (a predecessor's preallocated ones).
        let layout = |name: &str| {
            layout(name).map(|mut layout| {
                if profile.on_demand {
                    layout.flags |= kernelcap::BPF_F_NO_PREALLOC;
                }
                layout
            })
        };
        kernelcap::hold_map_growth_to_memory(actual, desired, include_nat, &kernel_cap_map_names(), &layout, &super::kernel_available_memory, profile.total_memory_bytes)
    }

    /// The layouts of a spec's maps, for [`hold_kernel_map_growth_to_memory`].
    pub fn kernel_spec_map_layout(spec: &CollectionSpec) -> impl Fn(&str) -> Option<kernelcap::MapLayout> + '_ {
        |name| spec.map(name).map(|m| kernelcap::MapLayout { key_size: m.key_size, value_size: m.value_size, flags: m.flags })
    }

    /// The layouts of a loaded collection's maps.
    pub fn kernel_collection_map_layout(coll: &veer_ebpf::Collection) -> impl Fn(&str) -> Option<kernelcap::MapLayout> + '_ {
        |name| coll.maps.get(name).map(|m| kernelcap::MapLayout { key_size: m.key_size(), value_size: m.value_size(), flags: m.flags() })
    }

    /// Whether the engine's IPv6 rule, flow and NAT maps are sized: config
    /// `kernel_ipv6_maps`, or an IPv6 rule among the prepared ones.
    pub fn kernel_ipv6_maps_wanted(configured: bool, prepared_include_ipv6: bool) -> bool {
        configured || prepared_include_ipv6
    }

    /// Go `kernelMapReusableWithCapacity`.
    pub fn kernel_map_reusable_with_capacity(m: Option<&Map>, desired_limit: i64) -> bool {
        kernelcap::map_reusable_with_capacity(m.map(|m| m.max_entries()), desired_limit)
    }

    /// Go `toKernelCapCountSnapshot`.
    pub fn to_kernel_cap_count_snapshot(counts: &KernelRuntimeMapCountSnapshot) -> kernelcap::CountSnapshot {
        kernelcap::CountSnapshot { flows_entries: counts.flows_entries, nat_entries: counts.nat_entries }
    }

    /// Go `kernelCapMapNames`.
    pub fn kernel_cap_map_names() -> kernelcap::MapNames {
        kernelcap::MapNames {
            rules: KERNEL_RULES_MAP_NAME.into(),
            stats: KERNEL_STATS_MAP_NAME.into(),
            rules_v6: KERNEL_RULES_MAP_NAME_V6.into(),
            flows: KERNEL_FLOWS_MAP_NAME.into(),
            flows_v6: KERNEL_FLOWS_MAP_NAME_V6.into(),
            tc_flows_old_v4: KERNEL_TC_FLOWS_OLD_MAP_NAME_V4.into(),
            tc_flows_old_v6: KERNEL_TC_FLOWS_OLD_MAP_NAME_V6.into(),
            xdp_flows_old_v4: KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4.into(),
            xdp_flows_old_v6: KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6.into(),
            nat_ports: KERNEL_NAT_PORTS_MAP_NAME.into(),
            nat_ports_v6: KERNEL_NAT_PORTS_MAP_NAME_V6.into(),
            tc_nat_ports_old_v4: KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4.into(),
            tc_nat_ports_old_v6: KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6.into(),
            nat_peers: KERNEL_NAT_PEERS_MAP_NAME_V4.into(),
            nat_peers_v6: KERNEL_NAT_PEERS_MAP_NAME_V6.into(),
            tc_nat_peers_old_v4: KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4.into(),
            tc_nat_peers_old_v6: KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6.into(),
        }
    }

    /// Items of other groups' files this module uses (the XDP old-bank map
    /// names, ported in kernel_runtime_xdp_linux.rs).
    pub mod pending {
        pub use crate::kernel_runtime_xdp_linux::{KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6};
    }

    #[cfg(test)]
    mod tests {
        //! kernel_capacity_linux_test.go.
        use std::collections::BTreeMap;

        use super::super::{with_kernel_adaptive_map_profile_for_test, with_kernel_available_memory_for_test, KernelAdaptiveMapProfile};
        use super::*;
        use crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT;

        /// A spec with only these (empty) maps, as Go's literal specs; None
        /// when the tc object was not embedded.
        fn spec_with_maps(names: &[&str]) -> Option<CollectionSpec> {
            if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
                eprintln!("skipped: forward-tc-bpf.o was not embedded");
                return None;
            }
            let mut spec = CollectionSpec::from_bytes(&EMBEDDED_FORWARD_TC_OBJECT.get()).unwrap();
            let template = spec.maps.values().next().unwrap().clone();
            spec.maps = names
                .iter()
                .map(|name| (name.to_string(), veer_ebpf::MapSpec { name: name.to_string(), max_entries: 0, ..template.clone() }))
                .collect::<BTreeMap<_, _>>();
            Some(spec)
        }

        fn max(spec: &CollectionSpec, name: &str) -> i64 {
            spec.maps[name].max_entries as i64
        }

        const OLD: i64 = KERNEL_OLD_BANK_PLACEHOLDER_ENTRIES;

        // TestApplyKernelMapCapacitiesWithOccupancySetsOptionalIPv6Maps.
        #[test]
        fn apply_sets_optional_ipv6_maps() {
            let Some(mut spec) = spec_with_maps(&[
                KERNEL_RULES_MAP_NAME,
                KERNEL_RULES_MAP_NAME_V6,
                KERNEL_STATS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME_V6,
                KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
                KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
                KERNEL_NAT_PORTS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME_V6,
                KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
                KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
            ]) else {
                return;
            };
            let c = apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), true, false, false, true).unwrap();
            assert!(c.rules > 0 && c.flows > 0 && c.nat_ports > 0, "{c:?}");
            for (name, want) in [
                (KERNEL_RULES_MAP_NAME, c.rules),
                (KERNEL_RULES_MAP_NAME_V6, c.rules),
                (KERNEL_FLOWS_MAP_NAME, c.flows),
                (KERNEL_FLOWS_MAP_NAME_V6, c.flows),
                (KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, OLD),
                (KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, OLD),
                (KERNEL_NAT_PORTS_MAP_NAME, c.nat_ports),
                (KERNEL_NAT_PORTS_MAP_NAME_V6, c.nat_ports),
                (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, OLD),
                (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, OLD),
            ] {
                assert_eq!(max(&spec, name), want, "{name}");
            }
            assert_eq!(c, desired_kernel_map_capacities_with_occupancy(0, 0, 0, 64, KernelMapCountSnapshot::default(), true, false, false, true));
        }

        // TestApplyKernelMapCapacitiesWithOccupancySetsOptionalXDPFlowBanks.
        #[test]
        fn apply_sets_optional_xdp_flow_banks() {
            let Some(mut spec) = spec_with_maps(&[
                KERNEL_RULES_MAP_NAME,
                KERNEL_STATS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
                KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
            ]) else {
                return;
            };
            apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), false, false, false, true).unwrap();
            assert_eq!(max(&spec, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4), OLD);
            assert_eq!(max(&spec, KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6), OLD);
        }

        // The active flow and NAT maps of the TC object take memory per entry
        // with an on-demand profile; the rule maps and old banks keep the
        // object's flags; without it all of them do. Not in Go.
        #[test]
        fn on_demand_profiles_make_the_active_flow_and_nat_maps_allocate_per_entry() {
            if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
                eprintln!("skipped: forward-tc-bpf.o was not embedded");
                return;
            }
            let object = CollectionSpec::from_bytes(&EMBEDDED_FORWARD_TC_OBJECT.get()).unwrap();
            let c = KernelMapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true };
            let active = [
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME_V6,
                KERNEL_NAT_PORTS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME_V6,
                KERNEL_NAT_PEERS_MAP_NAME_V4,
                KERNEL_NAT_PEERS_MAP_NAME_V6,
            ];
            let kept = [KERNEL_RULES_MAP_NAME, KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4];
            let no_prealloc = kernelcap::BPF_F_NO_PREALLOC;
            for on_demand in [true, false] {
                let profile = KernelAdaptiveMapProfile { on_demand, ..super::super::default_kernel_adaptive_map_profile() };
                let mut spec = object.clone();
                with_kernel_adaptive_map_profile_for_test(profile, || apply_kernel_map_capacities(&mut spec, &c, true)).unwrap();
                for name in active {
                    assert_eq!(spec.maps[name].flags & no_prealloc != 0, on_demand, "{name}, on_demand {on_demand}");
                    assert_eq!(spec.maps[name].flags & !no_prealloc, object.maps[name].flags & !no_prealloc, "{name}: other flags");
                }
                for name in kept {
                    assert_eq!(spec.maps[name].flags, object.maps[name].flags, "{name}, on_demand {on_demand}");
                }
            }
        }

        // A growth to maps that allocate per entry needs only their buckets,
        // whatever the maps it replaces did.
        #[test]
        fn growth_to_on_demand_maps_counts_their_buckets() {
            let actual = KernelMapCapacities { rules: 64, flows: 4096, nat_ports: 2048, ipv6: false };
            let desired = KernelMapCapacities { flows: 1 << 20, nat_ports: 1 << 19, ..actual };
            let preallocated = |_: &str| Some(kernelcap::MapLayout { key_size: 20, value_size: 104, flags: 0 });
            // flows_v4 2^20 buckets, nat_ports_v4 and nat_peers_v4 2^19
            // each, 16 bytes a bucket, and the three IPv6 placeholders one.
            let buckets = ((1u64 << 20) + (1 << 20) + 3) * 16;
            let reserve = kernelcap::map_growth_memory_reserve(1 << 30);
            let profile = |on_demand| KernelAdaptiveMapProfile { total_memory_bytes: 1 << 30, on_demand, ..super::super::default_kernel_adaptive_map_profile() };
            with_kernel_available_memory_for_test(buckets + reserve, || {
                let grown = with_kernel_adaptive_map_profile_for_test(profile(true), || hold_kernel_map_growth_to_memory(&actual, desired, true, &preallocated));
                assert_eq!(grown, (desired, None));
                let (held, short) = with_kernel_adaptive_map_profile_for_test(profile(false), || hold_kernel_map_growth_to_memory(&actual, desired, true, &preallocated));
                assert_eq!((held.flows, held.nat_ports), (actual.flows, actual.nat_ports));
                assert!(short.is_some_and(|short| short.needed > 8 * buckets), "{short:?}");
            });
        }

        // TestApplyKernelMapCapacitiesWithOccupancyAllowsSpecWithoutIPv6Maps.
        #[test]
        fn apply_allows_spec_without_ipv6_maps() {
            let Some(mut spec) = spec_with_maps(&[
                KERNEL_RULES_MAP_NAME,
                KERNEL_STATS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME,
                KERNEL_TC_FLOWS_OLD_MAP_NAME_V4,
                KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
            ]) else {
                return;
            };
            apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 32, KernelMapCountSnapshot::default(), true, false, false, true).unwrap();
            let mut missing = spec.clone();
            missing.maps.remove(KERNEL_RULES_MAP_NAME);
            let err = apply_kernel_map_capacities_with_occupancy(&mut missing, 0, 0, 0, 32, KernelMapCountSnapshot::default(), true, false, false, true).unwrap_err();
            assert_eq!(format!("{err:#}"), "kernel collection spec is missing map \"rules_v4\"");
        }

        // TestApplyKernelMapCapacitiesWithOccupancySizesNATPeerMaps.
        #[test]
        fn apply_sizes_nat_peer_maps() {
            let names = [
                KERNEL_RULES_MAP_NAME,
                KERNEL_STATS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME_V6,
                KERNEL_NAT_PEERS_MAP_NAME_V4,
                KERNEL_NAT_PEERS_MAP_NAME_V6,
                KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4,
                KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6,
            ];
            let Some(mut spec) = spec_with_maps(&names) else { return };
            let c = apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), true, false, false, true).unwrap();
            for (name, want) in [
                (KERNEL_NAT_PEERS_MAP_NAME_V4, c.nat_ports),
                (KERNEL_NAT_PEERS_MAP_NAME_V6, c.nat_ports),
                (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, OLD),
                (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, OLD),
            ] {
                assert_eq!(max(&spec, name), want, "with NAT: {name}");
            }
            let Some(mut spec) = spec_with_maps(&names) else { return };
            apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), false, false, false, true).unwrap();
            for name in [KERNEL_NAT_PEERS_MAP_NAME_V4, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6] {
                assert_eq!(max(&spec, name), OLD, "without NAT: {name}");
            }
        }

        // The IPv6 rule, flow and NAT maps hold one entry while no IPv6 rule
        // needs them; the IPv4 maps and the old banks are as before.
        #[test]
        fn apply_keeps_ipv6_maps_placeholders_until_wanted() {
            let names = [
                KERNEL_RULES_MAP_NAME,
                KERNEL_RULES_MAP_NAME_V6,
                KERNEL_STATS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME,
                KERNEL_FLOWS_MAP_NAME_V6,
                KERNEL_TC_FLOWS_OLD_MAP_NAME_V6,
                KERNEL_NAT_PORTS_MAP_NAME,
                KERNEL_NAT_PORTS_MAP_NAME_V6,
                KERNEL_NAT_PEERS_MAP_NAME_V4,
                KERNEL_NAT_PEERS_MAP_NAME_V6,
            ];
            let Some(mut spec) = spec_with_maps(&names) else { return };
            let c = apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), true, false, false, false).unwrap();
            assert!(!c.ipv6);
            for name in [KERNEL_RULES_MAP_NAME_V6, KERNEL_FLOWS_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6, KERNEL_NAT_PEERS_MAP_NAME_V6, KERNEL_TC_FLOWS_OLD_MAP_NAME_V6] {
                assert_eq!(max(&spec, name), OLD, "{name}");
            }
            for (name, want) in [(KERNEL_RULES_MAP_NAME, c.rules), (KERNEL_FLOWS_MAP_NAME, c.flows), (KERNEL_NAT_PORTS_MAP_NAME, c.nat_ports), (KERNEL_NAT_PEERS_MAP_NAME_V4, c.nat_ports)] {
                assert_eq!(max(&spec, name), want, "{name}");
            }
            let Some(mut spec) = spec_with_maps(&names) else { return };
            let c = apply_kernel_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 64, KernelMapCountSnapshot::default(), true, false, false, true).unwrap();
            assert!(c.ipv6);
            for (name, want) in [
                (KERNEL_RULES_MAP_NAME_V6, c.rules),
                (KERNEL_FLOWS_MAP_NAME_V6, c.flows),
                (KERNEL_NAT_PORTS_MAP_NAME_V6, c.nat_ports),
                (KERNEL_NAT_PEERS_MAP_NAME_V6, c.nat_ports),
                (KERNEL_TC_FLOWS_OLD_MAP_NAME_V6, OLD),
            ] {
                assert_eq!(max(&spec, name), want, "{name}");
            }
        }

        #[test]
        fn adaptive_counts_raise_the_flows_capacity() {
            use crate::kernel_capacity::{
                kernel_adaptive_map_profile_for_total_memory, with_kernel_adaptive_map_profile_for_test, KERNEL_FLOWS_MAP_ADAPTIVE_MAX_LIMIT,
            };
            // As far as the host's memory allows; a configured limit stays.
            for (memory, flows) in [(1u64 << 30, 262144), (4 << 30, 524288), (16 << 30, KERNEL_FLOWS_MAP_ADAPTIVE_MAX_LIMIT)] {
                with_kernel_adaptive_map_profile_for_test(kernel_adaptive_map_profile_for_total_memory(memory), || {
                    let counts = KernelMapCountSnapshot { flows_entries: 900_000, nat_entries: 450_000 };
                    let c = desired_kernel_map_capacities_with_occupancy(0, 0, 0, 1, counts, true, true, true, true);
                    assert_eq!((c.flows, c.nat_ports), (flows, flows / 2), "{memory}");
                    let c = desired_kernel_map_capacities_with_occupancy(0, 2097152, 1048576, 1, counts, true, false, false, true);
                    assert_eq!((c.flows, c.nat_ports), (2097152, 1048576), "{memory}");
                });
            }
            assert!(!kernel_map_reusable_with_capacity(None, 1));
        }
    }
}

#[cfg(test)]
mod tests {
    //! kernel_capacity_test.go.
    use super::*;

    #[test]
    fn effective_kernel_rules_map_limit_adaptive() {
        for (name, configured, requested, want) in [
            ("default floor", 0, 0, KERNEL_RULES_MAP_BASE_LIMIT),
            ("keep base bucket", 0, 20000, 32768),
            ("next bucket", 0, 40000, 65536),
            ("adaptive ceiling", 0, 300000, KERNEL_RULES_MAP_ADAPTIVE_MAX_LIMIT),
            ("fixed override", 20000, 5000, 20000),
        ] {
            assert_eq!(effective_kernel_rules_map_limit(configured, requested), want, "{name}");
        }
    }

    #[test]
    fn kernel_rules_capacity_reason_texts() {
        assert_eq!(kernel_rules_capacity_reason(0, 300000), "adaptive kernel rules map capacity 262144 is lower than requested entries 300000");
        assert_eq!(kernel_rules_capacity_reason(20000, 30000), "kernel rules map capacity 20000 is lower than requested entries 30000");
    }

    #[test]
    fn kernel_egress_nat_auto_map_floors_follow_the_profile() {
        with_kernel_adaptive_map_profile_for_test(default_kernel_adaptive_map_profile(), || {
            assert_eq!(kernel_egress_nat_auto_map_floors(0, 0, false), (0, 0));
            assert_eq!(kernel_egress_nat_auto_map_floors(0, 0, true), (KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR, KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR / 2));
            assert_eq!(kernel_egress_nat_auto_map_floors(524288, 0, true), (524288, 262144));
            assert_eq!(kernel_egress_nat_auto_map_floors(2097152, 0, true), (2097152, KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR));
            assert_eq!(kernel_egress_nat_auto_map_floors(131072, 131072, true), (131072, 131072));
        });
    }

    #[test]
    fn adaptive_kernel_map_limit_for_live_entries_rounds_up() {
        let (base, max) = (KERNEL_FLOWS_MAP_BASE_LIMIT, KERNEL_FLOWS_MAP_ADAPTIVE_MAX_LIMIT);
        assert_eq!(adaptive_kernel_map_limit_for_live_entries(0, base, max), 0);
        assert_eq!(adaptive_kernel_map_limit_for_live_entries(180000, base, max), base);
        assert_eq!(adaptive_kernel_map_limit_for_live_entries(200000, base, max), 524288);
        assert_eq!(adaptive_kernel_map_limit_for_live_entries(900000, base, max), max);
    }

    #[test]
    fn kernel_adaptive_map_profile_for_total_memory_tiers() {
        for (name, total, flows, nat, floor, max) in [
            ("unknown defaults", 0u64, 262144, 131072, 262144, 1048576),
            ("tiny memory", 230 << 20, 16384, 8192, 16384, 32768),
            ("low memory", 480 << 20, 32768, 16384, 32768, 65536),
            ("small memory", (1 << 30) + (512 << 20), 65536, 32768, 65536, 262144),
            ("mid memory", 4 << 30, 131072, 65536, 131072, 524288),
            ("large memory", 8 << 30, 262144, 131072, 262144, 1048576),
        ] {
            let got = kernel_adaptive_map_profile_for_total_memory(total);
            assert_eq!((got.flows_base_limit, got.nat_base_limit, got.egress_nat_auto_floor), (flows, nat, floor), "{name}");
            assert_eq!((got.flows_adaptive_max_limit, got.nat_adaptive_max_limit), (max, max), "{name}");
        }
    }

    #[test]
    fn kernel_adaptive_map_profile_names() {
        let profile = |total_memory_bytes: u64, flows: i64, nat: i64, floor: i64| KernelAdaptiveMapProfile {
            total_memory_bytes,
            flows_base_limit: flows,
            nat_base_limit: nat,
            egress_nat_auto_floor: floor,
            ..Default::default()
        };
        for (name, profile, want) in [
            ("default", profile(0, KERNEL_FLOWS_MAP_BASE_LIMIT, KERNEL_NAT_MAP_BASE_LIMIT, KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR), KERNEL_ADAPTIVE_MAP_PROFILE_DEFAULT),
            ("tiny", profile(230 << 20, 16384, 8192, 16384), KERNEL_ADAPTIVE_MAP_PROFILE_TINY),
            ("low", profile(480 << 20, 32768, 16384, 32768), KERNEL_ADAPTIVE_MAP_PROFILE_LOW),
            ("small", profile(1 << 30, 65536, 32768, 65536), KERNEL_ADAPTIVE_MAP_PROFILE_SMALL),
            ("medium", profile(4 << 30, 131072, 65536, 131072), KERNEL_ADAPTIVE_MAP_PROFILE_MEDIUM),
            ("large", profile(16 << 30, KERNEL_FLOWS_MAP_BASE_LIMIT, KERNEL_NAT_MAP_BASE_LIMIT, KERNEL_EGRESS_NAT_AUTO_MAP_FLOOR), KERNEL_ADAPTIVE_MAP_PROFILE_LARGE),
            ("custom", profile(0, 196608, 131072, 98304), KERNEL_ADAPTIVE_MAP_PROFILE_CUSTOM),
        ] {
            assert_eq!(kernel_adaptive_map_profile_name(&profile), want, "{name}");
        }
    }

    #[test]
    fn ipv6_maps_are_placeholders_only_as_a_whole() {
        let p = Some(1u32);
        let big = Some(262144u32);
        // A runtime without IPv6 rules: every IPv6 flow and NAT map holds one entry.
        assert!(kernel_ipv6_maps_are_placeholders(big, p, &[p, p, p, p, p]));
        assert!(kernel_ipv6_maps_are_placeholders(big, p, &[None, p, None]), "absent maps do not count");
        // Sized, or an old IPv6 bank that still holds the flows of sized maps.
        assert!(!kernel_ipv6_maps_are_placeholders(big, big, &[p, big, p]));
        assert!(!kernel_ipv6_maps_are_placeholders(big, p, &[big, p, p]));
        assert!(!kernel_ipv6_maps_are_placeholders(big, p, &[p, p, p, big]));
        // No IPv6 maps, or IPv4 maps as small (a configured limit of one).
        assert!(!kernel_ipv6_maps_are_placeholders(big, None, &[p]));
        assert!(!kernel_ipv6_maps_are_placeholders(p, p, &[p]));
        assert!(kernel_ipv6_maps_are_placeholders(None, p, &[]));
    }

    #[test]
    fn ipv6_maps_sized_follows_rules_flows_and_nat() {
        let p = Some(1u32);
        let big = Some(65536u32);
        assert_eq!(kernel_ipv6_maps_sized(big, big, big, big), Some(true));
        assert_eq!(kernel_ipv6_maps_sized(p, p, big, p), Some(false), "placeholders");
        // The draining case: fresh rules, a kept placeholder flow map.
        assert_eq!(kernel_ipv6_maps_sized(big, p, big, p), Some(false));
        // NAT: a placeholder IPv6 NAT map counts only when IPv4 NAT is sized.
        assert_eq!(kernel_ipv6_maps_sized(big, big, big, p), Some(false));
        assert_eq!(kernel_ipv6_maps_sized(big, big, p, p), Some(true), "an engine without NAT");
        assert_eq!(kernel_ipv6_maps_sized(big, big, None, None), Some(true));
        assert_eq!(kernel_ipv6_maps_sized(None, big, big, big), None, "an object without IPv6 maps");
        assert_eq!(kernel_ipv6_maps_sized(big, None, big, big), None);
    }

    #[test]
    fn maintenance_budget_goes_to_ipv4_while_ipv6_maps_are_placeholders() {
        // Placeholders are left out of the walked maps, so the IPv6 family
        // has no flow map and IPv4 gets the whole budget.
        assert_eq!(kernel_flow_maintenance_family_budgets(4096, true, false), (4096, 0));
        assert_eq!(kernel_flow_maintenance_family_budgets(4096, true, true), (2048, 2048));
        assert_eq!(kernel_flow_maintenance_family_budgets(4096, false, true), (0, 4096));
        assert_eq!(kernel_flow_maintenance_family_budgets(4096, false, false), (4096, 0));
        assert_eq!(kernel_flow_maintenance_family_budgets(1, true, true), (1, 0));
    }

    #[test]
    fn maps_allocate_per_entry_from_linux_6_6_unless_preallocated() {
        for (preallocate, release, want) in [
            (false, "6.12.0-1-amd64", true),
            (false, "6.6.58", true),
            (false, "6.5.0-35-generic", false),
            (false, "5.15.0-203-generic", false),
            (false, "unknown-kernel", false),
            (true, "6.12.0-1-amd64", false),
        ] {
            assert_eq!(kernel_maps_on_demand(preallocate, release), want, "preallocate {preallocate}, {release}");
        }
    }

    #[test]
    fn effective_kernel_map_limits_use_adaptive_startup_profile() {
        let profile = KernelAdaptiveMapProfile { total_memory_bytes: 0, flows_base_limit: 65536, nat_base_limit: 32768, egress_nat_auto_floor: 65536, ..Default::default() };
        with_kernel_adaptive_map_profile_for_test(profile, || {
            assert_eq!(effective_kernel_flows_map_limit(0, 1), 65536);
            assert_eq!(effective_kernel_nat_map_limit(0, 65536, 1), 32768);
            assert_eq!(kernel_egress_nat_auto_map_floors(0, 0, true), (65536, 32768));
            assert_eq!(effective_kernel_flows_map_limit(131072, 1), 131072);
            assert_eq!(effective_kernel_nat_map_limit(131072, 65536, 1), 131072);
            assert_eq!(kernel_adaptive_egress_nat_auto_map_floor(), 65536);
        });
    }
}
