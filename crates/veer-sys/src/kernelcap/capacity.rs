//! Port of internal/kernelcap/capacity.go and capacity_linux.go: the sizes
//! of the kernel dataplane's maps, fixed by config or adapted to the rules,
//! the live entries and the host's memory.
//!
//! Not as in Go: without a configured limit the NAT maps hold half as many
//! entries as the flow map ([`nat_map_limit_for_flows`]); Go gave both the
//! same size. And how far the maps grow by themselves depends on the host's
//! memory ([`AdaptiveMapProfile::flows_adaptive_max_limit`]); Go let every
//! host grow them to 1048576 entries.

use anyhow::{anyhow, Result};

pub const RULES_MAP_BASE_LIMIT: i64 = 16384;
pub const RULES_MAP_ADAPTIVE_MAX_LIMIT: i64 = 262144;
pub const FLOWS_MAP_BASE_LIMIT: i64 = 262144;
/// How far a flow map without a configured limit grows on a host with
/// [`ADAPTIVE_MAP_MEMORY_TIER_LARGE`] of memory or more, or of unknown size.
/// Below that the limits after it apply; this one and the small and medium
/// ones are four times the tier's base. The maps are preallocated hash
/// maps, so a size costs its memory at once: an engine's flow and NAT maps
/// take 292 bytes per flow entry for IPv4 and 396 for IPv6 (measured on
/// 6.12). At this limit that is 292 MiB, or 688 MiB with both, more than a
/// small host can give.
pub const FLOWS_MAP_ADAPTIVE_MAX_LIMIT: i64 = 1048576;
/// Below [`ADAPTIVE_MAP_MEMORY_TIER_TINY`] (hosts sold with 256 MB): 9 MiB,
/// or 22 MiB with IPv6; twice the tier's base, as is the next one.
pub const FLOWS_MAP_ADAPTIVE_MAX_LIMIT_TINY: i64 = 32768;
/// Below [`ADAPTIVE_MAP_MEMORY_TIER_LOW`] (512 MB): 18 MiB, or 43 MiB with
/// IPv6.
pub const FLOWS_MAP_ADAPTIVE_MAX_LIMIT_LOW: i64 = 65536;
/// Below [`ADAPTIVE_MAP_MEMORY_TIER_SMALL`]: 73 MiB, or 172 MiB with IPv6.
pub const FLOWS_MAP_ADAPTIVE_MAX_LIMIT_SMALL: i64 = 262144;
/// Below [`ADAPTIVE_MAP_MEMORY_TIER_LARGE`]: 146 MiB, or 344 MiB with IPv6.
pub const FLOWS_MAP_ADAPTIVE_MAX_LIMIT_MEDIUM: i64 = 524288;
pub const FLOWS_MAP_PER_ENTRY_FACTOR: i64 = 4;
/// Every NAT mapping, an exclusive NAT port as well as one on a shared port,
/// belongs to one flow, which has two entries in the flow map: the front
/// entry and the reply entry (a full-cone mapping has the same two, for any
/// number of remotes). So NAT maps of half the flow map's size hold a
/// mapping for every flow the flow map has room for.
pub const FLOW_ENTRIES_PER_NAT_MAPPING: i64 = 2;
pub const NAT_MAP_BASE_LIMIT: i64 = FLOWS_MAP_BASE_LIMIT / FLOW_ENTRIES_PER_NAT_MAPPING;
/// How far NAT maps without a configured limit grow with their live
/// entries. An adaptive flow map keeps them at half its own limit, so these
/// decide only under a configured flow limit above the host's adaptive one.
pub const NAT_MAP_ADAPTIVE_MAX_LIMIT: i64 = 1048576;
pub const NAT_MAP_ADAPTIVE_MAX_LIMIT_TINY: i64 = 32768;
pub const NAT_MAP_ADAPTIVE_MAX_LIMIT_LOW: i64 = 65536;
pub const NAT_MAP_ADAPTIVE_MAX_LIMIT_SMALL: i64 = 262144;
pub const NAT_MAP_ADAPTIVE_MAX_LIMIT_MEDIUM: i64 = 524288;
pub const EGRESS_NAT_AUTO_MAP_FLOOR: i64 = 262144;
pub const ADAPTIVE_MAP_TARGET_USAGE_PCT: i64 = 75;

/// The memory the kernel reports is what is left after its own reservations:
/// about 230 MiB on a host sold with 256 MB, 480 MiB with 512 MB and 960 MiB
/// with 1 GB. The two low tiers sit between those.
pub const ADAPTIVE_MAP_MEMORY_TIER_TINY: u64 = 384 << 20;
pub const ADAPTIVE_MAP_MEMORY_TIER_LOW: u64 = 768 << 20;
pub const ADAPTIVE_MAP_MEMORY_TIER_SMALL: u64 = 2 << 30;
pub const ADAPTIVE_MAP_MEMORY_TIER_LARGE: u64 = 8 << 30;

/// The rule maps' starting size in the two low tiers. The rule, IPv6 rule
/// and per-CPU statistics maps take about 9 MiB at RULES_MAP_BASE_LIMIT on
/// four CPUs, more than the flow maps of such a host; a home router has a
/// few dozen rules. The maps still grow with the rules up to
/// RULES_MAP_ADAPTIVE_MAX_LIMIT.
pub const RULES_MAP_BASE_LIMIT_TINY: i64 = 2048;
pub const RULES_MAP_BASE_LIMIT_LOW: i64 = 4096;

pub const ADAPTIVE_MAP_PROFILE_DEFAULT: &str = "default";
pub const ADAPTIVE_MAP_PROFILE_TINY: &str = "tiny";
pub const ADAPTIVE_MAP_PROFILE_LOW: &str = "low";
pub const ADAPTIVE_MAP_PROFILE_SMALL: &str = "small";
pub const ADAPTIVE_MAP_PROFILE_MEDIUM: &str = "medium";
pub const ADAPTIVE_MAP_PROFILE_LARGE: &str = "large";
pub const ADAPTIVE_MAP_PROFILE_CUSTOM: &str = "custom";

/// Go `kernelcap.AdaptiveMapProfile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AdaptiveMapProfile {
    pub total_memory_bytes: u64,
    pub flows_base_limit: i64,
    pub nat_base_limit: i64,
    pub egress_nat_auto_floor: i64,
    /// The largest size the flow maps take by themselves, for many rules or
    /// many live flows. A configured limit is not held to it. 0, as in a
    /// profile written without it, is FLOWS_MAP_ADAPTIVE_MAX_LIMIT.
    pub flows_adaptive_max_limit: i64,
    /// The same for the NAT maps (NAT_MAP_ADAPTIVE_MAX_LIMIT).
    pub nat_adaptive_max_limit: i64,
    /// The size the rule maps start at; 0 is RULES_MAP_BASE_LIMIT. They grow
    /// with the rules up to RULES_MAP_ADAPTIVE_MAX_LIMIT on every host.
    pub rules_base_limit: i64,
    /// The flow and NAT maps take memory for an entry when it is added
    /// (BPF_F_NO_PREALLOC, [`apply_map_allocation`]), so a size costs only
    /// its buckets until entries fill it: they start at the sizes they may
    /// grow to and are never rebuilt larger, which for a while holds the
    /// old maps and the new ones. The bases above stay the tier's; the
    /// capacities use the adaptive maximums in their place. Not in Go.
    pub on_demand: bool,
}

pub fn default_adaptive_map_profile() -> AdaptiveMapProfile {
    AdaptiveMapProfile {
        total_memory_bytes: 0,
        flows_base_limit: FLOWS_MAP_BASE_LIMIT,
        nat_base_limit: NAT_MAP_BASE_LIMIT,
        egress_nat_auto_floor: EGRESS_NAT_AUTO_MAP_FLOOR,
        flows_adaptive_max_limit: FLOWS_MAP_ADAPTIVE_MAX_LIMIT,
        nat_adaptive_max_limit: NAT_MAP_ADAPTIVE_MAX_LIMIT,
        rules_base_limit: RULES_MAP_BASE_LIMIT,
        on_demand: false,
    }
}

/// Go `AdaptiveMapProfileForTotalMemory`: smaller bases, and smaller sizes
/// to grow to, below 2 GiB and 8 GiB of memory. Not in Go: the two tiers
/// below 768 MiB, which also start the rule maps smaller.
pub fn adaptive_map_profile_for_total_memory(total_memory_bytes: u64) -> AdaptiveMapProfile {
    let mut profile = default_adaptive_map_profile();
    profile.total_memory_bytes = total_memory_bytes;
    let known = total_memory_bytes > 0;
    let tier = if known && total_memory_bytes < ADAPTIVE_MAP_MEMORY_TIER_TINY {
        Some((16384, FLOWS_MAP_ADAPTIVE_MAX_LIMIT_TINY, NAT_MAP_ADAPTIVE_MAX_LIMIT_TINY, RULES_MAP_BASE_LIMIT_TINY))
    } else if known && total_memory_bytes < ADAPTIVE_MAP_MEMORY_TIER_LOW {
        Some((32768, FLOWS_MAP_ADAPTIVE_MAX_LIMIT_LOW, NAT_MAP_ADAPTIVE_MAX_LIMIT_LOW, RULES_MAP_BASE_LIMIT_LOW))
    } else if known && total_memory_bytes < ADAPTIVE_MAP_MEMORY_TIER_SMALL {
        Some((65536, FLOWS_MAP_ADAPTIVE_MAX_LIMIT_SMALL, NAT_MAP_ADAPTIVE_MAX_LIMIT_SMALL, RULES_MAP_BASE_LIMIT))
    } else if known && total_memory_bytes < ADAPTIVE_MAP_MEMORY_TIER_LARGE {
        Some((131072, FLOWS_MAP_ADAPTIVE_MAX_LIMIT_MEDIUM, NAT_MAP_ADAPTIVE_MAX_LIMIT_MEDIUM, RULES_MAP_BASE_LIMIT))
    } else {
        None
    };
    if let Some((base, flows_max, nat_max, rules_base)) = tier {
        profile.flows_base_limit = base;
        profile.nat_base_limit = base / FLOW_ENTRIES_PER_NAT_MAPPING;
        profile.egress_nat_auto_floor = base;
        profile.flows_adaptive_max_limit = flows_max;
        profile.nat_adaptive_max_limit = nat_max;
        profile.rules_base_limit = rules_base;
    }
    profile
}

pub fn adaptive_map_profile_name(profile: &AdaptiveMapProfile) -> &'static str {
    let mem = profile.total_memory_bytes;
    if mem > 0 && mem < ADAPTIVE_MAP_MEMORY_TIER_TINY {
        return ADAPTIVE_MAP_PROFILE_TINY;
    }
    if mem > 0 && mem < ADAPTIVE_MAP_MEMORY_TIER_LOW {
        return ADAPTIVE_MAP_PROFILE_LOW;
    }
    if mem > 0 && mem < ADAPTIVE_MAP_MEMORY_TIER_SMALL {
        return ADAPTIVE_MAP_PROFILE_SMALL;
    }
    if mem > 0 && mem < ADAPTIVE_MAP_MEMORY_TIER_LARGE {
        return ADAPTIVE_MAP_PROFILE_MEDIUM;
    }
    if mem >= ADAPTIVE_MAP_MEMORY_TIER_LARGE {
        return ADAPTIVE_MAP_PROFILE_LARGE;
    }
    let all_at_most = |v: i64| profile.flows_base_limit <= v && profile.nat_base_limit <= v && profile.egress_nat_auto_floor <= v;
    if all_at_most(16384) {
        return ADAPTIVE_MAP_PROFILE_TINY;
    }
    if all_at_most(32768) {
        return ADAPTIVE_MAP_PROFILE_LOW;
    }
    if all_at_most(65536) {
        return ADAPTIVE_MAP_PROFILE_SMALL;
    }
    if all_at_most(131072) {
        return ADAPTIVE_MAP_PROFILE_MEDIUM;
    }
    let d = default_adaptive_map_profile();
    if profile.flows_base_limit == d.flows_base_limit && profile.nat_base_limit == d.nat_base_limit && profile.egress_nat_auto_floor == d.egress_nat_auto_floor {
        return ADAPTIVE_MAP_PROFILE_DEFAULT;
    }
    ADAPTIVE_MAP_PROFILE_CUSTOM
}

/// Go `FormatAdaptiveMapTotalMemory`: "unknown", "512MiB", "1.5GiB", ...
pub fn format_adaptive_map_total_memory(total: u64) -> String {
    if total == 0 {
        return "unknown".to_string();
    }
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = total as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 10.0 || unit == 0 {
        return format!("{}{}", veer_gocompat::fmt::f_float(value, 0), UNITS[unit]);
    }
    format!("{}{}", veer_gocompat::fmt::f_float(value, 1), UNITS[unit])
}

/// Where the flow and NAT maps of this profile start, and the egress NAT
/// floor: its bases, or with [`AdaptiveMapProfile::on_demand`] the sizes
/// they may grow to. Not in Go.
pub fn adaptive_map_profile_starting_limits(profile: &AdaptiveMapProfile) -> (i64, i64, i64) {
    if !profile.on_demand {
        return (profile.flows_base_limit, profile.nat_base_limit, profile.egress_nat_auto_floor);
    }
    let normalized = normalize_adaptive_map_profile(*profile);
    (normalized.flows_base_limit, normalized.nat_base_limit, normalized.egress_nat_auto_floor)
}

/// The profile for the start log line; " maps=on_demand" ends it when the
/// flow and NAT maps allocate per entry, and then the bases are the sizes
/// the maps start at.
pub fn adaptive_map_profile_log_fields(profile: &AdaptiveMapProfile) -> String {
    let normalized = normalize_adaptive_map_profile(*profile);
    let (flows_base, nat_base, floor) = adaptive_map_profile_starting_limits(profile);
    format!(
        "map_profile={} mem={} flows_base={} nat_base={} egress_nat_floor={} rules_base={}{}",
        adaptive_map_profile_name(profile),
        format_adaptive_map_total_memory(profile.total_memory_bytes),
        flows_base,
        nat_base,
        floor,
        normalized.rules_base_limit,
        if profile.on_demand { " maps=on_demand" } else { "" }
    )
}

pub fn normalize_rules_map_limit(limit: i64) -> i64 {
    limit.max(0)
}

pub fn normalize_flows_map_limit(limit: i64) -> i64 {
    limit.max(0)
}

pub fn normalize_nat_map_limit(limit: i64) -> i64 {
    limit.max(0)
}

/// Go `EgressNATAutoMapFloors`: with egress NAT on, an unset flow limit
/// starts at the profile's floor and an unset NAT limit at what that flow
/// limit needs, at most the floor.
pub fn egress_nat_auto_map_floors(flows_configured_limit: i64, nat_configured_limit: i64, enabled: bool, profile: AdaptiveMapProfile) -> (i64, i64) {
    let profile = normalize_adaptive_map_profile(profile);
    let mut flows = normalize_flows_map_limit(flows_configured_limit);
    let mut nat = normalize_nat_map_limit(nat_configured_limit);
    if !enabled {
        return (flows, nat);
    }
    if flows == 0 {
        flows = profile.egress_nat_auto_floor;
    }
    if nat == 0 {
        nat = nat_map_limit_for_flows(flows).min(profile.egress_nat_auto_floor);
    }
    (flows, nat)
}

/// The NAT entries that the flows of a map of `flows_limit` entries can
/// need ([`FLOW_ENTRIES_PER_NAT_MAPPING`]). At least two, because a map of
/// one entry is the placeholder of an engine without NAT.
pub fn nat_map_limit_for_flows(flows_limit: i64) -> i64 {
    (flows_limit / FLOW_ENTRIES_PER_NAT_MAPPING).max(OLD_BANK_PLACEHOLDER_ENTRIES + 1)
}

/// The size a rule map takes for `requested_entries`, as far as it can grow:
/// what decides whether the rules fit. The maps start at the profile's
/// base ([`effective_rules_map_limit_for_profile`]).
pub fn effective_rules_map_limit(configured_limit: i64, requested_entries: i64) -> i64 {
    effective_rules_map_limit_for_profile(configured_limit, requested_entries, default_adaptive_map_profile())
}

/// [`effective_rules_map_limit`] from the profile's starting size (not in
/// Go).
pub fn effective_rules_map_limit_for_profile(configured_limit: i64, requested_entries: i64, profile: AdaptiveMapProfile) -> i64 {
    let configured_limit = normalize_rules_map_limit(configured_limit);
    if configured_limit > 0 {
        return configured_limit;
    }
    let base = normalize_adaptive_map_profile(profile).rules_base_limit;
    adaptive_map_limit(requested_entries, base, RULES_MAP_ADAPTIVE_MAX_LIMIT)
}

pub fn effective_flows_map_limit(configured_limit: i64, requested_entries: i64, profile: AdaptiveMapProfile) -> i64 {
    let profile = normalize_adaptive_map_profile(profile);
    let configured_limit = normalize_flows_map_limit(configured_limit);
    if configured_limit > 0 {
        return configured_limit;
    }
    let (base, max) = (profile.flows_base_limit, profile.flows_adaptive_max_limit);
    let target = scale_requested_entries(requested_entries, FLOWS_MAP_PER_ENTRY_FACTOR, max).max(base);
    adaptive_map_limit(target, base, max)
}

/// Go `EffectiveNATMapLimit`: the configured limit, else half of
/// `flows_limit`, the flow map's capacity. A flow limit configured far
/// above the size this host's flow map picks by itself does not raise the
/// NAT maps beyond that size, which is what they had before they followed
/// the flow map; from there they grow with their live entries.
pub fn effective_nat_map_limit(configured_limit: i64, flows_limit: i64, requested_entries: i64, profile: AdaptiveMapProfile) -> i64 {
    let configured_limit = normalize_nat_map_limit(configured_limit);
    if configured_limit > 0 {
        return configured_limit;
    }
    nat_map_limit_for_flows(flows_limit).min(effective_flows_map_limit(0, requested_entries, profile))
}

/// Go `AdaptiveMapLimit`: `base` doubled until it holds `requested_entries`,
/// at most `max`.
pub fn adaptive_map_limit(requested_entries: i64, base: i64, max: i64) -> i64 {
    let mut limit = base;
    if requested_entries <= limit {
        return limit;
    }
    while limit < requested_entries && limit < max {
        if limit > max / 2 {
            return max;
        }
        limit *= 2;
    }
    limit.min(max)
}

/// Go `AdaptiveMapLimitForLiveEntries`: room for `entries` at the target
/// usage, 0 for none.
pub fn adaptive_map_limit_for_live_entries(entries: i64, base: i64, max: i64) -> i64 {
    if entries <= 0 {
        return 0;
    }
    let required = requested_entries_for_target_usage(entries, ADAPTIVE_MAP_TARGET_USAGE_PCT, max).max(base);
    adaptive_map_limit(required, base, max)
}

pub fn requested_entries_for_target_usage(entries: i64, target_usage_pct: i64, max: i64) -> i64 {
    if entries <= 0 || target_usage_pct <= 0 {
        return 0;
    }
    if max > 0 && entries >= (max * target_usage_pct) / 100 {
        return max;
    }
    let mut required = (entries * 100) / target_usage_pct;
    if (entries * 100) % target_usage_pct != 0 {
        required += 1;
    }
    if max > 0 && required > max {
        return max;
    }
    required
}

pub fn scale_requested_entries(requested_entries: i64, factor: i64, max: i64) -> i64 {
    if requested_entries <= 0 || factor <= 0 {
        return 0;
    }
    if requested_entries > max / factor {
        return max;
    }
    requested_entries * factor
}

pub fn rules_map_capacity_mode(configured_limit: i64) -> &'static str {
    map_capacity_mode(normalize_rules_map_limit(configured_limit))
}

pub fn flows_map_capacity_mode(configured_limit: i64) -> &'static str {
    map_capacity_mode(normalize_flows_map_limit(configured_limit))
}

pub fn nat_map_capacity_mode(configured_limit: i64) -> &'static str {
    map_capacity_mode(normalize_nat_map_limit(configured_limit))
}

pub fn map_capacity_mode(limit: i64) -> &'static str {
    if limit > 0 {
        "fixed"
    } else {
        "adaptive"
    }
}

pub fn rules_capacity_reason(configured_limit: i64, requested_entries: i64) -> String {
    let limit = effective_rules_map_limit(configured_limit, requested_entries);
    if rules_map_capacity_mode(configured_limit) == "fixed" {
        return format!("kernel rules map capacity {limit} is lower than requested entries {requested_entries}");
    }
    format!("adaptive kernel rules map capacity {limit} is lower than requested entries {requested_entries}")
}

fn normalize_adaptive_map_profile(mut profile: AdaptiveMapProfile) -> AdaptiveMapProfile {
    let d = default_adaptive_map_profile();
    if profile.flows_base_limit <= 0 {
        profile.flows_base_limit = d.flows_base_limit;
    }
    if profile.nat_base_limit <= 0 {
        profile.nat_base_limit = d.nat_base_limit;
    }
    if profile.egress_nat_auto_floor <= 0 {
        profile.egress_nat_auto_floor = d.egress_nat_auto_floor;
    }
    if profile.flows_adaptive_max_limit <= 0 {
        profile.flows_adaptive_max_limit = d.flows_adaptive_max_limit;
    }
    if profile.nat_adaptive_max_limit <= 0 {
        profile.nat_adaptive_max_limit = d.nat_adaptive_max_limit;
    }
    if profile.rules_base_limit <= 0 {
        profile.rules_base_limit = d.rules_base_limit;
    }
    // A map never starts above what it may grow to.
    profile.flows_adaptive_max_limit = profile.flows_adaptive_max_limit.max(profile.flows_base_limit);
    profile.nat_adaptive_max_limit = profile.nat_adaptive_max_limit.max(profile.nat_base_limit);
    if profile.on_demand {
        profile.flows_base_limit = profile.flows_adaptive_max_limit;
        profile.egress_nat_auto_floor = profile.flows_adaptive_max_limit;
        profile.nat_base_limit = nat_map_limit_for_flows(profile.flows_adaptive_max_limit).min(profile.nat_adaptive_max_limit);
    }
    profile
}

/// The first kernel release whose flow and NAT maps are made to allocate
/// per entry ([`AdaptiveMapProfile::on_demand`]): hash maps take such
/// entries from per-CPU caches since 6.1 (bpf_mem_alloc), and map memory
/// shows what the entries take since 6.4. 6.6 is the first long-term
/// release with both that the maps were measured on.
pub const ON_DEMAND_MAPS_MIN_KERNEL: (u32, u32) = (6, 6);

/// Whether a kernel of this release (major, minor) gets per-entry flow and
/// NAT maps; not when the release is unknown.
pub fn on_demand_maps_supported(release: Option<(u32, u32)>) -> bool {
    release.is_some_and(|release| release >= ON_DEMAND_MAPS_MIN_KERNEL)
}

// ---- capacity_linux.go ----

/// Go `kernelcap.MapCapacities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MapCapacities {
    pub rules: i64,
    pub flows: i64,
    pub nat_ports: i64,
    /// The IPv6 rule, flow and NAT maps (rules_v6, flows_v6, nat_ports_v6,
    /// nat_peers_v6) take the capacities above; false: they hold one entry
    /// each, because no IPv6 rule needs them (config `kernel_ipv6_maps`).
    pub ipv6: bool,
}

/// Go `kernelcap.CountSnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CountSnapshot {
    pub flows_entries: i64,
    pub nat_entries: i64,
}

/// Go `kernelcap.MapNames`: the map names of one object (empty for maps it
/// does not have).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapNames {
    pub rules: String,
    pub stats: String,
    pub rules_v6: String,
    pub flows: String,
    pub flows_v6: String,
    pub tc_flows_old_v4: String,
    pub tc_flows_old_v6: String,
    pub xdp_flows_old_v4: String,
    pub xdp_flows_old_v6: String,
    pub nat_ports: String,
    pub nat_ports_v6: String,
    pub tc_nat_ports_old_v4: String,
    pub tc_nat_ports_old_v6: String,
    /// The mappings on shared NAT ports, one per flow like the exclusive
    /// entries in nat_ports, so they take the NAT capacity too.
    pub nat_peers: String,
    pub nat_peers_v6: String,
    pub tc_nat_peers_old_v4: String,
    pub tc_nat_peers_old_v6: String,
}

pub const OLD_BANK_PLACEHOLDER_ENTRIES: i64 = 1;

/// The maps of an object specification whose sizes can be set before it is
/// loaded (Go's `*ebpf.CollectionSpec`): the max_entries of a map by name.
pub trait MapSpecs {
    fn max_entries_mut(&mut self, name: &str) -> Option<&mut u32>;
    /// The map flags of a hash map by name ([`apply_map_allocation`]); None
    /// for a map of another type or none. Not in Go.
    fn hash_map_flags_mut(&mut self, _name: &str) -> Option<&mut u32> {
        None
    }
}

impl MapSpecs for std::collections::HashMap<String, u32> {
    fn max_entries_mut(&mut self, name: &str) -> Option<&mut u32> {
        self.get_mut(name)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn desired_map_capacities_with_occupancy(
    rules_configured_limit: i64,
    flows_configured_limit: i64,
    nat_configured_limit: i64,
    requested_entries: i64,
    counts: CountSnapshot,
    include_nat: bool,
    adaptive_flows: bool,
    adaptive_nat: bool,
    ipv6_maps: bool,
    profile: AdaptiveMapProfile,
) -> MapCapacities {
    let profile = normalize_adaptive_map_profile(profile);
    let mut capacities = MapCapacities {
        rules: effective_rules_map_limit_for_profile(rules_configured_limit, requested_entries, profile),
        flows: effective_flows_map_limit(flows_configured_limit, requested_entries, profile),
        nat_ports: 0,
        ipv6: ipv6_maps,
    };
    if adaptive_flows {
        capacities.flows = capacities.flows.max(adaptive_map_limit_for_live_entries(counts.flows_entries, profile.flows_base_limit, profile.flows_adaptive_max_limit));
    }
    if include_nat {
        capacities.nat_ports = effective_nat_map_limit(nat_configured_limit, capacities.flows, requested_entries, profile);
        if adaptive_nat {
            // More than the flow map's flows need is never of use.
            let live = adaptive_map_limit_for_live_entries(counts.nat_entries, profile.nat_base_limit, profile.nat_adaptive_max_limit);
            capacities.nat_ports = capacities.nat_ports.max(live.min(nat_map_limit_for_flows(capacities.flows)));
        }
    }
    capacities
}

/// Go `ApplyMapCapacitiesWithOccupancy`: sizes the maps of `spec`; the
/// old-bank maps, the NAT maps without NAT and the IPv6 rule, flow and NAT
/// maps without `ipv6_maps` get placeholder sizes.
#[allow(clippy::too_many_arguments)]
pub fn apply_map_capacities_with_occupancy(
    spec: &mut dyn MapSpecs,
    rules_configured_limit: i64,
    flows_configured_limit: i64,
    nat_configured_limit: i64,
    requested_entries: i64,
    counts: CountSnapshot,
    include_nat: bool,
    adaptive_flows: bool,
    adaptive_nat: bool,
    ipv6_maps: bool,
    profile: AdaptiveMapProfile,
    names: &MapNames,
) -> Result<MapCapacities> {
    let c = desired_map_capacities_with_occupancy(
        rules_configured_limit,
        flows_configured_limit,
        nat_configured_limit,
        requested_entries,
        counts,
        include_nat,
        adaptive_flows,
        adaptive_nat,
        ipv6_maps,
        profile,
    );
    apply_map_capacities(spec, &c, include_nat, names)?;
    apply_map_allocation(spec, profile.on_demand, names);
    Ok(c)
}

/// The capacity of every map [`apply_map_capacities`] sizes: (name,
/// capacity, required, label).
fn map_capacity_plan<'a>(c: &MapCapacities, include_nat: bool, names: &'a MapNames) -> Vec<(&'a str, i64, bool, &'static str)> {
    const OLD: i64 = OLD_BANK_PLACEHOLDER_ENTRIES;
    let v6 = |capacity: i64| if c.ipv6 { capacity } else { OLD };
    let mut plan: Vec<(&str, i64, bool, &str)> = vec![
        (&names.rules, c.rules, true, "kernel rules"),
        (&names.stats, c.rules, true, "kernel rules"),
        (&names.rules_v6, v6(c.rules), false, "kernel IPv6 rules"),
        (&names.flows, c.flows, true, "kernel flows"),
        (&names.flows_v6, v6(c.flows), false, "kernel IPv6 flows"),
        (&names.tc_flows_old_v4, OLD, false, "tc old IPv4 flows"),
        (&names.tc_flows_old_v6, OLD, false, "tc old IPv6 flows"),
        (&names.xdp_flows_old_v4, OLD, false, "xdp old IPv4 flows"),
        (&names.xdp_flows_old_v6, OLD, false, "xdp old IPv6 flows"),
    ];
    if include_nat {
        plan.extend([
            (names.nat_ports.as_str(), c.nat_ports, true, "kernel nat ports"),
            (&names.nat_ports_v6, v6(c.nat_ports), false, "kernel IPv6 nat ports"),
            (&names.nat_peers, c.nat_ports, false, "kernel nat peers"),
            (&names.nat_peers_v6, v6(c.nat_ports), false, "kernel IPv6 nat peers"),
            (&names.tc_nat_ports_old_v4, OLD, false, "tc old IPv4 nat ports"),
            (&names.tc_nat_ports_old_v6, OLD, false, "tc old IPv6 nat ports"),
            (&names.tc_nat_peers_old_v4, OLD, false, "tc old IPv4 nat peers"),
            (&names.tc_nat_peers_old_v6, OLD, false, "tc old IPv6 nat peers"),
        ]);
    } else {
        plan.extend([
            (names.nat_ports.as_str(), OLD, false, "kernel nat ports"),
            (&names.nat_ports_v6, OLD, false, "kernel IPv6 nat ports"),
            (&names.tc_nat_ports_old_v4, OLD, false, "tc old IPv4 nat ports"),
            (&names.tc_nat_ports_old_v6, OLD, false, "tc old IPv6 nat ports"),
            (&names.nat_peers, OLD, false, "kernel nat peers"),
            (&names.nat_peers_v6, OLD, false, "kernel IPv6 nat peers"),
            (&names.tc_nat_peers_old_v4, OLD, false, "tc old IPv4 nat peers"),
            (&names.tc_nat_peers_old_v6, OLD, false, "tc old IPv6 nat peers"),
        ]);
    }
    plan
}

/// Go `SetCollectionMapCapacity`.
pub fn set_collection_map_capacity(spec: &mut dyn MapSpecs, name: &str, capacity: i64, required: bool, label: &str) -> Result<()> {
    let Some(item) = spec.max_entries_mut(name) else {
        if required {
            return Err(anyhow!("kernel collection spec is missing map {}", veer_gocompat::fmt::quote(name)));
        }
        return Ok(());
    };
    if capacity as u64 > u32::MAX as u64 {
        let label = if label.is_empty() { "kernel map" } else { label };
        return Err(anyhow!("{label} capacity {capacity} exceeds uint32 limit"));
    }
    *item = capacity as u32;
    Ok(())
}

/// Go `MapReusableWithCapacity`: a map (its max_entries; `None` for no map)
/// holds `desired_limit` entries.
pub fn map_reusable_with_capacity(max_entries: Option<u32>, desired_limit: i64) -> bool {
    max_entries.is_some_and(|m| m as i64 >= desired_limit)
}

/// Writes the capacities `c` into the spec's maps, as
/// [`apply_map_capacities_with_occupancy`] does with the ones it works out.
pub fn apply_map_capacities(spec: &mut dyn MapSpecs, c: &MapCapacities, include_nat: bool, names: &MapNames) -> Result<()> {
    for (name, capacity, required, label) in map_capacity_plan(c, include_nat, names) {
        set_collection_map_capacity(spec, name, capacity, required, label)?;
    }
    Ok(())
}

/// Makes the active flow and NAT maps of `spec` allocate an entry when it
/// is added (BPF_F_NO_PREALLOC), or reserve every entry when they are
/// created ([`AdaptiveMapProfile::on_demand`]). The old banks keep the
/// object's flags: placeholders, or the maps they take over, which come
/// with their own (veer_ebpf::hotrestart::spec_with_replacement_capacities).
/// Not in Go.
pub fn apply_map_allocation(spec: &mut dyn MapSpecs, on_demand: bool, names: &MapNames) {
    for name in [&names.flows, &names.flows_v6, &names.nat_ports, &names.nat_ports_v6, &names.nat_peers, &names.nat_peers_v6] {
        if let Some(flags) = spec.hash_map_flags_mut(name) {
            if on_demand {
                *flags |= BPF_F_NO_PREALLOC;
            } else {
                *flags &= !BPF_F_NO_PREALLOC;
            }
        }
    }
}

// ---- the memory a growth of the flow and NAT maps takes (not in Go) ----

/// What of a map decides the memory it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MapLayout {
    pub key_size: u32,
    pub value_size: u32,
    pub flags: u32,
}

/// The kernel's `BPF_F_NO_PREALLOC`.
pub const BPF_F_NO_PREALLOC: u32 = 1;

/// The bytes a hash map of `max_entries` takes when it is created: its
/// buckets (16 bytes each, a power of two of them), and unless it has
/// BPF_F_NO_PREALLOC every element, a 48-byte header with the key and the
/// value each rounded up to 8 bytes. For the flow and NAT maps this is the
/// 292 bytes per flow entry measured on 6.12 (FLOWS_MAP_ADAPTIVE_MAX_LIMIT).
pub fn hash_map_creation_bytes(layout: MapLayout, max_entries: i64) -> u64 {
    if max_entries <= 0 {
        return 0;
    }
    let entries = max_entries as u64;
    let buckets = entries.next_power_of_two().saturating_mul(16);
    if layout.flags & BPF_F_NO_PREALLOC != 0 {
        return buckets;
    }
    let round8 = |size: u32| (size as u64).div_ceil(8) * 8;
    let element = 48 + round8(layout.key_size) + round8(layout.value_size);
    buckets.saturating_add(entries.saturating_mul(element))
}

/// The flow and NAT maps a rebuild creates anew, with the entries each gets
/// at capacities `c`: the active bank. Its old bank holds the maps it
/// replaces, or placeholders.
fn flow_bank_plan<'a>(c: &MapCapacities, include_nat: bool, names: &'a MapNames) -> [(&'a str, i64); 6] {
    let v6 = |capacity: i64| if c.ipv6 { capacity } else { OLD_BANK_PLACEHOLDER_ENTRIES };
    let nat = |capacity: i64| if include_nat { capacity } else { OLD_BANK_PLACEHOLDER_ENTRIES };
    [
        (&names.flows, c.flows),
        (&names.flows_v6, v6(c.flows)),
        (&names.nat_ports, nat(c.nat_ports)),
        (&names.nat_ports_v6, nat(v6(c.nat_ports))),
        (&names.nat_peers, nat(c.nat_ports)),
        (&names.nat_peers_v6, nat(v6(c.nat_ports))),
    ]
}

/// The bytes of the flow and NAT maps a rebuild with capacities `c`
/// creates. `layout` gives a map's layout by name; a map it does not know is
/// not counted.
pub fn flow_bank_creation_bytes(c: &MapCapacities, include_nat: bool, names: &MapNames, layout: &dyn Fn(&str) -> Option<MapLayout>) -> u64 {
    flow_bank_plan(c, include_nat, names)
        .iter()
        .filter(|(name, _)| !name.is_empty())
        .filter_map(|(name, entries)| layout(name).map(|layout| hash_map_creation_bytes(layout, *entries)))
        .fold(0u64, u64::saturating_add)
}

/// Memory that is to stay available after a growth of the flow and NAT
/// maps: a 16th of the host's memory, at least 32 MiB and at most 512 MiB.
pub fn map_growth_memory_reserve(total_memory_bytes: u64) -> u64 {
    (total_memory_bytes / 16).clamp(MAP_GROWTH_MEMORY_RESERVE_MIN, MAP_GROWTH_MEMORY_RESERVE_MAX)
}

pub const MAP_GROWTH_MEMORY_RESERVE_MIN: u64 = 32 << 20;
pub const MAP_GROWTH_MEMORY_RESERVE_MAX: u64 = 512 << 20;

/// A growth of the flow and NAT maps the memory did not give: what their
/// new bank needed, what the kernel had available (MemAvailable) and what
/// was to stay available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapGrowthMemory {
    pub needed: u64,
    pub available: u64,
    pub reserve: u64,
}

impl MapGrowthMemory {
    /// "the larger flow and NAT maps need 37MiB, 40MiB is available and
    /// 32MiB is to stay free".
    pub fn describe(&self) -> String {
        format!(
            "the larger flow and NAT maps need {}, {} is available and {} is to stay free",
            format_adaptive_map_total_memory(self.needed),
            format_adaptive_map_total_memory(self.available),
            format_adaptive_map_total_memory(self.reserve)
        )
    }
}

/// Holds a growth of the flow and NAT maps to the memory there is. A
/// rebuild creates the whole active bank anew while the maps it replaces
/// still hold their memory, so the bank at `desired` has to fit into the
/// memory `available` gives (MemAvailable, read only for a growth) with the
/// reserve left over. When it does not, the flow and NAT capacities stay
/// those of `actual`, and the memory that was short comes back with them.
/// Nothing is held when no map grows, when the available memory is unknown
/// (0), for maps that were placeholders
/// (NAT maps of an engine that had no NAT: the first NAT rule needs them),
/// or for sizing the IPv6 maps, which IPv6 rules need; they take the held
/// capacities.
#[allow(clippy::too_many_arguments)]
pub fn hold_map_growth_to_memory(
    actual: &MapCapacities,
    desired: MapCapacities,
    include_nat: bool,
    names: &MapNames,
    layout: &dyn Fn(&str) -> Option<MapLayout>,
    available: &dyn Fn() -> u64,
    total_memory_bytes: u64,
) -> (MapCapacities, Option<MapGrowthMemory>) {
    let flows_grow = actual.flows > OLD_BANK_PLACEHOLDER_ENTRIES && desired.flows > actual.flows;
    let nat_grow = include_nat && actual.nat_ports > OLD_BANK_PLACEHOLDER_ENTRIES && desired.nat_ports > actual.nat_ports;
    if !(flows_grow || nat_grow) {
        return (desired, None);
    }
    let available = available();
    if available == 0 {
        return (desired, None);
    }
    let memory = MapGrowthMemory {
        needed: flow_bank_creation_bytes(&desired, include_nat, names, layout),
        available,
        reserve: map_growth_memory_reserve(total_memory_bytes),
    };
    if memory.needed.saturating_add(memory.reserve) <= available {
        return (desired, None);
    }
    let mut held = desired;
    if flows_grow {
        held.flows = actual.flows;
    }
    if nat_grow {
        held.nat_ports = actual.nat_ports;
    }
    (held, Some(memory))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_limits_double_up_to_the_max() {
        assert_eq!(adaptive_map_limit(100, 16384, 262144), 16384);
        assert_eq!(adaptive_map_limit(16385, 16384, 262144), 32768);
        assert_eq!(adaptive_map_limit(1 << 30, 16384, 262144), 262144);
        assert_eq!(adaptive_map_limit(200000, 131072, 1048576), 262144);
        assert_eq!(adaptive_map_limit_for_live_entries(0, 65536, 1048576), 0);
        // 75% target usage: 100000 live entries want 133334.
        assert_eq!(requested_entries_for_target_usage(100000, 75, 1048576), 133334);
        assert_eq!(adaptive_map_limit_for_live_entries(100000, 65536, 1048576), 262144);
        assert_eq!(scale_requested_entries(300000, 4, 1048576), 1048576);
    }

    #[test]
    fn profiles_follow_memory() {
        for (memory, name) in [(230u64 << 20, "tiny"), (383 << 20, "tiny"), (384 << 20, "low"), (480 << 20, "low"), (767 << 20, "low"), (768 << 20, "small"), (967 << 20, "small")] {
            let profile = adaptive_map_profile_for_total_memory(memory);
            assert_eq!(adaptive_map_profile_name(&profile), name, "{memory}");
            // Without the memory its bases still tell the tier.
            assert_eq!(adaptive_map_profile_name(&AdaptiveMapProfile { total_memory_bytes: 0, ..profile }), name, "{memory}");
        }
        let small = adaptive_map_profile_for_total_memory(1 << 30);
        assert_eq!((small.flows_base_limit, adaptive_map_profile_name(&small)), (65536, "small"));
        let medium = adaptive_map_profile_for_total_memory(4 << 30);
        assert_eq!(adaptive_map_profile_name(&medium), "medium");
        assert_eq!(adaptive_map_profile_name(&adaptive_map_profile_for_total_memory(16 << 30)), "large");
        assert_eq!(adaptive_map_profile_name(&default_adaptive_map_profile()), "default");
        let custom = AdaptiveMapProfile { flows_base_limit: 524288, ..default_adaptive_map_profile() };
        assert_eq!(adaptive_map_profile_name(&custom), "custom");
        assert_eq!(format_adaptive_map_total_memory(0), "unknown");
        assert_eq!(format_adaptive_map_total_memory(1536 << 20), "1.5GiB");
        assert_eq!(format_adaptive_map_total_memory(967 << 20), "967MiB");
        assert_eq!(format_adaptive_map_total_memory(512), "512B");
        assert_eq!(
            adaptive_map_profile_log_fields(&small),
            "map_profile=small mem=1.0GiB flows_base=65536 nat_base=32768 egress_nat_floor=65536 rules_base=16384"
        );
        assert_eq!(
            adaptive_map_profile_log_fields(&adaptive_map_profile_for_total_memory(230 << 20)),
            "map_profile=tiny mem=230MiB flows_base=16384 nat_base=8192 egress_nat_floor=16384 rules_base=2048"
        );
    }

    /// Without a configured limit the NAT maps hold a mapping for every flow
    /// the flow map has room for, and never more entries than before they
    /// followed the flow map (its size at the same rules and memory).
    #[test]
    fn nat_maps_take_half_of_the_flow_map() {
        let desired = |flows_limit: i64, nat_limit: i64, rules: i64, flows: i64, nat: i64, egress_nat: bool, memory: u64| {
            let profile = adaptive_map_profile_for_total_memory(memory);
            let (flows_cfg, nat_cfg) = egress_nat_auto_map_floors(flows_limit, nat_limit, egress_nat, profile);
            let counts = CountSnapshot { flows_entries: flows, nat_entries: nat };
            let c = desired_map_capacities_with_occupancy(0, flows_cfg, nat_cfg, rules, counts, true, flows_limit == 0, nat_limit == 0, true, profile);
            (c.flows, c.nat_ports)
        };
        for egress_nat in [false, true] {
            for (memory, flows, nat_max) in [(1u64 << 30, 65536, 1 << 18), (4 << 30, 131072, 1 << 19), (16 << 30, 262144, 1 << 20), (0, 262144, 1 << 20)] {
                assert_eq!(desired(0, 0, 10, 0, 0, egress_nat, memory), (flows, flows / 2), "{memory} {egress_nat}");
                // A configured NAT limit stays as it is, whatever the load.
                assert_eq!(desired(0, 1000, 10, 100, 900, egress_nat, memory), (flows, 1000));
                // A smaller flow map needs fewer NAT entries; a much larger
                // one starts with the NAT maps it had and grows them live,
                // up to the host's adaptive limit.
                assert_eq!(desired(1000, 0, 10, 0, 0, egress_nat, memory), (1000, 500));
                assert_eq!(desired(1 << 20, 0, 10, 0, 0, egress_nat, memory), (1 << 20, flows));
                assert_eq!(desired(1 << 20, 0, 10, 800_000, 400_000, egress_nat, memory), (1 << 20, nat_max.min(1 << 19)));
            }
            // Live flows grow both, each NAT mapping with two flow entries.
            assert_eq!(desired(0, 0, 10, 196_000, 98_000, egress_nat, 16 << 30), (262144, 131072));
            assert_eq!(desired(0, 0, 10, 200_000, 100_000, egress_nat, 16 << 30), (524288, 262144));
            assert_eq!(desired(0, 0, 10, 1 << 20, 1 << 19, egress_nat, 16 << 30), (1 << 20, 1 << 19));
            // Flows without NAT leave the NAT maps at what flows can need.
            assert_eq!(desired(262144, 0, 10, 250_000, 120_000, egress_nat, 16 << 30), (262144, 131072));
            assert_eq!(desired(2, 0, 1, 0, 0, egress_nat, 0), (2, 2), "never the placeholder");
        }
        // Many rules size the flow map, and the NAT maps with it.
        assert_eq!(desired(0, 0, 100_000, 0, 0, false, 4 << 30), (524288, 262144));
    }

    /// What a host of this memory gives an engine: (rules, flows, NAT).
    fn desired_on(memory: u64, limits: (i64, i64), rules: i64, flows: i64, nat: i64, egress_nat: bool) -> (i64, i64) {
        let profile = adaptive_map_profile_for_total_memory(memory);
        let (flows_cfg, nat_cfg) = egress_nat_auto_map_floors(limits.0, limits.1, egress_nat, profile);
        let counts = CountSnapshot { flows_entries: flows, nat_entries: nat };
        let c = desired_map_capacities_with_occupancy(0, flows_cfg, nat_cfg, rules, counts, true, limits.0 == 0, limits.1 == 0, true, profile);
        (c.flows, c.nat_ports)
    }

    #[test]
    fn growth_stops_at_the_limit_of_the_memory_tier() {
        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;
        for (memory, base, max) in [
            (230 * MIB, 16384, 32768),
            (383 * MIB, 16384, 32768),
            (384 * MIB, 32768, 65536),
            (480 * MIB, 32768, 65536),
            (767 * MIB, 32768, 65536),
            (768 * MIB, 65536, 262144),
            (967 * MIB, 65536, 262144),
            (2 * GIB - 1, 65536, 262144),
            (2 * GIB, 131072, 524288),
            (8 * GIB - 1, 131072, 524288),
            (8 * GIB, 262144, 1048576),
            (64 * GIB, 262144, 1048576),
            // Unknown memory: as before.
            (0, 262144, 1048576),
        ] {
            let p = adaptive_map_profile_for_total_memory(memory);
            assert_eq!((p.flows_base_limit, p.flows_adaptive_max_limit, p.nat_adaptive_max_limit), (base, max, max), "{memory}");
            for egress_nat in [false, true] {
                let desired = |rules, flows, nat| desired_on(memory, (0, 0), rules, flows, nat, egress_nat);
                // A connection flood: live entries as in a full map, and more
                // than any map holds.
                for flows in [max * 3 / 4, max, 4 * max, i64::MAX / 200] {
                    assert_eq!(desired(10, flows, flows / 2), (max, max / 2), "{memory} {egress_nat} {flows}");
                }
                // The steps on the way there are the old ones.
                assert_eq!(desired(10, base / 2, base / 4), (base, base / 2));
                assert_eq!(desired(10, base, base / 2), (2 * base, base));
                // Many rules stop at the same limit. With egress NAT its floor
                // is the size to start at, and only live flows raise it.
                let many_rules = if egress_nat { base } else { max };
                assert_eq!(desired(250_000, 0, 0), (many_rules, many_rules / 2), "{memory} {egress_nat}");
                // The wanted size of a map at the limit is its own size, so a
                // full map asks for no rebuild.
                let (flows, nat) = desired(10, max, max / 2);
                assert!(map_reusable_with_capacity(Some(max as u32), flows) && map_reusable_with_capacity(Some(max as u32 / 2), nat));
            }
        }
    }

    /// The limits of the memory tiers are for maps that size themselves.
    #[test]
    fn configured_limits_pass_the_limit_of_the_memory_tier() {
        for memory in [512u64 << 20, 1 << 30, 4 << 30, 16 << 30, 0] {
            for egress_nat in [false, true] {
                for (flows, nat) in [(1 << 20, 1 << 20), (4 << 20, 2 << 20), (1000, 500)] {
                    for (rules, live) in [(10, 0), (10, 4 << 20), (250_000, 0)] {
                        assert_eq!(desired_on(memory, (flows, nat), rules, live, live / 2, egress_nat), (flows, nat), "{memory} {egress_nat} {rules} {live}");
                    }
                }
                // One of the two configured: the other goes on by itself.
                let max = adaptive_map_profile_for_total_memory(memory).flows_adaptive_max_limit;
                assert_eq!(desired_on(memory, (0, 3 << 20), 10, 4 << 20, 2 << 20, egress_nat), (max, 3 << 20));
                assert_eq!(desired_on(memory, (8 << 20, 0), 10, 8 << 20, 4 << 20, egress_nat), (8 << 20, max));
            }
        }
    }

    /// The rule maps start smaller on the two low tiers and grow with the
    /// rules as far as on any host.
    #[test]
    fn rule_maps_start_by_the_memory_tier() {
        let rules = |memory: u64, requested: i64| desired_map_capacities_with_occupancy(0, 0, 0, requested, CountSnapshot::default(), true, true, true, false, adaptive_map_profile_for_total_memory(memory)).rules;
        for (memory, base) in [(230u64 << 20, 2048), (480 << 20, 4096), (1 << 30, 16384), (16 << 30, 16384), (0, 16384)] {
            assert_eq!(rules(memory, 10), base, "{memory}");
            assert_eq!(rules(memory, base + 1), 2 * base, "{memory}");
            assert_eq!(rules(memory, 300_000), RULES_MAP_ADAPTIVE_MAX_LIMIT, "{memory}");
            // A configured size is used as it is.
            assert_eq!(desired_map_capacities_with_occupancy(100, 0, 0, 10, CountSnapshot::default(), true, true, true, false, adaptive_map_profile_for_total_memory(memory)).rules, 100);
        }
        // What decides whether rules fit is the limit, not where it starts.
        assert_eq!(effective_rules_map_limit(0, 300_000), RULES_MAP_ADAPTIVE_MAX_LIMIT);
        assert_eq!(effective_rules_map_limit_for_profile(0, 10, AdaptiveMapProfile::default()), RULES_MAP_BASE_LIMIT, "an unset base");
    }

    #[test]
    fn map_memory_follows_the_kernel_layout() {
        let flows = MapLayout { key_size: 20, value_size: 104, flags: 0 };
        let nat_ports = MapLayout { key_size: 12, value_size: 16, flags: 0 };
        let nat_peers = MapLayout { key_size: 20, value_size: 16, flags: 0 };
        // 292 bytes per flow entry with the NAT maps at half (measured on
        // 6.12 with bpftool's bytes_memlock).
        let bank = hash_map_creation_bytes(flows, 65536) + hash_map_creation_bytes(nat_ports, 32768) + hash_map_creation_bytes(nat_peers, 32768);
        assert_eq!(bank, 292 * 65536);
        // Without preallocation only the buckets, a power of two of them.
        assert_eq!(hash_map_creation_bytes(MapLayout { flags: 1, ..flows }, 65536), 16 * 65536);
        assert_eq!(hash_map_creation_bytes(MapLayout { flags: 1, ..flows }, 40000), 16 * 65536);
        assert_eq!(hash_map_creation_bytes(flows, 0), 0);
        assert_eq!(hash_map_creation_bytes(MapLayout { key_size: 1, value_size: 1, flags: 0 }, 1), 16 + 64);
    }

    fn tc_layout(name: &str) -> Option<MapLayout> {
        let (key_size, value_size) = match name {
            "flows_v4" => (20, 104),
            "flows_v6" => (44, 168),
            "nat_ports_v4" => (12, 16),
            "nat_ports_v6" => (24, 16),
            "nat_peers_v4" => (20, 16),
            "nat_peers_v6" => (44, 16),
            _ => return None,
        };
        Some(MapLayout { key_size, value_size, flags: 0 })
    }

    #[test]
    fn the_new_bank_counts_what_the_rebuild_creates() {
        let names = dual_stack_names();
        let c = MapCapacities { rules: 16384, flows: 65536, nat_ports: 32768, ipv6: false };
        // IPv6 placeholders cost next to nothing; with IPv6 the 396 bytes.
        let v4 = flow_bank_creation_bytes(&c, true, &names, &tc_layout);
        assert!((292 * 65536..292 * 65536 + 4096).contains(&v4), "{v4}");
        let both = flow_bank_creation_bytes(&MapCapacities { ipv6: true, ..c }, true, &names, &tc_layout);
        assert_eq!(both, (292 + 396) * 65536);
        // Without NAT only the flow map.
        let no_nat = flow_bank_creation_bytes(&c, false, &names, &tc_layout);
        assert!((192 * 65536..192 * 65536 + 4096).contains(&no_nat), "{no_nat}");
        // An unknown map is not counted.
        assert_eq!(flow_bank_creation_bytes(&c, true, &MapNames::default(), &tc_layout), 0);
    }

    #[test]
    fn map_growth_waits_for_memory() {
        const MIB: u64 = 1 << 20;
        let names = dual_stack_names();
        let actual = MapCapacities { rules: 16384, flows: 65536, nat_ports: 32768, ipv6: false };
        let desired = MapCapacities { rules: 16384, flows: 131072, nat_ports: 65536, ipv6: false };
        let needed = flow_bank_creation_bytes(&desired, true, &names, &tc_layout);
        let hold = |available: u64, total: u64| hold_map_growth_to_memory(&actual, desired, true, &names, &tc_layout, &|| available, total);
        // 1 GiB: 64 MiB is to stay free.
        assert_eq!(map_growth_memory_reserve(1 << 30), 64 * MIB);
        assert_eq!(map_growth_memory_reserve(230 * MIB), 32 * MIB);
        assert_eq!(map_growth_memory_reserve(64 << 30), 512 * MIB);
        assert_eq!(hold(needed + 64 * MIB, 1 << 30), (desired, None), "just enough");
        let (held, short) = hold(needed + 64 * MIB - 1, 1 << 30);
        assert_eq!(held, actual, "flow and NAT maps keep their capacities");
        assert_eq!(short, Some(MapGrowthMemory { needed, available: needed + 64 * MIB - 1, reserve: 64 * MIB }));
        assert_eq!(
            MapGrowthMemory { needed: 37 * MIB, available: 40 * MIB, reserve: 32 * MIB }.describe(),
            "the larger flow and NAT maps need 37MiB, 40MiB is available and 32MiB is to stay free"
        );
        // Unknown available memory: as before.
        assert_eq!(hold(0, 1 << 30), (desired, None));
        // No growth, nothing to hold, whatever the memory.
        assert_eq!(hold_map_growth_to_memory(&actual, actual, true, &names, &tc_layout, &|| 1, 1 << 30), (actual, None));
        let smaller = MapCapacities { flows: 32768, nat_ports: 16384, ..actual };
        assert_eq!(hold_map_growth_to_memory(&actual, smaller, true, &names, &tc_layout, &|| 1, 1 << 30), (smaller, None));
        // Only one of them grows: only that one is held.
        let flows_only = MapCapacities { nat_ports: 32768, ..desired };
        assert_eq!(hold_map_growth_to_memory(&actual, flows_only, true, &names, &tc_layout, &|| 1, 1 << 30).0, actual);
        // The first NAT rule sizes the NAT maps of an engine without NAT;
        // IPv6 rules size the IPv6 maps; neither is held, and they take the
        // held capacities.
        let no_nat = MapCapacities { nat_ports: OLD_BANK_PLACEHOLDER_ENTRIES, ..actual };
        let with_nat = MapCapacities { nat_ports: 32768, ..actual };
        assert_eq!(hold_map_growth_to_memory(&no_nat, with_nat, true, &names, &tc_layout, &|| 1, 1 << 30), (with_nat, None));
        let (held, short) = hold_map_growth_to_memory(&actual, MapCapacities { ipv6: true, ..desired }, true, &names, &tc_layout, &|| 1, 1 << 30);
        assert_eq!(held, MapCapacities { ipv6: true, ..actual });
        assert!(short.is_some());
        // An engine without NAT does not count or hold NAT maps.
        let (held, _) = hold_map_growth_to_memory(&actual, desired, false, &names, &tc_layout, &|| 1, 1 << 30);
        assert_eq!(held.flows, actual.flows);
        assert_eq!(held.nat_ports, desired.nat_ports, "include_nat off: the NAT capacity is not the engine's");
        // A first load (no maps yet) is no growth.
        let none = MapCapacities::default();
        assert_eq!(hold_map_growth_to_memory(&none, desired, true, &names, &tc_layout, &|| 1, 1 << 30), (desired, None));
    }

    #[test]
    fn capacities_apply_alone() {
        let names = dual_stack_names();
        let mut spec = dual_stack_spec();
        let c = MapCapacities { rules: 2048, flows: 16384, nat_ports: 8192, ipv6: false };
        apply_map_capacities(&mut spec, &c, true, &names).unwrap();
        assert_eq!((spec["rules_v4"], spec["stats_v4"], spec["flows_v4"], spec["nat_ports_v4"], spec["nat_peers_v4"]), (2048, 2048, 16384, 8192, 8192));
        assert_eq!((spec["rules_v6"], spec["flows_v6"], spec["nat_ports_v6"]), (1, 1, 1));
    }

    #[test]
    fn a_profile_without_growth_limits_grows_as_before() {
        let counts = CountSnapshot { flows_entries: 4 << 20, nat_entries: 2 << 20 };
        let desired = |profile| {
            let c = desired_map_capacities_with_occupancy(0, 0, 0, 10, counts, true, true, true, true, profile);
            (c.flows, c.nat_ports)
        };
        let old = AdaptiveMapProfile { total_memory_bytes: 1 << 30, flows_base_limit: 65536, nat_base_limit: 32768, egress_nat_auto_floor: 65536, ..Default::default() };
        assert_eq!(desired(old), (1 << 20, 1 << 19));
        // A base above the limit stays the size, and does not shrink to it.
        let large_base = AdaptiveMapProfile { flows_base_limit: 1 << 19, flows_adaptive_max_limit: 1 << 18, ..default_adaptive_map_profile() };
        assert_eq!(desired(large_base), (1 << 19, 1 << 18));
        assert_eq!(effective_flows_map_limit(0, 10, large_base), 1 << 19);
    }

    #[test]
    fn capacities_apply_to_the_spec() {
        let mut spec: std::collections::HashMap<String, u32> =
            ["rules", "stats", "flows", "nat_ports", "nat_peers", "flows_old_v4"].iter().map(|n| (n.to_string(), 0)).collect();
        let names = MapNames {
            rules: "rules".into(),
            stats: "stats".into(),
            flows: "flows".into(),
            nat_ports: "nat_ports".into(),
            nat_peers: "nat_peers".into(),
            tc_flows_old_v4: "flows_old_v4".into(),
            ..Default::default()
        };
        let counts = CountSnapshot { flows_entries: 300000, nat_entries: 0 };
        let c = apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, true, true, true, true, default_adaptive_map_profile(), &names).unwrap();
        assert_eq!(c, MapCapacities { rules: 16384, flows: 524288, nat_ports: 262144, ipv6: true });
        assert_eq!((spec["rules"], spec["stats"], spec["flows"], spec["nat_peers"], spec["flows_old_v4"]), (16384, 16384, 524288, 262144, 1));
        apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, false, true, true, true, default_adaptive_map_profile(), &names).unwrap();
        assert_eq!((spec["nat_ports"], spec["nat_peers"]), (1, 1));
        let missing = MapNames { rules: "nope".into(), ..names };
        assert_eq!(
            apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, false, true, true, true, default_adaptive_map_profile(), &missing).unwrap_err().to_string(),
            "kernel collection spec is missing map \"nope\""
        );
        assert_eq!(set_collection_map_capacity(&mut spec, "rules", 1 << 33, true, "").unwrap_err().to_string(), "kernel map capacity 8589934592 exceeds uint32 limit");
        assert_eq!(egress_nat_auto_map_floors(0, 5, true, adaptive_map_profile_for_total_memory(1 << 30)), (65536, 5));
        assert_eq!(egress_nat_auto_map_floors(0, 0, true, adaptive_map_profile_for_total_memory(1 << 30)), (65536, 32768));
        assert_eq!(rules_capacity_reason(10, 20), "kernel rules map capacity 10 is lower than requested entries 20");
        assert!(map_reusable_with_capacity(Some(100), 100) && !map_reusable_with_capacity(None, 0));
    }

    fn dual_stack_names() -> MapNames {
        MapNames {
            rules: "rules_v4".into(),
            stats: "stats_v4".into(),
            rules_v6: "rules_v6".into(),
            flows: "flows_v4".into(),
            flows_v6: "flows_v6".into(),
            tc_flows_old_v6: "flows_old_v6".into(),
            nat_ports: "nat_ports_v4".into(),
            nat_ports_v6: "nat_ports_v6".into(),
            nat_peers: "nat_peers_v4".into(),
            nat_peers_v6: "nat_peers_v6".into(),
            ..Default::default()
        }
    }

    fn dual_stack_spec() -> std::collections::HashMap<String, u32> {
        ["rules_v4", "stats_v4", "rules_v6", "flows_v4", "flows_v6", "flows_old_v6", "nat_ports_v4", "nat_ports_v6", "nat_peers_v4", "nat_peers_v6"]
            .iter()
            .map(|n| (n.to_string(), 0))
            .collect()
    }

    const V6_MAPS: [&str; 4] = ["rules_v6", "flows_v6", "nat_ports_v6", "nat_peers_v6"];

    #[test]
    fn ipv6_maps_are_placeholders_until_wanted() {
        let names = dual_stack_names();
        let counts = CountSnapshot::default();
        let profile = default_adaptive_map_profile();
        // Off (no IPv6 rule, kernel_ipv6_maps off): the four IPv6 maps hold
        // one entry, the IPv4 maps keep their sizes.
        let mut spec = dual_stack_spec();
        let c = apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, true, false, false, false, profile, &names).unwrap();
        assert_eq!(c, MapCapacities { rules: 16384, flows: 262144, nat_ports: 131072, ipv6: false });
        for name in V6_MAPS {
            assert_eq!(spec[name], 1, "{name}");
        }
        assert_eq!((spec["rules_v4"], spec["flows_v4"], spec["nat_ports_v4"], spec["nat_peers_v4"]), (16384, 262144, 131072, 131072));
        assert_eq!(spec["flows_old_v6"], 1);
        // Wanted (an IPv6 rule, or the setting on): sized like IPv4.
        let mut spec = dual_stack_spec();
        let c = apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, true, false, false, true, profile, &names).unwrap();
        assert!(c.ipv6);
        assert_eq!((spec["rules_v6"], spec["flows_v6"], spec["nat_ports_v6"], spec["nat_peers_v6"]), (16384, 262144, 131072, 131072));
        assert_eq!(spec["flows_old_v6"], 1, "the old bank stays a placeholder");
        // The NAT maps follow include_nat as before, IPv6 wanted or not.
        for ipv6 in [false, true] {
            let mut spec = dual_stack_spec();
            let c = apply_map_capacities_with_occupancy(&mut spec, 0, 0, 0, 10, counts, false, false, false, ipv6, profile, &names).unwrap();
            assert_eq!(c.nat_ports, 0);
            assert_eq!((spec["nat_ports_v6"], spec["nat_peers_v6"], spec["nat_ports_v4"]), (1, 1, 1), "ipv6={ipv6}");
            let want = if ipv6 { (16384, 262144) } else { (1, 1) };
            assert_eq!((spec["rules_v6"], spec["flows_v6"]), want, "ipv6={ipv6}");
        }
        // The decision does not change the IPv4 capacities.
        let a = desired_map_capacities_with_occupancy(0, 0, 0, 10, counts, true, true, true, false, profile);
        let b = desired_map_capacities_with_occupancy(0, 0, 0, 10, counts, true, true, true, true, profile);
        assert_eq!((a.rules, a.flows, a.nat_ports), (b.rules, b.flows, b.nat_ports));
        assert!(!a.ipv6 && b.ipv6);
    }

    #[test]
    fn on_demand_maps_start_at_the_size_they_may_grow_to() {
        let none = CountSnapshot::default();
        for (memory, flows, nat, name) in [(230u64 << 20, 32768, 16384, "tiny"), (1 << 30, 262144, 131072, "small"), (16 << 30, 1048576, 524288, "large")] {
            let tier = adaptive_map_profile_for_total_memory(memory);
            let on = AdaptiveMapProfile { on_demand: true, ..tier };
            let idle = desired_map_capacities_with_occupancy(0, 0, 0, 3, none, true, true, true, false, on);
            assert_eq!((idle.flows, idle.nat_ports), (flows, nat), "{name}");
            // The egress NAT floors and the sizes for many rules or flows
            // are the same: no growth is ever due.
            assert_eq!(egress_nat_auto_map_floors(0, 0, true, on), (flows, nat), "{name}");
            let busy = desired_map_capacities_with_occupancy(0, 0, 0, 1 << 20, CountSnapshot { flows_entries: 1 << 30, nat_entries: 1 << 30 }, true, true, true, false, on);
            assert_eq!((busy.flows, busy.nat_ports), (flows, nat), "{name}");
            // The tier keeps its name; the log line tells the starting sizes.
            assert_eq!(adaptive_map_profile_name(&on), name);
            assert_eq!(on.flows_base_limit, tier.flows_base_limit, "the profile itself keeps the tier's bases");
            let fields = adaptive_map_profile_log_fields(&on);
            assert!(fields.contains(&format!(" flows_base={flows} nat_base={nat} egress_nat_floor={flows} ")) && fields.ends_with(" maps=on_demand"), "{fields}");
            assert!(!adaptive_map_profile_log_fields(&tier).contains("maps="));
        }
        // Configured limits are used as given.
        let on = AdaptiveMapProfile { on_demand: true, ..adaptive_map_profile_for_total_memory(1 << 30) };
        let fixed = desired_map_capacities_with_occupancy(0, 50000, 20000, 3, none, true, false, false, false, on);
        assert_eq!((fixed.flows, fixed.nat_ports), (50000, 20000));
        assert_eq!(egress_nat_auto_map_floors(50000, 0, true, on), (50000, 25000));
        // The kernels that get them.
        for (release, want) in [(None, false), (Some((5, 15)), false), (Some((6, 1)), false), (Some((6, 5)), false), (Some((6, 6)), true), (Some((6, 12)), true), (Some((7, 0)), true)] {
            assert_eq!(on_demand_maps_supported(release), want, "{release:?}");
        }
    }

    /// The flags of every map, for apply_map_allocation; "rules_v4" stands
    /// for a map of another type.
    struct Flags(std::collections::HashMap<String, u32>);

    impl MapSpecs for Flags {
        fn max_entries_mut(&mut self, _name: &str) -> Option<&mut u32> {
            None
        }
        fn hash_map_flags_mut(&mut self, name: &str) -> Option<&mut u32> {
            if name == "rules_v4" {
                return None;
            }
            self.0.get_mut(name)
        }
    }

    #[test]
    fn map_allocation_changes_the_active_flow_and_nat_maps_only() {
        let names = MapNames { tc_flows_old_v4: "flows_old_v4".into(), tc_nat_ports_old_v4: "nat_ports_old_v4".into(), ..dual_stack_names() };
        // Bit 3 (BPF_F_RDONLY) stands for flags the allocation leaves.
        let mut spec = Flags(dual_stack_spec().into_keys().chain(["flows_old_v4".to_string(), "nat_ports_old_v4".to_string()]).map(|n| (n, 8)).collect());
        apply_map_allocation(&mut spec, true, &names);
        let on: Vec<&str> = ["flows_v4", "flows_v6", "nat_ports_v4", "nat_ports_v6", "nat_peers_v4", "nat_peers_v6"].to_vec();
        for (name, flags) in &spec.0 {
            let want = if on.contains(&name.as_str()) { 8 | BPF_F_NO_PREALLOC } else { 8 };
            assert_eq!(*flags, want, "{name}");
        }
        apply_map_allocation(&mut spec, false, &names);
        assert!(spec.0.values().all(|flags| *flags == 8), "{:?}", spec.0);
        // apply_map_capacities_with_occupancy applies the profile's.
        let mut sized = dual_stack_spec();
        let on_demand = AdaptiveMapProfile { on_demand: true, ..default_adaptive_map_profile() };
        let c = apply_map_capacities_with_occupancy(&mut sized, 0, 0, 0, 3, CountSnapshot::default(), true, true, true, true, on_demand, &names).unwrap();
        assert_eq!((c.flows, c.nat_ports, sized["flows_v4"], sized["nat_peers_v6"]), (1048576, 524288, 1048576, 524288));
    }

    #[test]
    fn on_demand_maps_need_their_buckets_to_grow() {
        let names = dual_stack_names();
        let actual = MapCapacities { rules: 16384, flows: 65536, nat_ports: 32768, ipv6: false };
        let desired = MapCapacities { flows: 262144, nat_ports: 131072, ..actual };
        let layout = |flags: u32| move |name: &str| Some(MapLayout { key_size: if name.starts_with("flows") { 20 } else { 12 }, value_size: if name.starts_with("flows") { 104 } else { 16 }, flags });
        // flows_v4 262144 buckets and nat_ports_v4 + nat_peers_v4 131072
        // each, 16 bytes a bucket; the IPv6 placeholders one bucket each.
        let buckets = (262144 + 2 * 131072) * 16 + 3 * 16;
        let on_demand = flow_bank_creation_bytes(&desired, true, &names, &layout(BPF_F_NO_PREALLOC));
        assert_eq!(on_demand, buckets);
        assert!(flow_bank_creation_bytes(&desired, true, &names, &layout(0)) > 4 * on_demand);
        // Enough memory for the buckets and the reserve, and one byte less.
        let reserve = map_growth_memory_reserve(1 << 30);
        let (held, short) = hold_map_growth_to_memory(&actual, desired, true, &names, &layout(BPF_F_NO_PREALLOC), &|| reserve + buckets, 1 << 30);
        assert_eq!((held, short), (desired, None));
        let (held, short) = hold_map_growth_to_memory(&actual, desired, true, &names, &layout(BPF_F_NO_PREALLOC), &|| reserve + buckets - 1, 1 << 30);
        assert_eq!((held, short.map(|m| m.needed)), (actual, Some(buckets)));
    }
}
