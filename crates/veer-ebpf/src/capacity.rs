//! Map sizing on a spec, for the parity driver and tests: the kernel map
//! names and fixed capacity profiles of the phase 1 runs, applied like
//! kernelcap.ApplyMapCapacitiesWithOccupancy applies decided capacities.
//!
//! The daemon's sizing logic (memory profile, occupancy, egress NAT floors)
//! is veer_sys::kernelcap; it sizes a [`CollectionSpec`] through
//! [`CollectionSpec::max_entries_mut`] (its `MapSpecs` trait).

use crate::err;
use crate::error::Result;
use crate::hotrestart::names;
use crate::spec::CollectionSpec;

/// kernelcap.OldBankPlaceholderEntries
pub const OLD_BANK_PLACEHOLDER_ENTRIES: u32 = 1;

/// kernelcap.MapCapacities (Go ints).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapCapacities {
    pub rules: i64,
    pub flows: i64,
    pub nat_ports: i64,
    /// The IPv6 rule, flow and NAT maps take the capacities above; false:
    /// one-entry placeholders (kernelcap.MapCapacities.ipv6).
    pub ipv6: bool,
}

impl MapCapacities {
    /// TestLoadEmbeddedKernelCollectionsSmoke:
    /// applyKernelMapCapacitiesWithOccupancy(spec, 64, 128, 64, ...).
    pub const SMOKE: MapCapacities = MapCapacities { rules: 64, flows: 128, nat_ports: 64, ipv6: true };
    /// The daemon on a host under 2 GiB (profile "small"), fewer than 16k
    /// rules, no live flows.
    pub const SMALL: MapCapacities = MapCapacities { rules: 16384, flows: 65536, nat_ports: 32768, ipv6: true };
    /// The daemon's "large" profile (8 GiB and more).
    pub const DEFAULT: MapCapacities = MapCapacities { rules: 16384, flows: 262144, nat_ports: 131072, ipv6: true };

    pub fn named(name: &str) -> Option<MapCapacities> {
        match name {
            "smoke" => Some(Self::SMOKE),
            "small" => Some(Self::SMALL),
            "default" => Some(Self::DEFAULT),
            _ => None,
        }
    }
}

/// kernelcap.MapNames.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    pub nat_peers: String,
    pub nat_peers_v6: String,
    pub tc_nat_peers_old_v4: String,
    pub tc_nat_peers_old_v6: String,
}

impl MapNames {
    /// kernelCapMapNames(): the names internal/app passes.
    pub fn kernel() -> MapNames {
        MapNames {
            rules: "rules_v4".into(),
            stats: "stats_v4".into(),
            rules_v6: "rules_v6".into(),
            flows: "flows_v4".into(),
            flows_v6: "flows_v6".into(),
            tc_flows_old_v4: "flows_old_v4".into(),
            tc_flows_old_v6: "flows_old_v6".into(),
            xdp_flows_old_v4: "flows_old_v4".into(),
            xdp_flows_old_v6: "flows_old_v6".into(),
            nat_ports: "nat_ports_v4".into(),
            nat_ports_v6: "nat_ports_v6".into(),
            tc_nat_ports_old_v4: "nat_ports_old_v4".into(),
            tc_nat_ports_old_v6: "nat_ports_old_v6".into(),
            nat_peers: "nat_peers_v4".into(),
            nat_peers_v6: "nat_peers_v6".into(),
            tc_nat_peers_old_v4: "nat_peers_old_v4".into(),
            tc_nat_peers_old_v6: "nat_peers_old_v6".into(),
        }
    }
}

/// SetCollectionMapCapacity: a missing map is an error only when required;
/// a capacity above u32 is an error naming `label`.
pub fn set_collection_map_capacity(spec: &mut CollectionSpec, name: &str, capacity: i64, required: bool, label: &str) -> Result<()> {
    let Some(item) = spec.maps.get_mut(name) else {
        if required {
            return Err(err!("kernel collection spec is missing map {name:?}"));
        }
        return Ok(());
    };
    if capacity as u64 > u32::MAX as u64 {
        let label = if label.is_empty() { "kernel map" } else { label };
        return Err(err!("{label} capacity {capacity} exceeds uint32 limit"));
    }
    item.max_entries = capacity as u32;
    Ok(())
}

/// The sizing part of ApplyMapCapacitiesWithOccupancy, for capacities
/// already decided by DesiredMapCapacitiesWithOccupancy.
pub fn apply_map_capacities(spec: &mut CollectionSpec, capacities: MapCapacities, include_nat: bool, names: &MapNames) -> Result<MapCapacities> {
    let placeholder = OLD_BANK_PLACEHOLDER_ENTRIES as i64;
    let v6 = |capacity: i64| if capacities.ipv6 { capacity } else { placeholder };
    for name in [&names.rules, &names.stats] {
        set_collection_map_capacity(spec, name, capacities.rules, true, "kernel rules")?;
    }
    set_collection_map_capacity(spec, &names.rules_v6, v6(capacities.rules), false, "kernel IPv6 rules")?;
    set_collection_map_capacity(spec, &names.flows, capacities.flows, true, "kernel flows")?;
    set_collection_map_capacity(spec, &names.flows_v6, v6(capacities.flows), false, "kernel IPv6 flows")?;
    set_collection_map_capacity(spec, &names.tc_flows_old_v4, placeholder, false, "tc old IPv4 flows")?;
    set_collection_map_capacity(spec, &names.tc_flows_old_v6, placeholder, false, "tc old IPv6 flows")?;
    set_collection_map_capacity(spec, &names.xdp_flows_old_v4, placeholder, false, "xdp old IPv4 flows")?;
    set_collection_map_capacity(spec, &names.xdp_flows_old_v6, placeholder, false, "xdp old IPv6 flows")?;
    if include_nat {
        set_collection_map_capacity(spec, &names.nat_ports, capacities.nat_ports, true, "kernel nat ports")?;
        set_collection_map_capacity(spec, &names.nat_ports_v6, v6(capacities.nat_ports), false, "kernel IPv6 nat ports")?;
        set_collection_map_capacity(spec, &names.nat_peers, capacities.nat_ports, false, "kernel nat peers")?;
        set_collection_map_capacity(spec, &names.nat_peers_v6, v6(capacities.nat_ports), false, "kernel IPv6 nat peers")?;
        set_collection_map_capacity(spec, &names.tc_nat_ports_old_v4, placeholder, false, "tc old IPv4 nat ports")?;
        set_collection_map_capacity(spec, &names.tc_nat_ports_old_v6, placeholder, false, "tc old IPv6 nat ports")?;
        set_collection_map_capacity(spec, &names.tc_nat_peers_old_v4, placeholder, false, "tc old IPv4 nat peers")?;
        set_collection_map_capacity(spec, &names.tc_nat_peers_old_v6, placeholder, false, "tc old IPv6 nat peers")?;
    } else {
        set_collection_map_capacity(spec, &names.nat_ports, placeholder, false, "kernel nat ports")?;
        set_collection_map_capacity(spec, &names.nat_ports_v6, placeholder, false, "kernel IPv6 nat ports")?;
        set_collection_map_capacity(spec, &names.tc_nat_ports_old_v4, placeholder, false, "tc old IPv4 nat ports")?;
        set_collection_map_capacity(spec, &names.tc_nat_ports_old_v6, placeholder, false, "tc old IPv6 nat ports")?;
        for (name, label) in [
            (&names.nat_peers, "kernel nat peers"),
            (&names.nat_peers_v6, "kernel IPv6 nat peers"),
            (&names.tc_nat_peers_old_v4, "tc old IPv4 nat peers"),
            (&names.tc_nat_peers_old_v6, "tc old IPv6 nat peers"),
        ] {
            set_collection_map_capacity(spec, name, placeholder, false, label)?;
        }
    }
    Ok(capacities)
}

/// The terminal table's maps hold one entry each while the setting is off
/// (no program reaches them then); on, they keep the object's sizes (4095
/// devices, 4096 slots with index 0 unused). Objects without the table are
/// left alone.
pub fn apply_terminal_capacities(spec: &mut CollectionSpec, terminals: bool) -> Result<()> {
    if terminals {
        return Ok(());
    }
    for name in [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS] {
        set_collection_map_capacity(spec, name, 1, false, "terminal table")?;
    }
    Ok(())
}

/// The handshake times (tcp_latency_v4) hold one entry while the setting is
/// off: no program reaches them then. Objects without the map are left alone.
pub fn apply_tcp_latency_capacity(spec: &mut CollectionSpec, tcp_latency: bool) -> Result<()> {
    if tcp_latency {
        return Ok(());
    }
    set_collection_map_capacity(spec, names::TCP_LATENCY, 1, false, "TCP handshake times")
}

/// The reply next-hop cache holds one entry while its experimental path is
/// off (config `kernel_tc_reply_l2_cache`): the programs test the flag of
/// nat_config_v4 before every access, so nothing reaches it then, and its
/// 131072 entries are 13.6 MB of kernel memory. On, it keeps the object's
/// size.
pub fn apply_reply_l2_cache_capacity(spec: &mut CollectionSpec, enabled: bool) -> Result<()> {
    if enabled {
        return Ok(());
    }
    set_collection_map_capacity(spec, names::REPLY_L2_CACHE_V4, 1, false, "reply L2 cache")
}

/// MapReusableWithCapacity: a live map can stay when it holds at least the
/// desired number of entries.
pub fn map_reusable_with_capacity(max_entries: Option<u32>, desired_limit: i64) -> bool {
    match max_entries {
        Some(max) => max as i64 >= desired_limit,
        None => false,
    }
}
