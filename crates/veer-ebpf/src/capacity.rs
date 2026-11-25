//! Map sizing, ported from internal/kernelcap ApplyMapCapacitiesWithOccupancy
//! for capacities that are already decided (the spike uses fixed profiles
//! instead of the adaptive occupancy logic).

use std::collections::HashMap;

use crate::err;
use crate::error::Result;

/// kernelcap.OldBankPlaceholderEntries
pub const OLD_BANK_PLACEHOLDER_ENTRIES: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapCapacities {
    pub rules: u32,
    pub flows: u32,
    pub nat_ports: u32,
}

impl MapCapacities {
    /// TestLoadEmbeddedKernelCollectionsSmoke:
    /// applyKernelMapCapacitiesWithOccupancy(spec, 64, 128, 64, 64, ...).
    pub const SMOKE: MapCapacities = MapCapacities { rules: 64, flows: 128, nat_ports: 64 };
    /// The daemon on a host under 2 GiB of memory (adaptive profile "small")
    /// with fewer than 16k rules and no live flows.
    pub const SMALL: MapCapacities = MapCapacities { rules: 16384, flows: 65536, nat_ports: 65536 };
    /// The daemon's default profile (2-8 GiB is "medium": 131072).
    pub const DEFAULT: MapCapacities = MapCapacities { rules: 16384, flows: 262144, nat_ports: 262144 };

    pub fn named(name: &str) -> Option<MapCapacities> {
        match name {
            "smoke" => Some(Self::SMOKE),
            "small" => Some(Self::SMALL),
            "default" => Some(Self::DEFAULT),
            _ => None,
        }
    }
}

/// Sets max_entries in `maps` (name to max_entries) as
/// ApplyMapCapacitiesWithOccupancy does with kernelCapMapNames(). A required
/// map that is missing is an error; others are skipped.
pub fn apply(maps: &mut HashMap<String, u32>, capacities: MapCapacities, include_nat: bool) -> Result<()> {
    let mut set = |name: &str, capacity: u32, required: bool| -> Result<()> {
        match maps.get_mut(name) {
            Some(max_entries) => {
                *max_entries = capacity;
                Ok(())
            }
            None if required => Err(err!("kernel collection spec is missing map {name:?}")),
            None => Ok(()),
        }
    };
    set("rules_v4", capacities.rules, true)?;
    set("stats_v4", capacities.rules, true)?;
    set("rules_v6", capacities.rules, false)?;
    set("flows_v4", capacities.flows, true)?;
    set("flows_v6", capacities.flows, false)?;
    // TC and XDP old banks share their names.
    set("flows_old_v4", OLD_BANK_PLACEHOLDER_ENTRIES, false)?;
    set("flows_old_v6", OLD_BANK_PLACEHOLDER_ENTRIES, false)?;
    if include_nat {
        set("nat_ports_v4", capacities.nat_ports, true)?;
        set("nat_ports_v6", capacities.nat_ports, false)?;
        set("nat_peers_v4", capacities.nat_ports, false)?;
        set("nat_peers_v6", capacities.nat_ports, false)?;
        for name in ["nat_ports_old_v4", "nat_ports_old_v6", "nat_peers_old_v4", "nat_peers_old_v6"] {
            set(name, OLD_BANK_PLACEHOLDER_ENTRIES, false)?;
        }
    } else {
        for name in [
            "nat_ports_v4",
            "nat_ports_v6",
            "nat_ports_old_v4",
            "nat_ports_old_v6",
            "nat_peers_v4",
            "nat_peers_v6",
            "nat_peers_old_v4",
            "nat_peers_old_v6",
        ] {
            set(name, OLD_BANK_PLACEHOLDER_ENTRIES, false)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_sizes() {
        let mut maps: HashMap<String, u32> = ["rules_v4", "stats_v4", "flows_v4", "flows_old_v4", "nat_ports_v4", "nat_peers_old_v6", "other"]
            .iter()
            .map(|n| (n.to_string(), 99))
            .collect();
        apply(&mut maps, MapCapacities::SMOKE, true).unwrap();
        assert_eq!(maps["rules_v4"], 64);
        assert_eq!(maps["stats_v4"], 64);
        assert_eq!(maps["flows_v4"], 128);
        assert_eq!(maps["flows_old_v4"], 1);
        assert_eq!(maps["nat_ports_v4"], 64);
        assert_eq!(maps["nat_peers_old_v6"], 1);
        assert_eq!(maps["other"], 99);
        maps.remove("nat_ports_v4");
        assert!(apply(&mut maps, MapCapacities::SMOKE, true).is_err());
    }
}
