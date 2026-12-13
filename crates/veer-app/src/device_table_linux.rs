//! The terminal table's eBPF maps and netlink side (crate::device_table).

use anyhow::{anyhow, Result};
use veer_ebpf::hotrestart::names;
use veer_ebpf::{Collection, Map};
use veer_sys::netlink::{AF_INET, AF_INET6};
use veer_sys::nlretry;

use crate::device_table::{
    neighbour_device_mac, DeviceCounters, DeviceNeighbour, DeviceNetwork, TerminalIdKey, TerminalMaps, TerminalStateValue, TerminalStatsValue,
};

const TERMINAL_MAP_NAMES: [&str; 3] = [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS];

/// The three maps of one TC collection (fds of their own).
pub struct CollectionTerminalMaps {
    ids: Map,
    states: Map,
    stats: Map,
}

fn collection_map<'a>(coll: &'a Collection, name: &str) -> Result<&'a Map> {
    coll.maps.get(name).ok_or_else(|| anyhow!("tc collection has no {name} map"))
}

/// The kernel IDs of the collection's terminal maps: the same IDs are the
/// same maps (an in-process rebuild carries them over).
pub fn terminal_maps_identity(coll: &Collection) -> Result<Vec<u32>> {
    TERMINAL_MAP_NAMES
        .iter()
        .map(|name| collection_map(coll, name)?.id().map_err(|err| anyhow::Error::from(err).context(format!("{name} map id"))))
        .collect()
}

impl CollectionTerminalMaps {
    pub fn from_collection(coll: &Collection) -> Result<CollectionTerminalMaps> {
        let clone = |name: &str| -> Result<Map> {
            collection_map(coll, name)?.try_clone().map_err(|err| anyhow::Error::from(err).context(format!("clone {name} map")))
        };
        Ok(CollectionTerminalMaps { ids: clone(names::TERMINAL_IDS)?, states: clone(names::TERMINALS)?, stats: clone(names::TERMINAL_STATS)? })
    }
}

impl TerminalMaps for CollectionTerminalMaps {
    fn write_state(&self, index: u32, value: &TerminalStateValue) -> Result<()> {
        self.states.put(&index, value).map_err(|err| anyhow::Error::from(err).context(format!("write terminals[{index}]")))
    }

    fn write_id(&self, mac: &[u8; 6], index: u32) -> Result<()> {
        let key = TerminalIdKey { mac: *mac, pad: 0 };
        self.ids.put(&key, &index).map_err(|err| anyhow::Error::from(err).context("write terminal_ids"))
    }

    fn delete_id(&self, mac: &[u8; 6]) -> Result<()> {
        let key = TerminalIdKey { mac: *mac, pad: 0 };
        match self.ids.delete(&key) {
            Ok(()) => Ok(()),
            Err(err) if err.is_key_not_exist() => Ok(()),
            Err(err) => Err(anyhow::Error::from(err).context("delete terminal_ids")),
        }
    }

    fn clear_stats(&self, index: u32) -> Result<()> {
        self.stats.put_per_cpu_bytes(&index.to_ne_bytes(), &[]).map_err(|err| anyhow::Error::from(err).context(format!("clear terminal_stats[{index}]")))
    }

    fn read_stats(&self, index: u32) -> Result<DeviceCounters> {
        let values = self
            .stats
            .lookup_per_cpu::<u32, TerminalStatsValue>(&index)
            .map_err(|err| anyhow::Error::from(err).context(format!("read terminal_stats[{index}]")))?;
        Ok(DeviceCounters::sum_per_cpu(&values))
    }
}

/// Links and neighbour tables through netlink.
pub struct NetlinkDeviceNetwork;

impl DeviceNetwork for NetlinkDeviceNetwork {
    fn link_index(&self, name: &str) -> Option<i32> {
        nlretry::link_by_name(name).ok().map(|link| link.attrs.index).filter(|index| *index > 0)
    }

    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        let mut out = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let Ok(list) = nlretry::neigh_list(ifindex, family) else { continue };
            for neigh in list {
                if neigh.link_index != ifindex {
                    continue;
                }
                if let Some(mac) = neighbour_device_mac(neigh.family, neigh.state, neigh.hardware_addr.as_deref()) {
                    out.push(DeviceNeighbour { mac, ip: neigh.ip });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod root_tests;
