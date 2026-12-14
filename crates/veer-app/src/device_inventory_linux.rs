//! The device inventory's netlink side (crate::device_inventory): the
//! links, the neighbour tables of the LAN interfaces, the bridge forwarding
//! databases in one `AF_BRIDGE` dump, and the stale-neighbour confirmation
//! the bridge keepalive uses.

use veer_sys::netlink::{self, neigh, Ndmsg, Neigh};
use veer_sys::nlretry;

use crate::device_inventory::{FdbEntry, InventoryHost, InventoryLink};
use crate::device_table::{DeviceNeighbour, DeviceNetwork};
use crate::device_table_linux::NetlinkDeviceNetwork;
use crate::kernel_bridge_neighbor_keepalive_linux::touch_stale_neighbors;
use crate::kernel_runtime_xdp_bridge_linux::is_xdp_bridge_link;

/// The host through netlink.
pub struct NetlinkInventoryHost;

/// A forwarding database entry with a MAC address.
pub fn fdb_entry(entry: &Neigh) -> Option<FdbEntry> {
    if entry.family != netlink::AF_BRIDGE {
        return None;
    }
    let mac: [u8; 6] = entry.hardware_addr.as_deref()?.try_into().ok()?;
    Some(FdbEntry {
        mac,
        port_index: entry.link_index,
        master_index: entry.master_index,
        permanent: entry.state & neigh::NUD_PERMANENT != 0,
        self_entry: entry.flags & neigh::NTF_SELF != 0,
        updated: entry.updated,
    })
}

impl InventoryHost for NetlinkInventoryHost {
    fn links(&self) -> Vec<InventoryLink> {
        let Ok(links) = nlretry::link_list() else { return Vec::new() };
        links.iter().map(|link| InventoryLink { index: link.attrs.index, name: link.attrs.name.clone(), bridge: is_xdp_bridge_link(link) }).collect()
    }

    fn neighbours(&self, ifindex: i32) -> Vec<DeviceNeighbour> {
        NetlinkDeviceNetwork.neighbours(ifindex)
    }

    fn bridge_fdb(&self) -> Vec<FdbEntry> {
        match nlretry::do_retry(|| netlink::neigh_list_execute(Ndmsg { family: netlink::AF_BRIDGE as u8, ..Default::default() })) {
            Ok(entries) => entries.iter().filter_map(fdb_entry).collect(),
            Err(_) => Vec::new(),
        }
    }

    fn confirm_stale_neighbours(&self, ifindex: i32) {
        for family in [netlink::FAMILY_V4, netlink::FAMILY_V6] {
            touch_stale_neighbors(ifindex, family);
        }
    }
}

#[cfg(test)]
mod root_tests;
