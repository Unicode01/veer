//! Port of internal/managednet/reservation_candidates_linux.go: the MACs
//! seen behind managed bridges (bridge FDB) and their IPv4 neighbours.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use veer_sys::netlink::{self, neigh, Link, Ndmsg};
use veer_sys::nlretry;

use crate::helpers::{collect_managed_network_child_interfaces, normalize_managed_network_reservation_mac_address};
use crate::pve::enrich_discovered_macs_with_pve_guest_nics;
use crate::repair_links::load_pve_guest_nics;
use crate::reservation_candidates::{
    attach_discovered_mac_observed_ipv4s, build_reservation_candidates_with_infos, collect_observed_ipv4s_for_network, discovered_mac_lookup_key, is_valid_reservation_candidate_mac,
    normalize_reservation_candidate_mac,
};
use crate::types::{normalize_managed_network, CandidateDiscoveryOptions, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, ReservationCandidate};

/// Go `DiscoverReservationCandidates`: FDB MACs, their observed IPv4s and
/// Proxmox metadata, turned into reservation candidates.
pub fn discover_reservation_candidates(networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation], opts: &CandidateDiscoveryOptions) -> Result<Vec<ReservationCandidate>> {
    let Some(load_interface_infos) = &opts.load_interface_infos else {
        return Ok(Vec::new());
    };
    let infos = load_interface_infos()?;
    let discovered = discover_reservation_fdb_macs(networks, &infos)?;
    let observed = discover_reservation_observed_ipv4s(&discovered, networks)?;
    let mut discovered = attach_discovered_mac_observed_ipv4s(&discovered, &observed);
    if let Ok(nics) = load_pve_guest_nics(&opts.repair_options) {
        if !nics.is_empty() {
            discovered = enrich_discovered_macs_with_pve_guest_nics(&discovered, &nics);
        }
    }
    Ok(build_reservation_candidates_with_infos(networks, reservations, &discovered, &infos))
}

/// The links of the namespace by name, and the MACs of all of them.
fn host_links() -> Result<(Vec<Link>, HashSet<String>)> {
    let links: Vec<Link> = nlretry::link_list()?.into_iter().filter(|l| !l.attrs.name.trim().is_empty()).collect();
    let host_macs = links
        .iter()
        .map(|l| normalize_reservation_candidate_mac(l.attrs.hardware_addr.as_deref().unwrap_or(&[])))
        .filter(|m| !m.is_empty())
        .collect();
    Ok((links, host_macs))
}

/// Go `DiscoverReservationFDBMACs`: the bridge FDB entries (not `self`, not
/// a host MAC) on the attachable children of each enabled IPv4 network.
/// The neighbour dump is not retried when interrupted.
pub fn discover_reservation_fdb_macs(networks: &[ManagedNetwork], infos: &[InterfaceInfo]) -> Result<Vec<DiscoveredMAC>> {
    if networks.is_empty() || infos.is_empty() {
        return Ok(Vec::new());
    }
    let (links, host_macs) = host_links()?;
    let link_by_index: HashMap<i32, &Link> = links.iter().map(|l| (l.attrs.index, l)).collect();
    let link_by_name: HashMap<&str, &Link> = links.iter().map(|l| (l.attrs.name.trim(), l)).collect();

    let mut networks_by_bridge_index: HashMap<i32, Vec<i64>> = HashMap::new();
    let mut child_allowed: HashMap<i64, HashSet<String>> = HashMap::new();
    for network in networks.iter().map(normalize_managed_network) {
        if !network.enabled || !network.ipv4_enabled || network.bridge.is_empty() {
            continue;
        }
        let Some(bridge) = link_by_name.get(network.bridge.as_str()).filter(|b| b.attrs.index > 0) else {
            continue;
        };
        networks_by_bridge_index.entry(bridge.attrs.index).or_default().push(network.id);
        let children: HashSet<String> =
            collect_managed_network_child_interfaces(&network.bridge, &network.uplink_interface, infos).iter().map(|c| c.name.trim().to_string()).filter(|n| !n.is_empty()).collect();
        if !children.is_empty() {
            child_allowed.insert(network.id, children);
        }
    }

    let entries = netlink::neigh_list_execute(Ndmsg { family: netlink::AF_BRIDGE as u8, ..Default::default() })?;
    let mut out: Vec<DiscoveredMAC> = Vec::new();
    for entry in &entries {
        if entry.flags & neigh::NTF_SELF != 0 {
            continue;
        }
        let hw = entry.hardware_addr.as_deref().unwrap_or(&[]);
        if !is_valid_reservation_candidate_mac(hw) {
            continue;
        }
        let mac = normalize_reservation_candidate_mac(hw);
        if host_macs.contains(&mac) {
            continue;
        }
        let Some(link) = link_by_index.get(&entry.link_index) else {
            continue;
        };
        let child = link.attrs.name.trim();
        let bridge_index = if entry.master_index > 0 { entry.master_index } else { link.attrs.master_index };
        if child.is_empty() || bridge_index <= 0 {
            continue;
        }
        for network_id in networks_by_bridge_index.get(&bridge_index).map(Vec::as_slice).unwrap_or(&[]) {
            if child_allowed.get(network_id).is_some_and(|allowed| allowed.contains(child)) {
                out.push(DiscoveredMAC { managed_network_id: *network_id, child_interface: child.to_string(), mac_address: mac.clone(), ..Default::default() });
            }
        }
    }
    out.sort_by(|a, b| {
        a.managed_network_id
            .cmp(&b.managed_network_id)
            .then_with(|| a.child_interface.cmp(&b.child_interface))
            .then_with(|| a.mac_address.cmp(&b.mac_address))
    });
    Ok(out)
}

/// Go `DiscoverReservationObservedIPv4s`: `<network>|<mac>` -> the IPv4s
/// the bridge's neighbour table has for that MAC.
pub fn discover_reservation_observed_ipv4s(discovered: &[DiscoveredMAC], networks: &[ManagedNetwork]) -> Result<HashMap<String, Vec<String>>> {
    let mut out = HashMap::new();
    let mut interested_by_network: HashMap<i64, HashSet<String>> = HashMap::new();
    for item in discovered.iter().filter(|i| i.managed_network_id > 0) {
        if let Ok(mac) = normalize_managed_network_reservation_mac_address(&item.mac_address) {
            interested_by_network.entry(item.managed_network_id).or_default().insert(mac);
        }
    }
    if interested_by_network.is_empty() || networks.is_empty() {
        return Ok(out);
    }
    let (links, host_macs) = host_links()?;
    for network in networks.iter().map(normalize_managed_network) {
        let Some(interested) = interested_by_network.get(&network.id) else {
            continue;
        };
        if interested.is_empty() || !network.enabled || !network.ipv4_enabled || network.bridge.is_empty() {
            continue;
        }
        let Some(bridge) = links.iter().find(|l| l.attrs.name.trim() == network.bridge && l.attrs.index > 0) else {
            continue;
        };
        let bridge_index = bridge.attrs.index;
        let members: HashSet<i32> = nlretry::link_list()?.iter().filter(|l| l.attrs.master_index == bridge_index).map(|l| l.attrs.index).collect();
        let mut neighbors = nlretry::neigh_list(bridge_index, netlink::AF_INET)?;
        if let Ok(extra) = nlretry::neigh_list(0, netlink::AF_INET) {
            neighbors.extend(extra);
        }
        for (mac, ips) in collect_observed_ipv4s_for_network(&network, bridge_index, &members, &host_macs, interested, &neighbors) {
            if !ips.is_empty() {
                out.insert(discovered_mac_lookup_key(network.id, &mac), ips);
            }
        }
    }
    Ok(out)
}
