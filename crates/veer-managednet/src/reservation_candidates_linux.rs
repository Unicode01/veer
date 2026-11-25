//! Port of internal/managednet/reservation_candidates_linux.go: MACs seen
//! behind managed bridges (FDB) and their IPv4 neighbours.

use std::collections::{HashMap, HashSet};

use anyhow::Result;

use crate::gocompat::{self, HardwareAddr};
use crate::helpers::{canonical_ip_literal, collect_managed_network_child_interfaces, is_visible_interface_ip, normalize_managed_network_reservation_mac_address};
use crate::nl::{self, Link, Neigh};
use crate::repair_linux::load_pve_guest_nics;
use crate::reservation_candidates::{
    attach_discovered_mac_observed_ipv4s, build_reservation_candidates_with_infos, discovered_mac_lookup_key, is_valid_reservation_candidate_mac, normalize_reservation_candidate_mac,
};
use crate::pve::enrich_discovered_macs_with_pve_guest_nics;
use crate::reservation_ipv4::{compare_managed_network_ipv4, is_managed_network_ipv4_reserved_host, normalize_managed_network_ipv4_cidr};
use crate::types::{normalize_managed_network, CandidateDiscoveryOptions, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, ReservationCandidate};

/// Go `DiscoverReservationCandidates`.
pub fn discover_reservation_candidates(networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation], opts: &CandidateDiscoveryOptions) -> Result<Vec<ReservationCandidate>> {
    let Some(load_interface_infos) = &opts.load_interface_infos else {
        return Ok(Vec::new());
    };
    let infos = load_interface_infos()?;
    let discovered = discover_reservation_fdb_macs(networks, &infos)?;
    let observed_ipv4s = discover_reservation_observed_ipv4s(&discovered, networks)?;
    let mut discovered = attach_discovered_mac_observed_ipv4s(&discovered, &observed_ipv4s);
    if let Ok(nics) = load_pve_guest_nics(&opts.repair_options) {
        if !nics.is_empty() {
            discovered = enrich_discovered_macs_with_pve_guest_nics(&discovered, &nics);
        }
    }
    Ok(build_reservation_candidates_with_infos(networks, reservations, &discovered, &infos))
}

fn hw(link: &Link) -> HardwareAddr {
    HardwareAddr(link.hardware_addr_bytes().to_vec())
}

/// Go `DiscoverReservationFDBMACs`: bridge FDB entries (not `self`, not a
/// host MAC) on the allowed children of each enabled IPv4 network.
pub fn discover_reservation_fdb_macs(networks: &[ManagedNetwork], infos: &[InterfaceInfo]) -> Result<Vec<DiscoveredMAC>> {
    if networks.is_empty() || infos.is_empty() {
        return Ok(Vec::new());
    }
    let links = nl::link_list()?;
    let mut link_by_index: HashMap<i32, &Link> = HashMap::with_capacity(links.len());
    let mut link_by_name: HashMap<String, &Link> = HashMap::with_capacity(links.len());
    let mut host_macs: HashSet<String> = HashSet::with_capacity(links.len());
    for link in &links {
        if gocompat::trim_space(&link.name).is_empty() {
            continue;
        }
        link_by_index.insert(link.index, link);
        link_by_name.insert(gocompat::trim_space(&link.name).to_string(), link);
        let mac = normalize_reservation_candidate_mac(&hw(link));
        if !mac.is_empty() {
            host_macs.insert(mac);
        }
    }

    let mut network_by_bridge_index: HashMap<i32, Vec<ManagedNetwork>> = HashMap::new();
    let mut child_allowed: HashMap<i64, HashSet<String>> = HashMap::new();
    for network in networks {
        let network = normalize_managed_network(network.clone());
        if !network.enabled || !network.ipv4_enabled || gocompat::trim_space(&network.bridge).is_empty() {
            continue;
        }
        let Some(bridge) = link_by_name.get(&network.bridge) else {
            continue;
        };
        if bridge.index <= 0 {
            continue;
        }
        let children = collect_managed_network_child_interfaces(&network.bridge, &network.uplink_interface, infos);
        let id = network.id;
        network_by_bridge_index.entry(bridge.index).or_default().push(network.clone());
        if children.is_empty() {
            continue;
        }
        let current: HashSet<String> = children.iter().map(|c| gocompat::trim_space(&c.name)).filter(|n| !n.is_empty()).map(str::to_string).collect();
        child_allowed.insert(id, current);
    }

    let entries = nl::neigh_list_execute_family(nl::AF_BRIDGE)?;

    let mut out: Vec<DiscoveredMAC> = Vec::with_capacity(entries.len());
    for entry in &entries {
        if entry.flags as u8 & nl::NTF_SELF != 0 {
            continue;
        }
        let entry_hw = HardwareAddr(entry.hardware_addr.clone());
        if !is_valid_reservation_candidate_mac(&entry_hw) {
            continue;
        }
        let mac_text = normalize_reservation_candidate_mac(&entry_hw);
        if mac_text.is_empty() || host_macs.contains(&mac_text) {
            continue;
        }
        let Some(link) = link_by_index.get(&entry.link_index) else {
            continue;
        };
        let child_name = gocompat::trim_space(&link.name).to_string();
        if child_name.is_empty() {
            continue;
        }
        let mut bridge_index = entry.master_index;
        if bridge_index <= 0 {
            bridge_index = link.master_index;
        }
        if bridge_index <= 0 {
            continue;
        }
        let Some(networks_for_bridge) = network_by_bridge_index.get(&bridge_index) else {
            continue;
        };
        for network in networks_for_bridge {
            if !child_allowed.get(&network.id).is_some_and(|allowed| allowed.contains(&child_name)) {
                continue;
            }
            out.push(DiscoveredMAC { managed_network_id: network.id, child_interface: child_name.clone(), mac_address: mac_text.clone(), ..Default::default() });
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

/// Go `DiscoverReservationObservedIPv4s`: `network|mac` -> IPv4s seen in
/// the bridge's neighbour table.
pub fn discover_reservation_observed_ipv4s(discovered: &[DiscoveredMAC], networks: &[ManagedNetwork]) -> Result<HashMap<String, Vec<String>>> {
    let mut out = HashMap::new();
    if discovered.is_empty() || networks.is_empty() {
        return Ok(out);
    }
    let mut interested_macs_by_network: HashMap<i64, HashSet<String>> = HashMap::new();
    for item in discovered {
        if item.managed_network_id <= 0 {
            continue;
        }
        let Ok(mac_address) = normalize_managed_network_reservation_mac_address(&item.mac_address) else {
            continue;
        };
        interested_macs_by_network.entry(item.managed_network_id).or_default().insert(mac_address);
    }
    if interested_macs_by_network.is_empty() {
        return Ok(out);
    }

    let links = nl::link_list()?;
    let mut link_by_name: HashMap<String, &Link> = HashMap::with_capacity(links.len());
    let mut host_macs: HashSet<String> = HashSet::with_capacity(links.len());
    for link in &links {
        if gocompat::trim_space(&link.name).is_empty() {
            continue;
        }
        link_by_name.insert(gocompat::trim_space(&link.name).to_string(), link);
        let mac = normalize_reservation_candidate_mac(&hw(link));
        if !mac.is_empty() {
            host_macs.insert(mac);
        }
    }

    for network in networks {
        let network = normalize_managed_network(network.clone());
        let Some(interested_macs) = interested_macs_by_network.get(&network.id) else {
            continue;
        };
        if interested_macs.is_empty() || !network.enabled || !network.ipv4_enabled || gocompat::trim_space(&network.bridge).is_empty() {
            continue;
        }
        let Some(bridge) = link_by_name.get(&network.bridge) else {
            continue;
        };
        if bridge.index <= 0 {
            continue;
        }
        let member_indexes = list_bridge_member_indexes(bridge.index)?;
        let neighbors = list_bridge_ipv4_neighbors(bridge.index)?;
        for (mac_address, ips) in collect_observed_ipv4s_for_network(&network, bridge.index, &member_indexes, &host_macs, interested_macs, &neighbors) {
            if ips.is_empty() {
                continue;
            }
            out.insert(discovered_mac_lookup_key(network.id, &mac_address), ips);
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct ObservedIPv4Candidate {
    ip: String,
    quality: i32,
    order: usize,
}

/// Go `CollectObservedIPv4sForNetwork`: per MAC, the usable IPv4s of its
/// neighbour entries on the bridge, best neighbour state first.
pub fn collect_observed_ipv4s_for_network(
    network: &ManagedNetwork,
    bridge_index: i32,
    member_indexes: &HashSet<i32>,
    host_macs: &HashSet<String>,
    interested_macs: &HashSet<String>,
    neighbors: &[Neigh],
) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    if bridge_index <= 0 || interested_macs.is_empty() || neighbors.is_empty() {
        return out;
    }
    let Ok((_, gateway, subnet)) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr) else {
        return out;
    };

    let mut candidates_by_mac: HashMap<String, HashMap<String, ObservedIPv4Candidate>> = HashMap::new();
    let mut next_order = 0usize;
    for neighbor in neighbors {
        if !reservation_neighbor_belongs_to_bridge(neighbor, bridge_index, member_indexes) {
            continue;
        }
        if !reservation_neighbor_state_usable(neighbor.state) {
            continue;
        }
        let mac_address = normalize_reservation_candidate_mac(&HardwareAddr(neighbor.hardware_addr.clone()));
        if mac_address.is_empty() || !interested_macs.contains(&mac_address) || host_macs.contains(&mac_address) {
            continue;
        }
        let ip = neighbor.ip.to4().unwrap_or_default();
        if !is_visible_interface_ip(&ip) || !subnet.contains(&ip) {
            continue;
        }
        let ip_text = canonical_ip_literal(&ip);
        if ip_text == gateway || is_managed_network_ipv4_reserved_host(&ip, &subnet.ip.to4().unwrap_or_default(), &subnet.mask) {
            continue;
        }
        let by_ip = candidates_by_mac.entry(mac_address).or_default();
        let quality = reservation_neighbor_state_quality(neighbor.state);
        if let Some(existing) = by_ip.get_mut(&ip_text) {
            if quality > existing.quality {
                existing.quality = quality;
            }
            continue;
        }
        by_ip.insert(ip_text.clone(), ObservedIPv4Candidate { ip: ip_text, quality, order: next_order });
        next_order += 1;
    }

    for (mac_address, by_ip) in candidates_by_mac {
        let mut items: Vec<ObservedIPv4Candidate> = by_ip.into_values().collect();
        items.sort_by(|a, b| {
            b.quality
                .cmp(&a.quality)
                .then_with(|| a.order.cmp(&b.order))
                .then_with(|| compare_managed_network_ipv4(&a.ip, &b.ip).cmp(&0))
        });
        out.insert(mac_address, items.into_iter().map(|item| item.ip).collect());
    }
    out
}

fn list_bridge_ipv4_neighbors(bridge_index: i32) -> Result<Vec<Neigh>> {
    let mut out = nl::neigh_list(bridge_index, nl::AF_INET)?;
    if bridge_index > 0 {
        if let Ok(extra) = nl::neigh_list(0, nl::AF_INET) {
            out.extend(extra);
        }
    }
    Ok(out)
}

fn reservation_neighbor_belongs_to_bridge(neighbor: &Neigh, bridge_index: i32, member_indexes: &HashSet<i32>) -> bool {
    if bridge_index <= 0 {
        return false;
    }
    if neighbor.link_index == bridge_index || neighbor.master_index == bridge_index {
        return true;
    }
    if neighbor.link_index <= 0 {
        return false;
    }
    member_indexes.contains(&neighbor.link_index)
}

fn reservation_neighbor_state_usable(state: i32) -> bool {
    if state == 0 {
        return true;
    }
    state & nl::NUD_INCOMPLETE == 0 && state & nl::NUD_FAILED == 0
}

fn reservation_neighbor_state_quality(state: i32) -> i32 {
    if state & nl::NUD_PERMANENT != 0 {
        60
    } else if state & nl::NUD_REACHABLE != 0 {
        50
    } else if state & nl::NUD_PROBE != 0 {
        40
    } else if state & nl::NUD_DELAY != 0 {
        30
    } else if state & nl::NUD_STALE != 0 {
        20
    } else if state & nl::NUD_NOARP != 0 {
        10
    } else {
        5
    }
}

fn list_bridge_member_indexes(bridge_index: i32) -> Result<HashSet<i32>> {
    let links = nl::link_list()?;
    Ok(links.iter().filter(|link| link.master_index == bridge_index).map(|link| link.index).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gocompat::IP;

    #[test]
    fn collect_managed_network_observed_ipv4s_for_network_prefers_higher_quality_neighbor_state() {
        let mac_address = "bc:24:11:84:f5:2c".to_string();
        let guest = vec![0xbc, 0x24, 0x11, 0x84, 0xf5, 0x2c];
        let neigh = |ip: [u8; 4], hw: &Vec<u8>, link_index: i32, state: i32| Neigh {
            ip: IP::v4(ip[0], ip[1], ip[2], ip[3]),
            hardware_addr: hw.clone(),
            link_index,
            state,
            ..Default::default()
        };
        let host = vec![0x84, 0x47, 0x09, 0x4c, 0x53, 0xf2];
        let got = collect_observed_ipv4s_for_network(
            &ManagedNetwork { id: 1, name: "vmbr".to_string(), bridge: "vmbr0".to_string(), ipv4_enabled: true, ipv4_cidr: "192.168.4.1/24".to_string(), enabled: true, ..Default::default() },
            5,
            &[7].into_iter().collect(),
            &["84:47:09:4c:53:f2".to_string()].into_iter().collect(),
            &[mac_address.clone()].into_iter().collect(),
            &[
                neigh([192, 168, 4, 5], &guest, 5, nl::NUD_STALE),
                neigh([192, 168, 4, 6], &guest, 7, nl::NUD_REACHABLE),
                neigh([192, 168, 4, 1], &guest, 5, nl::NUD_REACHABLE),
                neigh([192, 168, 4, 9], &host, 5, nl::NUD_REACHABLE),
                neigh([192, 168, 4, 10], &guest, 11, nl::NUD_REACHABLE),
                neigh([192, 168, 4, 11], &guest, 5, nl::NUD_FAILED),
            ],
        );
        assert_eq!(got.get(&mac_address).cloned().unwrap_or_default(), vec!["192.168.4.6", "192.168.4.5"]);
    }
}
