//! Port of internal/managednet/reservation_candidates.go: DHCP reservation
//! suggestions for the MACs seen behind managed bridges.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

use veer_gocompat::strings::to_lower;
use veer_sys::goip::{self, hardware_addr_string};
use veer_sys::netlink::{neigh, Neigh};
use veer_sys::netutil::is_visible_interface_ip;

use crate::reservation_ipv4::{build_reservation_ipv4_plan, ipv4_of_literal, normalize_managed_network_ipv4_cidr, normalize_managed_network_ipv4_literal, Subnet};
use crate::types::{
    normalize_managed_network, normalize_managed_network_reservation, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, ReservationCandidate,
    RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT, RESERVATION_CANDIDATE_STATUS_AVAILABLE, RESERVATION_CANDIDATE_STATUS_RESERVED, RESERVATION_CANDIDATE_STATUS_UNAVAILABLE,
};

const NO_FREE_IPV4: &str = "no free ipv4 remains inside dhcp pool";

/// Go `BuildReservationCandidates`.
pub fn build_reservation_candidates(networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation], discovered: &[DiscoveredMAC]) -> Vec<ReservationCandidate> {
    build_reservation_candidates_with_infos(networks, reservations, discovered, &[])
}

/// Go `BuildReservationCandidatesWithInfos`: one candidate per discovered
/// MAC of an enabled IPv4 network (deduplicated), by network ID, child
/// interface and MAC. A reserved MAC shows its reservation; otherwise the
/// next free pool address is suggested, preferring addresses the guest was
/// seen with (neighbour entries, then the child interface's addresses).
pub fn build_reservation_candidates_with_infos(
    networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    discovered: &[DiscoveredMAC],
    infos: &[InterfaceInfo],
) -> Vec<ReservationCandidate> {
    if discovered.is_empty() || networks.is_empty() {
        return Vec::new();
    }
    let network_by_id: HashMap<i64, ManagedNetwork> = networks.iter().map(|n| (n.id, normalize_managed_network(n))).collect();

    let mut candidates_by_network: BTreeMap<i64, Vec<DiscoveredMAC>> = BTreeMap::new();
    for item in dedupe_discovered_macs(discovered) {
        if network_by_id.get(&item.managed_network_id).is_some_and(|n| n.enabled && n.ipv4_enabled) {
            candidates_by_network.entry(item.managed_network_id).or_default().push(item);
        }
    }

    let mut reservations_by_network: HashMap<i64, Vec<ManagedNetworkReservation>> = HashMap::new();
    let mut reservation_by_mac: HashMap<(i64, String), ManagedNetworkReservation> = HashMap::new();
    for item in reservations.iter().filter(|r| r.managed_network_id > 0) {
        let item = normalize_managed_network_reservation(item);
        reservation_by_mac.insert((item.managed_network_id, to_lower(&item.mac_address)), item.clone());
        reservations_by_network.entry(item.managed_network_id).or_default().push(item);
    }
    let info_by_name: HashMap<&str, &InterfaceInfo> = infos.iter().filter(|i| !i.name.trim().is_empty()).map(|i| (i.name.trim(), i)).collect();
    let empty_info = InterfaceInfo::default();

    let mut out = Vec::new();
    for (network_id, mut items) in candidates_by_network {
        let network = &network_by_id[&network_id];
        items.sort_by(|a, b| a.child_interface.cmp(&b.child_interface).then_with(|| a.mac_address.cmp(&b.mac_address)));
        let network_reservations = reservations_by_network.get(&network_id).map(Vec::as_slice).unwrap_or(&[]);
        let mut suggest = ReservationIPv4Suggester::new(network, network_reservations);
        for item in &items {
            let mut candidate = ReservationCandidate {
                managed_network_id: network.id,
                managed_network_name: network.name.clone(),
                managed_network_bridge: network.bridge.clone(),
                child_interface: item.child_interface.clone(),
                mac_address: to_lower(item.mac_address.trim()),
                pve_vmid: item.pve_vmid.trim().to_string(),
                pve_guest_name: item.pve_guest_name.trim().to_string(),
                pve_guest_nic: item.pve_guest_nic.trim().to_string(),
                suggested_remark: build_reservation_candidate_remark(item),
                ..Default::default()
            };
            if let Some(existing) = reservation_by_mac.get(&(network_id, candidate.mac_address.clone())) {
                candidate.status = RESERVATION_CANDIDATE_STATUS_RESERVED.to_string();
                candidate.status_message = "already reserved".to_string();
                candidate.existing_reservation_id = existing.id;
                candidate.existing_reservation_ipv4 = existing.ipv4_address.clone();
                candidate.existing_reservation_remark = existing.remark.clone();
                candidate.suggested_ipv4 = existing.ipv4_address.clone();
                candidate.ipv4_candidates = vec![existing.ipv4_address.clone()];
                out.push(candidate);
                continue;
            }
            let info = info_by_name.get(item.child_interface.as_str()).copied().unwrap_or(&empty_info);
            let preferred = reservation_preferred_ipv4s(network, &item.observed_ipv4s, info);
            match suggest.next_preferred(preferred.first().copied()) {
                Ok(suggested) => {
                    candidate.status = RESERVATION_CANDIDATE_STATUS_AVAILABLE.to_string();
                    candidate.suggested_ipv4 = suggested.to_string();
                    candidate.ipv4_candidates = build_reservation_candidate_ipv4_choices(network, network_reservations, &preferred, suggested);
                }
                Err(reason) => {
                    candidate.status = RESERVATION_CANDIDATE_STATUS_UNAVAILABLE.to_string();
                    candidate.status_message = reason;
                }
            }
            out.push(candidate);
        }
    }
    out
}

/// Go `reservationPreferredIPv4s`: the observed addresses, then (when the
/// child interface is known) its addresses, that are usable hosts of the
/// network other than the gateway; deduplicated, in order.
fn reservation_preferred_ipv4s(network: &ManagedNetwork, observed_ipv4s: &[String], info: &InterfaceInfo) -> Vec<Ipv4Addr> {
    let Ok((_, gateway, subnet)) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr) else {
        return Vec::new();
    };
    let info_addrs: &[String] = if info.name.trim().is_empty() { &[] } else { info.addrs.as_slice() };
    let mut out: Vec<Ipv4Addr> = Vec::new();
    for raw in observed_ipv4s.iter().chain(info_addrs) {
        let Ok(ip) = normalize_managed_network_ipv4_literal(raw) else {
            continue;
        };
        if subnet.contains(ip) && ip != gateway && !subnet.is_reserved_host(ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Go `buildReservationCandidateIPv4Choices`: up to five addresses, the
/// suggested one first, then the preferred ones, then the pool in order.
fn build_reservation_candidate_ipv4_choices(network: &ManagedNetwork, reservations: &[ManagedNetworkReservation], preferred: &[Ipv4Addr], suggested: Ipv4Addr) -> Vec<String> {
    let limit = RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT;
    let mut suggest = ReservationIPv4Suggester::new(network, reservations);
    let mut out: Vec<String> = Vec::new();
    for value in std::iter::once(suggested).chain(preferred.iter().copied()) {
        if out.len() >= limit {
            break;
        }
        if let Some(current) = suggest.reserve_preferred(value) {
            out.push(current.to_string());
        }
    }
    while out.len() < limit {
        match suggest.next() {
            Ok(current) => out.push(current.to_string()),
            Err(_) => break,
        }
    }
    out
}

/// Go `DedupeDiscoveredMACs`: trimmed and lower-cased, one entry per
/// (network, MAC) keeping the one with the richest Proxmox metadata (the
/// first on a tie, in network/child/MAC order) and the observed IPv4s of
/// all of them.
pub fn dedupe_discovered_macs(items: &[DiscoveredMAC]) -> Vec<DiscoveredMAC> {
    let mut sorted = items.to_vec();
    sorted.sort_by(|a, b| {
        a.managed_network_id
            .cmp(&b.managed_network_id)
            .then_with(|| a.child_interface.cmp(&b.child_interface))
            .then_with(|| a.mac_address.cmp(&b.mac_address))
    });
    let mut out: Vec<DiscoveredMAC> = Vec::with_capacity(sorted.len());
    let mut seen: HashMap<String, usize> = HashMap::new();
    for mut item in sorted {
        item.child_interface = item.child_interface.trim().to_string();
        item.mac_address = to_lower(item.mac_address.trim());
        item.observed_ipv4s = normalize_discovered_mac_ipv4s(&item.observed_ipv4s);
        item.pve_vmid = item.pve_vmid.trim().to_string();
        item.pve_guest_name = item.pve_guest_name.trim().to_string();
        item.pve_guest_nic = item.pve_guest_nic.trim().to_string();
        if item.managed_network_id <= 0 || item.child_interface.is_empty() || item.mac_address.is_empty() {
            continue;
        }
        let key = discovered_mac_lookup_key(item.managed_network_id, &item.mac_address);
        if let Some(&index) = seen.get(&key) {
            let merged = merge_discovered_mac_ipv4s(&out[index].observed_ipv4s, &item.observed_ipv4s);
            if discovered_mac_quality(&item) > discovered_mac_quality(&out[index]) {
                out[index] = item;
            }
            out[index].observed_ipv4s = merged;
            continue;
        }
        seen.insert(key, out.len());
        out.push(item);
    }
    out
}

/// Go `discoveredMACLookupKey`: `<network>|<mac>`, empty for network 0 or
/// no MAC.
pub(crate) fn discovered_mac_lookup_key(network_id: i64, mac_address: &str) -> String {
    let mac_address = to_lower(mac_address.trim());
    if network_id == 0 || mac_address.is_empty() {
        return String::new();
    }
    format!("{network_id}|{mac_address}")
}

/// Go `normalizeDiscoveredMACIPv4s`: valid IPv4 literals, canonical,
/// deduplicated, in order.
fn normalize_discovered_mac_ipv4s(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in values {
        if let Ok(ip) = normalize_managed_network_ipv4_literal(raw) {
            let text = ip.to_string();
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

fn merge_discovered_mac_ipv4s(left: &[String], right: &[String]) -> Vec<String> {
    normalize_discovered_mac_ipv4s(&[left, right].concat())
}

fn discovered_mac_quality(item: &DiscoveredMAC) -> i32 {
    let mut score = 0;
    if !item.pve_guest_name.trim().is_empty() {
        score += 4;
    }
    if !item.pve_vmid.trim().is_empty() {
        score += 2;
    }
    if !item.pve_guest_nic.trim().is_empty() {
        score += 1;
    }
    if to_lower(item.child_interface.trim()).starts_with("tap") {
        score += 1;
    }
    score
}

/// Go `buildReservationCandidateRemark`.
fn build_reservation_candidate_remark(item: &DiscoveredMAC) -> String {
    let guest_name = item.pve_guest_name.trim();
    let vmid = item.pve_vmid.trim();
    let guest_nic = item.pve_guest_nic.trim();
    match (guest_name.is_empty(), vmid.is_empty(), guest_nic.is_empty()) {
        (false, _, false) => format!("{guest_name} / {guest_nic}"),
        (false, false, true) => format!("{guest_name} / vm{vmid}"),
        (false, true, true) => guest_name.to_string(),
        (true, false, false) => format!("vm{vmid} / {guest_nic}"),
        (true, false, true) => format!("vm{vmid}"),
        (true, true, _) => item.child_interface.trim().to_string(),
    }
}

/// Go `reservationIPv4Suggester`: hands out pool addresses in order,
/// skipping reserved and already handed-out ones.
struct ReservationIPv4Suggester {
    /// The pool, server and subnet; `Err` holds why the network has none.
    plan: Result<(u64, u64, Ipv4Addr, Subnet), String>,
    next: u64,
    used: HashSet<Ipv4Addr>,
    exhausted: bool,
}

impl ReservationIPv4Suggester {
    fn new(network: &ManagedNetwork, reservations: &[ManagedNetworkReservation]) -> ReservationIPv4Suggester {
        let plan = build_reservation_ipv4_plan(network)
            .map(|plan| (u32::from(plan.pool_start) as u64, u32::from(plan.pool_end) as u64, plan.server_ip, plan.subnet))
            .map_err(|err| format!("{err:#}"));
        // Go maps an unparsable reservation address to 0.0.0.0.
        let used = reservations
            .iter()
            .filter(|r| !r.ipv4_address.trim().is_empty())
            .map(|r| ipv4_of_literal(&r.ipv4_address).unwrap_or(Ipv4Addr::UNSPECIFIED))
            .collect();
        let next = plan.as_ref().map(|p| p.0).unwrap_or(0);
        ReservationIPv4Suggester { plan, next, used, exhausted: false }
    }

    /// Go `Next`: the next free pool address, or why there is none.
    fn next(&mut self) -> Result<Ipv4Addr, String> {
        let (_, end, _, _) = match &self.plan {
            Ok(plan) => *plan,
            Err(reason) if reason.trim().is_empty() => return Err(NO_FREE_IPV4.to_string()),
            Err(reason) => return Err(reason.clone()),
        };
        if !self.exhausted {
            while self.next <= end {
                let current = Ipv4Addr::from(self.next as u32);
                self.next += 1;
                if self.used.insert(current) {
                    return Ok(current);
                }
            }
            self.exhausted = true;
        }
        Err(NO_FREE_IPV4.to_string())
    }

    /// Go `NextPreferred`.
    fn next_preferred(&mut self, preferred: Option<Ipv4Addr>) -> Result<Ipv4Addr, String> {
        if let Some(current) = preferred.and_then(|ip| self.reserve_preferred(ip)) {
            return Ok(current);
        }
        self.next()
    }

    /// Go `reservePreferred`: takes `ip` if it is a free usable host of the
    /// subnet other than the server (it need not be inside the pool).
    fn reserve_preferred(&mut self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        let (_, _, server, subnet) = *self.plan.as_ref().ok()?;
        if !subnet.contains(ip) || subnet.is_reserved_host(ip) || ip == server || !self.used.insert(ip) {
            return None;
        }
        Some(ip)
    }
}

/// Go `AttachDiscoveredMACObservedIPv4s`: adds the observed IPv4s keyed by
/// `<network>|<mac>`.
pub fn attach_discovered_mac_observed_ipv4s(items: &[DiscoveredMAC], observed_by_key: &HashMap<String, Vec<String>>) -> Vec<DiscoveredMAC> {
    let mut out = items.to_vec();
    if observed_by_key.is_empty() {
        return out;
    }
    for item in out.iter_mut() {
        let key = discovered_mac_lookup_key(item.managed_network_id, &item.mac_address);
        if key.is_empty() {
            continue;
        }
        let extra = observed_by_key.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        item.observed_ipv4s = merge_discovered_mac_ipv4s(&item.observed_ipv4s, extra);
    }
    out
}

/// Go `NormalizeReservationCandidateMAC`: the lower-case text of a unicast,
/// non-zero 6-byte MAC, else empty.
pub fn normalize_reservation_candidate_mac(hw: &[u8]) -> String {
    if !is_valid_reservation_candidate_mac(hw) {
        return String::new();
    }
    hardware_addr_string(hw)
}

pub(crate) fn is_valid_reservation_candidate_mac(hw: &[u8]) -> bool {
    hw.len() == 6 && hw.iter().any(|b| *b != 0) && hw[0] & 1 == 0
}

/// Go `CollectObservedIPv4sForNetwork` (Linux-only in Go): per interesting MAC, the usable
/// IPv4 hosts of the network its neighbour entries on the bridge (or its
/// ports) name, best neighbour state first, then first seen.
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
    // MAC -> (ip, quality, first-seen order)
    let mut candidates: HashMap<String, Vec<(Ipv4Addr, i32, usize)>> = HashMap::new();
    let mut next_order = 0;
    for neighbor in neighbors {
        let belongs = neighbor.link_index == bridge_index
            || neighbor.master_index == bridge_index
            || (neighbor.link_index > 0 && member_indexes.contains(&neighbor.link_index));
        if !belongs || !reservation_neighbor_state_usable(neighbor.state) {
            continue;
        }
        let mac = normalize_reservation_candidate_mac(neighbor.hardware_addr.as_deref().unwrap_or(&[]));
        if mac.is_empty() || !interested_macs.contains(&mac) || host_macs.contains(&mac) {
            continue;
        }
        let Some(ip) = neighbor.ip.as_ref().and_then(goip::to4) else {
            continue;
        };
        if !is_visible_interface_ip(Some(&ip.into())) || !subnet.contains(ip) || ip == gateway || subnet.is_reserved_host(ip) {
            continue;
        }
        let quality = reservation_neighbor_state_quality(neighbor.state);
        let entries = candidates.entry(mac).or_default();
        match entries.iter_mut().find(|(seen, _, _)| *seen == ip) {
            Some(existing) => existing.1 = existing.1.max(quality),
            None => {
                entries.push((ip, quality, next_order));
                next_order += 1;
            }
        }
    }
    for (mac, mut entries) in candidates {
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
        out.insert(mac, entries.into_iter().map(|(ip, _, _)| ip.to_string()).collect());
    }
    out
}

/// Go `reservationNeighborStateUsable`: not INCOMPLETE or FAILED.
fn reservation_neighbor_state_usable(state: i32) -> bool {
    state == 0 || state & (neigh::NUD_INCOMPLETE | neigh::NUD_FAILED) == 0
}

/// Go `reservationNeighborStateQuality`.
fn reservation_neighbor_state_quality(state: i32) -> i32 {
    [(neigh::NUD_PERMANENT, 60), (neigh::NUD_REACHABLE, 50), (neigh::NUD_PROBE, 40), (neigh::NUD_DELAY, 30), (neigh::NUD_STALE, 20), (neigh::NUD_NOARP, 10)]
        .iter()
        .find(|(flag, _)| state & flag != 0)
        .map_or(5, |(_, quality)| *quality)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(id: i64, name: &str, bridge: &str, cidr: &str, start: &str, end: &str) -> ManagedNetwork {
        ManagedNetwork {
            id,
            name: name.to_string(),
            bridge: bridge.to_string(),
            ipv4_enabled: true,
            ipv4_cidr: cidr.to_string(),
            ipv4_pool_start: start.to_string(),
            ipv4_pool_end: end.to_string(),
            enabled: true,
            ..Default::default()
        }
    }

    fn mac(network_id: i64, child: &str, mac: &str, vmid: &str, guest: &str, nic: &str) -> DiscoveredMAC {
        DiscoveredMAC {
            managed_network_id: network_id,
            child_interface: child.to_string(),
            mac_address: mac.to_string(),
            pve_vmid: vmid.to_string(),
            pve_guest_name: guest.to_string(),
            pve_guest_nic: nic.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn build_managed_network_reservation_candidates_suggests_free_ips_and_marks_reserved() {
        let items = build_reservation_candidates(
            &[network(7, "vm100-lan", "vmbr10", "10.0.0.1/24", "10.0.0.100", "10.0.0.101")],
            &[ManagedNetworkReservation { id: 12, managed_network_id: 7, mac_address: "aa:bb:cc:dd:ee:ff".to_string(), ipv4_address: "10.0.0.100".to_string(), remark: "vm100".to_string() }],
            &[
                mac(7, "tap100i0", "aa:bb:cc:dd:ee:ff", "100", "web-100", "net0"),
                mac(7, "tap101i0", "aa:bb:cc:dd:ee:11", "101", "db-101", "net0"),
                mac(7, "tap102i0", "aa:bb:cc:dd:ee:22", "", "", ""),
            ],
        );
        assert_eq!(items.len(), 3);
        assert!(items[0].status == RESERVATION_CANDIDATE_STATUS_RESERVED && items[0].existing_reservation_id == 12 && items[0].suggested_ipv4 == "10.0.0.100", "items[0] = {:?}", items[0]);
        assert_eq!(items[0].ipv4_candidates, vec!["10.0.0.100"]);
        assert!(items[0].suggested_remark == "web-100 / net0" && items[0].pve_guest_name == "web-100" && items[0].pve_vmid == "100", "items[0] = {:?}", items[0]);
        assert!(items[1].status == RESERVATION_CANDIDATE_STATUS_AVAILABLE && items[1].suggested_ipv4 == "10.0.0.101", "items[1] = {:?}", items[1]);
        assert_eq!(items[1].ipv4_candidates, vec!["10.0.0.101"]);
        assert_eq!(items[1].suggested_remark, "db-101 / net0");
        assert!(items[2].status == RESERVATION_CANDIDATE_STATUS_UNAVAILABLE && items[2].suggested_ipv4.is_empty(), "items[2] = {:?}", items[2]);
        assert!(items[2].ipv4_candidates.is_empty(), "items[2].ipv4_candidates = {:?}", items[2].ipv4_candidates);
    }

    #[test]
    fn dedupe_managed_network_discovered_macs_prefers_richer_pve_guest_metadata() {
        let mut first = mac(7, "fwpr100p0", "aa:bb:cc:dd:ee:ff", "", "", "");
        first.observed_ipv4s = vec!["192.168.4.6".to_string()];
        let got = dedupe_discovered_macs(&[first, mac(7, "tap100i0", "aa:bb:cc:dd:ee:ff", "100", "web-100", "net0")]);
        assert_eq!(got.len(), 1);
        assert!(got[0].child_interface == "tap100i0" && got[0].pve_guest_name == "web-100", "{got:?}");
        assert_eq!(got[0].observed_ipv4s, vec!["192.168.4.6"]);
    }

    #[test]
    fn build_managed_network_reservation_candidates_prefers_child_interface_ipv4() {
        let items = build_reservation_candidates_with_infos(
            &[network(7, "vm101-lan", "vmbr10", "192.168.4.1/24", "192.168.4.2", "192.168.4.50")],
            &[],
            &[mac(7, "tap101i0", "aa:bb:cc:dd:ee:11", "101", "", "")],
            &[InterfaceInfo { name: "tap101i0".to_string(), addrs: vec!["192.168.4.3".to_string()].into(), ..Default::default() }],
        );
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, RESERVATION_CANDIDATE_STATUS_AVAILABLE);
        assert_eq!(items[0].suggested_ipv4, "192.168.4.3");
        let candidates = &items[0].ipv4_candidates;
        assert!(candidates.len() >= 2, "{candidates:?}");
        assert_eq!(candidates[0], "192.168.4.3");
        assert!(candidates[1..].iter().any(|c| c == "192.168.4.2"), "{candidates:?}");
    }

    #[test]
    fn build_managed_network_reservation_candidates_prefers_observed_guest_ipv4_over_pool_fallback() {
        let mut item = mac(7, "tap104i0", "bc:24:11:84:f5:2c", "104", "SelfWindows", "net0");
        item.observed_ipv4s = vec!["192.168.4.6".to_string()];
        let items = build_reservation_candidates_with_infos(&[network(7, "vm104-lan", "vmbr0", "192.168.4.1/24", "192.168.4.5", "192.168.4.50")], &[], &[item], &[]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].suggested_ipv4, "192.168.4.6");
        let candidates = &items[0].ipv4_candidates;
        assert!(candidates.len() >= 2, "{candidates:?}");
        assert_eq!(candidates[0], "192.168.4.6");
        assert_eq!(candidates[1], "192.168.4.5");
    }

    #[test]
    fn normalize_managed_network_reservation_candidate_mac_rejects_invalid_and_normalizes_valid() {
        assert_eq!(normalize_reservation_candidate_mac(&[0xff; 6]), "");
        assert_eq!(normalize_reservation_candidate_mac(&[0; 6]), "");
        assert_eq!(normalize_reservation_candidate_mac(&[0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]), "bc:24:11:31:53:db");
    }
}
