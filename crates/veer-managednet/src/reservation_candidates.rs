//! Port of internal/managednet/reservation_candidates.go.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::gocompat::{self, HardwareAddr, IPNet};
use crate::helpers::{normalize_managed_network_reservation, parse_ip_literal};
use crate::reservation_ipv4::{
    build_reservation_ipv4_plan, is_managed_network_ipv4_reserved_host, managed_network_ipv4_literal_to_u32, managed_network_ipv4_to_u32, normalize_managed_network_ipv4_cidr,
    normalize_managed_network_ipv4_literal, u32_to_ipv4,
};
use crate::types::{
    normalize_managed_network, DiscoveredMAC, InterfaceInfo, ManagedNetwork, ManagedNetworkReservation, ReservationCandidate, RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT,
    RESERVATION_CANDIDATE_STATUS_AVAILABLE, RESERVATION_CANDIDATE_STATUS_RESERVED, RESERVATION_CANDIDATE_STATUS_UNAVAILABLE,
};

/// Go `BuildReservationCandidates`.
pub fn build_reservation_candidates(networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation], discovered: &[DiscoveredMAC]) -> Vec<ReservationCandidate> {
    build_reservation_candidates_with_infos(networks, reservations, discovered, &[])
}

/// Go `BuildReservationCandidatesWithInfos`.
pub fn build_reservation_candidates_with_infos(
    networks: &[ManagedNetwork],
    reservations: &[ManagedNetworkReservation],
    discovered: &[DiscoveredMAC],
    infos: &[InterfaceInfo],
) -> Vec<ReservationCandidate> {
    if discovered.is_empty() || networks.is_empty() {
        return Vec::new();
    }

    let mut network_by_id: HashMap<i64, ManagedNetwork> = HashMap::with_capacity(networks.len());
    for network in networks {
        let network = normalize_managed_network(network.clone());
        network_by_id.insert(network.id, network);
    }

    let discovered = dedupe_discovered_macs(discovered);
    let mut candidates_by_network: BTreeMap<i64, Vec<DiscoveredMAC>> = BTreeMap::new();
    for item in discovered.iter() {
        let Some(network) = network_by_id.get(&item.managed_network_id) else {
            continue;
        };
        if !network.enabled || !network.ipv4_enabled {
            continue;
        }
        candidates_by_network.entry(item.managed_network_id).or_default().push(item.clone());
    }
    if candidates_by_network.is_empty() {
        return Vec::new();
    }

    let mut reservations_by_network: HashMap<i64, Vec<ManagedNetworkReservation>> = HashMap::new();
    let mut reservations_by_network_mac: HashMap<i64, HashMap<String, ManagedNetworkReservation>> = HashMap::new();
    for item in reservations {
        if item.managed_network_id <= 0 {
            continue;
        }
        let item = normalize_managed_network_reservation(item.clone());
        reservations_by_network.entry(item.managed_network_id).or_default().push(item.clone());
        reservations_by_network_mac
            .entry(item.managed_network_id)
            .or_default()
            .insert(gocompat::to_lower(gocompat::trim_space(&item.mac_address)), item);
    }

    let mut info_by_name: HashMap<String, InterfaceInfo> = HashMap::with_capacity(infos.len());
    for info in infos {
        let name = gocompat::trim_space(&info.name);
        if name.is_empty() {
            continue;
        }
        info_by_name.insert(name.to_string(), info.clone());
    }
    let empty_info = InterfaceInfo::default();
    let no_reservations: Vec<ManagedNetworkReservation> = Vec::new();

    let mut out = Vec::with_capacity(discovered.len());
    for (network_id, discovered_items) in candidates_by_network.iter_mut() {
        let network = &network_by_id[network_id];
        discovered_items.sort_by(|a, b| a.child_interface.cmp(&b.child_interface).then_with(|| a.mac_address.cmp(&b.mac_address)));
        let network_reservations = reservations_by_network.get(network_id).unwrap_or(&no_reservations);

        let mut suggest = ReservationIPv4Suggester::new(network, network_reservations);
        for item in discovered_items.iter() {
            let mut candidate = ReservationCandidate {
                managed_network_id: network.id,
                managed_network_name: network.name.clone(),
                managed_network_bridge: network.bridge.clone(),
                child_interface: item.child_interface.clone(),
                mac_address: gocompat::to_lower(gocompat::trim_space(&item.mac_address)),
                pve_vmid: gocompat::trim_space(&item.pve_vmid).to_string(),
                pve_guest_name: gocompat::trim_space(&item.pve_guest_name).to_string(),
                pve_guest_nic: gocompat::trim_space(&item.pve_guest_nic).to_string(),
                suggested_remark: build_reservation_candidate_remark(item),
                ..Default::default()
            };

            if let Some(existing) = reservations_by_network_mac.get(network_id).and_then(|m| m.get(&candidate.mac_address)) {
                candidate.status = RESERVATION_CANDIDATE_STATUS_RESERVED.to_string();
                candidate.status_message = "already reserved".to_string();
                candidate.existing_reservation_id = existing.id;
                candidate.existing_reservation_ipv4 = existing.ipv4_address.clone();
                candidate.existing_reservation_remark = existing.remark.clone();
                candidate.suggested_ipv4 = existing.ipv4_address.clone();
                candidate.ipv4_candidates = Some(vec![existing.ipv4_address.clone()]);
                out.push(candidate);
                continue;
            }

            let info = info_by_name.get(&item.child_interface).unwrap_or(&empty_info);
            let observed = item.observed_ipv4s.as_deref().unwrap_or(&[]);
            let preferred_ipv4 = suggest_reservation_candidate_ipv4(network, observed, info);
            let (suggested, reason) = suggest.next_preferred(&preferred_ipv4);
            candidate.suggested_ipv4 = suggested.clone();
            if !suggested.is_empty() {
                candidate.status = RESERVATION_CANDIDATE_STATUS_AVAILABLE.to_string();
                candidate.ipv4_candidates = build_reservation_candidate_ipv4_choices(network, network_reservations, observed, info, &suggested, RESERVATION_CANDIDATE_IPV4_CHOICES_LIMIT);
            } else {
                candidate.status = RESERVATION_CANDIDATE_STATUS_UNAVAILABLE.to_string();
                candidate.status_message = reason;
            }
            out.push(candidate);
        }
    }
    out
}

fn suggest_reservation_candidate_ipv4(network: &ManagedNetwork, observed_ipv4s: &[String], info: &InterfaceInfo) -> String {
    reservation_preferred_ipv4s(network, observed_ipv4s, info).into_iter().next().unwrap_or_default()
}

fn reservation_preferred_ipv4s(network: &ManagedNetwork, observed_ipv4s: &[String], info: &InterfaceInfo) -> Vec<String> {
    let Ok((_, gateway, subnet)) = normalize_managed_network_ipv4_cidr(&network.ipv4_cidr) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(observed_ipv4s.len() + info.addrs.len());
    let mut seen: HashSet<String> = HashSet::new();
    let mut append_candidate = |raw: &str| {
        let Ok(candidate) = normalize_managed_network_ipv4_literal(raw) else {
            return;
        };
        let Some(ip) = parse_ip_literal(&candidate).to4() else {
            return;
        };
        if !subnet.contains(&ip) || candidate == gateway {
            return;
        }
        if is_managed_network_ipv4_reserved_host(&ip, &subnet.ip.to4().unwrap_or_default(), &subnet.mask) {
            return;
        }
        if !seen.insert(candidate.clone()) {
            return;
        }
        out.push(candidate);
    };
    for raw in observed_ipv4s {
        append_candidate(raw);
    }
    if !gocompat::trim_space(&info.name).is_empty() {
        for raw in &info.addrs {
            append_candidate(raw);
        }
    }
    out
}

fn build_reservation_candidate_ipv4_choices(
    network: &ManagedNetwork,
    reservations: &[ManagedNetworkReservation],
    observed_ipv4s: &[String],
    info: &InterfaceInfo,
    suggested: &str,
    limit: i64,
) -> Option<Vec<String>> {
    let limit = if limit <= 0 { 1 } else { limit as usize };
    let mut suggest = ReservationIPv4Suggester::new(network, reservations);
    let mut out: Vec<String> = Vec::with_capacity(limit);
    let append_choice = |suggest: &mut ReservationIPv4Suggester, out: &mut Vec<String>, value: &str| {
        if out.len() >= limit {
            return;
        }
        let Some(current) = suggest.reserve_preferred(value) else {
            return;
        };
        if out.contains(&current) {
            return;
        }
        out.push(current);
    };

    append_choice(&mut suggest, &mut out, suggested);
    for candidate in reservation_preferred_ipv4s(network, observed_ipv4s, info) {
        append_choice(&mut suggest, &mut out, &candidate);
    }

    while out.len() < limit {
        let (current, _) = suggest.next();
        if current.is_empty() {
            break;
        }
        if out.contains(&current) {
            continue;
        }
        out.push(current);
    }

    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// Go `DedupeDiscoveredMACs`: one entry per (network, MAC), keeping the one
/// with the richest Proxmox metadata and merging the observed IPv4s.
pub fn dedupe_discovered_macs(items: &[DiscoveredMAC]) -> Vec<DiscoveredMAC> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut sorted = items.to_vec();
    // Go sorts the caller's slice in place with sort.Slice (not stable).
    sorted.sort_by(|a, b| {
        a.managed_network_id
            .cmp(&b.managed_network_id)
            .then_with(|| a.child_interface.cmp(&b.child_interface))
            .then_with(|| a.mac_address.cmp(&b.mac_address))
    });
    let mut out: Vec<DiscoveredMAC> = Vec::with_capacity(sorted.len());
    let mut seen: HashMap<String, usize> = HashMap::with_capacity(sorted.len());
    for mut item in sorted {
        item.child_interface = gocompat::trim_space(&item.child_interface).to_string();
        item.mac_address = gocompat::to_lower(gocompat::trim_space(&item.mac_address));
        item.observed_ipv4s = normalize_discovered_mac_ipv4s(item.observed_ipv4s.as_deref().unwrap_or(&[]));
        item.pve_vmid = gocompat::trim_space(&item.pve_vmid).to_string();
        item.pve_guest_name = gocompat::trim_space(&item.pve_guest_name).to_string();
        item.pve_guest_nic = gocompat::trim_space(&item.pve_guest_nic).to_string();
        if item.managed_network_id <= 0 || item.child_interface.is_empty() || item.mac_address.is_empty() {
            continue;
        }
        let key = discovered_mac_lookup_key(item.managed_network_id, &item.mac_address);
        if let Some(&index) = seen.get(&key) {
            let merged = merge_discovered_mac_ipv4s(out[index].observed_ipv4s.as_deref(), item.observed_ipv4s.as_deref());
            if discovered_mac_quality(&item) > discovered_mac_quality(&out[index]) {
                item.observed_ipv4s = merged;
                out[index] = item;
            } else {
                out[index].observed_ipv4s = merged;
            }
            continue;
        }
        seen.insert(key, out.len());
        out.push(item);
    }
    out
}

pub(crate) fn discovered_mac_lookup_key(network_id: i64, mac_address: &str) -> String {
    let network_id_text = network_id.to_string();
    let mac_address = gocompat::to_lower(gocompat::trim_space(mac_address));
    if network_id_text == "0" || mac_address.is_empty() {
        return String::new();
    }
    format!("{network_id_text}|{mac_address}")
}

fn normalize_discovered_mac_ipv4s(values: &[String]) -> Option<Vec<String>> {
    if values.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for raw in values {
        let Ok(candidate) = normalize_managed_network_ipv4_literal(raw) else {
            continue;
        };
        if !seen.insert(candidate.clone()) {
            continue;
        }
        out.push(candidate);
    }
    if out.is_empty() {
        return None;
    }
    Some(out)
}

fn merge_discovered_mac_ipv4s(left: Option<&[String]>, right: Option<&[String]>) -> Option<Vec<String>> {
    let left = left.unwrap_or(&[]);
    let right = right.unwrap_or(&[]);
    if left.is_empty() && right.is_empty() {
        return None;
    }
    let mut merged = left.to_vec();
    merged.extend_from_slice(right);
    normalize_discovered_mac_ipv4s(&merged)
}

fn discovered_mac_quality(item: &DiscoveredMAC) -> i64 {
    let mut score = 0;
    if !gocompat::trim_space(&item.pve_guest_name).is_empty() {
        score += 4;
    }
    if !gocompat::trim_space(&item.pve_vmid).is_empty() {
        score += 2;
    }
    if !gocompat::trim_space(&item.pve_guest_nic).is_empty() {
        score += 1;
    }
    if gocompat::to_lower(gocompat::trim_space(&item.child_interface)).starts_with("tap") {
        score += 1;
    }
    score
}

fn build_reservation_candidate_remark(item: &DiscoveredMAC) -> String {
    let guest_name = gocompat::trim_space(&item.pve_guest_name);
    let vmid = gocompat::trim_space(&item.pve_vmid);
    let guest_nic = gocompat::trim_space(&item.pve_guest_nic);
    if !guest_name.is_empty() && !guest_nic.is_empty() {
        format!("{guest_name} / {guest_nic}")
    } else if !guest_name.is_empty() && !vmid.is_empty() {
        format!("{guest_name} / vm{vmid}")
    } else if !guest_name.is_empty() {
        guest_name.to_string()
    } else if !vmid.is_empty() && !guest_nic.is_empty() {
        format!("vm{vmid} / {guest_nic}")
    } else if !vmid.is_empty() {
        format!("vm{vmid}")
    } else {
        gocompat::trim_space(&item.child_interface).to_string()
    }
}

struct ReservationIPv4Suggester {
    active: bool,
    next: u64,
    end: u64,
    used: HashSet<u32>,
    subnet: Option<IPNet>,
    server: u32,
    reason: String,
}

impl ReservationIPv4Suggester {
    fn new(network: &ManagedNetwork, reservations: &[ManagedNetworkReservation]) -> ReservationIPv4Suggester {
        let plan = match build_reservation_ipv4_plan(network) {
            Ok(plan) => plan,
            Err(err) => {
                return ReservationIPv4Suggester { active: false, next: 0, end: 0, used: HashSet::new(), subnet: None, server: 0, reason: format!("{err:#}") };
            }
        };
        let start = managed_network_ipv4_literal_to_u32(&plan.pool_start) as u64;
        let end = managed_network_ipv4_literal_to_u32(&plan.pool_end) as u64;
        let mut used = HashSet::with_capacity(reservations.len());
        for item in reservations {
            let ip = gocompat::trim_space(&item.ipv4_address);
            if !ip.is_empty() {
                used.insert(managed_network_ipv4_literal_to_u32(ip));
            }
        }
        ReservationIPv4Suggester {
            active: true,
            next: start,
            end,
            used,
            subnet: Some(plan.subnet),
            server: managed_network_ipv4_literal_to_u32(&plan.server_ip),
            reason: String::new(),
        }
    }

    /// Go `Next`: (ip, reason).
    fn next(&mut self) -> (String, String) {
        if !self.active {
            if gocompat::trim_space(&self.reason).is_empty() {
                return (String::new(), "no free ipv4 remains inside dhcp pool".to_string());
            }
            return (String::new(), self.reason.clone());
        }
        let mut value = self.next;
        while value <= self.end {
            let current = value as u32;
            if self.used.contains(&current) {
                value += 1;
                continue;
            }
            self.used.insert(current);
            self.next = value + 1;
            return (u32_to_ipv4(current).go_string(), String::new());
        }
        self.reason = "no free ipv4 remains inside dhcp pool".to_string();
        (String::new(), self.reason.clone())
    }

    fn next_preferred(&mut self, preferred: &str) -> (String, String) {
        let preferred = gocompat::trim_space(preferred);
        if !preferred.is_empty() {
            if let Some(current) = self.reserve_preferred(preferred) {
                return (current, String::new());
            }
        }
        self.next()
    }

    fn reserve_preferred(&mut self, preferred: &str) -> Option<String> {
        if !self.active {
            return None;
        }
        let ip = parse_ip_literal(preferred).to4()?;
        let subnet = self.subnet.as_ref()?;
        if !subnet.contains(&ip) {
            return None;
        }
        if is_managed_network_ipv4_reserved_host(&ip, &subnet.ip.to4().unwrap_or_default(), &subnet.mask) {
            return None;
        }
        let value = managed_network_ipv4_to_u32(&ip);
        if value == self.server || self.used.contains(&value) {
            return None;
        }
        self.used.insert(value);
        Some(u32_to_ipv4(value).go_string())
    }
}

/// Go `AttachDiscoveredMACObservedIPv4s`.
pub fn attach_discovered_mac_observed_ipv4s(items: &[DiscoveredMAC], observed_by_key: &HashMap<String, Vec<String>>) -> Vec<DiscoveredMAC> {
    if items.is_empty() || observed_by_key.is_empty() {
        return items.to_vec();
    }
    let mut out = items.to_vec();
    for item in out.iter_mut() {
        let key = discovered_mac_lookup_key(item.managed_network_id, &item.mac_address);
        if key.is_empty() {
            continue;
        }
        let extra = observed_by_key.get(&key).map(Vec::as_slice);
        item.observed_ipv4s = merge_discovered_mac_ipv4s(item.observed_ipv4s.as_deref(), extra);
    }
    out
}

/// Go `NormalizeReservationCandidateMAC`: lower-case text of a unicast,
/// non-zero 6-byte MAC, else empty.
pub fn normalize_reservation_candidate_mac(hw: &HardwareAddr) -> String {
    if !is_valid_reservation_candidate_mac(hw) {
        return String::new();
    }
    gocompat::to_lower(gocompat::trim_space(&hw.go_string()))
}

pub(crate) fn is_valid_reservation_candidate_mac(hw: &HardwareAddr) -> bool {
    if hw.0.len() != 6 {
        return false;
    }
    if hw.0.iter().all(|b| *b == 0) {
        return false;
    }
    hw.0[0] & 1 == 0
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
        assert_eq!(items[0].ipv4_candidates, Some(vec!["10.0.0.100".to_string()]));
        assert!(items[0].suggested_remark == "web-100 / net0" && items[0].pve_guest_name == "web-100" && items[0].pve_vmid == "100", "items[0] = {:?}", items[0]);
        assert!(items[1].status == RESERVATION_CANDIDATE_STATUS_AVAILABLE && items[1].suggested_ipv4 == "10.0.0.101", "items[1] = {:?}", items[1]);
        assert_eq!(items[1].ipv4_candidates, Some(vec!["10.0.0.101".to_string()]));
        assert_eq!(items[1].suggested_remark, "db-101 / net0");
        assert!(items[2].status == RESERVATION_CANDIDATE_STATUS_UNAVAILABLE && items[2].suggested_ipv4.is_empty(), "items[2] = {:?}", items[2]);
        assert!(items[2].ipv4_candidates.as_deref().unwrap_or(&[]).is_empty(), "items[2].ipv4_candidates = {:?}", items[2].ipv4_candidates);
    }

    #[test]
    fn dedupe_managed_network_discovered_macs_prefers_richer_pve_guest_metadata() {
        let mut first = mac(7, "fwpr100p0", "aa:bb:cc:dd:ee:ff", "", "", "");
        first.observed_ipv4s = Some(vec!["192.168.4.6".to_string()]);
        let got = dedupe_discovered_macs(&[first, mac(7, "tap100i0", "aa:bb:cc:dd:ee:ff", "100", "web-100", "net0")]);
        assert_eq!(got.len(), 1);
        assert!(got[0].child_interface == "tap100i0" && got[0].pve_guest_name == "web-100", "{got:?}");
        assert_eq!(got[0].observed_ipv4s, Some(vec!["192.168.4.6".to_string()]));
    }

    #[test]
    fn build_managed_network_reservation_candidates_prefers_child_interface_ipv4() {
        let items = build_reservation_candidates_with_infos(
            &[network(7, "vm101-lan", "vmbr10", "192.168.4.1/24", "192.168.4.2", "192.168.4.50")],
            &[],
            &[mac(7, "tap101i0", "aa:bb:cc:dd:ee:11", "101", "", "")],
            &[InterfaceInfo { name: "tap101i0".to_string(), addrs: vec!["192.168.4.3".to_string()], ..Default::default() }],
        );
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, RESERVATION_CANDIDATE_STATUS_AVAILABLE);
        assert_eq!(items[0].suggested_ipv4, "192.168.4.3");
        let candidates = items[0].ipv4_candidates.clone().unwrap_or_default();
        assert!(candidates.len() >= 2, "{candidates:?}");
        assert_eq!(candidates[0], "192.168.4.3");
        assert!(candidates[1..].iter().any(|c| c == "192.168.4.2"), "{candidates:?}");
    }

    #[test]
    fn build_managed_network_reservation_candidates_prefers_observed_guest_ipv4_over_pool_fallback() {
        let mut item = mac(7, "tap104i0", "bc:24:11:84:f5:2c", "104", "SelfWindows", "net0");
        item.observed_ipv4s = Some(vec!["192.168.4.6".to_string()]);
        let items = build_reservation_candidates_with_infos(&[network(7, "vm104-lan", "vmbr0", "192.168.4.1/24", "192.168.4.5", "192.168.4.50")], &[], &[item], &[]);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].suggested_ipv4, "192.168.4.6");
        let candidates = items[0].ipv4_candidates.clone().unwrap_or_default();
        assert!(candidates.len() >= 2, "{candidates:?}");
        assert_eq!(candidates[0], "192.168.4.6");
        assert_eq!(candidates[1], "192.168.4.5");
    }

    #[test]
    fn normalize_managed_network_reservation_candidate_mac_rejects_invalid_and_normalizes_valid() {
        assert_eq!(normalize_reservation_candidate_mac(&HardwareAddr(vec![0xff; 6])), "");
        assert_eq!(normalize_reservation_candidate_mac(&HardwareAddr(vec![0; 6])), "");
        assert_eq!(normalize_reservation_candidate_mac(&HardwareAddr(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb])), "bc:24:11:31:53:db");
    }
}
