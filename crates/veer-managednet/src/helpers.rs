//! Port of internal/managednet/helpers.go and ip_helpers.go.

use std::collections::{BTreeSet, HashSet};

use crate::gocompat::{self, IP};
use crate::types::{InterfaceInfo, ManagedNetworkReservation};

pub(crate) fn normalize_managed_network_reservation(mut item: ManagedNetworkReservation) -> ManagedNetworkReservation {
    item.mac_address = gocompat::trim_space(&item.mac_address).to_string();
    item.ipv4_address = gocompat::trim_space(&item.ipv4_address).to_string();
    item.remark = gocompat::trim_space(&item.remark).to_string();
    item
}

/// Go `stringSliceToSet`; `None` is Go's nil map.
pub(crate) fn string_slice_to_set(items: &[String]) -> Option<BTreeSet<String>> {
    if items.is_empty() {
        return None;
    }
    let out: BTreeSet<String> = items
        .iter()
        .map(|item| gocompat::trim_space(item))
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect();
    if out.is_empty() {
        return None;
    }
    Some(out)
}

/// Go `sortAndDedupeStrings`: trimmed, deduplicated, sorted; empty is nil.
pub(crate) fn sort_and_dedupe_strings(items: &[String]) -> Vec<String> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let item = gocompat::trim_space(item);
        if item.is_empty() || !seen.insert(item) {
            continue;
        }
        out.push(item.to_string());
    }
    out.sort();
    out
}

pub(crate) fn unique_interface_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let name = gocompat::trim_space(name);
        if name.is_empty() || !seen.insert(name) {
            continue;
        }
        out.push(name.to_string());
    }
    out
}

pub(crate) fn summarize_interface_set(src: Option<&BTreeSet<String>>) -> String {
    let Some(src) = src else {
        return String::new();
    };
    let mut items: Vec<String> = src
        .iter()
        .map(|name| gocompat::trim_space(name))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    if items.is_empty() {
        return String::new();
    }
    items.sort();
    if items.len() > 3 {
        let more = items.len() - 3;
        items.truncate(3);
        items.push(format!("+{more}"));
    }
    items.join(",")
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_egress_nat_attachable_child(info: &InterfaceInfo) -> bool {
    if gocompat::trim_space(&info.parent).is_empty() {
        return false;
    }
    is_egress_nat_single_target_interface(info)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_egress_nat_single_target_interface(info: &InterfaceInfo) -> bool {
    let name = gocompat::trim_space(&info.name);
    if name.is_empty() {
        return false;
    }
    match gocompat::to_lower(gocompat::trim_space(&info.kind)).as_str() {
        "bridge" => false,
        "device" => {
            if gocompat::equal_fold(name, "lo") {
                return false;
            }
            gocompat::trim_space(&info.parent).is_empty()
        }
        _ => true,
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn collect_managed_network_child_interfaces(bridge: &str, uplink: &str, infos: &[InterfaceInfo]) -> Vec<InterfaceInfo> {
    let bridge = gocompat::trim_space(bridge);
    let uplink = gocompat::trim_space(uplink);
    if bridge.is_empty() || infos.is_empty() {
        return Vec::new();
    }
    let mut children: Vec<InterfaceInfo> = infos
        .iter()
        .filter(|info| gocompat::trim_space(&info.parent) == bridge)
        .filter(|info| uplink.is_empty() || !gocompat::equal_fold(gocompat::trim_space(&info.name), uplink))
        .filter(|info| is_egress_nat_attachable_child(info))
        .cloned()
        .collect();
    // Go sort.Slice is not stable; names are unique per host.
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children
}

/// Go `normalizeManagedNetworkReservationMACAddress`.
pub(crate) fn normalize_managed_network_reservation_mac_address(value: &str) -> anyhow::Result<String> {
    match gocompat::parse_mac(gocompat::trim_space(value)) {
        Some(hw) if hw.0.len() == 6 => Ok(gocompat::to_lower(&hw.go_string())),
        _ => Err(anyhow::anyhow!("must be a valid Ethernet MAC address")),
    }
}

pub(crate) fn parse_ip_literal(value: &str) -> IP {
    let text = gocompat::trim_space(value);
    if text.is_empty() {
        return IP::nil();
    }
    gocompat::parse_ip(text)
}

pub(crate) fn canonical_ip_literal(ip: &IP) -> String {
    if ip.is_nil() {
        return String::new();
    }
    if let Some(ip4) = ip.to4() {
        return ip4.go_string();
    }
    ip.go_string()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_visible_interface_ip(ip: &IP) -> bool {
    if ip.is_nil() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    if ip.to4().is_none() && ip.is_link_local_unicast() {
        return false;
    }
    true
}
