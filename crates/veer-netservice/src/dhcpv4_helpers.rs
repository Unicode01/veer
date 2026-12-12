//! Port of internal/netservice/dhcpv4_helpers.go (and the netutil helpers
//! of types_linux.go).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};

use veer_gocompat::strings::{equal_fold, to_lower};
use veer_sys::goip;

use crate::types::InterfaceInfo;

pub(crate) use veer_sys::netutil::{canonical_ip_literal, parse_ip_literal};

/// Trimmed, non-empty and unique, in the order given.
pub(crate) fn dedupe_strings(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(items.len());
    items.iter().map(|item| item.trim()).filter(|item| !item.is_empty() && seen.insert(*item)).map(str::to_string).collect()
}

/// Go `sortAndDedupeStrings`: trimmed, non-empty, unique, sorted.
pub(crate) fn sort_and_dedupe_strings(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out: Vec<String> = items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty() && seen.insert(*item))
        .map(str::to_string)
        .collect();
    out.sort();
    out
}

/// Go `collectManagedNetworkChildInterfaces`: the bridge's ports, without
/// the uplink, plain devices and bridges, sorted by name.
pub(crate) fn collect_managed_network_child_interfaces(
    bridge: &str,
    uplink: &str,
    infos: &[InterfaceInfo],
) -> Vec<InterfaceInfo> {
    let bridge = bridge.trim();
    let uplink = uplink.trim();
    if bridge.is_empty() {
        return Vec::new();
    }
    let mut children: Vec<InterfaceInfo> = infos
        .iter()
        .filter(|info| {
            let name = info.name.trim();
            if info.parent.trim() != bridge || name.is_empty() || equal_fold(name, uplink) {
                return false;
            }
            let kind = to_lower(info.kind.trim());
            kind != "bridge" && kind != "device"
        })
        .cloned()
        .collect();
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children
}

/// Go `isManagedNetworkDynamicGuestLink`: Proxmox guest links
/// (`tap<n>i<n>`, `veth<n>i<n>`, `fwpr<n>p<n>`, `fwln<n>i<n>`) or any `tap*`.
pub(crate) fn is_managed_network_dynamic_guest_link(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let any_tap = || to_lower(name).starts_with("tap");
    let (prefix_length, separator) = if name.starts_with("tap") {
        (3, b'i')
    } else if name.starts_with("veth") {
        (4, b'i')
    } else if name.starts_with("fwpr") {
        (4, b'p')
    } else if name.starts_with("fwln") {
        (4, b'i')
    } else {
        return any_tap();
    };
    let bytes = name.as_bytes();
    let mut separator_index = prefix_length;
    while separator_index < bytes.len() && bytes[separator_index].is_ascii_digit() {
        separator_index += 1;
    }
    if separator_index == prefix_length || separator_index >= bytes.len() || bytes[separator_index] != separator {
        return any_tap();
    }
    if separator_index + 1 >= bytes.len() {
        return false;
    }
    bytes[separator_index + 1..].iter().all(u8::is_ascii_digit)
}

/// Go `managedNetworkIPv4LiteralToUint32`.
pub(crate) fn managed_network_ipv4_literal_to_u32(value: &str) -> u32 {
    managed_network_ipv4_to_u32(parse_ip_literal(value).as_ref())
}

/// Go `managedNetworkIPv4ToUint32`: 0 for nil or a non-IPv4 address.
pub(crate) fn managed_network_ipv4_to_u32(ip: Option<&IpAddr>) -> u32 {
    ip.and_then(goip::to4).map(u32::from).unwrap_or(0)
}

/// Go `uint32ToIPv4`.
pub(crate) fn u32_to_ipv4(value: u32) -> Ipv4Addr {
    Ipv4Addr::from(value)
}

/// Go `ip.To4()` of a possibly nil IP.
pub(crate) fn opt_to4(ip: Option<&IpAddr>) -> Option<Ipv4Addr> {
    ip.and_then(goip::to4)
}

/// Go `ip.To4() != nil && !ip.To4().Equal(net.IPv4zero)`: the IP as a
/// non-zero IPv4 address.
pub(crate) fn nonzero_ipv4(ip: Option<&IpAddr>) -> Option<Ipv4Addr> {
    opt_to4(ip).filter(|ip| !ip.is_unspecified())
}
