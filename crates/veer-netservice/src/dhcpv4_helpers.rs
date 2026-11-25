//! Port of internal/netservice/dhcpv4_helpers.go.

use crate::gocompat::{parse_ip, NetIp};
use crate::types::InterfaceInfo;

/// Go `sortAndDedupeStrings`: trimmed, non-empty, unique, sorted; empty
/// when nothing is left (Go nil).
pub(crate) fn sort_and_dedupe_strings(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    for item in items {
        let item = item.trim();
        if item.is_empty() || !seen.insert(item.to_string()) {
            continue;
        }
        out.push(item.to_string());
    }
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
    let mut children: Vec<InterfaceInfo> = Vec::new();
    for info in infos {
        let name = info.name.trim();
        if info.parent.trim() != bridge || name.is_empty() || go_equal_fold(name, uplink) {
            continue;
        }
        let kind = info.kind.trim().to_lowercase();
        if kind == "bridge" || kind == "device" {
            continue;
        }
        children.push(info.clone());
    }
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children
}

/// Go `strings.EqualFold` (simple Unicode case folding).
pub(crate) fn go_equal_fold(a: &str, b: &str) -> bool {
    if a.len() == b.len() && a.eq_ignore_ascii_case(b) {
        return true;
    }
    let mut left = a.chars();
    let mut right = b.chars();
    loop {
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                if !fold_equal(x, y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn fold_equal(x: char, y: char) -> bool {
    let lx: Vec<char> = x.to_lowercase().collect();
    let ly: Vec<char> = y.to_lowercase().collect();
    if lx.len() == 1 && ly.len() == 1 && lx == ly {
        return true;
    }
    let ux: Vec<char> = x.to_uppercase().collect();
    let uy: Vec<char> = y.to_uppercase().collect();
    ux.len() == 1 && uy.len() == 1 && ux == uy
}

/// Go `isManagedNetworkDynamicGuestLink`: Proxmox guest links
/// (`tap<n>i<n>`, `veth<n>i<n>`, `fwpr<n>p<n>`, `fwln<n>i<n>`) or any `tap*`.
pub(crate) fn is_managed_network_dynamic_guest_link(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    let starts_tap = || name.to_lowercase().starts_with("tap");
    let (prefix_length, separator) = if name.starts_with("tap") {
        (3, b'i')
    } else if name.starts_with("veth") {
        (4, b'i')
    } else if name.starts_with("fwpr") {
        (4, b'p')
    } else if name.starts_with("fwln") {
        (4, b'i')
    } else {
        return starts_tap();
    };
    let bytes = name.as_bytes();
    let mut separator_index = prefix_length;
    while separator_index < bytes.len() && bytes[separator_index].is_ascii_digit() {
        separator_index += 1;
    }
    if separator_index == prefix_length || separator_index >= bytes.len() || bytes[separator_index] != separator {
        return starts_tap();
    }
    if separator_index + 1 >= bytes.len() {
        return false;
    }
    bytes[separator_index + 1..].iter().all(|b| b.is_ascii_digit())
}

/// Go `managedNetworkIPv4LiteralToUint32`.
pub(crate) fn managed_network_ipv4_literal_to_u32(value: &str) -> u32 {
    managed_network_ipv4_to_u32(&parse_ip_literal(value))
}

/// Go `managedNetworkIPv4ToUint32`: 0 for a non-IPv4 address.
pub(crate) fn managed_network_ipv4_to_u32(ip: &NetIp) -> u32 {
    match ip.to4() {
        Some(ip4) => u32::from_be_bytes(ip4),
        None => 0,
    }
}

/// Go `uint32ToIPv4`: the 16-byte form (`net.IPv4`).
pub(crate) fn u32_to_ipv4(value: u32) -> NetIp {
    let b = value.to_be_bytes();
    NetIp::ipv4(b[0], b[1], b[2], b[3])
}

/// Go `netutil.ParseIPLiteral`: `net.ParseIP` of the trimmed text, nil when
/// it is empty.
pub(crate) fn parse_ip_literal(value: &str) -> NetIp {
    let text = value.trim();
    if text.is_empty() {
        return NetIp::nil();
    }
    parse_ip(text)
}

/// Go `netutil.CanonicalIPLiteral`: dotted for IPv4, `""` for nil.
pub(crate) fn canonical_ip_literal(ip: &NetIp) -> String {
    if ip.is_nil() {
        return String::new();
    }
    match ip.to4() {
        Some(ip4) => NetIp::from4(ip4).to_string(),
        None => ip.to_string(),
    }
}
