//! Port of internal/managednet/helpers.go and ip_helpers.go.

use std::collections::{BTreeSet, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::strings::{equal_fold, to_lower};

use crate::types::InterfaceInfo;

/// Go `sortAndDedupeStrings`: trimmed, without empties and duplicates,
/// sorted.
pub(crate) fn sort_and_dedupe_strings(items: &[String]) -> Vec<String> {
    items.iter().map(|item| item.trim()).filter(|item| !item.is_empty()).collect::<BTreeSet<_>>().into_iter().map(str::to_string).collect()
}

/// Go `uniqueInterfaceNames`: trimmed, without empties, first occurrence
/// kept, in order.
pub(crate) fn unique_interface_names(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    names.iter().map(|name| name.trim()).filter(|name| !name.is_empty() && seen.insert(*name)).map(str::to_string).collect()
}

/// Go `summarizeInterfaceSet(stringSliceToSet(items))`: the distinct
/// trimmed names, sorted, the first three and `+N` for the rest.
pub(crate) fn summarize_interface_names(items: &[String]) -> String {
    let mut names = sort_and_dedupe_strings(items);
    if names.len() > 3 {
        let more = names.len() - 3;
        names.truncate(3);
        names.push(format!("+{more}"));
    }
    names.join(",")
}

/// Go `isEgressNATAttachableChild`: an enslaved interface that is neither a
/// bridge nor `lo` nor another enslaved plain device.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_egress_nat_attachable_child(info: &InterfaceInfo) -> bool {
    if info.parent.trim().is_empty() || info.name.trim().is_empty() {
        return false;
    }
    match to_lower(info.kind.trim()).as_str() {
        "bridge" => false,
        // An enslaved "device" is never a single target (Go
        // isEgressNATSingleTargetInterface).
        "device" => false,
        _ => true,
    }
}

/// Go `collectManagedNetworkChildInterfaces`: the attachable children of
/// `bridge` except the uplink, sorted by name.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn collect_managed_network_child_interfaces(bridge: &str, uplink: &str, infos: &[InterfaceInfo]) -> Vec<InterfaceInfo> {
    let bridge = bridge.trim();
    let uplink = uplink.trim();
    if bridge.is_empty() {
        return Vec::new();
    }
    let mut children: Vec<InterfaceInfo> = infos
        .iter()
        .filter(|info| info.parent.trim() == bridge)
        .filter(|info| uplink.is_empty() || !equal_fold(info.name.trim(), uplink))
        .filter(|info| is_egress_nat_attachable_child(info))
        .cloned()
        .collect();
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children
}

/// Go `normalizeManagedNetworkReservationMACAddress`: a 6-byte MAC in
/// lower-case colon form.
pub(crate) fn normalize_managed_network_reservation_mac_address(value: &str) -> Result<String> {
    match crate::gostd::parse_mac(value.trim()) {
        Some(hw) if hw.len() == 6 => Ok(veer_sys::goip::hardware_addr_string(&hw)),
        _ => Err(anyhow!("must be a valid Ethernet MAC address")),
    }
}

/// Go `strings.SplitN(s, sep, 2)`: the head, and the tail when `sep` occurs.
pub(crate) fn split2<'a>(s: &'a str, sep: &str) -> (&'a str, Option<&'a str>) {
    match s.split_once(sep) {
        Some((head, tail)) => (head, Some(tail)),
        None => (s, None),
    }
}
