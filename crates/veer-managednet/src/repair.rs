//! Port of internal/managednet/repair.go.

use std::collections::{BTreeMap, HashMap};

use crate::gocompat;
use crate::helpers::{sort_and_dedupe_strings, string_slice_to_set, summarize_interface_set, unique_interface_names};
use crate::pve::parse_pve_guest_nics;
use crate::types::{normalize_managed_network, InterfaceInfo, ManagedNetwork, PVEBridgeBinding, RepairResult};

/// Go `SummarizeRepairResult`, e.g. `bridges=vmbr1 guest_links=tap100i0->vmbr1`.
pub fn summarize_repair_result(result: &RepairResult) -> String {
    let mut parts = Vec::with_capacity(2);
    let summary = summarize_interface_set(string_slice_to_set(&result.bridges).as_ref());
    if !summary.is_empty() {
        parts.push(format!("bridges={summary}"));
    }
    let summary = summarize_interface_set(string_slice_to_set(&result.guest_links).as_ref());
    if !summary.is_empty() {
        parts.push(format!("guest_links={summary}"));
    }
    parts.join(" ")
}

/// Go `RepairResultInterfaceNames`.
pub fn repair_result_interface_names(result: &RepairResult) -> Vec<String> {
    let mut names = Vec::with_capacity(result.bridges.len() + result.guest_links.len() * 2);
    names.extend(result.bridges.iter().cloned());
    for item in &result.guest_links {
        let item = gocompat::trim_space(item);
        if item.is_empty() {
            continue;
        }
        let (head, tail) = gocompat::split2(item, "->");
        names.push(gocompat::trim_space(head).to_string());
        if let Some(tail) = tail {
            names.push(gocompat::trim_space(tail).to_string());
        }
    }
    unique_interface_names(&names)
}

/// Go `ParsePVEBridgeBindings`.
pub fn parse_pve_bridge_bindings(vmid: &str, content: &str) -> Vec<PVEBridgeBinding> {
    parse_pve_guest_nics(vmid, content)
        .into_iter()
        .filter_map(|nic| {
            let bridge = gocompat::trim_space(&nic.bridge);
            if bridge.is_empty() {
                return None;
            }
            Some(PVEBridgeBinding {
                vmid: gocompat::trim_space(&nic.vmid).to_string(),
                slot: gocompat::trim_space(&nic.slot).to_string(),
                bridge: bridge.to_string(),
            })
        })
        .collect()
}

pub(crate) fn parse_pve_bridge_from_config_value(value: &str) -> String {
    for token in value.split(',') {
        let part = gocompat::trim_space(token);
        if part.is_empty() {
            continue;
        }
        let (key, Some(kv_value)) = gocompat::split2(part, "=") else {
            continue;
        };
        if !gocompat::equal_fold(gocompat::trim_space(key), "bridge") {
            continue;
        }
        let bridge = gocompat::trim_space(kv_value);
        if bridge.is_empty() || gocompat::equal_fold(bridge, "none") {
            return String::new();
        }
        return bridge.to_string();
    }
    String::new()
}

/// Go `BuildRepairInterfaceParentMap`: name -> parent (empty when none).
pub fn build_repair_interface_parent_map(infos: &[InterfaceInfo]) -> HashMap<String, String> {
    let mut out = HashMap::with_capacity(infos.len());
    for info in infos {
        let name = gocompat::trim_space(&info.name);
        if name.is_empty() {
            continue;
        }
        out.insert(name.to_string(), gocompat::trim_space(&info.parent).to_string());
    }
    out
}

/// Go `BuildRepairIssueMap`: per enabled network, the missing bridge and
/// the guest links bound to it that hang elsewhere.
pub fn build_repair_issue_map(items: &[ManagedNetwork], iface_parent_by_name: &HashMap<String, String>, bindings: &[PVEBridgeBinding]) -> BTreeMap<i64, Vec<String>> {
    let mut out = BTreeMap::new();
    if items.is_empty() {
        return out;
    }
    let mut bindings_by_bridge: HashMap<&str, Vec<&PVEBridgeBinding>> = HashMap::new();
    for binding in bindings {
        let bridge = gocompat::trim_space(&binding.bridge);
        if bridge.is_empty() {
            continue;
        }
        bindings_by_bridge.entry(bridge).or_default().push(binding);
    }

    for item in items {
        let item = normalize_managed_network(item.clone());
        if !item.enabled || item.id <= 0 {
            continue;
        }
        let bridge = gocompat::trim_space(&item.bridge).to_string();
        if bridge.is_empty() {
            continue;
        }
        let mut issues = Vec::new();
        if !iface_parent_by_name.contains_key(&bridge) {
            issues.push(format!("bridge {bridge} is missing from current host interfaces"));
        }
        for binding in bindings_by_bridge.get(bridge.as_str()).map(Vec::as_slice).unwrap_or(&[]) {
            let (detached, name) = detect_detached_pve_guest_link(binding, &bridge, iface_parent_by_name);
            if detached {
                issues.push(format!("guest link {name} is not attached to {bridge}"));
            }
        }
        if issues.len() > 1 {
            issues = sort_and_dedupe_strings(&issues);
        }
        if !issues.is_empty() {
            out.insert(item.id, issues);
        }
    }
    out
}

/// Go `DetectDetachedPVEGuestLink`: the first existing candidate link
/// decides; it is detached unless its parent is the bridge.
pub fn detect_detached_pve_guest_link(binding: &PVEBridgeBinding, bridge: &str, iface_parent_by_name: &HashMap<String, String>) -> (bool, String) {
    let bridge = gocompat::trim_space(bridge);
    if bridge.is_empty() || iface_parent_by_name.is_empty() {
        return (false, String::new());
    }
    for candidate in pve_guest_link_candidates(binding) {
        let Some(parent) = iface_parent_by_name.get(&candidate) else {
            continue;
        };
        if gocompat::equal_fold(gocompat::trim_space(parent), bridge) {
            return (false, String::new());
        }
        return (true, candidate);
    }
    (false, String::new())
}

/// Go `PVEGuestLinkCandidates`: `fwpr<vmid>p<slot>`, `tap<vmid>i<slot>`,
/// `veth<vmid>i<slot>`.
pub fn pve_guest_link_candidates(binding: &PVEBridgeBinding) -> Vec<String> {
    let vmid = gocompat::trim_space(&binding.vmid);
    let slot = gocompat::trim_space(&binding.slot);
    if vmid.is_empty() || slot.is_empty() {
        return Vec::new();
    }
    vec![format!("fwpr{vmid}p{slot}"), format!("tap{vmid}i{slot}"), format!("veth{vmid}i{slot}")]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_managed_network_pve_bridge_bindings() {
        let got = parse_pve_bridge_bindings(
            "100",
            "\n# comment\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr1,firewall=1\nnet1: virtio=BC:24:11:31:53:DC,bridge=vmbr2,tag=20\nscsi0: local-lvm:vm-100-disk-0\nnet2: virtio=BC:24:11:31:53:DD,bridge=none\n",
        );
        assert_eq!(got.len(), 2, "len(bindings)");
        assert!(got[0].vmid == "100" && got[0].slot == "0" && got[0].bridge == "vmbr1", "bindings[0] = {:?}", got[0]);
        assert!(got[1].vmid == "100" && got[1].slot == "1" && got[1].bridge == "vmbr2", "bindings[1] = {:?}", got[1]);
    }

    #[test]
    fn managed_network_repair_result_interface_names() {
        let got = repair_result_interface_names(&RepairResult {
            bridges: vec!["vmbr1".to_string()],
            guest_links: vec!["fwpr100p0->vmbr1".to_string(), "tap100i0->vmbr1".to_string()],
        });
        assert_eq!(got, vec!["vmbr1", "fwpr100p0", "tap100i0"]);
    }

    #[test]
    fn managed_network_pve_guest_link_candidates_includes_lxc_veth() {
        let got = pve_guest_link_candidates(&PVEBridgeBinding { vmid: "101".to_string(), slot: "0".to_string(), ..Default::default() });
        assert_eq!(got, vec!["fwpr101p0", "tap101i0", "veth101i0"]);
    }

    #[test]
    fn detect_managed_network_detached_pve_guest_link_supports_lxc_veth() {
        let parents: HashMap<String, String> = [("veth101i0".to_string(), "vmbr9".to_string())].into_iter().collect();
        let (detached, name) = detect_detached_pve_guest_link(&PVEBridgeBinding { vmid: "101".to_string(), slot: "0".to_string(), bridge: "vmbr1".to_string() }, "vmbr1", &parents);
        assert!(detached && name == "veth101i0", "detect = ({detached}, {name:?})");
    }
}
