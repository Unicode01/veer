//! Port of internal/managednet/pve.go (Proxmox guest configs).

use std::collections::HashMap;

use veer_gocompat::strings::{equal_fold, to_lower};

use crate::helpers::{normalize_managed_network_reservation_mac_address, split2};
use crate::repair::parse_pve_bridge_from_config_value;
use crate::types::{DiscoveredMAC, PVEGuestNIC};

/// Go `ParsePVEGuestNICs`: every `net<slot>: ...` line of a guest config.
/// Comments after `#` are dropped; snapshot sections are not told apart.
pub fn parse_pve_guest_nics(vmid: &str, content: &str) -> Vec<PVEGuestNIC> {
    let vmid = vmid.trim();
    if vmid.is_empty() {
        return Vec::new();
    }
    let guest_name = parse_pve_guest_name(content);
    let mut out = Vec::new();
    for raw_line in content.split('\n') {
        let line = split2(raw_line, "#").0.trim();
        if line.is_empty() {
            continue;
        }
        let (key_text, Some(value)) = split2(line, ":") else {
            continue;
        };
        let key = to_lower(key_text.trim());
        if !key.starts_with("net") {
            continue;
        }
        let slot = key["net".len()..].trim().to_string();
        if slot.is_empty() {
            continue;
        }
        out.push(PVEGuestNIC {
            vmid: vmid.to_string(),
            guest_name: guest_name.clone(),
            slot,
            config_key: key.clone(),
            bridge: parse_pve_bridge_from_config_value(value),
            mac_address: parse_pve_network_mac_address(value),
            tag: pve_network_option(value, "tag").and_then(|tag| tag.parse().ok()).unwrap_or(0),
            firewall: pve_network_option(value, "firewall").is_some_and(|on| ["1", "on", "yes", "true"].iter().any(|yes| equal_fold(on, yes))),
        });
    }
    sort_pve_guest_nics(&mut out);
    out
}

/// The value of option key in a `net<slot>` line.
fn pve_network_option<'a>(value: &'a str, key: &str) -> Option<&'a str> {
    value.split(',').find_map(|token| {
        let (name, option) = token.split_once('=')?;
        equal_fold(name.trim(), key).then(|| option.trim())
    })
}

/// The part of a guest config that describes the guest as it is: without
/// the pending changes and the snapshots, whose sections follow it and
/// repeat its keys.
pub(crate) fn current_pve_config(content: &str) -> &str {
    let mut end = 0;
    for line in content.split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            return &content[..end];
        }
        end += line.len();
    }
    content
}

pub(crate) fn sort_pve_guest_nics(out: &mut [PVEGuestNIC]) {
    out.sort_by(|a, b| {
        a.vmid
            .cmp(&b.vmid)
            .then_with(|| a.config_key.cmp(&b.config_key))
            .then_with(|| a.bridge.cmp(&b.bridge))
            .then_with(|| a.mac_address.cmp(&b.mac_address))
    });
}

fn parse_pve_guest_name(content: &str) -> String {
    let mut hostname = String::new();
    for raw_line in content.split('\n') {
        let line = split2(raw_line, "#").0.trim();
        if line.is_empty() {
            continue;
        }
        let (key, Some(value)) = split2(line, ":") else {
            continue;
        };
        match to_lower(key.trim()).as_str() {
            "name" => return value.trim().to_string(),
            "hostname" => {
                if hostname.is_empty() {
                    hostname = value.trim().to_string();
                }
            }
            _ => {}
        }
    }
    hostname
}

fn parse_pve_network_mac_address(value: &str) -> String {
    for token in value.split(',') {
        let part = token.trim();
        if part.is_empty() {
            continue;
        }
        let (_, Some(kv_value)) = split2(part, "=") else {
            continue;
        };
        if let Ok(mac_address) = normalize_managed_network_reservation_mac_address(kv_value) {
            return mac_address;
        }
    }
    String::new()
}

fn pve_guest_nic_lookup_key(vmid: &str, slot: &str) -> String {
    let vmid = vmid.trim();
    let slot = slot.trim();
    if vmid.is_empty() || slot.is_empty() {
        return String::new();
    }
    format!("{vmid}|{slot}")
}

fn index_pve_guest_nics(items: &[PVEGuestNIC]) -> HashMap<String, PVEGuestNIC> {
    let mut out = HashMap::with_capacity(items.len());
    for item in items {
        let key = pve_guest_nic_lookup_key(&item.vmid, &item.slot);
        if key.is_empty() {
            continue;
        }
        out.insert(key, item.clone());
    }
    out
}

/// Go `EnrichDiscoveredMACsWithPVEGuestNICs`.
pub fn enrich_discovered_macs_with_pve_guest_nics(items: &[DiscoveredMAC], nics: &[PVEGuestNIC]) -> Vec<DiscoveredMAC> {
    if items.is_empty() || nics.is_empty() {
        return items.to_vec();
    }
    let index = index_pve_guest_nics(nics);
    if index.is_empty() {
        return items.to_vec();
    }
    let mut out = items.to_vec();
    for item in out.iter_mut() {
        let Some((vmid, slot)) = parse_proxmox_guest_port(&item.child_interface) else {
            continue;
        };
        let Some(nic) = index.get(&pve_guest_nic_lookup_key(&vmid, &slot)) else {
            continue;
        };
        let mac_address = to_lower(item.mac_address.trim());
        if !nic.mac_address.is_empty() && !mac_address.is_empty() && !equal_fold(&nic.mac_address, &mac_address) {
            continue;
        }
        item.pve_vmid = nic.vmid.clone();
        item.pve_guest_name = nic.guest_name.clone();
        item.pve_guest_nic = nic.config_key.clone();
    }
    out
}

/// Go `parseProxmoxGuestPort`: (vmid, slot) of `tap<vmid>i<slot>`,
/// `veth<vmid>i<slot>`, `fwpr<vmid>p<slot>` or `fwln<vmid>i<slot>`.
pub(crate) fn parse_proxmox_guest_port(name: &str) -> Option<(String, String)> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let (prefix_len, separator) = if name.starts_with("tap") {
        (3, b'i')
    } else if name.starts_with("veth") {
        (4, b'i')
    } else if name.starts_with("fwpr") {
        (4, b'p')
    } else if name.starts_with("fwln") {
        (4, b'i')
    } else {
        return None;
    };
    let bytes = name.as_bytes();
    let vmid_start = prefix_len;
    let mut vmid_end = vmid_start;
    while vmid_end < bytes.len() && bytes[vmid_end].is_ascii_digit() {
        vmid_end += 1;
    }
    if vmid_end == vmid_start || vmid_end >= bytes.len() {
        return None;
    }
    if bytes[vmid_end] != separator {
        return None;
    }
    let slot_start = vmid_end + 1;
    if slot_start >= bytes.len() {
        return None;
    }
    if !bytes[slot_start..].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name[vmid_start..vmid_end].to_string(), name[slot_start..].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_managed_network_pve_guest_nics_includes_guest_metadata() {
        let got = parse_pve_guest_nics(
            "100",
            "\nname: web-100\nnet0: virtio=BC:24:11:31:53:DB,bridge=vmbr1,firewall=1\nnet1: virtio=BC:24:11:31:53:DC,bridge=vmbr2,tag=20\nnet2: virtio=BC:24:11:31:53:DD,bridge=none\n",
        );
        assert_eq!(got.len(), 3);
        assert!(
            got[0].vmid == "100" && got[0].guest_name == "web-100" && got[0].config_key == "net0" && got[0].bridge == "vmbr1" && got[0].mac_address == "bc:24:11:31:53:db",
            "nics[0] = {:?}",
            got[0]
        );
        assert!(got[2].config_key == "net2" && got[2].bridge.is_empty(), "nics[2] = {:?}, want bridge empty for bridge=none", got[2]);
    }

    #[test]
    fn parse_managed_network_pve_guest_nics_supports_lxc_metadata() {
        let got = parse_pve_guest_nics("101", "\nhostname: ct-101\nnet0: name=eth0,bridge=vmbr1,hwaddr=BC:24:11:31:53:DB,type=veth\n");
        assert_eq!(got.len(), 1);
        assert!(
            got[0].vmid == "101" && got[0].guest_name == "ct-101" && got[0].config_key == "net0" && got[0].bridge == "vmbr1" && got[0].mac_address == "bc:24:11:31:53:db",
            "nics[0] = {:?}",
            got[0]
        );
    }

    #[test]
    fn enrich_managed_network_discovered_macs_with_pve_guest_nics_matches_vmid_slot_and_mac() {
        let got = enrich_discovered_macs_with_pve_guest_nics(
            &[DiscoveredMAC { managed_network_id: 7, child_interface: "fwpr100p0".to_string(), mac_address: "bc:24:11:31:53:db".to_string(), ..Default::default() }],
            &[PVEGuestNIC {
                vmid: "100".to_string(),
                guest_name: "web-100".to_string(),
                slot: "0".to_string(),
                config_key: "net0".to_string(),
                bridge: "vmbr1".to_string(),
                mac_address: "bc:24:11:31:53:db".to_string(),
                ..Default::default()
            }],
        );
        assert_eq!(got.len(), 1);
        assert!(got[0].pve_vmid == "100" && got[0].pve_guest_name == "web-100" && got[0].pve_guest_nic == "net0", "items[0] = {:?}", got[0]);
    }

    #[test]
    fn enrich_managed_network_discovered_macs_with_pve_guest_nics_supports_lxc_veth() {
        let got = enrich_discovered_macs_with_pve_guest_nics(
            &[DiscoveredMAC { managed_network_id: 8, child_interface: "veth101i0".to_string(), mac_address: "bc:24:11:31:53:db".to_string(), ..Default::default() }],
            &[PVEGuestNIC {
                vmid: "101".to_string(),
                guest_name: "ct-101".to_string(),
                slot: "0".to_string(),
                config_key: "net0".to_string(),
                bridge: "vmbr1".to_string(),
                mac_address: "bc:24:11:31:53:db".to_string(),
                ..Default::default()
            }],
        );
        assert_eq!(got.len(), 1);
        assert!(got[0].pve_vmid == "101" && got[0].pve_guest_name == "ct-101" && got[0].pve_guest_nic == "net0", "items[0] = {:?}", got[0]);
    }
}
