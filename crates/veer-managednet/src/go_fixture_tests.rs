//! Byte-for-byte comparison with Go: tests/fixtures/*.json were written by
//! the Go package at riir-go-baseline (a generator test run against a
//! `git archive` copy; see tests/fixtures/README.md).
//! One thing differs from Go on purpose: DHCPv4 DNS servers keep the order
//! they were configured in (Go sorted them), and the two plans in ipv4.json
//! that show it were changed by hand.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use serde_json::Value;
use veer_sys::goip::{self, IpNet};
use veer_sys::netlink::Neigh;
use veer_sys::netutil::normalize_ipv6_prefix;

use crate::ipv6_allocator::*;
use crate::persist_bridge::*;
use crate::pve::*;
use crate::repair::*;
use crate::reservation_candidates::*;
use crate::runtime::*;
use crate::types::*;

/// tests/fixtures/<name>; VEER_MANAGEDNET_FIXTURES names the directory when
/// the test binary runs elsewhere (the test box).
fn fixture(name: &str) -> Value {
    let dir = std::env::var("VEER_MANAGEDNET_FIXTURES").unwrap_or_else(|_| format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR")));
    let path = format!("{dir}/{name}");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).unwrap()
}

fn s(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_string()
}

fn i(v: &Value, key: &str) -> i64 {
    v[key].as_i64().unwrap_or_default()
}

fn b(v: &Value, key: &str) -> bool {
    v[key].as_bool().unwrap_or_default()
}

/// A Go `[]string` (null is empty).
fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default()
}

fn err_text(r: &anyhow::Error) -> String {
    format!("{r:#}")
}

/// The generator's fxParsePrefix: an IPv6 prefix normalized, else
/// net.ParseCIDR's network.
fn prefix(text: &str) -> IpNet {
    match normalize_ipv6_prefix(text) {
        Ok((_, p)) => p,
        Err(_) => goip::parse_cidr(text).unwrap().1,
    }
}

fn hw_of(text: &str) -> Vec<u8> {
    if text.is_empty() {
        return Vec::new();
    }
    text.split(':').map(|h| u8::from_str_radix(h, 16).unwrap()).collect()
}

fn network_of(v: &Value) -> ManagedNetwork {
    ManagedNetwork {
        id: i(v, "ID"),
        name: s(v, "Name"),
        bridge_mode: s(v, "BridgeMode"),
        bridge: s(v, "Bridge"),
        bridge_mtu: i(v, "BridgeMTU"),
        bridge_vlan_aware: b(v, "BridgeVLANAware"),
        uplink_interface: s(v, "UplinkInterface"),
        ipv4_enabled: b(v, "IPv4Enabled"),
        ipv4_cidr: s(v, "IPv4CIDR"),
        ipv4_gateway: s(v, "IPv4Gateway"),
        ipv4_pool_start: s(v, "IPv4PoolStart"),
        ipv4_pool_end: s(v, "IPv4PoolEnd"),
        ipv4_dns_servers: s(v, "IPv4DNSServers"),
        ipv6_enabled: b(v, "IPv6Enabled"),
        ipv6_parent_interface: s(v, "IPv6ParentInterface"),
        ipv6_parent_prefix: s(v, "IPv6ParentPrefix"),
        ipv6_assignment_mode: s(v, "IPv6AssignmentMode"),
        auto_egress_nat: b(v, "AutoEgressNAT"),
        remark: s(v, "Remark"),
        enabled: b(v, "Enabled"),
        skip_ipv4_address_management: b(v, "SkipIPv4AddressManagement"),
    }
}

fn networks_of(v: &Value) -> Vec<ManagedNetwork> {
    v.as_array().map(|a| a.iter().map(network_of).collect()).unwrap_or_default()
}

fn reservations_of(v: &Value) -> Vec<ManagedNetworkReservation> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|r| ManagedNetworkReservation {
                    id: i(r, "ID"),
                    managed_network_id: i(r, "ManagedNetworkID"),
                    mac_address: s(r, "MACAddress"),
                    ipv4_address: s(r, "IPv4Address"),
                    remark: s(r, "Remark"),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn discovered_of(v: &Value) -> Vec<DiscoveredMAC> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|d| DiscoveredMAC {
                    managed_network_id: i(d, "ManagedNetworkID"),
                    child_interface: s(d, "ChildInterface"),
                    mac_address: s(d, "MACAddress"),
                    observed_ipv4s: strs(&d["ObservedIPv4s"]),
                    pve_vmid: s(d, "PVEVMID"),
                    pve_guest_name: s(d, "PVEGuestName"),
                    pve_guest_nic: s(d, "PVEGuestNIC"),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn infos_of(v: &Value) -> Vec<InterfaceInfo> {
    v.as_array()
        .map(|a| a.iter().map(|x| InterfaceInfo { name: s(x, "name"), addrs: strs(&x["addrs"]).into(), parent: s(x, "parent"), kind: s(x, "kind"), ..Default::default() }).collect())
        .unwrap_or_default()
}

fn nics_of(v: &Value) -> Vec<PVEGuestNIC> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|n| PVEGuestNIC {
                    vmid: s(n, "VMID"),
                    guest_name: s(n, "GuestName"),
                    slot: s(n, "Slot"),
                    config_key: s(n, "ConfigKey"),
                    bridge: s(n, "Bridge"),
                    mac_address: s(n, "MACAddress"),
                    ..Default::default()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn bindings_of(v: &Value) -> Vec<PVEBridgeBinding> {
    v.as_array().map(|a| a.iter().map(|x| PVEBridgeBinding { vmid: s(x, "VMID"), slot: s(x, "Slot"), bridge: s(x, "Bridge"), ..Default::default() }).collect()).unwrap_or_default()
}

fn candidates_of(v: &Value) -> Vec<ReservationCandidate> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| ReservationCandidate {
            managed_network_id: i(c, "ManagedNetworkID"),
            managed_network_name: s(c, "ManagedNetworkName"),
            managed_network_bridge: s(c, "ManagedNetworkBridge"),
            pve_vmid: s(c, "PVEVMID"),
            pve_guest_name: s(c, "PVEGuestName"),
            pve_guest_nic: s(c, "PVEGuestNIC"),
            child_interface: s(c, "ChildInterface"),
            mac_address: s(c, "MACAddress"),
            suggested_ipv4: s(c, "SuggestedIPv4"),
            ipv4_candidates: strs(&c["IPv4Candidates"]),
            suggested_remark: s(c, "SuggestedRemark"),
            status: s(c, "Status"),
            status_message: s(c, "StatusMessage"),
            existing_reservation_id: i(c, "ExistingReservationID"),
            existing_reservation_ipv4: s(c, "ExistingReservationIPv4"),
            existing_reservation_remark: s(c, "ExistingReservationRemark"),
        })
        .collect()
}

fn alloc_result(r: anyhow::Result<(String, IpNet)>) -> (String, String, String) {
    match r {
        Ok((text, prefix)) => (text, prefix.to_string(), String::new()),
        Err(err) => (String::new(), String::new(), err_text(&err)),
    }
}

#[test]
fn ipv6_allocations_match_go() {
    let fx = fixture("ipv6_allocator.json");
    let mut checked = 0;
    for (kind, allocate) in [("single", allocate_single_ipv6 as fn(Option<&IpNet>, u64) -> anyhow::Result<(String, IpNet)>), ("delegated", allocate_delegated_ipv6_prefix)] {
        for case in fx[kind].as_array().unwrap() {
            let seed: u64 = s(case, "seed").parse().unwrap();
            let got = alloc_result(allocate(Some(&prefix(&s(case, "parent"))), seed));
            assert_eq!(got, (s(case, "text"), s(case, "prefix"), s(case, "err")), "{kind} {case}");
            checked += 1;
        }
    }
    for case in fx["allocate"].as_array().unwrap() {
        let used: Vec<IpNet> = strs(&case["used"]).iter().map(|u| prefix(u)).collect();
        let seed: u64 = s(case, "seed").parse().unwrap();
        let got = alloc_result(allocate_ipv6_prefix(&s(case, "mode"), Some(&prefix(&s(case, "parent"))), seed, &used, None));
        assert_eq!(got, (s(case, "text"), s(case, "prefix"), s(case, "err")), "allocate {case}");
        let index = IPv6PrefixIndex::with_capacity(&s(case, "mode"), &used, 8);
        let with_index = alloc_result(allocate_ipv6_prefix(&s(case, "mode"), Some(&prefix(&s(case, "parent"))), seed, &used, Some(&index)));
        assert_eq!(with_index, got, "allocate with index {case}");
        checked += 1;
    }
    for case in fx["overlaps"].as_array().unwrap() {
        let used: Vec<IpNet> = strs(&case["used"]).iter().map(|u| prefix(u)).collect();
        let index = IPv6PrefixIndex::new(&s(case, "mode"), &used);
        assert_eq!(index.overlaps(&prefix(&s(case, "prefix")), &used), b(case, "want"), "overlaps {case}");
        checked += 1;
    }
    // The seed the app derives for a network's child (Go managedNetworkHash).
    for case in fx["managed_seed"].as_array().unwrap() {
        let mut data = i(case, "network_id").to_string().into_bytes();
        data.push(0);
        data.extend_from_slice(s(case, "child").trim().as_bytes());
        assert_eq!(veer_gocompat::hash::fnv64a(&data).to_string(), s(case, "seed"), "{case}");
    }
    assert!(checked > 1000, "{checked}");
}

#[test]
fn ipv4_plans_match_go() {
    let fx = fixture("ipv4.json");
    for case in fx["plans"].as_array().unwrap() {
        let network = network_of(&case["Network"]);
        let got = build_ipv4_plan(&network, &reservations_of(&case["Reservations"]));
        match (&got, case["Plan"].is_null()) {
            (Err(err), true) => assert_eq!(err_text(err), s(case, "Err"), "{case}"),
            (Ok(plan), false) => {
                let want = &case["Plan"];
                let dhcp = &want["DHCPv4"];
                let want_reservations: Vec<DHCPv4Reservation> = dhcp["Reservations"]
                    .as_array()
                    .map(|a| a.iter().map(|r| DHCPv4Reservation { mac_address: s(r, "MACAddress"), ipv4_address: s(r, "IPv4Address"), remark: s(r, "Remark") }).collect())
                    .unwrap_or_default();
                let want_plan = IPv4Plan {
                    id: i(want, "ID"),
                    name: s(want, "Name"),
                    bridge_mode: s(want, "BridgeMode"),
                    bridge: s(want, "Bridge"),
                    uplink_interface: s(want, "UplinkInterface"),
                    address_spec: IPv4AddressSpec { interface_name: s(&want["AddressSpec"], "InterfaceName"), cidr: s(&want["AddressSpec"], "CIDR") },
                    dhcpv4: DHCPv4Config {
                        bridge: s(dhcp, "Bridge"),
                        uplink_interface: s(dhcp, "UplinkInterface"),
                        server_cidr: s(dhcp, "ServerCIDR"),
                        server_ip: s(dhcp, "ServerIP"),
                        gateway: s(dhcp, "Gateway"),
                        pool_start: s(dhcp, "PoolStart"),
                        pool_end: s(dhcp, "PoolEnd"),
                        dns_servers: strs(&dhcp["DNSServers"]),
                        reservations: want_reservations,
                    },
                    needs_forwarding: b(want, "NeedsForwarding"),
                    skip_address_management: b(want, "SkipAddressManagement"),
                };
                assert_eq!(plan, &want_plan, "{case}");
            }
            (got, _) => panic!("{case}: got {got:?}"),
        }
    }
    for case in fx["cidrs"].as_array().unwrap() {
        let got = match normalize_ipv4_cidr(&s(case, "Input")) {
            Ok((cidr, server, subnet)) => (cidr, server, subnet.to_string(), String::new()),
            Err(err) => (String::new(), String::new(), String::new(), err_text(&err)),
        };
        assert_eq!(got, (s(case, "CIDR"), s(case, "ServerIP"), s(case, "Subnet"), s(case, "Err")), "{case}");
    }
    for case in fx["literals"].as_array().unwrap() {
        let got = match normalize_ipv4_literal(&s(case, "Input")) {
            Ok(out) => (out, String::new()),
            Err(err) => (String::new(), err_text(&err)),
        };
        assert_eq!(got, (s(case, "Out"), s(case, "Err")), "{case}");
    }
    for case in fx["reserved"].as_array().unwrap() {
        let subnet = goip::parse_cidr(&s(case, "Network")).unwrap().1;
        let ip = goip::parse_ip(&s(case, "IP"));
        assert_eq!(is_reserved_ipv4_host(ip.as_ref(), &subnet), b(case, "Want"), "{case}");
    }
}

#[test]
fn persisted_bridge_text_matches_go() {
    let fx = fixture("persist_bridge.json");
    for case in fx["blocks"].as_array().unwrap() {
        let spec = PersistedBridgeSpec { name: s(case, "Name"), bridge_mtu: i(case, "MTU"), bridge_vlan_aware: b(case, "VLAN"), hardware_addr: hw_of(&s(case, "HW")) };
        let got = match build_persisted_bridge_block(&spec) {
            Ok(block) => (block, String::new(), false),
            Err(issue) => (String::new(), issue.to_string(), true),
        };
        assert_eq!(got, (s(case, "Block"), s(case, "Err"), b(case, "IsIssue")), "{case}");
    }
    for case in fx["appends"].as_array().unwrap() {
        let name = s(case, "Name");
        let spec = match name.strip_suffix(" (no mac)") {
            Some(name) => PersistedBridgeSpec { name: name.to_string(), ..Default::default() },
            None => PersistedBridgeSpec { name, bridge_mtu: 1500, hardware_addr: vec![2, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], ..Default::default() },
        };
        let got = match append_bridge_block(&s(case, "Content"), &spec) {
            Ok((out, existed)) => (out, existed, String::new()),
            Err(issue) => (String::new(), false, issue.to_string()),
        };
        assert_eq!(got, (s(case, "Out"), b(case, "Existed"), s(case, "Err")), "{case}");
    }
    for case in fx["defines"].as_array().unwrap() {
        assert_eq!(interfaces_file_defines_interface(&s(case, "Content"), &s(case, "Name")), b(case, "Want"), "{case}");
    }
}

/// Rebuilds the generator's directory tree under a temp root and compares
/// the resolved `source`/`source-directory` paths.
#[cfg(unix)]
#[test]
fn interfaces_directive_paths_match_go() {
    let fx = fixture("directive_paths.json");
    let root = std::env::temp_dir().join(format!("veer-managednet-directives-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let root_text = root.to_string_lossy().into_owned();
    let mut links = Vec::new();
    for entry in strs(&fx["tree"]) {
        let (rel, kind) = entry.rsplit_once(' ').unwrap();
        let path = root.join(rel);
        match kind {
            "dir" => std::fs::create_dir_all(&path).unwrap(),
            "file" => {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, "").unwrap();
            }
            symlink => links.push((path, symlink.trim_start_matches("symlink:").replace("$ROOT", &root_text))),
        }
    }
    for (path, target) in links {
        std::os::unix::fs::symlink(target, path).unwrap();
    }
    let base = s(&fx, "base").replace("$ROOT", &root_text);
    let mut failures = Vec::new();
    for case in fx["cases"].as_array().unwrap() {
        let content = s(case, "Content").replace("$ROOT", &root_text);
        let got: Vec<String> = interfaces_directive_paths(&base, &content).iter().map(|p| p.replacen(&root_text, "$ROOT", 1)).collect();
        if got != strs(&case["Paths"]) {
            failures.push(format!("{case}: got {got:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(&root);
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn pve_parsing_matches_go() {
    let fx = fixture("pve.json");
    for case in fx["nics"].as_array().unwrap() {
        // Go had neither the tag nor the firewall flag.
        let nics = parse_pve_guest_nics(&s(case, "VMID"), &s(case, "Content")).into_iter().map(|nic| PVEGuestNIC { tag: 0, firewall: false, ..nic });
        assert_eq!(nics.collect::<Vec<_>>(), nics_of(&case["NICs"]), "{case}");
        let bindings = parse_pve_bridge_bindings(&s(case, "VMID"), &s(case, "Content")).into_iter();
        assert_eq!(bindings.map(|item| PVEBridgeBinding { tag: 0, firewall: false, ..item }).collect::<Vec<_>>(), bindings_of(&case["Bindings"]), "{case}");
    }
    for case in fx["ports"].as_array().unwrap() {
        let got = parse_proxmox_guest_port(&s(case, "Name")).unwrap_or_default();
        assert_eq!(got, (s(case, "VMID"), s(case, "Slot")), "{case}");
        assert_eq!(parse_proxmox_guest_port(&s(case, "Name")).is_some(), b(case, "OK"), "{case}");
    }
    let enrich = &fx["enrich"];
    assert_eq!(enrich_discovered_macs_with_pve_guest_nics(&discovered_of(&enrich["items"]), &nics_of(&enrich["nics"])), discovered_of(&enrich["out"]));
}

#[test]
fn repair_helpers_match_go() {
    let fx = fixture("repair.json");
    for case in fx["summaries"].as_array().unwrap() {
        let result = RepairResult { bridges: strs(&case["Result"]["Bridges"]), guest_links: strs(&case["Result"]["GuestLinks"]) };
        assert_eq!(summarize_repair_result(&result), s(case, "Summary"), "{case}");
        assert_eq!(repair_result_interface_names(&result), strs(&case["Names"]), "{case}");
    }
    let parents = build_repair_interface_parent_map(&infos_of(&fx["infos"]));
    let want_parents: HashMap<String, String> = fx["parents"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
    assert_eq!(parents, want_parents);
    let issues = build_repair_issue_map(&networks_of(&fx["networks"]), &parents, &bindings_of(&fx["bindings"]));
    let want_issues: BTreeMap<i64, Vec<String>> = fx["issues"].as_object().unwrap().iter().map(|(k, v)| (k.parse().unwrap(), strs(v))).collect();
    assert_eq!(issues, want_issues);
    for case in fx["detects"].as_array().unwrap() {
        let binding = &bindings_of(&Value::Array(vec![case["Binding"].clone()]))[0];
        assert_eq!(detect_detached_pve_guest_link(binding, &s(case, "Bridge"), &parents), (b(case, "Detached"), s(case, "Name")), "{case}");
    }
    let bindings = bindings_of(&fx["bindings"]);
    for (binding, want) in bindings.iter().zip(fx["candidates"].as_array().unwrap()) {
        assert_eq!(pve_guest_link_candidates(binding), strs(want), "{binding:?}");
    }
}

#[test]
fn reservation_candidates_match_go() {
    let fx = fixture("reservation_candidates.json");
    let networks = networks_of(&fx["networks"]);
    let reservations = reservations_of(&fx["reservations"]);
    let discovered = discovered_of(&fx["discovered"]);
    let infos = infos_of(&fx["infos"]);
    assert_eq!(build_reservation_candidates_with_infos(&networks, &reservations, &discovered, &infos), candidates_of(&fx["with_infos"]));
    assert_eq!(build_reservation_candidates(&networks, &reservations, &discovered), candidates_of(&fx["without_infos"]));
    assert_eq!(dedupe_discovered_macs(&discovered), discovered_of(&fx["deduped"]));
    let observed: HashMap<String, Vec<String>> = fx["observed"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), strs(v))).collect();
    assert_eq!(attach_discovered_mac_observed_ipv4s(&discovered, &observed), discovered_of(&fx["attached"]));
    for case in fx["macs"].as_array().unwrap() {
        assert_eq!(normalize_reservation_candidate_mac(&hw_of(&s(case, "HW"))), s(case, "Out"), "{case}");
    }

    let neighbors: Vec<Neigh> = fx["neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| Neigh {
            ip: goip::parse_ip(&s(n, "IP")).map(|ip| match ip {
                // net.IPv4() is the 16-byte form; netlink hands out 4 bytes.
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
                v4 => v4,
            }),
            hardware_addr: Some(hw_of(&s(n, "HardwareAddr"))).filter(|hw| !hw.is_empty()),
            link_index: i(n, "LinkIndex") as i32,
            master_index: i(n, "MasterIndex") as i32,
            state: i(n, "State") as i32,
            ..Default::default()
        })
        .collect();
    let collect_network = network_of(&fx["collect_network"]);
    let set = |v: &Value| -> HashSet<String> { strs(v).into_iter().collect() };
    for case in fx["collects"].as_array().unwrap() {
        let network = ManagedNetwork { ipv4_cidr: s(case, "CIDR"), ..collect_network.clone() };
        let members: HashSet<i32> = case["Members"].as_array().map(|a| a.iter().map(|m| m.as_i64().unwrap() as i32).collect()).unwrap_or_default();
        let got = collect_observed_ipv4s_for_network(&network, i(case, "BridgeIndex") as i32, &members, &set(&case["HostMACs"]), &set(&case["Interested"]), &neighbors);
        let want: HashMap<String, Vec<String>> = case["Out"].as_object().map(|o| o.iter().map(|(k, v)| (k.clone(), strs(v))).collect()).unwrap_or_default();
        assert_eq!(got, want, "{case}");
    }
}
