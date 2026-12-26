//! Privileged Linux tests: they create bridges, veths, addresses, FDB and
//! neighbour entries and write sysctls, so they are `#[ignore]`d and run on
//! the test box inside a throwaway network namespace only:
//!
//! ```sh
//! unshare --net sh -c 'ip link set lo up && ./veer_managednet-* --ignored --test-threads=1'
//! ```
//!
//! `probe_sequence` prints the same lines as the Go probe in
//! tests/gocompat/managednet_live_probe_test.go.txt, for an A/B of the
//! kernel-visible results (`ip -d -j link`, `ip -j addr`) after each run.

use std::collections::HashMap;
use std::process::Command;
use std::sync::Arc;

use veer_sys::netlink::{self, Link, LinkAttrs, LinkKind};
use veer_sys::nlretry;

use crate::runtime::{IPv4AddressSpec, IPv4Runtime, InterfaceSpec, Runtime};

use crate::*;

fn in_test_netns() {
    // A fresh namespace has only lo; refuse to run anywhere else.
    let links = nlretry::link_list().expect("link list");
    let foreign: Vec<&str> = links.iter().map(|l| l.attrs.name.as_str()).filter(|n| *n != "lo" && !n.starts_with("mn") && !n.starts_with("tap") && !n.starts_with("veth")).collect();
    assert!(foreign.is_empty(), "not in a throwaway network namespace (found {foreign:?}); run under `unshare --net`");
}

fn sh(cmd: &str) {
    let status = Command::new("sh").arg("-c").arg(cmd).status().expect("sh");
    assert!(status.success(), "{cmd}");
}

fn link(name: &str) -> Link {
    nlretry::link_by_name(name).unwrap_or_else(|e| panic!("{name}: {e:#}"))
}

fn vlan_filtering(name: &str) -> Option<bool> {
    match link(name).kind {
        LinkKind::Bridge(bridge) => bridge.vlan_filtering,
        _ => None,
    }
}

fn spec(name: &str, mode: &str, mtu: i64, vlan: bool) -> InterfaceSpec {
    InterfaceSpec { name: name.to_string(), mode: mode.to_string(), bridge_mtu: mtu, bridge_vlan_aware: vlan }
}

fn addr(name: &str, cidr: &str) -> IPv4AddressSpec {
    IPv4AddressSpec { interface_name: name.to_string(), cidr: cidr.to_string() }
}

fn result_text(r: anyhow::Result<()>) -> String {
    match r {
        Ok(()) => "<nil>".to_string(),
        Err(err) => format!("{err:#}"),
    }
}

/// The A/B probe: the same steps as the Go probe, one line each.
#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn probe_sequence() {
    in_test_netns();
    let ops = new_linux_net_ops();
    let mut dummy = Link::new(LinkAttrs { name: "mndummy".to_string(), ..LinkAttrs::new() }, LinkKind::Dummy);
    let steps: Vec<(&str, Box<dyn Fn() -> anyhow::Result<()>>)> = vec![
        ("create mnbr0", Box::new(|| ops.ensure_managed_network_interface(&spec("mnbr0", "create", 1400, true)))),
        ("address", Box::new(|| ops.ensure_managed_network_ipv4_address(&addr("mnbr0", "192.0.2.1/24")))),
        ("address again", Box::new(|| ops.ensure_managed_network_ipv4_address(&addr("mnbr0", " 192.0.2.1/24 ")))),
        ("forwarding", Box::new(|| ops.ensure_ipv4_forwarding_enabled())),
        ("forwarding mnbr0", Box::new(|| ops.ensure_ipv4_forwarding_enabled_on_interface("mnbr0"))),
        ("forwarding missing", Box::new(|| ops.ensure_ipv4_forwarding_enabled_on_interface("mnmissing"))),
        ("existing missing", Box::new(|| ops.ensure_managed_network_interface(&spec("mnbr1", "existing", 0, false)))),
        ("create on dummy", Box::new(|| ops.ensure_managed_network_interface(&spec("mndummy", "create", 0, false)))),
        ("existing dummy", Box::new(|| ops.ensure_managed_network_interface(&spec("mndummy", "existing", 9000, true)))),
        ("mtu and vlan off", Box::new(|| ops.ensure_managed_network_interface(&spec("mnbr0", "create", 1300, false)))),
        ("mtu and vlan off again", Box::new(|| ops.ensure_managed_network_interface(&spec("mnbr0", "create", 1300, false)))),
        ("vlan on", Box::new(|| ops.ensure_managed_network_interface(&spec("mnbr0", "", 0, true)))),
        ("bad cidr", Box::new(|| ops.ensure_managed_network_ipv4_address(&addr("mnbr0", "2001:db8::1/64")))),
        ("delete", Box::new(|| ops.delete_managed_network_ipv4_address(&addr("mnbr0", "192.0.2.1/24")))),
        ("delete again", Box::new(|| ops.delete_managed_network_ipv4_address(&addr("mnbr0", "192.0.2.1/24")))),
        ("delete on missing link", Box::new(|| ops.delete_managed_network_ipv4_address(&addr("mngone", "192.0.2.1/24")))),
        ("final address", Box::new(|| ops.ensure_managed_network_ipv4_address(&addr("mnbr0", "198.51.100.1/30")))),
        ("slash 31", Box::new(|| ops.ensure_managed_network_ipv4_address(&addr("mnbr0", "198.51.100.8/31")))),
    ];
    netlink::link_add(&mut dummy).expect("dummy");
    for (i, (name, step)) in steps.iter().enumerate() {
        println!("probe step {i} {name}: {}", result_text(step()));
    }
    for sysctl in ["ip_forward", "conf/all/forwarding", "conf/default/forwarding", "conf/mnbr0/forwarding"] {
        println!("probe sysctl {sysctl}: {}", std::fs::read_to_string(format!("/proc/sys/net/ipv4/{sysctl}")).unwrap_or_default().trim());
    }
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn ensure_interface_creates_and_fixes_bridges() {
    in_test_netns();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrA", "create", 1400, true)).unwrap();
    let created = link("mnbrA");
    assert_eq!(created.link_type(), "bridge");
    assert_eq!(created.attrs.mtu, 1400);
    assert_eq!(created.attrs.raw_flags & netlink::link::IFF_UP, netlink::link::IFF_UP);
    assert_eq!(vlan_filtering("mnbrA"), Some(true));

    ops.ensure_managed_network_interface(&spec("mnbrA", "create", 1300, false)).expect("mtu and vlan change");
    assert_eq!(link("mnbrA").attrs.mtu, 1300);
    assert_eq!(vlan_filtering("mnbrA"), Some(false));

    // Existing mode leaves MTU and VLAN filtering alone.
    ops.ensure_managed_network_interface(&spec("mnbrA", "existing", 9000, true)).unwrap();
    assert_eq!(link("mnbrA").attrs.mtu, 1300);
    assert_eq!(vlan_filtering("mnbrA"), Some(false));

    let err = ops.ensure_managed_network_interface(&spec("mnbrMissing", "existing", 0, false)).unwrap_err();
    assert_eq!(format!("{err:#}"), "interface \"mnbrMissing\" does not exist");
    sh("ip link add mndummyA type dummy");
    let err = ops.ensure_managed_network_interface(&spec("mndummyA", "create", 0, false)).unwrap_err();
    assert_eq!(format!("{err:#}"), "interface \"mndummyA\" already exists and is not a bridge");
    ops.ensure_managed_network_interface(&spec("mndummyA", "existing", 0, false)).expect("existing non-bridge is fine");
    assert_eq!(link("mndummyA").attrs.raw_flags & netlink::link::IFF_UP, netlink::link::IFF_UP);
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn ipv4_address_lifecycle_and_addr_reload_skip() {
    in_test_netns();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrB", "create", 0, false)).unwrap();
    let network = ManagedNetwork { id: 1, bridge: "mnbrB".to_string(), ipv4_enabled: true, ipv4_cidr: "192.0.2.1/24".to_string(), enabled: true, ..Default::default() };
    assert!(!can_skip_addr_reload(std::slice::from_ref(&network), &[]));
    ops.ensure_managed_network_ipv4_address(&addr("mnbrB", "192.0.2.1/24")).unwrap();
    let addrs = nlretry::addr_list(Some(&link("mnbrB")), netlink::FAMILY_V4).unwrap();
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].ipnet.unwrap().to_string(), "192.0.2.1/24");
    assert_eq!(addrs[0].broadcast.map(|b| b.to_string()).as_deref(), Some("192.0.2.255"));
    assert!(can_skip_addr_reload(std::slice::from_ref(&network), &[]));
    ops.ensure_managed_network_ipv4_address(&addr("mnbrB", "192.0.2.1/24")).expect("already present");
    ops.delete_managed_network_ipv4_address(&addr("mnbrB", "192.0.2.1/24")).unwrap();
    ops.delete_managed_network_ipv4_address(&addr("mnbrB", "192.0.2.1/24")).expect("absent address counts as deleted");
    ops.delete_managed_network_ipv4_address(&addr("mnbrGone", "192.0.2.1/24")).expect("missing link counts as deleted");
    assert!(nlretry::addr_list(Some(&link("mnbrB")), netlink::FAMILY_V4).unwrap().is_empty());
    assert!(!can_skip_addr_reload(&[network], &[]));
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn forwarding_sysctls_include_the_master() {
    in_test_netns();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrC", "create", 0, false)).unwrap();
    sh("ip link add vethC0 type veth peer name vethC1 && ip link set vethC0 master mnbrC");
    ops.ensure_ipv4_forwarding_enabled().unwrap();
    ops.ensure_ipv4_forwarding_enabled_on_interface("vethC0").unwrap();
    for sysctl in ["ip_forward", "conf/all/forwarding", "conf/default/forwarding", "conf/vethC0/forwarding", "conf/mnbrC/forwarding"] {
        assert_eq!(std::fs::read_to_string(format!("/proc/sys/net/ipv4/{sysctl}")).unwrap().trim(), "1", "{sysctl}");
    }
    let err = ops.ensure_ipv4_forwarding_enabled_on_interface("mnMissing").unwrap_err();
    assert_eq!(format!("{err:#}"), "open /proc/sys/net/ipv4/conf/mnMissing/forwarding: no such file or directory");
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn runtime_reconcile_applies_and_removes_host_state() {
    in_test_netns();
    let rt = IPv4Runtime::new(Some(new_linux_net_ops()), None).unwrap();
    let network = ManagedNetwork {
        id: 5,
        name: "lab".to_string(),
        bridge: "mnbrD".to_string(),
        uplink_interface: "mnupD".to_string(),
        ipv4_enabled: true,
        ipv4_cidr: "10.5.0.1/24".to_string(),
        enabled: true,
        ..Default::default()
    };
    sh("ip link add mnupD type dummy");
    rt.reconcile(std::slice::from_ref(&network), &[]).expect("reconcile");
    assert_eq!(link("mnbrD").link_type(), "bridge");
    let addrs = nlretry::addr_list(Some(&link("mnbrD")), netlink::FAMILY_V4).unwrap();
    assert_eq!(addrs.iter().map(|a| a.ipnet.unwrap().to_string()).collect::<Vec<_>>(), vec!["10.5.0.1/24"]);
    assert_eq!(std::fs::read_to_string("/proc/sys/net/ipv4/conf/mnupD/forwarding").unwrap().trim(), "1");
    let status = rt.snapshot_status();
    assert!(matches!(status[&5].runtime_status.as_str(), "running" | "draining"), "{:?}", status[&5]);

    rt.reconcile(&[], &[]).expect("reconcile nothing");
    assert!(nlretry::addr_list(Some(&link("mnbrD")), netlink::FAMILY_V4).unwrap().is_empty(), "gateway address removed");
    assert!(nlretry::link_by_name("mnbrD").is_ok(), "bridges are never deleted");
    rt.close().unwrap();
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn repair_recreates_bridges_and_reattaches_guest_links() {
    in_test_netns();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrE", "create", 0, false)).unwrap();
    ops.ensure_managed_network_interface(&spec("mnbrE9", "create", 0, false)).unwrap();
    sh("ip link add veth101i0 type veth peer name mnpeerE && ip link set veth101i0 master mnbrE9 && ip link set mnbrE down");
    let networks = vec![
        ManagedNetwork { id: 1, bridge: "mnbrE".to_string(), enabled: true, ..Default::default() },
        ManagedNetwork { id: 2, bridge: "mnbrNew".to_string(), enabled: true, ..Default::default() },
    ];
    let configs: HashMap<String, String> = [("101".to_string(), "hostname: ct\nnet0: name=eth0,bridge=mnbrE,hwaddr=BC:24:11:00:00:01\n".to_string())].into_iter().collect();
    let opts = RepairOptions { load_pve_configs: Some(Arc::new(move || Ok(configs.clone()))), ..Default::default() };
    let (result, err) = repair_host_state(&networks, &opts);
    err.expect("repair");
    assert_eq!(result.bridges, vec!["mnbrE", "mnbrNew"]);
    assert_eq!(result.guest_links, vec!["veth101i0->mnbrE"]);
    assert_eq!(summarize_repair_result(&result), "bridges=mnbrE,mnbrNew guest_links=veth101i0->mnbrE");
    let guest = link("veth101i0");
    assert_eq!(guest.attrs.master_index, link("mnbrE").attrs.index);
    assert_eq!(guest.attrs.raw_flags & netlink::link::IFF_UP, netlink::link::IFF_UP);
    let (again, err) = repair_host_state(&networks, &opts);
    err.unwrap();
    assert_eq!(again, RepairResult::default());
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn persist_bridge_writes_the_interfaces_file() {
    in_test_netns();
    let dir = std::env::temp_dir().join(format!("veer-managednet-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("interfaces.d")).unwrap();
    let path = format!("{}/interfaces", dir.display());
    std::fs::write(&path, "auto lo\niface lo inet loopback\n\nsource interfaces.d/*\n\n").unwrap();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrF", "create", 0, false)).unwrap();
    let item = ManagedNetwork { id: 1, bridge: " mnbrF ".to_string(), bridge_mtu: 1450, bridge_vlan_aware: true, enabled: true, ..Default::default() };

    let result = persist_bridge_at(&item, &path).expect("persist");
    let mac = veer_sys::goip::hardware_addr_string(link("mnbrF").attrs.hardware_addr.as_deref().unwrap());
    assert_eq!(result.status, "persisted");
    assert_eq!(result.message, "bridge \"mnbrF\" was written to host network config");
    assert_eq!(std::fs::read_to_string(&result.backup_path).unwrap(), "auto lo\niface lo inet loopback\n\nsource interfaces.d/*\n\n");
    let want = format!(
        "auto lo\niface lo inet loopback\n\nsource interfaces.d/*\n\n# BEGIN forward managed bridge mnbrF\nauto mnbrF\niface mnbrF inet manual\n\tbridge-ports none\n\tbridge-stp off\n\tbridge-fd 0\n\thwaddress ether {mac}\n\tmtu 1450\n\tbridge-vlan-aware yes\n# END forward managed bridge mnbrF\n"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), want);
    let again = persist_bridge_at(&item, &path).unwrap();
    assert_eq!((again.status.as_str(), again.backup_path.as_str()), ("already_present", ""));

    ops.ensure_managed_network_interface(&spec("mnbrG", "create", 0, false)).unwrap();
    std::fs::write(dir.join("interfaces.d/vmbr"), "iface mnbrG inet manual\n").unwrap();
    let err = persist_bridge_at(&ManagedNetwork { bridge: "mnbrG".to_string(), ..item.clone() }, &path).unwrap_err();
    let issue = err.downcast_ref::<PersistBridgeIssue>().expect("an issue");
    assert_eq!(issue.message, format!("host network sourced config \"{}/interfaces.d/vmbr\" already defines interface \"mnbrG\"", dir.display()));
    let err = persist_bridge_at(&ManagedNetwork { bridge: "mnbrNone".to_string(), ..item.clone() }, &path).unwrap_err();
    assert_eq!(err.to_string(), "bridge \"mnbrNone\" is unavailable on this host");
    sh("ip link add mndummyF type dummy");
    let err = persist_bridge_at(&ManagedNetwork { bridge: "mndummyF".to_string(), ..item.clone() }, &path).unwrap_err();
    assert_eq!(err.to_string(), "bridge \"mndummyF\" is not a linux bridge");
    let err = persist_bridge_at(&ManagedNetwork { bridge_mode: "existing".to_string(), ..item }, &path).unwrap_err();
    assert_eq!(err.downcast_ref::<PersistBridgeIssue>().unwrap().field, "bridge_mode");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs root in a throwaway netns (unshare --net)"]
fn reservation_discovery_reads_fdb_and_neighbours() {
    in_test_netns();
    let ops = new_linux_net_ops();
    ops.ensure_managed_network_interface(&spec("mnbrH", "create", 0, false)).unwrap();
    ops.ensure_managed_network_ipv4_address(&addr("mnbrH", "10.4.0.1/24")).unwrap();
    sh("ip link add tap104i0 type veth peer name mnpeerH && ip link set tap104i0 master mnbrH && ip link set tap104i0 up && ip link set mnpeerH up");
    sh("bridge fdb add 02:11:22:33:44:55 dev tap104i0 master static");
    sh("ip neigh replace 10.4.0.9 lladdr 02:11:22:33:44:55 dev mnbrH nud reachable");
    sh("ip neigh replace 10.4.0.1 lladdr 02:11:22:33:44:55 dev mnbrH nud stale || true");
    let networks = vec![ManagedNetwork {
        id: 4,
        name: "lab".to_string(),
        bridge: "mnbrH".to_string(),
        ipv4_enabled: true,
        ipv4_cidr: "10.4.0.1/24".to_string(),
        ipv4_pool_start: "10.4.0.100".to_string(),
        ipv4_pool_end: "10.4.0.110".to_string(),
        enabled: true,
        ..Default::default()
    }];
    let configs: HashMap<String, String> = [("104".to_string(), "name: win\nnet0: virtio=02:11:22:33:44:55,bridge=mnbrH\n".to_string())].into_iter().collect();
    let opts = CandidateDiscoveryOptions {
        load_interface_infos: Some(Arc::new(veer_sys::netinfo::load_interface_infos)),
        repair_options: RepairOptions { load_pve_configs: Some(Arc::new(move || Ok(configs.clone()))), ..Default::default() },
    };
    let candidates = discover_reservation_candidates(&networks, &[], &opts).expect("discover");
    assert_eq!(candidates.len(), 1, "{candidates:?}");
    let c = &candidates[0];
    assert_eq!((c.child_interface.as_str(), c.mac_address.as_str(), c.suggested_ipv4.as_str()), ("tap104i0", "02:11:22:33:44:55", "10.4.0.9"));
    assert_eq!((c.pve_vmid.as_str(), c.pve_guest_name.as_str(), c.pve_guest_nic.as_str(), c.suggested_remark.as_str()), ("104", "win", "net0", "win / net0"));
    assert_eq!(c.ipv4_candidates, vec!["10.4.0.9", "10.4.0.100", "10.4.0.101", "10.4.0.102", "10.4.0.103"]);
    assert_eq!(c.status, RESERVATION_CANDIDATE_STATUS_AVAILABLE);
}
