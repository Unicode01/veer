//! Port of ipv6_assignment_runtime_linux_test.go. The route tests need root
//! and a private network namespace (Go gated them behind
//! FORWARD_RUN_IPV6_ASSIGNMENT_INTEGRATION_TEST=1).

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use veer_netservice::{IPv6AssignmentPlan, IPv6AssignmentRuntime as NetserviceRuntime};

use super::*;
use crate::kernel_runtime_hotrestart_linux::tests::{HotRestartTestEnv, ENV_LOCK};

// TestLinuxIPv6AssignmentNetOpsPreserveIPv6AssignmentStateOnClose.
#[test]
fn preserve_ipv6_assignment_state_on_close_follows_the_marker() {
    let _lock = ENV_LOCK.lock();
    let dir = std::env::temp_dir().join(format!("veer-ipv6-preserve-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.to_string_lossy().into_owned();
    let _env = HotRestartTestEnv::new(&dir, &dir);
    let ops = new_linux_ipv6_assignment_net_ops();

    std::env::set_var(FORWARD_HOT_RESTART_MARKER_ENV, "");
    assert!(!ops.preserve_ipv6_assignment_state_on_close(), "env unset");
    let marker = format!("{dir}/.hot-restart-kernel");
    std::env::set_var(FORWARD_HOT_RESTART_MARKER_ENV, &marker);
    assert!(!ops.preserve_ipv6_assignment_state_on_close(), "marker missing");
    std::fs::write(&marker, b"1").unwrap();
    assert!(ops.preserve_ipv6_assignment_state_on_close(), "marker present");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spec_conversions_reject_bad_input_like_go() {
    let route = |prefix: &str, target: &str| Ipv6AssignmentRouteSpec { prefix: prefix.into(), target_interface: target.into() };
    assert_eq!(format!("{:#}", linux_ipv6_assignment_route_from_spec(&route(" ", "tap1")).unwrap_err()), "assigned prefix is required");
    assert_eq!(format!("{:#}", linux_ipv6_assignment_route_from_spec(&route("10.0.0.0/8", "tap1")).unwrap_err()), "invalid ipv6 route prefix \"10.0.0.0/8\"");
    assert_eq!(format!("{:#}", linux_ipv6_assignment_route_from_spec(&route("2001:db8::/64", " ")).unwrap_err()), "target interface is required");
    let reject = Ipv6AssignmentRejectRouteSpec { prefix: "bad".into() };
    assert_eq!(format!("{:#}", linux_ipv6_assignment_reject_route_from_spec(&reject).unwrap_err()), "invalid ipv6 reject prefix \"bad\"");
    let proxy = Ipv6AssignmentProxySpec { parent_interface: "eno1".into(), address: "10.0.0.1".into() };
    assert_eq!(format!("{:#}", linux_ipv6_assignment_proxy_from_spec(&proxy).unwrap_err()), "invalid ipv6 proxy address \"10.0.0.1\"");
    let address = Ipv6AssignmentAddressSpec { target_interface: " ".into(), cidr: "2001:db8::1/64".into() };
    assert_eq!(format!("{:#}", linux_ipv6_assignment_address_from_spec(&address).unwrap_err()), "target interface is required");

    let (_, parent) = goip::parse_cidr("2001:db8::/64").unwrap();
    let (_, dst) = goip::parse_cidr("2001:db8::5/128").unwrap();
    let mut shaped = Route { link_index: 4, dst: Some(dst), protocol: nlroute::RTPROT_STATIC, ..Default::default() };
    assert!(is_ipv6_assignment_route(&shaped, &parent, 128, 128));
    assert!(!is_ipv6_assignment_route(&shaped, &parent, 64, 128), "another length");
    shaped.table = 100;
    assert!(!is_ipv6_assignment_route(&shaped, &parent, 128, 128), "another table");
    shaped.table = 0;
    shaped.gw = Some("2001:db8::1".parse().unwrap());
    assert!(!is_ipv6_assignment_route(&shaped, &parent, 128, 128), "a gateway");
}

fn run(args: &[&str]) {
    // A link left by an earlier run in this namespace (the topology uses
    // fixed names) would make `ip link add` fail with "File exists".
    if let ["ip", "link", "add", name, ..] = args {
        let _ = Command::new("ip").args(["link", "del", name]).output();
    }
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap_or_else(|err| panic!("{args:?}: {err}"));
    assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn add_bridge(name: &str) -> Link {
    run(&["ip", "link", "add", name, "type", "bridge"]);
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "0");
    run(&["ip", "link", "set", name, "up"]);
    netlink::link_by_name(name).unwrap()
}

fn add_port(name: &str, bridge: &str) {
    run(&["ip", "link", "add", name, "type", "veth", "peer", "name", &format!("{name}p")]);
    run(&["ip", "link", "set", name, "master", bridge]);
    run(&["ip", "link", "set", name, "up"]);
}

fn remove_link(name: &str) {
    run(&["ip", "link", "del", name]);
}

fn routes_on(link: &Link) -> BTreeMap<String, i32> {
    netlink::route_list(Some(link), netlink::AF_INET6)
        .unwrap()
        .iter()
        .filter(|route| route.dst.is_some())
        .map(|route| (ipv6_assignment_route_key(route.dst.as_ref()), route.protocol))
        .collect()
}

// TestLinuxIPv6AssignmentRouteFollowsDestroyedBridgePort: a guest on a
// bridge: the route of its /128 goes to the bridge, and destroying the
// guest's tap must not leave that route behind, whether or not this process
// installed it. The sweep then removes what an older version left.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_ipv6_assignment_route_follows_destroyed_bridge_port() {
    let bridge = add_bridge("v6rb0");
    const FIRST: &str = "2001:db8:7ad3::a/128";
    let ops = new_linux_ipv6_assignment_net_ops();
    add_port("v6ta0", "v6rb0");
    let spec = Ipv6AssignmentRouteSpec { prefix: FIRST.into(), target_interface: "v6ta0".into() };
    ops.ensure_ipv6_route(&spec).unwrap();
    assert_eq!(routes_on(&bridge).get(FIRST), Some(&nlroute::RTPROT_STATIC), "routes on the bridge: {:?}", routes_on(&bridge));
    remove_link("v6ta0");
    ops.delete_ipv6_route(&spec).unwrap();
    assert!(!routes_on(&bridge).contains_key(FIRST), "the destroyed port's route stayed on the bridge");

    // A route this process never installed (a hot-restart predecessor's):
    // a fresh ops instance finds it by its exact prefix.
    const SECOND: &str = "2001:db8:7ad3::b/128";
    add_port("v6tb0", "v6rb0");
    let predecessor = Ipv6AssignmentRouteSpec { prefix: SECOND.into(), target_interface: "v6tb0".into() };
    new_linux_ipv6_assignment_net_ops().ensure_ipv6_route(&predecessor).unwrap();
    remove_link("v6tb0");
    new_linux_ipv6_assignment_net_ops().delete_ipv6_route(&predecessor).unwrap();
    assert!(!routes_on(&bridge).contains_key(SECOND), "the route stayed after a successor deleted it");

    // The sweep removes static assignment-shaped routes nothing uses, and
    // only those.
    for (cidr, protocol) in [("2001:db8:7ad3::c/128", "static"), ("2001:db8:7ad3::d/128", "static"), ("2001:db8:7ad3::e/128", "boot"), ("2001:db8:9999::f/128", "static"), ("2001:db8:7ad3:1::/64", "static")] {
        run(&["ip", "-6", "route", "add", cidr, "dev", "v6rb0", "proto", protocol]);
    }
    let (_, parent) = goip::parse_cidr("2001:db8:7ad3::/64").unwrap();
    let scopes = [Ipv6AssignmentRouteSweepScope { bridge: "v6rb0".into(), parent_prefix: parent, prefix_len: 128 }];
    ops.sweep_ipv6_assignment_routes(&scopes, &BTreeSet::from(["2001:db8:7ad3::d/128".to_string()])).unwrap();
    let got = routes_on(&bridge);
    assert!(!got.contains_key("2001:db8:7ad3::c/128"), "the sweep left the unused route: {got:?}");
    for kept in ["2001:db8:7ad3::d/128", "2001:db8:7ad3::e/128", "2001:db8:9999::f/128", "2001:db8:7ad3:1::/64"] {
        assert!(got.contains_key(kept), "the sweep removed {kept}: {got:?}");
    }
    // A missing bridge is no error.
    let missing = [Ipv6AssignmentRouteSweepScope { bridge: "v6none0".into(), parent_prefix: parent, prefix_len: 128 }];
    ops.sweep_ipv6_assignment_routes(&missing, &BTreeSet::new()).unwrap();
}

// TestLinuxIPv6AssignmentWithDestroyedTargetWaits: guests destroyed while
// the inventory still plans their assignments: the reconcile does not fail
// on the missing tap, and the route and proxy go away at once.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_ipv6_assignment_with_destroyed_target_waits() {
    let bridge = add_bridge("v6db0");
    let ports = ["v6da0", "v6dc0"];
    for port in ports {
        add_port(port, "v6db0");
    }
    let plans: Vec<IPv6AssignmentPlan> = ports
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let address = format!("2001:db8:7ad4::{:x}", 0xa + i);
            IPv6AssignmentPlan {
                id: i as i64 + 1,
                parent_interface: "v6db0".into(),
                target_interface: name.to_string(),
                parent_prefix: "2001:db8:7ad4::/64".into(),
                assigned_prefix: format!("{address}/128"),
                assigned_address: address.clone(),
                proxy_address: address,
                needs_proxy_ndp: true,
                ..Default::default()
            }
        })
        .collect();
    let ops = Arc::new(new_linux_ipv6_assignment_net_ops());
    let rt = NetserviceRuntime::new(ops.clone());
    let state = || {
        let routes = routes_on(&bridge);
        let proxies: BTreeSet<String> = nlretry::neigh_proxy_list(bridge.attrs.index, netlink::AF_INET6)
            .unwrap()
            .iter()
            .filter_map(|neigh| neigh.ip.map(|ip| goip::ip_string(&ip)))
            .collect();
        (routes, proxies)
    };
    rt.reconcile(&plans, &[]).expect("Reconcile()");
    let (routes, proxies) = state();
    assert!(
        routes.contains_key("2001:db8:7ad4::a/128") && routes.contains_key("2001:db8:7ad4::b/128") && proxies.contains("2001:db8:7ad4::a") && proxies.contains("2001:db8:7ad4::b"),
        "applied state routes={routes:?} proxies={proxies:?}"
    );

    remove_link(ports[0]);
    assert!(
        ops.ipv6_interface_gone(ports[0]) == Some(true) && ops.ipv6_interface_gone(ports[1]) == Some(false) && ops.ipv6_interface_gone("lo") == Some(false),
        "IPv6InterfaceGone() misreports which interfaces exist"
    );
    for phase in ["first", "second"] {
        rt.reconcile(&plans, &[]).unwrap_or_else(|err| panic!("{phase} Reconcile() with {} destroyed: {err:#}", ports[0]));
        let (routes, proxies) = state();
        assert!(!routes.contains_key("2001:db8:7ad4::a/128") && !proxies.contains("2001:db8:7ad4::a"), "{phase}: the destroyed guest kept its state");
        assert!(routes.contains_key("2001:db8:7ad4::b/128") && proxies.contains("2001:db8:7ad4::b"), "{phase}: the live guest lost its state");
        let stats = rt.snapshot_stats();
        assert_eq!((stats[&1].runtime_status.as_str(), stats[&2].runtime_status.as_str()), ("draining", "running"), "{phase}");
    }

    // The guest restarts: its tap comes back under the same name.
    assert!(rt.returned_dormant_targets().is_empty());
    add_port(ports[0], "v6db0");
    assert_eq!(rt.returned_dormant_targets(), [ports[0]]);
    rt.reconcile(&plans, &[]).expect("Reconcile() after the guest came back");
    let (routes, proxies) = state();
    assert!(routes.contains_key("2001:db8:7ad4::a/128") && proxies.contains("2001:db8:7ad4::a") && routes.contains_key("2001:db8:7ad4::b/128"), "both assignments back");
    let stats = rt.snapshot_stats();
    assert_eq!((stats[&1].runtime_status.as_str(), stats[&2].runtime_status.as_str()), ("running", "running"));
    assert!(rt.dormant_targets().is_empty());
    rt.close(false).unwrap();
}

/// The runtime entry point gives the managed runtime with the Linux ops.
#[test]
fn new_ipv6_assignment_runtime_is_managed() {
    let rt = new_ipv6_assignment_runtime().expect("a runtime");
    assert!(rt.as_stale_route_sweeper().is_some() && rt.as_dormant_target_reporter().is_some());
}
