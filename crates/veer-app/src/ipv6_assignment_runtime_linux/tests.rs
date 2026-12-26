//! Port of ipv6_assignment_runtime_linux_test.go. The route tests need root
//! and a private network namespace (Go gated them behind
//! FORWARD_RUN_IPV6_ASSIGNMENT_INTEGRATION_TEST=1).

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use veer_netservice::{IPv6AssignmentPlan, IPv6AssignmentRuntime as NetserviceRuntime};

use super::*;
use crate::kernel_runtime_hotrestart_linux::tests::{HotRestartTestEnv, ENV_LOCK};

mod pve;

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

/// An assignment that moves from one guest of a bridge to another keeps the
/// route on that bridge: old and new target share it, and only the last of
/// them takes it away. The old guest may be gone by then.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_an_ipv6_assignment_moves_to_another_guest_of_its_bridge() {
    const PREFIX: &str = "2001:db8:7ad8:1::/64";
    for old_guest_gone in [false, true] {
        let bridge = add_bridge("v6mb0");
        add_port("v6ma0", "v6mb0");
        add_port("v6mb1", "v6mb0");
        let runtime = NetserviceRuntime::new(Arc::new(new_linux_ipv6_assignment_net_ops()));
        let plan = |target: &str| IPv6AssignmentPlan {
            id: 1,
            parent_interface: "v6mb0".into(),
            target_interface: target.into(),
            parent_prefix: "2001:db8:7ad8::/48".into(),
            assigned_prefix: PREFIX.into(),
            ..Default::default()
        };
        runtime.reconcile(&[plan("v6ma0")], &[]).unwrap();
        assert!(routes_on(&bridge).contains_key(PREFIX), "no route to the first guest: {:?}", routes_on(&bridge));
        if old_guest_gone {
            remove_link("v6ma0");
        }
        runtime.reconcile(&[plan("v6mb1")], &[]).unwrap();
        assert!(routes_on(&bridge).contains_key(PREFIX), "the route went with the first guest (gone: {old_guest_gone})");
        runtime.reconcile(&[], &[]).unwrap();
        assert!(!routes_on(&bridge).contains_key(PREFIX), "the route stayed without an assignment");
        remove_link("v6mb0");
    }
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

/// The runtime entry point gives the managed runtime with the Linux ops;
/// a build without managed networks has none.
#[test]
fn new_ipv6_assignment_runtime_is_managed() {
    let Some(rt) = new_ipv6_assignment_runtime() else {
        assert!(!crate::edition::MANAGED_NET, "a runtime");
        assert!(crate::managed_network_runtime_linux::new_managed_network_runtime().is_none());
        return;
    };
    assert!(rt.as_stale_route_sweeper().is_some() && rt.as_dormant_target_reporter().is_some());
}

// ---- plugin_ipv6_assignment_plan_integration_linux_test.go ----

const IFA_F_NODAD: i32 = 0x02;
const IFA_F_NOPREFIXROUTE: i32 = 0x200;
const RTN_UNICAST: i32 = 1;
const RTN_UNREACHABLE: i32 = 7;

fn plan_link_up(name: &str) -> Link {
    let link = netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve link {name}: {err:#}"));
    netlink::link_set_up(&link).unwrap_or_else(|err| panic!("set link {name} up: {err:#}"));
    netlink::link_by_name(name).unwrap_or_else(|err| panic!("resolve created link {name}: {err:#}"))
}

fn plan_add_link(name: &str, kind: netlink::LinkKind) -> Link {
    netlink::link_add(&mut Link::new(netlink::LinkAttrs { name: name.into(), ..netlink::LinkAttrs::new() }, kind)).unwrap_or_else(|err| panic!("add {name}: {err:#}"));
    plan_link_up(name)
}

/// Go `assertPluginIPv6PlanIntegrationAddress`.
fn assert_plan_address(link: &Link, address: &str, prefix_len: u8, no_prefix_route: bool) {
    let addrs = netlink::addr_list(Some(link), netlink::FAMILY_V6).unwrap_or_else(|err| panic!("list IPv6 addresses on {}: {err:#}", link.attrs.name));
    let want: std::net::IpAddr = address.parse().unwrap();
    for addr in &addrs {
        let Some(ipnet) = addr.ipnet.as_ref() else { continue };
        if ipnet.ip != want {
            continue;
        }
        assert_eq!(ipnet.prefix_len, prefix_len, "address {address} prefix length");
        assert_eq!(addr.flags & IFA_F_NOPREFIXROUTE != 0, no_prefix_route, "address {address} noprefixroute");
        return;
    }
    panic!("address {address}/{prefix_len} not found on {}: {addrs:?}", link.attrs.name);
}

/// Go `assertPluginIPv6PlanIntegrationAddressAbsent`.
fn assert_plan_address_absent(link: &Link, address: &str) {
    let addrs = netlink::addr_list(Some(link), netlink::FAMILY_V6).unwrap_or_else(|err| panic!("list IPv6 addresses on {}: {err:#}", link.attrs.name));
    let want: std::net::IpAddr = address.parse().unwrap();
    assert!(!addrs.iter().any(|addr| addr.ipnet.as_ref().is_some_and(|ipnet| ipnet.ip == want)), "address {address} remains on {}", link.attrs.name);
}

fn plan_routes_to(prefix: &str) -> (IpNet, Vec<Route>) {
    let (_, want) = goip::parse_cidr(prefix).unwrap_or_else(|err| panic!("parse expected route {prefix}: {err}"));
    let routes = netlink::route_list_filtered(netlink::FAMILY_V6, Some(&Route { dst: Some(want), ..Default::default() }), nlroute::RT_FILTER_DST)
        .unwrap_or_else(|err| panic!("list route {prefix}: {err:#}"));
    (want, routes)
}

/// Go `assertPluginIPv6PlanIntegrationRoute`.
fn assert_plan_route(prefix: &str, link_index: i32, route_type: i32) {
    let (want, routes) = plan_routes_to(prefix);
    let found = routes.iter().any(|route| {
        route.dst.as_ref().is_some_and(|dst| dst.to_string() == want.to_string()) && route.ty == route_type && (link_index == 0 || route.link_index == link_index)
    });
    assert!(found, "route {prefix} type={route_type} link={link_index} not found: {routes:?}");
}

/// Go `assertPluginIPv6PlanIntegrationRouteAbsent`.
fn assert_plan_route_absent(prefix: &str) {
    let (want, routes) = plan_routes_to(prefix);
    if let Some(route) = routes.iter().find(|route| route.dst.as_ref().is_some_and(|dst| dst.to_string() == want.to_string())) {
        panic!("route {prefix} remains: {route:?}");
    }
}

/// Go `waitForPluginIPv6PlanIntegrationRAAfter`.
fn wait_for_plan_ra_after(ops: &LinuxIpv6AssignmentNetOps, target: &str, previous: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        let counter = ops.snapshot_ipv6_assignment_counters().get(target).cloned().unwrap_or_default();
        assert!(counter.ra_status != "error", "router advertisement failed: {}", counter.ra_status_detail);
        if counter.ra_advertisement_count > previous {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let counter = ops.snapshot_ipv6_assignment_counters().get(target).cloned().unwrap_or_default();
    panic!(
        "router advertisement did not advance past {previous}: count={} status={} detail={}",
        counter.ra_advertisement_count, counter.ra_status, counter.ra_status_detail
    );
}

/// Go TestPluginIPv6AssignmentPlanLinuxIntegration: a routed delegated
/// prefix (a plugin's IPv6 plan) on a bridge: the gateway address without a
/// prefix route, the assigned route, the reject route and router
/// advertisements; a rotated delegation moves all of them; an empty plan
/// removes them and the advertiser. Go re-ran itself in a new network
/// namespace (FORWARD_PLUGIN_IPV6_PLAN_HELPER); so does this test.
#[test]
#[ignore = "root: links, routes and router advertisements in a network namespace of its own"]
fn root_plugin_ipv6_assignment_plan_linux_integration() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_plugin_ipv6_assignment_plan_linux_integration") {
        return;
    }
    plan_link_up("lo");
    let parent = plan_add_link("veerwan0", netlink::LinkKind::Dummy);
    let bridge = plan_add_link("br-lan", netlink::LinkKind::Bridge(Default::default()));
    let mut link_local = netlink::parse_addr("fe80::1/64").unwrap();
    link_local.flags |= IFA_F_NODAD;
    netlink::addr_replace(Some(&bridge), &mut link_local).unwrap_or_else(|err| panic!("add address fe80::1/64 to br-lan: {err:#}"));

    let ops = Arc::new(new_linux_ipv6_assignment_net_ops());
    let rt = new_managed_ipv6_assignment_runtime(ops.clone());
    let mut assignment = crate::model::IPv6Assignment {
        id: 1,
        parent_interface: parent.attrs.name.clone(),
        target_interface: bridge.attrs.name.clone(),
        parent_prefix: "2001:db8:120::/60".into(),
        assigned_prefix: "2001:db8:120:5::/64".into(),
        enabled: true,
        upstream_routed: true,
        gateway_cidr: "2001:db8:120:5::1/60".into(),
        reject_prefix: "2001:db8:120::/60".into(),
        dns_servers: vec!["2001:4860:4860::8888".to_string(), "2400:3200::1".to_string()].into(),
        ..Default::default()
    };
    rt.reconcile(std::slice::from_ref(&assignment)).unwrap_or_else(|err| panic!("Reconcile(routed PD) error = {err:#}"));

    assert_plan_address(&bridge, "2001:db8:120:5::1", 60, true);
    assert_plan_route("2001:db8:120:5::/64", bridge.attrs.index, RTN_UNICAST);
    assert_plan_route("2001:db8:120::/60", 0, RTN_UNREACHABLE);
    assert!(ops.snapshot_ipv6_assignment_counters().contains_key(&bridge.attrs.name), "router advertiser was not created for br-lan");
    wait_for_plan_ra_after(&ops, &bridge.attrs.name, 0);
    let advertisement_count = ops.snapshot_ipv6_assignment_counters()[&bridge.attrs.name].ra_advertisement_count;

    assignment.parent_prefix = "2001:db8:130::/60".into();
    assignment.assigned_prefix = "2001:db8:130:7::/64".into();
    assignment.gateway_cidr = "2001:db8:130:7::1/60".into();
    assignment.reject_prefix = "2001:db8:130::/60".into();
    rt.reconcile(std::slice::from_ref(&assignment)).unwrap_or_else(|err| panic!("Reconcile(rotated PD) error = {err:#}"));
    assert_plan_address(&bridge, "2001:db8:130:7::1", 60, true);
    assert_plan_address_absent(&bridge, "2001:db8:120:5::1");
    assert_plan_route("2001:db8:130:7::/64", bridge.attrs.index, RTN_UNICAST);
    assert_plan_route("2001:db8:130::/60", 0, RTN_UNREACHABLE);
    assert_plan_route_absent("2001:db8:120:5::/64");
    assert_plan_route_absent("2001:db8:120::/60");
    wait_for_plan_ra_after(&ops, &bridge.attrs.name, advertisement_count);

    rt.reconcile(&[]).unwrap_or_else(|err| panic!("Reconcile(nil) error = {err:#}"));
    assert_plan_address_absent(&bridge, "2001:db8:130:7::1");
    assert_plan_route_absent("2001:db8:130:7::/64");
    assert_plan_route_absent("2001:db8:130::/60");
    assert!(!ops.snapshot_ipv6_assignment_counters().contains_key(&bridge.attrs.name), "router advertiser remains after plan removal");
}

/// The kernel of a host on the LAN goes on using a router until its lifetime
/// ends, so an assignment that goes takes its router back.
#[test]
#[ignore = "root: links, routes and router advertisements in a network namespace of its own"]
fn root_a_removed_ipv6_assignment_is_no_router_any_more() {
    if crate::plugin_integration_test_support::run_in_isolated_netns(module_path!(), "root_a_removed_ipv6_assignment_is_no_router_any_more") {
        return;
    }
    plan_link_up("lo");
    plan_add_link("veerwan0", netlink::LinkKind::Dummy);
    let bridge = plan_add_link("br-lan", netlink::LinkKind::Bridge(Default::default()));
    let mut link_local = netlink::parse_addr("fe80::1/64").unwrap();
    link_local.flags |= IFA_F_NODAD;
    netlink::addr_replace(Some(&bridge), &mut link_local).unwrap();
    run(&["ip", "link", "add", "lanport", "type", "veth", "peer", "name", "host0"]);
    // The host is in the router's namespace, so the router's address is a
    // local one to it.
    for (name, value) in [("accept_ra", "2"), ("accept_ra_from_local", "1"), ("autoconf", "1"), ("accept_dad", "0")] {
        std::fs::write(format!("/proc/sys/net/ipv6/conf/host0/{name}"), value).unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    run(&["ip", "link", "set", "lanport", "master", "br-lan", "up"]);
    run(&["ip", "link", "set", "host0", "up"]);
    let host = || {
        let show = |args: &[&str]| String::from_utf8(std::process::Command::new("ip").args(args).output().unwrap().stdout).unwrap();
        (show(&["-6", "route", "show", "default", "dev", "host0"]), show(&["-6", "addr", "show", "dev", "host0", "scope", "global"]))
    };
    let wait = |what: &str, done: &dyn Fn(&str, &str) -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let (routes, addresses) = host();
            if done(&routes, &addresses) {
                return;
            }
            assert!(std::time::Instant::now() < deadline, "{what}: routes {routes:?} addresses {addresses:?}");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };

    let ops = Arc::new(new_linux_ipv6_assignment_net_ops());
    let rt = new_managed_ipv6_assignment_runtime(ops.clone());
    let assignment = crate::model::IPv6Assignment {
        id: 1,
        parent_interface: "veerwan0".into(),
        target_interface: "br-lan".into(),
        parent_prefix: "2001:db8:120::/60".into(),
        assigned_prefix: "2001:db8:120:5::/64".into(),
        enabled: true,
        upstream_routed: true,
        gateway_cidr: "2001:db8:120:5::1/60".into(),
        ..Default::default()
    };
    for round in 1..=2 {
        rt.reconcile(std::slice::from_ref(&assignment)).unwrap();
        wait("the host takes the router", &|routes, addresses| routes.contains("via fe80::1") && addresses.contains("2001:db8:120:5:") && !addresses.contains("deprecated"));
        // A process that hands over to the next one says nothing.
        if round == 1 {
            ops.services.close().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(host().0.contains("via fe80::1"), "{:?}", host());
            rt.reconcile(&[]).unwrap();
            continue;
        }
        let begun = std::time::Instant::now();
        rt.reconcile(&[]).unwrap();
        assert!(begun.elapsed() < std::time::Duration::from_secs(1), "{:?}", begun.elapsed());
        wait("the host lets it go", &|routes, addresses| routes.is_empty() && addresses.contains("deprecated"));
    }
    rt.close().unwrap();
}
