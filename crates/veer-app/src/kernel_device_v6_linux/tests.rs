use super::*;

use crate::kernel_runtime_linux::{load_embedded_kernel_collection_spec_with_settings, EMBEDDED_FORWARD_TC_OBJECT};
use veer_sys::netlink::nl::RTM_NEWROUTE;
use veer_sys::netlink::route::NexthopInfo;

fn net(text: &str) -> IpNet {
    let (ip, len) = text.split_once('/').unwrap();
    IpNet::new(ip.parse().unwrap(), len.parse().unwrap())
}

fn route(table: i32, ty: i32, link_index: i32, dst: Option<&str>) -> Route {
    Route { family: AF_INET6, table, ty, link_index, dst: dst.map(net), ..Default::default() }
}

fn key(text: &str) -> TerminalLocalNetKeyV6 {
    net_key(&net(text)).unwrap()
}

#[test]
fn the_object_splits_into_the_core_and_the_device_programs() {
    if EMBEDDED_FORWARD_TC_OBJECT.is_empty() {
        eprintln!("skipped: forward-tc-bpf.o was not embedded");
        return;
    }
    let settings = KernelLoadSettings { terminals: true, ..KernelLoadSettings::traffic_stats(true) };
    let core = load_embedded_kernel_collection_spec_with_settings(settings).unwrap();
    assert!(!core.programs.contains_key(KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME) && !core.programs.contains_key(KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME));
    assert!(!core.maps.contains_key(KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME));
    let device = device_v6_spec(load_embedded_kernel_object_spec(settings).unwrap()).unwrap();
    assert_eq!(device.programs.keys().collect::<Vec<_>>(), [KERNEL_DEVICE_EGRESS_V6_PROGRAM_NAME, KERNEL_DEVICE_INGRESS_V6_PROGRAM_NAME]);
    // The terminal table of the core and the networks, nothing else.
    let maps: Vec<&str> = device.maps.iter().filter(|(_, map)| !map.is_data_section()).map(|(name, _)| name.as_str()).collect();
    let mut want = [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS, KERNEL_TERMINAL_LOCAL_NETS_V6_MAP_NAME];
    want.sort();
    assert_eq!(maps, want);
    for name in [names::TERMINAL_IDS, names::TERMINALS, names::TERMINAL_STATS] {
        assert_eq!(core.maps[name].max_entries, device.maps[name].max_entries, "{name}");
    }
}

#[test]
fn local_networks_are_the_hosts_addresses_and_those_behind_the_lans() {
    const LAN: i32 = 4;
    const WAN: i32 = 7;
    const UPLINK6: i32 = 8;
    const SERVERS: i32 = 9;
    const TUNNEL: i32 = 10;
    let on_link = |link_index: i32, dst: &str| Route { protocol: RTPROT_KERNEL, ..route(RT_TABLE_MAIN, 1, link_index, Some(dst)) };
    let hops = |links: [i32; 2], dst: Option<&str>| Route {
        multi_path: links.iter().map(|&link_index| NexthopInfo { link_index, ..Default::default() }).collect(),
        ..route(RT_TABLE_MAIN, 1, 0, dst)
    };
    let local = [
        route(RT_TABLE_LOCAL, RTN_LOCAL, LAN, Some("2001:db8:a::1/128")),
        route(RT_TABLE_LOCAL, RTN_LOCAL, WAN, Some("2001:db8:ffff::5/128")),
        route(RT_TABLE_LOCAL, RTN_LOCAL, WAN, Some("fe80::5/128")),
        route(RT_TABLE_LOCAL, RTN_ANYCAST, LAN, Some("2001:db8:a::/128")),
        // The multicast route each interface has.
        route(RT_TABLE_LOCAL, 5, WAN, Some("ff00::/8")),
    ];
    let main = [
        on_link(LAN, "2001:db8:a::/64"),
        route(RT_TABLE_MAIN, 1, LAN, Some("2001:db8:b::/48")),
        hops([LAN, LAN], Some("2001:db8:c::/48")),
        // An uplink's network is not local, whether Egress NAT leaves by the
        // interface or a default route does.
        on_link(WAN, "2001:db8:ffff::/64"),
        on_link(UPLINK6, "2001:db8:fffe::/64"),
        hops([UPLINK6, WAN], None),
        // That of a network without an Egress NAT is, what a tunnel leads to
        // is not.
        on_link(SERVERS, "2001:db8:d::/64"),
        on_link(TUNNEL, "2001:db8:e::/64"),
        route(RT_TABLE_MAIN, 1, TUNNEL, Some("2000::/3")),
        // The Internet, whichever interface it is behind.
        route(RT_TABLE_MAIN, 1, WAN, None),
    ];
    let want = BTreeSet::from([
        key("fe80::/10"),
        key("ff00::/8"),
        key("2001:db8:ffff::5/128"),
        key("2001:db8:a::/64"),
        key("2001:db8:b::/48"),
        key("2001:db8:c::/48"),
        key("2001:db8:d::/64"),
        key("2001:db8:e::/64"),
    ]);
    let scope = DeviceNetScope { lans: BTreeSet::from([LAN]), uplinks: BTreeSet::from([WAN]) };
    assert_eq!(device_local_nets_v6(&local, &main, &scope), want);
    // A default route by the LAN leaves the LAN's own networks local.
    let one_armed = [on_link(LAN, "2001:db8:a::/64"), route(RT_TABLE_MAIN, 1, LAN, Some("::/0"))];
    assert_eq!(device_local_nets_v6(&[], &one_armed, &scope), BTreeSet::from([key("fe80::/10"), key("ff00::/8"), key("2001:db8:a::/64")]));
    // Host bits do not make another network, and IPv4 is none.
    assert_eq!(key("2001:db8:b::77/48"), key("2001:db8:b::/48"));
    assert_eq!(key("2001:db8::/32").addr[..5], [0x20, 0x01, 0x0d, 0xb8, 0]);
    assert!(net_key(&net("192.0.2.0/24")).is_none());
}

#[test]
fn a_network_within_another_needs_no_entry() {
    let nets = |texts: &[&str]| texts.iter().map(|text| key(text)).collect::<BTreeSet<_>>();
    assert_eq!(widest_nets(nets(&["2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::5/128", "2001:db9::/48", "2001:db9:1::/48"])), nets(&["2001:db8::/32", "2001:db9::/48", "2001:db9:1::/48"]));
    assert_eq!(widest_nets(nets(&["::/0", "2001:db8::/32"])), nets(&["::/0"]));
    assert_eq!(widest_nets(BTreeSet::new()), BTreeSet::new());
}

#[test]
fn route_changes_that_concern_the_local_networks() {
    let change = |route: Route| device_nets_v6_route_change(&RouteUpdate { ty: RTM_NEWROUTE, nl_flags: 0, route });
    assert!(change(route(RT_TABLE_LOCAL, RTN_LOCAL, 3, Some("2001:db8::1/128"))));
    assert!(!change(route(RT_TABLE_LOCAL, 5, 3, Some("ff00::/8"))));
    assert!(change(route(RT_TABLE_MAIN, 1, 3, Some("2001:db8::/64"))));
    // A router's advertisements refresh the default route again and again.
    assert!(!change(route(RT_TABLE_MAIN, 1, 3, None)));
    assert!(!change(route(RT_TABLE_MAIN, 1, 3, Some("::/0"))));
    assert!(!change(route(12001, 1, 3, Some("2001:db8::/64"))));
    assert!(!change(Route { family: veer_sys::netlink::AF_INET, ..route(RT_TABLE_LOCAL, RTN_LOCAL, 3, None) }));
}
