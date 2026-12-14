use veer_sys::netlink::route::NexthopInfo;
use veer_sys::netlink::{LinkAttrs, LinkKind};

use super::*;

fn gw(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

fn default_route(table: i32, ifindex: i32, gateway: Option<IpAddr>, metric: i32) -> Route {
    Route { family: AF_INET6, table, link_index: ifindex, gw: gateway, priority: metric, ty: RTN_UNICAST, ..Default::default() }
}

#[test]
fn next_hop_is_the_best_default_route_of_the_exit() {
    let target_table = egress_target_ipv6_table(7) as i32;
    let routes = vec![
        // Another link's default.
        default_route(RT_TABLE_MAIN, 3, gw("fe80::3"), 100),
        // A specific route of the exit is no default.
        Route { dst: Some(IpNet::new("2001:db8::".parse().unwrap(), 64)), ..default_route(RT_TABLE_MAIN, 5, gw("fe80::9"), 1) },
        // The targets' own tables and the local table do not count.
        default_route(target_table, 5, gw("fe80::7"), 1),
        default_route(RT_TABLE_LOCAL, 5, gw("fe80::8"), 1),
        // An unreachable default is no next hop.
        Route { ty: RTN_UNREACHABLE, ..default_route(RT_TABLE_MAIN, 5, None, 1) },
        // A wan_core session table and main: the lower metric wins.
        default_route(12001, 5, gw("fe80::a"), 1024),
        default_route(RT_TABLE_MAIN, 5, gw("fe80::b"), 2048),
    ];
    assert_eq!(egress_route_v6_default_next_hop(&routes, 5), Some(Some("fe80::a".parse().unwrap())));
    // Among equal metrics main comes first.
    let routes = vec![default_route(12001, 5, gw("fe80::a"), 1024), default_route(RT_TABLE_MAIN, 5, gw("fe80::b"), 1024)];
    assert_eq!(egress_route_v6_default_next_hop(&routes, 5), Some(Some("fe80::b".parse().unwrap())));
    // A default without a gateway (PPP) and one whose dst is ::/0.
    let routes = vec![Route { dst: Some(IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)), ..default_route(RT_TABLE_MAIN, 5, None, 1024) }];
    assert_eq!(egress_route_v6_default_next_hop(&routes, 5), Some(None));
    // A multipath default with a hop on the exit.
    let multipath = Route {
        multi_path: vec![
            NexthopInfo { link_index: 3, gw: gw("fe80::3"), ..Default::default() },
            NexthopInfo { link_index: 5, gw: gw("fe80::5"), ..Default::default() },
        ],
        ..default_route(RT_TABLE_MAIN, 0, None, 1024)
    };
    assert_eq!(egress_route_v6_default_next_hop(&[multipath], 5), Some(Some("fe80::5".parse().unwrap())));
    // None leaves by the exit.
    assert_eq!(egress_route_v6_default_next_hop(&[default_route(RT_TABLE_MAIN, 3, gw("fe80::3"), 1)], 5), None);
}

#[test]
fn links_without_neighbours() {
    let link = |kind: LinkKind, flags: u32, encap: &str| Link::new(LinkAttrs { name: "x".into(), index: 7, raw_flags: flags, encap_type: encap.into(), ..Default::default() }, kind);
    assert!(egress_route_v6_link_without_neighbours(&link(LinkKind::Tuntap(Default::default()), IFF_UP | IFF_NOARP | IFF_POINTOPOINT, "none")));
    assert!(egress_route_v6_link_without_neighbours(&link(LinkKind::Generic("ppp".into()), IFF_UP | IFF_POINTOPOINT, "ppp")));
    assert!(egress_route_v6_link_without_neighbours(&link(LinkKind::Dummy, IFF_UP | IFF_NOARP, "ether")));
    assert!(egress_route_v6_link_without_neighbours(&link(LinkKind::Generic("wireguard".into()), IFF_UP | IFF_NOARP | IFF_POINTOPOINT, "none")));
    assert!(!egress_route_v6_link_without_neighbours(&link(LinkKind::Veth(Default::default()), IFF_UP, "ether")));
    assert!(!egress_route_v6_link_without_neighbours(&link(LinkKind::Device, IFF_UP, "")));
}

#[test]
fn a_table_always_holds_the_unreachable_default() {
    let table = egress_target_ipv6_table(9) as i32;
    let up = PreparedEgressRouteV6 { out_ifindex: 5, gateway: Some("fe80::1".parse().unwrap()), l2: true, error: String::new() };
    let routes = egress_route_v6_table_routes(9, &up);
    assert_eq!(routes.len(), 2);
    assert_eq!((routes[0].table, routes[0].link_index, routes[0].gw, routes[0].ty, routes[0].priority), (table, 5, gw("fe80::1"), RTN_UNICAST, 1));
    assert_eq!((routes[1].table, routes[1].ty, routes[1].priority), (table, RTN_UNREACHABLE, i32::MAX));
    assert!(routes.iter().all(|route| route.dst.is_some_and(|dst| dst.prefix_len == 0 && dst.ip.is_ipv6())));
    let down = PreparedEgressRouteV6::down("no route".into());
    let routes = egress_route_v6_table_routes(9, &down);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].ty, RTN_UNREACHABLE);
    // What the kernel dumps back counts as the same route; another next
    // hop does not.
    let wanted = egress_route_v6_table_routes(9, &up);
    let dumped = Route { dst: None, protocol: RTPROT_STATIC, ..wanted[0].clone() };
    assert!(same_table_route(&dumped, &wanted[0]));
    let moved = Route { gw: gw("fe80::2"), ..dumped.clone() };
    assert!(!same_table_route(&moved, &wanted[0]));
    let unreachable_dumped = Route { link_index: 1, ..wanted[1].clone() };
    assert!(same_table_route(&unreachable_dumped, &wanted[1]));
    assert!(!same_table_route(&unreachable_dumped, &wanted[0]));
}

#[test]
fn rules_of_the_targets() {
    assert!(egress_route_v6_rules(&BTreeSet::new()).is_empty());
    let rules = egress_route_v6_rules(&BTreeSet::from([2, 64000]));
    assert_eq!(
        rules,
        BTreeSet::from([
            (5200, 0x7665_0000, 0xffff_0000, RT_TABLE_MAIN),
            (5201, 0x7665_0002, u32::MAX, 0x7665_0002),
            (5201, 0x7665_fa00, u32::MAX, 0x7665_fa00),
        ])
    );
    for key in &rules {
        let rule = new_rule(*key);
        assert!(is_egress_route_v6_rule(&rule));
        assert_eq!(rule_key(&rule), *key);
        assert_eq!(rule.suppress_prefixlen, if key.0 == 5200 { 0 } else { -1 });
    }
    // Rules of others: another priority, or a mark outside the range.
    let mut other = new_rule((5201, 0x1234_0002, u32::MAX, 100));
    assert!(!is_egress_route_v6_rule(&other));
    other.mark = 0x7665_0002;
    other.priority = 10000;
    assert!(!is_egress_route_v6_rule(&other));
}

#[test]
fn table_range() {
    assert!(is_egress_route_v6_table(egress_target_ipv6_table(1) as i32));
    assert!(is_egress_route_v6_table(egress_target_ipv6_table(65535) as i32));
    assert!(!is_egress_route_v6_table(EGRESS_TARGET_IPV6_MARK_BASE as i32));
    assert!(!is_egress_route_v6_table(RT_TABLE_MAIN));
    assert!(!is_egress_route_v6_table(0));
}

#[test]
fn status_of_the_ipv6_side() {
    let up = PreparedEgressRouteV6 { out_ifindex: 5, gateway: Some("fe80::1".parse().unwrap()), l2: true, error: String::new() };
    let status = up.status();
    assert_eq!((status.out_ifindex, status.gateway.as_str(), status.status.as_str()), (5, "fe80::1", EGRESS_TARGET_STATUS_RUNNING));
    let down = PreparedEgressRouteV6::down("no IPv6 default route leaves by \"wan2\"".into());
    let status = down.status();
    assert_eq!((status.out_ifindex, status.status.as_str()), (0, EGRESS_TARGET_STATUS_DOWN));
    assert!(down.describe(2, "wan2").contains("IPv6 down"));
    assert!(up.describe(2, "wan2").contains("via fe80::1"));
}
