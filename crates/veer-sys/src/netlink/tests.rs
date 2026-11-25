//! Tests of the netlink layer. The portable ones build requests and parse
//! replies; `parity_script` (Linux, root, run in a fresh network namespace)
//! runs the script of the Go program used to compare the two
//! implementations on the wire (see the module notes in `parity`).

use super::nl::{self, NetlinkRequest, RtAttr};
use super::*;
use crate::goip::IpNet;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The request bytes with the sequence number zeroed.
fn wire(mut req: NetlinkRequest) -> Vec<u8> {
    req.seq = 0;
    req.serialize()
}

fn attrs_of(b: &[u8], header: usize) -> Vec<nl::NetlinkRouteAttr> {
    nl::parse_route_attr(&b[nl::NLMSG_HDRLEN + header..]).unwrap()
}

#[test]
fn dummy_creation_sends_go_zero_value_attributes() {
    // Go `netlink.LinkAttrs{Name: ...}` has TxQLen 0, which goes out.
    let link = Link::new(LinkAttrs { name: "d0".into(), ..Default::default() }, LinkKind::Dummy);
    let b = wire(link::link_modify_request(&link, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK).unwrap());
    assert_eq!(nl::native_u16(&b[4..]), nl::RTM_NEWLINK);
    assert_eq!(nl::native_u16(&b[6..]), nl::NLM_F_REQUEST | nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK);
    let attrs = attrs_of(&b, nl::SIZEOF_IFINFOMSG);
    let types: Vec<u16> = attrs.iter().map(|a| a.ty).collect();
    assert_eq!(types, vec![link::IFLA_IFNAME, link::IFLA_TXQLEN, link::IFLA_LINKINFO]);
    assert_eq!(attrs[0].value, b"d0\0");
    assert_eq!(nl::native_u32(&attrs[1].value), 0);
    let info = nl::parse_route_attr(&attrs[2].value).unwrap();
    assert_eq!(info[0].value, b"dummy");
    // NewLinkAttrs() leaves the queue length out.
    let link = Link::new(LinkAttrs { name: "d0".into(), ..LinkAttrs::new() }, LinkKind::Dummy);
    let b = wire(link::link_modify_request(&link, 0).unwrap());
    assert!(attrs_of(&b, nl::SIZEOF_IFINFOMSG).iter().all(|a| a.ty != link::IFLA_TXQLEN));
}

#[test]
fn veth_peer_is_nested_with_its_own_ifinfomsg() {
    let link = Link::new(
        LinkAttrs { name: "v0".into(), mtu: 1450, ..Default::default() },
        LinkKind::Veth(Veth { peer_name: "v1".into(), peer_hardware_addr: Some(vec![2, 0, 0, 0, 0, 1]), ..Default::default() }),
    );
    let b = wire(link::link_modify_request(&link, 0).unwrap());
    let attrs = attrs_of(&b, nl::SIZEOF_IFINFOMSG);
    let info = nl::parse_route_attr(&attrs.last().unwrap().value).unwrap();
    assert_eq!(info[0].value, b"veth");
    let data = nl::parse_route_attr(&info[1].value).unwrap();
    assert_eq!(data[0].ty, link::VETH_INFO_PEER);
    let peer = &data[0].value;
    let peer_attrs = nl::parse_route_attr(&peer[nl::SIZEOF_IFINFOMSG..]).unwrap();
    let types: Vec<u16> = peer_attrs.iter().map(|a| a.ty).collect();
    assert_eq!(types, vec![link::IFLA_IFNAME, link::IFLA_TXQLEN, link::IFLA_MTU, link::IFLA_ADDRESS]);
}

#[test]
fn genl_requests_carry_a_zero_reserved_field() {
    let b = wire(genl::genl_family_get_request("netdev"));
    assert_eq!(&b[16..20], &[genl::GENL_CTRL_CMD_GETFAMILY, genl::GENL_CTRL_VERSION, 0, 0]);
    let b = wire(genl::genl_request(20, nl::NLM_F_DUMP, 1, 1));
    assert_eq!(b.len(), 20);
    assert_eq!(&b[16..], &[1, 1, 0, 0]);
}

#[test]
fn route_requests_follow_the_library() {
    let route = Route {
        dst: Some(IpNet::new(ip("203.0.113.0"), 24)),
        gw: Some(ip("192.0.2.254")),
        link_index: 3,
        priority: 10,
        table: 1042,
        protocol: route::RTPROT_STATIC,
        mtu: 1400,
        mtu_lock: true,
        ..Default::default()
    };
    let b = wire(route::route_request(&route, nl::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE | nl::NLM_F_ACK).unwrap());
    let msg = nl::RtMsg::deserialize(&b[16..]);
    assert_eq!((msg.family, msg.dst_len, msg.table, msg.protocol, msg.ty, msg.scope), (2, 24, 0, 4, 1, 0));
    let attrs = attrs_of(&b, nl::SIZEOF_RTMSG);
    let types: Vec<u16> = attrs.iter().map(|a| a.ty).collect();
    assert_eq!(types, vec![route::RTA_DST, route::RTA_GATEWAY, route::RTA_TABLE, route::RTA_PRIORITY, route::RTA_METRICS, route::RTA_OIF]);
    // A route without any address is refused, as in Go.
    assert_eq!(
        route::route_request(&Route { link_index: 3, ..Default::default() }, nl::RTM_NEWROUTE, 0).unwrap_err().to_string(),
        "either Dst.IP, Src.IP or Gw must be set"
    );
    // A dump without a family and filter goes out with family 255, as Go's.
    let b = wire(route::route_list_request(FAMILY_ALL, Some(&Route::default())).unwrap());
    assert_eq!(b[16], 255);
    assert_eq!(b.len(), 16 + 12);
}

#[test]
fn rule_requests_follow_the_library() {
    let mut rule = Rule::new();
    rule.family = FAMILY_V4;
    rule.priority = 100;
    rule.table = 198;
    rule.mark = 1;
    rule.mask = Some(1);
    let b = wire(rule::rule_request(&rule, nl::RTM_NEWRULE, nl::NLM_F_CREATE | nl::NLM_F_EXCL | nl::NLM_F_ACK).unwrap());
    let msg = nl::RtMsg::deserialize(&b[16..]);
    assert_eq!((msg.family, msg.table, msg.ty, msg.protocol), (2, 198, 1, 3));
    let types: Vec<u16> = attrs_of(&b, nl::SIZEOF_RTMSG).iter().map(|a| a.ty).collect();
    assert_eq!(types, vec![rule::FRA_PRIORITY, rule::FRA_FWMARK, rule::FRA_FWMASK]);
}

#[test]
fn addresses_parse_like_the_library() {
    // An IPv4 address with a peer: IFA_LOCAL is the address, IFA_ADDRESS
    // the peer.
    let mut m = nl::IfAddrmsg { family: 2, prefixlen: 32, flags: 0, scope: 0, index: 4 }.serialize();
    m.extend(RtAttr::new(addr::IFA_ADDRESS, vec![198, 51, 100, 2]).serialize());
    m.extend(RtAttr::new(addr::IFA_LOCAL, vec![198, 51, 100, 1]).serialize());
    m.extend(RtAttr::new(addr::IFA_LABEL, b"eth0:1\0".to_vec()).serialize());
    let (a, family) = addr::parse_addr_message(&m).unwrap();
    assert_eq!(family, 2);
    assert_eq!(a.ipnet.unwrap().to_string(), "198.51.100.1/32");
    assert_eq!(a.peer.unwrap().to_string(), "198.51.100.2/32");
    assert_eq!(a.label, "eth0:1");
    assert_eq!(a.link_index, 4);
    // Without a peer the two are equal and the prefix is IFA_ADDRESS's.
    let mut m = nl::IfAddrmsg { family: 2, prefixlen: 24, flags: 0, scope: 0, index: 4 }.serialize();
    m.extend(RtAttr::new(addr::IFA_ADDRESS, vec![192, 0, 2, 1]).serialize());
    m.extend(RtAttr::new(addr::IFA_LOCAL, vec![192, 0, 2, 1]).serialize());
    let (a, _) = addr::parse_addr_message(&m).unwrap();
    assert_eq!(a.ipnet.unwrap().to_string(), "192.0.2.1/24");
    assert!(a.peer.is_none());
    // The broadcast Go computes for an IPv4 address goes out and stays set.
    let mut a = parse_addr("192.0.2.1/24").unwrap();
    let b = wire(addr::addr_request(nl::RTM_NEWADDR, 0, 4, &mut a).unwrap());
    assert_eq!(a.broadcast, Some(ip("192.0.2.255")));
    let types: Vec<u16> = attrs_of(&b, nl::SIZEOF_IFADDRMSG).iter().map(|a| a.ty).collect();
    assert_eq!(types, vec![addr::IFA_LOCAL, addr::IFA_ADDRESS, addr::IFA_BROADCAST]);
}

#[test]
fn link_types_follow_the_library() {
    let gre = |local: Option<IpAddr>| Link::new(LinkAttrs::new(), LinkKind::Gretun { local }).link_type();
    assert_eq!(gre(Some(ip("10.0.0.1"))), "gre");
    // No local address reads as IPv6, as in Go (nil.To4() == nil).
    assert_eq!(gre(None), "ip6gre");
    assert_eq!(Link::new(LinkAttrs::new(), LinkKind::Tuntap(Tuntap::default())).link_type(), "tuntap");
    assert_eq!(link::encap_type(1), "ether");
    assert_eq!(link::encap_type(0x316), "fcfb3");
    assert_eq!(link::encap_type(0x9999), "unknown39321");
    assert_eq!(link::vlan_protocol_string(0x88a8), "802.1ad");
    assert_eq!(LinkOperState(6).to_string(), "up");
}

#[test]
fn errors_are_typed_through_the_chain() {
    let err = anyhow::Error::new(Errno(17)).context("add link");
    assert!(errno_is(&err, 17));
    assert_eq!(format!("{err:#}"), "add link: file exists");
    let err = anyhow::Error::new(DumpInterrupted);
    assert!(is_dump_interrupted(&err) && errno_is(&err, 4));
    assert!(is_link_not_found(&anyhow::Error::new(LinkNotFoundError("Link not found".into()))));
}

#[cfg(target_os = "linux")]
mod parity {
    //! The script of the Go program nlparity (vishvananda/netlink v1.3.1):
    //! the same operations in the same order, printed the same way. Run
    //! both in fresh network namespaces with an nlmon device capturing, then
    //! compare the requests (sequence numbers and port ids aside) and the
    //! printed lines.

    use std::collections::BTreeMap;

    use serde_json::{json, Value};

    use super::super::*;
    use super::ip;
    use crate::goip::{self, IpNet};

    fn out(op: &str, v: Value) {
        println!("{op} {}", serde_json::to_string(&v).unwrap());
    }

    fn check(op: &str, res: anyhow::Result<()>) {
        match res {
            Ok(()) => out(op, json!("ok")),
            Err(err) => out(op, json!({ "error": format!("{err:#}") })),
        }
    }

    fn ipnet(n: Option<&IpNet>) -> String {
        n.map(|n| n.to_string()).unwrap_or_default()
    }

    fn ipstr(ip: Option<&IpAddr>) -> String {
        ip.map(goip::ip_string).unwrap_or_default()
    }

    fn hw(s: &str) -> Vec<u8> {
        s.split(':').map(|p| u8::from_str_radix(p, 16).unwrap()).collect()
    }

    fn hwstr(h: &Option<Vec<u8>>) -> String {
        h.as_deref().map(goip::hardware_addr_string).unwrap_or_default()
    }

    fn cidr(s: &str) -> IpNet {
        goip::parse_cidr(s).unwrap().1
    }

    fn link_view(l: &Link) -> Value {
        let a = &l.attrs;
        let mut v: BTreeMap<&str, Value> = BTreeMap::new();
        v.insert("name", json!(a.name));
        v.insert("index", json!(a.index));
        v.insert("type", json!(l.link_type()));
        v.insert("mtu", json!(a.mtu));
        v.insert("flags", json!(a.flags));
        v.insert("raw_flags", json!(a.raw_flags));
        v.insert("master", json!(a.master_index));
        v.insert("parent", json!(a.parent_index));
        v.insert("hw", json!(hwstr(&a.hardware_addr)));
        v.insert("oper", json!(a.oper_state.to_string()));
        v.insert("txqlen", json!(a.tx_q_len));
        v.insert("alias", json!(a.alias));
        v.insert("encap", json!(a.encap_type));
        v.insert("promisc", json!(a.promisc));
        v.insert("netnsid", json!(a.net_ns_id));
        v.insert("gso_size", json!(a.gso_max_size));
        v.insert("gso_segs", json!(a.gso_max_segs));
        v.insert("stats", json!(a.statistics.is_some()));
        v.insert("xdp", json!(a.xdp.is_some_and(|x| x.attached)));
        match &l.kind {
            LinkKind::Bridge(b) => {
                if let Some(f) = b.vlan_filtering {
                    v.insert("vlan_filtering", json!(f));
                }
            }
            LinkKind::Vlan(vl) => {
                v.insert("vlan_id", json!(vl.vlan_id));
                v.insert("vlan_proto", json!(link::vlan_protocol_string(vl.vlan_protocol)));
            }
            LinkKind::Macvlan(m) => {
                v.insert("macvlan_mode", json!(m.mode as i32));
            }
            LinkKind::Vrf { table } => {
                v.insert("vrf_table", json!(table));
            }
            _ => {}
        }
        json!(v)
    }

    fn addr_view(a: &Addr) -> Value {
        json!({"ipnet": ipnet(a.ipnet.as_ref()), "peer": ipnet(a.peer.as_ref()), "label": a.label, "flags": a.flags, "scope": a.scope,
            "broadcast": ipstr(a.broadcast.as_ref()), "link": a.link_index})
    }

    fn route_view(r: &Route) -> Value {
        let mp: Option<Vec<Value>> = if r.multi_path.is_empty() {
            None
        } else {
            Some(r.multi_path.iter().map(|nh| json!({"link": nh.link_index, "hops": nh.hops, "gw": ipstr(nh.gw.as_ref()), "flags": nh.flags})).collect())
        };
        json!({"dst": ipnet(r.dst.as_ref()), "gw": ipstr(r.gw.as_ref()), "src": ipstr(r.src.as_ref()), "link": r.link_index, "table": r.table,
            "type": r.ty, "protocol": r.protocol, "scope": r.scope, "priority": r.priority, "family": r.family, "tos": r.tos,
            "flags": r.flags, "mtu": r.mtu, "mtu_lock": r.mtu_lock, "congctl": r.congctl, "hoplimit": r.hoplimit, "advmss": r.adv_mss, "mp": mp})
    }

    fn rule_view(r: &Rule) -> Value {
        let mask: i64 = r.mask.map(|m| m as i64).unwrap_or(-1);
        json!({"priority": r.priority, "family": r.family, "table": r.table, "mark": r.mark, "mask": mask,
            "src": ipnet(r.src.as_ref()), "dst": ipnet(r.dst.as_ref()), "iif": r.iif_name, "oif": r.oif_name, "invert": r.invert, "goto": r.goto,
            "flow": r.flow, "sp": r.suppress_prefixlen, "sg": r.suppress_ifgroup, "protocol": r.protocol, "type": r.ty, "tos": r.tos})
    }

    fn neigh_view(n: &Neigh) -> Value {
        json!({"link": n.link_index, "family": n.family, "state": n.state, "type": n.ty, "flags": n.flags,
            "ip": ipstr(n.ip.as_ref()), "hw": hwstr(&n.hardware_addr), "vlan": n.vlan, "master": n.master_index})
    }

    #[test]
    #[ignore = "needs root in a fresh network namespace (unshare -n); compared against the Go program"]
    fn parity_script() {
        // It changes links, addresses, routes and rules of the namespace it
        // runs in: only parity.sh, inside `unshare -n`, may run it. A plain
        // `--include-ignored` run on the box once left its links and rules
        // in the host namespace.
        if std::env::var_os("VEER_NL_PARITY_NETNS").is_none() {
            eprintln!("parity_script skipped: set VEER_NL_PARITY_NETNS=1 inside a fresh network namespace (parity.sh does)");
            return;
        }
        let lo = link_by_name("lo").expect("lo");
        check("set-up-lo", link_set_up(&lo));

        let mut dummy = Link::new(LinkAttrs { name: "nlp-dummy".into(), ..Default::default() }, LinkKind::Dummy);
        check("add-dummy", link_add(&mut dummy));
        let mut br = Link::new(LinkAttrs { name: "nlp-br".into(), mtu: 1400, ..LinkAttrs::new() }, LinkKind::Bridge(Bridge::default()));
        check("add-bridge", link_add(&mut br));
        check("bridge-vlan-filtering", bridge_set_vlan_filtering(&mut br, true));
        let mut veth = Link::new(
            LinkAttrs { name: "nlp-v0".into(), mtu: 1450, ..Default::default() },
            LinkKind::Veth(Veth { peer_name: "nlp-v1".into(), peer_hardware_addr: Some(hw("02:00:00:00:00:01")), ..Default::default() }),
        );
        check("add-veth", link_add(&mut veth));
        let mut mv = Link::new(
            LinkAttrs { name: "nlp-mv".into(), parent_index: dummy.attrs.index, ..LinkAttrs::new() },
            LinkKind::Macvlan(Macvlan { mode: MacvlanMode::Bridge, ..Default::default() }),
        );
        check("add-macvlan", link_add(&mut mv));
        let mut vl = Link::new(
            LinkAttrs { name: "nlp-vl".into(), parent_index: dummy.attrs.index, ..LinkAttrs::new() },
            LinkKind::Vlan(Vlan { vlan_id: 42, vlan_protocol: link::VLAN_PROTOCOL_8021AD, ..Default::default() }),
        );
        check("add-vlan", link_add(&mut vl));
        let mut vrf = Link::new(LinkAttrs { name: "nlp-vrf".into(), ..LinkAttrs::new() }, LinkKind::Vrf { table: 1042 });
        check("add-vrf", link_add(&mut vrf));
        let mut gen = Link::new(LinkAttrs { name: "nlp-gen".into(), ..Default::default() }, LinkKind::Generic("dummy".into()));
        check("add-generic", link_add(&mut gen));

        check("set-mtu", link_set_mtu(&dummy, 1300));
        check("set-up-dummy", link_set_up(&dummy));
        check("set-up-br", link_set_up(&br));
        let v1 = link_by_name("nlp-v1");
        check("by-name-v1", v1.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        check("set-up-v0", link_set_up(&veth));
        check("set-up-v1", link_set_up(&v1.unwrap()));
        check("set-master", link_set_master(&veth, Some(&br)));
        check("set-hw", link_set_hardware_addr(&dummy, &hw("02:00:00:00:00:aa")));
        check("arp-off", link_set_arp_off(&dummy));
        check("arp-on", link_set_arp_on(&dummy));
        check("promisc-on", set_promisc_on(&dummy));
        check("promisc-off", set_promisc_off(&dummy));
        check("gso-size", link_set_gso_max_size(&dummy, 32768));
        check("gso-segs", link_set_gso_max_segs(&dummy, 100));
        check("set-down-gen", link_set_down(&gen));
        check("xdp-detach", link_set_xdp_fd_with_flags(&dummy, -1, 2));

        let mut a1 = parse_addr("192.0.2.1/24").unwrap();
        a1.label = "nlp-dummy:a".into();
        check("addr-add-v4", addr_add(Some(&dummy), &mut a1));
        let mut a2 = parse_addr("198.51.100.1/32").unwrap();
        a2.peer = Some(cidr("198.51.100.2/32"));
        check("addr-replace-peer", addr_replace(Some(&dummy), &mut a2));
        let mut a3 = parse_addr("2001:db8::1/64").unwrap();
        a3.flags = addr::IFA_F_NODAD;
        check("addr-add-v6", addr_add(Some(&dummy), &mut a3));
        let mut a4 = parse_addr("2001:db8:1::1/64").unwrap();
        a4.flags = addr::IFA_F_NODAD | addr::IFA_F_NOPREFIXROUTE;
        check("addr-replace-noprefixroute", addr_replace(Some(&dummy), &mut a4));
        let addrs = addr_list(Some(&dummy), FAMILY_ALL);
        check("addr-list", addrs.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for a in addrs.unwrap_or_default() {
            out("addr", addr_view(&a));
        }

        let di = dummy.attrs.index;
        check(
            "route-replace",
            route_replace(&Route { link_index: di, dst: Some(cidr("203.0.113.0/24")), gw: Some(ip("192.0.2.254")), priority: 10, protocol: route::RTPROT_STATIC, ..Default::default() }),
        );
        check(
            "route-add-v6-metrics",
            route_add(&Route {
                link_index: di,
                dst: Some(cidr("2001:db8:5::/48")),
                mtu: 1280,
                mtu_lock: true,
                congctl: "reno".into(),
                adv_mss: 1200,
                hoplimit: 32,
                ..Default::default()
            }),
        );
        check(
            "route-multipath",
            route_replace(&Route {
                dst: Some(cidr("198.18.0.0/15")),
                table: 1042,
                multi_path: vec![
                    NexthopInfo { link_index: di, gw: Some(ip("192.0.2.10")), hops: 1, ..Default::default() },
                    NexthopInfo { link_index: di, gw: Some(ip("192.0.2.11")), flags: route::FLAG_ONLINK, ..Default::default() },
                ],
                ..Default::default()
            }),
        );
        check(
            "route-unreachable",
            route_replace(&Route {
                dst: Some(cidr("10.99.0.0/16")),
                link_index: lo.attrs.index,
                ty: route::RTN_UNREACHABLE,
                priority: 2147483647,
                protocol: route::RTPROT_STATIC,
                ..Default::default()
            }),
        );
        let routes = route_list_filtered(FAMILY_V4, Some(&Route { table: 1042, ..Default::default() }), route::RT_FILTER_TABLE);
        check("route-list-table", routes.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for r in routes.unwrap_or_default() {
            out("route", route_view(&r));
        }
        let routes = route_list(None, FAMILY_V6);
        check("route-list-v6", routes.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for r in routes.unwrap_or_default() {
            out("route6", route_view(&r));
        }
        let routes = route_list_filtered(FAMILY_ALL, Some(&Route::default()), 0);
        check("route-list-all", routes.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        out("route-all-count", json!(routes.map(|r| r.len()).unwrap_or(0)));
        let routes = route_get(&ip("203.0.113.9"));
        check("route-get", routes.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for r in routes.unwrap_or_default() {
            out("route-got", route_view(&r));
        }
        let opts = RouteGetOptions { mark: 7, src_addr: Some(ip("192.0.2.1")), ..Default::default() };
        check("route-get-options", route_get_with_options(&ip("203.0.113.9"), Some(&opts)).map(|_| ()));
        check("route-del", route_del(&Route { link_index: di, dst: Some(cidr("203.0.113.0/24")), ..Default::default() }));
        check("route-del-missing", route_del(&Route { link_index: di, dst: Some(cidr("203.0.113.0/24")), ..Default::default() }));

        let mut r1 = Rule::new();
        r1.family = FAMILY_V4;
        r1.priority = 100;
        r1.table = 198;
        r1.mark = 1;
        r1.mask = Some(1);
        check("rule-add-mark", rule_add(&r1));
        let mut r2 = Rule::new();
        r2.priority = 101;
        r2.table = 1042;
        r2.iif_name = "nlp-dummy".into();
        r2.src = Some(cidr("192.0.2.0/24"));
        r2.invert = true;
        check("rule-add-iif", rule_add(&r2));
        check("rule-add-dup", rule_add(&r1));
        let rules = rule_list(FAMILY_V4);
        check("rule-list", rules.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for r in rules.unwrap_or_default() {
            out("rule", rule_view(&r));
        }
        check("rule-del", rule_del(&r1));

        check(
            "neigh-set",
            neigh_set(&Neigh {
                link_index: di,
                family: FAMILY_V4,
                ip: Some(ip("192.0.2.77")),
                hardware_addr: Some(hw("02:00:00:00:00:77")),
                state: neigh::NUD_PERMANENT,
                ty: route::RTN_UNICAST,
                ..Default::default()
            }),
        );
        check(
            "neigh-proxy",
            neigh_set(&Neigh { link_index: di, family: AF_INET6, ip: Some(ip("2001:db8::77")), state: neigh::NUD_PERMANENT, flags: neigh::NTF_PROXY, ..Default::default() }),
        );
        check(
            "fdb-add",
            neigh_set(&Neigh {
                link_index: veth.attrs.index,
                family: AF_BRIDGE,
                hardware_addr: Some(hw("02:00:00:00:00:99")),
                state: neigh::NUD_PERMANENT,
                flags: neigh::NTF_MASTER,
                vlan: 1,
                ..Default::default()
            }),
        );
        let neighs = neigh_list(di, FAMILY_V4);
        check("neigh-list", neighs.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for n in neighs.unwrap_or_default() {
            out("neigh", neigh_view(&n));
        }
        let neighs = neigh_proxy_list(0, AF_INET6);
        check("neigh-proxy-list", neighs.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for n in neighs.unwrap_or_default() {
            out("proxy", neigh_view(&n));
        }
        let neighs = neigh_list_execute(Ndmsg { family: AF_BRIDGE as u8, index: veth.attrs.index as u32, ..Default::default() });
        check("fdb-list", neighs.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        let mut neighs = neighs.unwrap_or_default();
        neighs.sort_by_key(|n| hwstr(&n.hardware_addr));
        for n in neighs {
            out("fdb", neigh_view(&n));
        }
        check("neigh-del", neigh_del(&Neigh { link_index: di, family: FAMILY_V4, ip: Some(ip("192.0.2.77")), ..Default::default() }));
        check("addr-del", addr_del(Some(&dummy), &mut a1));

        let links = link_list();
        check("link-list", links.as_ref().map(|_| ()).map_err(|e| anyhow::anyhow!("{e:#}")));
        for l in links.unwrap_or_default() {
            out("link", link_view(&l));
        }
        match link_by_index(di) {
            Ok(l) => {
                check("by-index", Ok(()));
                out("link-by-index", link_view(&l));
            }
            Err(err) => check("by-index", Err(err)),
        }
        check("by-name-missing", link_by_name("nlp-missing").map(|_| ()));
        check("by-index-missing", link_by_index(9999).map(|_| ()));
        match genl_family_get("nlctrl") {
            Ok(ctrl) => {
                check("genl-nlctrl", Ok(()));
                out("genl", json!({"id": ctrl.id, "name": ctrl.name, "version": ctrl.version, "groups": ctrl.groups.len()}));
            }
            Err(err) => check("genl-nlctrl", Err(err)),
        }
        check("genl-missing", genl_family_get("nlp-nosuchfamily").map(|_| ()));
        check("link-del", link_del(&gen));
        let mut dup = Link::new(LinkAttrs { name: "nlp-dummy".into(), ..Default::default() }, LinkKind::Dummy);
        check("link-add-dup", link_add(&mut dup));
    }
}

#[cfg(target_os = "linux")]
mod kernel {
    //! The operations against a kernel that the parity script does not
    //! cover: subscriptions, raw group sockets, tuntap, veth peers and
    //! handles in other namespaces. Each test runs in a namespace of its own
    //! on a thread of its own.

    use std::time::{Duration, Instant};

    use tokio::sync::mpsc;

    use super::super::subscribe::{self, SubscribeOptions};
    use super::super::*;
    use super::ip;
    use crate::goip;

    fn in_new_netns(f: impl FnOnce() + Send + 'static) {
        std::thread::spawn(move || {
            netns::new().expect("new network namespace");
            f();
        })
        .join()
        .unwrap();
    }

    fn recv_until<T>(rx: &mut mpsc::Receiver<T>, what: &str, mut want: impl FnMut(&T) -> bool) -> T {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(v) if want(&v) => return v,
                Ok(_) => continue,
                Err(mpsc::error::TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(10)),
                Err(mpsc::error::TryRecvError::Disconnected) => panic!("{what}: subscription ended"),
            }
        }
        panic!("{what}: no update within 5 s");
    }

    fn dummy(name: &str) -> Link {
        let mut l = Link::new(LinkAttrs { name: name.into(), ..Default::default() }, LinkKind::Dummy);
        link_add(&mut l).unwrap();
        link_set_up(&l).unwrap();
        l
    }

    #[test]
    #[ignore = "needs root for a network namespace (run on the test box)"]
    fn subscriptions_see_changes_and_end_when_closed() {
        in_new_netns(|| {
            let (link_tx, mut link_rx) = mpsc::channel(16);
            let (addr_tx, mut addr_rx) = mpsc::channel(16);
            let (neigh_tx, mut neigh_rx) = mpsc::channel(32);
            let (route_tx, mut route_rx) = mpsc::channel(32);
            let opts = || SubscribeOptions { receive_buffer_size: 4 << 20, receive_buffer_force_size: true, ..Default::default() };
            let link_sub = subscribe::link_subscribe_with_options(link_tx, opts()).unwrap();
            let _addr_sub = subscribe::addr_subscribe_with_options(addr_tx, opts()).unwrap();
            let _neigh_sub = subscribe::neigh_subscribe_with_options(neigh_tx, opts()).unwrap();
            let _route_sub = subscribe::route_subscribe_with_options(route_tx, opts()).unwrap();

            let d = dummy("sub0");
            let update = recv_until(&mut link_rx, "link", |u| u.link.attrs.name == "sub0");
            assert_eq!(update.header.ty, nl::RTM_NEWLINK);
            assert_eq!(update.ifinfomsg.index, d.attrs.index);

            let mut a = parse_addr("192.0.2.1/24").unwrap();
            addr_add(Some(&d), &mut a).unwrap();
            let update = recv_until(&mut addr_rx, "addr", |u| u.link_index == d.attrs.index && u.link_address.ip == ip("192.0.2.1"));
            assert!(update.new_addr);
            assert_eq!(update.link_address.to_string(), "192.0.2.1/24");

            neigh_set(&Neigh {
                link_index: d.attrs.index,
                family: FAMILY_V4,
                ip: Some(ip("192.0.2.9")),
                hardware_addr: Some(vec![2, 0, 0, 0, 0, 9]),
                state: neigh::NUD_PERMANENT,
                ..Default::default()
            })
            .unwrap();
            let update = recv_until(&mut neigh_rx, "neigh", |u| u.neigh.ip == Some(ip("192.0.2.9")));
            assert_eq!(update.ty, nl::RTM_NEWNEIGH);

            route_add(&Route { link_index: d.attrs.index, dst: Some(goip::parse_cidr("10.7.0.0/16").unwrap().1), ..Default::default() }).unwrap();
            let update = recv_until(&mut route_rx, "route", |u| u.route.dst.is_some_and(|n| n.to_string() == "10.7.0.0/16"));
            assert_eq!(update.nl_flags & nl::NLM_F_CREATE, nl::NLM_F_CREATE);

            // Closing is the done channel: the channel closes.
            link_sub.close();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match link_rx.try_recv() {
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                    _ if Instant::now() > deadline => panic!("link channel still open after close"),
                    _ => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
    }

    #[test]
    #[ignore = "needs root for a network namespace (run on the test box)"]
    fn rule_group_socket_sees_rule_changes() {
        in_new_netns(|| {
            let sock = subscribe::open_netlink_groups(nl::NETLINK_ROUTE, &[nl::RTNLGRP_IPV4_RULE, nl::RTNLGRP_IPV6_RULE], 1 << 20).unwrap();
            let mut rule = Rule::new();
            rule.family = FAMILY_V4;
            rule.priority = 1234;
            rule.table = 77;
            rule_add(&rule).unwrap();
            let mut buf = vec![0u8; 64 << 10];
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        let msgs = subscribe::parse_netlink_messages(&buf[..n]).unwrap();
                        if msgs.iter().any(|m| m.header.ty == nl::RTM_NEWRULE && rule::deserialize_rule(&m.data).is_ok_and(|r| r.priority == 1234)) {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no rule event within 5 s");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => panic!("recv: {err}"),
                }
            }
        });
    }

    #[test]
    #[ignore = "needs root for a network namespace and /dev/net/tun (run on the test box)"]
    fn tuntap_veth_and_handles_in_other_namespaces() {
        in_new_netns(|| {
            let mut tun = Link::new(
                LinkAttrs { name: "tun-t0".into(), ..LinkAttrs::new() },
                LinkKind::Tuntap(Tuntap { mode: link::TUNTAP_MODE_TAP, flags: link::TUNTAP_NO_PI | link::TUNTAP_VNET_HDR, ..Default::default() }),
            );
            link_add(&mut tun).unwrap();
            assert!(tun.attrs.index > 0);
            let got = link_by_name("tun-t0").unwrap();
            assert_eq!(got.link_type(), "tuntap");
            match &got.kind {
                LinkKind::Tuntap(t) => {
                    assert_eq!(t.mode, link::TUNTAP_MODE_TAP);
                    assert_ne!(t.flags & link::TUNTAP_VNET_HDR, 0);
                    assert!(!t.non_persist);
                }
                other => panic!("kind {other:?}"),
            }

            let mut veth = Link::new(LinkAttrs { name: "vp0".into(), ..Default::default() }, LinkKind::Veth(Veth { peer_name: "vp1".into(), ..Default::default() }));
            link_add(&mut veth).unwrap();
            let peer = link_by_name("vp1").unwrap();
            assert_eq!(veth_peer_index(&veth).unwrap(), peer.attrs.index);
            assert_eq!(peer.attrs.parent_index, veth.attrs.index);

            // A handle opened in another namespace sees its links only.
            let (ns, inner_index) = std::thread::spawn(|| {
                let ns = netns::new().unwrap();
                let l = dummy("inner0");
                (ns, l.attrs.index)
            })
            .join()
            .unwrap();
            let handle = Handle::new_at(&ns).unwrap();
            let names: Vec<String> = handle.link_list().unwrap().into_iter().map(|l| l.attrs.name).collect();
            assert!(names.contains(&"inner0".to_string()) && !names.contains(&"vp0".to_string()), "{names:?}");
            assert_eq!(handle.link_by_name("inner0").unwrap().attrs.index, inner_index);
            assert!(is_link_not_found(&link_by_name("inner0").unwrap_err()));
            let here = netns::get().unwrap();
            assert!(!here.equal(&ns));
            assert!(here.unique_id().starts_with("NS("));
        });
    }
}
