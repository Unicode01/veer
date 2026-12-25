//! Differential tests against the Go netservice package: every frame,
//! option and parse result in tests/fixtures/*.json was produced by the Go
//! code at riir-go-baseline for the same input (generator:
//! tests/gocompat/netservice_fixture_test.go.txt), and the Rust code must
//! give the same bytes.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use veer_sys::goip;

use crate::dhcpv4::*;
use crate::dhcpv4_helpers::*;
use crate::dhcpv6::*;
use crate::packet::*;
use crate::router_advertisement::*;
use crate::types::*;

/// A fixture, compiled in so the test binary runs anywhere (the Linux tests
/// are cross-built and run on the test box).
pub(crate) fn load(name: &str) -> Value {
    let text = match name {
        "goip.json" => include_str!("../../tests/fixtures/goip.json"),
        "dhcpv4.json" => include_str!("../../tests/fixtures/dhcpv4.json"),
        "dhcpv6.json" => include_str!("../../tests/fixtures/dhcpv6.json"),
        "ra.json" => include_str!("../../tests/fixtures/ra.json"),
        other => panic!("no fixture {other}"),
    };
    serde_json::from_str(text).unwrap_or_else(|err| panic!("{name}: {err}"))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    if let Some(n) = text.strip_prefix("zeros:") {
        return vec![0; n.parse().unwrap()];
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn s(v: &Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn opt_s(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|items| items.iter().map(s).collect()).unwrap_or_default()
}

fn int(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

/// A Go `net.IP` from fixture hex: null is nil.
fn ip(v: &Value) -> Option<IpAddr> {
    v.as_str().and_then(|text| goip::ip_from_bytes(&unhex(text)))
}

/// The expected output of a fixture: the hex out or the error text.
fn expect(case: &Value, out: &str, err: &str) -> Result<String, String> {
    match opt_s(&case[err]) {
        Some(err) => Err(err),
        None => Ok(s(&case[out])),
    }
}

fn got<T>(result: anyhow::Result<T>, f: impl FnOnce(T) -> String) -> Result<String, String> {
    result.map(f).map_err(|err| format!("{err:#}"))
}

/// Long outputs are stored as `len:N`.
fn shorten(out: Result<String, String>) -> Result<String, String> {
    out.map(|hex| if hex.len() > 4000 { format!("len:{}", hex.len() / 2) } else { hex })
}

// ---------------------------------------------------------------- go net

#[test]
fn go_ip_parsing_matches_the_fixture() {
    let fx = load("goip.json");
    for case in fx["parse_ip"].as_array().unwrap() {
        let input = s(&case["in"]);
        let parsed = goip::parse_ip(&input);
        assert_eq!(parsed.as_ref().map(|ip| hex(&goip::to16(ip))), opt_s(&case["ip"]), "parse_ip({input:?})");
        assert_eq!(goip::ip_opt_string(parsed.as_ref()), s(&case["string"]), "String({input:?})");
        assert_eq!(canonical_ip_literal(parse_ip_literal(&input).as_ref()), s(&case["canonical"]), "canonical({input:?})");
    }
    for case in fx["parse_cidr"].as_array().unwrap() {
        let input = s(&case["in"]);
        let parsed = goip::parse_cidr(&input);
        assert_eq!(parsed.is_err(), !case["err"].is_null(), "ParseCIDR({input:?})");
        if let Ok((addr, net)) = parsed {
            assert_eq!(hex(&goip::to16(&addr)), s(&case["ip"]), "ParseCIDR({input:?}) ip");
            assert_eq!(hex(&goip::ip_bytes(&net.ip)), s(&case["net_ip"]), "ParseCIDR({input:?}) net ip");
            assert_eq!(hex(&net.mask()), s(&case["mask"]), "ParseCIDR({input:?}) mask");
            let (ones, bits) = net.size();
            assert_eq!((i64::from(ones), i64::from(bits)), (int(&case["ones"]), int(&case["bits"])), "{input:?} size");
            assert_eq!(net.to_string(), s(&case["net_string"]), "{input:?} IPNet.String");
        }
        assert_eq!(canonical_ipv6_ra_prefix(&input), opt_s(&case["ra_canonical"]), "canonicalIPv6RAPrefix({input:?})");
        assert_eq!(parse_managed_network_ipv4_mask(&input).map(|m| hex(&m)), opt_s(&case["v4_mask"]), "mask({input:?})");
    }
    for case in fx["mac_string"].as_array().unwrap() {
        assert_eq!(goip::hardware_addr_string(&unhex(&s(&case["ip"]))), s(&case["string"]));
    }
    for case in fx["errno_amd64"].as_array().unwrap() {
        let errno = int(&case["errno"]) as i32;
        assert_eq!(veer_sys::errno::errno_text(errno), s(&case["text"]), "errno {errno}");
    }
}

// ---------------------------------------------------------------- dhcpv4

fn v4_config(v: &Value) -> DHCPv4Config {
    DHCPv4Config {
        bridge: s(&v["bridge"]),
        uplink_interface: s(&v["uplink_interface"]),
        server_cidr: s(&v["server_cidr"]),
        server_ip: s(&v["server_ip"]),
        gateway: s(&v["gateway"]),
        pool_start: s(&v["pool_start"]),
        pool_end: s(&v["pool_end"]),
        dns_servers: strings(&v["dns_servers"]),
        reservations: v["reservations"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|r| DHCPv4Reservation { mac_address: s(&r[0]), ipv4_address: s(&r[1]), remark: s(&r[2]) })
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn v4_msg(v: &Value) -> DHCPv4Message {
    DHCPv4Message {
        op: int(&v["op"]) as u8,
        htype: int(&v["htype"]) as u8,
        hlen: int(&v["hlen"]) as u8,
        xid: int(&v["xid"]) as u32,
        flags: int(&v["flags"]) as u16,
        ciaddr: ip(&v["ciaddr"]),
        yiaddr: ip(&v["yiaddr"]),
        giaddr: ip(&v["giaddr"]),
        chaddr: opt_s(&v["chaddr"]).map(|h| unhex(&h)).unwrap_or_default(),
        message_type: int(&v["message_type"]) as u8,
        requested_ip: ip(&v["requested_ip"]),
        server_id: ip(&v["server_id"]),
        dns_servers: v["dns_servers"].as_array().map(|d| d.iter().filter_map(ip).collect()).unwrap_or_default(),
        client_id: opt_s(&v["client_id"]).map(|h| unhex(&h)).unwrap_or_default(),
        hostname: String::new(),
    }
}

fn v4_msg_json(m: &DHCPv4Message) -> Value {
    let ip = |ip: &Option<IpAddr>| ip.as_ref().map(|ip| Value::from(hex(&goip::ip_bytes(ip)))).unwrap_or(Value::Null);
    let bytes = |b: &[u8]| if b.is_empty() { Value::Null } else { Value::from(hex(b)) };
    let dns = if m.dns_servers.is_empty() {
        Value::Null
    } else {
        Value::from(m.dns_servers.iter().map(|d| hex(&goip::ip_bytes(d))).collect::<Vec<_>>())
    };
    serde_json::json!({
        "op": m.op, "htype": m.htype, "hlen": m.hlen, "xid": m.xid, "flags": m.flags,
        "ciaddr": ip(&m.ciaddr), "yiaddr": ip(&m.yiaddr), "giaddr": ip(&m.giaddr), "chaddr": bytes(&m.chaddr),
        "message_type": m.message_type, "requested_ip": ip(&m.requested_ip), "server_id": ip(&m.server_id),
        "dns_servers": dns, "client_id": bytes(&m.client_id),
    })
}

fn v4_state(v: &Value, config: DHCPv4Config) -> DHCPv4State {
    DHCPv4State {
        if_index: int(&v["ifindex"]) as i32,
        if_name: s(&v["ifname"]),
        bridge_if_index: int(&v["bridge_ifindex"]) as i32,
        mac: unhex(&s(&v["mac"])),
        config,
    }
}

/// No host lookups: the fixtures test the wire and the leases.
pub(crate) struct NoInterfaces;

impl DHCPv4Interfaces for NoInterfaces {
    fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>> {
        Ok(Vec::new())
    }
    fn lookup_interface(&self, name: &str) -> anyhow::Result<NetInterface> {
        anyhow::bail!("interface {name:?} not found")
    }
}

fn lease_snapshot(server: &ManagedNetworkDHCPv4Server) -> (Value, Value) {
    let state = server.lock();
    let leases: BTreeMap<String, String> = state.leases.iter().map(|(k, l)| (hex(k), l.ip.clone())).collect();
    let owners: BTreeMap<String, String> = state.ip_owners.iter().map(|(ip, k)| (ip.clone(), hex(k))).collect();
    let pairs = |m: BTreeMap<String, String>| Value::from(m.into_iter().map(|(a, b)| vec![a, b]).collect::<Vec<_>>());
    (pairs(leases), pairs(owners))
}

#[test]
fn dhcpv4_sessions_match_go() {
    let fx = load("dhcpv4.json");
    let mut replies = 0;
    for session in fx["sessions"].as_array().unwrap() {
        let config = v4_config(&session["config"]);
        let server = ManagedNetworkDHCPv4Server::with_host(config.clone(), Arc::new(NoInterfaces));
        let state = v4_state(&session["state"], config);
        for step in session["steps"].as_array().unwrap() {
            let name = format!("{} / {}", s(&session["name"]), s(&step["desc"]));
            let want = &step["result"];
            let raw = unhex(&s(&step["frame"]));
            let (kind, error, reply) = match parse_dhcpv4_frame(&raw) {
                None => ("dropped", None, None),
                Some(frame) => match server.handle_message(&state, &frame) {
                    Ok(None) => ("none", None, None),
                    Ok(Some(reply)) => ("reply", None, Some(reply)),
                    Err(err) => ("error", Some(format!("{err:#}")), None),
                },
            };
            assert_eq!(kind, s(&want["kind"]), "{name}: kind (error {error:?})");
            assert_eq!(error, opt_s(&want["error"]), "{name}: error");
            if let Some(reply) = reply {
                replies += 1;
                assert_eq!(i64::from(reply.if_index), int(&want["ifindex"]), "{name}: ifindex");
                assert_eq!(hex(&reply.dst_mac), s(&want["dst_mac"]), "{name}: dst mac");
                assert_eq!(Some(reply.dst_ip), ip(&want["dst_ip"]).and_then(|ip| goip::to4(&ip)), "{name}: dst ip");
                assert_eq!(hex(&reply.frame), s(&want["frame"]), "{name}: frame");
            }
            let (leases, owners) = lease_snapshot(&server);
            assert_eq!(leases, want["leases"], "{name}: leases");
            assert_eq!(owners, want["ip_owners"], "{name}: ip owners");
        }
    }
    assert!(replies > 20, "only {replies} replies compared");
}

#[test]
fn dhcpv4_allocations_match_go() {
    let fx = load("dhcpv4.json");
    for seq in fx["allocations"].as_array().unwrap() {
        let config = v4_config(&seq["config"]);
        let server = ManagedNetworkDHCPv4Server::with_host(config.clone(), Arc::new(NoInterfaces));
        for (i, step) in seq["steps"].as_array().unwrap().iter().enumerate() {
            let name = format!("{} step {i}", s(&seq["name"]));
            let msg = v4_msg(&step["msg"]);
            let result = match s(&step["op"]).as_str() {
                "offer" => server.offer_lease(&config, &msg),
                "ack" => server.ack_lease(&config, &msg),
                _ => {
                    server.release_lease(&msg);
                    Ok(String::new())
                }
            };
            let (ip, err) = match result {
                Ok(ip) => (ip, None),
                Err(err) => (String::new(), Some(err.to_string())),
            };
            assert_eq!(ip, s(&step["ip"]), "{name}: ip");
            assert_eq!(err, opt_s(&step["err"]), "{name}: err");
            assert_eq!(lease_snapshot(&server).0, step["leases"], "{name}: leases");
        }
    }
    for case in fx["lease_offsets"].as_array().unwrap() {
        let key = unhex(&s(&case["key"]));
        let size = int(&case["size"]) as u32;
        assert_eq!(i64::from(managed_network_dhcpv4_lease_offset(&key, size)), int(&case["offset"]), "{case}");
    }
}

#[test]
fn dhcpv4_replies_match_go() {
    let fx = load("dhcpv4.json");
    for case in fx["replies"].as_array().unwrap() {
        let name = s(&case["name"]);
        let config = v4_config(&case["config"]);
        let msg = v4_msg(&case["msg"]);
        let kind = int(&case["type"]) as u8;
        let lease = s(&case["lease_ip"]);
        let out = got(build_managed_network_dhcpv4_reply(&config, &msg, kind, &lease), |b| hex(&b));
        assert_eq!(out, expect(case, "out", "err"), "{name}");
        let (dst_ip, dst_mac) = managed_network_dhcpv4_reply_destination(&msg, kind);
        assert_eq!(Some(dst_ip), ip(&case["dst_ip"]).and_then(|ip| goip::to4(&ip)), "{name}: dst ip");
        assert_eq!(hex(&dst_mac), s(&case["dst_mac"]), "{name}: dst mac");
    }
    for case in fx["reply_frames"].as_array().unwrap() {
        let config = DHCPv4Config { server_ip: s(&case["server_ip"]), ..Default::default() };
        let state = v4_state(&case["state"], config);
        let dst = ip(&case["dst_ip"]);
        let out = got(
            build_managed_network_dhcpv4_reply_frame(&state, dst.as_ref(), &unhex(&s(&case["dst_mac"])), &unhex(&s(&case["payload"]))),
            |b| hex(&b),
        );
        assert_eq!(shorten(out), expect(case, "out", "err"), "{case}");
    }
}

#[test]
fn dhcpv4_parsing_and_interfaces_match_go() {
    let fx = load("dhcpv4.json");
    for case in fx["parse_messages"].as_array().unwrap() {
        let packet = unhex(&s(&case["packet"]));
        match parse_dhcpv4_message(&packet) {
            Ok(msg) => assert_eq!(v4_msg_json(&msg), case["msg"], "{}", s(&case["packet"])),
            Err(err) => assert_eq!(Some(format!("{err:#}")), opt_s(&case["err"])),
        }
    }
    for case in fx["guest_links"].as_array().unwrap() {
        let name = s(&case["name"]);
        assert_eq!(is_managed_network_dynamic_guest_link(&name), case["want"].as_bool().unwrap(), "{name:?}");
    }
    for case in fx["listen"].as_array().unwrap() {
        let config = DHCPv4Config { bridge: s(&case["bridge"]), uplink_interface: s(&case["uplink"]), ..Default::default() };
        let infos: Vec<InterfaceInfo> = case["infos"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|i| InterfaceInfo { name: s(&i["name"]), parent: s(&i["parent"]), kind: s(&i["kind"]), ..Default::default() })
                    .collect()
            })
            .unwrap_or_default();
        let exists = strings(&case["exists"]);
        let got = resolve_managed_network_dhcpv4_listen_interfaces_with_infos(&config, &infos, &strings(&case["sticky"]), &|n| {
            exists.iter().any(|e| e == n)
        });
        assert_eq!(got, strings(&case["result"]), "{case}");
    }
    let inputs: [&[&str]; 4] = [&[], &[], &["eth0"], &["tap1i0", " tap1i0", "veth2i3", "eth0", "fwln1i1", "TAPX"]];
    for (input, want) in inputs.iter().zip(fx["sticky_filter"].as_array().unwrap()) {
        let input: Vec<String> = input.iter().map(|s| s.to_string()).collect();
        assert_eq!(managed_network_dhcpv4_filter_sticky_interfaces(&input), strings(want));
    }
}

fn raw_filter(v: &Value) -> Vec<SockFilter> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|i| SockFilter { code: int(&i["op"]) as u16, jt: int(&i["jt"]) as u8, jf: int(&i["jf"]) as u8, k: int(&i["k"]) as u32 })
        .collect()
}

#[test]
fn socket_filters_match_go() {
    let fx = load("dhcpv4.json");
    let filters = &fx["filters"];
    let cases: [(&str, Vec<BpfInstruction>); 5] = [
        ("dhcpv4", build_managed_network_dhcpv4_socket_filter()),
        ("dhcpv6", build_ipv6_dhcpv6_socket_filter()),
        ("router_solicitation", build_ipv6_router_solicitation_socket_filter()),
        ("empty", build_packet_socket_equality_filter(&[])),
        (
            "word",
            build_packet_socket_equality_filter(&[
                PacketSocketEqualityCheck { offset: 30, size: 4, value: 0xc000_0201 },
                PacketSocketEqualityCheck { offset: 0, size: 1, value: 0xff },
            ]),
        ),
    ];
    let mut programs = HashMap::new();
    for (name, insts) in cases {
        // Go's filters do not look at the VLAN tag.
        let vlan_check = if ["empty", "word"].contains(&name) { 0 } else { 3 };
        assert_eq!(assemble_filter(&insts).unwrap()[vlan_check..], raw_filter(&filters[name]), "filter {name}");
        programs.insert(name, insts);
    }
    for file in ["dhcpv4.json", "dhcpv6.json"] {
        for run in load(file)["filter_runs"].as_array().unwrap() {
            let program = &programs[s(&run["filter"]).as_str()];
            let frame = unhex(&s(&run["frame"]));
            assert_eq!(i64::from(run_filter(program, &frame)), int(&run["result"]), "{run}");
            if ["dhcpv4", "dhcpv6", "router_solicitation"].contains(&s(&run["filter"]).as_str()) {
                // Priority 5 of no VLAN, and VLAN 20.
                assert_eq!(i64::from(run_filter_tagged(program, 5 << 13, &frame)), int(&run["result"]), "{run}");
                assert_eq!(run_filter_tagged(program, 5 << 13 | 20, &frame), 0, "{run}");
            }
        }
    }
    for case in load("ra.json")["router_solicitation"].as_array().unwrap() {
        let frame = unhex(&s(&case["frame"]));
        assert_eq!(is_ipv6_router_solicitation_frame(&frame), case["want"].as_bool().unwrap(), "{case}");
        assert_eq!(i64::from(run_filter(&programs["router_solicitation"], &frame)), int(&case["filter"]), "{case}");
    }
}

// ---------------------------------------------------------------- dhcpv6

fn v6_msg(v: &Value) -> DHCPv6Message {
    let tx = unhex(&s(&v["txid"]));
    DHCPv6Message {
        msg_type: int(&v["type"]) as u8,
        tx_id: [tx[0], tx[1], tx[2]],
        client_id: opt_s(&v["client_id"]).map(|h| unhex(&h)).unwrap_or_default(),
        server_id: opt_s(&v["server_id"]).map(|h| unhex(&h)).unwrap_or_default(),
        iaids: strings(&v["iaids"]).iter().map(|h| unhex(h)).map(|b| [b[0], b[1], b[2], b[3]]).collect(),
    }
}

fn v6_msg_json(m: &DHCPv6Message) -> Value {
    let bytes = |b: &[u8]| if b.is_empty() { Value::Null } else { Value::from(hex(b)) };
    let iaids = if m.iaids.is_empty() { Value::Null } else { Value::from(m.iaids.iter().map(|i| hex(i)).collect::<Vec<_>>()) };
    serde_json::json!({
        "type": m.msg_type, "txid": hex(&m.tx_id), "client_id": bytes(&m.client_id),
        "server_id": bytes(&m.server_id), "iaids": iaids,
    })
}

/// The state, or none when the fixture's source IP is one the Rust type
/// cannot hold (nil or not 16 bytes: Go then failed).
fn v6_state(v: &Value) -> Option<DHCPv6State> {
    let src_ip = match ip(&v["src_ip"])? {
        IpAddr::V6(v6) => v6,
        IpAddr::V4(_) => return None,
    };
    Some(DHCPv6State {
        if_index: int(&v["ifindex"]) as i32,
        if_name: s(&v["ifname"]),
        mac: unhex(&s(&v["mac"])),
        src_ip,
        duid: unhex(&s(&v["duid"])),
        config: DHCPv6Config { target_interface: s(&v["ifname"]), addresses: strings(&v["addresses"]), dns_servers: strings(&v["dns_servers"]) },
    })
}

#[test]
fn dhcpv6_messages_and_responses_match_go() {
    let fx = load("dhcpv6.json");
    for case in fx["parse_messages"].as_array().unwrap() {
        match parse_dhcpv6_message(&unhex(&s(&case["packet"]))) {
            Ok(msg) => assert_eq!(v6_msg_json(&msg), case["msg"], "{}", s(&case["packet"])),
            Err(err) => assert_eq!(Some(format!("{err:#}")), opt_s(&case["err"]), "{}", s(&case["packet"])),
        }
    }
    for case in fx["responses"].as_array().unwrap() {
        if strings(&case["msg"]["iaids"]).iter().any(|iaid| iaid.len() != 8) {
            // An IAID that is not 4 bytes: the Rust type cannot hold one
            // (parsing never makes one); Go rejected it.
            assert!(!case["err"].is_null(), "{case}");
            continue;
        }
        let state = v6_state(&case["state"]).unwrap();
        let out = got(build_dhcpv6_response(&state, &v6_msg(&case["msg"]), int(&case["type"]) as u8), |b| hex(&b));
        assert_eq!(out, expect(case, "out", "err"), "{}", s(&case["name"]));
    }
    let mut skipped = 0;
    for case in fx["reply_frames"].as_array().unwrap() {
        let state = v6_state(&case["state"]);
        let dst = ip(&case["dst_ip"]);
        let (Some(state), Some(IpAddr::V6(dst))) = (state, dst) else {
            // A nil or 2-byte source, or a nil or 4-byte destination: no
            // Rust caller can build these; Go rejected each of them.
            assert!(!case["err"].is_null(), "{case}");
            skipped += 1;
            continue;
        };
        let out = got(build_ipv6_dhcpv6_reply_frame(&state, dst, &unhex(&s(&case["dst_mac"])), &unhex(&s(&case["payload"]))), |b| hex(&b));
        assert_eq!(shorten(out), expect(case, "out", "err"), "{case}");
    }
    assert!(skipped <= 4, "{skipped} reply frame cases skipped");
    for case in fx["client_hw"].as_array().unwrap() {
        let id = unhex(&s(&case["client_id"]));
        assert_eq!(parse_dhcpv6_client_hardware_addr(&id).map(|m| hex(&m)), opt_s(&case["mac"]), "{case}");
    }
    for case in fx["frames"].as_array().unwrap() {
        let frame = parse_ipv6_dhcpv6_frame(&unhex(&s(&case["frame"])));
        assert_eq!(frame.is_some(), case["ok"].as_bool().unwrap(), "{case}");
        if let Some(frame) = frame {
            assert_eq!(hex(&frame.src_mac), s(&case["src_mac"]));
            assert_eq!(hex(&frame.src_ip.octets()), s(&case["src_ip"]));
            assert_eq!(Some(hex(&frame.payload)), opt_s(&case["payload"]));
        }
    }
    assert_eq!(hex(&build_dhcpv6_duid(&[2, 0, 0x5e, 0x10, 0, 1])), s(&fx["duid"]));
    assert_eq!(hex(&build_dhcpv6_duid(&[1, 2])), s(&fx["duid_short_mac"]));
    assert_eq!(hex(&build_dhcpv6_option(23, &[1, 2, 3]).unwrap()), s(&fx["build_option"]));
    assert_eq!(hex(&DHCPV6_ALL_SERVERS_AND_RELAYS.octets()), s(&fx["all_servers_relays"]));
}

#[test]
fn dhcpv6_sessions_match_go() {
    let fx = load("dhcpv6.json");
    let mut replies = 0;
    for session in fx["sessions"].as_array().unwrap() {
        let state = v6_state(&session["state"]).unwrap();
        for step in session["steps"].as_array().unwrap() {
            let name = format!("{} / {}", s(&session["name"]), s(&step["desc"]));
            let (kind, error, reply) = match parse_ipv6_dhcpv6_frame(&unhex(&s(&step["frame"]))) {
                None => ("dropped", None, None),
                Some(frame) => {
                    match handle_ipv6_dhcpv6_message(&state, &IpAddr::V6(frame.src_ip), &frame.src_mac, &frame.payload, &|_, _| None) {
                        Ok(None) => ("none", None, None),
                        Ok(Some(reply)) => ("reply", None, Some(reply)),
                        Err(err) => ("error", Some(format!("{err:#}")), None),
                    }
                }
            };
            assert_eq!(kind, s(&step["kind"]), "{name}: {error:?}");
            assert_eq!(error, opt_s(&step["error"]), "{name}");
            if let Some(reply) = reply {
                replies += 1;
                assert_eq!(reply.if_index, state.if_index);
                assert_eq!(hex(&reply.dst_mac), s(&step["dst_mac"]), "{name}");
                assert_eq!(hex(&reply.frame), s(&step["out"]), "{name}");
            }
        }
    }
    assert!(replies >= 10, "only {replies} replies compared");
}

// ---------------------------------------------------------------- router advertisements

fn ra_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_800_000_000)
}

fn rel_time(v: &Value) -> Option<SystemTime> {
    let ns = v.as_i64()?;
    let base = ra_now();
    Some(if ns >= 0 { base + Duration::from_nanos(ns as u64) } else { base - Duration::from_nanos(ns.unsigned_abs()) })
}

/// A Go `net.IP` as the 16 bytes `To16()` gives, zeros when it has none
/// (what Go copies into the headers).
fn ra_ip(v: &Value) -> Ipv6Addr {
    ip(v).map(|ip| Ipv6Addr::from(goip::to16(&ip))).unwrap_or(Ipv6Addr::UNSPECIFIED)
}

fn ra_state(v: &Value) -> IPv6RouterAdvertisementState {
    let lifetimes = v["lifetimes"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, l)| {
                    (k.clone(), RAPrefixLifetime { preferred_until: rel_time(&l["preferred_until"]), valid_until: rel_time(&l["valid_until"]) })
                })
                .collect()
        })
        .unwrap_or_default();
    IPv6RouterAdvertisementState {
        if_index: 4,
        if_name: "br-lan".into(),
        mtu: int(&v["mtu"]) as i32,
        mac: unhex(&s(&v["mac"])),
        src_ip: ra_ip(&v["src_ip"]),
        dst_ip: ra_ip(&v["dst_ip"]),
        config: RAConfig {
            target_interface: "br-lan".into(),
            managed: v["managed"].as_bool().unwrap_or(false),
            prefixes: strings(&v["prefixes"]),
            routes: strings(&v["routes"]),
            dns_servers: strings(&v["dns_servers"]),
            prefix_lifetimes: lifetimes,
        },
        deprecated: strings(&v["deprecated"]),
        retired_dns_servers: Vec::new(),
        last: false,
        now: ra_now(),
    }
}

#[test]
fn router_advertisements_match_go() {
    let fx = load("ra.json");
    for case in fx["payloads"].as_array().unwrap() {
        let name = s(&case["name"]);
        let state = ra_state(&case["state"]);
        let payload = build_ipv6_router_advertisement_payload(&state);
        let out = match &payload {
            Ok(p) => Ok(hex(p)),
            Err(err) => Err(format!("{err:#}")),
        };
        assert_eq!(out, expect(case, "payload", "err"), "{name}");
        if let Ok(payload) = payload {
            let frame = got(build_ipv6_router_advertisement_frame(&state, &payload), |b| hex(&b));
            assert_eq!(frame, expect(case, "frame", "frame_err"), "{name}: frame");
        }
    }
    let base = Instant::now() + Duration::from_secs(100 * 24 * 3600);
    for case in fx["retire"].as_array().unwrap() {
        let to_map = |v: &Value| -> Option<HashMap<String, Instant>> {
            v.as_object().map(|m| m.iter().map(|(k, ns)| (k.clone(), base + Duration::from_nanos(ns.as_u64().unwrap()))).collect())
        };
        let stale = to_map(&case["stale"]);
        let out = retire_ipv6_ra_prefixes(stale.as_ref(), &strings(&case["previous"]), &strings(&case["current"]), base);
        let want = to_map(&case["out"]).unwrap_or_default();
        assert_eq!(out, want, "{case}");
    }
    assert_eq!(hex(&build_ipv6_source_lla_option(&[2, 0, 0x5e, 0x10, 0, 1])), s(&fx["slla_option"]));
    assert_eq!(hex(&build_ipv6_source_lla_option(&[1, 2, 3, 4, 5, 6, 7, 8, 9])), s(&fx["slla_option_long"]));
    assert_eq!(hex(&build_ipv6_source_lla_option(&[1, 2])), s(&fx["slla_option_short"]));
    let htons: Vec<i64> = [0x0003u16, 0x0800, 0x86dd, 0x1234].iter().map(|v| i64::from(crate::htons(*v))).collect();
    assert_eq!(Value::from(htons), fx["htons"]);
}
