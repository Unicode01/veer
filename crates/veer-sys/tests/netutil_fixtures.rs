//! Differential test of goip and netutil against Go's net, net/netip and
//! internal/netutil (tests/gocompat/netutil_fixture_test.go.txt produced
//! tests/fixtures/netutil/results.jsonl from cases.json).
//!
//! Results must agree; error texts may differ (CONVENTIONS §1: only both
//! sides failing is required). Two representation differences are accepted:
//! Go's 16-byte form of an IPv4 address against our `V4`, and Go's nil slice
//! against an empty `Vec`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use veer_sys::goip::{self, IpNet};
use veer_sys::netutil;

fn err<E: std::fmt::Display>(e: E) -> String {
    format!("ERR {e:#}")
}

fn riir_ip(ip: Option<&IpAddr>) -> String {
    match ip {
        None => "<nil>".to_string(),
        Some(ip) => format!("{}/len{}", goip::ip_string(ip), goip::ip_bytes(ip).len()),
    }
}

fn riir_ips(ips: &[IpAddr]) -> String {
    format!("[{}]", ips.iter().map(|ip| riir_ip(Some(ip))).collect::<Vec<_>>().join(","))
}

fn riir_net(n: Option<&IpNet>) -> String {
    match n {
        None => "nil".to_string(),
        Some(n) => {
            let (ones, bits) = n.size();
            format!("{n} ones={ones} bits={bits}")
        }
    }
}

/// netip.Addr.String(): IPv4-mapped addresses keep their "::ffff:" form.
fn netip_string(ip: &IpAddr, zone: &str) -> String {
    let base = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => format!("::ffff:{v4}"),
            None => goip::ipv6_string(v6),
        },
    };
    if zone.is_empty() {
        base
    } else {
        format!("{base}%{zone}")
    }
}

fn cidr_net(s: &str) -> Option<IpNet> {
    goip::parse_cidr(s).ok().map(|(_, n)| n)
}

fn addr_out(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut put = |k: &str, v: String| {
        out.insert(k.to_string(), v);
    };
    let ip = goip::parse_ip(s);
    put("parse_ip", goip::ip_opt_string(ip.as_ref()));
    put(
        "parse_addr",
        match goip::parse_addr(s) {
            Ok((a, zone)) => netip_string(&a, &zone),
            Err(e) => err(e),
        },
    );
    put(
        "parse_cidr",
        match goip::parse_cidr(s) {
            Ok((cip, cnet)) => format!("{} {}", goip::ip_string(&cip), riir_net(Some(&cnet))),
            Err(e) => err(e),
        },
    );
    put("normalize_ip_literal", netutil::normalize_ip_literal(s).unwrap_or_else(err));
    put(
        "parse_ip_literal_addr",
        match netutil::parse_ip_literal_addr(s) {
            Some((a, zone)) => netip_string(&a, &zone),
            None => "false".to_string(),
        },
    );
    put("canonical_ip_literal", netutil::canonical_ip_literal(netutil::parse_ip_literal(s).as_ref()));
    put("ip_literal_family", netutil::ip_literal_family(s).to_string());
    put("ip_literal_is_wildcard", netutil::ip_literal_is_wildcard(s).to_string());
    let pair = netutil::analyze_ip_literal_pair(s, "10.0.0.1");
    put(
        "pair_v4",
        format!(
            "{}|{}|{}|{}|{}",
            pair.first_family,
            pair.second_family,
            pair.mixed_family(),
            pair.uses_ipv6(),
            netutil::ip_literal_pair_is_pure_ipv4(s, "10.0.0.1")
        ),
    );
    let pair = netutil::analyze_ip_literal_pair("2001:db8::1", s);
    put(
        "pair_v6",
        format!(
            "{}|{}|{}|{}|{}",
            pair.first_family,
            pair.second_family,
            pair.mixed_family(),
            pair.uses_ipv6(),
            netutil::ip_literal_pair_is_pure_ipv4("2001:db8::1", s)
        ),
    );
    put("is_visible_interface_ip", netutil::is_visible_interface_ip(ip.as_ref()).to_string());
    put("tcp_listen_network_for_ip", netutil::tcp_listen_network_for_ip(s).to_string());
    put("tcp_listen_network_for_addr", netutil::tcp_listen_network_for_addr(s).to_string());
    put("udp_listen_network_for_ip", netutil::udp_listen_network_for_ip(s).to_string());
    put("udp_network_for_ip", netutil::udp_network_for_ip(ip.as_ref()).to_string());
    put("ipv4_bytes_to_uint32", netutil::ipv4_bytes_to_uint32(ip.as_ref()).to_string());
    put(
        "split_host_port",
        match netutil::split_host_port(s) {
            Ok((host, port)) => format!("{host}|{port}"),
            Err(e) => err(e),
        },
    );
    put(
        "normalize_ipv6_prefix",
        match netutil::normalize_ipv6_prefix(s) {
            Ok((v, n)) => format!("{v} {}", riir_net(Some(&n))),
            Err(e) => err(e),
        },
    );
    for family in [netutil::FAMILY_IPV4, netutil::FAMILY_IPV6] {
        put(&format!("normalize_kernel_family_ip_{family}"), riir_ip(netutil::normalize_kernel_family_ip(ip.as_ref(), family).as_ref()));
        put(
            &format!("parse_kernel_explicit_ip_{family}"),
            match netutil::parse_kernel_explicit_ip(s, family) {
                Ok(kip) => riir_ip(Some(&kip)),
                Err(e) => err(e),
            },
        );
        put(
            &format!("parse_kernel_inbound_ip_{family}"),
            match netutil::parse_kernel_inbound_ip(s, family) {
                Ok((kip, wild)) => format!("{} {wild}", riir_ip(Some(&kip))),
                Err(e) => err(e),
            },
        );
    }
    if let Some(ip) = &ip {
        let ip16 = goip::to16(ip);
        let bits: Vec<String> = [-1, 0, 7, 63, 64, 127, 128].iter().map(|&pos| netutil::ipv6_bit_is_set(&ip16, pos).to_string()).collect();
        put("ipv6_bit_is_set", bits.join(","));
        let mut set = ip16;
        netutil::set_ipv6_bit(&mut set, 0, true);
        netutil::set_ipv6_bit(&mut set, 127, false);
        netutil::set_ipv6_bit(&mut set, 128, true);
        put("set_ipv6_bit", riir_ip(Some(&IpAddr::V6(Ipv6Addr::from(set)))));
    }
    out
}

fn triple_out(t: &[String]) -> BTreeMap<String, String> {
    let (a, b, c) = (cidr_net(&t[0]), cidr_net(&t[1]), cidr_net(&t[2]));
    let mut out = BTreeMap::new();
    out.insert("contains_ab".into(), netutil::ipv6_prefix_contains(a.as_ref(), b.as_ref()).to_string());
    out.insert("contains_ba".into(), netutil::ipv6_prefix_contains(b.as_ref(), a.as_ref()).to_string());
    out.insert("overlap_ac".into(), netutil::ipv6_prefixes_overlap(a.as_ref(), c.as_ref()).to_string());
    out.insert("clone_a".into(), riir_net(netutil::clone_ip_net(a.as_ref()).as_ref()));
    out.insert(
        "rebase".into(),
        match netutil::rebase_ipv6_prefix_within_parent(a.as_ref(), b.as_ref(), c.as_ref()) {
            Ok(n) => riir_net(Some(&n)),
            Err(e) => err(e),
        },
    );
    out
}

/// Accepts the representation differences the module docs describe.
fn normalize(v: &str) -> String {
    let mut s = v.replace("nil", "[]").replace("<[]>", "<nil>");
    // "1.2.3.4/len16" (Go's 16-byte IPv4) == "1.2.3.4/len4".
    let mut out = String::new();
    for part in s.split_inclusive(&[',', ' ', '[', ']'][..]) {
        let (body, sep) = match part.char_indices().last() {
            Some((i, c)) if [',', ' ', '[', ']'].contains(&c) => (&part[..i], &part[i..]),
            _ => (part, ""),
        };
        let body = match body.rsplit_once("/len") {
            Some((addr, _)) if addr.contains('.') => format!("{addr}/len4"),
            _ => body.to_string(),
        };
        out.push_str(&body);
        out.push_str(sep);
    }
    s = out;
    s
}

#[test]
fn netutil_matches_go() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/netutil");
    let cases: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{dir}/cases.json")).unwrap()).unwrap();
    let results = std::fs::read_to_string(format!("{dir}/results.jsonl")).unwrap();
    let mut lines = results.lines();
    let mut next = |kind: &str, input: &str| -> BTreeMap<String, String> {
        let line: serde_json::Value = serde_json::from_str(lines.next().expect("fewer Go results than cases")).unwrap();
        assert_eq!(line["kind"], kind);
        assert_eq!(line["in"], input);
        serde_json::from_value(line["out"].clone()).unwrap()
    };

    let mut failures = Vec::new();
    let mut wording = 0usize;
    let mut compare = |kind: &str, input: &str, go: BTreeMap<String, String>, rust: BTreeMap<String, String>| {
        let keys: std::collections::BTreeSet<_> = go.keys().chain(rust.keys()).collect();
        for key in keys {
            let (g, r) = (go.get(key), rust.get(key));
            let ok = match (g, r) {
                (Some(g), Some(r)) if g.starts_with("ERR ") || r.starts_with("ERR ") => {
                    let both = g.starts_with("ERR ") && r.starts_with("ERR ");
                    if both && g != r {
                        wording += 1;
                        eprintln!("wording {kind} {input:?} {key}: go {g:?} rust {r:?}");
                    }
                    both
                }
                (Some(g), Some(r)) => normalize(g) == normalize(r),
                _ => false,
            };
            if !ok {
                failures.push(format!("{kind} {input:?} {key}: go {g:?} rust {r:?}"));
            }
        }
    };

    for s in cases["addrs"].as_array().unwrap() {
        let s = s.as_str().unwrap();
        compare("addr", s, next("addr", s), addr_out(s));
    }
    for t in cases["prefix_triples"].as_array().unwrap() {
        let t: Vec<String> = serde_json::from_value(t.clone()).unwrap();
        let input = t.join(" ");
        compare("triple", &input, next("triple", &input), triple_out(&t));
    }
    for src in cases["source_sets"].as_array().unwrap() {
        let iface = src["iface"].as_str().unwrap();
        let family = src["family"].as_str().unwrap();
        let addrs: Vec<String> = serde_json::from_value(src["addrs"].clone()).unwrap();
        let ips: Vec<IpAddr> = addrs.iter().filter_map(|s| goip::parse_ip(s)).collect();
        let (usable, link_local) = netutil::split_kernel_usable_source_ips(&ips, family);
        let mut out = BTreeMap::new();
        out.insert("usable".to_string(), riir_ips(&usable));
        out.insert("link_local".to_string(), riir_ips(&link_local));
        out.insert("label".to_string(), netutil::kernel_family_label(family).to_string());
        out.insert("zero".to_string(), riir_ip(Some(&netutil::zero_kernel_family_ip(family))));
        out.insert(
            "select".to_string(),
            match netutil::select_kernel_auto_source_ip(iface, family, &usable, &link_local) {
                Ok(ip) => riir_ip(Some(&ip)),
                Err(e) => err(e),
            },
        );
        let input = format!("{iface} {family} {}", addrs.join(","));
        compare("sources", &input, next("sources", &input), out);
    }
    for p in cases["nat"].as_array().unwrap() {
        let (lo, hi) = (p[0].as_i64().unwrap(), p[1].as_i64().unwrap());
        let mut out = BTreeMap::new();
        out.insert(
            "normalize".to_string(),
            match netutil::normalize_kernel_nat_port_range(lo, hi) {
                Ok((a, b)) => format!("{a} {b}"),
                Err(e) => err(e),
            },
        );
        let (a, b) = netutil::effective_kernel_nat_port_range(lo, hi);
        out.insert("effective".to_string(), format!("{a} {b}"));
        let input = format!("{lo} {hi}");
        compare("nat", &input, next("nat", &input), out);
    }
    for w in cases["windows"].as_array().unwrap() {
        let v: Vec<i64> = serde_json::from_value(w.clone()).unwrap();
        let (lo, hi, shared) = netutil::kernel_nat_port_window(v[0], v[1], v[2], v[3]);
        let input = format!("{} {} {} {}", v[0], v[1], v[2], v[3]);
        let out = BTreeMap::from([("window".to_string(), format!("{lo} {hi} {shared}"))]);
        compare("window", &input, next("window", &input), out);
    }
    assert!(lines.next().is_none(), "more Go results than cases");
    eprintln!("{wording} error texts worded differently (allowed)");
    assert!(failures.is_empty(), "{} mismatches:\n{}", failures.len(), failures.join("\n"));
}
