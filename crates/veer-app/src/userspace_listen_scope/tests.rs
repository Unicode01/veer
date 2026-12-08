//! userspace_loopback_test.go (the listen scope parts) and
//! userspace_listen_scope_linux_test.go.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;

/// Go `withSecondaryUplinks`: the named interface/address pairs are
/// secondary uplinks (a lookup for the scope, not the process-wide one).
fn secondary_uplinks(pairs: &[(&str, &str)]) -> SecondaryUplinkLookup {
    let pairs: Vec<(String, String)> = pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
    Arc::new(move |_: &mut UserspaceUplinkRoutes, iface: &str, ip: &str| pairs.iter().any(|(i, a)| i == iface && a == ip))
}

fn rule(id: i64, enabled: bool, iface: &str, ip: &str, port: i64, protocol: &str) -> Rule {
    Rule { id, enabled, in_interface: iface.into(), in_ip: ip.into(), in_port: port, protocol: protocol.into(), ..Default::default() }
}

fn range(id: i64, iface: &str, ip: &str, start: i64, end: i64, protocol: &str) -> PortRange {
    PortRange { id, enabled: true, in_interface: iface.into(), in_ip: ip.into(), start_port: start, end_port: end, protocol: protocol.into(), ..Default::default() }
}

fn site(id: i64, iface: &str, ip: &str, http: i64, https: i64, quic: bool) -> Site {
    Site { id, enabled: true, domain: "x.test".into(), listen_iface: iface.into(), listen_ip: ip.into(), backend_http: http, backend_https: https, quic, ..Default::default() }
}

// TestUserspaceListenerNeedsInterface.
#[test]
fn listener_needs_interface_matches_go() {
    let tcp = rule_protocol_mask("tcp");
    let udp = rule_protocol_mask("udp");
    let fp = |iface: &str, ip: &str, start: i64, end: i64, mask: i64| UserspaceListenerFootprint { iface: iface.into(), ip: ip.into(), start_port: start, end_port: end, protocol_mask: mask };
    let wildcard_on_lan = fp("vmbr1", "0.0.0.0", 443, 443, tcp);
    let cases: Vec<(&str, &str, &str, i64, i64, Vec<UserspaceListenerFootprint>, bool)> = vec![
        ("specific address alone", "vmbr0", "203.0.113.10", 443, tcp, vec![], false),
        ("wildcard address", "vmbr0", "0.0.0.0", 443, tcp, vec![], true),
        ("no interface", "", "203.0.113.10", 443, tcp, vec![], false),
        ("wildcard on another interface, same port", "vmbr0", "203.0.113.10", 443, tcp, vec![wildcard_on_lan.clone()], true),
        ("wildcard on another interface, other port", "vmbr0", "203.0.113.10", 8443, tcp, vec![wildcard_on_lan.clone()], false),
        ("wildcard on another interface, other protocol", "vmbr0", "203.0.113.10", 443, udp, vec![wildcard_on_lan.clone()], false),
        ("same address on another interface", "vmbr0", "203.0.113.10", 443, tcp, vec![fp("vmbr1", "203.0.113.10", 400, 500, tcp)], true),
        ("other address on another interface", "vmbr0", "203.0.113.10", 443, tcp, vec![fp("vmbr1", "198.51.100.1", 443, 443, tcp)], false),
        ("wildcard on the same interface", "vmbr0", "203.0.113.10", 443, tcp, vec![fp("vmbr0", "0.0.0.0", 443, 443, tcp)], false),
    ];
    for (name, iface, ip, port, mask, others, want) in cases {
        assert_eq!(userspace_listener_needs_interface(iface, ip, port, port, mask, &others), want, "{name}");
    }
}

// TestReleaseUserspaceListenInterfaces: a site listening on every address
// of one interface keeps a rule on the same port of another interface
// bound to its own, and disabled entries do not count.
#[test]
fn release_userspace_listen_interfaces_matches_go() {
    let rules = vec![
        rule(1, true, "vmbr0", "203.0.113.10", 8080, "tcp"),
        rule(2, true, "vmbr0", "203.0.113.10", 443, "tcp"),
        rule(3, true, "vmbr0", "0.0.0.0", 9090, "tcp"),
        rule(4, false, "vmbr2", "0.0.0.0", 8080, "tcp"),
    ];
    let ranges = vec![range(5, "vmbr0", "203.0.113.10", 30000, 30010, "udp"), range(6, "vmbr1", "0.0.0.0", 30005, 30005, "tcp+udp")];
    let sites = vec![Site { domain: "example.test".into(), ..site(7, "vmbr1", "0.0.0.0", 0, 443, false) }];
    let mut rule_assignments = vec![vec![rules[0].clone(), rules[1].clone()], vec![rules[2].clone()]];
    let mut range_assignments = vec![vec![ranges[0].clone()]];
    let scope = new_userspace_listen_scope_with(&rules, &ranges, &sites, secondary_uplinks(&[]));
    release_userspace_listen_interfaces(&mut rule_assignments, &mut range_assignments, &scope);
    assert_eq!(rule_assignments[0][0].in_interface, "", "rule 1 released");
    assert_eq!(rule_assignments[0][1].in_interface, "vmbr0", "rule 2 kept: the site listens on 443 of vmbr1");
    assert_eq!(rule_assignments[1][0].in_interface, "vmbr0", "rule 3 kept for a wildcard address");
    assert_eq!(range_assignments[0][0].in_interface, "vmbr0", "range 5 kept: range 6 shares port 30005 on vmbr1");
    assert_eq!(rules[0].in_interface, "vmbr0");
}

// TestUserspaceUplinkRoutesListEachFamilyOnce.
#[test]
fn uplink_routes_list_each_family_once() {
    let mut calls: BTreeMap<i32, i32> = BTreeMap::new();
    let mut routes = UserspaceUplinkRoutes::default();
    for _ in 0..3 {
        let mut list = |family: i32| {
            *calls.entry(family).or_default() += 1;
            BTreeMap::from([(3, true)])
        };
        assert!(routes.has_default(4, 3, &mut list));
        assert!(!routes.has_default(4, 5, &mut list));
        assert!(routes.has_default(6, 3, &mut list));
    }
    assert_eq!(calls, BTreeMap::from([(4, 1), (6, 1)]));
}

// TestReleaseKeepsSecondaryUplinkListenersBound.
#[test]
fn release_keeps_secondary_uplink_listeners_bound() {
    let lookup = secondary_uplinks(&[("ppp1", "198.51.100.7")]);
    let rules = vec![rule(1, true, "ppp1", "198.51.100.7", 2222, "tcp"), rule(2, true, "ppp0", "203.0.113.10", 2222, "tcp")];
    let ranges = vec![range(3, "ppp1", "198.51.100.7", 30000, 30010, "udp")];
    let sites = vec![site(4, "ppp1", "198.51.100.7", 0, 443, false)];
    let mut rule_assignments = vec![vec![rules[0].clone(), rules[1].clone()]];
    let mut range_assignments = vec![vec![ranges[0].clone()]];
    release_userspace_listen_interfaces(&mut rule_assignments, &mut range_assignments, &new_userspace_listen_scope_with(&rules, &ranges, &sites, lookup.clone()));
    assert_eq!(rule_assignments[0][0].in_interface, "ppp1");
    assert_eq!(rule_assignments[0][1].in_interface, "");
    assert_eq!(range_assignments[0][0].in_interface, "ppp1");
    let released = release_shared_site_listen_interfaces(&sites, &new_userspace_listen_scope_with(&rules, &ranges, &sites, lookup));
    assert_eq!(released[0].listen_iface, "ppp1");
}

// TestReleaseCountsDualStackSiteListeners.
#[test]
fn release_counts_dual_stack_site_listeners() {
    let rules = vec![rule(1, true, "vmbr1", "2001:db8::10", 443, "tcp")];
    let sites = vec![site(2, "vmbr0", "", 0, 443, false)];
    let mut rule_assignments = vec![vec![rules[0].clone()]];
    release_userspace_listen_interfaces(&mut rule_assignments, &mut [], &new_userspace_listen_scope_with(&rules, &[], &sites, secondary_uplinks(&[])));
    assert_eq!(rule_assignments[0][0].in_interface, "vmbr1", "the site listens on [::]:443 of vmbr0");
}

// TestReleaseSharedSiteListenInterfaces.
#[test]
fn release_shared_site_listen_interfaces_matches_go() {
    let rules = vec![rule(1, true, "vmbr1", "0.0.0.0", 443, "udp")];
    let sites = vec![site(2, "vmbr0", "203.0.113.10", 80, 443, false), site(3, "vmbr0", "203.0.113.11", 0, 443, true), site(4, "vmbr0", "", 80, 0, false)];
    let got = release_shared_site_listen_interfaces(&sites, &new_userspace_listen_scope_with(&rules, &[], &sites, secondary_uplinks(&[])));
    assert_eq!(got[0].listen_iface, "");
    assert_eq!(got[1].listen_iface, "vmbr0", "rule 1 listens on UDP 443 of vmbr1");
    assert_eq!(got[2].listen_iface, "vmbr0", "wildcard address");
    assert_eq!(sites[0].listen_iface, "vmbr0");
}

#[test]
fn scope_looks_each_pair_up_once() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = calls.clone();
    let lookup: SecondaryUplinkLookup = Arc::new(move |_: &mut UserspaceUplinkRoutes, _: &str, _: &str| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        true
    });
    let scope = new_userspace_listen_scope_with(&[], &[], &[], lookup);
    for _ in 0..3 {
        assert!(scope.needs_interface("ppp1", "198.51.100.7", 1, 1, 1));
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Runs `ip` with the arguments, panicking on failure.
#[cfg(target_os = "linux")]
fn ip_cmd(args: &[&str]) {
    let out = std::process::Command::new("ip").args(args).output().expect("run ip");
    assert!(out.status.success(), "ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr));
}

// userspace_listen_scope_linux_test.go TestLookupUserspaceSecondaryUplink:
// two uplinks with default routes ordered by metric, as wan_core sets them
// up, and a LAN without one: only the second uplink is a secondary uplink,
// and only until a source rule sends its answers out by it. Runs in the
// test's own network namespace (the test box runs root tests under
// `unshare --net`).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_lookup_userspace_secondary_uplink() {
    for (i, name) in ["rwan1", "rwan2", "rlan"].iter().enumerate() {
        let _ = std::process::Command::new("ip").args(["link", "del", name]).output();
        ip_cmd(&["link", "add", name, "type", "dummy"]);
        ip_cmd(&["addr", "add", &format!("10.72.{}.2/24", i + 1), "dev", name]);
        ip_cmd(&["link", "set", name, "up"]);
    }
    ip_cmd(&["route", "add", "default", "via", "10.72.1.1", "dev", "rwan1", "metric", "100"]);
    ip_cmd(&["route", "add", "default", "via", "10.72.2.1", "dev", "rwan2", "metric", "200"]);
    let check = |iface: &str, ip: &str, want: bool| {
        assert_eq!(lookup_userspace_secondary_uplink(&mut UserspaceUplinkRoutes::default(), iface, ip), want, "{iface} {ip}");
    };
    check("rwan1", "10.72.1.2", false);
    check("rwan2", "10.72.2.2", true);
    check("rlan", "10.72.3.2", false);
    check("missing", "10.72.3.2", false);
    ip_cmd(&["route", "add", "default", "via", "10.72.2.1", "dev", "rwan2", "table", "100"]);
    ip_cmd(&["rule", "add", "from", "10.72.2.2", "lookup", "100", "priority", "100"]);
    check("rwan2", "10.72.2.2", false);
    let _ = std::process::Command::new("ip").args(["rule", "del", "from", "10.72.2.2", "lookup", "100", "priority", "100"]).output();
    for name in ["rwan1", "rwan2", "rlan"] {
        let _ = std::process::Command::new("ip").args(["link", "del", name]).output();
    }
}
