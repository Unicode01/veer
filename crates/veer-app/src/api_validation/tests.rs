//! Ports of api_validation_test.go, port_validation_test.go (the API and
//! user-space halves of TestPortRangeTargetBounds,
//! TestRangeUDPInvalidTargetDoesNotReportBound), and the tests of other Go
//! files that check api_validation.go and the validators of api.go:
//! egress_nat_test.go (normalizeAndValidateEgressNAT,
//! validateProjectedEgressNATs), egress_nat_subset_test.go
//! (TestEgressNATSubsetsStillRejectEqualScopeProtocolConflicts),
//! ipv6_userspace_support_test.go (the validation tests),
//! userspace_loopback_test.go (TestValidationRejectsTransparentForwardsToThisHost)
//! and db_constraints_test.go (TestSiteConstraintIssuesFromDBErrorMapsUniqueIndexConflict).

use std::collections::{BTreeMap, BTreeSet};

use super::*;
#[cfg(feature = "sites")]
use crate::api::sites::site_constraint_issues_from_db_error;
use crate::db::test_support::open_test_db;
use crate::db::{db_add_range, db_add_rule, db_add_site};
use crate::egress_nat::{new_egress_nat_interface_snapshot, EGRESS_NAT_TYPE_SYMMETRIC};
use crate::model::{RuleBatchRequest, RuleValidationIssue};

fn ifaces(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

fn addrs(pairs: &[(&str, &[&str])]) -> HostInterfaceAddrs {
    pairs.iter().map(|(name, ips)| (name.to_string(), ips.iter().map(|ip| ip.to_string()).collect())).collect()
}

fn info(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

fn info_map(items: &[InterfaceInfo]) -> BTreeMap<String, InterfaceInfo> {
    build_interface_info_map(items)
}

fn rule(in_ip: &str, in_port: i64, out_ip: &str, out_port: i64, protocol: &str) -> Rule {
    Rule { in_ip: in_ip.into(), in_port, out_ip: out_ip.into(), out_port, protocol: protocol.into(), ..Default::default() }
}

fn create(rules: Vec<Rule>) -> RuleBatchRequest {
    RuleBatchRequest { create: rules.into(), ..Default::default() }
}

// ---- api_validation_test.go ----

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[cfg(feature = "sites")]
#[test]
fn prepare_rule_batch_rejects_conflict_with_enabled_site() {
    let db = open_test_db();
    let site = Site { domain: "example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.10".into(), backend_http: 8080, enabled: true, ..Default::default() };
    db_add_site(&db.db, &site).unwrap();
    let (_, issues) = prepare_rule_batch(&db.db, &create(vec![rule("0.0.0.0", 80, "192.0.2.20", 80, "tcp")])).unwrap();
    assert!(has_validation_message(&issues, "listener conflicts with site #1 * 0.0.0.0:80 [TCP] domain=example.com"), "{issues:?}");
}

#[cfg(feature = "sites")]
#[test]
fn prepare_site_create_rejects_conflict_with_enabled_range() {
    let db = open_test_db();
    let pr = PortRange {
        in_ip: "0.0.0.0".into(),
        start_port: 443,
        end_port: 443,
        out_ip: "192.0.2.30".into(),
        out_start_port: 8443,
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    };
    db_add_range(&db.db, &pr).unwrap();
    let site = Site { domain: "example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.10".into(), backend_https: 9443, ..Default::default() };
    let (_, issues) = prepare_site_create(&db.db, site).unwrap();
    assert!(has_validation_message(&issues, "listener conflicts with range #1 * 0.0.0.0:443-443 [TCP]"), "{issues:?}");
}

#[cfg(feature = "sites")]
#[test]
fn prepare_site_create_rejects_quic_conflict_with_udp_rule() {
    let db = open_test_db();
    db_add_rule(&db.db, &Rule { enabled: true, ..rule("0.0.0.0", 443, "192.0.2.20", 8443, "udp") }).unwrap();
    let site =
        Site { domain: "quic.example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.10".into(), backend_https: 9443, quic: true, ..Default::default() };
    let (_, issues) = prepare_site_create(&db.db, site).unwrap();
    assert!(has_validation_message(&issues, "listener conflicts with rule #1 * 0.0.0.0:443 [UDP]"), "{issues:?}");
}

#[cfg(feature = "sites")]
#[test]
fn prepare_site_create_requires_https_for_quic() {
    let db = open_test_db();
    let site =
        Site { domain: "quic.example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.10".into(), backend_http: 8080, quic: true, ..Default::default() };
    let (_, issues) = prepare_site_create(&db.db, site).unwrap();
    assert!(has_validation_message(&issues, "backend_https_port is required when quic is enabled"), "{issues:?}");
}

#[cfg(feature = "sites")]
#[test]
fn prepare_site_create_allows_shared_listener_but_rejects_duplicate_http_domain() {
    let db = open_test_db();
    let site = |domain: &str, listen: &str, backend: &str, port: i64| Site {
        domain: domain.into(),
        listen_ip: listen.into(),
        backend_ip: backend.into(),
        backend_http: port,
        ..Default::default()
    };
    db_add_site(&db.db, &Site { enabled: true, ..site("example.com", "0.0.0.0", "192.0.2.10", 8080) }).unwrap();
    let (_, issues) = prepare_site_create(&db.db, site("other.example", "0.0.0.0", "192.0.2.11", 8081)).unwrap();
    assert!(issues.is_empty(), "shared proxy listener: {issues:?}");
    let (_, issues) = prepare_site_create(&db.db, site("example.com", "203.0.113.10", "192.0.2.12", 8082)).unwrap();
    assert!(has_validation_message(&issues, "HTTP route conflicts with site #1 domain=example.com [HTTP]"), "{issues:?}");
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn prepare_range_toggle_rejects_conflict_with_enabled_rule() {
    let db = open_test_db();
    db_add_rule(&db.db, &Rule { enabled: true, ..rule("0.0.0.0", 20022, "192.0.2.20", 22, "tcp") }).unwrap();
    let range_id = db_add_range(
        &db.db,
        &PortRange {
            in_ip: "0.0.0.0".into(),
            start_port: 20022,
            end_port: 20022,
            out_ip: "192.0.2.21".into(),
            out_start_port: 2222,
            protocol: "tcp".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let (_, issues) = prepare_range_toggle(&db.db, range_id).unwrap();
    assert!(has_validation_message(&issues, "listener conflicts with rule #1 * 0.0.0.0:20022 [TCP]"), "{issues:?}");
}

#[test]
fn prepare_rule_batch_delete_disabled_rule_still_deletes_existing_item() {
    let db = open_test_db();
    let rule_id = db_add_rule(&db.db, &rule("0.0.0.0", 30022, "192.0.2.20", 22, "tcp")).unwrap();
    let (prepared, issues) = prepare_rule_batch(&db.db, &RuleBatchRequest { delete_ids: vec![rule_id].into(), ..Default::default() }).unwrap();
    assert!(issues.is_empty(), "{issues:?}");
    assert_eq!(prepared.delete_ids, vec![rule_id]);
}

// ---- db_constraints_test.go ----

#[cfg(feature = "sites")]
#[test]
fn site_constraint_issues_from_db_error_maps_unique_index_conflict() {
    let db = open_test_db();
    let site = |domain: &str, backend: &str, port: i64| Site {
        domain: domain.into(),
        listen_ip: "0.0.0.0".into(),
        backend_ip: backend.into(),
        backend_http: port,
        enabled: true,
        ..Default::default()
    };
    db_add_site(&db.db, &site("Example.com", "192.0.2.10", 8080)).unwrap();
    let tx = db.db.begin().unwrap();
    let second = site("example.com", "192.0.2.11", 8081);
    let err = db_add_site(&tx, &second).expect_err("want unique constraint failure");
    let issues = site_constraint_issues_from_db_error(&tx, &second, &err, "create");
    assert_eq!(issues.len(), 1, "{issues:?}");
    assert_eq!((issues[0].field.as_str(), issues[0].message.as_str()), ("domain", "HTTP route conflicts with site #1 domain=example.com [HTTP]"));
}

// ---- port_validation_test.go ----

#[test]
fn port_range_target_bounds() {
    #[cfg(feature = "userspace-forward")]
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for (name, start, end, out, valid) in [
        ("last port", 100, 101, 65534, true),
        ("one port", 65535, 65535, 65535, true),
        ("overflow", 100, 101, 65535, false),
        ("full range", 1, 65535, 1, true),
        ("full range shifted", 1, 65535, 2, false),
        ("reversed", 2, 1, 1, false),
        ("negative", -1, 1, 1, false),
        ("integer overflow", 1, i64::MAX, 65535, false),
    ] {
        let pr = PortRange {
            id: 1,
            in_ip: "127.0.0.1".into(),
            out_ip: "127.0.0.1".into(),
            protocol: "udp".into(),
            start_port: start,
            end_port: end,
            out_start_port: out,
            enabled: true,
            ..Default::default()
        };
        assert_eq!(validate_port_range_ports(&pr).is_empty(), valid, "{name}: validation");
        let (_, message) = normalize_and_validate_range(pr.clone(), false, &BTreeSet::new(), &HostInterfaceAddrs::new());
        // Without userspace forwarding it also lacks its interfaces.
        assert_eq!(message.is_empty(), valid && crate::edition::USERSPACE_FORWARD, "{name}: API validation = {message:?}");
        // The kernel planning half is procmgr_kernel_plan's
        // invalid_port_ranges_never_reach_the_kernel.
        #[cfg(feature = "userspace-forward")]
        if !valid {
            assert!(!range_starts(&rt, &pr), "{name}: invalid persisted range started userspace listeners");
        }
    }
}

/// Whether a range worker starts on the range.
#[cfg(feature = "userspace-forward")]
fn range_starts(rt: &tokio::runtime::Runtime, pr: &PortRange) -> bool {
    rt.block_on(async {
        let stats = std::sync::Arc::new(crate::worker::RuleStats::default());
        let result = crate::range_worker::start_range_binding_with_degraded_state(0, pr, Some(stats)).await;
        if let Ok((binding, _)) = &result {
            binding.stop().await;
        }
        result.is_ok()
    })
}

#[cfg(feature = "userspace-forward")]
#[test]
fn range_udp_invalid_target_does_not_report_bound() {
    let pr = PortRange {
        in_ip: "127.0.0.1".into(),
        start_port: 12345,
        end_port: 12345,
        out_ip: "invalid address".into(),
        out_start_port: 9,
        protocol: "udp".into(),
        ..Default::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    assert!(!range_starts(&rt, &pr), "invalid UDP target reported a successful bind");
}

// ---- egress_nat_test.go ----

fn nat(parent: &str, child: &str, out: &str) -> EgressNAT {
    EgressNAT { parent_interface: parent.into(), child_interface: child.into(), out_interface: out.into(), ..Default::default() }
}

#[test]
fn normalize_and_validate_egress_nat_accepts_child_scope() {
    let known = ifaces(&["vmbr0", "tap100i0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", ""), info("tap100i0", "vmbr0", "tuntap"), info("eno1", "", "")]);
    let host = addrs(&[("eno1", &["198.51.100.10"])]);
    let raw = EgressNAT { out_source_ip: "198.51.100.10".into(), protocol: "udp".into(), ..nat("vmbr0", "tap100i0", "eno1") };
    let (item, message) = normalize_and_validate_egress_nat(raw, false, &known, &by_name, &host);
    assert_eq!(message, "");
    assert_eq!((item.out_source_ip.as_str(), item.protocol.as_str(), item.nat_type.as_str()), ("198.51.100.10", "udp", EGRESS_NAT_TYPE_SYMMETRIC));
}

#[test]
fn normalize_and_validate_egress_nat_allows_parent_scope() {
    let known = ifaces(&["vmbr0", "tap100i0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", ""), info("tap100i0", "vmbr0", "tuntap"), info("eno1", "vmbr0", "device")]);
    let (item, message) = normalize_and_validate_egress_nat(nat("vmbr0", "*", "eno1"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "");
    assert_eq!((item.child_interface.as_str(), item.protocol.as_str(), item.nat_type.as_str()), ("", "tcp+udp", EGRESS_NAT_TYPE_SYMMETRIC));
}

#[test]
fn normalize_and_validate_egress_nat_allows_parent_scope_without_current_children() {
    let known = ifaces(&["vmbr0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", ""), info("eno1", "", "")]);
    let (item, message) = normalize_and_validate_egress_nat(nat("vmbr0", "", "eno1"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!((message.as_str(), item.child_interface.as_str()), ("", ""));
}

#[test]
fn normalize_and_validate_egress_nat_normalizes_single_target_parent() {
    let known = ifaces(&["vmbr0", "tap100i0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tuntap"), info("eno1", "", "device")]);
    let (item, message) = normalize_and_validate_egress_nat(nat("tap100i0", "", "eno1"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "");
    assert_eq!((item.parent_interface.as_str(), item.child_interface.as_str()), ("vmbr0", "tap100i0"));
}

#[test]
fn normalize_and_validate_egress_nat_allows_standalone_physical_single_target() {
    let known = ifaces(&["enp1s0", "eno1"]);
    let by_name = info_map(&[info("enp1s0", "", "device"), info("eno1", "", "device")]);
    let (item, message) = normalize_and_validate_egress_nat(nat("enp1s0", "", "eno1"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "");
    assert_eq!((item.parent_interface.as_str(), item.child_interface.as_str()), ("enp1s0", ""));
}

#[test]
fn normalize_and_validate_egress_nat_rejects_single_target_out_interface_same_as_parent() {
    let known = ifaces(&["vmbr0", "tap100i0"]);
    let by_name = info_map(&[info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tuntap")]);
    let (_, message) = normalize_and_validate_egress_nat(nat("tap100i0", "", "tap100i0"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "parent_interface must be different from out_interface when selecting a single target interface");
}

#[test]
fn normalize_and_validate_egress_nat_rejects_wrong_parent() {
    let known = ifaces(&["vmbr0", "vmbr1", "tap100i0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", ""), info("vmbr1", "", ""), info("tap100i0", "vmbr0", "tuntap"), info("eno1", "", "")]);
    let (_, message) = normalize_and_validate_egress_nat(nat("vmbr1", "tap100i0", "eno1"), false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "child_interface is not attached to the selected parent_interface");
}

#[test]
fn normalize_and_validate_egress_nat_rejects_unsupported_protocol_and_nat_type() {
    let known = ifaces(&["vmbr0", "eno1"]);
    let by_name = info_map(&[info("vmbr0", "", ""), info("eno1", "", "")]);
    let raw = EgressNAT { protocol: "gre".into(), ..nat("vmbr0", "", "eno1") };
    let (_, message) = normalize_and_validate_egress_nat(raw, false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "protocol must include one or more of tcp, udp, icmp");
    let raw = EgressNAT { nat_type: "port_restricted".into(), ..nat("vmbr0", "", "eno1") };
    let (_, message) = normalize_and_validate_egress_nat(raw, false, &known, &by_name, &HostInterfaceAddrs::new());
    assert_eq!(message, "nat_type must be symmetric or full_cone");
}

fn projected(id: i64, parent: &str, child: &str, out: &str, protocol: &str) -> EgressNAT {
    EgressNAT { id, protocol: protocol.into(), enabled: true, ..nat(parent, child, out) }
}

#[test]
fn validate_projected_egress_nats_allows_child_overrides_and_disjoint_protocols() {
    let tap = info_map(&[info("vmbr0", "", ""), info("tap100i0", "vmbr0", "tuntap")]);
    let items = [projected(1, "vmbr0", "", "eno1", ""), projected(2, "vmbr0", "tap100i0", "eno2", "")];
    assert!(validate_projected_egress_nats(&items, &tap, "update", 2).is_empty(), "child override");

    let bridge = info_map(&[info("vmbr0", "", "bridge"), info("tap100i0", "vmbr0", "tuntap")]);
    let items = [projected(1, "vmbr0", "", "eno1", "tcp"), projected(2, "tap100i0", "", "eno2", "tcp")];
    assert!(validate_projected_egress_nats(&items, &bridge, "update", 2).is_empty(), "normalized child override");

    let missing = info_map(&[info("vmbr0", "", "bridge")]);
    let items = [projected(1, "vmbr0", "", "eno1", "tcp"), projected(2, "vmbr0", "tap100i0", "eno2", "tcp")];
    assert!(validate_projected_egress_nats(&items, &missing, "update", 2).is_empty(), "missing child override");

    let items = [projected(1, "vmbr0", "tap100i0", "eno1", "tcp"), projected(2, "vmbr0", "tap100i0", "eno2", "udp")];
    assert!(validate_projected_egress_nats(&items, &tap, "update", 2).is_empty(), "disjoint protocols");
    let items = [projected(1, "vmbr0", "tap100i0", "eno1", "tcp"), projected(2, "vmbr0", "tap100i0", "eno2", "tcp+udp")];
    let issues = validate_projected_egress_nats(&items, &tap, "update", 2);
    assert_eq!(
        issues.iter().map(|i| (i.scope.as_str(), i.id, i.field.as_str(), i.message.as_str())).collect::<Vec<_>>(),
        [("update", 2, "child_interface", "egress nat scope conflicts with egress nat #1")]
    );
}

// TestEgressNATSubsetsStillRejectEqualScopeProtocolConflicts.
#[test]
fn egress_nat_subsets_still_reject_equal_scope_protocol_conflicts() {
    let symmetric = |id: i64, child: &str, out: &str, protocol: &str| EgressNAT {
        id,
        parent_interface: "vmbr0".into(),
        child_interface: child.into(),
        out_interface: out.into(),
        protocol: protocol.into(),
        nat_type: EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let items = [symmetric(1, "", "wan0", "tcp+udp+icmp"), symmetric(2, "tap100", "wg0", "tcp")];
    let snapshot = new_egress_nat_interface_snapshot(
        vec![info("vmbr0", "", "bridge"), info("tap100", "vmbr0", "tuntap"), info("tap101", "vmbr0", "tuntap"), info("wan0", "", "device"), info("wg0", "", "wireguard")],
        None,
    );
    for base in &items {
        let mut duplicate = base.clone();
        duplicate.id = 3;
        for list in [[base.clone(), duplicate.clone()], [duplicate.clone(), base.clone()]] {
            let issues = validate_projected_egress_nats(&list, &snapshot.iface_by_name, "update", 3);
            assert_eq!(issues.len(), 1, "equal scope accepted: {list:?} issues={issues:?}");
        }
    }
}

// ---- ipv6_userspace_support_test.go ----

fn no_host() -> (BTreeSet<String>, HostInterfaceAddrs) {
    (BTreeSet::new(), HostInterfaceAddrs::new())
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn normalize_and_validate_rule_allows_userspace_ipv6_tcp() {
    let (known, host) = no_host();
    for (name, in_ip, out_ip) in [("v4-to-v6", "0.0.0.0", "2001:db8::10"), ("v6-to-v4", "::", "192.0.2.10"), ("v6-to-v6", "2001:db8::1", "2001:db8::10")] {
        let (rule, issues) = normalize_and_validate_rule(rule(in_ip, 8080, out_ip, 80, "tcp"), "create", 1, false, &known, &host);
        assert!(issues.is_empty(), "{name}: {issues:?}");
        assert_eq!((rule.in_ip.as_str(), rule.out_ip.as_str()), (in_ip, out_ip), "{name}");
    }
}

// Labels travel in every poll of a list: characters count, not bytes, and a
// plugin's plan keeps forwarding whatever it wrote into its remark.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn labels_have_a_longest_length() {
    let (known, host) = no_host();
    let labelled = |remark: usize, tag: usize| Rule { remark: "长".repeat(remark), tag: "标".repeat(tag), ..rule("0.0.0.0", 8080, "192.0.2.10", 80, "tcp") };
    let check = |remark, tag, scope: &str| normalize_and_validate_rule(labelled(remark, tag), scope, 1, false, &known, &host).1;
    assert!(check(MAX_REMARK_CHARS, MAX_LABEL_CHARS, "create").is_empty());
    let issues = check(MAX_REMARK_CHARS + 1, MAX_LABEL_CHARS + 1, "create");
    let found: Vec<_> = issues.iter().map(|issue| (issue.field.as_str(), issue.message.as_str())).collect();
    assert_eq!(found, [("remark", "must be at most 500 characters"), ("tag", "must be at most 100 characters")]);
    assert!(check(MAX_REMARK_CHARS + 1, 0, "plugin").is_empty());

    let pr = PortRange { in_ip: "0.0.0.0".into(), start_port: 1, end_port: 2, out_ip: "192.0.2.1".into(), remark: "r".repeat(MAX_REMARK_CHARS + 1), ..Default::default() };
    assert_eq!(normalize_and_validate_range(pr, false, &known, &host).1, "remark must be at most 500 characters");
    #[cfg(feature = "sites")]
    {
        let site = Site { domain: "example.com".into(), backend_ip: "192.0.2.1".into(), backend_http: 80, tag: "t".repeat(MAX_LABEL_CHARS + 1), ..Default::default() };
        assert_eq!(normalize_and_validate_site(site, false, &known, &host).1, "tag must be at most 100 characters");
    }
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn normalize_and_validate_rule_ipv6_checks() {
    let (known, host) = no_host();
    let (_, issues) = normalize_and_validate_rule(Rule { transparent: true, ..rule("::", 8080, "2001:db8::20", 80, "tcp") }, "create", 1, false, &known, &host);
    assert!(has_validation_message(&issues, "transparent mode currently supports only IPv4 rules"), "{issues:?}");

    let (out, issues) = normalize_and_validate_rule(rule("::", 5353, "2001:db8::20", 5353, "udp"), "create", 1, false, &known, &host);
    assert!(issues.is_empty() && out.in_ip == "::" && out.out_ip == "2001:db8::20", "{issues:?}");

    let (out, issues) =
        normalize_and_validate_rule(Rule { engine_preference: "userspace".into(), ..rule("0.0.0.0", 8080, "192.0.2.10", 80, "tcp") }, "create", 1, false, &known, &host);
    assert!(issues.is_empty() && out.engine_preference == "userspace", "{issues:?}");
    let (_, issues) =
        normalize_and_validate_rule(Rule { engine_preference: "invalid".into(), ..rule("0.0.0.0", 8080, "192.0.2.10", 80, "tcp") }, "create", 1, false, &known, &host);
    assert!(has_validation_message(&issues, "must be auto, userspace, or kernel"), "{issues:?}");

    let host6 = addrs(&[("eth1", &["2001:db8::2"])]);
    let raw = Rule { in_interface: "eth0".into(), out_interface: "eth1".into(), out_source_ip: "2001:db8::2".into(), ..rule("0.0.0.0", 8080, "2001:db8::20", 80, "tcp") };
    let (out, issues) = normalize_and_validate_rule(raw, "create", 1, false, &ifaces(&["eth0", "eth1"]), &host6);
    assert!(issues.is_empty() && out.out_source_ip == "2001:db8::2", "{issues:?}");
    let raw = Rule { out_source_ip: "192.0.2.10".into(), ..rule("0.0.0.0", 8080, "2001:db8::20", 80, "tcp") };
    let (_, issues) = normalize_and_validate_rule(raw, "create", 1, false, &known, &host);
    assert!(has_validation_message(&issues, "must match outbound IP address family"), "{issues:?}");
}

#[cfg(feature = "sites")]
#[test]
fn normalize_and_validate_site_allows_ipv6() {
    let (known, host) = no_host();
    let site = Site { domain: "example.com".into(), listen_ip: "::".into(), backend_ip: "2001:db8::30".into(), backend_http: 8080, ..Default::default() };
    let (site, message) = normalize_and_validate_site(site, false, &known, &host);
    assert!(message.is_empty() && site.listen_ip == "::" && site.backend_ip == "2001:db8::30", "{message}");

    let host6 = addrs(&[("eth1", &["2001:db8::2"])]);
    let site = Site {
        domain: "example.com".into(),
        listen_ip: "0.0.0.0".into(),
        backend_ip: "2001:db8::30".into(),
        backend_source_ip: "2001:db8::2".into(),
        backend_http: 8080,
        ..Default::default()
    };
    let (site, message) = normalize_and_validate_site(site, false, &ifaces(&["eth1"]), &host6);
    assert!(message.is_empty() && site.backend_source_ip == "2001:db8::2", "{message}");
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn normalize_and_validate_range_allows_ipv6() {
    let (known, host) = no_host();
    for protocol in ["tcp", "udp"] {
        let pr = PortRange {
            in_ip: "::".into(),
            start_port: 10000,
            end_port: 10010,
            out_ip: "2001:db8::40".into(),
            out_start_port: 20000,
            protocol: protocol.into(),
            ..Default::default()
        };
        let (pr, message) = normalize_and_validate_range(pr, false, &known, &host);
        assert!(message.is_empty() && pr.in_ip == "::" && pr.out_ip == "2001:db8::40", "{protocol}: {message}");
    }

    let host6 = addrs(&[("eth1", &["2001:db8::2"])]);
    let pr = PortRange {
        in_ip: "::".into(),
        start_port: 10000,
        end_port: 10010,
        out_interface: "eth1".into(),
        out_ip: "2001:db8::40".into(),
        out_source_ip: "2001:db8::2".into(),
        out_start_port: 20000,
        protocol: "tcp".into(),
        ..Default::default()
    };
    let (pr, message) = normalize_and_validate_range(pr, false, &ifaces(&["eth1"]), &host6);
    assert!(message.is_empty() && pr.out_source_ip == "2001:db8::2", "{message}");
}

#[test]
fn rule_ips_overlap_separates_ipv4_and_ipv6() {
    assert!(!rule_ips_overlap("0.0.0.0", "::"));
    assert!(rule_ips_overlap("::", "2001:db8::1"));
    assert!(rule_ips_overlap("0.0.0.0", "192.0.2.10"));
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn prepare_rule_batch_allows_separate_ipv4_and_ipv6_listeners() {
    let db = open_test_db();
    let site = Site { domain: "example.com".into(), listen_ip: "::".into(), backend_ip: "2001:db8::10".into(), backend_http: 8080, enabled: true, ..Default::default() };
    db_add_site(&db.db, &site).unwrap();
    let (_, issues) = prepare_rule_batch(&db.db, &create(vec![rule("0.0.0.0", 80, "192.0.2.20", 80, "tcp")])).unwrap();
    assert!(issues.is_empty(), "{issues:?}");
}

// ---- userspace_loopback_test.go ----

fn rule_issues_mention(issues: &[RuleValidationIssue], field: &str, message: &str) -> bool {
    issues.iter().any(|issue| issue.field == field && issue.message.contains(message))
}

#[test]
fn validation_rejects_transparent_forwards_to_this_host() {
    let host = addrs(&[("vmbr1", &["198.18.0.1"])]);
    let known = ifaces(&["vmbr0", "vmbr1"]);
    for backend in ["127.0.0.1", "198.18.0.1"] {
        let mut r = Rule { transparent: true, ..rule("203.0.113.10", 80, backend, 8080, "tcp") };
        let (_, issues) = normalize_and_validate_rule(r.clone(), "create", 0, false, &known, &host);
        assert!(rule_issues_mention(&issues, "out_ip", TRANSPARENT_LOCAL_BACKEND_MESSAGE), "transparent rule to {backend}: {issues:?}");
        r.transparent = false;
        let (_, issues) = normalize_and_validate_rule(r, "create", 0, false, &known, &host);
        assert!(!rule_issues_mention(&issues, "out_ip", TRANSPARENT_LOCAL_BACKEND_MESSAGE), "full NAT rule to {backend}: {issues:?}");
        let pr = PortRange { in_ip: "203.0.113.10".into(), start_port: 80, end_port: 81, out_ip: backend.into(), protocol: "tcp".into(), transparent: true, ..Default::default() };
        let (_, message) = normalize_and_validate_range(pr, false, &known, &host);
        assert!(message.contains(TRANSPARENT_LOCAL_BACKEND_MESSAGE), "transparent range to {backend}: {message}");
        #[cfg(feature = "sites")]
        {
            let site = Site { domain: "example.test".into(), backend_ip: backend.into(), backend_http: 80, transparent: true, ..Default::default() };
            let (_, message) = normalize_and_validate_site(site, false, &known, &host);
            assert!(message.contains(TRANSPARENT_LOCAL_BACKEND_MESSAGE), "transparent site to {backend}: {message}");
        }
    }
    let r = Rule { in_interface: "vmbr0".into(), out_interface: "vmbr1".into(), transparent: true, ..rule("203.0.113.10", 80, "198.18.0.3", 8080, "tcp") };
    let (_, issues) = normalize_and_validate_rule(r, "create", 0, false, &known, &host);
    assert!(issues.is_empty(), "transparent rule to a guest: {issues:?}");
}

// ---- the helpers ----

#[test]
fn summarize_rule_issues_formats_like_go() {
    let issue = |scope: &str, index: i64, id: i64, field: &str| RuleValidationIssue { scope: scope.into(), index, id, field: field.into(), message: "m".into() };
    assert_eq!(summarize_rule_issues(&[]), "");
    assert_eq!(summarize_rule_issues(&[issue("create", 2, 7, "in_port")]), "create[2] in_port: m");
    assert_eq!(summarize_rule_issues(&[issue("toggle", 0, 7, "id")]), "toggle#7 id: m");
    assert_eq!(summarize_rule_issues(&[issue("request", 0, 0, "")]), "request: m");
    assert_eq!(egress_nat_validation_field("out_source_ip must be a valid IPv4 address"), "out_source_ip");
    assert_eq!(egress_nat_validation_field("id is required"), "id");
    assert_eq!(egress_nat_validation_field("parent_interface and out_interface are required"), "parent_interface");
    assert_eq!(egress_nat_validation_field("something else"), "egress_nat");
    assert_eq!(go_to_upper("tcp+udp"), "TCP+UDP");
    assert_eq!(go_to_upper("stra\u{df}e"), "STRA\u{df}E");
}
