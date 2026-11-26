//! Port of ipv6_assignment_test.go.

use veer_gocompat::json::GoSlice;

use super::*;
use crate::host_network::HostInterfaceAddress;

fn prefix(text: &str) -> IpNet {
    normalize_ipv6_prefix(text).unwrap_or_else(|err| panic!("normalizeIPv6Prefix({text:?}): {err:#}")).1
}

fn v6_address(ip: &str, cidr: &str) -> HostInterfaceAddress {
    HostInterfaceAddress { family: IP_FAMILY_IPV6.into(), ip: ip.into(), cidr: cidr.into(), prefix_len: 64 }
}

// TestClassifyIPv6AssignmentIntent.
#[test]
fn classify_ipv6_assignment_intent_matches_go() {
    for (name, text, kind, mode) in [
        ("single address", "2402:db8::10/128", IPV6_ASSIGNMENT_INTENT_SINGLE_ADDRESS, IPV6_ASSIGNMENT_ADDRESSING_STATIC),
        ("delegated /64", "2402:db8:1::/64", IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX, IPV6_ASSIGNMENT_ADDRESSING_SLAAC_RECOMMENDED),
        ("delegated /80", "2402:db8:1:100::/80", IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX, IPV6_ASSIGNMENT_ADDRESSING_MANUAL_DELEGATION),
    ] {
        let got = classify_ipv6_assignment_intent(Some(&prefix(text)));
        assert_eq!((got.kind.as_str(), got.addressing.as_str()), (kind, mode), "{name}");
    }
    let none = classify_ipv6_assignment_intent(None);
    assert_eq!((none.kind.as_str(), none.prefix_len), (IPV6_ASSIGNMENT_INTENT_DELEGATED_PREFIX, 0));
}

// TestRebaseIPv6PrefixWithinParent.
#[test]
fn rebase_ipv6_prefix_within_parent_keeps_host_and_subnet_bits() {
    for (name, stored, current, assigned, want) in [
        ("single address preserves host bits", "2402:db8:100::/64", "2402:db8:200::/64", "2402:db8:100::1234/128", "2402:db8:200::1234/128"),
        ("delegated prefix preserves subnet id", "2402:db8:100::/56", "2402:db8:200::/56", "2402:db8:100:23::/64", "2402:db8:200:23::/64"),
    ] {
        let got = rebase_ipv6_prefix_within_parent(Some(&prefix(stored)), Some(&prefix(current)), Some(&prefix(assigned))).unwrap();
        assert_eq!(got.to_string(), want, "{name}");
    }
}

// TestSelectCurrentIPv6ParentPrefixPrefersSamePrefixClass.
#[test]
fn select_current_ipv6_parent_prefix_prefers_same_prefix_class() {
    let iface = HostNetworkInterface {
        name: "eno1".into(),
        addresses: GoSlice::from_vec(vec![
            v6_address("240e:390:6cee:f541::1", "240e:390:6cee:f541::/64"),
            v6_address("fd7b:90b5:394d:1::1", "fd7b:90b5:394d:1::/64"),
        ]),
        ..Default::default()
    };
    let (text, got) = select_current_ipv6_parent_prefix(&iface, Some(&prefix("240e:390:6cee:f540::/64"))).unwrap();
    assert_eq!((text.as_str(), got.to_string().as_str()), ("240e:390:6cee:f541::/64", "240e:390:6cee:f541::/64"));
    let (text, got) = select_current_ipv6_parent_prefix(&iface, Some(&prefix("fd7b:90b5:394d::/64"))).unwrap();
    assert_eq!((text.as_str(), got.to_string().as_str()), ("fd7b:90b5:394d:1::/64", "fd7b:90b5:394d:1::/64"));
}

#[test]
fn select_current_ipv6_parent_prefix_reports_missing_and_ambiguous_prefixes() {
    let iface = HostNetworkInterface {
        name: "eno1".into(),
        addresses: GoSlice::from_vec(vec![v6_address("2001:db8:1::1", "2001:db8:1::/64"), v6_address("2001:db8:2::1", "2001:db8:2::/64")]),
        ..Default::default()
    };
    let err = select_current_ipv6_parent_prefix(&iface, Some(&prefix("2001:db8:3::/64"))).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "parent prefix 2001:db8:3::/64 is not present on eno1 and multiple current matching IPv6 /64 prefixes exist: 2001:db8:1::/64, 2001:db8:2::/64"
    );
    let err = select_current_ipv6_parent_prefix(&iface, Some(&prefix("2001:db8::/48"))).unwrap_err();
    assert_eq!(format!("{err:#}"), "parent prefix 2001:db8::/48 is not present on eno1 and no current matching IPv6 /48 prefix is available");
    assert_eq!(format!("{:#}", select_current_ipv6_parent_prefix(&iface, None).unwrap_err()), "parent prefix is required");
}

// TestResolveIPv6AssignmentsForCurrentHostRebasesEnabledAssignments.
#[test]
fn resolve_ipv6_assignments_for_current_host_rebases_enabled_assignments() {
    let items = vec![
        IPv6Assignment {
            id: 1,
            parent_interface: "eno1".into(),
            target_interface: "tap100i0".into(),
            parent_prefix: "240e:390:7681:a470::/64".into(),
            assigned_prefix: "240e:390:7681:a470::1234/128".into(),
            enabled: true,
            ..Default::default()
        },
        IPv6Assignment {
            id: 2,
            parent_interface: "eno1".into(),
            target_interface: "tap100i1".into(),
            parent_prefix: "240e:390:7681:a470::/64".into(),
            assigned_prefix: "240e:390:7681:a470::5678/128".into(),
            enabled: false,
            ..Default::default()
        },
    ];
    let ifaces = BTreeMap::from([(
        "eno1".to_string(),
        HostNetworkInterface {
            name: "eno1".into(),
            addresses: GoSlice::from_vec(vec![v6_address("240e:390:7685:3770::1", "240e:390:7685:3770::/64")]),
            ..Default::default()
        },
    )]);
    let (resolved, warnings) = resolve_ipv6_assignments_for_current_host(&items, &ifaces);
    assert!(warnings.is_empty(), "warnings = {warnings:?}");
    assert_eq!(resolved.len(), 2);
    assert_eq!((resolved[0].parent_prefix.as_str(), resolved[0].assigned_prefix.as_str()), ("240e:390:7685:3770::/64", "240e:390:7685:3770::1234/128"));
    assert_eq!((resolved[0].address.as_str(), resolved[0].prefix_len), ("240e:390:7685:3770::1234", 128));
    assert_eq!((resolved[1].parent_prefix.as_str(), resolved[1].assigned_prefix.as_str()), ("240e:390:7681:a470::/64", "240e:390:7681:a470::5678/128"));
}

// TestIPv6PrefixesOverlap.
#[test]
fn ipv6_prefixes_overlap_matches_go() {
    for (name, a, b, want) in [
        ("same prefix", "2001:db8::/64", "2001:db8::/64", true),
        ("delegated child overlaps parent", "2001:db8::/64", "2001:db8::1234/128", true),
        ("parent order reversed", "2001:db8::1234/128", "2001:db8::/64", true),
        ("different subnets do not overlap", "2001:db8::/64", "2001:db8:1::/64", false),
        ("different delegated prefixes do not overlap", "2001:db8:1::/80", "2001:db8:1:1::/80", false),
    ] {
        assert_eq!(ipv6_prefixes_overlap(Some(&prefix(a)), Some(&prefix(b))), want, "{name}");
    }
}

#[test]
fn legacy_prefix_and_validation_errors_match_go() {
    assert_eq!(normalize_ipv6_assignment_legacy_prefix("2001:db8::10", 0).unwrap().0, "2001:db8::10/128");
    assert_eq!(normalize_ipv6_assignment_legacy_prefix("2001:db8::10", 64).unwrap().0, "2001:db8::/64");
    let (result, field) = normalize_ipv6_assignment_requested_prefix(&IPv6Assignment { address: "2001:db8::10".into(), prefix_len: 129, ..Default::default() });
    assert_eq!((format!("{:#}", result.unwrap_err()).as_str(), field), ("must be between 1 and 128", "prefix_len"));
    let (result, field) = normalize_ipv6_assignment_requested_prefix(&IPv6Assignment { address: "10.0.0.1".into(), ..Default::default() });
    assert_eq!((format!("{:#}", result.unwrap_err()).as_str(), field), ("must be a valid IPv6 address", "address"));
    let (result, field) = normalize_ipv6_assignment_requested_prefix(&IPv6Assignment::default());
    assert_eq!((format!("{:#}", result.unwrap_err()).as_str(), field), ("is required", "assigned_prefix"));
    assert_eq!(format!("{:#}", normalize_specific_ipv6("::1").unwrap_err()), "must be a specific non-loopback IPv6 address");

    let mut item = IPv6Assignment { address: " 2001:DB8::20 ".into(), prefix_len: 0, remark: " lab ".into(), ..Default::default() };
    hydrate_ipv6_assignment_compatibility_fields(&mut item);
    assert_eq!((item.assigned_prefix.as_str(), item.address.as_str(), item.prefix_len, item.remark.as_str()), ("2001:db8::20/128", "2001:db8::20", 128, "lab"));
}

#[test]
fn normalize_and_validate_reports_go_issues() {
    let ifaces = BTreeMap::from([(
        "eno1".to_string(),
        HostNetworkInterface {
            name: "eno1".into(),
            addresses: GoSlice::from_vec(vec![v6_address("2001:db8::1", "2001:db8::/48")]),
            ..Default::default()
        },
    )]);
    let hosts: Vec<HostNetworkInterface> = ifaces.values().cloned().collect();
    let existing = vec![IPv6Assignment { id: 4, assigned_prefix: "2001:db8::/64".into(), enabled: true, ..Default::default() }];
    let (item, issues) = normalize_and_validate_ipv6_assignment(
        IPv6Assignment { id: 3, parent_interface: "eno1".into(), target_interface: "eno1".into(), parent_prefix: "2001:db8::/48".into(), assigned_prefix: "2001:db8::1/128".into(), ..Default::default() },
        "create",
        false,
        &ifaces,
        &hosts,
        &existing,
    );
    let got: Vec<(String, String)> = issues.iter().map(|i| (i.field.clone(), i.message.clone())).collect();
    assert_eq!(
        got,
        vec![
            ("id".to_string(), "must be omitted when creating an ipv6 assignment".to_string()),
            ("target_interface".to_string(), "must be different from parent_interface".to_string()),
            ("address".to_string(), "is already assigned on the host".to_string()),
            ("assigned_prefix".to_string(), "overlaps with ipv6 assignment #4".to_string()),
        ]
    );
    assert!(issues.iter().all(|i| i.scope == "create" && i.id == 3));
    assert_eq!((item.address.as_str(), item.prefix_len), ("2001:db8::1", 128));
}
