//! kernel_runtime_xdp_linux_test.go and kernel_runtime_xdp_offload_target_linux_test.go,
//! with the XDP cases of kernel_attachment_vanished_linux_test.go
//! (TestWithoutGoneXDPLinksSplitsInterfaces), kernel_program_id_linux_test.go,
//! kernel_port_validation_linux_test.go, kernel_embedded_load_smoke_linux_test.go,
//! kernel_flow_purge_retry_linux_test.go, kernel_runtime_capability_linux_test.go,
//! kernel_runtime_view_linux_test.go and kernel_tcp_idle_timeout_linux_test.go.
//! TestXDPPluginAttachOrderPrefersDriverMode tests group 3c-9's
//! `xdpPluginAttachOrder` and moves with it.
//!
//! Tests named `root_*` need root and a private network namespace and are
//! `#[ignore]`d; run them on the test box with `--ignored root_`. Tests
//! ignored with a `RIIR-NEEDS(<group>)` reason reach a stub of that group.

use std::process::Command;

use veer_ebpf::asm::Instruction;
use veer_ebpf::spec::{MapSection, MapSpec};
use veer_ebpf::{PinType, ProgramSpec, ProgramType};

use super::*;
use crate::ip_family::{parse_ip_literal, KERNEL_DEFAULT_NAT_PORT_MIN};
use crate::kernel_map_abi_linux::set_present_kernel_map_abi_sizes_for_test;
use crate::kernel_nat_port_window_linux::with_host_ephemeral_port_range_for_test;
use crate::kernel_prepared_rule::kernel_prepared_addr_from_ip;
use crate::kernel_runtime_linux::{TcNATPortKeyV4, TcNATPortValue};
use crate::kernel_runtime_xdp_bridge_linux::{
    lookup_bridge_fdb_port, lookup_bridge_neighbor_mac, lookup_bridge_neighbor_target, resolve_bridge_member_link,
};

fn link(kind: netlink::LinkKind, index: i32, master_index: i32) -> Link {
    let mut attrs = netlink::LinkAttrs::new();
    attrs.index = index;
    attrs.master_index = master_index;
    Link::new(attrs, kind)
}

fn device(index: i32, master_index: i32) -> Link {
    link(netlink::LinkKind::Device, index, master_index)
}

fn veth(index: i32) -> Link {
    link(netlink::LinkKind::Veth(Default::default()), index, 0)
}

#[test]
fn egress_nat_stays_on_tc_while_the_device_table_is_on() {
    let rule = Rule { id: 9, in_ip: "0.0.0.0".into(), protocol: "tcp".into(), ..Default::default() };
    let opts = XdpPrepareOptions { device_table: true, ..Default::default() };
    let err = prepare_xdp_egress_nat_rule(&rule, &opts, &veth(1), &veth(2)).unwrap_err();
    assert_eq!(format!("{err:#}"), XDP_EGRESS_NAT_DEVICE_TABLE_REASON);
    let opts = XdpPrepareOptions { tcp_latency: true, ..Default::default() };
    let err = prepare_xdp_egress_nat_rule(&rule, &opts, &veth(1), &veth(2)).unwrap_err();
    assert_eq!(format!("{err:#}"), XDP_EGRESS_NAT_TCP_LATENCY_REASON);
}

fn addr(literal: &str, family: &str) -> KernelPreparedAddr {
    kernel_prepared_addr_from_ip(parse_ip_literal(literal).as_ref(), family).unwrap()
}

#[test]
fn map_mirrors_match_the_c_layouts() {
    use std::mem::size_of;
    assert_eq!(size_of::<XdpRuleValueV4>(), 40);
    assert_eq!(size_of::<XdpRuleValueV6>(), 64);
    assert_eq!(size_of::<XdpFlowValueV4>(), 72);
    assert_eq!(XDP_FLOW_MIGRATION_FLAG_V4_OLD, 0x1);
    assert_eq!(XDP_FLOW_MIGRATION_FLAG_V6_OLD, 0x2);
}

// TestPrepareXDPKernelRulesDoesNotPreReject{FullNAT,EgressNATTCP,EgressNATFullCone,EgressNATICMP}.
#[test]
fn prepare_xdp_kernel_rules_does_not_pre_reject() {
    let forward = Rule {
        id: 1,
        in_interface: "missing-in".into(),
        in_ip: "192.0.2.10".into(),
        in_port: 8443,
        out_interface: "missing-out".into(),
        out_ip: "198.51.100.20".into(),
        out_port: 443,
        out_source_ip: "198.51.100.30".into(),
        protocol: "tcp".into(),
        ..Default::default()
    };
    let egress = |protocol: &str, nat_type: &str| Rule {
        id: 1,
        in_interface: "missing-in".into(),
        in_ip: "0.0.0.0".into(),
        out_interface: "missing-out".into(),
        out_ip: "0.0.0.0".into(),
        out_source_ip: "198.51.100.30".into(),
        protocol: protocol.into(),
        kernel_mode: "egress_nat".into(),
        kernel_nat_type: nat_type.into(),
        ..Default::default()
    };
    for (rule, old_gate) in [
        (forward, "supports only transparent rules"),
        (egress("tcp", EGRESS_NAT_TYPE_SYMMETRIC), "does not support egress nat takeover"),
        (egress("udp", EGRESS_NAT_TYPE_FULL_CONE), "supports only symmetric egress nat takeover"),
        (egress("icmp", EGRESS_NAT_TYPE_SYMMETRIC), "supports only single-protocol TCP/UDP"),
    ] {
        let out = prepare_xdp_kernel_rules(&[rule.clone()], &XdpPrepareOptions::default(), &[], false);
        let result = out.results.get(&rule.id).expect("a prepare result");
        assert!(!result.error.is_empty(), "want a failure from interface resolution");
        assert!(!result.error.contains(old_gate), "{} hit the old gate", result.error);
        assert!(result.error.contains("resolve inbound interface \"missing-in\""), "{}", result.error);
        assert!(out.prepared.is_empty());
    }
}

// TestXDPUnsupportedEgressNATInboundReason.
#[test]
fn xdp_unsupported_egress_nat_inbound_reason_rejects_bridge_ports() {
    assert_eq!(xdp_unsupported_egress_nat_inbound_reason(&device(1, 0)), "");
    assert!(xdp_unsupported_egress_nat_inbound_reason(&device(2, 10)).contains("bridge-enslaved inbound interfaces"));
}

// TestXDPVethNATRedirectGuardReasonForRelease{,AllowsModernKernel}.
#[test]
fn xdp_veth_nat_redirect_guard_reason_for_release_follows_go() {
    let reason = xdp_veth_nat_redirect_guard_reason_for_release("5.10.0-39-amd64");
    assert!(reason.contains("nat redirect over veth is disabled"), "{reason}");
    assert!(reason.contains("kernel 5.11+"), "{reason}");
    assert_eq!(reason, "xdp dataplane nat redirect over veth is disabled on 5.10.0-39-amd64; use tc or upgrade to kernel 5.11+");
    assert_eq!(xdp_veth_nat_redirect_guard_reason_for_release("6.1.0-17-amd64"), "");
    assert_eq!(xdp_veth_nat_redirect_guard_reason_for_release("5.11.0"), "");
    assert_eq!(xdp_veth_nat_redirect_guard_reason_for_release("4.19"), "xdp dataplane nat redirect over veth is disabled on 4.19; use tc or upgrade to kernel 5.11+");
    assert_eq!(xdp_veth_nat_redirect_guard_reason_for_release("garbage"), "");
    // Non-veth links never consult the release.
    assert_eq!(xdp_veth_nat_redirect_guard_reason(&device(1, 0), &device(2, 0)), "");
}

#[test]
fn parse_kernel_release_major_minor_follows_strconv() {
    assert_eq!(parse_kernel_release_major_minor(" 6.12.117+deb12-cloud-amd64 "), Some((6, 12)));
    assert_eq!(parse_kernel_release_major_minor("5.4"), Some((5, 4)));
    assert_eq!(parse_kernel_release_major_minor("+5.10rc1"), Some((5, 10)));
    assert_eq!(parse_kernel_release_major_minor("-5.10"), Some((-5, 10)));
    for bad in ["", ".1", "5", "5.", "5.x", "a.1", "99999999999999999999.1"] {
        assert_eq!(parse_kernel_release_major_minor(bad), None, "{bad:?}");
    }
}

// TestXDPPreferGenericAttach.
#[test]
fn xdp_prefer_generic_attach_for_veth_and_bridge_ports() {
    assert!(xdp_prefer_generic_attach(&veth(1)), "veth");
    assert!(xdp_prefer_generic_attach(&device(2, 10)), "bridge slave");
    assert!(!xdp_prefer_generic_attach(&device(3, 0)), "device");
}

// TestXDPPreparedRulesNeedGenericOffloadGuard.
#[test]
fn xdp_prepared_rules_need_generic_offload_guard_for_tcp() {
    let rules = |protocol: &str| vec![PreparedXDPKernelRule { rule: Rule { protocol: protocol.into(), ..Default::default() }, ..Default::default() }];
    assert!(xdp_prepared_rules_need_generic_offload_guard(&rules("tcp")));
    assert!(!xdp_prepared_rules_need_generic_offload_guard(&rules("udp")));
    assert!(!xdp_prepared_rules_need_generic_offload_guard(&rules("icmp")));
}

// TestXDPGenericOffloadGuardAppliesOnlyToVeth.
#[test]
fn xdp_generic_offload_guard_applies_only_to_veth() {
    assert!(xdp_generic_offload_guard_applies(&veth(1)));
    assert!(!xdp_generic_offload_guard_applies(&device(2, 0)));
    assert!(!xdp_generic_offload_guard_applies(&link(netlink::LinkKind::Bridge(Default::default()), 3, 0)));
}

// TestXDPGenericOffloadTargetLabels.
#[test]
fn xdp_generic_offload_target_labels() {
    assert_eq!(XdpGenericOffloadTarget { namespace: String::new(), if_name: "eth0".into() }.label(), "eth0");
    assert_eq!(XdpGenericOffloadTarget { namespace: "ns0".into(), if_name: "veth0".into() }.label(), "ns0/veth0");
}

// TestXDPGenericOffloadFeatureUnsupported.
#[test]
fn xdp_generic_offload_feature_unsupported_follows_ethtool() {
    for text in ["Could not change any device features", "operation not supported", "feature not supported", "no change"] {
        assert!(xdp_generic_offload_feature_unsupported(text), "{text}");
    }
    assert!(!xdp_generic_offload_feature_unsupported("permission denied"));
}

#[test]
fn xdp_generic_offload_targets_need_a_name() {
    let err = xdp_generic_offload_targets(&device(1, 0)).unwrap_err();
    assert_eq!(format!("{err:#}"), "generic xdp offload guard: empty interface name");
    let err = disable_xdp_generic_unsafe_offloads(&device(1, 0)).unwrap_err();
    assert_eq!(format!("{err:#}"), "generic xdp offload guard: empty interface name");
    let target = XdpGenericOffloadTarget::default();
    assert_eq!(format!("{:#}", disable_xdp_generic_unsafe_offloads_on_target(&target).unwrap_err()), "generic xdp offload guard: empty interface name");
}

// TestKernelPreparedAddrIPv4Uint32.
#[test]
fn kernel_prepared_addr_ipv4_uint32() {
    let a = addr("198.51.100.20", IP_FAMILY_IPV4);
    let want = crate::ip_family::ipv4_bytes_to_uint32(parse_ip_literal("198.51.100.20").as_ref());
    assert_eq!(a.ipv4_uint32().unwrap(), want);
}

/// The embedded xdp object's spec; None (skipped) when it was not
/// embedded.
fn embedded_spec() -> Option<CollectionSpec> {
    if EMBEDDED_FORWARD_XDP_OBJECT.is_empty() {
        eprintln!("skipped: forward-xdp-bpf.o was not embedded");
        return None;
    }
    Some(CollectionSpec::from_bytes(&EMBEDDED_FORWARD_XDP_OBJECT.get()).expect("parse the embedded xdp object"))
}

/// A spec holding the named programs and maps only, like Go's
/// `&ebpf.CollectionSpec{...}` literals (maps of the given type, sizes 0).
fn spec_with(programs: &[&str], maps: &[(&str, MapType)]) -> Option<CollectionSpec> {
    let mut spec = embedded_spec()?;
    let template = spec.programs.values().next().expect("the object has programs").clone();
    spec.programs.clear();
    spec.maps.clear();
    for name in programs {
        let mut prog = template.clone();
        prog.name = name.to_string();
        spec.programs.insert(name.to_string(), prog);
    }
    for (name, map_type) in maps {
        spec.maps.insert(
            name.to_string(),
            MapSpec {
                name: name.to_string(),
                map_type: *map_type,
                key_size: 0,
                value_size: 0,
                max_entries: 0,
                flags: 0,
                pinning: PinType::NONE,
                contents: None,
                section: MapSection::Maps,
            },
        );
    }
    Some(spec)
}

const XDP_PROGRAMS: &[&str] = &[
    KERNEL_XDP_PROGRAM_NAME,
    KERNEL_XDP_PROGRAM_V4_NAME,
    KERNEL_XDP_PROGRAM_V6_NAME,
    KERNEL_XDP_PROGRAM_V4_TRANSPARENT_NAME,
    KERNEL_XDP_PROGRAM_V4_FULL_NAT_FORWARD_NAME,
    KERNEL_XDP_PROGRAM_V4_FULL_NAT_REPLY_NAME,
    KERNEL_XDP_PROGRAM_V6_FULL_NAT_FORWARD_NAME,
    KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME,
];

const BASE_SPEC_MAPS: &[(&str, MapType)] = &[
    (KERNEL_RULES_MAP_NAME_V4, MapType::UNSPECIFIED),
    (KERNEL_FLOWS_MAP_NAME_V4, MapType::HASH),
    (KERNEL_NAT_PORTS_MAP_NAME_V4, MapType::HASH),
    (KERNEL_NAT_CONFIG_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_STATS_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_OCCUPANCY_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_LOCAL_MAC_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_REDIRECT_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FIB_SCRATCH_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOW_SCRATCH_V4_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOW_AUX_SCRATCH_V4_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOW_SCRATCH_V6_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOW_AUX_SCRATCH_V6_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_DISPATCH_SCRATCH_V4_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_DISPATCH_SCRATCH_V6_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, MapType::UNSPECIFIED),
    (KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, MapType::HASH),
    (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4, MapType::HASH),
    (KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6, MapType::HASH),
];

// TestValidateXDPCollectionSpecRequiresIPv6MapSet.
#[test]
fn validate_xdp_collection_spec_requires_the_ipv6_map_set() {
    let Some(mut spec) = spec_with(XDP_PROGRAMS, BASE_SPEC_MAPS) else { return };
    let err = validate_xdp_collection_spec(Some(&spec)).unwrap_err();
    assert_eq!(format!("{err:#}"), "embedded xdp eBPF object is missing map \"rules_v6\"");

    let Some(more) = spec_with(
        &[],
        &[
            (KERNEL_RULES_MAP_NAME_V6, MapType::UNSPECIFIED),
            (KERNEL_FLOWS_MAP_NAME_V6, MapType::HASH),
            (KERNEL_NAT_PORTS_MAP_NAME_V6, MapType::HASH),
            (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, MapType::HASH),
            (KERNEL_NAT_PEERS_MAP_NAME_V4, MapType::HASH),
            (KERNEL_NAT_PEERS_MAP_NAME_V6, MapType::HASH),
            (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, MapType::HASH),
            (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, MapType::HASH),
        ],
    ) else {
        return;
    };
    spec.maps.extend(more.maps);
    set_present_kernel_map_abi_sizes_for_test(&mut spec, &xdp_kernel_map_abi_contracts());
    validate_xdp_collection_spec(Some(&spec)).expect("the dual-stack map set validates");

    assert_eq!(format!("{:#}", validate_xdp_collection_spec(None).unwrap_err()), "embedded xdp eBPF object is missing");
    let mut no_program = spec.clone();
    no_program.programs.remove(KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME);
    assert_eq!(
        format!("{:#}", validate_xdp_collection_spec(Some(&no_program)).unwrap_err()),
        "embedded xdp eBPF object is missing program \"forward_xdp_v6_fullnat_reply\""
    );
    let mut no_peers = spec.clone();
    no_peers.maps.remove(KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6);
    assert_eq!(
        format!("{:#}", validate_xdp_collection_spec(Some(&no_peers)).unwrap_err()),
        "embedded xdp eBPF object is missing map \"nat_peers_old_v6\""
    );
    let mut stale = spec.clone();
    stale.maps.get_mut(KERNEL_RULES_MAP_NAME_V4).unwrap().value_size = 56;
    assert!(format!("{:#}", validate_xdp_collection_spec(Some(&stale)).unwrap_err()).contains("ABI mismatch"));
}

// TestValidateXDPCollectionSpecRejectsLRUFlowBanks.
#[test]
fn validate_xdp_collection_spec_rejects_lru_flow_banks() {
    let mut maps: Vec<(&str, MapType)> = BASE_SPEC_MAPS.to_vec();
    maps[1].1 = MapType::LRU_HASH;
    maps.extend([
        (KERNEL_RULES_MAP_NAME_V6, MapType::UNSPECIFIED),
        (KERNEL_FLOWS_MAP_NAME_V6, MapType::HASH),
        (KERNEL_NAT_PORTS_MAP_NAME_V6, MapType::HASH),
        (KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6, MapType::HASH),
        (KERNEL_NAT_PEERS_MAP_NAME_V4, MapType::HASH),
        (KERNEL_NAT_PEERS_MAP_NAME_V6, MapType::HASH),
        (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V4, MapType::HASH),
        (KERNEL_TC_NAT_PEERS_OLD_MAP_NAME_V6, MapType::HASH),
    ]);
    let Some(spec) = spec_with(XDP_PROGRAMS, &maps) else { return };
    let err = validate_xdp_collection_spec(Some(&spec)).unwrap_err();
    assert_eq!(format!("{err:#}"), "embedded xdp eBPF object map \"flows_v4\" has type LRUHash, want Hash");
}

// TestLoadEmbeddedXDPCollectionSpecUsesHashFlowBanks.
#[test]
fn load_embedded_xdp_collection_spec_uses_hash_flow_banks() {
    if embedded_spec().is_none() {
        return;
    }
    for enable_traffic_stats in [false, true] {
        let spec = load_embedded_xdp_collection_spec(enable_traffic_stats).expect("load the embedded spec");
        validate_xdp_collection_spec(Some(&spec)).expect("the embedded spec validates");
        for name in [
            KERNEL_FLOWS_MAP_NAME_V4,
            KERNEL_NAT_PORTS_MAP_NAME_V4,
            KERNEL_FLOWS_MAP_NAME_V6,
            KERNEL_NAT_PORTS_MAP_NAME_V6,
            KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
            KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
        ] {
            assert_eq!(spec.maps[name].map_type, MapType::HASH, "{enable_traffic_stats} {name}");
        }
        assert_eq!(spec.maps[KERNEL_NAT_CONFIG_MAP_NAME].map_type, MapType::ARRAY);
        assert_eq!(spec.maps[KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME].map_type, MapType::PROGRAM_ARRAY);
        assert!(spec.maps[KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME].max_entries >= 7);
    }
    assert_eq!(
        format!("{:#}", load_xdp_collection_spec_from_bytes(&[], false).unwrap_err()),
        "embedded xdp eBPF object is empty; build internal/app/ebpf/forward-xdp-bpf.o before compiling"
    );
    assert!(format!("{:#}", load_xdp_collection_spec_from_bytes(b"not an elf", false).unwrap_err()).starts_with("load embedded xdp eBPF object: "));
}

// kernel_load_settings_linux_test.go TestEmbeddedObjectsFoldEveryTrafficStatsRead and
// kernel_map_abi_linux_test.go TestEmbeddedKernelMapABIs (the xdp object).
#[test]
fn embedded_xdp_object_folds_the_setting_and_matches_the_map_abis() {
    if embedded_spec().is_none() {
        return;
    }
    for enable in [false, true] {
        let mut spec = CollectionSpec::from_bytes(&EMBEDDED_FORWARD_XDP_OBJECT.get()).unwrap();
        let settings = crate::kernel_load_settings_linux::KernelLoadSettings::traffic_stats(enable);
        let folded = spec.set_kernel_load_settings(settings).unwrap();
        assert!(folded > 0, "no read of the setting was folded");
        assert_eq!(spec.set_kernel_load_settings(settings).unwrap(), 0, "a second fold found reads left");
        let spec = load_embedded_xdp_collection_spec(enable).unwrap();
        crate::kernel_map_abi_linux::validate_kernel_map_abi_contracts(Some(&spec), "xdp", &xdp_kernel_map_abi_contracts()).unwrap();
    }
}

// TestBuildPreparedXDPKernelRuleBatchesSplitsFamilies.
#[test]
fn build_prepared_xdp_kernel_rule_batches_splits_families() {
    let prepared = vec![
        PreparedXDPKernelRule {
            rule: Rule { id: 1, in_ip: "192.0.2.10".into(), out_ip: "198.51.100.20".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec {
                family: IP_FAMILY_IPV4.into(),
                dst_addr: kernel_prepared_addr_from_ipv4_uint32(0xc000020a),
                backend_addr: kernel_prepared_addr_from_ipv4_uint32(0xc6336414),
                ..Default::default()
            },
            key_v4: TcRuleKeyV4 { if_index: 2, dst_port: 80, proto: 6, ..Default::default() },
            value_v4: XdpRuleValueV4 { rule_id: 1, backend_addr: 0xc6336414, backend_port: 8080, out_if_index: 3, ..Default::default() },
            ..Default::default()
        },
        PreparedXDPKernelRule {
            rule: Rule { id: 2, in_ip: "2001:db8::10".into(), out_ip: "2001:db8::20".into(), ..Default::default() },
            spec: KernelPreparedRuleSpec {
                family: IP_FAMILY_IPV6.into(),
                dst_addr: addr("2001:db8::10", IP_FAMILY_IPV6),
                backend_addr: addr("2001:db8::20", IP_FAMILY_IPV6),
                ..Default::default()
            },
            key_v6: TcRuleKeyV6 { if_index: 5, dst_port: 443, proto: 17, ..Default::default() },
            value_v6: XdpRuleValueV6 {
                rule_id: 2,
                backend_addr: addr("2001:db8::20", IP_FAMILY_IPV6).0,
                backend_port: 8443,
                out_if_index: 6,
                ..Default::default()
            },
            ..Default::default()
        },
    ];
    let batches = build_prepared_xdp_kernel_rule_batches(&prepared).unwrap();
    assert_eq!((batches.v4_keys.len(), batches.v4_values.len()), (1, 1));
    assert_eq!((batches.v6_keys.len(), batches.v6_values.len()), (1, 1));
    assert_eq!((batches.v4_values[0].rule_id, batches.v6_values[0].rule_id), (1, 2));
}

// TestPreparedXDPKernelRulesNeedNATMapForEveryNATRule.
#[test]
fn prepared_xdp_kernel_rules_need_nat_map_for_every_nat_rule() {
    let item = |rule: Rule, family: &str, v4_flags: u16, v6_flags: u16| PreparedXDPKernelRule {
        rule,
        spec: KernelPreparedRuleSpec { family: family.into(), ..Default::default() },
        value_v4: XdpRuleValueV4 { flags: v4_flags, ..Default::default() },
        value_v6: XdpRuleValueV6 { flags: v6_flags, ..Default::default() },
        ..Default::default()
    };
    let rule = |id, in_ip: &str, out_ip: &str, transparent| Rule { id, in_ip: in_ip.into(), out_ip: out_ip.into(), transparent, ..Default::default() };
    for (name, item, want) in [
        ("IPv6 full NAT", item(rule(1, "2001:db8::10", "2001:db8::20", false), IP_FAMILY_IPV6, 0, XDP_RULE_FLAG_FULL_NAT), true),
        // Shared NAT ports take class and peer entries for every IPv4 full
        // NAT and egress NAT rule, not only full cone ones.
        ("IPv4 full NAT", item(rule(2, "192.0.2.10", "198.51.100.20", false), IP_FAMILY_IPV4, XDP_RULE_FLAG_FULL_NAT, 0), true),
        (
            "IPv4 symmetric egress NAT",
            item(rule(3, "0.0.0.0", "0.0.0.0", false), IP_FAMILY_IPV4, XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_EGRESS_NAT, 0),
            true,
        ),
        ("IPv4 full cone only", item(rule(4, "0.0.0.0", "0.0.0.0", false), IP_FAMILY_IPV4, XDP_RULE_FLAG_FULL_CONE, 0), true),
        ("IPv4 transparent", item(rule(5, "192.0.2.10", "198.51.100.20", true), IP_FAMILY_IPV4, 0, 0), false),
        ("the other family's flags do not count", item(rule(6, "192.0.2.10", "198.51.100.20", false), IP_FAMILY_IPV4, 0, XDP_RULE_FLAG_FULL_NAT), false),
    ] {
        assert_eq!(prepared_xdp_kernel_rules_need_nat_map(&[item]), want, "{name}");
    }
}

// TestBuildXDPKernelLocalMACMapIncludesWildcardTransparentRule.
#[test]
fn build_xdp_kernel_local_mac_map_includes_wildcard_transparent_rule() {
    let ingress_mac = [0x02, 0, 0, 0, 0, 0x30];
    let prepared = vec![PreparedXDPKernelRule {
        rule: Rule { id: 1, in_ip: "0.0.0.0".into(), out_ip: "192.0.2.20".into(), transparent: true, ..Default::default() },
        in_if_index: 7,
        ingress_mac,
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
        ..Default::default()
    }];
    assert_eq!(build_xdp_kernel_local_mac_map(&prepared)[&7].mac, ingress_mac);
}

// TestXDPRuntimeNATStateForDecisionIncludesPreparedNATMapsWithoutLiveEntries.
#[test]
fn xdp_runtime_nat_state_for_decision_includes_prepared_nat_maps_without_live_entries() {
    let prepared = vec![PreparedXDPKernelRule {
        rule: Rule { id: 1, in_ip: "2001:db8::10".into(), out_ip: "2001:db8::20".into(), ..Default::default() },
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() },
        value_v6: XdpRuleValueV6 { flags: XDP_RULE_FLAG_FULL_NAT, ..Default::default() },
        ..Default::default()
    }];
    let (counts, use_nat_maps) =
        xdp_runtime_nat_state_for_decision(&prepared, &KernelRuntimeMapRefs::default(), KernelRuntimeMapCountSnapshot::default(), "test");
    assert!(use_nat_maps, "prepared NAT rules use the NAT maps");
    assert_eq!(counts.nat_entries, 0, "no live NAT state");
    let (_, use_nat_maps) =
        xdp_runtime_nat_state_for_decision(&[], &KernelRuntimeMapRefs::default(), KernelRuntimeMapCountSnapshot::default(), "test");
    assert!(!use_nat_maps);
    assert_eq!(xdp_exact_nat_entries_for_preservation(&KernelRuntimeMapRefs::default(), 7, "test"), 7, "a cached count wins");
}

// TestNewXDPKernelRuleRuntimeAllowsGenericAttachByDefault.
#[test]
fn new_xdp_kernel_rule_runtime_allows_generic_attach_by_default() {
    with_host_ephemeral_port_range_for_test(
        || Ok((32768, 60999)),
        || {
            let rt = new_xdp_kernel_rule_runtime(None);
            assert!(rt.conf.allow_generic_attach, "generic attach is on by default");
            // The default pool less Linux's default ephemeral range.
            assert_eq!((rt.conf.nat_port_min, rt.conf.nat_port_max), (KERNEL_DEFAULT_NAT_PORT_MIN, 32767));

            let rt = new_xdp_kernel_rule_runtime(Some(&Config { xdp_generic_setting: Some(Box::new(false)), ..Default::default() }));
            assert!(!rt.conf.allow_generic_attach, "xdp_generic=false");

            let rt = new_xdp_kernel_rule_runtime(Some(&Config { kernel_nat_port_min: 31000, kernel_nat_port_max: 41000, ..Default::default() }));
            assert_eq!((rt.conf.nat_port_min, rt.conf.nat_port_max), (31000, 32767));
        },
    );
}

#[test]
fn new_xdp_kernel_rule_runtime_takes_the_experimental_paths_and_limits() {
    let mut cfg = Config { kernel_rules_map_limit: 11, kernel_flows_map_limit: 22, kernel_nat_map_limit: 33, ..Default::default() };
    cfg.experimental.insert(EXPERIMENTAL_FEATURE_BRIDGE_XDP.into(), true);
    cfg.experimental.insert(EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC.into(), true);
    let rt = new_xdp_kernel_rule_runtime(Some(&cfg));
    assert_eq!(rt.conf.prepare_options, XdpPrepareOptions { enable_bridge: true, enable_traffic_stats: true, device_table: false, tcp_latency: false });
    let rt = new_xdp_kernel_rule_runtime(Some(&Config { device_table: true, tcp_latency: true, ..cfg.clone() }));
    assert!(rt.conf.prepare_options.device_table && rt.conf.prepare_options.tcp_latency);
    assert_eq!((rt.conf.rules_map_limit, rt.conf.flows_map_limit, rt.conf.nat_map_limit), (11, 22, 33));
    assert!(rt.as_engine_view().is_some() && rt.as_rule_support().is_some() && rt.as_reconcile_progress().is_some());
    assert!(rt.as_path_hold_releaser().is_none() && rt.as_with_plugin_catalog().is_none());
    assert!(!rt.reconcile_in_progress());
    assert!(rt.snapshot_assignments().is_empty());
    assert!(rt.attached_link_indexes().is_empty());
    assert!(rt.snapshot_stats().unwrap().by_rule_id.is_empty());
}

// kernel_tcp_idle_timeout_linux_test.go TestKernelRuntimeConstructorsPropagateFixedTCPIdleTimeout (the XDP half).
#[test]
fn xdp_runtime_constructor_propagates_fixed_tcp_idle_timeout() {
    let cfg = Config { kernel_tcp_established_idle_timeout_seconds: 7200, ..Default::default() };
    let rt = new_xdp_kernel_rule_runtime(Some(&cfg));
    let st = rt.state.lock();
    assert_eq!(st.tcp_idle_timeout.mode(), crate::config::KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED);
    assert_eq!(st.tcp_idle_timeout.effective_timeout_seconds(), 7200);
}

// TestXDPAttachOrderHonorsGenericExperiment.
#[test]
fn xdp_attach_order_honors_generic_experiment() {
    const DRV: u32 = tcnl::XDP_FLAGS_DRV_MODE;
    const SKB: u32 = tcnl::XDP_FLAGS_SKB_MODE;
    for (name, link, old, allow_generic, want) in [
        ("device defaults to driver only when generic disabled", device(1, 0), vec![], false, vec![DRV]),
        ("veth stays driver only when generic disabled", veth(2), vec![], false, vec![DRV]),
        ("veth prefers generic when explicitly enabled", veth(3), vec![], true, vec![SKB, DRV]),
        ("bridge slave prefers generic when explicitly enabled", device(5, 99), vec![], true, vec![SKB, DRV]),
        (
            "existing generic attachment stays preferred when explicitly enabled",
            device(4, 0),
            vec![XdpAttachment { ifindex: 4, flags: SKB }],
            true,
            vec![SKB, DRV],
        ),
        ("device prefers driver", device(6, 0), vec![], true, vec![DRV, SKB]),
        ("an existing driver attachment keeps the preference", veth(7), vec![XdpAttachment { ifindex: 7, flags: DRV }], true, vec![SKB, DRV]),
        ("other interfaces' attachments do not count", device(8, 0), vec![XdpAttachment { ifindex: 9, flags: SKB }], true, vec![DRV, SKB]),
    ] {
        assert_eq!(xdp_attach_order(&link, &old, allow_generic), want, "{name}");
    }
}

// TestXDPGenericAttachmentDisabledReason.
#[test]
fn xdp_generic_attachment_disabled_reason_follows_go() {
    assert_eq!(xdp_generic_attachment_disabled_reason(), "xdp dataplane generic/mixed attachment is disabled by xdp_generic=false");
}

// TestXDPModeSwitchAttachmentRequiredWhenExistingModeNotAllowed and
// TestXDPModeSwitchAttachmentSkippedWhenExistingModeStillAllowed.
#[test]
fn xdp_mode_switch_attachment_follows_the_attach_order() {
    const DRV: u32 = tcnl::XDP_FLAGS_DRV_MODE;
    const SKB: u32 = tcnl::XDP_FLAGS_SKB_MODE;
    let generic = XdpAttachment { ifindex: 7, flags: SKB };
    assert_eq!(xdp_mode_switch_attachment(&[generic], 7, &[DRV]), Some(generic), "generic->driver mode switch");
    assert_eq!(xdp_mode_switch_attachment(&[generic], 7, &[SKB, DRV]), None, "the existing mode remains allowed");
    assert_eq!(xdp_mode_switch_attachment(&[XdpAttachment { ifindex: 7, flags: DRV }], 8, &[SKB]), None, "unrelated interface");
    assert!(xdp_attach_mode_equal(DRV | tcnl::XDP_FLAGS_UPDATE_IF_NOEXIST, DRV));
    assert!(!xdp_attach_mode_equal(DRV, SKB));
}

// kernel_attachment_vanished_linux_test.go TestWithoutGoneXDPLinksSplitsInterfaces.
#[test]
fn without_gone_xdp_links_splits_interfaces() {
    let (kept, vanished) = without_gone_xdp_links(&[3, 4, 8], &|ifindex| ifindex == 4);
    assert_eq!((kept, vanished), (vec![3, 8], vec![4]));
}

#[test]
fn collect_xdp_interfaces_sorts_and_dedups_both_sides() {
    let item = |in_if_index, out_if_index| PreparedXDPKernelRule { in_if_index, out_if_index, ..Default::default() };
    assert_eq!(collect_xdp_interfaces(&[item(5, 3), item(3, 9), item(5, 9)]), vec![3, 5, 9]);
    assert!(collect_xdp_interfaces(&[]).is_empty());
}

#[test]
fn attachment_labels_follow_go() {
    const DRV: u32 = tcnl::XDP_FLAGS_DRV_MODE;
    const SKB: u32 = tcnl::XDP_FLAGS_SKB_MODE;
    assert_eq!(xdp_attach_flags_label(DRV), "driver");
    assert_eq!(xdp_attach_flags_label(SKB), "generic");
    assert_eq!(xdp_attach_flags_label(0), "flags=0");
    let att = |ifindex, flags| XdpAttachment { ifindex, flags };
    assert_eq!(describe_xdp_attachment_modes(&[]), "none");
    assert_eq!(describe_xdp_attachment_modes(&[att(1, SKB), att(2, SKB)]), "generic");
    assert_eq!(describe_xdp_attachment_modes(&[att(1, SKB), att(2, DRV), att(3, SKB)]), "driver=1, generic=2");
    assert_eq!(xdp_attachment_delete_count(&[], &[att(1, SKB)]), 0);
    assert_eq!(xdp_attachment_delete_count(&[att(1, SKB), att(2, DRV), att(3, SKB)], &[att(2, SKB)]), 2);
    assert_eq!(format_xdp_mac(&[0x02, 0xaa, 0, 0x0f, 0x10, 0xff]), "02:aa:00:0f:10:ff");
    assert_eq!(format_xdp_prepared_addr(&addr("198.51.100.20", IP_FAMILY_IPV4), IP_FAMILY_IPV4), "198.51.100.20");
    assert_eq!(format_xdp_prepared_addr(&addr("2001:db8::20", IP_FAMILY_IPV6), IP_FAMILY_IPV6), "2001:db8::20");
    assert_eq!(xdp_interface_label(0), "ifindex=0");
    assert_eq!(xdp_interface_label(-2), "ifindex=-2");
}

#[test]
fn snapshot_prepared_xdp_bridge_entries_logs_the_l2_plans() {
    let mut l2 = PreparedXDPKernelRule {
        rule: Rule { id: 9, in_ip: "192.0.2.10".into(), out_ip: "198.51.100.20".into(), ..Default::default() },
        spec: KernelPreparedRuleSpec {
            family: IP_FAMILY_IPV4.into(),
            backend_addr: addr("198.51.100.20", IP_FAMILY_IPV4),
            ..Default::default()
        },
        value_v4: XdpRuleValueV4 {
            flags: XDP_RULE_FLAG_PREPARED_L2 | XDP_RULE_FLAG_FULL_NAT,
            backend_port: 443,
            src_mac: [2, 0, 0, 0, 0, 1],
            dst_mac: [2, 0, 0, 0, 0, 2],
            ..Default::default()
        },
        ..Default::default()
    };
    let plain = PreparedXDPKernelRule { rule: Rule { id: 10, ..Default::default() }, ..Default::default() };
    let lines = snapshot_prepared_xdp_bridge_entries(&[l2.clone(), plain]);
    assert_eq!(
        lines.into_iter().collect::<Vec<_>>(),
        vec![
            "xdp dataplane rule 9 l2 plan: in_if=ifindex=0 out_if=ifindex=0 ingress_bridge=false egress_bridge=false prepared_l2=true backend=198.51.100.20:443 src_mac=02:00:00:00:00:01 dst_mac=02:00:00:00:00:02"
                .to_string()
        ]
    );
    l2.value_v4.flags = XDP_RULE_FLAG_BRIDGE_L2;
    l2.rule.kernel_log_kind = "range".into();
    l2.rule.kernel_log_owner_id = 4;
    let lines = snapshot_prepared_xdp_bridge_entries(&[l2]);
    assert!(lines.iter().next().unwrap().starts_with("xdp dataplane range 4 l2 plan: "));
    assert!(lines.iter().next().unwrap().contains("ingress_bridge=false egress_bridge=true prepared_l2=false"));
}

#[test]
fn sort_prepared_xdp_kernel_rules_follows_go() {
    let item = |id: i64, in_if_index: i64, in_port: i64, flags: u16| PreparedXDPKernelRule {
        rule: Rule { id, in_port, protocol: "tcp".into(), ..Default::default() },
        in_if_index,
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
        value_v4: XdpRuleValueV4 { flags, ..Default::default() },
        ..Default::default()
    };
    let v6 = PreparedXDPKernelRule {
        rule: Rule { id: 1, ..Default::default() },
        in_if_index: 2,
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() },
        ..Default::default()
    };
    let mut items = vec![item(5, 3, 80, 0), v6, item(4, 2, 443, 0), item(3, 2, 80, 1), item(2, 2, 80, 0), item(1, 2, 80, 0)];
    sort_prepared_xdp_kernel_rules(&mut items);
    let ids: Vec<i64> = items.iter().map(|item| item.rule.id).collect();
    // By interface, then family (ipv4 < ipv6), port, flags, rule ID.
    assert_eq!(ids, vec![1, 2, 3, 4, 1, 5]);
    assert_eq!(xdp_prepared_rule_family(&items[4]), IP_FAMILY_IPV6);
}

#[test]
fn xdp_prepared_rule_family_falls_back_to_the_addresses() {
    let item = |family: &str, in_ip: &str, out_ip: &str| PreparedXDPKernelRule {
        rule: Rule { in_ip: in_ip.into(), out_ip: out_ip.into(), ..Default::default() },
        spec: KernelPreparedRuleSpec { family: family.into(), ..Default::default() },
        ..Default::default()
    };
    assert_eq!(xdp_prepared_rule_family(&item("ipv6", "", "")), IP_FAMILY_IPV6);
    assert_eq!(xdp_prepared_rule_family(&item("", "2001:db8::1", "")), IP_FAMILY_IPV6);
    assert_eq!(xdp_prepared_rule_family(&item("", "", "2001:db8::1")), IP_FAMILY_IPV6);
    assert_eq!(xdp_prepared_rule_family(&item("", "", "")), IP_FAMILY_IPV4);
}

#[test]
fn prepared_xdp_kernel_rule_groups_pair_up_one_to_one() {
    let item = |id: i64| PreparedXDPKernelRule { rule: Rule { id, ..Default::default() }, ..Default::default() };
    let same_id = |a: &PreparedXDPKernelRule, b: &PreparedXDPKernelRule| a.rule.id == b.rule.id;
    assert!(prepared_xdp_kernel_rule_groups_equal_by(&[], &[], &same_id));
    assert!(prepared_xdp_kernel_rule_groups_equal_by(&[item(1), item(2)], &[item(2), item(1)], &same_id));
    assert!(!prepared_xdp_kernel_rule_groups_equal_by(&[item(1), item(1)], &[item(1), item(2)], &same_id));
    assert!(!prepared_xdp_kernel_rule_groups_equal_by(&[item(1)], &[item(1), item(1)], &same_id));
    assert!(collect_prepared_xdp_kernel_rule_flow_purge_targets(&[], &[item(1)]).is_empty());
}

// kernel_flow_purge_retry_linux_test.go TestStableKernelCandidateIDsAvoidTCAndXDPPurgeForUnchangedRule (the XDP half).
#[test]
fn stable_xdp_rule_avoids_a_purge() {
    let rule = Rule { id: 62, in_interface: "tap100i0".into(), protocol: "tcp".into(), kernel_mode: "egress_nat".into(), ..Default::default() };
    let old = PreparedXDPKernelRule {
        rule: rule.clone(),
        key_v4: TcRuleKeyV4 { if_index: 4, proto: 6, ..Default::default() },
        value_v4: XdpRuleValueV4 { rule_id: 62, out_if_index: 5, nat_addr: 7, ..Default::default() },
        ..Default::default()
    };
    assert!(collect_prepared_xdp_kernel_rule_flow_purge_targets(&[old.clone()], &[old]).is_empty());
}

// kernel_port_validation_linux_test.go TestKernelPreparersRejectPortTruncation (the XDP half).
#[test]
fn xdp_preparer_rejects_port_truncation() {
    for (in_port, out_port) in [(0, 22), (22, 0), (65536, 22), (22, 65536), (-1, 22)] {
        let rule = Rule { id: 1, in_ip: "127.0.0.1".into(), out_ip: "127.0.0.1".into(), in_port, out_port, protocol: "tcp".into(), ..Default::default() };
        let err = prepare_xdp_kernel_rule(&rule, &XdpPrepareOptions::default()).unwrap_err();
        assert_eq!(format!("{err:#}"), "ports must be between 1 and 65535", "XDP ports ({in_port}, {out_port})");
    }
}

// kernel_runtime_capability_linux_test.go TestXDPKernelRuntimeUnavailableWhenCapabilitiesMissing.
#[test]
fn xdp_kernel_runtime_unavailable_when_capabilities_missing() {
    use veer_sys::kernelcap::{CapabilityCheck, KernelCapabilities};
    let caps = KernelCapabilities {
        tc: CapabilityCheck { available: true, ..Default::default() },
        xdp_generic: CapabilityCheck { available: false, reason: "XDP generic dataplane unavailable: missing devmap hash".into() },
        ..Default::default()
    };
    crate::kernel_runtime_capability_linux::with_kernel_runtime_capabilities_for_test(caps, || {
        let rt = new_xdp_kernel_rule_runtime(Some(&Config::default()));
        let (available, reason) = KernelRuleRuntime::available(&rt);
        assert!(!available);
        assert!(reason.contains("missing devmap hash"), "{reason}");
    });
}

// kernel_runtime_view_linux_test.go TestSnapshotRuntimeViewInitializesEngineAvailabilityReason (the XDP half).
#[test]
fn snapshot_runtime_view_initializes_engine_availability_reason() {
    let rt = new_xdp_kernel_rule_runtime(Some(&Config::default()));
    let view = rt.snapshot_runtime_view_with_force(false);
    assert!(!go_trim_space(&view.available_reason).is_empty(), "xdp snapshot available_reason = empty");
    assert_eq!(view.name, KERNEL_ENGINE_XDP);
}

#[test]
fn kernel_program_errors_name_the_engine_and_the_hints() {
    let err = veer_ebpf::Error::msg("load program: operation not permitted".to_string());
    let msg = kernel_program_load_error("xdp", &err, None);
    assert!(msg.starts_with("create xdp kernel collection: load program: operation not permitted; check service capabilities CAP_BPF/CAP_NET_ADMIN/CAP_PERFMON and memlock limit ("), "{msg}");
    assert!(!msg.contains("memlock auto-raise unavailable"));
    let memlock = veer_ebpf::Error::msg("nope".to_string());
    assert!(kernel_program_load_error("xdp", &err, Some(&memlock)).ends_with("; memlock auto-raise unavailable: nope"));
    let msg = kernel_program_load_error("xdp", &veer_ebpf::Error::msg("x: prohibited for !root".to_string()), None);
    assert_eq!(msg, "create xdp kernel collection: x: prohibited for !root; kernel treated the loader as unprivileged, CAP_PERFMON or CAP_SYS_ADMIN may be missing");
    assert_eq!(kernel_program_load_error("xdp", &veer_ebpf::Error::msg("other".to_string()), None), "create xdp kernel collection: other");

    let reason = kernel_program_unavailable_reason("xdp", &err);
    assert_eq!(reason, format!("kernel xdp eBPF load is unavailable in the current service context on {}", kernel_release()));
    assert_eq!(kernel_program_unavailable_reason("xdp", &veer_ebpf::Error::msg("other".to_string())), "");
}

// ---- root: real maps, programs and interfaces ----

/// Runs a command of the test topology; panics with its output on failure.
fn run(args: &[&str]) {
    // A link left by an earlier run in this namespace (the topology uses
    // fixed names) would make `ip link add` fail with "File exists".
    if let ["ip", "link", "add", name, ..] = args {
        let _ = Command::new("ip").args(["link", "del", name]).output();
    }
    let out = Command::new(args[0]).args(&args[1..]).output().unwrap_or_else(|err| panic!("{args:?}: {err}"));
    assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

fn link_index(name: &str) -> i64 {
    netlink::link_by_name(name).unwrap_or_else(|err| panic!("{name}: {err:#}")).attrs().index as i64
}

fn new_map(name: &str, map_type: MapType, key_size: u32, value_size: u32, max_entries: u32) -> Map {
    let _ = veer_ebpf::features::remove_memlock();
    Map::new(&MapSpec {
        name: name.into(),
        map_type,
        key_size,
        value_size,
        max_entries,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::Maps,
    })
    .expect("create map")
}

/// A program returning `ret` (XDP_PASS is 2).
fn dummy_program(name: &str, program_type: ProgramType, ret: i32) -> Program {
    let _ = veer_ebpf::features::remove_memlock();
    let spec = ProgramSpec::new(name, program_type, AttachType::NONE, vec![Instruction::mov64_imm(0, ret), Instruction::exit()], "GPL");
    Program::new(&spec).expect("load a dummy program")
}

/// A collection of dummy programs and small maps under the given names
/// (Go's `&ebpf.Collection{...}` literals).
fn collection_with(programs: &[&str], maps: &[&str]) -> Collection {
    let mut coll = Collection::default();
    for name in programs {
        coll.programs.insert(name.to_string(), dummy_program(name, ProgramType::XDP, 2));
    }
    for name in maps {
        coll.maps.insert(name.to_string(), new_map(name, MapType::ARRAY, 4, 4, 1));
    }
    coll
}

// kernel_program_id_linux_test.go TestKernelProgramIDMatchesProgramInfo.
#[test]
#[ignore = "needs root"]
fn root_kernel_program_id_matches_program_info() {
    let _ = veer_ebpf::features::remove_memlock();
    let mut insns = vec![Instruction::mov64_imm(0, 0)];
    // BPF_ALU64 | BPF_ADD | BPF_K: a program about the size of a TC entry.
    insns.extend((0..4000).map(|_| Instruction::new(0x07, 0, 0, 0, 1)));
    insns.extend([Instruction::mov64_imm(0, 0), Instruction::exit()]);
    let prog = Program::new(&ProgramSpec::new("id_probe", ProgramType::SOCKET_FILTER, AttachType::NONE, insns, "GPL")).expect("load");
    let want = prog.info().unwrap().id().expect("the kernel reports program IDs");
    assert_eq!(kernel_program_id(Some(&prog)), want);
    assert_eq!(kernel_program_id(None), 0);
}

// TestLookupXDPCollectionPiecesRejectsIncompleteIPv6MapSet and
// TestLookupXDPCollectionPiecesIncludesLocalIPv4MapWhenPresent.
#[test]
#[ignore = "needs root"]
fn root_lookup_xdp_collection_pieces_checks_complete_sets() {
    let base = [
        KERNEL_RULES_MAP_NAME_V4,
        KERNEL_FLOWS_MAP_NAME_V4,
        KERNEL_NAT_PORTS_MAP_NAME_V4,
        KERNEL_NAT_CONFIG_MAP_NAME,
        KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4,
        KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4,
        KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME,
        KERNEL_LOCAL_MAC_MAP_NAME,
        KERNEL_XDP_REDIRECT_MAP_NAME,
        KERNEL_XDP_PROGRAM_CHAIN_MAP_NAME,
    ];
    let incomplete: Vec<&str> = base.iter().copied().chain([KERNEL_RULES_MAP_NAME_V6, KERNEL_NAT_PORTS_MAP_NAME_V6]).collect();
    let coll = collection_with(XDP_PROGRAMS, &incomplete);
    assert_eq!(format!("{:#}", lookup_xdp_collection_pieces(Some(&coll)).unwrap_err()), "xdp object has incomplete IPv6 map set");

    let all: Vec<&str> = base
        .iter()
        .copied()
        .chain([
            KERNEL_RULES_MAP_NAME_V6,
            KERNEL_FLOWS_MAP_NAME_V6,
            KERNEL_NAT_PORTS_MAP_NAME_V6,
            KERNEL_XDP_FLOWS_OLD_MAP_NAME_V6,
            KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V6,
            KERNEL_LOCAL_IPV4_MAP_NAME,
        ])
        .collect();
    let coll = collection_with(XDP_PROGRAMS, &all);
    let pieces = lookup_xdp_collection_pieces(Some(&coll)).unwrap();
    assert!(std::ptr::eq(pieces.local_ipv4s.unwrap(), &coll.maps[KERNEL_LOCAL_IPV4_MAP_NAME]));
    assert!(std::ptr::eq(pieces.nat_config_v4.unwrap(), &coll.maps[KERNEL_NAT_CONFIG_MAP_NAME]));
    assert!(pieces.nat_v6.is_some() && pieces.nat_old_v6.is_some() && pieces.local_macs.is_some());
    assert!(pieces.local_nets.is_none(), "optional maps stay unset");

    let coll = collection_with(&XDP_PROGRAMS[..7], &all);
    assert_eq!(format!("{:#}", lookup_xdp_collection_pieces(Some(&coll)).unwrap_err()), "xdp object is missing required program or maps");
    assert_eq!(format!("{:#}", lookup_xdp_collection_pieces(None).unwrap_err()), "xdp object is missing");
    assert_eq!(
        format!("{:#}", configure_xdp_program_chain(&XdpCollectionPieces::default()).unwrap_err()),
        "xdp object is missing program chain pieces"
    );
    assert_eq!(
        format!("{:#}", configure_xdp_flow_migration_state(&XdpCollectionPieces::default(), 1).unwrap_err()),
        "xdp object is missing flow migration state map"
    );
    assert_eq!(format!("{:#}", sync_xdp_redirect_map(None, &[1]).unwrap_err()), "xdp redirect map is nil");
    assert_eq!(xdp_collection_program(Some(&coll)).map(|prog| prog.name().to_string()), Some(KERNEL_XDP_PROGRAM_NAME.to_string()));
    assert!(xdp_collection_program(None).is_none());
}

// TestXDPExactNATEntriesForPreservationUsesExactCountWhenCacheIsZero and
// TestXDPRuntimeNATStateForDecisionUsesExactCountWhenCacheIsZero.
#[test]
#[ignore = "needs root"]
fn root_xdp_nat_decisions_use_the_exact_count_when_the_cache_is_zero() {
    use std::mem::size_of;
    let nat = new_map(KERNEL_NAT_PORTS_MAP_NAME_V4, MapType::HASH, size_of::<TcNATPortKeyV4>() as u32, size_of::<TcNATPortValue>() as u32, 16);
    nat.put(&TcNATPortKeyV4 { if_index: 3, nat_addr: 4, nat_port: 5, proto: 17, pad: 0 }, &TcNATPortValue { rule_id: 1, mode: 0, session_id: 1 })
        .unwrap();
    let refs = KernelRuntimeMapRefs { nat_v4: Some(&nat), ..Default::default() };
    assert_eq!(xdp_exact_nat_entries_for_preservation(&refs, 0, "test"), 1);
    let (counts, use_nat_maps) = xdp_runtime_nat_state_for_decision(&[], &refs, KernelRuntimeMapCountSnapshot::default(), "test");
    assert!(use_nat_maps);
    assert_eq!(counts.nat_entries, 1);
}

/// The embedded xdp object loaded with small maps, as
/// TestLoadEmbeddedKernelCollectionsSmoke sizes them.
fn load_embedded_smoke_collection(enable_traffic_stats: bool) -> Option<Collection> {
    embedded_spec()?;
    let _ = veer_ebpf::features::remove_memlock();
    let mut spec = load_embedded_xdp_collection_spec(enable_traffic_stats).expect("load the embedded spec");
    validate_xdp_collection_spec(Some(&spec)).expect("validate the embedded spec");
    veer_ebpf::capacity::apply_map_capacities(&mut spec, veer_ebpf::capacity::MapCapacities::SMOKE, true, &veer_ebpf::capacity::MapNames::kernel())
        .expect("size the maps");
    match Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())) {
        Ok(coll) => Some(coll),
        Err(err) => {
            for line in kernel_verifier_log_lines(&err) {
                eprintln!("{line}");
            }
            panic!("{}", kernel_program_load_error("xdp", &err, ensure_memlock()));
        }
    }
}

// kernel_embedded_load_smoke_linux_test.go TestLoadEmbeddedKernelCollectionsSmoke (xdp,
// xdp-stats), then the runtime's view of the loaded object: pieces, the
// program chain, the migration state, the redirect and rule maps.
#[test]
#[ignore = "needs root"]
fn root_embedded_xdp_collection_loads_and_takes_its_maps() {
    let Some(stats_coll) = load_embedded_smoke_collection(true) else { return };
    drop(stats_coll);
    let Some(coll) = load_embedded_smoke_collection(false) else { return };
    let pieces = lookup_xdp_collection_pieces(Some(&coll)).unwrap();
    assert!(pieces.local_ipv4s.is_some() && pieces.local_nets.is_some(), "the object has the local bypass maps");

    configure_xdp_program_chain(&pieces).unwrap();
    let chain = pieces.prog_chain.unwrap();
    for (slot, program) in [
        (XDP_PROGRAM_CHAIN_INDEX_V4, KERNEL_XDP_PROGRAM_V4_NAME),
        (XDP_PROGRAM_CHAIN_INDEX_V6, KERNEL_XDP_PROGRAM_V6_NAME),
        (XDP_PROGRAM_CHAIN_INDEX_V6_FULL_NAT_REPLY, KERNEL_XDP_PROGRAM_V6_FULL_NAT_REPLY_NAME),
    ] {
        let id: u32 = chain.lookup(&slot).unwrap();
        assert_eq!(id, coll.programs[program].id().unwrap(), "slot {slot}");
    }

    let refs = kernel_runtime_map_refs_from_collection(Some(&coll));
    assert_eq!(xdp_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0, "the old banks are empty");
    assert_eq!(xdp_old_flow_migration_flags_from_collection(Some(&coll)).unwrap(), 0);
    assert_eq!(xdp_old_flow_migration_flags_from_collection(None).unwrap(), 0);
    configure_xdp_flow_migration_state(&pieces, XDP_FLOW_MIGRATION_FLAG_V4_OLD | XDP_FLOW_MIGRATION_FLAG_V6_OLD | 0x8).unwrap();
    assert_eq!(pieces.flow_migration_state.unwrap().lookup::<u32, u32>(&0).unwrap(), 0xb);
    assert_eq!(xdp_effective_old_flow_migration_flags_from_runtime_map_refs(&refs).unwrap(), 0x3, "the state map wins, masked");

    // The redirect map holds exactly the required interfaces.
    let redirect = pieces.redirect_map.unwrap();
    veth_pair("xrd0", "xrd1");
    let lo = link_index("xrd0");
    sync_xdp_redirect_map(Some(redirect), &[lo, -1, 0]).unwrap();
    assert_eq!(redirect.lookup::<u32, u32>(&(lo as u32)).unwrap(), lo as u32);
    sync_xdp_redirect_map(Some(redirect), &[]).unwrap();
    assert!(redirect.lookup::<u32, u32>(&(lo as u32)).unwrap_err().is_key_not_exist());

    // Rule entries go to the map of their family and leave again.
    let v4 = PreparedXDPKernelRule {
        rule: Rule { id: 1, ..Default::default() },
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
        key_v4: TcRuleKeyV4 { if_index: 2, dst_addr: 0xc000020a, dst_port: 80, proto: 6, pad: 0 },
        value_v4: XdpRuleValueV4 { rule_id: 1, backend_port: 8080, revision: 5, ..Default::default() },
        ..Default::default()
    };
    let v6 = PreparedXDPKernelRule {
        rule: Rule { id: 2, ..Default::default() },
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), ..Default::default() },
        key_v6: TcRuleKeyV6 { if_index: 5, dst_addr: addr("2001:db8::10", IP_FAMILY_IPV6).0, dst_port: 443, proto: 17, pad: 0 },
        value_v6: XdpRuleValueV6 { rule_id: 2, backend_port: 8443, ..Default::default() },
        ..Default::default()
    };
    sync_prepared_xdp_kernel_rule_maps(&pieces, &[v4.clone(), v6.clone()]).unwrap();
    assert_eq!(pieces.rules_v4.unwrap().lookup::<TcRuleKeyV4, XdpRuleValueV4>(&v4.key_v4).unwrap(), v4.value_v4);
    assert_eq!(pieces.rules_v6.unwrap().lookup::<TcRuleKeyV6, XdpRuleValueV6>(&v6.key_v6).unwrap(), v6.value_v6);
    for item in [&v4, &v6] {
        delete_prepared_xdp_kernel_rule_map_entry(&pieces, item).unwrap();
        delete_prepared_xdp_kernel_rule_map_entry(&pieces, item).expect("a missing key is not an error");
    }
    assert!(pieces.rules_v4.unwrap().lookup::<TcRuleKeyV4, XdpRuleValueV4>(&v4.key_v4).unwrap_err().is_key_not_exist());

    // The NAT config takes the port window without flags.
    crate::kernel_runtime_linux::sync_kernel_nat_config_map(pieces.nat_config_v4, 20000, 29999, 0).unwrap();
    let config: crate::kernel_runtime_linux::TcNATConfigValueV4 = pieces.nat_config_v4.unwrap().lookup(&0u32).unwrap();
    assert_eq!((config.port_min, config.port_max, config.pad0), (20000, 29999, 0));
}

/// A veth pair `a`/`b`, both up.
fn veth_pair(a: &str, b: &str) {
    run(&["ip", "link", "add", a, "type", "veth", "peer", "name", b]);
    run(&["ip", "link", "set", a, "up"]);
    run(&["ip", "link", "set", b, "up"]);
}

// Attachment in generic mode on a veth (its preferred mode), health,
// detach, and the mode switch to driver mode with generic disabled.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_xdp_attach_detach_and_mode_switch_on_veth() {
    veth_pair("xatt0", "xatt1");
    let ifindex = link_index("xatt0");
    let first = dummy_program("xdp_pass_a", ProgramType::XDP, 2);
    let second = dummy_program("xdp_pass_b", ProgramType::XDP, 2);
    let (first_id, second_id) = (kernel_program_id(Some(&first)), kernel_program_id(Some(&second)));
    assert!(first_id != 0 && second_id != 0 && first_id != second_id);

    let mut st = XdpRuntimeState {
        conf: Arc::new(XdpRuntimeConf { allow_generic_attach: true, ..Default::default() }),
        ..Default::default()
    };
    let att = st.attach_program_locked(ifindex, &first, None, &[], false).unwrap();
    assert_eq!(att, XdpAttachment { ifindex, flags: tcnl::XDP_FLAGS_SKB_MODE }, "veth prefers generic mode");
    assert!(xdp_attachment_exists(&att, first_id));
    assert!(xdp_attachment_exists(&att, 0), "any program");
    assert!(!xdp_attachment_exists(&att, second_id), "another program");
    assert!(!xdp_attachment_exists(&XdpAttachment { ifindex, flags: tcnl::XDP_FLAGS_DRV_MODE }, first_id), "another mode");
    st.attachments = vec![att];
    st.program_id = first_id;
    assert!(st.attachments_healthy_locked(&[ifindex]));
    assert!(!st.attachments_healthy_locked(&[ifindex, 999]), "more interfaces than attachments");

    // Generic disabled: driver mode only. The interface holds the old
    // program in generic mode, so the runtime detaches it and retries.
    st.conf = Arc::new(XdpRuntimeConf { allow_generic_attach: false, ..Default::default() });
    let switched = st.attach_program_locked(ifindex, &second, Some(&first), &[att], false).unwrap();
    assert_eq!(switched, XdpAttachment { ifindex, flags: tcnl::XDP_FLAGS_DRV_MODE });
    assert!(xdp_attachment_exists(&switched, second_id));
    assert!(!xdp_attachment_exists(&att, second_id), "the generic attachment is gone");

    // A stale attachment on an interface the new set does not use goes;
    // the others stay.
    st.delete_stale_attachments_locked(&[switched], &[switched]);
    assert!(xdp_attachment_exists(&switched, second_id));
    st.delete_stale_attachments_locked(&[switched], &[]);
    assert!(!xdp_attachment_exists(&switched, 0));
    let again = st.attach_program_locked(ifindex, &second, None, &[], false).unwrap();
    st.discard_attachments_locked(&[again]);
    assert!(!xdp_attachment_exists(&again, 0));
    let _ = detach_xdp_attachment(&again);

    // Unknown interfaces fail with the netlink lookup.
    let err = st.attach_program_locked(1 << 30, &first, None, &[], false).unwrap_err();
    assert!(format!("{err:#}").starts_with(&format!("resolve interface by index {}", 1 << 30)), "{err:#}");
    assert!(!xdp_attachment_exists(&XdpAttachment { ifindex: 1 << 30, flags: tcnl::XDP_FLAGS_SKB_MODE }, 0));
    assert!(!xdp_query_program_attached(0, 1) && !xdp_query_program_attached(ifindex, 0));
    assert_eq!(xdp_interface_label(ifindex), format!("xatt0({ifindex})"));
}

// kernel_runtime_xdp_offload_target_linux_test.go TestXDPGenericOffloadTargetsFindPeerInItsNamespace,
// plus the peer in this namespace and the guard that turns the offloads off.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_xdp_generic_offload_targets_find_the_peer_in_its_namespace() {
    let ns = format!("xofft{}", std::process::id() % 100000);
    run(&["ip", "netns", "add", &ns]);
    struct DelNs(String);
    impl Drop for DelNs {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["netns", "del", &self.0]).status();
        }
    }
    let _del = DelNs(ns.clone());
    run(&["ip", "link", "add", "xoffh", "type", "veth", "peer", "name", "c0", "netns", &ns]);
    let link = netlink::link_by_name("xoffh").unwrap();
    let targets = xdp_generic_offload_targets(&link).unwrap();
    let want = vec![
        XdpGenericOffloadTarget { namespace: String::new(), if_name: "xoffh".into() },
        XdpGenericOffloadTarget { namespace: ns.clone(), if_name: "c0".into() },
    ];
    assert_eq!(targets, want);

    veth_pair("xoffa", "xoffb");
    let link = netlink::link_by_name("xoffa").unwrap();
    let targets = xdp_generic_offload_targets(&link).unwrap();
    assert_eq!(targets.iter().map(|t| t.label()).collect::<Vec<_>>(), vec!["xoffa", "xoffb"], "a peer in this namespace");
    assert_eq!(xdp_generic_offload_targets(&netlink::link_by_name("lo").unwrap()).unwrap().len(), 1, "not a veth");

    if veer_sys::cmdexec::look_path("ethtool").is_none() {
        eprintln!("skipped the offload guard: no ethtool");
        return;
    }
    let summary = disable_xdp_generic_unsafe_offloads(&link).unwrap();
    assert!(summary.starts_with("xoffa: ") && summary.contains("; xoffb: "), "{summary}");
    let mut st = XdpRuntimeState::default();
    let ifindex = link.attrs().index as i64;
    st.ensure_generic_attachment_safe_locked(&link, ifindex, tcnl::XDP_FLAGS_DRV_MODE, true).expect("driver mode needs no guard");
    st.ensure_generic_attachment_safe_locked(&link, ifindex, tcnl::XDP_FLAGS_SKB_MODE, false).expect("no guard asked");
    st.ensure_generic_attachment_safe_locked(&link, ifindex, tcnl::XDP_FLAGS_SKB_MODE, true).unwrap();
    let host = netlink::link_by_name("xoffh").unwrap();
    let summary = disable_xdp_generic_unsafe_offloads(&host).unwrap();
    assert!(summary.contains(&format!("; {ns}/c0: ")), "{summary}");
}

// The direct (prepared L2 and FIB) egress checks on a veth: the route on
// the out interface, its next hop's learned neighbour and the MACs.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_resolve_xdp_direct_target_follows_routes_and_neighbors() {
    veth_pair("xdir0", "xdir1");
    run(&["ip", "link", "set", "xdir0", "address", "02:00:00:00:10:01"]);
    run(&["ip", "addr", "add", "10.77.0.1/24", "dev", "xdir0"]);
    run(&["ip", "neigh", "replace", "10.77.0.2", "lladdr", "02:00:00:00:10:02", "dev", "xdir0", "nud", "permanent"]);
    run(&["ip", "route", "add", "10.99.0.0/24", "via", "10.77.0.2", "dev", "xdir0"]);
    let out_link = netlink::link_by_name("xdir0").unwrap();
    let ifindex = out_link.attrs().index as i64;
    let rule = |out_ip: &str| Rule { out_ip: out_ip.into(), out_interface: "xdir0".into(), ..Default::default() };

    let target = resolve_xdp_direct_target(&out_link, &rule("10.77.0.2"), IP_FAMILY_IPV4).unwrap();
    assert_eq!(target, XdpBridgeTarget { out_if_index: ifindex, src_mac: [2, 0, 0, 0, 0x10, 1], dst_mac: [2, 0, 0, 0, 0x10, 2] });
    validate_xdp_direct_target(&out_link, &rule("10.77.0.2"), IP_FAMILY_IPV4).unwrap();
    // A gateway route: the gateway's neighbour.
    let target = resolve_xdp_direct_target(&out_link, &rule("10.99.0.7"), IP_FAMILY_IPV4).unwrap();
    assert_eq!(target.dst_mac, [2, 0, 0, 0, 0x10, 2]);

    let err = resolve_xdp_direct_target(&out_link, &rule("10.77.0.3"), IP_FAMILY_IPV4).unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane requires a learned IPv4 neighbor entry for 10.77.0.3 on \"xdir0\"");
    let err = crate::kernel_runtime_xdp_route_linux::resolve_xdp_neighbor_mac(ifindex, parse_ip_literal("10.77.0.9").as_ref(), "xdir0", IP_FAMILY_IPV4)
        .unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane requires a learned IPv4 neighbor entry for 10.77.0.9 on \"xdir0\"");
}

// The bridge egress of the bridge_xdp path: the backend's neighbour on the
// bridge, the member port its forwarding database learned, the MACs.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_resolve_xdp_bridge_target_through_the_fdb() {
    // The MAC from the start: gocompat/bridge_mac_pin.sh pins the one a new
    // bridge has, which may undo a MAC set right after.
    run(&["ip", "link", "add", "xbr0", "address", "02:00:00:00:20:01", "type", "bridge"]);
    veth_pair("xbm0", "xbm1");
    run(&["ip", "link", "set", "xbm0", "master", "xbr0"]);
    run(&["ip", "link", "set", "xbr0", "up"]);
    run(&["ip", "addr", "add", "10.66.0.1/24", "dev", "xbr0"]);
    run(&["ip", "neigh", "replace", "10.66.0.9", "lladdr", "02:00:00:00:20:09", "dev", "xbr0", "nud", "permanent"]);
    run(&["bridge", "fdb", "replace", "02:00:00:00:20:09", "dev", "xbm0", "master", "static"]);
    let bridge = netlink::link_by_name("xbr0").unwrap();
    let (bridge_index, member_index) = (bridge.attrs().index as i64, link_index("xbm0"));
    let backend: IpAddr = "10.66.0.9".parse().unwrap();

    let neighbor = lookup_bridge_neighbor_target(bridge_index, &backend).unwrap();
    assert_eq!(neighbor.mac, vec![2, 0, 0, 0, 0x20, 9]);
    assert_eq!(neighbor.link_index, 0, "the entry is on the bridge itself");
    assert_eq!(lookup_bridge_neighbor_mac(bridge_index, &backend).unwrap(), vec![2, 0, 0, 0, 0x20, 9]);
    let member = resolve_bridge_member_link(bridge_index, &neighbor, &neighbor.mac).unwrap().unwrap();
    assert_eq!(member.attrs().index as i64, member_index);
    assert_eq!(lookup_bridge_fdb_port(bridge_index, &neighbor.mac).unwrap().attrs().name, "xbm0");
    let err = lookup_bridge_fdb_port(bridge_index, &[2, 0, 0, 0, 0x20, 0x7f]).unwrap_err();
    assert_eq!(format!("{err:#}"), "no forwarding database entry matched the backend MAC");
    let err = lookup_bridge_neighbor_target(bridge_index, &"10.66.0.10".parse().unwrap()).unwrap_err();
    assert_eq!(format!("{err:#}"), "no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state");

    let rule = Rule { out_ip: "10.66.0.9".into(), out_interface: "xbr0".into(), ..Default::default() };
    let opts = XdpPrepareOptions { enable_bridge: true, ..Default::default() };
    let target = resolve_xdp_bridge_target(&bridge, &rule, &opts).unwrap();
    assert_eq!(target, XdpBridgeTarget { out_if_index: member_index, src_mac: [2, 0, 0, 0, 0x20, 1], dst_mac: [2, 0, 0, 0, 0x20, 9] });
    // A bridge port's packets are addressed to the bridge.
    assert_eq!(egress_nat_ingress_local_mac(&member), [2, 0, 0, 0, 0x20, 1]);
    let err = resolve_xdp_bridge_target(&bridge, &Rule { out_ip: "10.66.0.10".into(), out_interface: "xbr0".into(), ..Default::default() }, &opts)
        .unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "resolve bridge neighbor for 10.66.0.10 on \"xbr0\": no learned IPv4 neighbor entry was found; ensure the backend has recent traffic or ARP state"
    );
}

#[test]
fn transparent_backends_meet_the_egress_nat_of_their_interface() {
    let nat = Rule { id: 1, in_interface: "lan-x".into(), protocol: "tcp".into(), kernel_mode: "egress_nat".into(), ..Default::default() };
    let forward = Rule { id: 2, out_interface: "lan-x".into(), out_ip: "192.0.2.9".into(), protocol: "tcp".into(), transparent: true, ..Default::default() };
    assert!(TransparentBackends::of([&forward]).meet(&nat));
    assert!(TransparentBackends::of([&forward]).meet(&Rule { protocol: "tcp+udp".into(), ..nat.clone() }));
    for (what, nat, forward) in [
        ("another interface", nat.clone(), Rule { out_interface: "lan-y".into(), ..forward.clone() }),
        ("another protocol", Rule { protocol: "udp".into(), ..nat.clone() }, forward.clone()),
        ("full NAT answers this host", nat.clone(), Rule { transparent: false, ..forward.clone() }),
        ("IPv6 is not translated", nat.clone(), Rule { out_ip: "2001:db8::9".into(), ..forward.clone() }),
        ("two forwards", Rule { kernel_mode: String::new(), ..nat.clone() }, forward.clone()),
        ("two egress NATs", nat.clone(), Rule { kernel_mode: "egress_nat".into(), ..forward.clone() }),
    ] {
        assert!(!TransparentBackends::of([&forward]).meet(&nat), "{what}");
    }
}

// The whole preparation on veth pairs: a full NAT forward with prepared L2
// MACs, a wildcard transparent forward with its local MAC guard, an egress
// NAT takeover and an IPv6 forward.
#[test]
#[ignore = "needs root and a private network namespace"]
fn root_prepare_xdp_kernel_rules_on_veth_pairs() {
    veth_pair("xpi0", "xpi1");
    veth_pair("xpr0", "xpr1");
    run(&["ip", "link", "set", "xpi0", "address", "02:00:00:00:40:01"]);
    run(&["ip", "link", "set", "xpr0", "address", "02:00:00:00:30:01"]);
    run(&["ip", "addr", "add", "10.44.0.1/24", "dev", "xpi0"]);
    run(&["ip", "addr", "add", "10.55.0.1/24", "dev", "xpr0"]);
    run(&["ip", "addr", "add", "2001:db8:44::1/64", "dev", "xpi0", "nodad"]);
    run(&["ip", "addr", "add", "2001:db8:55::1/64", "dev", "xpr0", "nodad"]);
    run(&["ip", "neigh", "replace", "10.55.0.2", "lladdr", "02:00:00:00:30:02", "dev", "xpr0", "nud", "permanent"]);
    run(&["ip", "-6", "neigh", "replace", "2001:db8:55::2", "lladdr", "02:00:00:00:30:06", "dev", "xpr0", "nud", "permanent"]);
    let (in_index, out_index) = (link_index("xpi0"), link_index("xpr0"));
    let ip4 = |text: &str| u32::from(text.parse::<std::net::Ipv4Addr>().unwrap());
    let forward = Rule {
        id: 7,
        in_interface: "xpi0".into(),
        in_ip: "10.44.0.1".into(),
        in_port: 8443,
        out_interface: "xpr0".into(),
        out_ip: "10.55.0.2".into(),
        out_port: 443,
        protocol: "tcp".into(),
        ..Default::default()
    };
    let opts = XdpPrepareOptions { enable_traffic_stats: true, ..Default::default() };
    let items = prepare_xdp_kernel_rule(&forward, &opts).unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!((item.in_if_index, item.out_if_index, item.ingress_mac), (in_index, out_index, [0; 6]));
    assert_eq!(item.key_v4, TcRuleKeyV4 { if_index: in_index as u32, dst_addr: ip4("10.44.0.1"), dst_port: 8443, proto: 6, pad: 0 });
    assert_eq!(
        item.value_v4,
        XdpRuleValueV4 {
            rule_id: 7,
            backend_addr: ip4("10.55.0.2"),
            backend_port: 443,
            flags: XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_TRAFFIC_STATS | XDP_RULE_FLAG_PREPARED_L2,
            out_if_index: out_index as u32,
            nat_addr: ip4("10.55.0.1"),
            src_mac: [2, 0, 0, 0, 0x30, 1],
            dst_mac: [2, 0, 0, 0, 0x30, 2],
            revision: 0,
        }
    );

    let transparent = Rule { id: 8, in_ip: "0.0.0.0".into(), transparent: true, ..forward.clone() };
    let egress = Rule {
        id: 9,
        in_interface: "xpi0".into(),
        in_ip: "0.0.0.0".into(),
        out_interface: "xpr0".into(),
        out_ip: "0.0.0.0".into(),
        protocol: "udp".into(),
        kernel_mode: "egress_nat".into(),
        kernel_nat_type: EGRESS_NAT_TYPE_FULL_CONE.into(),
        ..Default::default()
    };
    let v6 = Rule { id: 10, in_ip: "2001:db8:44::1".into(), out_ip: "2001:db8:55::2".into(), ..forward.clone() };
    let no_neighbor = Rule { id: 11, out_ip: "10.55.0.3".into(), ..forward.clone() };
    let out = prepare_xdp_kernel_rules(&[forward.clone(), transparent, egress, v6, no_neighbor], &XdpPrepareOptions::default(), &[], false);
    assert_eq!(out.results.len(), 1, "{:?}", out.results);
    assert_eq!(out.results[&11].error, "xdp dataplane requires a learned IPv4 neighbor entry for 10.55.0.3 on \"xpr0\"");
    assert_eq!(out.skip_lines.len(), 1);
    let by_id: BTreeMap<i64, PreparedXDPKernelRule> = out.prepared.iter().map(|item| (item.rule.id, item.clone())).collect();
    assert_eq!(out.prepared.len(), 4);
    assert!(out.prepared.iter().all(|item| prepared_xdp_kernel_rule_flow_revision(item).unwrap() != 0), "revisions are assigned");
    assert_eq!(by_id[&7].value_v4.flags, XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_PREPARED_L2);
    assert_eq!(out.forward_if_rules[&in_index], vec![7, 8, 9, 10]);

    let transparent = &by_id[&8];
    assert_eq!(transparent.ingress_mac, [2, 0, 0, 0, 0x40, 1], "a wildcard address guards the inbound MAC");
    assert_eq!(transparent.value_v4.flags, XDP_RULE_FLAG_PREPARED_L2);
    assert_eq!(transparent.value_v4.nat_addr, 0);
    assert_eq!(build_xdp_kernel_local_mac_map(&out.prepared).into_iter().collect::<Vec<_>>(), vec![(in_index as u32, KernelLocalMACValue { mac: [2, 0, 0, 0, 0x40, 1], pad: [0; 2] })]);

    let egress = &by_id[&9];
    assert_eq!(egress.key_v4, TcRuleKeyV4 { if_index: in_index as u32, dst_addr: 0, dst_port: 0, proto: 17, pad: 0 });
    assert_eq!(egress.value_v4.flags, XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_EGRESS_NAT | XDP_RULE_FLAG_FULL_CONE);
    assert_eq!((egress.value_v4.nat_addr, egress.value_v4.out_if_index), (ip4("10.55.0.1"), out_index as u32));
    assert_eq!((egress.value_v4.src_mac, egress.value_v4.dst_mac), ([2, 0, 0, 0, 0x40, 1], [0; 6]));
    assert!(prepared_xdp_kernel_rules_need_nat_map(&[egress.clone()]));

    let v6 = &by_id[&10];
    assert_eq!(xdp_prepared_rule_family(v6), IP_FAMILY_IPV6);
    assert_eq!(v6.key_v6.dst_addr, addr("2001:db8:44::1", IP_FAMILY_IPV6).0);
    assert_eq!(v6.value_v6.backend_addr, addr("2001:db8:55::2", IP_FAMILY_IPV6).0);
    assert_eq!(v6.value_v6.nat_addr, addr("2001:db8:55::1", IP_FAMILY_IPV6).0);
    assert_eq!(v6.value_v6.flags, XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_PREPARED_L2);
    assert_eq!(v6.value_v6.dst_mac, [2, 0, 0, 0, 0x30, 6]);

    // A transparent forward XDP cannot run (no neighbour) leaves the egress
    // NAT its backend's replies meet to TC, and only that one.
    let refused = Rule { id: 12, out_ip: "10.55.0.3".into(), transparent: true, ..forward.clone() };
    let inside = |id: i64, protocol: &str| Rule { id, in_interface: "xpr0".into(), out_interface: "xpi0".into(), protocol: protocol.into(), ..egress.rule.clone() };
    let out = prepare_xdp_kernel_rules(&[inside(13, "tcp"), inside(14, "udp"), forward.clone(), refused], &XdpPrepareOptions::default(), &[], false);
    assert_eq!(out.results.keys().copied().collect::<Vec<_>>(), vec![12, 13], "{:?}", out.results);
    assert_eq!(out.results[&13].error, XDP_EGRESS_NAT_TRANSPARENT_FORWARD_REASON);
    assert_eq!(out.prepared.iter().map(|item| item.rule.id).collect::<BTreeSet<_>>(), BTreeSet::from([7, 14]));
    assert_eq!(out.forward_if_rules[&out_index], vec![14]);

    let rt = new_xdp_kernel_rule_runtime(Some(&Config::default()));
    assert_eq!(rt.supports_rule(&forward), (true, String::new()));
    let (ok, why) = rt.supports_rule(&Rule { out_interface: "missing-out".into(), ..forward.clone() });
    assert!(!ok && why.starts_with("resolve outbound interface \"missing-out\": "), "{why}");
    let err = prepare_xdp_kernel_rule(&Rule { kernel_nat_type: "port_restricted".into(), ..by_id[&9].rule.clone() }, &XdpPrepareOptions::default()).unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane currently supports only symmetric or full-cone egress nat takeover");
    let err = prepare_xdp_kernel_rule(&Rule { kernel_redirect_mode: "raw_l2".into(), ..by_id[&9].rule.clone() }, &XdpPrepareOptions::default()).unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane egress nat takeover does not support prepared_l2 redirect handoff; use tc");
    let err = prepare_xdp_kernel_rule(&Rule { protocol: "tcp+udp".into(), ..forward.clone() }, &XdpPrepareOptions::default()).unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane currently supports only single-protocol TCP/UDP rules");
    let err = prepare_xdp_kernel_rule(&Rule { id: 0, ..forward }, &XdpPrepareOptions::default()).unwrap_err();
    assert_eq!(format!("{err:#}"), "xdp dataplane requires a rule id in uint32 range");
}
