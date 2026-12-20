//! kernel_runtime_retry_test.go (the diff tests group 3b-1 ported are in
//! kernel_runtime_linux.rs).

use std::collections::BTreeSet;
use std::net::IpAddr;

use super::*;
use crate::kernel_dualstack_maps_linux::{encode_prepared_kernel_rule_v6, TcRuleKeyV6};
use crate::kernel_prepared_rule::{kernel_prepared_addr_from_ip, kernel_prepared_addr_from_ipv4_uint32, KernelPreparedAddr, KernelPreparedRuleSpec};
use crate::kernel_runtime_linux::{
    collect_prepared_kernel_rule_flow_purge_ids, collect_prepared_kernel_rule_flow_purge_targets, diff_prepared_kernel_rules,
    prepared_kernel_rules_need_attachment_reset, KernelFlowPurgeTarget, TcRuleKeyV4, TcRuleValueV4, KERNEL_RULE_FLAG_BRIDGE_L2,
    KERNEL_RULE_FLAG_FULL_NAT, KERNEL_RULE_FLAG_TRAFFIC_STATS,
};
use crate::kernel_runtime_xdp_linux::{XdpRuleValueV4, XdpRuleValueV6, XDP_RULE_FLAG_FULL_NAT};
use crate::procmgr::WORKER_KIND_RANGE;

const KERNEL_MODE_EGRESS_NAT: &str = "egress_nat";
const WORKER_KIND_EGRESS_NAT: &str = "egress_nat";

// TestSameKernelRuleDataplaneConfig.
#[test]
fn same_kernel_rule_dataplane_config_ignores_metadata() {
    let base = Rule {
        id: 101,
        in_interface: "vmbr0".into(),
        in_ip: "0.0.0.0".into(),
        in_port: 10022,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.5".into(),
        out_source_ip: "198.51.100.10".into(),
        out_port: 22,
        protocol: "tcp".into(),
        remark: "ignored".into(),
        tag: "ignored".into(),
        ..Default::default()
    };
    let mut same = base.clone();
    same.remark = "changed".into();
    same.tag = "changed".into();
    assert!(same_kernel_rule_dataplane_config(&base, &same), "only remark/tag changed");
    same.id = 202;
    assert!(same_kernel_rule_dataplane_config(&base, &same), "only synthetic id changed");
    let mut diff = base.clone();
    diff.out_source_ip = "198.51.100.11".into();
    assert!(!same_kernel_rule_dataplane_config(&base, &diff));
}

fn range_rule(id: i64, owner: i64) -> Rule {
    Rule {
        id,
        in_interface: "vmbr0".into(),
        in_ip: "198.51.100.10".into(),
        in_port: 20022,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.6".into(),
        out_port: 22,
        protocol: "tcp".into(),
        transparent: true,
        kernel_log_kind: WORKER_KIND_RANGE.into(),
        kernel_log_owner_id: owner,
        ..Default::default()
    }
}

// TestSameKernelRuleOwnerDataplaneConfig.
#[test]
fn same_kernel_rule_owner_dataplane_config_follows_the_owner() {
    let base = range_rule(1001, 88);
    let same = range_rule(1002, 88);
    assert!(same_kernel_rule_owner_dataplane_config(&base, &same));
    let diff_owner = range_rule(1002, 89);
    assert!(!same_kernel_rule_owner_dataplane_config(&base, &diff_owner));
}

// TestShouldReuseKernelRuleAfterPrepareFailure: the cases decided before the
// transient-reason check.
#[test]
fn should_reuse_kernel_rule_after_prepare_failure_rejects_changes_and_disabled_reuse() {
    let rule = range_rule(7, 55);
    let mut changed = rule.clone();
    changed.out_ip = "192.0.2.7".into();
    let fdb = "resolve outbound path on \"vmbr1\": no forwarding database entry matched the backend MAC";
    assert!(!should_reuse_kernel_rule_after_prepare_failure(&rule, &changed, "resolve outbound path on \"vmbr1\": no learned IPv4 neighbor entry was found", true));
    assert!(!should_reuse_kernel_rule_after_prepare_failure(&rule, &rule, fdb, false));
    assert!(!should_reuse_kernel_rule_after_prepare_failure(&rule, &changed, "resolve inbound interface \"tap100i0\": Link not found", true));
}

// TestShouldReuseKernelRuleAfterPrepareFailure: the cases that read the
// transient-reason list.
#[test]
fn should_reuse_kernel_rule_after_prepare_failure_follows_the_reason() {
    let rule = range_rule(7, 55);
    let fdb = "resolve outbound path on \"vmbr1\": no forwarding database entry matched the backend MAC";
    assert!(should_reuse_kernel_rule_after_prepare_failure(&rule, &rule, fdb, true));
    let synthetic_shift = range_rule(7001, 55);
    assert!(should_reuse_kernel_rule_after_prepare_failure(&rule, &synthetic_shift, fdb, true));
    assert!(!should_reuse_kernel_rule_after_prepare_failure(&rule, &rule, "create kernel collection: verifier rejected program", true));
    assert!(should_reuse_kernel_rule_after_prepare_failure(&rule, &rule, "resolve inbound interface \"tap100i0\": Link not found", true));
}

// TestMatchDesiredKernelRuleAllowsSyntheticIDDrift.
#[test]
fn match_desired_kernel_rule_allows_synthetic_id_drift() {
    let current = range_rule(1001, 55);
    let desired = range_rule(2001, 55);
    let matched = match_desired_kernel_rule(&index_kernel_rules_by_match_key(&[desired]), &current).expect("only the synthetic id changed");
    assert_eq!(matched.id, 2001);
    assert!(match_desired_kernel_rule(&index_kernel_rules_by_match_key(&[]), &current).is_none());
    // A plugin owner key replaces the owner ID in the key.
    let mut keyed = current.clone();
    keyed.kernel_owner_key = " plugin:k ".into();
    let key = kernel_rule_match_key_for(&keyed);
    assert_eq!((key.owner_id, key.owner_key.as_str(), key.kind.as_str()), (0, "plugin:k", WORKER_KIND_RANGE));
    assert_eq!(kernel_rule_match_key_for(&Rule { id: 9, ..Default::default() }).kind, "rule");
    assert_eq!(kernel_rule_match_key_for(&Rule { id: 9, ..Default::default() }).owner_id, 9);
}

fn prepared(rule: Rule, in_if_index: i64, out_if_index: i64, key: TcRuleKeyV4, value: TcRuleValueV4) -> PreparedKernelRule {
    PreparedKernelRule { rule, in_if_index, out_if_index, key, value, ..Default::default() }
}

fn rule_key(if_index: u32, dst_port: u16, proto: u8) -> TcRuleKeyV4 {
    TcRuleKeyV4 { if_index, dst_addr: 1, dst_port, proto, pad: 0 }
}

// TestSamePreparedKernelRuleDataplane.
#[test]
fn same_prepared_kernel_rule_dataplane_ignores_metadata() {
    let base = prepared(
        Rule {
            id: 11,
            in_interface: "vmbr0".into(),
            in_ip: "198.51.100.10".into(),
            in_port: 20022,
            out_interface: "vmbr1".into(),
            out_ip: "192.0.2.6".into(),
            out_port: 22,
            protocol: "tcp".into(),
            transparent: true,
            remark: "before".into(),
            tag: "before".into(),
            ..Default::default()
        },
        2,
        3,
        rule_key(2, 20022, 6),
        TcRuleValueV4 { rule_id: 11, backend_addr: 2, backend_port: 22, out_if_index: 3, ..Default::default() },
    );
    let mut same = base.clone();
    same.rule.remark = "after".into();
    same.rule.tag = "after".into();
    assert!(same_prepared_kernel_rule_dataplane(&base, &same));
    let mut diff = base.clone();
    diff.value.backend_port = 2222;
    assert!(!same_prepared_kernel_rule_dataplane(&base, &diff));
    // The rule ID in the value is ignored by the ...IgnoringRuleID variant only.
    let mut renumbered = base.clone();
    renumbered.value.rule_id = 99;
    assert!(!same_prepared_kernel_rule_dataplane(&base, &renumbered));
    assert!(same_prepared_kernel_rule_dataplane_ignoring_rule_id(&base, &renumbered));
    assert!(!same_prepared_kernel_rule_dataplane_ignoring_rule_id(&base, &diff));
}

fn xdp_rule() -> Rule {
    Rule {
        id: 12,
        in_interface: "eno1".into(),
        in_ip: "0.0.0.0".into(),
        in_port: 10022,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.5".into(),
        out_port: 22,
        protocol: "tcp".into(),
        transparent: true,
        remark: "before".into(),
        ..Default::default()
    }
}

// TestSamePreparedXDPKernelRuleDataplane.
#[test]
fn same_prepared_xdp_kernel_rule_dataplane_ignores_metadata() {
    let base = PreparedXDPKernelRule {
        rule: xdp_rule(),
        in_if_index: 5,
        out_if_index: 8,
        spec: KernelPreparedRuleSpec {
            family: IP_FAMILY_IPV4.into(),
            dst_addr: kernel_prepared_addr_from_ipv4_uint32(0),
            backend_addr: kernel_prepared_addr_from_ipv4_uint32(9),
            ..Default::default()
        },
        key_v4: TcRuleKeyV4 { if_index: 5, dst_port: 10022, proto: 6, ..Default::default() },
        value_v4: XdpRuleValueV4 { rule_id: 12, backend_addr: 9, backend_port: 22, out_if_index: 8, ..Default::default() },
        ..Default::default()
    };
    let mut same = base.clone();
    same.rule.remark = "after".into();
    assert!(same_prepared_xdp_kernel_rule_dataplane(&base, &same));
    let mut diff = base.clone();
    diff.key_v4.dst_port = 10023;
    assert!(!same_prepared_xdp_kernel_rule_dataplane(&base, &diff));
}

fn addr6(text: &str) -> KernelPreparedAddr {
    let ip: IpAddr = text.parse().unwrap();
    kernel_prepared_addr_from_ip(Some(&ip), IP_FAMILY_IPV6).unwrap()
}

// TestSamePreparedXDPKernelRuleDataplaneIPv6.
#[test]
fn same_prepared_xdp_kernel_rule_dataplane_ipv6() {
    let (dst, backend, nat) = (addr6("2001:db8::10"), addr6("2001:db8::20"), addr6("2001:db8::30"));
    let base = PreparedXDPKernelRule {
        rule: Rule {
            id: 13,
            in_interface: "eno1".into(),
            in_ip: "2001:db8::10".into(),
            in_port: 10022,
            out_interface: "vmbr1".into(),
            out_ip: "2001:db8::20".into(),
            out_port: 22,
            out_source_ip: "2001:db8::30".into(),
            protocol: "udp".into(),
            remark: "before".into(),
            ..Default::default()
        },
        in_if_index: 5,
        out_if_index: 8,
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), dst_addr: dst, backend_addr: backend, nat_addr: nat },
        key_v6: TcRuleKeyV6 { if_index: 5, dst_addr: dst.0, dst_port: 10022, proto: 17, ..Default::default() },
        value_v6: XdpRuleValueV6 {
            rule_id: 13,
            backend_addr: backend.0,
            backend_port: 22,
            flags: XDP_RULE_FLAG_FULL_NAT,
            out_if_index: 8,
            nat_addr: nat.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut same = base.clone();
    same.rule.remark = "after".into();
    assert!(same_prepared_xdp_kernel_rule_dataplane(&base, &same));
    let mut diff = base.clone();
    diff.value_v6.nat_addr[15] += 1;
    assert!(!same_prepared_xdp_kernel_rule_dataplane(&base, &diff));
    // A v4 rule never equals a v6 one.
    let mut v4 = base.clone();
    v4.spec.family = IP_FAMILY_IPV4.into();
    assert!(!same_prepared_xdp_kernel_rule_dataplane(&base, &v4));
}

// TestDiffPreparedKernelRulesDetectsIPv6UpsertsAndDeletes.
#[test]
fn diff_prepared_kernel_rules_detects_ipv6_upserts_and_deletes() {
    let spec = |dst: &str, backend: &str| KernelPreparedRuleSpec { family: IP_FAMILY_IPV6.into(), dst_addr: addr6(dst), backend_addr: addr6(backend), ..Default::default() };
    let old_a = PreparedKernelRule {
        rule: Rule { id: 41, in_ip: "2001:db8::10".into(), out_ip: "2001:db8::20".into(), in_port: 443, out_port: 8443, protocol: "tcp".into(), ..Default::default() },
        spec: spec("2001:db8::10", "2001:db8::20"),
        in_if_index: 2,
        out_if_index: 3,
        key: TcRuleKeyV4 { if_index: 2, dst_port: 443, proto: 6, ..Default::default() },
        value: TcRuleValueV4 { rule_id: 41, backend_port: 8443, out_if_index: 3, ..Default::default() },
        ..Default::default()
    };
    let old_b = PreparedKernelRule {
        rule: Rule { id: 42, in_ip: "2001:db8::11".into(), out_ip: "2001:db8::21".into(), in_port: 53, out_port: 53, protocol: "udp".into(), ..Default::default() },
        spec: spec("2001:db8::11", "2001:db8::21"),
        in_if_index: 2,
        out_if_index: 3,
        key: TcRuleKeyV4 { if_index: 2, dst_port: 53, proto: 17, ..Default::default() },
        value: TcRuleValueV4 { rule_id: 42, backend_port: 53, out_if_index: 3, ..Default::default() },
        ..Default::default()
    };
    let mut next_a = old_a.clone();
    next_a.rule.out_port = 9443;
    let diff = diff_prepared_kernel_rules(&[old_a, old_b.clone()], &[next_a]).unwrap();
    assert!(diff.v4.upserts.is_empty() && diff.v4.deletes.is_empty());
    assert_eq!((diff.v6.upserts.len(), diff.v6.deletes.len()), (1, 1));
    assert_eq!(diff.v6.upserts[0].value.backend_port, 9443);
    assert_eq!(diff.v6.deletes[0], encode_prepared_kernel_rule_v6(&old_b).unwrap().0);
}

fn purge_rule(id: i64, reply_if_indexes: Vec<i64>, parents: &[(i64, i64)]) -> PreparedKernelRule {
    PreparedKernelRule {
        rule: Rule {
            id,
            in_interface: "vmbr0".into(),
            in_ip: "198.51.100.10".into(),
            in_port: 20022,
            out_interface: "vmbr1".into(),
            out_ip: "192.0.2.6".into(),
            out_port: 22,
            protocol: "tcp".into(),
            ..Default::default()
        },
        in_if_index: 2,
        out_if_index: 3,
        reply_if_indexes,
        reply_if_parents: parents.iter().map(|&(ifindex, parent_if_index)| KernelIfParentMapping { ifindex, parent_if_index }).collect(),
        key: rule_key(2, 20022, 6),
        value: TcRuleValueV4 { rule_id: id as u32, backend_addr: 2, backend_port: 22, out_if_index: 3, ..Default::default() },
        ..Default::default()
    }
}

fn revision(item: &PreparedKernelRule) -> u64 {
    crate::kernel_dualstack_maps_linux::prepared_kernel_rule_flow_revision(item).unwrap()
}

fn target(rule_id: u32, rule_revision: u64, if_index: u32) -> KernelFlowPurgeTarget {
    KernelFlowPurgeTarget { rule_id, rule_revision, if_index }
}

// TestCollectPreparedKernelRuleFlowPurgeIDsIgnoresMetadataOnlyChanges.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_ignores_metadata_only_changes() {
    let mut base = purge_rule(41, vec![], &[]);
    base.rule.remark = "before".into();
    let mut next = base.clone();
    next.rule.remark = "after".into();
    next.rule.tag = "after".into();
    assert!(collect_prepared_kernel_rule_flow_purge_ids(&[base], &[next]).is_empty());
}

// TestCollectPreparedKernelRuleFlowPurgeIDsPreservesFlowsForAddedReplyAttachment.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_preserves_flows_for_added_reply_attachment() {
    let base = purge_rule(42, vec![3, 55], &[(55, 3)]);
    let next = purge_rule(42, vec![3, 55, 66], &[(55, 3), (66, 3)]);
    assert!(collect_prepared_kernel_rule_flow_purge_ids(&[base], &[next]).is_empty());
}

// TestCollectPreparedKernelRuleFlowPurgeIDsPreservesTransparentBridgePathPromotion.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_preserves_transparent_bridge_path_promotion() {
    let mut fallback = purge_rule(44, vec![3, 55, 66], &[(55, 3), (66, 3)]);
    fallback.rule.transparent = true;
    let mut direct = fallback.clone();
    direct.out_if_index = 55;
    direct.reply_if_indexes = vec![55];
    direct.reply_if_parents = vec![KernelIfParentMapping { ifindex: 55, parent_if_index: 3 }];
    direct.value.out_if_index = 55;
    direct.value.flags |= KERNEL_RULE_FLAG_BRIDGE_L2;
    assert_eq!(revision(&fallback), revision(&direct), "bridge fallback/direct revisions");
    assert!(collect_prepared_kernel_rule_flow_purge_ids(&[fallback], &[direct]).is_empty());
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsScopesRemovedOrReparentedReplyAttachment.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_scopes_removed_or_reparented_reply_attachment() {
    let base = purge_rule(43, vec![3, 55, 66], &[(55, 3), (66, 3)]);
    let removed = purge_rule(43, vec![3, 55], &[(55, 3)]);
    let reparented = purge_rule(43, vec![3, 55, 66], &[(55, 3), (66, 4)]);
    let want: BTreeSet<_> = [target(43, revision(&base), 66)].into();
    for next in [removed, reparented] {
        assert_eq!(collect_prepared_kernel_rule_flow_purge_targets(&[base.clone()], &[next]), want);
    }
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsHandlesWorstCaseReplyAttachmentChurn.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_handles_worst_case_reply_attachment_churn() {
    let base = purge_rule(45, vec![3, 55, 66, 77, 88], &[(55, 3), (66, 3), (77, 3), (88, 3)]);
    let next = purge_rule(45, vec![99, 55, 3, 66], &[(99, 3), (66, 4), (55, 3)]);
    let r = revision(&base);
    let got = collect_prepared_kernel_rule_flow_purge_targets(&[base], &[next]);
    assert_eq!(got, [target(45, r, 66), target(45, r, 77), target(45, r, 88)].into());
    assert!(!got.contains(&target(45, r, 0)), "must not purge the full revision");
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsIgnoresReplyAttachmentOrdering.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_ignores_reply_attachment_ordering() {
    let mut base = purge_rule(46, vec![3, 55, 66], &[(55, 3), (66, 3)]);
    base.rule = Rule { id: 46, protocol: "tcp".into(), ..Default::default() };
    let mut next = base.clone();
    next.reply_if_indexes = vec![66, 3, 55];
    next.reply_if_parents = vec![KernelIfParentMapping { ifindex: 66, parent_if_index: 3 }, KernelIfParentMapping { ifindex: 55, parent_if_index: 3 }];
    assert!(collect_prepared_kernel_rule_flow_purge_targets(&[base], &[next]).is_empty());
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsScopesMultipleRulesAndMembers.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_scopes_multiple_rules_and_members() {
    let make = |id: i64, in_port: i64, members: &[i64]| {
        let mut item = purge_rule(id, std::iter::once(3).chain(members.iter().copied()).collect(), &members.iter().map(|&m| (m, 3)).collect::<Vec<_>>());
        item.rule.in_port = in_port;
        item.key.dst_port = in_port as u16;
        item
    };
    let old_first = make(47, 20022, &[55, 66, 77, 88]);
    let old_second = make(48, 20023, &[55, 66, 77, 88]);
    let next_first = make(47, 20022, &[55, 99]);
    let next_second = make(48, 20023, &[66, 100]);
    let mut want = BTreeSet::new();
    for (item, members) in [(&old_first, [66, 77, 88]), (&old_second, [55, 77, 88])] {
        for ifindex in members {
            want.insert(target(item.rule.id as u32, revision(item), ifindex));
        }
    }
    let got = collect_prepared_kernel_rule_flow_purge_targets(&[old_first, old_second], &[next_second, next_first]);
    assert_eq!(got, want);
    assert!(got.iter().all(|t| t.if_index != 0));
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsUsesFullRevisionForContractChanges.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_uses_full_revision_for_contract_changes() {
    let base = purge_rule(49, vec![3, 66], &[(66, 3)]);
    let want: BTreeSet<_> = [target(49, revision(&base), 0)].into();
    let changed = |f: &dyn Fn(&mut PreparedKernelRule)| {
        let mut next = base.clone();
        f(&mut next);
        vec![next]
    };
    let cases: Vec<(&str, Vec<PreparedKernelRule>)> = vec![
        ("rule_deleted", vec![]),
        ("backend_address", changed(&|n| n.value.backend_addr += 1)),
        ("backend_port", changed(&|n| n.value.backend_port += 1)),
        ("nat_address", changed(&|n| n.value.nat_addr = 7)),
        ("nat_mode", changed(&|n| n.value.flags |= KERNEL_RULE_FLAG_FULL_NAT)),
        (
            "normalized_out_interface",
            changed(&|n| {
                n.out_if_index = 4;
                n.value.out_if_index = 4;
                n.reply_if_indexes = vec![4];
                n.reply_if_parents = Vec::new();
            }),
        ),
    ];
    for (name, next) in cases {
        assert_eq!(collect_prepared_kernel_rule_flow_purge_targets(&[base.clone()], &next), want, "{name}");
    }
}

// TestCollectPreparedKernelRuleFlowPurgeIDsMarksRemovedAndChangedRules.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_marks_removed_and_changed_rules() {
    let item = |id: i64, protocol: &str, key: TcRuleKeyV4, backend_addr: u32, backend_port: u16, out_if_index: u32| PreparedKernelRule {
        rule: Rule { id, protocol: protocol.into(), ..Default::default() },
        key,
        value: TcRuleValueV4 { rule_id: id as u32, backend_addr, backend_port, out_if_index, ..Default::default() },
        ..Default::default()
    };
    let unchanged = item(51, "tcp", rule_key(2, 10001, 6), 2, 80, 3);
    let changed_old = item(52, "udp", rule_key(2, 10002, 17), 3, 53, 3);
    let removed = item(53, "tcp", rule_key(4, 10003, 6), 4, 22, 5);
    let mut changed_new = changed_old.clone();
    changed_new.value.backend_port = 5353;
    let got = collect_prepared_kernel_rule_flow_purge_ids(&[unchanged.clone(), changed_old, removed], &[unchanged, changed_new]);
    assert_eq!(got, [52, 53].into());
}

fn egress_rule(id: i64) -> PreparedKernelRule {
    PreparedKernelRule {
        rule: Rule {
            id,
            protocol: "tcp".into(),
            kernel_mode: KERNEL_MODE_EGRESS_NAT.into(),
            kernel_log_kind: WORKER_KIND_EGRESS_NAT.into(),
            kernel_log_owner_id: 9,
            in_interface: "tap100i0".into(),
            out_interface: "vmbr0".into(),
            out_source_ip: "15.235.165.86".into(),
            ..Default::default()
        },
        key: TcRuleKeyV4 { if_index: 4, proto: 6, ..Default::default() },
        value: TcRuleValueV4 { rule_id: id as u32, out_if_index: 5, nat_addr: 7, ..Default::default() },
        ..Default::default()
    }
}

// TestCollectPreparedKernelRuleFlowPurgeIDsPurgesWhenRuleIDChanges.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_purges_when_rule_id_changes() {
    let old = egress_rule(62);
    let mut new = old.clone();
    new.rule.id = 72;
    new.value.rule_id = 72;
    assert_eq!(collect_prepared_kernel_rule_flow_purge_ids(&[old], &[new]), [62].into());
}

// TestCollectPreparedKernelRuleFlowPurgeTargetsUsesOldRevision.
#[test]
fn collect_prepared_kernel_rule_flow_purge_targets_uses_old_revision() {
    let old = PreparedKernelRule {
        rule: Rule { id: 63, protocol: "tcp".into(), ..Default::default() },
        key: rule_key(2, 20022, 6),
        value: TcRuleValueV4 { rule_id: 63, backend_addr: 2, backend_port: 22, out_if_index: 3, ..Default::default() },
        ..Default::default()
    };
    let mut new = old.clone();
    new.value.backend_addr = 3;
    let (old_revision, new_revision) = (revision(&old), revision(&new));
    assert_ne!(old_revision, new_revision, "a contract change");
    assert_eq!(collect_prepared_kernel_rule_flow_purge_targets(&[old], &[new]), [target(63, old_revision, 0)].into());
}

// TestCollectPreparedKernelRuleFlowPurgeIDsIgnoresTrafficStatsFlagChange.
#[test]
fn collect_prepared_kernel_rule_flow_purge_ids_ignores_traffic_stats_flag_change() {
    let old = PreparedKernelRule {
        rule: Rule { id: 71, protocol: "tcp".into(), ..Default::default() },
        in_if_index: 2,
        out_if_index: 3,
        key: TcRuleKeyV4 { if_index: 2, dst_addr: 0x0a000001, dst_port: 443, proto: 6, pad: 0 },
        value: TcRuleValueV4 { rule_id: 71, backend_addr: 0xc0000201, backend_port: 8443, out_if_index: 3, ..Default::default() },
        ..Default::default()
    };
    let mut new = old.clone();
    new.value.flags = KERNEL_RULE_FLAG_TRAFFIC_STATS;
    assert!(collect_prepared_kernel_rule_flow_purge_ids(&[old], &[new]).is_empty());
}

// TestPreparedKernelRulesNeedAttachmentResetForEgressNATChanges.
#[test]
fn prepared_kernel_rules_need_attachment_reset_for_egress_nat_changes() {
    let main = PreparedKernelRule {
        rule: Rule { id: 61, protocol: "tcp".into(), ..Default::default() },
        key: rule_key(2, 10001, 6),
        value: TcRuleValueV4 { rule_id: 61, backend_addr: 2, backend_port: 80, out_if_index: 3, ..Default::default() },
        ..Default::default()
    };
    let egress = egress_rule(62);
    let mut drifted = egress.clone();
    drifted.rule.id = 72;
    drifted.value.rule_id = 72;
    let mut changed_main = main.clone();
    changed_main.value.backend_port = 8080;
    assert!(prepared_kernel_rules_need_attachment_reset(&[main.clone(), egress.clone()], &[main.clone()]));
    assert!(prepared_kernel_rules_need_attachment_reset(&[main.clone()], &[main.clone(), egress.clone()]));
    assert!(!prepared_kernel_rules_need_attachment_reset(&[main.clone()], &[main.clone()]));
    assert!(!prepared_kernel_rules_need_attachment_reset(&[main.clone(), egress.clone()], &[changed_main, egress.clone()]));
    assert!(!prepared_kernel_rules_need_attachment_reset(&[main.clone(), egress], &[main, drifted]));
}

// The Egress NAT of a bridge is one rule per port: a port that joins or
// leaves takes no flows of the others with it.
#[test]
fn a_bridge_port_coming_or_going_purges_only_its_own_egress_flows() {
    let port = |id: i64, name: &str, ifindex: u32| {
        let mut item = egress_rule(id);
        item.rule.in_interface = name.into();
        item.in_if_index = ifindex as i64;
        item.key.if_index = ifindex;
        item
    };
    let two = vec![port(62, "lan0", 4), port(63, "lan2", 6)];
    let three = vec![port(62, "lan0", 4), port(63, "lan2", 6), port(64, "veth_dp0", 29)];
    assert!(collect_prepared_kernel_rule_flow_purge_targets(&two, &three).is_empty());
    assert_eq!(collect_prepared_kernel_rule_flow_purge_targets(&three, &two), [target(64, revision(&three[2]), 0)].into());
}

#[test]
fn flow_continuity_needs_the_same_id_revision_and_reply_paths() {
    let base = purge_rule(91, vec![3, 55], &[(55, 3)]);
    assert!(same_prepared_kernel_rule_flow_continuity(&base, &base));
    let mut renumbered = base.clone();
    renumbered.rule.id = 92;
    assert!(!same_prepared_kernel_rule_flow_continuity(&base, &renumbered));
    let shrunk = purge_rule(91, vec![3], &[]);
    assert!(!same_prepared_kernel_rule_flow_continuity(&base, &shrunk), "a reply attachment went away");
    assert!(kernel_reply_attachments_preserve_flow_continuity(&[3], &[3, 4], &[], &[]));
    assert!(!kernel_reply_attachments_preserve_flow_continuity(&[3, 5], &[3, 4], &[], &[]));
    assert!(kernel_reply_if_indexes_contain(&[1, 2], 2) && !kernel_reply_if_indexes_contain(&[], 2));
    assert!(same_kernel_reply_if_indexes(&[1, 2], &[1, 2]) && !same_kernel_reply_if_indexes(&[1, 2], &[2, 1]));

    let xdp = PreparedXDPKernelRule { rule: Rule { id: 5, ..Default::default() }, value_v4: XdpRuleValueV4 { rule_id: 5, ..Default::default() }, ..Default::default() };
    assert!(same_prepared_xdp_kernel_rule_flow_continuity(&xdp, &xdp));
    let mut other = xdp.clone();
    other.rule.id = 6;
    assert!(!same_prepared_xdp_kernel_rule_flow_continuity(&xdp, &other));
}
