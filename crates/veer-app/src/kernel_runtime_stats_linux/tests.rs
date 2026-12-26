//! kernel_runtime_stats_test.go (its purge-target matcher tests are with
//! kernel_runtime_linux.rs, group 3b-1).
//!
//! Tests named `root_*` create BPF maps: they need root and are
//! `#[ignore]`d; run them on the test box with `--ignored root_`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use veer_ebpf::spec::MapSection;
use veer_ebpf::{Map, MapSpec, MapType, PinType};

use super::*;
use crate::kernel_runtime_linux::{purge_kernel_flows_for_rule_ids, purge_kernel_flows_for_targets, KernelFlowPurgeTarget};
use crate::kernel_runtime_view_linux::{count_kernel_flow_map_entries, count_kernel_flow_map_entries_v6, count_kernel_nat_map_entries, count_kernel_nat_map_entries_v6, count_xdp_flow_map_entries};

fn size<T>() -> u32 {
    std::mem::size_of::<T>() as u32
}

/// Go `newKernelHotRestartTestMap`.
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

fn hash<K, V>(name: &str, max_entries: u32) -> Map {
    new_map(name, MapType::HASH, size::<K>(), size::<V>(), max_entries)
}

fn sv(total: u64, tcp: u64, udp: u64, icmp: u64, bytes_in: u64, bytes_out: u64) -> KernelStatsValueV4 {
    KernelStatsValueV4 { total_conns: total, tcp_active_conns: tcp, udp_nat_entries: udp, icmp_nat_entries: icmp, bytes_in, bytes_out }
}

fn rs(tcp: i64, udp: i64, icmp: i64) -> KernelRuleStats {
    KernelRuleStats { tcp_active_conns: tcp, udp_nat_entries: udp, icmp_nat_entries: icmp, ..Default::default() }
}

// TestAggregateKernelPerCPUStats.
#[test]
fn aggregate_kernel_per_cpu_stats_sums_the_cpus() {
    let values = [sv(10, 3, 4, 1, 100, 200), sv(5, 2, 1, 2, 30, 40), sv(7, 1, 6, 3, 70, 80)];
    assert_eq!(aggregate_kernel_per_cpu_stats(&values), sv(22, 6, 11, 6, 200, 320));
    assert_eq!(std::mem::size_of::<KernelStatsValueV4>(), 48);
}

// TestKernelFlowMaintenanceBudgetForCapacity.
#[test]
fn kernel_flow_maintenance_budget_for_capacity_clamps() {
    for (name, capacity, want) in [
        ("default minimum", 0, KERNEL_FLOW_MAINTENANCE_BUDGET_MIN),
        ("minimum clamp", 1024, KERNEL_FLOW_MAINTENANCE_BUDGET_MIN),
        ("mid range", 131072, 16384),
        ("maximum clamp", 1048576, KERNEL_FLOW_MAINTENANCE_BUDGET_MAX),
    ] {
        assert_eq!(kernel_flow_maintenance_budget_for_capacity(capacity), want, "{name}");
    }
}

// TestKernelFlowCountsTowardLiveGauge and ...V6.
#[test]
fn kernel_flow_counts_toward_live_gauge_follows_go() {
    let v4 = |rule_id, flags| TcFlowValueV4 { rule_id, flags, ..Default::default() };
    for (name, value, want) in [
        ("missing rule id", v4(0, 0), false),
        ("uncounted transparent flow", v4(1, 0), false),
        ("counted transparent flow", v4(1, KERNEL_FLOW_FLAG_COUNTED), true),
        ("counted fullnat front flow ignored", v4(1, KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY), false),
        ("counted fullnat reply flow counted", v4(1, KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT), true),
    ] {
        assert_eq!(kernel_flow_counts_toward_live_gauge(&value), want, "{name}");
    }
    let v6 = |rule_id, flags| TcFlowValueV6 { rule_id, flags, ..Default::default() };
    for (name, value, want) in [
        ("missing rule id", v6(0, 0), false),
        ("uncounted flow", v6(1, 0), false),
        ("counted flow", v6(1, KERNEL_FLOW_FLAG_COUNTED), true),
        ("front fullnat flow ignored", v6(1, KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY), false),
    ] {
        assert_eq!(kernel_flow_counts_toward_live_gauge_v6(&value), want, "{name}");
    }
}

// TestMergeKernelLiveStateSnapshot.
#[test]
fn merge_kernel_live_state_snapshot_adds_counts_and_owners() {
    let port4 = |if_index, nat_addr, nat_port, proto| TcNATPortKeyV4 { if_index, nat_addr, nat_port, proto, ..Default::default() };
    let port6 = |if_index, first: u8, nat_port, proto| {
        let mut nat_addr = [0u8; 16];
        nat_addr[0] = first;
        TcNATPortKeyV6 { if_index, nat_addr, nat_port, proto, ..Default::default() }
    };
    let mut dst = new_kernel_flow_live_state_snapshot(true);
    dst.by_rule_id.insert(1, KernelStatsValueV4 { tcp_active_conns: 1, ..Default::default() });
    dst.used_nat_v4.as_mut().unwrap().insert(KernelNATReservationOwnerV4 { key: port4(2, 3, 4, IPPROTO_UDP), session_id: 11 });
    dst.used_nat_v6.as_mut().unwrap().insert(KernelNATReservationOwnerV6 { key: port6(5, 1, 6, IPPROTO_TCP), session_id: 12 });
    dst.flow_entries = 2;

    let mut src = new_kernel_flow_live_state_snapshot(true);
    src.by_rule_id.insert(1, KernelStatsValueV4 { udp_nat_entries: 2, ..Default::default() });
    src.by_rule_id.insert(2, KernelStatsValueV4 { icmp_nat_entries: 3, ..Default::default() });
    src.used_nat_v4.as_mut().unwrap().insert(KernelNATReservationOwnerV4 { key: port4(7, 8, 9, IPPROTO_TCP), session_id: 21 });
    src.used_nat_v6.as_mut().unwrap().insert(KernelNATReservationOwnerV6 { key: port6(10, 2, 11, IPPROTO_UDP), session_id: 22 });
    src.flow_entries = 5;

    merge_kernel_live_state_snapshot(&mut dst, &src);
    assert_eq!(dst.flow_entries, 7);
    let rule1 = dst.by_rule_id[&1];
    assert_eq!((rule1.tcp_active_conns, rule1.udp_nat_entries), (1, 2));
    assert_eq!(dst.by_rule_id[&2].icmp_nat_entries, 3);
    assert_eq!(dst.used_nat_v4.as_ref().unwrap().len(), 2);
    assert_eq!(dst.used_nat_v6.as_ref().unwrap().len(), 2);

    // A destination without owner sets (a runtime snapshot) keeps none.
    let mut runtime = new_kernel_flow_live_state_snapshot(false);
    merge_kernel_live_state_snapshot(&mut runtime, &src);
    assert!(runtime.used_nat_v4.is_none());
}

// TestKernelLiveStatsCorrection.
#[test]
fn kernel_live_stats_correction_is_the_gauge_delta() {
    let observed = BTreeMap::from([(1, sv(100, 10, 4, 3, 2000, 3000)), (2, KernelStatsValueV4 { tcp_active_conns: 1, ..Default::default() })]);
    let live = BTreeMap::from([(1, sv(0, 3, 2, 1, 0, 0)), (3, sv(0, 0, 5, 2, 0, 0))]);
    let got = kernel_live_stats_correction(&observed, &live);
    assert_eq!(got, BTreeMap::from([(1, rs(-7, -2, -2)), (2, rs(-1, 0, 0)), (3, rs(0, 5, 2))]));
}

// TestKernelLiveStatsCorrectionTracksProtocolSpecificCounts.
#[test]
fn kernel_live_stats_correction_tracks_protocol_specific_counts() {
    let observed = BTreeMap::from([(7, sv(0, 5, 5, 4, 0, 0))]);
    let mut live: BTreeMap<u32, KernelStatsValueV4> = BTreeMap::new();
    let counted = TcFlowValueV4 { rule_id: 7, flags: KERNEL_FLOW_FLAG_COUNTED, ..Default::default() };
    let front = TcFlowValueV4 { rule_id: 7, flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..Default::default() };
    for (proto, value) in [(IPPROTO_TCP, counted), (IPPROTO_UDP, counted), (IPPROTO_ICMP, counted), (IPPROTO_TCP, front)] {
        if !kernel_flow_counts_toward_live_gauge(&value) {
            continue;
        }
        let item = live.entry(value.rule_id).or_default();
        if kernel_flow_uses_udp_accounting(proto) {
            item.udp_nat_entries += 1;
        } else if kernel_flow_uses_icmp_accounting(proto) {
            item.icmp_nat_entries += 1;
        } else {
            item.tcp_active_conns += 1;
        }
    }
    assert_eq!(kernel_live_stats_correction(&observed, &live)[&7], rs(-4, -4, -3));
}

// TestMergeKernelStatsCorrectionsIncludesICMP.
#[test]
fn merge_kernel_stats_corrections_includes_icmp() {
    let mut dst = BTreeMap::from([(
        9,
        KernelRuleStats { tcp_active_conns: 1, udp_nat_entries: 2, icmp_nat_entries: 3, total_conns: 4, bytes_in: 5, bytes_out: 6 },
    )]);
    let delta = BTreeMap::from([(
        9,
        KernelRuleStats { tcp_active_conns: 10, udp_nat_entries: 20, icmp_nat_entries: 30, total_conns: 40, bytes_in: 50, bytes_out: 60 },
    )]);
    merge_kernel_stats_corrections(&mut dst, &delta);
    assert_eq!(
        dst[&9],
        KernelRuleStats { tcp_active_conns: 11, udp_nat_entries: 22, icmp_nat_entries: 33, total_conns: 44, bytes_in: 55, bytes_out: 66 }
    );
}

#[test]
fn stats_corrections_apply_sync_and_compare_like_go() {
    let mut stats = BTreeMap::from([(1, KernelRuleStats { tcp_active_conns: 2, bytes_in: 10, ..Default::default() })]);
    apply_kernel_stats_corrections(&mut stats, &BTreeMap::from([(1, rs(-5, 0, 0)), (2, rs(0, 3, 0))]));
    assert_eq!(stats[&1].tcp_active_conns, 0, "corrections clamp at zero");
    assert_eq!(stats[&2].udp_nat_entries, 3, "a correction of an unseen rule adds it");

    // sync keeps the counter parts and replaces the gauges; empty entries go.
    let mut dst = BTreeMap::from([
        (1, KernelRuleStats { tcp_active_conns: 4, bytes_in: 9, ..Default::default() }),
        (2, rs(1, 0, 0)),
        (3, KernelRuleStats { bytes_out: 1, ..Default::default() }),
    ]);
    sync_kernel_live_stats_corrections(&mut dst, &BTreeMap::from([(1, rs(-1, 0, 0)), (4, rs(0, 0, 2))]));
    assert_eq!(
        dst,
        BTreeMap::from([
            (1, KernelRuleStats { tcp_active_conns: -1, bytes_in: 9, ..Default::default() }),
            (3, KernelRuleStats { bytes_out: 1, ..Default::default() }),
            (4, rs(0, 0, 2)),
        ])
    );

    // Go map semantics: a missing entry reads as zero.
    let zero_a = BTreeMap::from([(1, KernelRuleStats::default())]);
    let zero_b = BTreeMap::from([(2, KernelRuleStats::default())]);
    assert!(kernel_stats_corrections_equal(&zero_a, &zero_b));
    assert!(!kernel_stats_corrections_equal(&zero_a, &BTreeMap::new()));
    assert!(!kernel_stats_corrections_equal(&BTreeMap::from([(1, rs(1, 0, 0))]), &zero_b));
}

// TestKernelFlowShouldDeleteUsesProtocolSpecificDatagramIdleTimeout.
#[test]
fn kernel_flow_should_delete_uses_protocol_specific_datagram_idle_timeout() {
    for (name, proto, age_ns, want) in [
        ("icmp expires quickly", IPPROTO_ICMP, KERNEL_ICMP_FLOW_IDLE_TIMEOUT + 1, true),
        ("icmp within timeout survives", IPPROTO_ICMP, KERNEL_ICMP_FLOW_IDLE_TIMEOUT, false),
        ("udp keeps longer timeout", IPPROTO_UDP, KERNEL_ICMP_FLOW_IDLE_TIMEOUT + 1, false),
        ("udp still expires eventually", IPPROTO_UDP, KERNEL_UDP_FLOW_IDLE_TIMEOUT + 1, true),
    ] {
        let key = TcFlowKeyV4 { proto, ..Default::default() };
        let value = TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_FULL_NAT, nat_addr: 1, nat_port: 1, last_seen_ns: 1, ..Default::default() };
        assert_eq!(kernel_flow_should_delete(&key, &value, 1 + age_ns, true), want, "{name}");
    }
}

// TestKernelFlowShouldDeleteTCPClosingLifecycle.
#[test]
fn kernel_flow_should_delete_tcp_closing_lifecycle() {
    let key = TcFlowKeyV4 { proto: IPPROTO_TCP, ..Default::default() };
    let base = TcFlowValueV4 {
        rule_id: 1,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN,
        nat_addr: 1,
        nat_port: 1,
        last_seen_ns: 1,
        ..Default::default()
    };
    assert_eq!(kernel_flow_delete_reason(&key, &base, 1 + 10 * 60 * 1_000_000_000 + 1, true), "");
    assert_eq!(kernel_flow_delete_reason(&key, &base, 1 + KERNEL_TCP_FLOW_IDLE_TIMEOUT + 1, true), "tcp_idle_timeout");

    let mut one_sided = base;
    one_sided.flags |= KERNEL_FLOW_FLAG_FRONT_CLOSING;
    one_sided.front_close_seen_ns = 2;
    assert_eq!(kernel_flow_delete_reason(&key, &one_sided, 2 + KERNEL_TCP_CLOSING_GRACE_NS + 1, true), "", "one-sided FIN");

    let mut both_sides = one_sided;
    both_sides.flags |= KERNEL_FLOW_FLAG_REPLY_CLOSING;
    assert_eq!(kernel_flow_delete_reason(&key, &both_sides, 2 + KERNEL_TCP_CLOSING_GRACE_NS, true), "", "two-sided FIN at grace boundary");
    assert_eq!(kernel_flow_delete_reason(&key, &both_sides, 2 + KERNEL_TCP_CLOSING_GRACE_NS + 1, true), "tcp_closing_grace_expired");

    let mut front = both_sides;
    front.flags |= KERNEL_FLOW_FLAG_FRONT_ENTRY;
    assert_eq!(kernel_flow_delete_reason(&key, &front, 2 + KERNEL_TCP_FLOW_IDLE_TIMEOUT + 1, true), "", "full-NAT front entry");
}

#[test]
fn delete_reasons_cover_invalid_entries_and_the_configured_tcp_timeout() {
    let key = TcFlowKeyV4 { proto: IPPROTO_TCP, ..Default::default() };
    let front_only = TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_FRONT_ENTRY, ..Default::default() };
    assert_eq!(kernel_flow_delete_reason(&key, &front_only, 0, false), "front_entry_without_fullnat");
    let missing_nat = TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_FULL_NAT, ..Default::default() };
    assert_eq!(kernel_flow_delete_reason(&key, &missing_nat, 0, false), "fullnat_missing_nat");
    let plain = TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, ..Default::default() };
    assert_eq!(kernel_flow_delete_reason(&key, &plain, 100, false), "", "no clock, no age");
    assert_eq!(kernel_flow_delete_reason(&key, &plain, 100, true), "invalid_last_seen");
    let seen = TcFlowValueV4 { last_seen_ns: 10, ..plain };
    assert_eq!(kernel_flow_delete_reason(&key, &seen, 5, true), "", "refreshed after the clock sample");
    assert_eq!(kernel_flow_delete_reason_with_tcp_idle_timeout(&key, &seen, 10 + 61, true, 60), "tcp_idle_timeout");
    let unreplied = TcFlowValueV4 { flags: 0, ..seen };
    assert_eq!(kernel_flow_delete_reason(&key, &unreplied, 10 + KERNEL_TCP_UNREPLIED_TIMEOUT + 1, true), "tcp_unreplied_timeout");

    let key6 = TcFlowKeyV6 { proto: IPPROTO_TCP, ..Default::default() };
    let seen6 = TcFlowValueV6 { rule_id: 1, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, last_seen_ns: 10, ..Default::default() };
    assert!(!kernel_flow_should_delete_v6(&key6, &seen6, 11, true));
    assert!(kernel_flow_should_delete_v6_with_tcp_idle_timeout(&key6, &seen6, 10 + 61, true, 60));
    assert!(kernel_flow_should_delete_v6(&key6, &TcFlowValueV6 { last_seen_ns: 0, ..seen6 }, 11, true));
}

/// Full cone maps a client's port once for all servers, so the end of one
/// connection must not close the port to the others.
#[test]
fn a_full_cone_mapping_outlives_a_closed_connection() {
    let key = TcFlowKeyV4 { proto: IPPROTO_TCP, ..Default::default() };
    let closed = KERNEL_FLOW_FLAG_REPLY_SEEN | KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING;
    let one = TcFlowValueV4 { rule_id: 1, flags: closed, last_seen_ns: 500, front_close_seen_ns: 10, ..Default::default() };
    let shared = TcFlowValueV4 { flags: closed | KERNEL_FLOW_FLAG_FULL_CONE, ..one };
    let grace = 10 + KERNEL_TCP_CLOSING_GRACE_NS + 1;
    assert_eq!(kernel_flow_delete_reason(&key, &one, grace, true), "tcp_closing_grace_expired");
    assert_eq!(kernel_flow_delete_reason(&key, &shared, grace, true), "");
    let quiet = 500 + KERNEL_TCP_HALF_OPEN_TIMEOUT;
    assert_eq!(kernel_flow_delete_reason(&key, &shared, quiet, true), "");
    assert_eq!(kernel_flow_delete_reason(&key, &shared, quiet + 1, true), "tcp_full_cone_closed", "a minute after its last packet");

    // Data between the FINs of the two sides takes the first mark off. The
    // client's own FIN is left then; one from outside can come from anybody.
    for (mark, reason) in [(KERNEL_FLOW_FLAG_FRONT_CLOSING, "tcp_full_cone_closed"), (KERNEL_FLOW_FLAG_REPLY_CLOSING, "")] {
        let half = TcFlowValueV4 { flags: KERNEL_FLOW_FLAG_REPLY_SEEN | KERNEL_FLOW_FLAG_FULL_CONE | mark, ..one };
        let quiet = 500 + KERNEL_TCP_HALF_CLOSED_TIMEOUT;
        assert_eq!(kernel_flow_delete_reason(&key, &half, quiet, true), "");
        assert_eq!(kernel_flow_delete_reason(&key, &half, quiet + 1, true), reason);
        let alone = TcFlowValueV4 { flags: half.flags & !KERNEL_FLOW_FLAG_FULL_CONE, ..half };
        assert_eq!(kernel_flow_delete_reason(&key, &alone, quiet + 1, true), "", "a connection of its own waits for the other side");
    }
}

#[test]
fn a_half_open_flow_goes_after_a_minute() {
    let key = TcFlowKeyV4 { proto: IPPROTO_TCP, ..Default::default() };
    let open = TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, last_seen_ns: 10, ..Default::default() };
    let half = TcFlowValueV4 { flags: open.flags | KERNEL_FLOW_FLAG_HALF_OPEN, ..open };
    let end = 10 + KERNEL_TCP_HALF_OPEN_TIMEOUT;
    assert_eq!(kernel_flow_delete_reason(&key, &half, end, true), "");
    assert_eq!(kernel_flow_delete_reason(&key, &half, end + 1, true), "tcp_half_open_timeout");
    assert_eq!(kernel_flow_delete_reason(&key, &open, end + 1, true), "", "the client has answered");
    assert_eq!(kernel_flow_delete_reason_with_tcp_idle_timeout(&key, &half, 10 + 31, true, 30), "tcp_idle_timeout", "a shorter idle timeout still counts");
    let udp = TcFlowKeyV4 { proto: IPPROTO_UDP, ..key };
    assert_eq!(kernel_flow_delete_reason(&udp, &half, end + 1, true), "");

    let key6 = TcFlowKeyV6 { proto: IPPROTO_TCP, ..Default::default() };
    let open6 = TcFlowValueV6 { rule_id: 1, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, last_seen_ns: 10, ..Default::default() };
    let half6 = TcFlowValueV6 { flags: open6.flags | KERNEL_FLOW_FLAG_HALF_OPEN, ..open6 };
    assert!(!kernel_flow_should_delete_v6(&key6, &half6, end, true));
    assert!(kernel_flow_should_delete_v6(&key6, &half6, end + 1, true));
    assert!(!kernel_flow_should_delete_v6(&key6, &open6, end + 1, true));
}

#[test]
fn orphan_front_candidates_follow_go() {
    let key = TcFlowKeyV4 { proto: IPPROTO_TCP, ..Default::default() };
    let front = TcFlowValueV4 {
        rule_id: 1,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY | KERNEL_FLOW_FLAG_REPLY_SEEN,
        nat_addr: 1,
        nat_port: 1,
        last_seen_ns: 1,
        ..Default::default()
    };
    assert!(!kernel_orphan_front_should_delete(&key, &front, 2, true), "a fresh front stays");
    assert!(kernel_orphan_front_should_delete(&key, &front, 1 + KERNEL_TCP_ORPHAN_FRONT_IDLE_TIMEOUT + 1, true), "an idle TCP front goes");
    let reply = TcFlowValueV4 { flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_REPLY_SEEN, ..front };
    assert!(!kernel_orphan_front_should_delete(&key, &reply, u64::MAX, true), "only fronts are orphan candidates");
    let closing = TcFlowValueV4 { flags: front.flags | KERNEL_FLOW_FLAG_FRONT_CLOSING | KERNEL_FLOW_FLAG_REPLY_CLOSING, ..front };
    assert!(!kernel_orphan_tcp_front_idle_expired(IPPROTO_TCP, closing.flags, 1, u64::MAX, true));
    assert!(!kernel_orphan_tcp_front_idle_expired(IPPROTO_UDP, front.flags, 1, u64::MAX, true));
}

#[test]
fn pair_tracker_reports_fronts_without_reply() {
    let mut pairs: KernelFlowPairTracker<u32> = KernelFlowPairTracker::default();
    let a = KernelFlowSessionIdentity { session_id: 1, proto: IPPROTO_TCP };
    let b = KernelFlowSessionIdentity { session_id: 2, proto: IPPROTO_TCP };
    assert!(pairs.orphan_fronts().is_none());
    pairs.observe(a, true, 10);
    pairs.observe(b, true, 20);
    pairs.observe(b, true, 21);
    pairs.observe(a, false, 11);
    pairs.observe(a, true, 12);
    assert_eq!(pairs.orphan_fronts(), Some(HashSet::from([20, 21])));
}

#[test]
fn nat_prune_state_clone_drops_empty_sets_and_xdp_values_translate() {
    let state = KernelNATPruneState {
        active_v4: Some(BTreeSet::new()),
        draining_old_v6: Some(BTreeSet::from([TcNATPortKeyV6::default()])),
        ..Default::default()
    };
    let cloned = state.clone_state();
    assert!(cloned.active_v4.is_none());
    assert_eq!(cloned.draining_old_v6.as_ref().map(BTreeSet::len), Some(1));

    let xdp = XdpFlowValueV4 { rule_id: 3, nat_port: 4, flags: 5, front_mac: [1; 6], session_id: 6, ..Default::default() };
    let tc = kernel_flow_value_from_xdp(&xdp);
    assert_eq!((tc.rule_id, tc.nat_port, tc.flags, tc.session_id), (3, 4, 5, 6));

    use crate::kernel_dualstack_maps_linux::{XDP_RULE_FLAG_BRIDGE_INGRESS_L2, XDP_RULE_FLAG_EGRESS_NAT, XDP_RULE_FLAG_FULL_NAT};
    assert_eq!(
        normalize_xdp_kernel_rule_flags(XDP_RULE_FLAG_FULL_NAT | XDP_RULE_FLAG_EGRESS_NAT | XDP_RULE_FLAG_BRIDGE_INGRESS_L2),
        KERNEL_RULE_FLAG_FULL_NAT | KERNEL_RULE_FLAG_EGRESS_NAT
    );
}

#[test]
fn reply_and_peer_keys_follow_the_c_builders() {
    let rule = TcRuleValueV4 { out_if_index: 9, backend_addr: 7, backend_port: 80, ..Default::default() };
    let front = TcFlowValueV4 { nat_addr: 3, nat_port: 20000, front_addr: 5, front_port: 443, ..Default::default() };
    let reply = kernel_reply_flow_key_from_front_v4(&rule, &front, IPPROTO_TCP);
    assert_eq!((reply.if_index, reply.src_addr, reply.dst_addr, reply.src_port, reply.dst_port), (9, 7, 3, 80, 20000));
    let egress = TcRuleValueV4 { flags: KERNEL_RULE_FLAG_EGRESS_NAT, ..rule };
    let reply = kernel_reply_flow_key_from_front_v4(&egress, &front, IPPROTO_TCP);
    assert_eq!((reply.src_addr, reply.src_port), (5, 443), "egress NAT replies come from the destination");
    let peer = kernel_nat_peer_key_from_reply_v4(&reply);
    assert_eq!((peer.port.if_index, peer.port.nat_addr, peer.port.nat_port, peer.peer_addr, peer.peer_port), (9, 3, 20000, 5, 443));
    assert_eq!(
        go_peer_key_v4(&peer),
        "{Port:{IfIndex:9 NATAddr:3 NATPort:20000 Proto:6 Pad:0} PeerAddr:5 PeerPort:443 Pad:[0 0]}"
    );
}

// ---- root: real maps ----

// TestReconcileKernelStatsCorrectionFromCandidates.
#[test]
#[ignore = "needs root"]
fn root_reconcile_kernel_stats_correction_from_candidates() {
    let stats = new_map(crate::kernel_runtime_linux::KERNEL_STATS_MAP_NAME, MapType::HASH, 4, size::<KernelStatsValueV4>(), 32);
    for (rule_id, value) in [
        (1u32, KernelStatsValueV4 { tcp_active_conns: 10, ..Default::default() }),
        (2, KernelStatsValueV4 { udp_nat_entries: 4, ..Default::default() }),
        (99, KernelStatsValueV4 { tcp_active_conns: 30, ..Default::default() }),
    ] {
        stats.put(&rule_id, &value).unwrap();
    }
    let live = BTreeMap::from([
        (1, KernelStatsValueV4 { tcp_active_conns: 3, ..Default::default() }),
        (3, KernelStatsValueV4 { tcp_active_conns: 2, ..Default::default() }),
    ]);
    let current = BTreeMap::from([(2, rs(0, -1, 0))]);
    let got = reconcile_kernel_stats_correction_from_candidates(Some(&stats), &live, &current).unwrap();
    assert_eq!(got, BTreeMap::from([(1, rs(-7, 0, 0)), (2, rs(0, -4, 0)), (3, rs(2, 0, 0))]), "rule 99 is no candidate");

    // The full snapshot and copy paths see the same values.
    let observed = snapshot_kernel_stats_values(Some(&stats)).unwrap();
    assert_eq!(observed.len(), 3);
    let snapshot = snapshot_kernel_stats_from_map(Some(&stats), &BTreeMap::from([(99, rs(-40, 0, 0))])).unwrap();
    assert_eq!(snapshot.by_rule_id[&99].tcp_active_conns, 0);
    let per_cpu = new_map("stats_pcpu", MapType::PER_CPU_HASH, 4, size::<KernelStatsValueV4>(), 32);
    copy_kernel_stats_map(Some(&per_cpu), &stats).unwrap();
    assert_eq!(lookup_kernel_stats_value(Some(&per_cpu), 1).unwrap().unwrap().tcp_active_conns, 10);
    let back = hash::<u32, KernelStatsValueV4>("stats_back", 32);
    copy_kernel_stats_map(Some(&back), &per_cpu).unwrap();
    assert_eq!(snapshot_kernel_stats_values(Some(&back)).unwrap(), observed);
    assert!(lookup_kernel_stats_value(Some(&back), 1234).unwrap().is_none());
}

// TestPruneOrphanKernelNATReservationsTracksRemainingEntries.
#[test]
#[ignore = "needs root"]
fn root_prune_orphan_kernel_nat_reservations_tracks_remaining_entries() {
    let nat = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_v4", 16);
    let used_key = TcNATPortKeyV4 { if_index: 2, nat_addr: 3, nat_port: 4, proto: IPPROTO_TCP, ..Default::default() };
    let stale_key = TcNATPortKeyV4 { if_index: 5, nat_addr: 6, nat_port: 7, proto: IPPROTO_UDP, ..Default::default() };
    let used_owner = KernelNATReservationOwnerV4 { key: used_key, session_id: 101 };
    let stale_owner = KernelNATReservationOwnerV4 { key: stale_key, session_id: 202 };
    for owner in [used_owner, stale_owner] {
        nat.put(&owner.key, &TcNATPortValue { rule_id: 1, session_id: owner.session_id, ..Default::default() }).unwrap();
    }
    let used = BTreeSet::from([used_owner]);
    let (remaining, deleted, candidates) = prune_orphan_kernel_nat_reservations(Some(&nat), Some(&used), None).unwrap();
    assert_eq!((remaining, deleted), (2, 0));
    assert_eq!(candidates, Some(BTreeSet::from([stale_owner])));

    let replacement = KernelNATReservationOwnerV4 { key: stale_key, session_id: 303 };
    nat.put(&stale_key, &TcNATPortValue { rule_id: 2, session_id: replacement.session_id, ..Default::default() }).unwrap();
    let (remaining, deleted, candidates) = prune_orphan_kernel_nat_reservations(Some(&nat), Some(&used), candidates.as_ref()).unwrap();
    assert_eq!((remaining, deleted), (2, 0));
    assert_eq!(candidates, Some(BTreeSet::from([replacement])));

    let (remaining, deleted, _) = prune_orphan_kernel_nat_reservations(Some(&nat), Some(&used), candidates.as_ref()).unwrap();
    assert_eq!((remaining, deleted), (1, 1));
    assert_eq!(count_kernel_nat_map_entries(Some(&nat)).unwrap(), 1);
}

#[test]
#[ignore = "needs root"]
fn root_shared_nat_ports_are_reclaimed_in_two_passes() {
    let ports = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_v4", 16);
    let peers = hash::<TcNATPeerKeyV4, TcNATPeerValue>("peers_v4", 16);
    let shared = TcNATPortKeyV4 { if_index: 2, nat_addr: 3, nat_port: 4000, proto: IPPROTO_UDP, ..Default::default() };
    let idle = TcNATPortKeyV4 { nat_port: 4001, ..shared };
    for key in [shared, idle] {
        ports.put(&key, &TcNATPortValue { mode: KERNEL_NAT_PORT_SHARED, ..Default::default() }).unwrap();
    }
    let peer = TcNATPeerKeyV4 { port: shared, peer_addr: 9, peer_port: 53, ..Default::default() };
    peers.put(&peer, &TcNATPeerValue { session_id: 7, ..Default::default() }).unwrap();
    let used = BTreeSet::from([KernelNATPeerOwner { key: peer, session_id: 7 }]);
    let refs = KernelRuntimeMapRefs { nat_v4: Some(&ports), nat_peers_v4: Some(&peers), ..Default::default() };
    let usage = KernelNATBankUsage { peers_active_v4: Some(used), ..Default::default() };

    let first = prune_orphan_kernel_nat_banks(&refs, &usage, KernelNATPruneState::default()).unwrap();
    assert_eq!((first.nat_entries, first.deleted, first.reclaimed), (1, 0, 0));
    let mode = |key: &TcNATPortKeyV4| ports.lookup::<TcNATPortKeyV4, TcNATPortValue>(key).map(|value| value.mode);
    assert_eq!(mode(&idle).unwrap(), KERNEL_NAT_PORT_DRAINING, "an unused shared port is marked draining");
    assert_eq!(mode(&shared).unwrap(), KERNEL_NAT_PORT_SHARED);
    assert_eq!(first.next_state.draining_active_v4, Some(BTreeSet::from([idle])));

    let second = prune_orphan_kernel_nat_banks(&refs, &usage, first.next_state).unwrap();
    assert_eq!(second.reclaimed, 1);
    assert!(mode(&idle).unwrap_err().is_key_not_exist(), "the drained port is deleted a pass later");
    assert_eq!(count_kernel_nat_map_entries(Some(&ports)).unwrap(), 0, "shared ports are no mappings");
}

// TestSnapshotXDPKernelLiveStateFromRuntimeMapRefsCountsV4Flows.
#[test]
#[ignore = "needs root"]
fn root_snapshot_xdp_kernel_live_state_counts_v4_flows() {
    let flows = hash::<TcFlowKeyV4, XdpFlowValueV4>("flows_v4", 16);
    let reply_key = TcFlowKeyV4 { if_index: 5, src_addr: 10, dst_addr: 20, src_port: 1234, dst_port: 20000, proto: IPPROTO_TCP, ..Default::default() };
    let reply = XdpFlowValueV4 { rule_id: 7, flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT, nat_addr: 30, nat_port: 20000, last_seen_ns: 2, ..Default::default() };
    flows.put(&reply_key, &reply).unwrap();
    let front_key = TcFlowKeyV4 { if_index: 5, src_addr: 11, dst_addr: 21, src_port: 2345, dst_port: 10000, proto: IPPROTO_TCP, ..Default::default() };
    let front = XdpFlowValueV4 { flags: reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..reply };
    flows.put(&front_key, &front).unwrap();

    let live = snapshot_xdp_kernel_live_state_from_runtime_map_refs(&KernelRuntimeMapRefs { flows_v4: Some(&flows), ..Default::default() }, true).unwrap();
    assert_eq!(live.flow_entries, 2);
    let rule = live.by_rule_id[&7];
    assert_eq!((rule.tcp_active_conns, rule.udp_nat_entries, rule.icmp_nat_entries), (1, 0, 0));
    assert_eq!(live.nat_by_bank.active_v4.as_ref().map(BTreeSet::len), Some(1));
    assert!(live.used_nat_v4.is_none(), "runtime snapshot retained duplicate aggregate NAT owners");
    // Both entries share session 0: the front has its reply, no orphans.
    assert!(live.orphan_fronts_by_bank.active_v4.is_none());
}

// TestSnapshotKernelLiveStateFromFlowsV6TracksNATReservations.
#[test]
#[ignore = "needs root"]
fn root_snapshot_kernel_live_state_from_flows_v6_tracks_nat_reservations() {
    let flows = hash::<TcFlowKeyV6, TcFlowValueV6>("flows_v6", 16);
    let mut key = TcFlowKeyV6 { if_index: 6, src_port: 1234, dst_port: 20000, proto: IPPROTO_TCP, ..Default::default() };
    key.src_addr[0] = 1;
    key.dst_addr[0] = 2;
    let mut value = TcFlowValueV6 { rule_id: 21, flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT, nat_port: 20000, last_seen_ns: 2, ..Default::default() };
    value.nat_addr[0] = 3;
    flows.put(&key, &value).unwrap();
    let live = snapshot_kernel_live_state_from_flows_v6(None, Some(&flows), true).unwrap();
    assert_eq!(live.flow_entries, 1);
    assert_eq!(live.by_rule_id[&21].tcp_active_conns, 1);
    assert_eq!(live.used_nat_v6.as_ref().map(BTreeSet::len), Some(1));
}

// TestPruneStaleXDPFlowsMapDeletesInvalidFlow.
#[test]
#[ignore = "needs root"]
fn root_prune_stale_xdp_flows_map_deletes_invalid_flow() {
    let flows = hash::<TcFlowKeyV4, XdpFlowValueV4>("flows_v4", 16);
    let key = TcFlowKeyV4 { if_index: 5, src_addr: 10, dst_addr: 20, src_port: 1234, dst_port: 20000, proto: IPPROTO_TCP, ..Default::default() };
    let value = XdpFlowValueV4 {
        rule_id: 11,
        flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT,
        nat_addr: 30,
        nat_port: 20000,
        in_if_index: 5,
        front_addr: 40,
        client_addr: 50,
        front_port: 10000,
        client_port: 1234,
        ..Default::default()
    };
    flows.put(&key, &value).unwrap();
    let mut state = KernelFlowPruneState::default();
    let (corrections, metrics, result) = prune_stale_xdp_flows_map(None, &flows, KernelNATBankMaps::default(), &mut state, 1, KERNEL_TCP_FLOW_IDLE_TIMEOUT);
    result.unwrap();
    assert_eq!(metrics.deleted, 1);
    assert_eq!(corrections[&11].tcp_active_conns, -1);
    assert_eq!(count_xdp_flow_map_entries(&flows).unwrap(), 0);
}

fn invalid_flows(flows: &Map, count: u32) {
    for i in 0..count {
        let key = TcFlowKeyV4 { if_index: 1, src_addr: i + 1, proto: IPPROTO_TCP, ..Default::default() };
        flows.put(&key, &TcFlowValueV4 { rule_id: 1, flags: KERNEL_FLOW_FLAG_FRONT_ENTRY, ..Default::default() }).unwrap();
    }
}

#[test]
#[ignore = "needs root"]
fn root_budgeted_prune_walks_the_map_across_passes() {
    // Batch: a pass stops at the budget; the cursor it leaves open fails the
    // next pass like Go's per-map cursor, which falls back to the walk.
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_v4", 64);
    invalid_flows(&flows, 10);
    let mut state = KernelFlowPruneState::default();
    // A hash map's batch returns whole buckets and stops before one that
    // does not fit, so with the map's random hash seed the first pass can
    // scan fewer than the budget when keys collide.
    let (_, metrics, result) = prune_stale_kernel_flows_map(None, &flows, KernelNATBankMaps::default(), &mut state, 4, 0);
    result.unwrap();
    let mut left;
    if state.batch_supported {
        assert!((1..=4).contains(&metrics.scanned) && metrics.deleted == metrics.scanned, "{metrics:?}");
        assert!(state.batch_cursor_open);
        left = 10 - metrics.deleted;
        let (_, metrics, result) = prune_stale_kernel_flows_map(None, &flows, KernelNATBankMaps::default(), &mut state, 4, 0);
        result.unwrap();
        assert!(state.batch_support_known && !state.batch_supported, "the reused cursor switched the bank to the walk");
        assert_eq!(metrics.deleted, 4);
        left -= 4;
    } else {
        // A bucket bigger than what was left of the budget (keys that share
        // one under the map's random hash seed) made the kernel answer
        // ENOSPC within the first pass, which fell back to the walk there,
        // as Go's does. What the batch deleted before that is not in the
        // walk's metrics (nor in Go's), so count what is left.
        assert!(state.batch_support_known && !state.batch_cursor_open);
        assert_eq!(metrics.deleted, 4, "{metrics:?}");
        left = count_kernel_flow_map_entries(&flows).unwrap();
    }
    // The walk takes exactly the budget.
    while left > 0 {
        let (_, metrics, result) = prune_stale_kernel_flows_map(None, &flows, KernelNATBankMaps::default(), &mut state, 4, 0);
        result.unwrap();
        assert_eq!(metrics.deleted, left.min(4));
        left -= metrics.deleted;
    }
    assert_eq!(count_kernel_flow_map_entries(&flows).unwrap(), 0);

    // A full scan without state.
    invalid_flows(&flows, 3);
    let (_, metrics, result) = prune_stale_kernel_flows_map_full(None, &flows, KernelNATBankMaps::default(), 1, 0, false);
    result.unwrap();
    assert_eq!(metrics.deleted, 3);
}

// TestDeleteStaleKernelFlowV6DeletesNATReservation.
#[test]
#[ignore = "needs root"]
fn root_delete_stale_kernel_flow_v6_deletes_nat_reservation() {
    let flows = hash::<TcFlowKeyV6, TcFlowValueV6>("flows_v6", 16);
    let nat = hash::<TcNATPortKeyV6, TcNATPortValue>("nat_v6", 16);
    let a = |b: u8| {
        let mut addr = [0u8; 16];
        addr[0] = b;
        addr
    };
    let reply_key = TcFlowKeyV6 { if_index: 8, src_addr: a(1), dst_addr: a(2), src_port: 80, dst_port: 20000, proto: IPPROTO_TCP, ..Default::default() };
    let session_id = 31001;
    let reply = TcFlowValueV6 {
        rule_id: 31,
        flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT,
        nat_addr: a(3),
        nat_port: 20000,
        in_if_index: 5,
        front_addr: a(4),
        client_addr: a(5),
        front_port: 443,
        client_port: 12345,
        last_seen_ns: 1,
        session_id,
        ..Default::default()
    };
    let front_key = TcFlowKeyV6 { if_index: 5, src_addr: a(5), dst_addr: a(4), src_port: 12345, dst_port: 443, proto: IPPROTO_TCP, ..Default::default() };
    let front = TcFlowValueV6 { flags: reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..reply };
    flows.put(&reply_key, &reply).unwrap();
    flows.put(&front_key, &front).unwrap();
    let nat_key = TcNATPortKeyV6 { if_index: 8, nat_addr: a(3), nat_port: 20000, proto: IPPROTO_TCP, ..Default::default() };
    nat.put(&nat_key, &TcNATPortValue { rule_id: 31, session_id, ..Default::default() }).unwrap();

    let mut corrections = BTreeMap::new();
    let nat_maps = KernelNATBankMaps { ports: Some(&nat), peers: None };
    delete_stale_kernel_flow_v6(None, &flows, nat_maps, &StaleKernelFlowV6 { key: reply_key, value: reply }, &mut corrections);
    assert_eq!(corrections[&31].tcp_active_conns, -1);
    assert_eq!(count_kernel_flow_map_entries_v6(&flows).unwrap(), 0);
    assert_eq!(count_kernel_nat_map_entries_v6(Some(&nat)).unwrap(), 0);
}

// TestPurgeKernelFlowsForRuleIDsPurgesIPv6State.
#[test]
#[ignore = "needs root"]
fn root_purge_kernel_flows_for_rule_ids_purges_ipv6_state() {
    let flows = hash::<TcFlowKeyV6, TcFlowValueV6>("flows_v6", 16);
    let nat = hash::<TcNATPortKeyV6, TcNATPortValue>("nat_v6", 16);
    let a = |b: u8| {
        let mut addr = [0u8; 16];
        addr[0] = b;
        addr
    };
    let reply_key = TcFlowKeyV6 { if_index: 9, src_addr: a(1), dst_addr: a(2), src_port: 80, dst_port: 21000, proto: IPPROTO_TCP, ..Default::default() };
    let session_id = 41001;
    let reply = TcFlowValueV6 {
        rule_id: 41,
        flags: KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_FULL_NAT,
        nat_addr: a(3),
        nat_port: 21000,
        in_if_index: 6,
        front_addr: a(4),
        client_addr: a(5),
        front_port: 443,
        client_port: 34567,
        session_id,
        ..Default::default()
    };
    flows.put(&reply_key, &reply).unwrap();
    let nat_key = TcNATPortKeyV6 { if_index: 9, nat_addr: a(3), nat_port: 21000, proto: IPPROTO_TCP, ..Default::default() };
    nat.put(&nat_key, &TcNATPortValue { rule_id: 41, session_id, ..Default::default() }).unwrap();

    let refs = KernelRuntimeMapRefs { flows_v6: Some(&flows), nat_v6: Some(&nat), ..Default::default() };
    let (corrections, deleted, result) = purge_kernel_flows_for_rule_ids(&refs, &BTreeSet::from([41]));
    result.unwrap();
    assert_eq!(deleted, 1);
    assert_eq!(corrections[&41].tcp_active_conns, -1);
    assert_eq!(count_kernel_flow_map_entries_v6(&flows).unwrap(), 0);
    assert_eq!(count_kernel_nat_map_entries_v6(Some(&nat)).unwrap(), 0);
}

fn target(rule_id: u32, rule_revision: u64, if_index: u32) -> KernelFlowPurgeTarget {
    KernelFlowPurgeTarget { rule_id, rule_revision, if_index }
}

// TestPurgeKernelFlowsForTargetsMatchesExactRevisionAcrossTCBanks and
// ...AcrossXDPBanks.
#[test]
#[ignore = "needs root"]
fn root_purge_kernel_flows_for_targets_matches_exact_revision_across_banks() {
    for xdp in [false, true] {
        let value_size = if xdp { size::<XdpFlowValueV4>() } else { size::<TcFlowValueV4>() };
        let active = new_map("flows_v4", MapType::HASH, size::<TcFlowKeyV4>(), value_size, 16);
        let old = new_map("flows_old_v4", MapType::HASH, size::<TcFlowKeyV4>(), value_size, 16);
        let (rule_id, old_revision, new_revision) = (51u32, 5101u64, 5102u64);
        let key = |if_index, src_addr, src_port| TcFlowKeyV4 { if_index, src_addr, dst_addr: src_addr + 1, src_port, dst_port: 80, proto: IPPROTO_TCP, ..Default::default() };
        let (old_active, new_active, old_bank) = (key(1, 1, 1001), key(1, 3, 1002), key(2, 5, 1003));
        for (m, k, revision) in [(&active, old_active, old_revision), (&active, new_active, new_revision), (&old, old_bank, old_revision)] {
            if xdp {
                m.put(&k, &XdpFlowValueV4 { rule_id, rule_revision: revision, session_id: k.src_port as u64, ..Default::default() }).unwrap();
            } else {
                m.put(&k, &TcFlowValueV4 { rule_id, rule_revision: revision, session_id: k.src_port as u64, ..Default::default() }).unwrap();
            }
        }
        let refs = KernelRuntimeMapRefs { flows_v4: Some(&active), flows_old_v4: Some(&old), ..Default::default() };
        let (_, deleted, result) = purge_kernel_flows_for_targets(&refs, &BTreeSet::from([target(rule_id, old_revision, 0)]), xdp);
        result.unwrap();
        assert_eq!(deleted, 2, "xdp={xdp}");
        let count = |m: &Map| if xdp { count_xdp_flow_map_entries(m).unwrap() } else { count_kernel_flow_map_entries(m).unwrap() };
        assert_eq!((count(&active), count(&old)), (1, 0), "xdp={xdp}");
        let preserved = lookup_kernel_flow_value(Some(&active), &new_active).unwrap().unwrap();
        assert_eq!(preserved.rule_revision, new_revision, "xdp={xdp}");
    }
}

// TestPurgeKernelFlowsForTargetsScopesTransparentBridgeMemberWithoutDeletingParent.
#[test]
#[ignore = "needs root"]
fn root_purge_scopes_transparent_bridge_member_without_deleting_parent() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("scope_bridge", 8);
    let (rule_id, revision, session_id) = (65u32, 6501u64, 65001u64);
    let parent_key = TcFlowKeyV4 { if_index: 3, src_addr: 1, dst_addr: 2, src_port: 22, dst_port: 40000, proto: IPPROTO_TCP, ..Default::default() };
    let child_key = TcFlowKeyV4 { if_index: 66, ..parent_key };
    let value = TcFlowValueV4 { rule_id, rule_revision: revision, session_id, flags: KERNEL_FLOW_FLAG_REPLY_SEEN, ..Default::default() };
    flows.put(&parent_key, &value).unwrap();
    flows.put(&child_key, &value).unwrap();
    let refs = KernelRuntimeMapRefs { flows_v4: Some(&flows), ..Default::default() };
    let (_, deleted, result) = purge_kernel_flows_for_targets(&refs, &BTreeSet::from([target(rule_id, revision, 66)]), false);
    result.unwrap();
    assert_eq!(deleted, 1, "only the child-key flow");
    assert_eq!(lookup_kernel_flow_value(Some(&flows), &parent_key).unwrap().unwrap().session_id, session_id);
    assert!(lookup_kernel_flow_value(Some(&flows), &child_key).unwrap().is_none());
}

/// Go `putScopedPurgeV4Session`.
fn put_scoped_purge_v4_session(flows: &Map, rule_id: u32, revision: u64, session_id: u64, reply_if_index: u32, seed: u32) -> (TcFlowKeyV4, TcFlowKeyV4) {
    let (front_addr, client_addr, nat_addr, backend_addr) = (1000 + seed, 2000 + seed, 3000 + seed, 4000 + seed);
    let (front_port, client_port, nat_port, backend_port) = ((10000 + seed) as u16, (20000 + seed) as u16, (30000 + seed) as u16, (4000 + seed) as u16);
    let front_key = TcFlowKeyV4 { if_index: 2, src_addr: client_addr, dst_addr: front_addr, src_port: client_port, dst_port: front_port, proto: IPPROTO_TCP, ..Default::default() };
    let reply_key = TcFlowKeyV4 { if_index: reply_if_index, src_addr: backend_addr, dst_addr: nat_addr, src_port: backend_port, dst_port: nat_port, proto: IPPROTO_TCP, ..Default::default() };
    let reply = TcFlowValueV4 {
        rule_id,
        front_addr,
        client_addr,
        nat_addr,
        in_if_index: front_key.if_index,
        front_port,
        client_port,
        nat_port,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_COUNTED,
        rule_revision: revision,
        session_id,
        ..Default::default()
    };
    let front = TcFlowValueV4 { flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..reply };
    flows.put(&front_key, &front).unwrap();
    flows.put(&reply_key, &reply).unwrap();
    (front_key, reply_key)
}

/// Go `putScopedPurgeV6SessionWithInterfaces`.
fn put_scoped_purge_v6_session(
    flows: &Map,
    rule_id: u32,
    revision: u64,
    session_id: u64,
    front_if_index: u32,
    reply_if_index: u32,
    seed: u8,
) -> (TcFlowKeyV6, TcFlowKeyV6) {
    let addr = |second: u8| {
        let mut a = [0u8; 16];
        (a[0], a[1], a[15]) = (0x20, second, seed);
        a
    };
    let (front_addr, client_addr, nat_addr, backend_addr) = (addr(1), addr(2), addr(3), addr(4));
    let seed = seed as u16;
    let (front_port, client_port, nat_port, backend_port) = (10000 + seed, 20000 + seed, 30000 + seed, 4000 + seed);
    let front_key = TcFlowKeyV6 { if_index: front_if_index, src_addr: client_addr, dst_addr: front_addr, src_port: client_port, dst_port: front_port, proto: IPPROTO_TCP, ..Default::default() };
    let reply_key = TcFlowKeyV6 { if_index: reply_if_index, src_addr: backend_addr, dst_addr: nat_addr, src_port: backend_port, dst_port: nat_port, proto: IPPROTO_TCP, ..Default::default() };
    let reply = TcFlowValueV6 {
        rule_id,
        front_addr,
        client_addr,
        nat_addr,
        in_if_index: front_key.if_index,
        front_port,
        client_port,
        nat_port,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_COUNTED,
        rule_revision: revision,
        session_id,
        ..Default::default()
    };
    let front = TcFlowValueV6 { flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..reply };
    flows.put(&front_key, &front).unwrap();
    flows.put(&reply_key, &reply).unwrap();
    (front_key, reply_key)
}

// TestPurgeKernelFlowsForTargetsScopesInterfaceAcrossTCBanksAndFamilies.
#[test]
#[ignore = "needs root"]
fn root_purge_scopes_interface_across_tc_banks_and_families() {
    let v4 = |name: &str| hash::<TcFlowKeyV4, TcFlowValueV4>(name, 32);
    let v6 = |name: &str| hash::<TcFlowKeyV6, TcFlowValueV6>(name, 32);
    let (active_v4, old_v4, active_v6, old_v6) = (v4("scope_v4_a"), v4("scope_v4_o"), v6("scope_v6_a"), v6("scope_v6_o"));
    let (rule_id, old_revision, current_revision, parent_if, stale_if) = (62u32, 6201u64, 6202u64, 3u32, 66u32);

    let mut v4_expected = Vec::new();
    for (bank, flows) in [&active_v4, &old_v4].into_iter().enumerate() {
        let bank = bank as u32;
        let (pf, pr) = put_scoped_purge_v4_session(flows, rule_id, old_revision, 100 + bank as u64, parent_if, 10 + bank);
        let (sf, sr) = put_scoped_purge_v4_session(flows, rule_id, old_revision, 200 + bank as u64, stale_if, 20 + bank);
        let (rf, rr) = put_scoped_purge_v4_session(flows, rule_id, current_revision, 300 + bank as u64, stale_if, 30 + bank);
        v4_expected.push((flows, vec![sf, sr], vec![pf, pr, rf, rr]));
    }
    let mut v6_expected = Vec::new();
    for (bank, flows) in [&active_v6, &old_v6].into_iter().enumerate() {
        let b = bank as u8;
        let (pf, pr) = put_scoped_purge_v6_session(flows, rule_id, old_revision, 400 + bank as u64, 2, parent_if, 40 + b);
        let (sf, sr) = put_scoped_purge_v6_session(flows, rule_id, old_revision, 500 + bank as u64, 2, stale_if, 50 + b);
        let (df, dr) = put_scoped_purge_v6_session(flows, rule_id, old_revision, 700 + bank as u64, stale_if, parent_if, 70 + b);
        let (rf, rr) = put_scoped_purge_v6_session(flows, rule_id, current_revision, 600 + bank as u64, 2, stale_if, 60 + b);
        v6_expected.push((flows, vec![sf, sr, df, dr], vec![pf, pr, rf, rr]));
    }

    let refs = KernelRuntimeMapRefs { flows_v4: Some(&active_v4), flows_old_v4: Some(&old_v4), flows_v6: Some(&active_v6), flows_old_v6: Some(&old_v6), ..Default::default() };
    let (corrections, deleted, result) = purge_kernel_flows_for_targets(&refs, &BTreeSet::from([target(rule_id, old_revision, stale_if)]), false);
    result.unwrap();
    assert_eq!(deleted, 12, "entries from six stale session pairs");
    assert_eq!(corrections[&rule_id].tcp_active_conns, -6);
    for (flows, deleted, preserved) in v4_expected {
        assert_eq!(count_kernel_flow_map_entries(flows).unwrap(), preserved.len() as i64);
        assert!(deleted.iter().all(|k| lookup_kernel_flow_value(Some(flows), k).unwrap().is_none()), "scoped purge retained an IPv4 key");
        assert!(preserved.iter().all(|k| lookup_kernel_flow_value(Some(flows), k).unwrap().is_some()), "scoped purge removed an IPv4 key");
    }
    for (flows, deleted, preserved) in v6_expected {
        assert_eq!(count_kernel_flow_map_entries_v6(flows).unwrap(), preserved.len() as i64);
        assert!(deleted.iter().all(|k| lookup_kernel_flow_value_v6(flows, k).unwrap().is_none()), "scoped purge retained an IPv6 key");
        assert!(preserved.iter().all(|k| lookup_kernel_flow_value_v6(flows, k).unwrap().is_some()), "scoped purge removed an IPv6 key");
    }
}

// TestPurgeKernelFlowsForTargetsHandlesMixedScopedAndFullRevisionTargets.
#[test]
#[ignore = "needs root"]
fn root_purge_handles_mixed_scoped_and_full_revision_targets() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("scope_mixed", 16);
    let (scoped_rule, scoped_revision, full_rule, full_revision, parent_if, stale_if) = (66u32, 6601u64, 67u32, 6701u64, 3u32, 77u32);
    let scoped_parent = TcFlowKeyV4 { if_index: parent_if, src_addr: 1, dst_addr: 2, src_port: 1001, dst_port: 22, proto: IPPROTO_TCP, ..Default::default() };
    let scoped_child = TcFlowKeyV4 { if_index: stale_if, src_port: 1002, ..scoped_parent };
    let full_first = TcFlowKeyV4 { if_index: parent_if, src_addr: 3, dst_addr: 4, src_port: 2001, dst_port: 443, proto: IPPROTO_TCP, ..Default::default() };
    let full_second = TcFlowKeyV4 { if_index: stale_if, src_port: 2002, ..full_first };
    for (key, rule_id, rule_revision, session_id, flags) in [
        (scoped_parent, scoped_rule, scoped_revision, 66001, KERNEL_FLOW_FLAG_REPLY_SEEN),
        (scoped_child, scoped_rule, scoped_revision, 66002, KERNEL_FLOW_FLAG_REPLY_SEEN),
        (full_first, full_rule, full_revision, 67001, KERNEL_FLOW_FLAG_FULL_NAT),
        (full_second, full_rule, full_revision, 67002, KERNEL_FLOW_FLAG_FULL_NAT),
    ] {
        flows.put(&key, &TcFlowValueV4 { rule_id, rule_revision, session_id, flags, ..Default::default() }).unwrap();
    }
    let refs = KernelRuntimeMapRefs { flows_v4: Some(&flows), ..Default::default() };
    let targets = BTreeSet::from([target(scoped_rule, scoped_revision, stale_if), target(full_rule, full_revision, 0)]);
    let (_, deleted, result) = purge_kernel_flows_for_targets(&refs, &targets, false);
    result.unwrap();
    assert_eq!(deleted, 3, "scoped child plus both full-revision flows");
    assert!(lookup_kernel_flow_value(Some(&flows), &scoped_parent).unwrap().is_some());
    for key in [scoped_child, full_first, full_second] {
        assert!(lookup_kernel_flow_value(Some(&flows), &key).unwrap().is_none());
    }
}

// TestPurgeKernelFlowsForTargetsDoesNotPairZeroSessionFullNATEntries.
#[test]
#[ignore = "needs root"]
fn root_purge_does_not_pair_zero_session_full_nat_entries() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("scope_zero", 8);
    let parent_key = TcFlowKeyV4 { if_index: 3, src_addr: 1, dst_addr: 2, src_port: 3001, dst_port: 80, proto: IPPROTO_TCP, ..Default::default() };
    let child_key = TcFlowKeyV4 { if_index: 88, src_port: 3002, ..parent_key };
    let value = TcFlowValueV4 { rule_id: 68, rule_revision: 6801, flags: KERNEL_FLOW_FLAG_FULL_NAT, ..Default::default() };
    flows.put(&parent_key, &value).unwrap();
    flows.put(&child_key, &value).unwrap();
    let refs = KernelRuntimeMapRefs { flows_v4: Some(&flows), ..Default::default() };
    let (_, deleted, result) = purge_kernel_flows_for_targets(&refs, &BTreeSet::from([target(68, 6801, 88)]), false);
    result.unwrap();
    assert_eq!(deleted, 1, "only the directly matched zero-session entry");
    assert!(lookup_kernel_flow_value(Some(&flows), &parent_key).unwrap().is_some());
}

// TestDeleteStaleKernelFlowPreservesReplacementOwners.
#[test]
#[ignore = "needs root"]
fn root_delete_stale_kernel_flow_preserves_replacement_owners() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_v4", 16);
    let nat = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_v4", 16);
    let reply_key = TcFlowKeyV4 { if_index: 9, src_addr: 1, dst_addr: 2, src_port: 80, dst_port: 22000, proto: IPPROTO_TCP, ..Default::default() };
    let front_key = TcFlowKeyV4 { if_index: 5, src_addr: 5, dst_addr: 4, src_port: 34567, dst_port: 443, proto: IPPROTO_TCP, ..Default::default() };
    let stale_reply = TcFlowValueV4 {
        rule_id: 71,
        flags: KERNEL_FLOW_FLAG_FULL_NAT,
        nat_addr: 3,
        nat_port: 22000,
        in_if_index: 5,
        front_addr: 4,
        client_addr: 5,
        front_port: 443,
        client_port: 34567,
        rule_revision: 7101,
        session_id: 71001,
        ..Default::default()
    };
    let replacement_front = TcFlowValueV4 { flags: stale_reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, rule_revision: 7102, session_id: 71002, ..stale_reply };
    let nat_key = TcNATPortKeyV4 { if_index: 9, nat_addr: 3, nat_port: 22000, proto: IPPROTO_TCP, ..Default::default() };
    flows.put(&reply_key, &stale_reply).unwrap();
    flows.put(&front_key, &replacement_front).unwrap();
    nat.put(&nat_key, &TcNATPortValue { rule_id: 71, session_id: replacement_front.session_id, ..Default::default() }).unwrap();
    let nat_maps = KernelNATBankMaps { ports: Some(&nat), peers: None };

    let deleted = delete_stale_kernel_flow(None, &flows, nat_maps, &StaleKernelFlow { key: reply_key, value: stale_reply }, &mut BTreeMap::new());
    assert_eq!(deleted, 1, "only the stale reply");
    assert_eq!(lookup_kernel_flow_value(Some(&flows), &front_key).unwrap().unwrap().session_id, replacement_front.session_id);
    assert_eq!(nat.lookup::<TcNATPortKeyV4, TcNATPortValue>(&nat_key).unwrap().session_id, replacement_front.session_id);

    let replacement_reply = TcFlowValueV4 { rule_revision: 7102, session_id: 71003, ..stale_reply };
    flows.put(&reply_key, &replacement_reply).unwrap();
    let deleted = delete_stale_kernel_flow(None, &flows, nat_maps, &StaleKernelFlow { key: reply_key, value: stale_reply }, &mut BTreeMap::new());
    assert_eq!(deleted, 0);
    assert_eq!(lookup_kernel_flow_value(Some(&flows), &reply_key).unwrap().unwrap().session_id, replacement_reply.session_id);
}

// TestDeleteStaleKernelFlowDeletesFullConeFront.
#[test]
#[ignore = "needs root"]
fn root_delete_stale_kernel_flow_deletes_full_cone_front() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_v4", 16);
    let nat = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_v4", 16);
    let session_id = 81001;
    let reply_key = TcFlowKeyV4 { if_index: 9, src_addr: 8, dst_addr: 3, src_port: 53, dst_port: 23000, proto: IPPROTO_UDP, ..Default::default() };
    let reply = TcFlowValueV4 {
        rule_id: 81,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FULL_CONE,
        nat_addr: 3,
        nat_port: 23000,
        in_if_index: 5,
        client_addr: 6,
        client_port: 40000,
        rule_revision: 8101,
        session_id,
        ..Default::default()
    };
    let front_key = TcFlowKeyV4 { if_index: 5, src_addr: 6, src_port: 40000, proto: IPPROTO_UDP, ..Default::default() };
    let front = TcFlowValueV4 { flags: reply.flags | KERNEL_FLOW_FLAG_FRONT_ENTRY, ..reply };
    let nat_key = TcNATPortKeyV4 { if_index: 9, nat_addr: 3, nat_port: 23000, proto: IPPROTO_UDP, ..Default::default() };
    flows.put(&reply_key, &reply).unwrap();
    flows.put(&front_key, &front).unwrap();
    nat.put(&nat_key, &TcNATPortValue { rule_id: 81, session_id, ..Default::default() }).unwrap();
    let deleted = delete_stale_kernel_flow(None, &flows, KernelNATBankMaps { ports: Some(&nat), peers: None }, &StaleKernelFlow { key: reply_key, value: reply }, &mut BTreeMap::new());
    assert_eq!(deleted, 2, "reply and full-cone front");
    assert_eq!(count_kernel_flow_map_entries(&flows).unwrap(), 0);
    assert_eq!(count_kernel_nat_map_entries(Some(&nat)).unwrap(), 0);
}

// TestPruneOrphanKernelNATBanksIsolatesIPv4Ownership.
#[test]
#[ignore = "needs root"]
fn root_prune_orphan_kernel_nat_banks_isolates_ipv4_ownership() {
    for xdp in [false, true] {
        for live_bank in ["active", "old"] {
            let value_size = if xdp { size::<XdpFlowValueV4>() } else { size::<TcFlowValueV4>() };
            let flow_map = |name: &str| new_map(name, MapType::HASH, size::<TcFlowKeyV4>(), value_size, 16);
            let (active_flows, old_flows) = (flow_map("active_flow_v4"), flow_map("old_flow_v4"));
            let (active_nat, old_nat) = (hash::<TcNATPortKeyV4, TcNATPortValue>("active_nat_v4", 16), hash::<TcNATPortKeyV4, TcNATPortValue>("old_nat_v4", 16));
            let flow_key = TcFlowKeyV4 { if_index: 9, src_addr: 1, dst_addr: 2, src_port: 443, dst_port: 32000, proto: IPPROTO_TCP, ..Default::default() };
            let session_id = 0x101010101;
            let flags = KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_REPLY_SEEN;
            let live_flows = if live_bank == "old" { &old_flows } else { &active_flows };
            if xdp {
                live_flows
                    .put(&flow_key, &XdpFlowValueV4 { rule_id: 101, flags, nat_addr: 3, nat_port: 32000, last_seen_ns: 1, rule_revision: 10101, session_id, ..Default::default() })
                    .unwrap();
            } else {
                live_flows
                    .put(&flow_key, &TcFlowValueV4 { rule_id: 101, flags, nat_addr: 3, nat_port: 32000, last_seen_ns: 1, rule_revision: 10101, session_id, ..Default::default() })
                    .unwrap();
            }
            let nat_key = TcNATPortKeyV4 { if_index: 9, nat_addr: 3, nat_port: 32000, proto: IPPROTO_TCP, ..Default::default() };
            for m in [&active_nat, &old_nat] {
                m.put(&nat_key, &TcNATPortValue { rule_id: 101, session_id, ..Default::default() }).unwrap();
            }
            let refs = KernelRuntimeMapRefs { flows_v4: Some(&active_flows), flows_old_v4: Some(&old_flows), nat_v4: Some(&active_nat), nat_old_v4: Some(&old_nat), ..Default::default() };
            let live = if xdp {
                snapshot_xdp_kernel_live_state_from_runtime_map_refs(&refs, true).unwrap()
            } else {
                snapshot_kernel_live_state_from_runtime_map_refs(&refs, true).unwrap()
            };
            let len = |set: &Option<BTreeSet<KernelNATReservationOwnerV4>>| set.as_ref().map(BTreeSet::len).unwrap_or(0);
            let want_active = usize::from(live_bank == "active");
            assert_eq!(len(&live.nat_by_bank.active_v4), want_active, "xdp={xdp} {live_bank}: active bank owners");
            assert_eq!(len(&live.nat_by_bank.old_v4), 1 - want_active, "xdp={xdp} {live_bank}: old bank owners");

            let first = prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, KernelNATPruneState::default()).unwrap();
            assert_eq!((first.nat_entries, first.deleted), (2, 0));
            let second = prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, first.next_state).unwrap();
            assert_eq!((second.nat_entries, second.deleted), (1, 1));
            let counts = (count_kernel_nat_map_entries(Some(&active_nat)).unwrap(), count_kernel_nat_map_entries(Some(&old_nat)).unwrap());
            assert_eq!(counts, if live_bank == "active" { (1, 0) } else { (0, 1) }, "xdp={xdp} {live_bank}");
        }
    }
}

// TestPruneOrphanKernelNATBanksIsolatesIPv6Ownership.
#[test]
#[ignore = "needs root"]
fn root_prune_orphan_kernel_nat_banks_isolates_ipv6_ownership() {
    for xdp_snapshot in [false, true] {
        for live_bank in ["active", "old"] {
            let (active_flows, old_flows) = (hash::<TcFlowKeyV6, TcFlowValueV6>("active_flow_v6", 16), hash::<TcFlowKeyV6, TcFlowValueV6>("old_flow_v6", 16));
            let (active_nat, old_nat) = (hash::<TcNATPortKeyV6, TcNATPortValue>("active_nat_v6", 16), hash::<TcNATPortKeyV6, TcNATPortValue>("old_nat_v6", 16));
            let addr = |last: u8| {
                let mut a = [0u8; 16];
                (a[0], a[1], a[2], a[3], a[4]) = (0x20, 0x01, 0x0d, 0xb8, last);
                a
            };
            let flow_key = TcFlowKeyV6 { if_index: 11, src_addr: addr(1), dst_addr: addr(2), src_port: 443, dst_port: 33000, proto: IPPROTO_TCP, ..Default::default() };
            let session_id = 0x202020202;
            let flow_value = TcFlowValueV6 {
                rule_id: 202,
                flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_REPLY_SEEN,
                nat_addr: addr(3),
                nat_port: 33000,
                last_seen_ns: 1,
                rule_revision: 20202,
                session_id,
                ..Default::default()
            };
            let live_flows = if live_bank == "old" { &old_flows } else { &active_flows };
            live_flows.put(&flow_key, &flow_value).unwrap();
            let nat_key = TcNATPortKeyV6 { if_index: 11, nat_addr: addr(3), nat_port: 33000, proto: IPPROTO_TCP, ..Default::default() };
            for m in [&active_nat, &old_nat] {
                m.put(&nat_key, &TcNATPortValue { rule_id: 202, session_id, ..Default::default() }).unwrap();
            }
            let refs = KernelRuntimeMapRefs { flows_v6: Some(&active_flows), flows_old_v6: Some(&old_flows), nat_v6: Some(&active_nat), nat_old_v6: Some(&old_nat), ..Default::default() };
            let live = if xdp_snapshot {
                snapshot_xdp_kernel_live_state_from_runtime_map_refs(&refs, true).unwrap()
            } else {
                snapshot_kernel_live_state_from_runtime_map_refs(&refs, true).unwrap()
            };
            let len = |set: &Option<BTreeSet<KernelNATReservationOwnerV6>>| set.as_ref().map(BTreeSet::len).unwrap_or(0);
            let want_active = usize::from(live_bank == "active");
            assert_eq!(len(&live.nat_by_bank.active_v6), want_active);
            assert_eq!(len(&live.nat_by_bank.old_v6), 1 - want_active);

            let first = prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, KernelNATPruneState::default()).unwrap();
            assert_eq!((first.nat_entries, first.deleted), (2, 0));
            let second = prune_orphan_kernel_nat_banks(&refs, &live.nat_by_bank, first.next_state).unwrap();
            assert_eq!((second.nat_entries, second.deleted), (1, 1));
            let counts = (count_kernel_nat_map_entries_v6(Some(&active_nat)).unwrap(), count_kernel_nat_map_entries_v6(Some(&old_nat)).unwrap());
            assert_eq!(counts, if live_bank == "active" { (1, 0) } else { (0, 1) }, "xdp={xdp_snapshot} {live_bank}");
        }
    }
}

#[test]
#[ignore = "needs root"]
fn root_orphan_fronts_are_deleted_on_the_second_pass() {
    let rules = hash::<TcRuleKeyV4, TcRuleValueV4>("rules_v4", 8);
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_v4", 8);
    let nat = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_v4", 8);
    let front_key = TcFlowKeyV4 { if_index: 2, src_addr: 1, dst_addr: 7, src_port: 4000, dst_port: 80, proto: IPPROTO_TCP, ..Default::default() };
    rules
        .put(
            &TcRuleKeyV4 { if_index: 2, dst_addr: 7, dst_port: 80, proto: IPPROTO_TCP, ..Default::default() },
            &TcRuleValueV4 { rule_id: 5, out_if_index: 9, backend_addr: 8, backend_port: 8080, revision: 55, ..Default::default() },
        )
        .unwrap();
    // A front entry without its reply entry, idle past the orphan timeout.
    let front = TcFlowValueV4 {
        rule_id: 5,
        rule_revision: 55,
        session_id: 77,
        flags: KERNEL_FLOW_FLAG_FULL_NAT | KERNEL_FLOW_FLAG_FRONT_ENTRY | KERNEL_FLOW_FLAG_REPLY_SEEN,
        nat_addr: 3,
        nat_port: 30000,
        last_seen_ns: 1,
        ..Default::default()
    };
    flows.put(&front_key, &front).unwrap();
    let nat_key = TcNATPortKeyV4 { if_index: 9, nat_addr: 3, nat_port: 30000, proto: IPPROTO_TCP, ..Default::default() };
    nat.put(&nat_key, &TcNATPortValue { rule_id: 5, session_id: 77, ..Default::default() }).unwrap();
    let refs = KernelRuntimeMapRefs { rules_v4: Some(&rules), flows_v4: Some(&flows), nat_v4: Some(&nat), ..Default::default() };
    // Not the machine's own clock: it may have started less than that ago.
    let clock = (front.last_seen_ns + KERNEL_TCP_ORPHAN_FRONT_IDLE_TIMEOUT + 1, true);
    let prune = |orphans: &KernelFlowOrphanBankSnapshot, active, old| prune_orphan_kernel_flow_front_banks_at(&refs, orphans, active, old, clock);

    let live = snapshot_kernel_live_state_from_runtime_map_refs(&refs, true).unwrap();
    assert_eq!(live.orphan_fronts_by_bank.active_v4.as_ref().map(HashSet::len), Some(1));
    let (active, old, deleted, result) = prune(&live.orphan_fronts_by_bank, KernelFlowPruneState::default(), KernelFlowPruneState::default());
    result.unwrap();
    assert_eq!(deleted, 0, "the first pass only notes the candidate");
    assert!(active.orphan_fronts_v4.is_some() && old.orphan_fronts_v4.is_none());
    let (active, _, deleted, result) = prune(&live.orphan_fronts_by_bank, active, old);
    result.unwrap();
    assert_eq!(deleted, 1);
    assert!(active.orphan_fronts_v4.is_none());
    assert_eq!(count_kernel_flow_map_entries(&flows).unwrap(), 0);
    assert_eq!(count_kernel_nat_map_entries(Some(&nat)).unwrap(), 0, "the orphan's exclusive port is released");
}

// kernel_flow_scan_time_linux_test.go TestKernelFlowPrunePreservesRefreshAfterScanStart:
// a maintenance pass samples its clock before reading the maps. A packet
// may refresh a flow after that sample, including before a later batch is
// read. Real map deletions, so a fresh entry cannot silently be pruned. The
// passes run with Go's fixed clock (the prune context's `now_ns`).
#[test]
#[ignore = "needs root"]
fn root_kernel_flow_prune_preserves_refresh_after_scan_start() {
    let now_ns = KERNEL_TCP_FLOW_IDLE_TIMEOUT + 1_000_000_000;
    let entries = [("concurrent refresh", now_ns + 1_000_000, true), ("recent packet", now_ns - 1_000_000, true), ("idle timeout", 1, false), ("uninitialized timestamp", 0, false)];
    for engine in ["tc4", "xdp4", "ipv6"] {
        for mode in ["full", "batch", "incremental"] {
            for proto in [IPPROTO_TCP, IPPROTO_UDP] {
                let name = format!("{engine}/{mode}/proto{proto}");
                let (key_size, value_size) = match engine {
                    "tc4" => (size::<TcFlowKeyV4>(), size::<TcFlowValueV4>()),
                    "xdp4" => (size::<TcFlowKeyV4>(), size::<XdpFlowValueV4>()),
                    _ => (size::<TcFlowKeyV6>(), size::<TcFlowValueV6>()),
                };
                let flows = new_map("scan_time_test", MapType::HASH, key_size, value_size, 16);
                let mut keys = Vec::new();
                let mut original = Vec::new();
                for (i, (_, seen, _)) in entries.iter().enumerate() {
                    let port = 3389 + i as u16;
                    let flags = KERNEL_FLOW_FLAG_COUNTED | KERNEL_FLOW_FLAG_REPLY_SEEN;
                    let session_id = i as u64 + 1;
                    let key = match engine {
                        "tc4" | "xdp4" => {
                            let key = TcFlowKeyV4 { if_index: 5, src_addr: 0xc000020a, dst_addr: 0xc6336402, src_port: port, dst_port: 53108, proto, pad: [0; 3] };
                            if engine == "xdp4" {
                                flows.put(&key, &XdpFlowValueV4 { rule_id: 7, flags, last_seen_ns: *seen, rule_revision: 11, session_id, ..Default::default() }).unwrap();
                            } else {
                                flows.put(&key, &TcFlowValueV4 { rule_id: 7, flags, last_seen_ns: *seen, rule_revision: 11, session_id, ..Default::default() }).unwrap();
                            }
                            pod::bytes_of(&key).to_vec()
                        }
                        _ => {
                            let mut src_addr = [0u8; 16];
                            src_addr[..6].copy_from_slice(&[0x20, 1, 0xdb, 8, 0, 1]);
                            let mut dst_addr = src_addr;
                            dst_addr[5] = 2;
                            let key = TcFlowKeyV6 { if_index: 5, src_addr, dst_addr, src_port: port, dst_port: 53108, proto, pad: [0; 3] };
                            flows.put(&key, &TcFlowValueV6 { rule_id: 7, flags, last_seen_ns: *seen, rule_revision: 11, session_id, ..Default::default() }).unwrap();
                            pod::bytes_of(&key).to_vec()
                        }
                    };
                    original.push(flows.lookup_bytes(&key).unwrap().expect("the entry just written"));
                    keys.push(key);
                }
                let metrics = KernelFlowPruneMetrics { budget: 16, ..Default::default() };
                let mut state = KernelFlowPruneState::default();
                let ctx = PruneContext {
                    rules_map: None,
                    flows_map: &flows,
                    nat: KernelNATBankMaps::default(),
                    now_ns,
                    have_now: true,
                    tcp_idle_timeout_ns: KERNEL_TCP_FLOW_IDLE_TIMEOUT,
                    xdp: engine == "xdp4",
                };
                let (_, metrics, result) = match (engine, mode) {
                    ("ipv6", "full") => ctx.prune_full_v6(metrics),
                    ("ipv6", "batch") => ctx.prune_batch_v6(&mut state, metrics),
                    ("ipv6", _) => ctx.prune_incremental_v6(&mut state, metrics),
                    (_, "full") => ctx.prune_full_v4(metrics),
                    (_, "batch") => ctx.prune_batch_v4(&mut state, metrics),
                    _ => ctx.prune_incremental_v4(&mut state, metrics),
                };
                result.unwrap_or_else(|err| panic!("{name}: {err:#}"));
                for (i, (entry, _, keep)) in entries.iter().enumerate() {
                    let got = flows.lookup_bytes(&keys[i]).unwrap();
                    if *keep {
                        assert_eq!(got.as_ref(), Some(&original[i]), "{name}: {entry}: live flow changed or disappeared during maintenance");
                    } else {
                        assert!(got.is_none(), "{name}: {entry}: stale flow survived maintenance");
                    }
                }
                assert_eq!((metrics.scanned, metrics.deleted), (entries.len() as i64, 2), "{name}: prune scanned/deleted");
            }
        }
    }
}
