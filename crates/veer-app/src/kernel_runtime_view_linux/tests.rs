//! kernel_runtime_view_linux_test.go. TestApplyKernelRuntimeDiagView tests
//! kernel_runtime_diag_linux.go (group 3b-5) and stays with that group.
//!
//! Tests named `root_*` create BPF maps or read the host's interfaces:
//! they need root and are `#[ignore]`d; run them on the test box with
//! `--ignored root_` in a private network namespace.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use veer_ebpf::spec::MapSection;
use veer_ebpf::{Collection, Map, MapSpec, MapType, PinType};

use super::*;
use crate::kernel_runtime_linux::{new_tc_kernel_rule_runtime, TC_FLOW_MIGRATION_FLAG_V4_OLD};
use crate::model::Config;

fn size<T>() -> u32 {
    std::mem::size_of::<T>() as u32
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

fn hash<K, V>(name: &str, max_entries: u32) -> Map {
    new_map(name, MapType::HASH, size::<K>(), size::<V>(), max_entries)
}

// TestKernelExpectedAttachmentsHealthyRequiresMatchingProgramIdentity.
#[test]
fn kernel_expected_attachments_healthy_requires_matching_program_identity() {
    let key = KernelAttachmentKey {
        link_index: 7,
        parent: tcnl::HANDLE_MIN_INGRESS,
        priority: KERNEL_FORWARD_FILTER_PRIO,
        handle: tcnl::make_handle(0, KERNEL_FORWARD_FILTER_HANDLE),
        tcx: false,
    };
    let expected = vec![KernelAttachmentExpectation { key, name: KERNEL_FORWARD_PROGRAM_NAME.into(), program_id: 101 }];
    let seen = |present, is_bpf, name: &str, program_id, direct_action| KernelAttachmentObservation {
        present,
        is_bpf,
        name: name.into(),
        program_id,
        direct_action,
    };
    for (name, attachments, observed, want) in [
        ("matching program id", 1, seen(true, true, KERNEL_FORWARD_PROGRAM_NAME, 101, true), true),
        ("wrong program id", 1, seen(true, true, KERNEL_FORWARD_PROGRAM_NAME, 202, true), false),
        ("name fallback when id unavailable", 1, seen(true, true, KERNEL_FORWARD_PROGRAM_NAME, 0, true), true),
        ("non direct action filter", 1, seen(true, true, KERNEL_FORWARD_PROGRAM_NAME, 101, false), false),
        ("non bpf filter", 1, seen(true, false, "", 0, false), false),
        ("insufficient attachment count", 0, seen(true, true, KERNEL_FORWARD_PROGRAM_NAME, 101, true), false),
    ] {
        let observed = BTreeMap::from([(key, observed)]);
        assert_eq!(kernel_expected_attachments_healthy(&expected, attachments, &observed), want, "{name}");
    }
    assert!(!kernel_expected_attachments_healthy(&expected, 1, &BTreeMap::new()), "a missing observation is unhealthy");
}

// TestKernelAttachmentObservationMatchesExpectationRejectsWrongName.
#[test]
fn kernel_attachment_observation_matches_expectation_rejects_wrong_name() {
    let expected = KernelAttachmentExpectation { name: KERNEL_REPLY_PROGRAM_NAME.into(), ..Default::default() };
    let observed = KernelAttachmentObservation {
        present: true,
        is_bpf: true,
        name: KERNEL_FORWARD_PROGRAM_NAME.into(),
        program_id: 0,
        direct_action: true,
    };
    assert!(!kernel_attachment_observation_matches_expectation(&observed, &expected));
}

// TestKernelRuntimeMapCountSnapshotDetailsFresh.
#[test]
fn kernel_runtime_map_count_snapshot_details_fresh() {
    let now = GoTime::now();
    let snapshot = KernelRuntimeMapCountSnapshot { detail_sampled_at: now.clone(), ..Default::default() };
    assert!(snapshot.details_fresh(&now.add(KERNEL_RUNTIME_MAP_DETAIL_CACHE_TTL / 2)));
    assert!(!snapshot.details_fresh(&now.add(KERNEL_RUNTIME_MAP_DETAIL_CACHE_TTL + GoDuration::from_millis(1))));
    assert!(!KernelRuntimeMapCountSnapshot::default().fresh(&now), "a zero sample is never fresh");
    let sampled = KernelRuntimeMapCountSnapshot { sampled_at: now.clone(), ..Default::default() };
    assert!(sampled.fresh(&now.add(GoDuration::from_secs(1))));
    assert!(!sampled.fresh(&now.add(KERNEL_RUNTIME_MAP_COUNT_CACHE_TTL)));
}

// TestApplyKernelRuntimeMapBreakdown.
#[test]
fn apply_kernel_runtime_map_breakdown_fills_the_families() {
    let mut view = KernelEngineRuntimeView::default();
    let counts = KernelRuntimeMapCountSnapshot {
        rules_entries_v4: 3,
        rules_entries_v6: 2,
        flows_entries_v4: 11,
        flows_entries_v6: 5,
        nat_entries_v4: 7,
        nat_entries_v6: 1,
        ..Default::default()
    };
    apply_kernel_runtime_map_breakdown(&mut view, &KernelRuntimeMapRefs::default(), &counts, true);
    assert_eq!((view.rules_map_entries_v4, view.rules_map_entries_v6), (3, 2));
    assert_eq!((view.flows_map_entries_v4, view.flows_map_entries_v6), (11, 5));
    assert_eq!((view.flows_map_old_capacity_v4, view.flows_map_old_capacity_v6), (0, 0));
    assert_eq!((view.nat_map_entries_v4, view.nat_map_entries_v6), (7, 1));
    assert_eq!((view.nat_map_old_capacity_v4, view.nat_map_old_capacity_v6), (0, 0));
}

// TestApplyKernelRuntimeMapBreakdownSkipsNATWhenDisabled.
#[test]
fn apply_kernel_runtime_map_breakdown_skips_nat_when_disabled() {
    let mut view = KernelEngineRuntimeView::default();
    let counts = KernelRuntimeMapCountSnapshot { nat_entries_v4: 9, nat_entries_v6: 4, ..Default::default() };
    apply_kernel_runtime_map_breakdown(&mut view, &KernelRuntimeMapRefs::default(), &counts, false);
    assert_eq!(
        (view.nat_map_entries_v4, view.nat_map_entries_v6, view.nat_map_capacity_v4, view.nat_map_capacity_v6, view.nat_map_old_capacity_v4, view.nat_map_old_capacity_v6),
        (0, 0, 0, 0, 0, 0)
    );
    apply_kernel_runtime_map_counts(&mut view, &KernelRuntimeMapCountSnapshot { nat_entries: 4, flows_entries: 2, ..Default::default() }, false);
    assert_eq!((view.flows_map_entries, view.nat_map_entries), (2, 0));
}

// TestKernelRuntimeMapEngineFromCollection (over the names a collection
// has; kernel_runtime_map_refs_from_collection uses the same rule).
#[test]
fn kernel_runtime_map_engine_from_collection_names() {
    use crate::kernel_runtime_linux::KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4;
    for (name, maps, programs, want) in [
        ("tc migration state", vec![KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME], vec![], KernelRuntimeMapEngine::TC),
        ("legacy tc collection", vec![KERNEL_TC_FLOWS_OLD_MAP_NAME_V4], vec![KERNEL_FORWARD_PROGRAM_NAME], KernelRuntimeMapEngine::TC),
        ("xdp migration state", vec![KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4], vec![], KernelRuntimeMapEngine::XDP),
        ("legacy xdp collection", vec![KERNEL_XDP_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4], vec![KERNEL_XDP_PROGRAM_NAME], KernelRuntimeMapEngine::XDP),
        ("shared legacy maps without programs", vec![KERNEL_TC_FLOWS_OLD_MAP_NAME_V4, KERNEL_TC_NAT_PORTS_OLD_MAP_NAME_V4], vec![], KernelRuntimeMapEngine::Unknown),
        ("ambiguous markers", vec![KERNEL_TC_FLOW_MIGRATION_STATE_MAP_NAME, KERNEL_XDP_FLOW_MIGRATION_STATE_MAP_NAME], vec![], KernelRuntimeMapEngine::Unknown),
    ] {
        let got = kernel_runtime_map_engine_from_names(&|m| maps.contains(&m), &|p| programs.contains(&p));
        assert_eq!(got, want, "{name}");
    }
    assert_eq!(kernel_runtime_map_engine_from_collection(None), KernelRuntimeMapEngine::Unknown);
    assert_eq!(kernel_runtime_map_refs_from_collection(None).ids(), KernelRuntimeMapRefIds::default());
}

#[test]
fn refs_without_maps_count_nothing() {
    let refs = KernelRuntimeMapRefs::default();
    assert!(!refs.has_rules() && !refs.has_flows() && !refs.has_nat());
    assert_eq!(refs.migration_engine(), KernelRuntimeMapEngine::Unknown);
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 0);
    assert_eq!(kernel_runtime_nat_map_capacity(&refs), 0);
    assert_eq!(count_kernel_runtime_flow_entries_exact(&refs).unwrap(), 0);
    assert_eq!(count_kernel_runtime_nat_entries_exact(&refs).unwrap(), 0);
    assert_eq!(lookup_kernel_flow_migration_state_flags(None).unwrap(), (0, false));
    let now = GoTime::now();
    let cached = KernelRuntimeMapCountSnapshot { rules_entries: 9, flows_entries: 9, nat_entries: 9, ..Default::default() };
    let counts = count_kernel_runtime_map_entries(&now, &refs, cached, None, 5, true);
    assert_eq!((counts.rules_entries, counts.flows_entries, counts.nat_entries), (0, 0, 0));
    assert_eq!(counts.sampled_at, now);
}

// TestXDPAttachmentMode.
#[test]
fn xdp_attachment_mode_follows_the_flags() {
    let att = |ifindex, flags| XdpAttachment { ifindex, flags };
    for (name, attachments, want) in [
        ("none", vec![], ""),
        ("driver", vec![att(1, tcnl::XDP_FLAGS_DRV_MODE), att(2, tcnl::XDP_FLAGS_DRV_MODE)], "driver"),
        ("generic", vec![att(1, tcnl::XDP_FLAGS_SKB_MODE)], "generic"),
        ("mixed", vec![att(1, tcnl::XDP_FLAGS_DRV_MODE), att(2, tcnl::XDP_FLAGS_SKB_MODE)], "mixed"),
        ("unknown flags collapse to mixed", vec![att(1, 0)], "mixed"),
    ] {
        assert_eq!(xdp_attachment_mode(&attachments), want, "{name}");
    }
    assert_eq!(describe_xdp_attachments(&[]), "none");
    assert_eq!(xdp_attach_flags_label(7), "flags=7");
    assert!(!xdp_attachments_healthy(&[1, 2], &[att(1, tcnl::XDP_FLAGS_DRV_MODE)], 5), "fewer attachments than interfaces");
}

// TestTCAttachmentMode.
#[test]
fn tc_attachment_mode_names_legacy_and_dispatch() {
    let one = vec![KernelAttachment::default()];
    for (name, attachments, mode, want) in [
        ("none", vec![], KernelTCAttachmentProgramMode::Legacy, ""),
        ("legacy", one.clone(), KernelTCAttachmentProgramMode::Legacy, "legacy"),
        ("dispatch", one.clone(), KernelTCAttachmentProgramMode::DispatchV4, "dispatch_v4"),
        ("pipeline is not shown", one.clone(), KernelTCAttachmentProgramMode::PipelineV4, ""),
    ] {
        assert_eq!(tc_attachment_mode(&attachments, mode), want, "{name}");
    }
}

#[test]
fn attachment_descriptions_and_labels_follow_go() {
    let h = |minor| tcnl::make_handle(0, minor);
    assert_eq!(kernel_attachment_program_label(h(KERNEL_FLOW_CACHE_FILTER_HANDLE), KERNEL_FLOW_CACHE_FILTER_PRIO), "flow_cache");
    assert_eq!(kernel_attachment_program_label(h(KERNEL_FORWARD_FILTER_HANDLE), 0), "forward");
    assert_eq!(kernel_attachment_program_label(0, KERNEL_FORWARD_FILTER_PRIO_V6), "forward_v6");
    assert_eq!(kernel_attachment_program_label(h(KERNEL_REPLY_FILTER_HANDLE), 99), "reply");
    assert_eq!(kernel_attachment_program_label(0, KERNEL_REPLY_FILTER_PRIO_V6), "reply_v6");
    assert_eq!(kernel_attachment_program_label(77, 99), "handle=77");

    assert_eq!(describe_kernel_attachments(&[]), "none");
    assert_eq!(describe_kernel_attachments(&[KernelAttachment::default(), KernelAttachment::default()]), "2 attachment(s)");
    assert_eq!(kernel_runtime_interface_label(0), "ifindex=0");
    assert_eq!(kernel_runtime_interface_label(-3), "ifindex=-3");

    let filter = |ifindex| tcnl::BpfFilter {
        link_index: ifindex,
        parent: tcnl::HANDLE_MIN_INGRESS,
        priority: KERNEL_REPLY_FILTER_PRIO,
        handle: h(KERNEL_REPLY_FILTER_HANDLE),
        ..Default::default()
    };
    let filters = vec![KernelAttachment { filter: Some(filter(-5)), tcx: None }, KernelAttachment { filter: Some(filter(-2)), tcx: None }];
    assert_eq!(describe_kernel_attachments(&filters), "ifindex=-2/reply, ifindex=-5/reply");
    assert_eq!(tc_attachment_api(&filters), "cls_bpf");
    assert_eq!(tc_attachment_api(&[]), "");
}

#[test]
fn prepared_rules_name_their_attachment_interfaces() {
    let rule = |id, in_if_index, out_if_index| PreparedKernelRule {
        rule: crate::model::Rule { id, ..Default::default() },
        in_if_index,
        out_if_index,
        ..Default::default()
    };
    let (forward, reply) = prepared_kernel_interface_rule_sets(&[rule(1, 2, 3), rule(4, 2, 5)]);
    assert_eq!(forward, BTreeMap::from([(2, vec![1, 4])]));
    assert_eq!(reply, BTreeMap::from([(3, vec![1]), (5, vec![4])]));
}

// TestPruneKernelRuntimeInterfaceLabelCacheRemovesExpiredEntries.
#[test]
fn prune_kernel_runtime_interface_label_cache_removes_expired_entries() {
    let (stale_key, fresh_key) = (1_000_001, 1_000_002);
    let now = GoTime::now();
    {
        let mut cache = KERNEL_RUNTIME_INTERFACE_LABEL_CACHE.lock();
        cache.insert(stale_key, KernelRuntimeInterfaceLabelCacheEntry { label: "stale".into(), sampled_at: now.add(-KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_TTL) });
        cache.insert(fresh_key, KernelRuntimeInterfaceLabelCacheEntry { label: "fresh".into(), sampled_at: now.add(-(KERNEL_RUNTIME_INTERFACE_LABEL_CACHE_TTL / 2)) });
    }
    prune_kernel_runtime_interface_label_cache(&now);
    let mut cache = KERNEL_RUNTIME_INTERFACE_LABEL_CACHE.lock();
    assert!(!cache.contains_key(&stale_key), "expired interface label cache entry was retained");
    assert!(cache.contains_key(&fresh_key), "fresh interface label cache entry was removed");
    cache.remove(&fresh_key);
}

// TestSnapshotRuntimeViewInitializesEngineAvailabilityReason (the TC half;
// the XDP half is in kernel_runtime_xdp_linux's tests).
#[test]
fn snapshot_runtime_view_initializes_engine_availability_reason() {
    let runtime = new_tc_kernel_rule_runtime(Some(&Config::default()));
    let view = runtime.snapshot_runtime_view_with_force(false);
    assert!(!go_trim_space(&view.available_reason).is_empty(), "tc snapshot available_reason = empty");
}

// ---- root: real maps and interfaces ----

// TestKernelRuntimeMapRefsEqualTracksDualStackMaps and
// TestKernelRuntimeMapRefsEqualTracksOldNATAndMigrationMaps.
#[test]
#[ignore = "needs root"]
fn root_kernel_runtime_map_refs_equal_tracks_every_map_and_the_engine() {
    let m = || new_map("refs", MapType::ARRAY, 4, 4, 1);
    let (rules_v4, rules_v6, other) = (m(), m(), m());
    let a = KernelRuntimeMapRefs { rules_v4: Some(&rules_v4), rules_v6: Some(&rules_v6), ..Default::default() };
    let mut b = a;
    assert!(kernel_runtime_map_refs_equal(&a, &b));
    b.rules_v6 = Some(&other);
    assert!(!kernel_runtime_map_refs_equal(&a, &b), "IPv6 map ref differs");

    let (nat_old_v4, migration) = (m(), m());
    let a = KernelRuntimeMapRefs { nat_old_v4: Some(&nat_old_v4), tc_flow_migration_state: Some(&migration), ..Default::default() };
    let mut b = a;
    assert!(kernel_runtime_map_refs_equal(&a, &b));
    b.nat_old_v4 = Some(&other);
    assert!(!kernel_runtime_map_refs_equal(&a, &b), "old nat map ref differs");
    let b = KernelRuntimeMapRefs { tc_flow_migration_state: Some(&other), ..a };
    assert!(!kernel_runtime_map_refs_equal(&a, &b), "tc flow migration map ref differs");
    let b = KernelRuntimeMapRefs { engine: KernelRuntimeMapEngine::XDP, ..a };
    assert!(!kernel_runtime_map_refs_equal(&a, &b), "runtime map engine differs");
    assert_eq!(a.migration_engine(), KernelRuntimeMapEngine::TC);
}

// TestKernelRuntimeBatchMapCountersAreConcurrentSafe.
#[test]
#[ignore = "needs root"]
fn root_kernel_runtime_batch_map_counters_are_concurrent_safe() {
    const ENTRIES: u32 = 32;
    let tc_flows_v4 = Arc::new(hash::<TcFlowKeyV4, TcFlowValueV4>("count_tc_v4", 64));
    let xdp_flows_v4 = Arc::new(hash::<TcFlowKeyV4, XdpFlowValueV4>("count_xdp_v4", 64));
    let tc_flows_v6 = Arc::new(hash::<TcFlowKeyV6, TcFlowValueV6>("count_tc_v6", 64));
    let nat_v4 = Arc::new(hash::<TcNATPortKeyV4, TcNATPortValue>("count_nat_v4", 64));
    let nat_v6 = Arc::new(hash::<TcNATPortKeyV6, TcNATPortValue>("count_nat_v6", 64));
    for i in 1..=ENTRIES {
        tc_flows_v4.put(&TcFlowKeyV4 { if_index: i, ..Default::default() }, &TcFlowValueV4 { rule_id: i, ..Default::default() }).unwrap();
        xdp_flows_v4.put(&TcFlowKeyV4 { if_index: i, ..Default::default() }, &XdpFlowValueV4 { rule_id: i, ..Default::default() }).unwrap();
        tc_flows_v6.put(&TcFlowKeyV6 { if_index: i, ..Default::default() }, &TcFlowValueV6 { rule_id: i, ..Default::default() }).unwrap();
        nat_v4.put(&TcNATPortKeyV4 { if_index: i, ..Default::default() }, &TcNATPortValue { rule_id: i, ..Default::default() }).unwrap();
        nat_v6.put(&TcNATPortKeyV6 { if_index: i, ..Default::default() }, &TcNATPortValue { rule_id: i, ..Default::default() }).unwrap();
    }
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let (tc4, xdp4, tc6, n4, n6) = (tc_flows_v4.clone(), xdp_flows_v4.clone(), tc_flows_v6.clone(), nat_v4.clone(), nat_v6.clone());
            std::thread::spawn(move || {
                for _ in 0..20 {
                    assert_eq!(count_kernel_flow_map_entries(&tc4).unwrap(), ENTRIES as i64, "tc flow IPv4");
                    assert_eq!(count_xdp_flow_map_entries(&xdp4).unwrap(), ENTRIES as i64, "xdp flow IPv4");
                    assert_eq!(count_kernel_flow_map_entries_v6(&tc6).unwrap(), ENTRIES as i64, "tc flow IPv6");
                    assert_eq!(count_kernel_nat_map_entries(Some(&n4)).unwrap(), ENTRIES as i64, "nat IPv4");
                    assert_eq!(count_kernel_nat_map_entries_v6(Some(&n6)).unwrap(), ENTRIES as i64, "nat IPv6");
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    // The XDP layout counts through either decoder of the exact counter.
    assert_eq!(count_kernel_runtime_flow_entries_exact_v4(&xdp_flows_v4).unwrap(), ENTRIES as i64);
}

// The batch counters start small and grow; a bucket larger than the batch
// (ENOSPC) grows it and resumes at that bucket. A first batch of one entry
// meets such buckets all the time.
#[test]
#[ignore = "needs root"]
fn root_batch_counts_grow_the_batch_and_resume_after_enospc() {
    const ENTRIES: u32 = 5000;
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("count_grow_v4", 8192);
    let keys: Vec<TcFlowKeyV4> = (1..=ENTRIES).map(|i| TcFlowKeyV4 { if_index: i, src_port: (i % 7) as u16, ..Default::default() }).collect();
    let values: Vec<TcFlowValueV4> = (1..=ENTRIES).map(|i| TcFlowValueV4 { rule_id: i, ..Default::default() }).collect();
    for (key, value) in keys.iter().zip(&values) {
        flows.put(key, value).unwrap();
    }
    for first in [1, 3, KERNEL_RUNTIME_MAP_COUNT_FIRST_BATCH, KERNEL_RUNTIME_MAP_COUNT_BATCH_SIZE] {
        let mut seen = BTreeSet::new();
        let (count, supported, result) = visit_kernel_runtime_map_values_batch_from::<TcFlowKeyV4, TcFlowValueV4>(&flows, first, |value| {
            assert!(seen.insert(value.rule_id), "rule {} visited twice", value.rule_id);
        });
        result.unwrap();
        assert!(supported, "first batch {first}");
        assert_eq!((count, seen.len()), (ENTRIES as i64, ENTRIES as usize), "first batch {first}");
    }
    assert_eq!(count_kernel_flow_map_entries(&flows).unwrap(), ENTRIES as i64);

    // The rule maps count in batches too, past the largest batch.
    let rules = hash::<TcRuleKeyV4, TcRuleValueV4>("count_rules_v4", 16384);
    for i in 1..=ENTRIES {
        rules.put(&TcRuleKeyV4 { if_index: i, ..Default::default() }, &TcRuleValueV4::default()).unwrap();
    }
    assert_eq!(count_tc_rule_map_entries(Some(&rules)).unwrap(), ENTRIES as i64);
    assert_eq!(count_tc_rule_map_entries(None).unwrap(), 0);
    let rules_v6 = hash::<TcRuleKeyV6, TcRuleValueV6>("count_rules_v6", 64);
    rules_v6.put(&TcRuleKeyV6 { if_index: 1, ..Default::default() }, &TcRuleValueV6::default()).unwrap();
    assert_eq!(count_tc_rule_map_entries_v6(Some(&rules_v6)).unwrap(), 1);
    let xdp_rules = hash::<TcRuleKeyV4, XdpRuleValueV4>("count_xdp_rules", 64);
    xdp_rules.put(&TcRuleKeyV4 { if_index: 1, ..Default::default() }, &XdpRuleValueV4::default()).unwrap();
    xdp_rules.put(&TcRuleKeyV4 { if_index: 2, ..Default::default() }, &XdpRuleValueV4::default()).unwrap();
    assert_eq!(count_xdp_rule_map_entries(Some(&xdp_rules)).unwrap(), 2);
    // A map of another layout fails the count, as the walk did.
    assert!(count_tc_rule_map_entries(Some(&xdp_rules)).is_err());
}

// TestSnapshotKernelRuntimeMapsClonesRefsAndAuxMaps.
#[test]
#[ignore = "needs root"]
fn root_snapshot_kernel_runtime_maps_clones_refs_and_aux_maps() {
    let rules = new_map(KERNEL_RULES_MAP_NAME_V4, MapType::HASH, 4, 4, 4);
    let stats = new_map(KERNEL_STATS_MAP_NAME, MapType::ARRAY, 4, 8, 1);
    let diag = new_map(KERNEL_DIAG_MAP_NAME, MapType::ARRAY, 4, 8, 1);
    rules.put(&1u32, &9u32).unwrap();
    let rules_addr = &rules as *const Map as usize;
    let coll = Collection {
        maps: BTreeMap::from([
            (KERNEL_RULES_MAP_NAME_V4.to_string(), rules),
            (KERNEL_STATS_MAP_NAME.to_string(), stats),
            (KERNEL_DIAG_MAP_NAME.to_string(), diag),
        ]),
        programs: BTreeMap::new(),
        btf: None,
    };
    let source_addr = coll.maps.get(KERNEL_RULES_MAP_NAME_V4).map(|m| m as *const Map as usize).unwrap();
    assert_ne!(source_addr, rules_addr, "the map moved into the collection");
    let snapshot = snapshot_kernel_runtime_maps(Some(&coll), true, true).unwrap();
    assert_eq!(snapshot.source.maps[0], source_addr, "source rules ref mismatch");
    let clone = snapshot.refs().rules_v4.expect("rules clone missing");
    assert_ne!(clone as *const Map as usize, source_addr, "rules clone reused the original map");
    assert!(snapshot.stats().is_some() && snapshot.diag().is_some());
    assert_eq!(clone.lookup::<u32, u32>(&1).unwrap(), 9);
    assert_eq!(snapshot.source, kernel_runtime_map_refs_from_collection(Some(&coll)).ids());
    let without = snapshot_kernel_runtime_maps(Some(&coll), false, false).unwrap();
    assert!(without.stats().is_none() && without.diag().is_none());
}

// TestCountKernelRuntimeMapEntriesUsesIPv6RuleCounter and
// TestCountKernelRuntimeMapEntriesUsesHintForIPv6RulesWithoutCounter.
#[test]
#[ignore = "needs root"]
fn root_count_kernel_runtime_map_entries_counts_ipv6_rules() {
    let rules_v6 = new_map("rules_v6", MapType::HASH, 4, 4, 4);
    let refs = KernelRuntimeMapRefs { rules_v6: Some(&rules_v6), ..Default::default() };
    let now = GoTime::now();
    let counter = |current: &KernelRuntimeMapRefs<'_>, _hint: i64| -> anyhow::Result<i64> {
        assert!(current.rules_v6.is_some(), "countRules() received refs without IPv6 rules map");
        Ok(7)
    };
    let counts = count_kernel_runtime_map_entries(&now, &refs, KernelRuntimeMapCountSnapshot::default(), Some(&counter), 3, false);
    assert_eq!((counts.rules_entries, counts.flows_entries, counts.nat_entries), (7, 0, 0));
    let counts = count_kernel_runtime_map_entries(&now, &refs, KernelRuntimeMapCountSnapshot::default(), None, 5, false);
    assert_eq!(counts.rules_entries, 5);
}

// TestCountXDPKernelRuntimeMapEntryDetailsCountsV4OldBank.
#[test]
#[ignore = "needs root"]
fn root_count_xdp_kernel_runtime_map_entry_details_counts_v4_old_bank() {
    let flows = hash::<TcFlowKeyV4, XdpFlowValueV4>("flows_v4", 16);
    let flows_old = hash::<TcFlowKeyV4, XdpFlowValueV4>("flows_old_v4", 16);
    let key_a = TcFlowKeyV4 { if_index: 1, src_addr: 1, dst_addr: 2, src_port: 1000, dst_port: 2000, proto: 6, ..Default::default() };
    let key_b = TcFlowKeyV4 { if_index: 1, src_addr: 3, dst_addr: 4, src_port: 3000, dst_port: 4000, proto: 6, ..Default::default() };
    let value = XdpFlowValueV4 { rule_id: 9, flags: crate::kernel_runtime_linux::KERNEL_FLOW_FLAG_COUNTED, ..Default::default() };
    flows.put(&key_a, &value).unwrap();
    flows_old.put(&key_b, &value).unwrap();
    let now = GoTime::now();
    let refs = KernelRuntimeMapRefs { flows_v4: Some(&flows), flows_old_v4: Some(&flows_old), ..Default::default() };
    let counts = count_xdp_kernel_runtime_map_entry_details(&now, &refs, KernelRuntimeMapCountSnapshot::default());
    assert_eq!((counts.flows_entries_v4, counts.flows_entries), (2, 2));
    assert_eq!(counts.detail_sampled_at, now, "every map was read");
}

#[test]
#[ignore = "needs root"]
fn root_old_banks_count_only_while_they_hold_migrating_flows() {
    let flows = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_v4", 64);
    let flows_old = hash::<TcFlowKeyV4, TcFlowValueV4>("flows_old_v4", 32);
    let nat_old = hash::<TcNATPortKeyV4, TcNATPortValue>("nat_old_v4", 16);
    let state = new_map("tc_flow_mig", MapType::ARRAY, 4, 4, 1);
    let refs = KernelRuntimeMapRefs {
        engine: KernelRuntimeMapEngine::TC,
        flows_v4: Some(&flows),
        flows_old_v4: Some(&flows_old),
        nat_old_v4: Some(&nat_old),
        tc_flow_migration_state: Some(&state),
        ..Default::default()
    };
    assert_eq!(kernel_runtime_flow_map_capacity_breakdown(&refs), (64, 0, 0, 0));
    state.put(&0u32, &TC_FLOW_MIGRATION_FLAG_V4_OLD).unwrap();
    assert_eq!(kernel_runtime_flow_map_capacity_breakdown(&refs), (64, 32, 0, 0));
    assert_eq!(kernel_runtime_nat_map_capacity_breakdown(&refs), (0, 16, 0, 0));
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 96);

    // Without a state map the old bank counts when it holds flows.
    let refs = KernelRuntimeMapRefs { tc_flow_migration_state: None, engine: KernelRuntimeMapEngine::Unknown, ..refs };
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 64);
    flows_old.put(&TcFlowKeyV4 { if_index: 1, ..Default::default() }, &TcFlowValueV4 { rule_id: 1, ..Default::default() }).unwrap();
    assert_eq!(kernel_runtime_flow_map_capacity(&refs), 96);

    let now = GoTime::now();
    let counts = count_tc_kernel_runtime_map_entry_details(&now, &refs, KernelRuntimeMapCountSnapshot::default(), true);
    assert_eq!((counts.flows_entries_v4, counts.flows_entries, counts.nat_entries), (1, 1, 0));
    let counts = count_kernel_runtime_map_entries(&now, &refs, KernelRuntimeMapCountSnapshot::default(), None, 0, true);
    assert_eq!((counts.flows_entries, counts.nat_entries), (1, 0));
}

#[test]
#[ignore = "needs root"]
fn root_kernel_runtime_interface_label_names_the_interface() {
    // Run in a private network namespace: lo is ifindex 1 there.
    let label = kernel_runtime_interface_label(1);
    assert_eq!(label, "lo(1)");
    assert_eq!(kernel_runtime_interface_label(1), label, "served from the cache");
    assert_eq!(kernel_runtime_interface_label(1_000_123), "ifindex=1000123");
    let att = XdpAttachment { ifindex: 1, flags: tcnl::XDP_FLAGS_SKB_MODE };
    assert_eq!(describe_xdp_attachments(&[att]), "lo(1)(generic)");
    // A cls_bpf position on lo without filters is not observed.
    let key = KernelAttachmentKey { link_index: 1, parent: tcnl::HANDLE_MIN_INGRESS, priority: 20, handle: 10, tcx: false };
    assert!(kernel_attachment_observations(&[key], &[]).is_empty());
    assert!(BTreeSet::from([key]).contains(&key));
}

#[test]
#[ignore = "needs root"]
fn root_kernel_attachment_observations_read_cls_bpf_filters() {
    use veer_ebpf::asm::Instruction;
    use veer_ebpf::{AttachType, Program, ProgramSpec, ProgramType};

    use crate::kernel_runtime_linux::{ensure_clsact_qdisc, kernel_attachment_key_for_filter};

    let _ = veer_ebpf::features::remove_memlock();
    let mut attrs = netlink::LinkAttrs::new();
    attrs.name = "obsv3b3".into();
    let _ = netlink::link_del(&netlink::Link::new(attrs.clone(), netlink::LinkKind::Dummy));
    netlink::link_add(&mut netlink::Link::new(attrs.clone(), netlink::LinkKind::Dummy)).expect("add dummy");
    let ifindex = netlink::link_by_name("obsv3b3").unwrap().attrs().index as i64;
    ensure_clsact_qdisc(ifindex).unwrap();
    let spec = ProgramSpec::new("forward_ingress", ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, -1), Instruction::exit()], "GPL");
    let prog = Program::new(&spec).expect("load program");
    let filter = tcnl::BpfFilter {
        link_index: ifindex as i32,
        handle: tcnl::make_handle(0, KERNEL_FORWARD_FILTER_HANDLE),
        parent: tcnl::HANDLE_MIN_INGRESS,
        priority: KERNEL_FORWARD_FILTER_PRIO,
        protocol: tcnl::ETH_P_ALL,
        fd: prog.fd(),
        name: KERNEL_FORWARD_PROGRAM_NAME.into(),
        direct_action: true,
        ..Default::default()
    };
    tcnl::filter_replace(&filter).unwrap();
    let key = kernel_attachment_key_for_filter(&filter);
    let reply_key = KernelAttachmentKey { priority: KERNEL_REPLY_FILTER_PRIO, handle: tcnl::make_handle(0, KERNEL_REPLY_FILTER_HANDLE), ..key };

    let observed = kernel_attachment_observations(&[key, reply_key], &[]);
    let program_id = prog.info().unwrap().id().unwrap() as i64;
    assert_eq!(
        observed.get(&key),
        Some(&KernelAttachmentObservation { present: true, is_bpf: true, name: KERNEL_FORWARD_PROGRAM_NAME.into(), program_id, direct_action: true })
    );
    assert!(!observed.contains_key(&reply_key), "an empty position is not observed");
    let attachments = vec![KernelAttachment { filter: Some(filter), tcx: None }];
    let expected = vec![KernelAttachmentExpectation { key, name: KERNEL_FORWARD_PROGRAM_NAME.into(), program_id }];
    assert!(kernel_expected_attachments_healthy(&expected, attachments.len(), &observed));
    let other = vec![KernelAttachmentExpectation { program_id: program_id + 1000, ..expected[0].clone() }];
    assert!(!kernel_expected_attachments_healthy(&other, attachments.len(), &observed), "another program at the position");
    assert_eq!(describe_kernel_attachments(&attachments), format!("obsv3b3({ifindex})/forward"));
    assert_eq!(tc_attachment_api(&attachments), "cls_bpf");
    let _ = netlink::link_del(&netlink::Link::new(attrs, netlink::LinkKind::Dummy));
}
