//! Port of procmgr_hot_reload_test.go, kernel_handoff_test.go and
//! controlplane_reconcile_test.go's
//! TestStaleAssignmentGenerationCannotReplaceNewerWorkerConfig, with the
//! worker count and slot contract.

use std::collections::BTreeMap;

use anyhow::Result;

use super::*;
use crate::dataplane::{RuleDataplanePlan, RULE_ENGINE_AUTO, RULE_ENGINE_FALLBACK, RULE_ENGINE_USERSPACE};
use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelHandoffRetentionRuntime, KernelRuleApplyResults, KernelRuleStatsSnapshot};
use crate::model::EgressNAT;
use crate::procmgr::KernelCandidateOwner;

fn base_rule() -> Rule {
    Rule {
        id: 11,
        in_interface: "vmbr0".into(),
        in_ip: "198.51.100.10".into(),
        in_port: 20022,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.6".into(),
        out_source_ip: "198.51.100.10".into(),
        out_port: 22,
        protocol: "tcp".into(),
        remark: "before".into(),
        tag: "before".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_AUTO.into(),
        kernel_log_kind: "rule".into(),
        kernel_log_owner_id: 11,
        ..Default::default()
    }
}

// TestRulesEqualIgnoresMetadataOnlyChanges.
#[test]
fn rules_equal_ignores_metadata_only_changes() {
    let base = vec![base_rule()];
    let mut same = base.clone();
    same[0].remark = "after".into();
    same[0].tag = "after".into();
    same[0].engine_preference = RULE_ENGINE_USERSPACE.into();
    same[0].kernel_log_kind = "range".into();
    same[0].kernel_log_owner_id = 99;
    assert!(rules_equal(&base, &same));
    same[0].out_source_ip = "198.51.100.11".into();
    assert!(!rules_equal(&base, &same));
    assert!(!rules_equal(&base, &[]));
}

fn base_range() -> PortRange {
    PortRange {
        id: 21,
        in_interface: "vmbr0".into(),
        in_ip: "198.51.100.10".into(),
        start_port: 10000,
        end_port: 10010,
        out_interface: "vmbr1".into(),
        out_ip: "192.0.2.6".into(),
        out_source_ip: "198.51.100.10".into(),
        out_start_port: 20000,
        protocol: "tcp".into(),
        remark: "before".into(),
        tag: "before".into(),
        enabled: true,
        ..Default::default()
    }
}

// TestRangesEqualIgnoresMetadataOnlyChanges.
#[test]
fn ranges_equal_ignores_metadata_only_changes() {
    let base = vec![base_range()];
    let mut same = base.clone();
    same[0].remark = "after".into();
    same[0].tag = "after".into();
    assert!(ranges_equal(&base, &same));
    same[0].out_start_port = 21000;
    assert!(!ranges_equal(&base, &same));
}

// TestRuleAssignmentSlicesEqualIgnoresTrailingEmptySlots and the range one.
#[test]
fn assignment_slices_equal_ignore_trailing_empty_slots() {
    let rule = Rule { id: 11, in_interface: "vmbr0".into(), in_ip: "198.51.100.10".into(), in_port: 20022, out_interface: "vmbr1".into(), out_ip: "192.0.2.6".into(), out_port: 22, protocol: "tcp".into(), ..Default::default() };
    assert!(rule_assignment_slices_equal(&[vec![rule.clone()], vec![]], &[vec![rule.clone()]]));
    assert!(!rule_assignment_slices_equal(&[vec![], vec![rule.clone()]], &[vec![rule.clone()]]));
    let range = base_range();
    assert!(range_assignment_slices_equal(&[vec![range.clone()], vec![]], &[vec![range.clone()]]));
    assert!(range_assignment_slices_equal(&[vec![], vec![]], &[]));
}

fn flatten_rule_slots(assignments: &[Vec<Rule>]) -> BTreeMap<i64, usize> {
    assignments.iter().enumerate().flat_map(|(idx, rules)| rules.iter().map(move |r| (r.id, idx))).collect()
}

fn flatten_range_slots(assignments: &[Vec<PortRange>]) -> BTreeMap<i64, usize> {
    assignments.iter().enumerate().flat_map(|(idx, ranges)| ranges.iter().map(move |r| (r.id, idx))).collect()
}

// TestBuildUserspaceAssignmentsKeepsExistingRuleSlotsStable.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn build_userspace_assignments_keeps_rule_slots_stable() {
    let mut rules: Vec<Rule> = [10, 20, 40].iter().map(|id| Rule { id: *id, enabled: true, ..Default::default() }).collect();
    let before = flatten_rule_slots(&build_userspace_assignments(&rules, &[], &Plans::new(), &Plans::new(), 5).2);
    rules.push(Rule { id: 30, enabled: true, ..Default::default() });
    let after = flatten_rule_slots(&build_userspace_assignments(&rules, &[], &Plans::new(), &Plans::new(), 5).2);
    for id in [10, 20, 40] {
        assert_eq!(before[&id], after[&id], "rule {id} moved worker slot");
    }
}

// TestBuildUserspaceAssignmentsKeepsExistingRangeSlotsStable.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn build_userspace_assignments_keeps_range_slots_stable() {
    let mut ranges: Vec<PortRange> = [10, 20, 40].iter().map(|id| PortRange { id: *id, enabled: true, ..Default::default() }).collect();
    let before = flatten_range_slots(&build_userspace_assignments(&[], &ranges, &Plans::new(), &Plans::new(), 5).3);
    ranges.push(PortRange { id: 30, enabled: true, ..Default::default() });
    let after = flatten_range_slots(&build_userspace_assignments(&[], &ranges, &Plans::new(), &Plans::new(), 5).3);
    for id in [10, 20, 40] {
        assert_eq!(before[&id], after[&id], "range {id} moved worker slot");
    }
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn worker_counts_and_slots_follow_the_contract() {
    assert_eq!(compute_worker_counts(0), (1, 1));
    assert_eq!(compute_worker_counts(3), (1, 1));
    assert_eq!(compute_worker_counts(4), (2, 1));
    assert_eq!(compute_worker_counts(5), (2, 2));
    assert_eq!(compute_worker_counts(8), (4, 3));
    assert_eq!(stable_worker_slot_for_id(42, 1), 0);
    // fmix64 values from the Go function.
    assert_eq!([1, 2, 3, 10, 1000, -5].map(|id| stable_worker_slot_for_id(id, 7)), [0, 5, 2, 5, 5, 2]);
    let plans = Plans::from([(2, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() })]);
    let rules: Vec<Rule> = [3, 2, 1].iter().map(|id| Rule { id: *id, enabled: true, ..Default::default() }).collect();
    let (enabled, _, assignments, ranges) = build_userspace_assignments(&rules, &[], &plans, &Plans::new(), 4);
    assert_eq!(enabled.iter().map(|r| r.id).collect::<Vec<_>>(), [1, 3], "kernel rules stay out, sorted by id");
    assert_eq!(assignments.len(), 2);
    assert!(ranges.is_empty(), "no ranges, no range slots");
    assert!(num_cpu() >= 1);
}

#[test]
fn snapshot_merges_keep_the_primary_order() {
    let r = |id: i64| Rule { id, ..Default::default() };
    assert_eq!(merge_rule_snapshots_by_id(&[r(2)], &[r(1), r(2), r(3)]).iter().map(|r| r.id).collect::<Vec<_>>(), [2, 1, 3]);
    assert_eq!(merge_rule_snapshots_by_id(&[], &[r(1)]).len(), 1);
    let stats = BTreeMap::from([(1, RuleStatsReport { rule_id: 1, active_conns: 3, ..Default::default() })]);
    assert_eq!(retain_rule_stats_reports(&stats, &[r(1), r(2)]).len(), 1);
}

/// Go `stubKernelHandoffRuntime`.
#[derive(Default)]
struct StubKernelHandoffRuntime {
    rule_retain: BTreeMap<i64, Vec<Rule>>,
    range_retain: BTreeMap<i64, Vec<Rule>>,
}

impl KernelRuleRuntime for StubKernelHandoffRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ready".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        Ok(KernelRuleApplyResults::new())
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_handoff_retention(&self) -> Option<&dyn KernelHandoffRetentionRuntime> {
        Some(self)
    }
}

impl KernelHandoffRetentionRuntime for StubKernelHandoffRuntime {
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool) {
        self.rule_retain.get(&rule.id).map_or((Vec::new(), false), |items| (items.clone(), true))
    }
    fn retained_kernel_range_candidates(&self, pr: &PortRange) -> (Vec<Rule>, bool) {
        self.range_retain.get(&pr.id).map_or((Vec::new(), false), |items| (items.clone(), true))
    }
    fn retained_kernel_egress_nat_candidates(&self, _item: &EgressNAT) -> (Vec<Rule>, bool) {
        (Vec::new(), false)
    }
}

fn userspace(reason: &str) -> RuleDataplanePlan {
    RuleDataplanePlan { effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: reason.into(), ..Default::default() }
}

// TestCollectKernelToUserspaceRuleIDs.
#[test]
fn collect_kernel_to_userspace_rule_ids_finds_owners_leaving_the_kernel() {
    let rules = vec![Rule { id: 1, enabled: true, ..Default::default() }, Rule { id: 2, enabled: true, ..Default::default() }, Rule { id: 3, ..Default::default() }];
    let previous = BTreeMap::from([(1, true), (2, true), (3, true)]);
    let plans = Plans::from([(1, userspace("")), (2, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() }), (3, userspace(""))]);
    assert_eq!(collect_kernel_to_userspace_rule_ids(&rules, &previous, &plans), BTreeSet::from([1]));
}

// TestCollectRuleWorkerIndexesForIDs.
#[test]
fn collect_rule_worker_indexes_for_ids_lists_slots() {
    let r = |id: i64| Rule { id, ..Default::default() };
    let assignments = vec![vec![r(10), r(11)], vec![r(12)], vec![r(13), r(14)]];
    assert_eq!(collect_rule_worker_indexes_for_ids(&assignments, &BTreeSet::from([11, 14])), [0, 2]);
    assert!(collect_rule_worker_indexes_for_ids(&assignments, &BTreeSet::new()).is_empty());
}

// TestPreserveKernelOwnersOnWarmupTimeout.
#[test]
fn preserve_kernel_owners_on_warmup_timeout_keeps_retainable_owners() {
    let runtime = StubKernelHandoffRuntime {
        rule_retain: BTreeMap::from([(1, vec![Rule { id: 1001, kernel_log_kind: WORKER_KIND_RULE.into(), kernel_log_owner_id: 1, ..Default::default() }])]),
        range_retain: BTreeMap::from([(10, vec![Rule { id: 2001, kernel_log_kind: WORKER_KIND_RANGE.into(), kernel_log_owner_id: 10, ..Default::default() }])]),
    };
    let rules = vec![Rule { id: 1, enabled: true, ..Default::default() }, Rule { id: 2, enabled: true, ..Default::default() }];
    let ranges = vec![PortRange { id: 10, enabled: true, ..Default::default() }];
    let mut rule_plans = Plans::from([(1, userspace("warmup pending")), (2, userspace("warmup pending"))]);
    let mut range_plans = Plans::from([(10, userspace("warmup pending"))]);
    let (candidates, preserved_rules, preserved_ranges, remaining_rules, remaining_ranges) = preserve_kernel_owners_on_warmup_timeout(
        Some(&runtime),
        &rules,
        &ranges,
        Vec::new(),
        &BTreeSet::from([1, 2]),
        &BTreeSet::from([10]),
        &mut rule_plans,
        &mut range_plans,
    );
    assert_eq!((preserved_rules, preserved_ranges, remaining_rules, remaining_ranges), (1, 1, 1, 0));
    assert_eq!(candidates.len(), 2);
    assert!(rule_plans[&1].effective_engine == RULE_ENGINE_KERNEL && rule_plans[&1].fallback_reason.is_empty());
    assert_eq!(rule_plans[&2].effective_engine, RULE_ENGINE_FALLBACK);
    assert!(range_plans[&10].effective_engine == RULE_ENGINE_KERNEL && range_plans[&10].fallback_reason.is_empty());
    // Without retention support nothing is preserved.
    let (_, p, _, remaining, _) =
        preserve_kernel_owners_on_warmup_timeout(None, &rules, &ranges, Vec::new(), &BTreeSet::from([1, 2]), &BTreeSet::new(), &mut Plans::new(), &mut Plans::new());
    assert_eq!((p, remaining), (0, 2));
}

// TestPreserveKernelOwnersOnWarmupTimeoutSkipsConflictingCandidateIDs.
#[test]
fn preserve_kernel_owners_on_warmup_timeout_skips_conflicting_ids() {
    let runtime = StubKernelHandoffRuntime {
        rule_retain: BTreeMap::from([(1, vec![Rule { id: 1001, kernel_log_kind: WORKER_KIND_RULE.into(), kernel_log_owner_id: 1, ..Default::default() }])]),
        ..Default::default()
    };
    let rules = vec![Rule { id: 1, enabled: true, ..Default::default() }];
    let mut rule_plans = Plans::from([(1, userspace("warmup pending"))]);
    let existing = vec![KernelCandidateRule { owner: KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: 99 }, rule: Rule { id: 1001, ..Default::default() } }];
    let (candidates, preserved_rules, preserved_ranges, remaining_rules, remaining_ranges) =
        preserve_kernel_owners_on_warmup_timeout(Some(&runtime), &rules, &[], existing, &BTreeSet::from([1]), &BTreeSet::new(), &mut rule_plans, &mut Plans::new());
    assert_eq!((preserved_rules, preserved_ranges, remaining_rules, remaining_ranges), (0, 0, 1, 0));
    assert_eq!(candidates.len(), 1);
    assert_eq!(rule_plans[&1].effective_engine, RULE_ENGINE_FALLBACK);
}

// TestStaleAssignmentGenerationCannotReplaceNewerWorkerConfig.
#[test]
fn stale_assignment_generation_cannot_replace_newer_worker_config() {
    let current = Rule { id: 7, in_ip: "127.0.0.1".into(), in_port: 10007, out_ip: "127.0.0.1".into(), out_port: 22, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let mut stale = current.clone();
    stale.out_port = 23;
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.reconcile.desired_generation = 2;
        st.workers.rule_workers.insert(0, WorkerInfo { rules: vec![current.clone()], desired_generation: 2, applied_generation: 2, ..Default::default() });
    }
    pm.apply_rule_assignments_generation(vec![vec![stale]], 1);
    let st = pm.state.lock();
    assert_eq!(st.workers.rule_workers[&0].rules[0].out_port, current.out_port);
    assert_eq!(st.workers.rule_workers[&0].desired_generation, 2);
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn assignments_create_resize_and_claim_slots() {
    let pm = ProcessManager::bare();
    let r = |id: i64| Rule { id, in_port: id, protocol: "tcp".into(), enabled: true, ..Default::default() };
    pm.apply_rule_assignments(vec![vec![r(1)], vec![r(2)], vec![]]);
    {
        let st = pm.state.lock();
        assert_eq!(st.workers.rule_workers.keys().copied().collect::<Vec<_>>(), [0, 1], "an empty slot has no worker");
        assert_eq!((st.workers.rule_workers[&1].kind.as_str(), st.workers.rule_workers[&1].worker_index), (WORKER_KIND_RULE, 1));
    }
    // A changed slot resets its state; an extra slot goes away.
    pm.state.lock().workers.rule_workers.get_mut(&0).unwrap().failed_rules.insert(1, true);
    pm.apply_rule_assignments(vec![vec![r(3)]]);
    {
        let st = pm.state.lock();
        assert_eq!(st.workers.rule_workers.len(), 1);
        assert!(st.workers.rule_workers[&0].failed_rules.is_empty() && st.workers.rule_workers[&0].rules[0].id == 3);
    }
    // A preserved worker is claimed by the new slot of its (kind, index).
    pm.state.lock().workers.preserved_workers.insert(
        crate::userspace_hotrestart::UserspaceWorkerHandoffKey { kind: WORKER_KIND_RANGE.into(), index: 0 },
        crate::model::UserspaceWorkerHandoffRecord { kind: WORKER_KIND_RANGE.into(), index: 0, pid: 4242, start_ticks: 9, binary_hash: "h".into() },
    );
    pm.apply_range_assignments(vec![vec![PortRange { id: 5, start_port: 100, end_port: 101, enabled: true, ..Default::default() }]]);
    let st = pm.state.lock();
    let wi = &st.workers.range_workers[&0];
    assert!(wi.adopted_process && wi.process.map(|p| p.pid) == Some(4242) && wi.binary_hash == "h" && wi.process_start_ticks == 9);
    assert!(st.workers.preserved_workers.is_empty());
}

#[cfg_attr(not(feature = "sites"), ignore = "needs the sites")]
#[test]
fn shared_proxy_follows_the_enabled_sites() {
    let pm = ProcessManager::bare();
    let site = |id: i64, enabled: bool| Site { id, domain: format!("s{id}.example"), enabled, ..Default::default() };
    pm.update_shared_proxy(vec![site(1, false)], 0);
    assert!(pm.state.lock().workers.shared_proxy.is_none());
    pm.update_shared_proxy(vec![site(1, true), site(2, false)], 0);
    {
        let st = pm.state.lock();
        let proxy = st.workers.shared_proxy.as_ref().unwrap();
        assert_eq!((proxy.kind.as_str(), proxy.sites.len()), (WORKER_KIND_SHARED, 1));
    }
    let mut changed = site(1, true);
    changed.backend_ip = "192.0.2.9".into();
    assert!(!sites_equal(&[site(1, true)], &[changed.clone()]));
    pm.update_shared_proxy(vec![changed], 0);
    assert_eq!(pm.state.lock().workers.shared_proxy.as_ref().unwrap().sites[0].backend_ip, "192.0.2.9");
    pm.update_shared_proxy(Vec::new(), 0);
    assert!(pm.state.lock().workers.shared_proxy.is_none(), "no enabled sites, no proxy");
}
