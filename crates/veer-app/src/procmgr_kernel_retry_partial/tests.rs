//! Port of procmgr_kernel_retry_partial_test.go (and
//! TestCollectDynamicEgressNATOwnersForTriggerFollowsChildScopedLinks of
//! procmgr_kernel_netlink_test.go).
//!
//! The Go tests that run a whole incremental retry use the stub runtime
//! below; RecoversOwnersIncrementally, SkipsOwnerCooldown, RespectsPressureHold,
//! TestAddrRetryRetainsActiveEgressNATWhenInterfaceInventoryFails and the
//! two TestRedistributeWorkers* tests (procmgr.go's redistributeWorkers)
//! are ported. Not ported yet (no stub is left on their path):
//! AllowsRuleRecoveryWhileEgressNATActive, the addr/egress NAT refresh and
//! deferral tests, the neighbour/FDB/link targeting tests,
//! RecordsAndClearsOwnerCooldown,
//! EscalatesOwnerCooldownAfterRepeatedFailures, SkipsSharedProxyRefresh and
//! the two stats refresh tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::dataplane::{KernelTransientFallbackMetadata, RULE_ENGINE_USERSPACE};
use crate::gosync::Mutex;
use crate::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRetainedAssignmentRuntime, KernelRuleApplyResult, KernelRuleStats, KernelRuleSupportRuntime,
    KERNEL_ENGINE_TC,
};
use crate::kernel_runtime_pressure::{KernelPressureAwareRuntime, KernelRuntimePressureSnapshot};
use crate::model::Config;
use crate::procmgr_kernel_netlink::new_kernel_netlink_recovery_trigger;

/// Go `incrementalKernelRetryCall`.
#[derive(Debug, Clone, Default)]
struct IncrementalKernelRetryCall {
    retained_by_engine: BTreeMap<String, Vec<Rule>>,
    new_rules: Vec<Rule>,
}

/// Go `stubIncrementalKernelRuntime` (its fields behind one lock).
#[derive(Default)]
struct StubState {
    assignments: BTreeMap<i64, String>,
    supported_rules: Option<BTreeMap<i64, bool>>,
    retained_rules: BTreeMap<i64, Vec<Rule>>,
    retained_egress_nats: BTreeMap<i64, Vec<Rule>>,
    incremental_calls: Vec<IncrementalKernelRetryCall>,
    incremental_results: BTreeMap<i64, KernelRuleApplyResult>,
    incremental_err: Option<String>,
    pressure: KernelRuntimePressureSnapshot,
    snapshot: KernelRuleStatsSnapshot,
    snapshot_err: Option<String>,
    snapshot_calls: i64,
}

#[derive(Default)]
struct StubIncrementalKernelRuntime {
    s: Mutex<StubState>,
}

impl StubIncrementalKernelRuntime {
    fn apply(&self, state: &mut StubState, rules: &[Rule], mut next: BTreeMap<i64, String>) -> KernelRuleApplyResults {
        let mut results = KernelRuleApplyResults::new();
        for rule in rules {
            let mut result = state.incremental_results.get(&rule.id).cloned().unwrap_or_else(|| KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
            if result.error.is_empty() {
                if result.engine.is_empty() {
                    result.engine = KERNEL_ENGINE_TC.to_string();
                }
                result.running = true;
                next.insert(rule.id, result.engine.clone());
            }
            results.insert(rule.id, result);
        }
        state.assignments = next;
        results
    }
}

impl KernelRuleRuntime for StubIncrementalKernelRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ready".into())
    }
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        let mut state = self.s.lock();
        Ok(self.apply(&mut state, rules, BTreeMap::new()))
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        let mut state = self.s.lock();
        state.snapshot_calls += 1;
        if let Some(err) = &state.snapshot_err {
            return Err(anyhow::anyhow!("{err}"));
        }
        if state.snapshot.by_rule_id.is_empty() {
            return Ok(empty_kernel_rule_stats_snapshot());
        }
        Ok(state.snapshot.clone())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        self.s.lock().assignments.clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
    fn as_handoff_retention(&self) -> Option<&dyn KernelHandoffRetentionRuntime> {
        Some(self)
    }
    fn as_retained_assignment(&self) -> Option<&dyn KernelRetainedAssignmentRuntime> {
        Some(self)
    }
    fn as_pressure_aware(&self) -> Option<&dyn KernelPressureAwareRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for StubIncrementalKernelRuntime {
    fn supports_rule(&self, rule: &Rule) -> (bool, String) {
        match &self.s.lock().supported_rules {
            Some(supported) if !supported.get(&rule.id).copied().unwrap_or(false) => (false, "unsupported".into()),
            _ => (true, String::new()),
        }
    }
}

impl KernelRetainedAssignmentRuntime for StubIncrementalKernelRuntime {
    fn reconcile_retaining_assignments(&self, retained_by_engine: &BTreeMap<String, Vec<Rule>>, new_rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        let mut state = self.s.lock();
        state.incremental_calls.push(IncrementalKernelRetryCall { retained_by_engine: retained_by_engine.clone(), new_rules: new_rules.to_vec() });
        if let Some(err) = &state.incremental_err {
            return Err(anyhow::anyhow!("{err}"));
        }
        let next = retained_by_engine.iter().flat_map(|(engine, rules)| rules.iter().map(move |rule| (rule.id, engine.clone()))).collect();
        Ok(self.apply(&mut state, new_rules, next))
    }
}

impl KernelHandoffRetentionRuntime for StubIncrementalKernelRuntime {
    fn retained_kernel_rule_candidates(&self, rule: &Rule) -> (Vec<Rule>, bool) {
        match self.s.lock().retained_rules.get(&rule.id) {
            Some(items) => (items.clone(), true),
            None => (Vec::new(), false),
        }
    }
    fn retained_kernel_range_candidates(&self, _pr: &PortRange) -> (Vec<Rule>, bool) {
        (Vec::new(), false)
    }
    fn retained_kernel_egress_nat_candidates(&self, item: &EgressNAT) -> (Vec<Rule>, bool) {
        match self.s.lock().retained_egress_nats.get(&item.id) {
            Some(items) => (items.clone(), true),
            None => (Vec::new(), false),
        }
    }
}

impl KernelPressureAwareRuntime for StubIncrementalKernelRuntime {
    fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot {
        self.s.lock().pressure.clone()
    }
}

fn owner(kind: &str, id: i64) -> Owner {
    Owner { kind: kind.to_string(), id }
}

fn tcp_rule(in_ip: &str, in_port: i64, out_ip: &str, out_port: i64) -> Rule {
    Rule {
        in_interface: "eno1".into(),
        in_ip: in_ip.into(),
        in_port,
        out_interface: "eno2".into(),
        out_ip: out_ip.into(),
        out_port,
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    }
}

/// Two rules in a test database: the first active in the kernel (retained
/// by the runtime), the second for the test to set up.
fn two_rule_fixture(first: Rule, second: Rule) -> (crate::db::test_support::TestDb, Rule, Rule, Arc<StubIncrementalKernelRuntime>, ProcessManager) {
    let db = crate::db::test_support::open_test_db();
    let mut rule1 = first;
    rule1.id = crate::db::db_add_rule(&*db, &rule1).unwrap();
    rule1.kernel_log_kind = WORKER_KIND_RULE.into();
    rule1.kernel_log_owner_id = rule1.id;
    let mut rule2 = second;
    rule2.id = crate::db::db_add_rule(&*db, &rule2).unwrap();
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule1.id, KERNEL_ENGINE_TC.into());
        s.supported_rules = Some(BTreeMap::from([(rule1.id, true), (rule2.id, true)]));
        s.retained_rules.insert(rule1.id, vec![rule1.clone()]);
    }
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_KERNEL.into(), max_workers: 3, ..Default::default() })),
        kernel_runtime: Some(rt.clone()),
        ..ProcessManager::bare()
    };
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_rules.insert(rule1.id, true);
        st.kernel.kernel_rule_engines.insert(rule1.id, KERNEL_ENGINE_TC.into());
        st.kernel.kernel_flow_owners.insert(rule1.id as u32, owner(WORKER_KIND_RULE, rule1.id));
        st.plans.rule_plans.insert(rule1.id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
    }
    (db, rule1, rule2, rt, pm)
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersSkipsOwnerCooldown: an owner
// in its cooldown is not retried, and the retry returns before planning.
#[test]
fn retry_skips_owner_cooldown() {
    let (_db, rule1, rule2, rt, pm) = two_rule_fixture(tcp_rule("192.0.2.25", 10401, "198.51.100.25", 20401), tcp_rule("192.0.2.26", 10402, "198.51.100.26", 20402));
    let owner2 = owner(WORKER_KIND_RULE, rule2.id);
    {
        let mut st = pm.state.lock();
        st.kernel_netlink
            .kernel_netlink_owner_retry_cooldown_until
            .insert(owner2, KernelNetlinkOwnerRetryCooldownState { until: GoTime::now().add(GoDuration::from_secs(60)), source: "neighbor".into() });
        st.plans.rule_plans.insert(
            rule2.id,
            RuleDataplanePlan {
                kernel_eligible: true,
                effective_engine: RULE_ENGINE_USERSPACE.into(),
                fallback_reason: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.26 on "eno2"; tc: skipped"#.into(),
                transient_fallback: KernelTransientFallbackMetadata {
                    reason_class: "neighbor_missing".into(),
                    out_interface: "eno2".into(),
                    backend_ip: "198.51.100.26".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
    }
    let mut trigger = new_kernel_netlink_recovery_trigger("neighbor");
    trigger.add_interface_name("eno2");
    trigger.add_backend_ip("198.51.100.26");
    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled && result.attempted, "{result:?}");
    assert_eq!((result.cooldown_rule_owners, result.cooldown_range_owners), (1, 0));
    assert!(rt.s.lock().incremental_calls.is_empty(), "reconciled while the owner cooldown is active");
    assert!(result.detail.contains("owner cooldown"), "{}", result.detail);
    assert_eq!(result.cooldown_summary, "neighbor=1");
    assert_eq!(result.cooldown_scope, format!("rule_ids={}", rule2.id));
    assert!(result.detail.contains("cooldown_reasons=neighbor=1"), "{}", result.detail);
    let st = pm.state.lock();
    assert!(!st.kernel.kernel_rules.contains_key(&rule2.id), "the cooled down owner re-entered the kernel");
    assert!(st.kernel.kernel_rules[&rule1.id]);
    // The cooldown is kept while its plan still waits for an event.
    assert_eq!(st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until.len(), 1);
}

#[test]
fn retry_without_runtime_or_matching_owners_is_handled() {
    let pm = ProcessManager::bare();
    assert_eq!(pm.retry_netlink_triggered_kernel_fallback_owners(), KernelIncrementalRetryResult::handled());
    let (_db, _, _, _, pm) = two_rule_fixture(tcp_rule("192.0.2.27", 10501, "198.51.100.27", 20501), tcp_rule("192.0.2.28", 10502, "198.51.100.28", 20502));
    // Nothing waits for a neighbour: no retry, nothing attempted.
    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(new_kernel_netlink_recovery_trigger("neighbor"));
    assert_eq!(result, KernelIncrementalRetryResult::handled());
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRecoversOwnersIncrementally.
#[test]
fn retry_recovers_owners_incrementally() {
    let (_db, rule1, rule2, rt, pm) = two_rule_fixture(tcp_rule("192.0.2.10", 10001, "198.51.100.10", 20001), tcp_rule("192.0.2.11", 10002, "198.51.100.11", 20002));
    pm.state.lock().plans.rule_plans.insert(
        rule2.id,
        RuleDataplanePlan {
            kernel_eligible: true,
            effective_engine: RULE_ENGINE_USERSPACE.into(),
            fallback_reason: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.11 on "eno2"; tc: skipped"#.into(),
            ..Default::default()
        },
    );
    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert!(result.attempted);
    assert!(result.detail.contains("rule_owners=1") && result.detail.contains("entries=1"), "{}", result.detail);
    assert_eq!((result.retained_rule_owners, result.retained_range_owners), (1, 0));
    assert_eq!((result.matched_rule_owners, result.matched_range_owners), (1, 0));
    assert_eq!((result.attempted_rule_owners, result.attempted_range_owners), (1, 0));
    assert_eq!((result.recovered_rule_owners, result.recovered_range_owners), (1, 0));
    let s = rt.s.lock();
    assert_eq!(s.incremental_calls.len(), 1);
    let retained = &s.incremental_calls[0].retained_by_engine[KERNEL_ENGINE_TC];
    assert!(retained.len() == 1 && retained[0].id == rule1.id, "rule 1 stays pinned on tc");
    let new_rules = &s.incremental_calls[0].new_rules;
    assert!(new_rules.len() == 1 && new_rules[0].id == rule2.id, "only rule 2 is reconciled");
    let st = pm.state.lock();
    assert!(st.kernel.kernel_rules[&rule1.id] && st.kernel.kernel_rules[&rule2.id]);
    let plan2 = &st.plans.rule_plans[&rule2.id];
    assert!(plan2.effective_engine == RULE_ENGINE_KERNEL && plan2.fallback_reason.is_empty(), "{plan2:?}");
    assert_eq!(st.kernel.kernel_rule_engines[&rule2.id], KERNEL_ENGINE_TC);
    assert!(st.workers.rule_workers.is_empty() && st.workers.range_workers.is_empty());
}

// TestActiveKernelNetlinkOwnerRetryCooldownWindow.
#[test]
fn active_kernel_netlink_owner_retry_cooldown_window_spans_running_cooldowns() {
    let now = GoTime::now();
    let next_expiry = now.add(GoDuration::from_secs(2));
    let clear_at = now.add(GoDuration::from_secs(5));
    let cooldowns = BTreeMap::from([
        (owner(WORKER_KIND_RULE, 1), KernelNetlinkOwnerRetryCooldownState { until: next_expiry.clone(), source: "neighbor".into() }),
        (owner(WORKER_KIND_RANGE, 2), KernelNetlinkOwnerRetryCooldownState { until: clear_at.clone(), source: "fdb".into() }),
        (owner(WORKER_KIND_RULE, 3), KernelNetlinkOwnerRetryCooldownState { until: now.add(GoDuration::from_secs(-1)), source: "link".into() }),
    ]);
    let (next, clear) = active_kernel_netlink_owner_retry_cooldown_window(&cooldowns, &now);
    assert!(next.equal(&next_expiry));
    assert!(clear.equal(&clear_at));
    assert_eq!(count_active_kernel_netlink_owner_retry_cooldowns(&cooldowns, &now), (1, 1));
    assert_eq!(summarize_active_kernel_netlink_owner_retry_cooldowns(&cooldowns, &now), "neighbor=1,fdb=1");
    let (next, clear) = active_kernel_netlink_owner_retry_cooldown_window(&BTreeMap::new(), &now);
    assert!(next.is_zero() && clear.is_zero());
}

// TestKernelNetlinkOwnerRetryCooldownDurationBackoff.
#[test]
fn kernel_netlink_owner_retry_cooldown_duration_backs_off() {
    for (failures, want) in [
        (0, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN),
        (1, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN),
        (2, GoDuration::from_secs(12)),
        (3, GoDuration::from_secs(24)),
        (4, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN_MAX),
        (8, KERNEL_NETLINK_OWNER_RETRY_COOLDOWN_MAX),
    ] {
        assert_eq!(kernel_netlink_owner_retry_cooldown_duration(failures), want, "failures {failures}");
    }
    assert_eq!(next_kernel_netlink_owner_retry_failure_count(-3), 1);
    assert_eq!(next_kernel_netlink_owner_retry_failure_count(2), 3);
}

// TestEgressNATInterfaceInventoryTransientFallsBackToSnapshotInfos.
#[test]
fn egress_nat_interface_inventory_transient_falls_back_to_snapshot_infos() {
    let item = EgressNAT {
        parent_interface: "vmbr1".into(),
        child_interface: "tap100i0".into(),
        out_interface: "eno1".into(),
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    };
    let info = |name: &str, parent: &str, kind: &str| InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() };
    let mut raw = EgressNATInterfaceSnapshot { infos: vec![info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tuntap")], ..Default::default() };
    let stable = EgressNATInterfaceSnapshot {
        infos: vec![info("vmbr1", "", "bridge"), info("tap100i0", "vmbr1", "tuntap"), info("eno1", "", "device")],
        ..Default::default()
    };
    assert!(egress_nat_interface_inventory_is_transient(&item, &raw, &stable), "the missing outbound interface was not seen in Infos-only snapshots");
    raw.infos.push(info("eno1", "", "device"));
    assert!(!egress_nat_interface_inventory_is_transient(&item, &raw, &stable), "settled Infos-only snapshots");
}

// TestBuildTransientEgressNATRetentionsUsesMatchingRuntimeStateWhenInitialInventoryFails.
#[test]
fn build_transient_egress_nat_retentions_uses_matching_runtime_state_when_initial_inventory_fails() {
    let mut item = EgressNAT {
        id: 77,
        parent_interface: "vmbr1".into(),
        out_interface: "eno1".into(),
        out_source_ip: "203.0.113.70".into(),
        protocol: "tcp".into(),
        nat_type: "symmetric".into(),
        enabled: true,
        ..Default::default()
    };
    let nat_owner = owner(WORKER_KIND_EGRESS_NAT, item.id);
    let mut rule = build_egress_nat_synthetic_rule(&item, "tap100i0", 5701, "tcp");
    annotate_kernel_candidate_rule(&mut rule, &nat_owner);
    let rt = StubIncrementalKernelRuntime::default();
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule.id, KERNEL_ENGINE_TC.into());
        s.retained_egress_nats.insert(item.id, vec![rule.clone()]);
    }
    let raw = crate::network_inventory_stability::new_egress_nat_interface_snapshot(Vec::new(), Some(Arc::new(anyhow::anyhow!("netlink dump interrupted"))));
    let current = BTreeMap::from([(item.id, true)]);
    let plans = BTreeMap::from([(item.id, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() })]);
    let assignments = rt.snapshot_assignments();
    let (groups, owners) = build_transient_egress_nat_retentions(&[item.clone()], &raw, &Default::default(), &current, &plans, None, Some(&rt), &assignments);
    assert_eq!(owners.len(), 1);
    assert!(groups[&nat_owner].len() == 1 && groups[&nat_owner][0].rule.id == rule.id);
    item.out_source_ip = "203.0.113.71".into();
    let (groups, owners) = build_transient_egress_nat_retentions(&[item], &raw, &Default::default(), &current, &plans, None, Some(&rt), &assignments);
    assert!(groups.is_empty() && owners.is_empty(), "a changed configuration was retained across the failed inventory");
}

// procmgr_kernel_netlink_test.go TestCollectDynamicEgressNATOwnersForTriggerFollowsChildScopedLinks.
#[test]
fn collect_dynamic_egress_nat_owners_for_trigger_follows_child_scoped_links() {
    let snapshot = EgressNATInterfaceSnapshot::default();
    let nat = |id: i64, parent: &str, child: &str, enabled: bool| EgressNAT {
        id,
        parent_interface: parent.into(),
        child_interface: child.into(),
        enabled,
        ..Default::default()
    };
    let items = vec![nat(1, "vmbr1", "tap100i0", true), nat(2, "vmbr1", "tap101i0", true), nat(3, "vmbr1", "", true), nat(4, "vmbr2", "", true), nat(5, "vmbr1", "tap100i0", false)];
    let owners = |trigger: &KernelNetlinkRecoveryTrigger| collect_dynamic_egress_nat_owners_for_trigger(trigger, &items, &snapshot).into_iter().collect::<Vec<_>>();

    // tap100i0 rejoining vmbr1 retries the NAT bound to it and the NAT that
    // follows every child of vmbr1, but not the NAT bound to its sibling.
    let mut rejoined = new_kernel_netlink_recovery_trigger("link");
    rejoined.add_link_neighbor_interface("tap100i0");
    rejoined.add_link_fdb_interface("vmbr1");
    assert_eq!(owners(&rejoined), vec![1, 3]);
    // A child that reappears before it has a master names no parent; the
    // NAT bound to it is still retried.
    let mut created = new_kernel_netlink_recovery_trigger("link");
    created.add_interface_name("TAP100I0");
    assert_eq!(owners(&created), vec![1]);
    let mut unrelated = new_kernel_netlink_recovery_trigger("link");
    unrelated.add_link_neighbor_interface("eno2");
    unrelated.add_link_fdb_interface("vmbr9");
    assert!(owners(&unrelated).is_empty());
    assert!(collect_dynamic_egress_nat_owners_for_trigger(&new_kernel_netlink_recovery_trigger("neighbor"), &items, &snapshot).is_empty());
}

#[test]
fn detail_suffixes_match_go() {
    assert_eq!(kernel_incremental_retry_cooldown_detail_suffix(0, 0, 0), "");
    assert_eq!(kernel_incremental_retry_cooldown_detail_suffix(1, 2, 3), " cooldown_rule_owners=1 cooldown_range_owners=2 cooldown_egress_nat_owners=3");
    assert_eq!(kernel_incremental_retry_cooldown_summary_detail_suffix(" link=1 "), " cooldown_reasons=link=1");
    assert_eq!(kernel_incremental_retry_backoff_detail_suffix(0, 0, 0, "", 0, GoDuration(0)), "");
    assert_eq!(
        kernel_incremental_retry_backoff_detail_suffix(1, 0, 0, "neighbor=1", 2, GoDuration::from_secs(12)),
        " backoff_rule_owners=1 backoff_range_owners=0 backoff_egress_nat_owners=0 backoff_reasons=neighbor=1 backoff_max_failures=2 backoff_max_delay=12s"
    );
    assert_eq!(kernel_incremental_retry_deferred_egress_nat_detail_suffix(2), " deferred_egress_nat_owners=2 stable_recheck=pending");
    assert_eq!(kernel_incremental_retry_deferred_egress_nat_detail_suffix(0), "");
}

#[test]
fn owner_scope_and_source_summaries_match_go() {
    let owners = vec![owner(WORKER_KIND_RULE, 4), owner(WORKER_KIND_RULE, 1), owner(WORKER_KIND_RULE, 3), owner(WORKER_KIND_RULE, 2), owner(WORKER_KIND_EGRESS_NAT, 9), owner(WORKER_KIND_RANGE, 0)];
    assert_eq!(summarize_kernel_incremental_retry_owner_scope(&owners), "rule_ids=1,2,3,+1; egress_nat_ids=9");
    let counts = BTreeMap::from([("zeta".to_string(), 1), ("link".to_string(), 2), ("addr".to_string(), 1), ("alpha".to_string(), 3), ("unknown".to_string(), 0)]);
    assert_eq!(summarize_kernel_netlink_owner_retry_cooldown_source_counts(&counts), "addr=1,link=2,alpha=3,zeta=1");
}

#[test]
fn cooldown_sources_follow_the_trigger_and_reason() {
    let neighbor_plan = RuleDataplanePlan { fallback_reason: "requires a learned IPv4 neighbor entry".into(), ..Default::default() };
    let fdb_plan = RuleDataplanePlan { transient_fallback: KernelTransientFallbackMetadata { reason_class: "fdb_missing".into(), ..Default::default() }, ..Default::default() };
    let other_plan = RuleDataplanePlan::default();
    let source = |sources: &[&str], plan: &RuleDataplanePlan| {
        let mut trigger = KernelNetlinkRecoveryTrigger::default();
        for s in sources {
            trigger.add_source(s);
        }
        kernel_netlink_owner_retry_cooldown_source_for_plan(&trigger, plan)
    };
    assert_eq!(source(&["addr", "link"], &neighbor_plan), "addr");
    assert_eq!(source(&["link"], &neighbor_plan), "link");
    assert_eq!(source(&["neighbor"], &neighbor_plan), "neighbor");
    assert_eq!(source(&["fdb"], &fdb_plan), "fdb");
    assert_eq!(source(&["netlink"], &other_plan), "netlink");
    assert_eq!(source(&["netlink"], &fdb_plan), "fdb");
    assert_eq!(source(&["neighbor"], &other_plan), "mixed");
    assert_eq!(source(&[], &other_plan), "unknown");
    assert_eq!(source(&[], &neighbor_plan), "neighbor");
}

#[test]
fn sync_keeps_only_cooldowns_still_waiting_for_events() {
    let now = GoTime::now();
    let later = KernelNetlinkOwnerRetryCooldownState { until: now.add(GoDuration::from_secs(10)), source: "neighbor".into() };
    let expired = KernelNetlinkOwnerRetryCooldownState { until: now.add(GoDuration::from_secs(-10)), source: "neighbor".into() };
    let waiting = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_USERSPACE.into(), fallback_reason: "requires a learned IPv4 neighbor entry".into(), ..Default::default() };
    let source_ip = RuleDataplanePlan { preferred_engine: RULE_ENGINE_KERNEL.into(), fallback_reason: "outbound source IP is not assigned to the selected outbound interface".into(), ..Default::default() };
    let rule_plans = BTreeMap::from([(1, waiting.clone()), (2, RuleDataplanePlan::default()), (3, waiting.clone())]);
    let range_plans = BTreeMap::from([(1, source_ip)]);
    let egress_plans = BTreeMap::from([(7, waiting)]);
    let cooldowns = BTreeMap::from([
        (owner(WORKER_KIND_RULE, 1), later.clone()),
        (owner(WORKER_KIND_RULE, 2), later.clone()),
        (owner(WORKER_KIND_RULE, 3), expired),
        (owner(WORKER_KIND_RANGE, 1), later.clone()),
        (owner(WORKER_KIND_EGRESS_NAT, 7), later.clone()),
        (owner("other", 1), later),
    ]);
    let synced = sync_kernel_netlink_owner_retry_cooldowns(&cooldowns, &now, &rule_plans, &range_plans, &egress_plans);
    assert_eq!(synced.keys().cloned().collect::<Vec<_>>(), vec![owner(WORKER_KIND_EGRESS_NAT, 7), owner(WORKER_KIND_RANGE, 1), owner(WORKER_KIND_RULE, 1)]);
    let failures = BTreeMap::from([(owner(WORKER_KIND_RULE, 1), 2), (owner(WORKER_KIND_RULE, 2), 1), (owner(WORKER_KIND_RULE, 3), 0)]);
    assert_eq!(sync_kernel_netlink_owner_retry_failures(&failures, &rule_plans, &range_plans, &egress_plans), BTreeMap::from([(owner(WORKER_KIND_RULE, 1), 2)]));
    assert_eq!(clone_kernel_netlink_owner_retry_failures(&failures).len(), 2);
    assert_eq!(clone_active_kernel_netlink_owner_retry_cooldowns(&cooldowns, &now).len(), 5);
}

fn candidate(kind: &str, id: i64, rule: Rule) -> KernelCandidateRule {
    KernelCandidateRule { owner: owner(kind, id), rule }
}

#[test]
fn retained_candidates_must_match_the_desired_entries() {
    let entry = |id: i64, port: i64| Rule {
        id,
        in_interface: "eno1".into(),
        in_port: port,
        out_ip: "198.51.100.1".into(),
        protocol: "tcp".into(),
        kernel_log_kind: WORKER_KIND_RULE.into(),
        kernel_log_owner_id: 5,
        ..Default::default()
    };
    let rule_owner = owner(WORKER_KIND_RULE, 5);
    let desired = vec![candidate(WORKER_KIND_RULE, 5, entry(100, 81)), candidate(WORKER_KIND_RULE, 5, entry(101, 80))];
    assert!(retained_kernel_candidates_match_desired(&[entry(7, 80), entry(8, 81)], &desired, &rule_owner), "IDs are ignored, order too");
    assert!(!retained_kernel_candidates_match_desired(&[entry(7, 80), entry(8, 82)], &desired, &rule_owner));
    assert!(!retained_kernel_candidates_match_desired(&[entry(7, 80)], &desired, &rule_owner), "counts must match");
    assert!(!retained_kernel_candidates_match_desired(&[], &[], &rule_owner), "nothing retained is no match");
    let mut other_kind = entry(7, 80);
    other_kind.kernel_log_kind = WORKER_KIND_RANGE.into();
    assert!(!retained_kernel_candidates_match_desired(&[other_kind, entry(8, 81)], &desired, &rule_owner));

    let assignments = BTreeMap::from([(7, KERNEL_ENGINE_TC.to_string())]);
    let mut by_engine = BTreeMap::new();
    let mut seen = BTreeSet::new();
    append_retained_kernel_assignment(&mut by_engine, &assignments, &mut seen, &entry(7, 80)).unwrap();
    let err = append_retained_kernel_assignment(&mut by_engine, &assignments, &mut seen, &entry(7, 80)).unwrap_err();
    assert_eq!(format!("{err:#}"), "incremental kernel retry requires full redistribute: duplicate retained kernel rule id 7");
    let err = append_retained_kernel_assignment(&mut by_engine, &assignments, &mut seen, &entry(8, 80)).unwrap_err();
    assert_eq!(format!("{err:#}"), "incremental kernel retry requires full redistribute: retained kernel rule 8 lost its engine assignment");
    assert_eq!(total_retained_kernel_assignments(&by_engine), 1);
}

#[test]
fn build_retained_kernel_assignments_requires_every_active_owner() {
    let rt = StubIncrementalKernelRuntime::default();
    let rule = Rule { id: 5, in_interface: "eno1".into(), in_port: 80, protocol: "tcp".into(), kernel_log_kind: WORKER_KIND_RULE.into(), kernel_log_owner_id: 5, ..Default::default() };
    rt.s.lock().retained_rules.insert(5, vec![rule.clone()]);
    let current = BTreeMap::from([(5, true)]);
    let kernel_plan = BTreeMap::from([(5, RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() })]);
    let desired = BTreeMap::from([(owner(WORKER_KIND_RULE, 5), vec![candidate(WORKER_KIND_RULE, 5, rule.clone())])]);
    let assignments = BTreeMap::from([(5, KERNEL_ENGINE_TC.to_string())]);
    let none = BTreeMap::new();
    let build = |rules: &[Rule], plans: &BTreeMap<i64, RuleDataplanePlan>, desired: &BTreeMap<Owner, Vec<KernelCandidateRule>>| {
        build_retained_kernel_assignments(rules, &[], &[], &current, &none, &none, plans, &none_plans(), &none_plans(), desired, &rt, &assignments)
    };
    let (by_engine, candidates, summary) = build(&[rule.clone()], &kernel_plan, &desired).unwrap();
    assert_eq!(by_engine[KERNEL_ENGINE_TC].len(), 1);
    assert_eq!(candidates.len(), 1);
    assert_eq!(summary, KernelRetainedAssignmentSummary { rule_owners: 1, range_owners: 0, egress_nat_owners: 0 });
    let err = build(&[], &kernel_plan, &desired).unwrap_err();
    assert_eq!(format!("{err:#}"), "incremental kernel retry requires full redistribute: active rule owner 5 is no longer present");
    let err = build(&[rule.clone()], &none_plans(), &desired).unwrap_err();
    assert_eq!(format!("{err:#}"), "incremental kernel retry requires full redistribute: active rule owner 5 changed target engine");
    let err = build(&[rule], &kernel_plan, &BTreeMap::new()).unwrap_err();
    assert_eq!(format!("{err:#}"), "incremental kernel retry requires full redistribute: active rule owner 5 cannot be retained in place");
}

fn none_plans() -> BTreeMap<i64, RuleDataplanePlan> {
    BTreeMap::new()
}

#[test]
fn owner_filters_and_counts_match_go() {
    let kernel = RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() };
    let rule_plans = BTreeMap::from([(1, kernel.clone()), (2, RuleDataplanePlan::default())]);
    let egress_plans = BTreeMap::from([(9, kernel)]);
    let candidates = vec![
        candidate(WORKER_KIND_RULE, 1, Rule { id: 11, in_interface: "eno1".into(), ..Default::default() }),
        candidate(WORKER_KIND_RULE, 1, Rule { id: 12, out_interface: "vmbr1".into(), ..Default::default() }),
        candidate(WORKER_KIND_RULE, 2, Rule { id: 13, ..Default::default() }),
        candidate(WORKER_KIND_EGRESS_NAT, 9, Rule { id: 14, out_interface: "eno9".into(), ..Default::default() }),
    ];
    let owners: BTreeSet<Owner> = [owner(WORKER_KIND_RULE, 1), owner(WORKER_KIND_RULE, 2), owner(WORKER_KIND_EGRESS_NAT, 9)].into();
    let filtered = filter_kernel_candidates_by_owners(&candidates, &owners, &rule_plans, &none_plans(), &egress_plans);
    assert_eq!(filtered.iter().map(|c| c.rule.id).collect::<Vec<_>>(), vec![11, 12, 14], "owners whose plan is not the kernel are left out");
    assert_eq!(count_kernel_candidate_owners_by_kind(&filtered), (1, 0, 1));
    assert_eq!(group_kernel_candidates_by_owner(&candidates)[&owner(WORKER_KIND_RULE, 1)].len(), 2);

    let current_rules = BTreeMap::from([(1, true), (2, false)]);
    let current_egress = BTreeMap::from([(9, true)]);
    let excluded: BTreeSet<Owner> = [owner(WORKER_KIND_EGRESS_NAT, 9)].into();
    assert_eq!(filter_current_kernel_owner_ids_excluding(&current_egress, &excluded, WORKER_KIND_EGRESS_NAT), BTreeMap::new());
    assert_eq!(filter_current_kernel_owner_ids_excluding(&current_rules, &excluded, WORKER_KIND_RULE), BTreeMap::from([(1, true)]));
    assert!(has_active_kernel_owners_matching_retry_owners(&owners, &current_rules, &BTreeMap::new(), &BTreeMap::new()));
    assert!(!has_active_kernel_owners_matching_retry_owners(&[owner(WORKER_KIND_RULE, 2)].into(), &current_rules, &BTreeMap::new(), &BTreeMap::new()));
    assert_eq!(kernel_candidate_owner_set_excluding(&owners, &excluded).len(), 2);
    assert_eq!(filter_kernel_candidates_excluding_owners(&candidates, &excluded).len(), 3);

    let mut link = new_kernel_netlink_recovery_trigger("link");
    link.add_interface_name("vmbr1");
    let matched = filter_link_triggered_active_kernel_candidates(&link, &candidates, &current_rules, &BTreeMap::new(), &current_egress);
    assert_eq!(matched.iter().map(|c| c.rule.id).collect::<Vec<_>>(), vec![12]);
    let any_link = new_kernel_netlink_recovery_trigger("link");
    assert_eq!(filter_link_triggered_active_kernel_candidates(&any_link, &candidates, &current_rules, &BTreeMap::new(), &current_egress).len(), 3);
    assert!(filter_link_triggered_active_kernel_candidates(&new_kernel_netlink_recovery_trigger("neighbor"), &candidates, &current_rules, &BTreeMap::new(), &current_egress).is_empty());
}

#[test]
fn unmatched_fallbacks_and_retained_plans_are_preserved() {
    let fallback = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_USERSPACE.into(), fallback_reason: "x".into(), ..Default::default() };
    let kernel = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() };
    let prev = BTreeMap::from([(1, fallback.clone()), (2, fallback.clone())]);
    let mut rules = BTreeMap::from([(1, kernel.clone()), (2, RuleDataplanePlan::default())]);
    let mut ranges = BTreeMap::new();
    preserve_unmatched_netlink_fallback_plans(&prev, &BTreeMap::new(), &mut rules, &mut ranges);
    assert_eq!(rules[&1], fallback, "an unmatched owner keeps its fallback");
    assert_eq!(rules[&2], RuleDataplanePlan::default());
    let mut next = BTreeMap::new();
    restore_retained_egress_nat_plans(&mut next, &BTreeMap::from([(9, kernel.clone())]), &[owner(WORKER_KIND_EGRESS_NAT, 9), owner(WORKER_KIND_RULE, 1)].into());
    assert_eq!(next, BTreeMap::from([(9, kernel)]));
    let items = vec![EgressNAT { id: 9, ..Default::default() }, EgressNAT { id: 10, ..Default::default() }];
    assert_eq!(filter_egress_nat_items_excluding_owners(&items, &[owner(WORKER_KIND_EGRESS_NAT, 9)].into()).len(), 1);
}

#[test]
fn stats_are_retained_for_owners_that_stay() {
    let prev = BTreeMap::from([(1, RuleStatsReport { rule_id: 99, ..Default::default() })]);
    let active = BTreeMap::from([(1, true), (2, false)]);
    let kept = retain_kernel_rule_stats_reports(&prev, &active);
    assert_eq!((kept[&1].rule_id, kept[&2].rule_id), (1, 2));
    assert_eq!(retain_kernel_range_stats_reports(&BTreeMap::new(), &active)[&2].range_id, 2);
    assert_eq!(retain_kernel_egress_nat_stats_reports(&BTreeMap::new(), &active)[&1].egress_natid, 1);

    let counts = KernelRuleStats { total_conns: 3, ..Default::default() };
    let snapshot = KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(10, counts), (11, counts), (12, counts)]) };
    let previous = BTreeMap::from([(10, owner(WORKER_KIND_RULE, 1)), (11, owner(WORKER_KIND_RULE, 2)), (12, owner(WORKER_KIND_RULE, 3))]);
    let next = BTreeMap::from([(10, owner(WORKER_KIND_RULE, 1)), (11, owner(WORKER_KIND_RULE, 9))]);
    let retained = retain_kernel_stats_snapshot(&snapshot, &previous, &next);
    assert_eq!(retained.by_rule_id.keys().copied().collect::<Vec<_>>(), vec![10]);
    assert!(retain_kernel_stats_snapshot(&snapshot, &BTreeMap::new(), &next).by_rule_id.is_empty());
}

#[test]
fn userspace_assignments_are_indexed_by_worker() {
    use crate::procmgr::WorkerInfo;
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(2, WorkerInfo { rules: vec![Rule { id: 7, ..Default::default() }], ..Default::default() });
        st.workers.range_workers.insert(0, WorkerInfo { ranges: vec![PortRange { id: 3, ..Default::default() }], ..Default::default() });
    }
    let (rules, ranges) = pm.snapshot_userspace_assignments();
    assert_eq!(rules.len(), 3);
    assert!(rules[0].is_empty() && rules[1].is_empty() && rules[2][0].id == 7);
    assert_eq!((ranges.len(), ranges[0][0].id), (1, 3));
    let (rules, ranges) = ProcessManager::bare().snapshot_userspace_assignments();
    assert!(rules.is_empty() && ranges.is_empty());
}

#[test]
fn reconcile_uses_the_retaining_interface_when_owners_are_retained() {
    let rt = StubIncrementalKernelRuntime::default();
    let retry = vec![candidate(WORKER_KIND_RULE, 2, Rule { id: 20, ..Default::default() })];
    let results = reconcile_incremental_kernel_retry(&rt, &BTreeMap::new(), &retry, None).unwrap();
    assert!(results[&20].running);
    assert!(rt.s.lock().incremental_calls.is_empty(), "nothing retained: a plain reconcile");
    let retained = BTreeMap::from([(KERNEL_ENGINE_TC.to_string(), vec![Rule { id: 10, ..Default::default() }])]);
    reconcile_incremental_kernel_retry(&rt, &retained, &retry, None).unwrap();
    let s = rt.s.lock();
    assert_eq!(s.incremental_calls.len(), 1);
    assert_eq!(s.assignments, BTreeMap::from([(10, KERNEL_ENGINE_TC.to_string()), (20, KERNEL_ENGINE_TC.to_string())]));
}

// ---- procmgr.go's redistributeWorkers with a transient egress NAT ----

/// Go `newTransientEgressNATRedistributeFixture`: an egress NAT whose child
/// tap is active in the kernel, while the interface inventory misses it.
/// Holds the egress NAT inventory hook until dropped.
struct TransientEgressNATFixture {
    db: crate::db::test_support::TestDb,
    item: EgressNAT,
    active_rule: Rule,
    rt: Arc<StubIncrementalKernelRuntime>,
    pm: ProcessManager,
    _hook: crate::gosync::MutexGuard<'static, ()>,
}

impl Drop for TransientEgressNATFixture {
    fn drop(&mut self) {
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(None);
    }
}

fn iface(name: &str, parent: &str, kind: &str) -> InterfaceInfo {
    InterfaceInfo { name: name.into(), parent: parent.into(), kind: kind.into(), ..Default::default() }
}

fn set_inventory(infos: Vec<InterfaceInfo>) {
    crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || Ok(infos.clone()))));
}

fn transient_egress_nat_redistribute_fixture(kernel_rules_map_limit: i64) -> TransientEgressNATFixture {
    let hook = crate::egress_nat::egress_nat_test_hook_guard();
    let db = crate::db::test_support::open_test_db();
    let mut item = EgressNAT {
        parent_interface: "vmbr1".into(),
        out_interface: "eno1".into(),
        out_source_ip: "203.0.113.40".into(),
        protocol: "tcp".into(),
        nat_type: "symmetric".into(),
        enabled: true,
        ..Default::default()
    };
    item.id = crate::db::db_add_egress_nat(&*db, &item).unwrap();
    let nat_owner = owner(WORKER_KIND_EGRESS_NAT, item.id);
    let mut active_rule = build_egress_nat_synthetic_rule(&item, "tap100i0", u32::MAX as i64, "tcp");
    annotate_kernel_candidate_rule(&mut active_rule, &nat_owner);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(active_rule.id, KERNEL_ENGINE_TC.into());
        s.retained_egress_nats.insert(item.id, vec![active_rule.clone()]);
    }
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_KERNEL.into(), max_workers: 1, kernel_rules_map_limit, ..Default::default() })),
        kernel_runtime: Some(rt.clone()),
        ..ProcessManager::bare()
    };
    {
        let mut st = pm.state.lock();
        st.plans.egress_nat_plans.insert(
            item.id,
            RuleDataplanePlan { preferred_engine: RULE_ENGINE_KERNEL.into(), kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() },
        );
        st.kernel.kernel_egress_nats.insert(item.id, true);
        st.kernel.kernel_egress_nat_engines.insert(item.id, KERNEL_ENGINE_TC.into());
        st.kernel.kernel_flow_owners.insert(active_rule.id as u32, nat_owner);
    }
    pm.stabilize_network_interface_snapshot_at(
        crate::egress_nat::new_egress_nat_interface_snapshot(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap"), iface("eno1", "", "device")], None),
        GoTime::now().add(-GoDuration::SECOND),
    );
    set_inventory(vec![iface("vmbr1", "", "bridge"), iface("eno1", "", "device")]);
    TransientEgressNATFixture { db, item, active_rule, rt, pm, _hook: hook }
}

// TestRedistributeWorkersRetainsMissingEgressNATOnlyWhileConfigurationMatches.
#[test]
fn redistribute_retains_missing_egress_nat_only_while_configuration_matches() {
    type Mutate = fn(&crate::db::test_support::TestDb, &mut EgressNAT);
    let cases: [(&str, Mutate); 3] = [
        ("parameter change", |db, item| {
            item.out_source_ip = "203.0.113.41".into();
            crate::db::db_update_egress_nat(&**db, item).unwrap();
        }),
        ("disable", |db, item| {
            item.enabled = false;
            crate::db::db_update_egress_nat(&**db, item).unwrap();
        }),
        ("delete", |db, item| crate::db::db_delete_egress_nat(&**db, item.id).unwrap()),
    ];
    for (name, mutate) in cases {
        let mut f = transient_egress_nat_redistribute_fixture(0);
        f.pm.redistribute_workers();
        assert!(f.pm.state.lock().kernel.kernel_egress_nats.get(&f.item.id).copied().unwrap_or(false), "{name}: the owner was not retained");
        {
            let s = f.rt.s.lock();
            assert_eq!(s.incremental_calls.len(), 1, "{name}: retaining reconcile calls");
            let retained = &s.incremental_calls[0].retained_by_engine[KERNEL_ENGINE_TC];
            assert!(retained.len() == 1 && retained[0].id == f.active_rule.id, "{name}: retained {retained:?}");
        }
        let mut item = f.item.clone();
        mutate(&f.db, &mut item);
        f.item = item;
        f.pm.redistribute_workers();
        assert!(!f.pm.state.lock().kernel.kernel_egress_nats.get(&f.item.id).copied().unwrap_or(false), "{name}: the old owner stayed");
        assert!(!f.rt.s.lock().assignments.contains_key(&f.active_rule.id), "{name}: the old rule stayed in the kernel");
    }
}

// TestRedistributeWorkersReservesFixedCapacityForTransientEgressNAT.
#[test]
fn redistribute_reserves_fixed_capacity_for_transient_egress_nat() {
    let f = transient_egress_nat_redistribute_fixture(2);
    let add = |parent: &str, child: &str, source: &str| {
        let mut item = EgressNAT {
            parent_interface: parent.into(),
            child_interface: child.into(),
            out_interface: "eno1".into(),
            out_source_ip: source.into(),
            protocol: "tcp".into(),
            nat_type: "symmetric".into(),
            enabled: true,
            ..Default::default()
        };
        item.id = crate::db::db_add_egress_nat(&*f.db, &item).unwrap();
        item
    };
    let second = add("vmbr2", "tap200i0", "203.0.113.60");
    let third = add("vmbr3", "tap300i0", "203.0.113.61");
    set_inventory(vec![
        iface("vmbr1", "", "bridge"),
        iface("vmbr2", "", "bridge"),
        iface("tap200i0", "vmbr2", "tuntap"),
        iface("vmbr3", "", "bridge"),
        iface("tap300i0", "vmbr3", "tuntap"),
        iface("eno1", "", "device"),
    ]);
    f.pm.redistribute_workers();
    let st = f.pm.state.lock();
    let kernel = |id: i64| st.kernel.kernel_egress_nats.get(&id).copied().unwrap_or(false);
    assert!(kernel(f.item.id) && kernel(second.id) && !kernel(third.id), "{:?}", st.kernel.kernel_egress_nats);
    let s = f.rt.s.lock();
    assert!(s.assignments.len() == 2 && s.assignments.contains_key(&f.active_rule.id), "{:?}", s.assignments);
    let new_rules = &s.incremental_calls[0].new_rules;
    assert!(new_rules.len() == 1 && kernel_rule_log_owner_id(&new_rules[0]) == second.id && new_rules[0].id != f.active_rule.id, "{new_rules:?}");
    let plan = &st.plans.egress_nat_plans[&third.id];
    assert!(plan.effective_engine == RULE_ENGINE_USERSPACE && plan.fallback_reason.contains("capacity"), "{plan:?}");
}

// TestAddrRetryRetainsActiveEgressNATWhenInterfaceInventoryFails.
#[test]
fn addr_retry_retains_active_egress_nat_when_interface_inventory_fails() {
    let f = transient_egress_nat_redistribute_fixture(0);
    crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(|| Err(anyhow::anyhow!("netlink inventory: no such device")))));
    {
        let mut st = f.pm.state.lock();
        let plan = st.plans.egress_nat_plans.get_mut(&f.item.id).unwrap();
        plan.addr_refresh = crate::dataplane::KernelAddressRefreshMetadata { out_interface: "eno1".into(), family: crate::ip_family::IP_FAMILY_IPV4.into() };
    }
    // Deleted links can no longer be resolved by index: the unscoped
    // address event must not turn one failed inventory read into a
    // withdrawal.
    let mut trigger = new_kernel_netlink_recovery_trigger("addr");
    trigger.add_addr_family(crate::ip_family::IP_FAMILY_IPV4);
    let result = f.pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled && result.deferred_egress_nats == 1 && result.recovered_egress_nats == 0, "{result:?}");
    {
        let st = f.pm.state.lock();
        assert!(st.kernel.kernel_egress_nats.get(&f.item.id).copied().unwrap_or(false));
        assert!(!st.inventory.network_inventory_stable_recheck_at.is_zero(), "the failed inventory did not schedule a recheck");
    }
    assert_eq!(f.rt.s.lock().assignments.get(&f.active_rule.id).map(String::as_str), Some(KERNEL_ENGINE_TC));
    assert!(f.rt.s.lock().incremental_calls.is_empty(), "no mutation during the failed inventory read");
    let stable = crate::network_inventory_stability::interface_info_map_to_sorted_slice(&f.pm.state.lock().inventory.stable_interface_infos);
    set_inventory(stable);
    let due = f.pm.state.lock().inventory.network_inventory_stable_recheck_at.add(GoDuration::from_nanos(1));
    assert!(f.pm.take_network_inventory_stable_recheck(due), "the inventory recheck did not become due");
    f.pm.redistribute_workers();
    let st = f.pm.state.lock();
    assert!(st.kernel.kernel_egress_nats.get(&f.item.id).copied().unwrap_or(false));
    assert_eq!(st.kernel.kernel_egress_nat_engines.get(&f.item.id).map(String::as_str), Some(KERNEL_ENGINE_TC));
    assert_eq!(f.rt.s.lock().assignments.len(), 1, "the active NAT was lost after the inventory recovered");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRespectsPressureHold.
#[test]
fn retry_respects_pressure_hold() {
    let (_db, rule1, rule2, rt, pm) = two_rule_fixture(tcp_rule("192.0.2.20", 11001, "198.51.100.20", 21001), tcp_rule("192.0.2.21", 11002, "198.51.100.21", 21002));
    rt.s.lock().pressure = KernelRuntimePressureSnapshot {
        engine: KERNEL_ENGINE_TC.into(),
        level: crate::kernel_runtime_pressure::KernelRuntimePressureLevel::Hold,
        active: true,
        reason: "kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark, keeping existing kernel owners and routing new owners to userspace until usage drops below 85%".into(),
        assigned_entries: 1,
        ..Default::default()
    };
    pm.state.lock().plans.rule_plans.insert(
        rule2.id,
        RuleDataplanePlan {
            kernel_eligible: true,
            effective_engine: RULE_ENGINE_USERSPACE.into(),
            fallback_reason: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.21 on "eno2"; tc: skipped"#.into(),
            ..Default::default()
        },
    );
    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute under hold pressure: {result:?}");
    assert!(result.attempted);
    assert_eq!((result.recovered_rule_owners, result.recovered_range_owners), (0, 0));
    assert_eq!((result.retained_rule_owners, result.retained_range_owners), (1, 0));
    assert!(rt.s.lock().incremental_calls.is_empty(), "the pressure policy blocks new owners");
    let st = pm.state.lock();
    assert!(st.kernel.kernel_rules.get(&rule1.id).copied().unwrap_or(false));
    assert!(!st.kernel.kernel_rules.get(&rule2.id).copied().unwrap_or(false));
    assert_eq!(st.plans.rule_plans[&rule2.id].effective_engine, RULE_ENGINE_USERSPACE);
    assert!(result.detail.contains("no recoverable owners"), "{}", result.detail);
}
