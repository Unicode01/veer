//! Port of procmgr_kernel_retry_partial_test.go (and
//! TestCollectDynamicEgressNATOwnersForTriggerFollowsChildScopedLinks of
//! procmgr_kernel_netlink_test.go).
//!
//! Every Go test that runs a whole incremental retry uses the stub runtime
//! below (shared with procmgr_managed_network_reload's tests, as Go shares
//! it within the package); the ones that waited for procmgr.go (3d-1) are
//! in the last section.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::dataplane::{KernelAddressRefreshMetadata, KernelTransientFallbackMetadata, RULE_ENGINE_FALLBACK};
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
pub(crate) struct IncrementalKernelRetryCall {
    pub(crate) retained_by_engine: BTreeMap<String, Vec<Rule>>,
    pub(crate) new_rules: Vec<Rule>,
}

/// The error the stub returns: a type of its own, so a test can check
/// that it comes back unwrapped (Go's `errors.Is` on the stub's error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StubRuntimeError(pub(crate) String);

impl std::fmt::Display for StubRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StubRuntimeError {}

/// Go `stubIncrementalKernelRuntime` (its fields behind one lock).
#[derive(Default)]
pub(crate) struct StubState {
    pub(crate) assignments: BTreeMap<i64, String>,
    pub(crate) supported_rules: Option<BTreeMap<i64, bool>>,
    pub(crate) retained_rules: BTreeMap<i64, Vec<Rule>>,
    pub(crate) retained_egress_nats: BTreeMap<i64, Vec<Rule>>,
    pub(crate) incremental_calls: Vec<IncrementalKernelRetryCall>,
    pub(crate) incremental_results: BTreeMap<i64, KernelRuleApplyResult>,
    pub(crate) incremental_err: Option<String>,
    pub(crate) pressure: KernelRuntimePressureSnapshot,
    pub(crate) snapshot: KernelRuleStatsSnapshot,
    pub(crate) snapshot_err: Option<String>,
    pub(crate) snapshot_calls: i64,
}

#[derive(Default)]
pub(crate) struct StubIncrementalKernelRuntime {
    pub(crate) s: Mutex<StubState>,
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
            return Err(anyhow::Error::new(StubRuntimeError(err.clone())));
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
                effective_engine: RULE_ENGINE_FALLBACK.into(),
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
            effective_engine: RULE_ENGINE_FALLBACK.into(),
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
    let waiting = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: "requires a learned IPv4 neighbor entry".into(), ..Default::default() };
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
fn untried_fallbacks_and_retained_plans_are_preserved() {
    let fallback = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: "x".into(), ..Default::default() };
    let kernel = RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() };
    let prev = BTreeMap::from([(1, fallback.clone()), (2, fallback.clone()), (3, fallback.clone()), (4, kernel.clone()), (5, fallback.clone())]);
    let mut rules = BTreeMap::from([(1, kernel.clone()), (2, RuleDataplanePlan::default()), (3, kernel.clone()), (4, kernel.clone())]);
    keep_untried_fallback_plans(WORKER_KIND_RULE, &prev, &[owner(WORKER_KIND_RULE, 3), owner(WORKER_KIND_RANGE, 1)].into(), &mut rules);
    assert_eq!(rules[&1], fallback, "an owner that is not tried keeps its fallback");
    assert_eq!(rules[&2], RuleDataplanePlan::default(), "a new reason replaces the old one");
    assert_eq!((&rules[&3], &rules[&4]), (&kernel, &kernel));
    assert_eq!(rules.len(), 4, "a rule that is gone does not come back");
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

// Not in Go. A partial reconcile does not touch the egress targets: their
// counters stay, or the next sample would show all their bytes as new.
#[test]
fn stats_of_egress_targets_survive_a_partial_reconcile() {
    let rule_id = crate::dataplane_policy::egress_target_rule_id(64001);
    let id = i64::from(rule_id);
    let prev = BTreeMap::from([(7, EgressNATStatsReport::default()), (id, EgressNATStatsReport { egress_natid: id, bytes_in: 5, ..Default::default() })]);
    let kept = retain_kernel_egress_nat_stats_reports(&prev, &BTreeMap::from([(9, true)]));
    assert_eq!(kept.keys().copied().collect::<Vec<_>>(), vec![9, id]);
    assert_eq!(kept[&id].bytes_in, 5);

    let counts = KernelRuleStats { total_conns: 3, ..Default::default() };
    let snapshot = KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(10, counts), (rule_id, counts)]) };
    let retained = retain_kernel_stats_snapshot(&snapshot, &BTreeMap::new(), &BTreeMap::new());
    assert_eq!(retained.by_rule_id.keys().copied().collect::<Vec<_>>(), vec![rule_id]);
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
    assert!(plan.effective_engine == RULE_ENGINE_FALLBACK && plan.fallback_reason.contains("capacity"), "{plan:?}");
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
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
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
            effective_engine: RULE_ENGINE_FALLBACK.into(),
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
    assert_eq!(st.plans.rule_plans[&rule2.id].effective_engine, RULE_ENGINE_FALLBACK);
    assert!(result.detail.contains("no recoverable owners"), "{}", result.detail);
}

// ---- the incremental retries that needed procmgr.go (3d-1b) ----

/// Go's `&ProcessManager{db, cfg: {DefaultEngine: kernel, MaxWorkers}, kernelRuntime}`.
fn kernel_pm(db: &crate::db::test_support::TestDb, rt: &Arc<StubIncrementalKernelRuntime>, max_workers: i64) -> ProcessManager {
    ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_KERNEL.into(), max_workers, ..Default::default() })),
        kernel_runtime: Some(rt.clone()),
        ..ProcessManager::bare()
    }
}

fn rule_between(in_interface: &str, in_ip: &str, in_port: i64, out_interface: &str, out_ip: &str, out_port: i64) -> Rule {
    Rule {
        in_interface: in_interface.into(),
        in_ip: in_ip.into(),
        in_port,
        out_interface: out_interface.into(),
        out_ip: out_ip.into(),
        out_port,
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    }
}

/// `dbAddRule`; a rule that is active in the kernel also gets its kernel
/// log owner (Go's `rule.kernelLogKind`/`kernelLogOwnerID`).
fn add_rule(db: &crate::db::test_support::TestDb, mut rule: Rule, active: bool) -> Rule {
    rule.id = crate::db::db_add_rule(&**db, &rule).unwrap();
    if active {
        rule.kernel_log_kind = WORKER_KIND_RULE.into();
        rule.kernel_log_owner_id = rule.id;
    }
    rule
}

fn add_egress_nat(db: &crate::db::test_support::TestDb, item: &EgressNAT) -> i64 {
    crate::db::db_add_egress_nat(&**db, item).unwrap()
}

/// A rule active on tc: kernelRules, kernelRuleEngines, kernelFlowOwners
/// and its kernel plan.
fn mark_rule_active(st: &mut crate::procmgr::PmState, rule: &Rule) {
    st.kernel.kernel_rules.insert(rule.id, true);
    st.kernel.kernel_rule_engines.insert(rule.id, KERNEL_ENGINE_TC.into());
    st.kernel.kernel_flow_owners.insert(rule.id as u32, owner(WORKER_KIND_RULE, rule.id));
    st.plans.rule_plans.insert(rule.id, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
}

/// An egress NAT active on tc with these kernel rule IDs.
fn mark_egress_nat_active(st: &mut crate::procmgr::PmState, nat_id: i64, rule_ids: &[i64]) {
    st.kernel.kernel_egress_nats.insert(nat_id, true);
    st.kernel.kernel_egress_nat_engines.insert(nat_id, KERNEL_ENGINE_TC.into());
    for id in rule_ids {
        st.kernel.kernel_flow_owners.insert(*id as u32, owner(WORKER_KIND_EGRESS_NAT, nat_id));
    }
}

fn kernel_egress_nat_plan() -> RuleDataplanePlan {
    RuleDataplanePlan { preferred_engine: RULE_ENGINE_KERNEL.into(), kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() }
}

/// A rule waiting in userspace for a neighbour of `backend_ip` on
/// `out_interface`; `metadata` adds Go's `TransientFallback`.
fn neighbor_fallback_plan(backend_ip: &str, out_interface: &str, metadata: bool) -> RuleDataplanePlan {
    RuleDataplanePlan {
        kernel_eligible: true,
        effective_engine: RULE_ENGINE_FALLBACK.into(),
        fallback_reason: format!(r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for {backend_ip} on "{out_interface}"; tc: skipped"#),
        transient_fallback: if metadata {
            KernelTransientFallbackMetadata {
                reason_class: "neighbor_missing".into(),
                out_interface: out_interface.into(),
                backend_ip: backend_ip.into(),
                ..Default::default()
            }
        } else {
            KernelTransientFallbackMetadata::default()
        },
        ..Default::default()
    }
}

/// A rule waiting in userspace for an FDB entry of `backend_mac` on
/// `out_interface`.
fn fdb_fallback_plan(out_interface: &str, backend_ip: &str, backend_mac: &str) -> RuleDataplanePlan {
    RuleDataplanePlan {
        kernel_eligible: true,
        effective_engine: RULE_ENGINE_FALLBACK.into(),
        fallback_reason: format!(r#"xdp: skip; tc: resolve outbound path on "{out_interface}": no forwarding database entry matched the backend MAC"#),
        transient_fallback: KernelTransientFallbackMetadata {
            reason_class: "fdb_missing".into(),
            out_interface: out_interface.into(),
            backend_ip: backend_ip.into(),
            backend_mac: backend_mac.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The literal synthetic egress NAT rule of the Go tests.
fn old_egress_rule(id: i64, in_interface: &str, out_source_ip: &str, protocol: &str, nat_id: i64) -> Rule {
    Rule {
        id,
        in_interface: in_interface.into(),
        in_ip: "0.0.0.0".into(),
        in_port: 0,
        out_interface: "eno1".into(),
        out_ip: "0.0.0.0".into(),
        out_source_ip: out_source_ip.into(),
        out_port: 0,
        protocol: protocol.into(),
        enabled: true,
        kernel_mode: crate::egress_nat::KERNEL_MODE_EGRESS_NAT.into(),
        kernel_nat_type: crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC.into(),
        kernel_log_kind: WORKER_KIND_EGRESS_NAT.into(),
        kernel_log_owner_id: nat_id,
        ..Default::default()
    }
}

/// Go's swap of `loadInterfaceInfosForEgressNATTests` with its deferred
/// restore; holds the hook lock until dropped.
struct InventoryHook {
    _guard: crate::gosync::MutexGuard<'static, ()>,
}

impl InventoryHook {
    fn set(infos: Vec<InterfaceInfo>) -> InventoryHook {
        let guard = crate::egress_nat::egress_nat_test_hook_guard();
        set_inventory(infos);
        InventoryHook { _guard: guard }
    }

    /// The hook reads the inventory the test changes later.
    fn shared(infos: Arc<Mutex<Vec<InterfaceInfo>>>) -> InventoryHook {
        let guard = crate::egress_nat::egress_nat_test_hook_guard();
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(Some(Arc::new(move || Ok(infos.lock().clone()))));
        InventoryHook { _guard: guard }
    }
}

impl Drop for InventoryHook {
    fn drop(&mut self) {
        crate::egress_nat::set_load_interface_infos_for_egress_nat_tests(None);
    }
}

/// Go's read of a `map[int64]bool` (false when missing).
fn flag(map: &BTreeMap<i64, bool>, id: i64) -> bool {
    map.get(&id).copied().unwrap_or(false)
}

fn plan_of(plans: &BTreeMap<i64, RuleDataplanePlan>, id: i64) -> RuleDataplanePlan {
    plans.get(&id).cloned().unwrap_or_default()
}

fn engine_of(map: &BTreeMap<i64, String>, id: i64) -> String {
    map.get(&id).cloned().unwrap_or_default()
}

fn retained_tc(call: &IncrementalKernelRetryCall) -> Vec<Rule> {
    call.retained_by_engine.get(KERNEL_ENGINE_TC).cloned().unwrap_or_default()
}

fn neighbor_trigger(interface: &str, backend_ip: &str) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("neighbor");
    trigger.add_interface_name(interface);
    trigger.add_backend_ip(backend_ip);
    trigger
}

fn addr_trigger(interface: &str) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("addr");
    trigger.add_interface_name(interface);
    trigger.add_addr_family(crate::ip_family::IP_FAMILY_IPV4);
    trigger
}

fn ipv4_addr_refresh(out_interface: &str) -> KernelAddressRefreshMetadata {
    KernelAddressRefreshMetadata { out_interface: out_interface.into(), family: crate::ip_family::IP_FAMILY_IPV4.into() }
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersAllowsRuleRecoveryWhileEgressNATActive.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_allows_rule_recovery_while_egress_nat_active() {
    let _hook = InventoryHook::set(vec![iface("vmbr0", "", "bridge"), iface("tap100i0", "vmbr0", "tuntap"), iface("eno1", "", "device")]);
    let db = crate::db::test_support::open_test_db();
    let rule1 = add_rule(&db, rule_between("eno1", "192.0.2.30", 11001, "vmbr0", "198.51.100.30", 21001), true);
    let rule2 = add_rule(&db, rule_between("eno1", "192.0.2.31", 11002, "vmbr0", "198.51.100.31", 21002), false);
    let nat_id = add_egress_nat(
        &db,
        &EgressNAT { parent_interface: "vmbr0".into(), out_interface: "eno1".into(), out_source_ip: "203.0.113.10".into(), protocol: "tcp".into(), enabled: true, ..Default::default() },
    );
    let retained_egress_rule = old_egress_rule(5001, "tap100i0", "203.0.113.10", "tcp", nat_id);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = BTreeMap::from([(rule1.id, KERNEL_ENGINE_TC.into()), (retained_egress_rule.id, KERNEL_ENGINE_TC.into())]);
        s.retained_rules.insert(rule1.id, vec![rule1.clone()]);
        s.retained_egress_nats.insert(nat_id, vec![retained_egress_rule.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule1);
        mark_egress_nat_active(&mut st, nat_id, &[retained_egress_rule.id]);
        st.plans.rule_plans.insert(rule2.id, neighbor_fallback_plan("198.51.100.31", "vmbr0", false));
        st.plans.egress_nat_plans.insert(nat_id, kernel_egress_nat_plan());
    }

    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute with an active egress nat: {result:?}");
    assert!(result.attempted);
    assert_eq!((result.recovered_rule_owners, result.recovered_range_owners), (1, 0));
    {
        let st = pm.state.lock();
        assert!(flag(&st.kernel.kernel_rules, rule1.id) && flag(&st.kernel.kernel_rules, rule2.id), "{:?}", st.kernel.kernel_rules);
        assert!(flag(&st.kernel.kernel_egress_nats, nat_id), "{:?}", st.kernel.kernel_egress_nats);
        let plan = plan_of(&st.plans.egress_nat_plans, nat_id);
        assert!(plan.effective_engine == RULE_ENGINE_KERNEL && plan.fallback_reason.is_empty(), "{plan:?}");
        assert_eq!(engine_of(&st.kernel.kernel_egress_nat_engines, nat_id), KERNEL_ENGINE_TC);
    }
    let s = rt.s.lock();
    assert_eq!(s.incremental_calls.len(), 1);
    let retained = retained_tc(&s.incremental_calls[0]);
    assert_eq!(retained.len(), 2, "{retained:?}");
    let found_rule = retained.iter().any(|item| item.id == rule1.id);
    let found_egress = retained.iter().any(|item| item.id == retained_egress_rule.id);
    assert!(found_rule && found_egress, "retained {retained:?}, want rule {} and egress synthetic rule {}", rule1.id, retained_egress_rule.id);
    let new_rules = &s.incremental_calls[0].new_rules;
    assert!(new_rules.len() == 1 && new_rules[0].id == rule2.id, "{new_rules:?}");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRefreshesActiveKernelRuleOnAddrChange.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_refreshes_active_kernel_rule_on_addr_change() {
    let db = crate::db::test_support::open_test_db();
    let rule = add_rule(&db, rule_between("eno9", "192.0.2.51", 15001, "eno1", "198.51.100.51", 25001), true);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    let pm = kernel_pm(&db, &rt, 1);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule);
        st.plans.rule_plans.get_mut(&rule.id).unwrap().addr_refresh = ipv4_addr_refresh("eno1");
    }

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(addr_trigger("eno1"));
    assert!(result.handled, "{result:?}");
    assert!(result.attempted, "{result:?}");
    assert_eq!((result.matched_rule_owners, result.attempted_rule_owners, result.recovered_rule_owners), (1, 1, 1), "{result:?}");
    assert_eq!(engine_of(&rt.s.lock().assignments, rule.id), KERNEL_ENGINE_TC, "the rule was not refreshed");
    assert!(flag(&pm.state.lock().kernel.kernel_rules, rule.id), "the rule is not active after the addr refresh");
}

// What the 30 s retry asks before it distributes everything again.
#[test]
fn the_periodic_retry_asks_whether_the_kernel_takes_a_waiting_rule() {
    let (db, _rule1, rule2, rt, pm) = two_rule_fixture(tcp_rule("192.0.2.30", 11001, "198.51.100.30", 21001), tcp_rule("192.0.2.31", 11002, "198.51.100.31", 21002));
    let gone = RuleDataplanePlan {
        effective_engine: RULE_ENGINE_FALLBACK.into(),
        fallback_reason: r#"tc: resolve outbound interface "eno2": Link not found"#.into(),
        ..Default::default()
    };
    let supported = |yes: bool| rt.s.lock().supported_rules.as_mut().unwrap().insert(rule2.id, yes);
    let plan = |id: i64, plan: RuleDataplanePlan| pm.state.lock().plans.rule_plans.insert(id, plan);
    plan(rule2.id, gone.clone());
    supported(false);
    assert!(!pm.kernel_may_take_a_waiting_owner(), "its interface is still away");
    supported(true);
    assert!(pm.kernel_may_take_a_waiting_owner(), "its interface is there");
    // Someone switched it off meanwhile: the write distributes by itself.
    crate::db::db_set_rule_enabled(&*db, rule2.id, false).unwrap();
    assert!(!pm.kernel_may_take_a_waiting_owner());
    crate::db::db_set_rule_enabled(&*db, rule2.id, true).unwrap();
    supported(false);
    // The kernel's own attempt failed, not the plan: only another one tells.
    plan(rule2.id, RuleDataplanePlan { kernel_eligible: true, ..gone.clone() });
    assert!(pm.kernel_may_take_a_waiting_owner());
    plan(rule2.id, gone.clone());
    plan(900, gone);
    assert!(pm.kernel_may_take_a_waiting_owner(), "a plugin's rule is not in the store");
}

// The interface of rule 2 is there again, and the event makes the retry refresh
// rule 1 only: rule 2 stays with its worker. It used to lose the worker for a
// place in the kernel that this retry does not give it: it was forwarded by
// neither until the next change of the rules.
#[test]
fn a_rule_the_retry_does_not_try_keeps_its_worker() {
    let fallback = |reason: &str| RuleDataplanePlan { effective_engine: RULE_ENGINE_FALLBACK.into(), fallback_reason: reason.into(), ..Default::default() };
    let neighbor = neighbor_fallback_plan("198.51.100.31", "eno2", true);
    for (name, plan, cooldown) in [
        ("another reason", fallback(r#"tc: resolve outbound interface "eno3": Link not found"#), false),
        ("pressure", fallback("kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark"), false),
        ("a cooldown", neighbor, true),
    ] {
        let (_db, rule1, rule2, rt, pm) = two_rule_fixture(tcp_rule("192.0.2.30", 11001, "198.51.100.30", 21001), tcp_rule("192.0.2.31", 11002, "198.51.100.31", 21002));
        {
            let mut st = pm.state.lock();
            st.plans.rule_plans.get_mut(&rule1.id).unwrap().addr_refresh = ipv4_addr_refresh("eno2");
            st.plans.rule_plans.insert(rule2.id, plan.clone());
            if cooldown {
                let until = GoTime::now().add(GoDuration::MINUTE);
                let state = KernelNetlinkOwnerRetryCooldownState { until, source: "neighbor".into() };
                st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until.insert(owner(WORKER_KIND_RULE, rule2.id), state);
            }
        }
        let (_, _, slots, _) = crate::procmgr_assign::build_userspace_assignments(&[rule1.clone(), rule2.clone()], &[], &pm.state.lock().plans.rule_plans.clone(), &BTreeMap::new(), 3);
        pm.apply_rule_assignments(slots);
        let in_workers = || pm.state.lock().workers.rule_workers.values().flat_map(|wi| wi.rules.iter().map(|rule| rule.id)).collect::<Vec<_>>();
        let want: Vec<i64> = if crate::edition::USERSPACE_FORWARD { vec![rule2.id] } else { vec![] };
        assert_eq!(in_workers(), want, "{name}");

        let mut trigger = addr_trigger("eno2");
        if cooldown {
            trigger.add_source("neighbor");
            trigger.add_backend_ip("198.51.100.31");
        }
        let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
        assert!(result.handled && result.recovered_rule_owners == 1, "{name}: {result:?}");
        assert_eq!(plan_of(&pm.state.lock().plans.rule_plans, rule2.id), plan, "{name}");
        assert_eq!(in_workers(), want, "{name}");
        assert_eq!(rt.s.lock().assignments.keys().copied().collect::<Vec<_>>(), [rule1.id], "{name}");
    }
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRecoversSourceIPFallbackOnAddrChange.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_recovers_source_ip_fallback_on_addr_change() {
    for (name, eligible) in [("runtime_failure", true), ("preflight_failure", false)] {
        retry_netlink_triggered_kernel_fallback_owners_recovers_source_ip_fallback_on_addr_change_for(name, eligible);
    }
}

fn retry_netlink_triggered_kernel_fallback_owners_recovers_source_ip_fallback_on_addr_change_for(name: &str, eligible: bool) {
    let db = crate::db::test_support::open_test_db();
    let mut rule = rule_between("eno9", "192.0.2.52", 15002, "eno1", "198.51.100.52", 25002);
    rule.out_source_ip = "198.51.100.10".into();
    let rule = add_rule(&db, rule, false);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    let pm = kernel_pm(&db, &rt, 1);
    pm.state.lock().plans.rule_plans.insert(
        rule.id,
        RuleDataplanePlan {
            kernel_eligible: eligible,
            effective_engine: RULE_ENGINE_FALLBACK.into(),
            fallback_reason: "outbound source IP is not assigned to the selected outbound interface".into(),
            transient_fallback: KernelTransientFallbackMetadata { reason_class: "source_ip_unassigned".into(), out_interface: "eno1".into(), ..Default::default() },
            addr_refresh: ipv4_addr_refresh("eno1"),
            ..Default::default()
        },
    );

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(addr_trigger("eno1"));
    assert!(result.handled, "{name}: {result:?}");
    assert!(result.attempted, "{name}: {result:?}");
    assert_eq!((result.matched_rule_owners, result.attempted_rule_owners, result.recovered_rule_owners), (1, 1, 1), "{name}: {result:?}");
    assert_eq!(engine_of(&rt.s.lock().assignments, rule.id), KERNEL_ENGINE_TC, "{name}: the rule was not recovered");
    let st = pm.state.lock();
    assert!(flag(&st.kernel.kernel_rules, rule.id), "{name}: the rule did not enter the kernel");
    let plan = plan_of(&st.plans.rule_plans, rule.id);
    assert!(plan.effective_engine == RULE_ENGINE_KERNEL && plan.fallback_reason.is_empty(), "{name}: {plan:?}");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRecoversMatchedEgressNATFallbackIncrementally.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_recovers_matched_egress_nat_fallback_incrementally() {
    for cause in ["neighbor", "source_address_preflight", "source_address_preflight_pinned_kernel"] {
        retry_netlink_triggered_kernel_fallback_owners_recovers_matched_egress_nat_fallback_incrementally_for(cause);
    }
}

fn retry_netlink_triggered_kernel_fallback_owners_recovers_matched_egress_nat_fallback_incrementally_for(cause: &str) {
    let _hook = InventoryHook::set(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap"), iface("eno1", "", "device")]);
    let db = crate::db::test_support::open_test_db();
    let rule = add_rule(&db, rule_between("eno9", "192.0.2.41", 14001, "eno8", "198.51.100.41", 24001), true);
    let nat_id = add_egress_nat(
        &db,
        &EgressNAT {
            parent_interface: "vmbr1".into(),
            child_interface: "tap100i0".into(),
            out_interface: "eno1".into(),
            out_source_ip: "203.0.113.40".into(),
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        },
    );
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule.id, KERNEL_ENGINE_TC.into());
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule);
        st.plans.egress_nat_plans.insert(
            nat_id,
            RuleDataplanePlan {
                preferred_engine: RULE_ENGINE_KERNEL.into(),
                kernel_eligible: true,
                effective_engine: RULE_ENGINE_FALLBACK.into(),
                fallback_reason: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.40 on "eno1"; tc: skipped"#.into(),
                transient_fallback: KernelTransientFallbackMetadata { reason_class: "neighbor_missing".into(), out_interface: "eno1".into(), ..Default::default() },
                ..Default::default()
            },
        );
    }
    let mut trigger = neighbor_trigger("eno1", "198.51.100.40");
    if cause == "source_address_preflight" || cause == "source_address_preflight_pinned_kernel" {
        let mut plan = RuleDataplanePlan {
            preferred_engine: RULE_ENGINE_KERNEL.into(),
            effective_engine: RULE_ENGINE_FALLBACK.into(),
            fallback_reason: r#"tc: resolve outbound nat ip on "eno1": preferred source IPv4 "203.0.113.40" is not assigned"#.into(),
            addr_refresh: ipv4_addr_refresh("eno1"),
            ..Default::default()
        };
        if cause == "source_address_preflight_pinned_kernel" {
            plan.effective_engine = RULE_ENGINE_KERNEL.into();
        }
        pm.state.lock().plans.egress_nat_plans.insert(nat_id, plan);
        trigger = addr_trigger("eno1");
        assert!(!pm.state.lock().summarize_kernel_addr_refresh_locked(&trigger).is_empty(), "{cause}: the source-address preflight failure did not schedule recovery");
    }

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled, "{cause}: requested a full redistribute for the matched egress nat fallback owner: {result:?}");
    assert!(result.attempted, "{cause}: {result:?}");
    assert_eq!((result.matched_egress_nats, result.attempted_egress_nats, result.recovered_egress_nats), (1, 1, 1), "{cause}: {result:?}");
    {
        let st = pm.state.lock();
        assert!(flag(&st.kernel.kernel_egress_nats, nat_id), "{cause}: {:?}", st.kernel.kernel_egress_nats);
        let plan = plan_of(&st.plans.egress_nat_plans, nat_id);
        assert!(plan.effective_engine == RULE_ENGINE_KERNEL && plan.fallback_reason.is_empty(), "{cause}: {plan:?}");
        assert_eq!(engine_of(&st.kernel.kernel_egress_nat_engines, nat_id), KERNEL_ENGINE_TC, "{cause}");
    }
    let s = rt.s.lock();
    assert_eq!(s.incremental_calls.len(), 1, "{cause}");
    let retained = retained_tc(&s.incremental_calls[0]);
    assert!(retained.len() == 1 && retained[0].id == rule.id, "{cause}: retained {retained:?}");
    let new_rules = &s.incremental_calls[0].new_rules;
    assert_eq!(new_rules.len(), 1, "{cause}: {new_rules:?}");
    assert!(new_rules[0].kernel_log_kind == WORKER_KIND_EGRESS_NAT && new_rules[0].kernel_log_owner_id == nat_id, "{cause}: {:?}", new_rules[0]);
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersPreservesEgressNATCooldownAndBackoff.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_preserves_egress_nat_cooldown_and_backoff() {
    let _hook = InventoryHook::set(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap"), iface("eno1", "", "device")]);
    let db = crate::db::test_support::open_test_db();
    let rule = add_rule(&db, rule_between("eno9", "192.0.2.51", 15001, "eno8", "198.51.100.51", 25001), true);
    let nat_id = add_egress_nat(
        &db,
        &EgressNAT {
            parent_interface: "vmbr1".into(),
            child_interface: "tap100i0".into(),
            out_interface: "eno1".into(),
            out_source_ip: "203.0.113.41".into(),
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        },
    );
    let synthetic_rule_id = rule.id + 1;
    let nat_owner = owner(WORKER_KIND_EGRESS_NAT, nat_id);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule.id, KERNEL_ENGINE_TC.into());
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
        s.incremental_results.insert(
            synthetic_rule_id,
            KernelRuleApplyResult { error: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.41 on "eno1"; tc: skipped"#.into(), ..Default::default() },
        );
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule);
        st.plans.egress_nat_plans.insert(
            nat_id,
            RuleDataplanePlan {
                preferred_engine: RULE_ENGINE_KERNEL.into(),
                kernel_eligible: true,
                effective_engine: RULE_ENGINE_FALLBACK.into(),
                fallback_reason: r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.41 on "eno1"; tc: skipped"#.into(),
                transient_fallback: KernelTransientFallbackMetadata { reason_class: "neighbor_missing".into(), out_interface: "eno1".into(), ..Default::default() },
                ..Default::default()
            },
        );
    }
    let trigger = neighbor_trigger("eno1", "198.51.100.41");

    let first = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger.clone());
    assert!(first.handled && first.recovered_egress_nats == 0, "{first:?}");
    assert!(first.detail.contains("backoff_egress_nat_owners=1"), "{}", first.detail);
    assert_eq!(first.backoff_scope, "egress_nat_ids=1");
    let (first_cooldown, first_failure_count) = owner_cooldown(&pm, &nat_owner);
    let first_cooldown = first_cooldown.expect("no egress nat owner cooldown after the failed retry");
    assert!(first_cooldown.until.after(&GoTime::now()), "{first_cooldown:?}");
    assert_eq!(first_cooldown.source, "neighbor");
    assert_eq!(first_failure_count, 1);

    let second = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger.clone());
    assert!(second.handled && second.cooldown_egress_nats == 1, "{second:?}");
    assert_eq!(second.cooldown_scope, "egress_nat_ids=1");

    pm.state.lock().kernel_netlink.kernel_netlink_owner_retry_cooldown_until.insert(
        nat_owner.clone(),
        KernelNetlinkOwnerRetryCooldownState { until: GoTime::now().add(-GoDuration::SECOND), source: "neighbor".into() },
    );
    rt.s.lock().incremental_results.clear();

    let third = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(third.handled && third.recovered_egress_nats == 1, "{third:?}");
    let st = pm.state.lock();
    assert!(!st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until.contains_key(&nat_owner), "the cooldown stayed after the recovery");
    assert!(!st.kernel_netlink.kernel_netlink_owner_retry_failures.contains_key(&nat_owner), "the failure count stayed after the recovery");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRefreshesDynamicEgressNATOwnersOnLinkChange.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_refreshes_dynamic_egress_nat_owners_on_link_change() {
    let _hook = InventoryHook::set(vec![
        iface("vmbr1", "", "bridge"),
        iface("tap100i0", "vmbr1", "tuntap"),
        iface("tap101i0", "vmbr1", "tuntap"),
        iface("eno1", "", "device"),
    ]);
    let db = crate::db::test_support::open_test_db();
    let rule = add_rule(&db, rule_between("eno1", "192.0.2.50", 15001, "vmbr1", "198.51.100.50", 25001), true);
    let nat_id = add_egress_nat(
        &db,
        &EgressNAT { parent_interface: "vmbr1".into(), out_interface: "eno1".into(), out_source_ip: "203.0.113.20".into(), protocol: "tcp".into(), enabled: true, ..Default::default() },
    );
    let old_rule = old_egress_rule(5001, "tap100i0", "203.0.113.20", "tcp", nat_id);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = BTreeMap::from([(rule.id, KERNEL_ENGINE_TC.into()), (old_rule.id, KERNEL_ENGINE_TC.into())]);
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
        s.retained_egress_nats.insert(nat_id, vec![old_rule.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule);
        mark_egress_nat_active(&mut st, nat_id, &[old_rule.id]);
        st.plans.egress_nat_plans.insert(nat_id, kernel_egress_nat_plan());
    }
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("vmbr1");

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled, "requested a full redistribute for the dynamic egress nat refresh: {result:?}");
    assert!(result.attempted);
    assert_eq!(result.recovered_egress_nats, 1, "{result:?}");
    assert!(flag(&pm.state.lock().kernel.kernel_egress_nats, nat_id));
    {
        let s = rt.s.lock();
        assert_eq!(s.incremental_calls.len(), 1);
        let retained = retained_tc(&s.incremental_calls[0]);
        assert!(retained.len() == 1 && retained[0].id == rule.id, "retained {retained:?}");
        let new_rules = &s.incremental_calls[0].new_rules;
        assert_eq!(new_rules.len(), 2, "{new_rules:?}");
        let mut targets = BTreeSet::new();
        for item in new_rules {
            assert!(item.kernel_log_kind == WORKER_KIND_EGRESS_NAT && item.kernel_log_owner_id == nat_id, "{item:?}");
            targets.insert(item.in_interface.clone());
        }
        assert!(targets.contains("tap100i0") && targets.contains("tap101i0"), "{targets:?}");
    }
    let st = pm.state.lock();
    assert!(!st.kernel.kernel_flow_owners.contains_key(&(old_rule.id as u32)), "the old egress rule id stayed: {:?}", st.kernel.kernel_flow_owners);
    let egress_entries = st.kernel.kernel_flow_owners.values().filter(|o| o.kind == WORKER_KIND_EGRESS_NAT && o.id == nat_id).count();
    assert_eq!(egress_entries, 2, "{:?}", st.kernel.kernel_flow_owners);
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersDefersManagedAutoEgressNATRemovalWhileChildrenAreMissing.
#[test]
#[cfg_attr(not(feature = "managed-net"), ignore = "needs managed networks")]
fn retry_netlink_triggered_kernel_fallback_owners_defers_managed_auto_egress_nat_removal_while_children_are_missing() {
    let _hook = InventoryHook::set(vec![iface("vmbr1", "", "bridge"), iface("eno1", "", "device")]);
    let db = crate::db::test_support::open_test_db();
    let rule = add_rule(&db, rule_between("eno1", "192.0.2.53", 15003, "vmbr1", "198.51.100.53", 25003), true);
    let network = crate::model::ManagedNetwork {
        name: "managed-vmbr1".into(),
        bridge: "vmbr1".into(),
        uplink_interface: "eno1".into(),
        auto_egress_nat: true,
        enabled: true,
        ..Default::default()
    };
    let network_id = crate::db::db_add_managed_network(&*db, &network).unwrap();
    let nat_id = crate::managed_network_runtime::managed_network_synthetic_id("egress_nat", network_id, "vmbr1");
    let old_rule = old_egress_rule(5001, "tap100i0", "", "tcp", nat_id);
    let old_udp_rule = Rule { id: 5002, protocol: "udp".into(), ..old_rule.clone() };
    let old_icmp_rule = Rule { id: 5003, protocol: "icmp".into(), ..old_rule.clone() };
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = [rule.id, old_rule.id, old_udp_rule.id, old_icmp_rule.id].into_iter().map(|id| (id, KERNEL_ENGINE_TC.to_string())).collect();
        s.retained_rules.insert(rule.id, vec![rule.clone()]);
        s.retained_egress_nats.insert(nat_id, vec![old_rule.clone(), old_udp_rule.clone(), old_icmp_rule.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule);
        mark_egress_nat_active(&mut st, nat_id, &[old_rule.id, old_udp_rule.id, old_icmp_rule.id]);
    }
    pm.stabilize_network_interface_snapshot_at(
        crate::egress_nat::new_egress_nat_interface_snapshot(vec![iface("vmbr1", "", "bridge"), iface("tap100i0", "vmbr1", "tuntap"), iface("eno1", "", "device")], None),
        GoTime::now().add(-GoDuration::SECOND),
    );
    pm.state.lock().plans.egress_nat_plans.insert(nat_id, kernel_egress_nat_plan());
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("vmbr1");

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled, "requested a full redistribute for the managed auto egress nat removal: {result:?}");
    assert!(result.attempted);
    assert_eq!(result.recovered_egress_nats, 0, "recovered while the child interfaces disappeared: {result:?}");
    assert_eq!(result.deferred_egress_nats, 1, "{result:?}");
    assert!(rt.s.lock().incremental_calls.is_empty(), "reconciled while every affected assignment is retained");
    let recheck_at = {
        let mut st = pm.state.lock();
        assert!(flag(&st.kernel.kernel_rules, rule.id), "{:?}", st.kernel.kernel_rules);
        assert!(flag(&st.kernel.kernel_egress_nats, nat_id), "the managed auto egress nat was not retained until the stable recheck: {:?}", st.kernel.kernel_egress_nats);
        assert!(st.kernel.kernel_flow_owners.contains_key(&(old_rule.id as u32)), "the deferred egress rule id was lost: {:?}", st.kernel.kernel_flow_owners);
        let plan = plan_of(&st.plans.egress_nat_plans, nat_id);
        assert!(plan.effective_engine == RULE_ENGINE_KERNEL && plan.fallback_reason.is_empty(), "the previous kernel plan was not retained: {plan:?}");
        let mut missing = st.inventory.missing_interface_states.get("tap100i0").cloned().unwrap_or_default();
        missing.first_missing_at = GoTime::now().add(-(crate::network_inventory_stability::NETWORK_INTERFACE_MISSING_GRACE + GoDuration::SECOND));
        missing.full_confirmations = 1;
        st.inventory.missing_interface_states.insert("tap100i0".into(), missing);
        st.inventory.network_inventory_stable_recheck_at = GoTime::now();
        st.inventory.network_inventory_stable_recheck_at.clone()
    };
    assert!(!recheck_at.is_zero(), "the kernel egress nat stable recheck was not scheduled");
    assert!(result.detail.contains("stable_recheck=pending"), "{}", result.detail);
    assert!(pm.take_network_inventory_stable_recheck(recheck_at.add(GoDuration::from_nanos(1))), "the stable egress nat recheck did not become due");
    pm.redistribute_workers();
    let st = pm.state.lock();
    assert!(st.kernel.kernel_egress_nats.is_empty(), "the owner stayed although the children remain absent: {:?}", st.kernel.kernel_egress_nats);
    assert!(!st.kernel.kernel_flow_owners.contains_key(&(old_rule.id as u32)), "the removed egress rule id stayed: {:?}", st.kernel.kernel_flow_owners);
    let plan = plan_of(&st.plans.egress_nat_plans, nat_id);
    assert!(crate::procmgr_status::egress_nat_plan_is_waiting_for_children(&plan), "{plan:?}");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersKeepsTwoEgressNATsRunningAcrossTransientChildLoss.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_keeps_two_egress_nats_running_across_transient_child_loss() {
    let infos = Arc::new(Mutex::new(vec![iface("vmbr1", "", "bridge"), iface("vmbr2", "", "bridge"), iface("tap100i1", "vmbr2", "tuntap"), iface("eno1", "", "device")]));
    let _hook = InventoryHook::shared(infos.clone());
    let db = crate::db::test_support::open_test_db();
    let first = EgressNAT { parent_interface: "vmbr1".into(), out_interface: "eno1".into(), out_source_ip: "203.0.113.31".into(), protocol: "tcp".into(), enabled: true, ..Default::default() };
    let first_id = add_egress_nat(&db, &first);
    let second = EgressNAT { parent_interface: "vmbr2".into(), out_interface: "eno1".into(), out_source_ip: "203.0.113.32".into(), protocol: "tcp".into(), enabled: true, ..Default::default() };
    let second_id = add_egress_nat(&db, &second);
    let mut first_rule = build_egress_nat_synthetic_rule(&first, "tap100i0", 5101, "tcp");
    annotate_kernel_candidate_rule(&mut first_rule, &owner(WORKER_KIND_EGRESS_NAT, first_id));
    let mut second_rule = build_egress_nat_synthetic_rule(&second, "tap100i1", 5102, "tcp");
    annotate_kernel_candidate_rule(&mut second_rule, &owner(WORKER_KIND_EGRESS_NAT, second_id));
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments = BTreeMap::from([(first_rule.id, KERNEL_ENGINE_TC.into()), (second_rule.id, KERNEL_ENGINE_TC.into())]);
        s.retained_egress_nats.insert(first_id, vec![first_rule.clone()]);
        s.retained_egress_nats.insert(second_id, vec![second_rule.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 1);
    {
        let mut st = pm.state.lock();
        mark_egress_nat_active(&mut st, first_id, &[first_rule.id]);
        mark_egress_nat_active(&mut st, second_id, &[second_rule.id]);
    }
    pm.stabilize_network_interface_snapshot_at(
        crate::egress_nat::new_egress_nat_interface_snapshot(
            vec![
                iface("vmbr1", "", "bridge"),
                iface("vmbr2", "", "bridge"),
                iface("tap100i0", "vmbr1", "tuntap"),
                iface("tap100i1", "vmbr2", "tuntap"),
                iface("eno1", "", "device"),
            ],
            None,
        ),
        GoTime::now().add(-GoDuration::SECOND),
    );
    {
        let mut st = pm.state.lock();
        st.plans.egress_nat_plans.insert(first_id, kernel_egress_nat_plan());
        st.plans.egress_nat_plans.insert(second_id, kernel_egress_nat_plan());
    }

    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(new_kernel_netlink_recovery_trigger("link"));
    assert!(result.handled && result.deferred_egress_nats == 1 && result.recovered_egress_nats == 1, "{result:?}");
    {
        let st = pm.state.lock();
        assert!(flag(&st.kernel.kernel_egress_nats, first_id) && flag(&st.kernel.kernel_egress_nats, second_id), "{:?}", st.kernel.kernel_egress_nats);
    }
    assert_eq!(pm.egress_nat_runtime_status(first_id, true), "running", "the first egress nat during the transient child loss");
    {
        let s = rt.s.lock();
        assert_eq!(s.incremental_calls.len(), 1);
        let retained = retained_tc(&s.incremental_calls[0]);
        assert!(retained.len() == 1 && retained[0].id == first_rule.id, "retained {retained:?}");
        let new_rules = &s.incremental_calls[0].new_rules;
        assert!(new_rules.len() == 1 && kernel_rule_log_owner_id(&new_rules[0]) == second_id, "{new_rules:?}");
    }

    *infos.lock() = vec![
        iface("vmbr1", "", "bridge"),
        iface("vmbr2", "", "bridge"),
        iface("tap100i0", "vmbr1", "tuntap"),
        iface("tap100i1", "vmbr2", "tuntap"),
        iface("eno1", "", "device"),
    ];
    let recheck_at = pm.state.lock().inventory.network_inventory_stable_recheck_at.clone();
    assert!(
        !recheck_at.is_zero() && pm.take_network_inventory_stable_recheck(recheck_at.add(GoDuration::from_nanos(1))),
        "the stable egress nat recheck did not become due after the interface recovery"
    );
    pm.redistribute_workers();
    {
        let st = pm.state.lock();
        let nats = &st.kernel.kernel_egress_nats;
        assert!(nats.len() == 2 && flag(nats, first_id) && flag(nats, second_id), "{nats:?}");
    }
    assert_eq!(pm.egress_nat_runtime_status(first_id, true), "running", "the first egress nat after the stable recheck");
    assert_eq!(pm.egress_nat_runtime_status(second_id, true), "running", "the second egress nat after the stable recheck");
    let assignments = rt.s.lock().assignments.clone();
    assert_eq!(assignments.len(), 2, "{assignments:?}");
}

/// The fixture of the targeting tests: the first rule active on tc, the
/// others (with these plans) waiting in userspace; every rule supported by
/// the runtime.
fn targeting_fixture(
    rules: Vec<Rule>,
    plans: impl FnOnce(&[Rule]) -> Vec<RuleDataplanePlan>,
) -> (crate::db::test_support::TestDb, Vec<Rule>, Arc<StubIncrementalKernelRuntime>, ProcessManager) {
    let db = crate::db::test_support::open_test_db();
    let rules: Vec<Rule> = rules.into_iter().enumerate().map(|(idx, rule)| add_rule(&db, rule, idx == 0)).collect();
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rules[0].id, KERNEL_ENGINE_TC.into());
        s.supported_rules = Some(rules.iter().map(|rule| (rule.id, true)).collect());
        s.retained_rules.insert(rules[0].id, vec![rules[0].clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rules[0]);
        for (rule, plan) in rules[1..].iter().zip(plans(&rules)) {
            st.plans.rule_plans.insert(rule.id, plan);
        }
    }
    (db, rules, rt, pm)
}

fn first_call_new_rule_ids(rt: &StubIncrementalKernelRuntime) -> Vec<i64> {
    rt.s.lock().incremental_calls[0].new_rules.iter().map(|rule| rule.id).collect()
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersTargetsMatchingNeighborTrigger.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_targets_matching_neighbor_trigger() {
    let (_db, rules, rt, pm) = targeting_fixture(
        vec![
            rule_between("eno1", "192.0.2.15", 10101, "eno2", "198.51.100.15", 20101),
            rule_between("eno1", "192.0.2.16", 10102, "eno2", "198.51.100.16", 20102),
            rule_between("eno1", "192.0.2.17", 10103, "eno3", "198.51.100.17", 20103),
        ],
        |_| vec![neighbor_fallback_plan("198.51.100.16", "eno2", true), neighbor_fallback_plan("198.51.100.17", "eno3", true)],
    );
    let (rule2, rule3) = (&rules[1], &rules[2]);
    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(neighbor_trigger("eno2", "198.51.100.16"));
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert_eq!((result.matched_rule_owners, result.matched_range_owners), (1, 0));
    assert_eq!((result.attempted_rule_owners, result.attempted_range_owners), (1, 0));
    assert_eq!(result.recovered_rule_owners, 1);
    assert_eq!(rt.s.lock().incremental_calls.len(), 1);
    assert_eq!(first_call_new_rule_ids(&rt), vec![rule2.id], "only the targeted rule 2");
    let st = pm.state.lock();
    assert!(!flag(&st.kernel.kernel_rules, rule3.id), "the unrelated rule 3 re-entered the kernel: {:?}", st.kernel.kernel_rules);
    assert_eq!(plan_of(&st.plans.rule_plans, rule3.id).effective_engine, RULE_ENGINE_FALLBACK, "rule 3 changed for an unmatched trigger");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersTargetsMatchingFDBTrigger.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_targets_matching_fdb_trigger() {
    let (_db, rules, rt, pm) = targeting_fixture(
        vec![
            rule_between("eno1", "192.0.2.18", 10201, "eno2", "198.51.100.18", 20201),
            rule_between("eno1", "192.0.2.19", 10202, "vmbr1", "198.51.100.19", 20202),
            rule_between("eno1", "192.0.2.20", 10203, "vmbr1", "198.51.100.20", 20203),
        ],
        |_| vec![fdb_fallback_plan("vmbr1", "198.51.100.19", "02:00:5e:10:00:19"), fdb_fallback_plan("vmbr1", "198.51.100.20", "02:00:5e:10:00:20")],
    );
    let (rule2, rule3) = (&rules[1], &rules[2]);
    let mut trigger = new_kernel_netlink_recovery_trigger("fdb");
    trigger.add_interface_name("vmbr1");
    trigger.add_backend_mac("02:00:5e:10:00:19");
    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert_eq!(result.recovered_rule_owners, 1);
    assert_eq!(rt.s.lock().incremental_calls.len(), 1);
    assert_eq!(first_call_new_rule_ids(&rt), vec![rule2.id], "only the targeted rule 2");
    let st = pm.state.lock();
    assert!(!flag(&st.kernel.kernel_rules, rule3.id), "the unrelated rule 3 re-entered the kernel: {:?}", st.kernel.kernel_rules);
    assert_eq!(plan_of(&st.plans.rule_plans, rule3.id).effective_engine, RULE_ENGINE_FALLBACK, "rule 3 changed for an unmatched FDB trigger");
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersTargetsLinkBridgeMemberTrigger.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_targets_link_bridge_member_trigger() {
    let (_db, rules, rt, pm) = targeting_fixture(
        vec![
            rule_between("eno1", "192.0.2.21", 10301, "eno2", "198.51.100.21", 20301),
            rule_between("eno1", "192.0.2.22", 10302, "eno2", "198.51.100.22", 20302),
            rule_between("eno1", "192.0.2.23", 10303, "vmbr1", "198.51.100.23", 20303),
            rule_between("eno1", "192.0.2.24", 10304, "vmbr1", "198.51.100.24", 20304),
        ],
        |_| {
            vec![
                neighbor_fallback_plan("198.51.100.22", "eno2", true),
                neighbor_fallback_plan("198.51.100.23", "vmbr1", true),
                fdb_fallback_plan("vmbr1", "198.51.100.24", "02:00:5e:10:00:24"),
            ]
        },
    );
    let (rule2, rule3, rule4) = (&rules[1], &rules[2], &rules[3]);
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_link_neighbor_interface("eno2");
    trigger.add_link_fdb_interface("vmbr1");
    let result = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert_eq!(result.recovered_rule_owners, 2);
    assert_eq!(rt.s.lock().incremental_calls.len(), 1);
    let ids = first_call_new_rule_ids(&rt);
    assert_eq!(ids.len(), 2, "two targeted owners: {ids:?}");
    assert!(ids.contains(&rule2.id) && ids.contains(&rule4.id) && !ids.contains(&rule3.id), "{ids:?}, want rule 2 and rule 4 only");
    let st = pm.state.lock();
    assert!(!flag(&st.kernel.kernel_rules, rule3.id), "the bridge neighbor-only rule 3 re-entered the kernel: {:?}", st.kernel.kernel_rules);
    assert_eq!(plan_of(&st.plans.rule_plans, rule3.id).effective_engine, RULE_ENGINE_FALLBACK, "rule 3 changed for an unmatched bridge neighbor fallback");
}

/// The fixture of the cooldown tests: the first rule active, the second
/// waiting for a neighbour on eno2 and failing again when retried; the
/// trigger matches the second rule.
fn failing_neighbor_fixture(
    first: Rule,
    second: Rule,
) -> (crate::db::test_support::TestDb, Rule, Arc<StubIncrementalKernelRuntime>, ProcessManager, KernelNetlinkRecoveryTrigger) {
    let backend_ip = second.out_ip.clone();
    let (db, rules, rt, pm) = targeting_fixture(vec![first, second], |rules| vec![neighbor_fallback_plan(&rules[1].out_ip, "eno2", true)]);
    rt.s.lock().incremental_results.insert(
        rules[1].id,
        KernelRuleApplyResult { error: format!(r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for {backend_ip} on "eno2"; tc: skipped"#), ..Default::default() },
    );
    let trigger = neighbor_trigger("eno2", &backend_ip);
    (db, rules[1].clone(), rt, pm, trigger)
}

/// The owner's cooldown and failure count (Go's two map reads).
fn owner_cooldown(pm: &ProcessManager, owner: &Owner) -> (Option<KernelNetlinkOwnerRetryCooldownState>, i64) {
    let st = pm.state.lock();
    (
        st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until.get(owner).cloned(),
        st.kernel_netlink.kernel_netlink_owner_retry_failures.get(owner).copied().unwrap_or(0),
    )
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersRecordsAndClearsOwnerCooldown.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_records_and_clears_owner_cooldown() {
    let (_db, rule2, rt, pm, trigger) = failing_neighbor_fixture(
        rule_between("eno1", "192.0.2.27", 10411, "eno2", "198.51.100.27", 20411),
        rule_between("eno1", "192.0.2.28", 10412, "eno2", "198.51.100.28", 20412),
    );
    let owner2 = owner(WORKER_KIND_RULE, rule2.id);

    let first = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger.clone());
    assert!(first.handled && first.recovered_rule_owners == 0, "{first:?}");
    assert_eq!(rt.s.lock().incremental_calls.len(), 1, "reconcile calls after the failure");
    let (first_cooldown, first_failure_count) = owner_cooldown(&pm, &owner2);
    let first_cooldown = first_cooldown.expect("no owner cooldown after the failed retry");
    assert!(first_cooldown.until.after(&GoTime::now()), "{first_cooldown:?}");
    assert_eq!(first_cooldown.source, "neighbor");
    assert_eq!(first_failure_count, 1);
    for part in ["backoff_rule_owners=1", "backoff_reasons=neighbor=1", "backoff_max_failures=1"] {
        assert!(first.detail.contains(part), "{part}: {}", first.detail);
    }
    assert_eq!(first.backoff_scope, "rule_ids=2");

    rt.s.lock().incremental_results.clear();
    let second = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger.clone());
    assert!(second.handled && second.cooldown_rule_owners == 1, "{second:?}");
    assert_eq!(second.cooldown_summary, "neighbor=1");
    assert_eq!(rt.s.lock().incremental_calls.len(), 1, "reconciled although the owner cools down");

    pm.state.lock().kernel_netlink.kernel_netlink_owner_retry_cooldown_until.insert(
        owner2.clone(),
        KernelNetlinkOwnerRetryCooldownState { until: GoTime::now().add(-GoDuration::SECOND), source: "neighbor".into() },
    );
    let third = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(third.handled && third.recovered_rule_owners == 1, "{third:?}");
    assert_eq!(rt.s.lock().incremental_calls.len(), 2, "reconcile calls after the cooldown expired");
    let st = pm.state.lock();
    assert!(!st.kernel_netlink.kernel_netlink_owner_retry_cooldown_until.contains_key(&owner2), "the cooldown stayed after the recovery");
    assert!(!st.kernel_netlink.kernel_netlink_owner_retry_failures.contains_key(&owner2), "the failure count stayed after the recovery");
    assert!(flag(&st.kernel.kernel_rules, rule2.id), "the recovered owner is not back in the kernel: {:?}", st.kernel.kernel_rules);
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersEscalatesOwnerCooldownAfterRepeatedFailures.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_escalates_owner_cooldown_after_repeated_failures() {
    let (_db, rule2, _rt, pm, trigger) = failing_neighbor_fixture(
        rule_between("eno1", "192.0.2.41", 10421, "eno2", "198.51.100.41", 20421),
        rule_between("eno1", "192.0.2.42", 10422, "eno2", "198.51.100.42", 20422),
    );
    let owner2 = owner(WORKER_KIND_RULE, rule2.id);

    let first_started = GoTime::now();
    let first = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger.clone());
    assert!(first.handled && first.recovered_rule_owners == 0, "{first:?}");
    let (first_cooldown, first_failure_count) = owner_cooldown(&pm, &owner2);
    let first_cooldown = first_cooldown.unwrap_or_default();
    pm.state.lock().kernel_netlink.kernel_netlink_owner_retry_cooldown_until.insert(
        owner2.clone(),
        KernelNetlinkOwnerRetryCooldownState { until: GoTime::now().add(-GoDuration::SECOND), source: first_cooldown.source.clone() },
    );
    let first_duration = first_cooldown.until.sub(&first_started);
    assert_eq!(first_failure_count, 1, "the failure count after the first failure");

    let second_started = GoTime::now();
    let second = pm.retry_netlink_triggered_kernel_fallback_owners_for_trigger(trigger);
    assert!(second.handled && second.recovered_rule_owners == 0, "{second:?}");
    let (second_cooldown, second_failure_count) = owner_cooldown(&pm, &owner2);
    let second_duration = second_cooldown.unwrap_or_default().until.sub(&second_started);
    assert_eq!(second_failure_count, 2, "the failure count after the second failure");
    assert!(second_duration > first_duration, "second cooldown {second_duration:?}, first {first_duration:?}");
    let want = kernel_netlink_owner_retry_cooldown_duration(2);
    assert!(second_duration >= GoDuration(want.0 - GoDuration::SECOND.0), "second cooldown {second_duration:?}, want about {want:?}");
    assert!(second.detail.contains("backoff_max_failures=2"), "{}", second.detail);
    assert!(second.detail.contains("backoff_max_delay=12s"), "{}", second.detail);
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersSkipsSharedProxyRefresh.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_skips_shared_proxy_refresh() {
    let db = crate::db::test_support::open_test_db();
    crate::db::db_add_site(
        &*db,
        &crate::model::Site {
            domain: "example.com".into(),
            listen_ip: "198.51.100.50".into(),
            backend_ip: "192.0.2.50".into(),
            backend_http: 80,
            backend_https: 443,
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let rule1 = add_rule(&db, rule_between("eno1", "192.0.2.30", 12001, "eno2", "198.51.100.30", 22001), true);
    let rule2 = add_rule(&db, rule_between("eno1", "192.0.2.31", 12002, "eno2", "198.51.100.31", 22002), false);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule1.id, KERNEL_ENGINE_TC.into());
        s.supported_rules = Some(BTreeMap::from([(rule1.id, true), (rule2.id, true)]));
        s.retained_rules.insert(rule1.id, vec![rule1.clone()]);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule1);
        st.plans.rule_plans.insert(rule2.id, neighbor_fallback_plan("198.51.100.31", "eno2", false));
    }
    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert!(pm.state.lock().workers.shared_proxy.is_none(), "the incremental kernel retry touched the site proxy state");
}

/// The fixture of the stats tests: the first rule active, the second
/// waiting for a neighbour; `setup` finishes the stub.
fn stats_fixture(first: Rule, second: Rule, setup: impl FnOnce(&mut StubState, &Rule)) -> (crate::db::test_support::TestDb, Rule, Rule, Arc<StubIncrementalKernelRuntime>, ProcessManager) {
    let db = crate::db::test_support::open_test_db();
    let rule1 = add_rule(&db, first, true);
    let rule2 = add_rule(&db, second, false);
    let rt = Arc::new(StubIncrementalKernelRuntime::default());
    {
        let mut s = rt.s.lock();
        s.assignments.insert(rule1.id, KERNEL_ENGINE_TC.into());
        s.supported_rules = Some(BTreeMap::from([(rule1.id, true), (rule2.id, true)]));
        s.retained_rules.insert(rule1.id, vec![rule1.clone()]);
        setup(&mut s, &rule1);
    }
    let pm = kernel_pm(&db, &rt, 3);
    {
        let mut st = pm.state.lock();
        mark_rule_active(&mut st, &rule1);
        st.plans.rule_plans.insert(rule2.id, neighbor_fallback_plan(&rule2.out_ip, "eno2", false));
    }
    (db, rule1, rule2, rt, pm)
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersSkipsStatsRefreshWithoutRecoveredOwners.
#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_skips_stats_refresh_without_recovered_owners() {
    let prev_snapshot_at = GoTime::now();
    let (_db, rule1, _rule2, rt, pm) = stats_fixture(
        rule_between("eno1", "192.0.2.60", 14001, "eno2", "198.51.100.60", 24001),
        rule_between("eno1", "192.0.2.61", 14002, "eno2", "198.51.100.61", 24002),
        |s, rule1| {
            s.pressure = KernelRuntimePressureSnapshot {
                engine: KERNEL_ENGINE_TC.into(),
                level: crate::kernel_runtime_pressure::KernelRuntimePressureLevel::Hold,
                active: true,
                reason: "kernel dataplane pressure: hold".into(),
                assigned_entries: 1,
                ..Default::default()
            };
            s.snapshot = KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(rule1.id as u32, KernelRuleStats { tcp_active_conns: 99, ..Default::default() })]) };
        },
    );
    {
        let mut st = pm.state.lock();
        st.kernel_stats.kernel_rule_stats.insert(rule1.id, RuleStatsReport { rule_id: rule1.id, active_conns: 7, total_conns: 13, ..Default::default() });
        st.kernel_stats.kernel_stats_snapshot =
            KernelRuleStatsSnapshot { by_rule_id: BTreeMap::from([(rule1.id as u32, KernelRuleStats { tcp_active_conns: 7, ..Default::default() })]) };
        st.kernel_stats.kernel_stats_at = prev_snapshot_at.add(-GoDuration::from_secs(2));
        st.kernel_stats.kernel_stats_snapshot_at = prev_snapshot_at.clone();
    }
    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert_eq!(rt.s.lock().snapshot_calls, 0, "sampled the stats although no owner recovered");
    let st = pm.state.lock();
    let stats = st.kernel_stats.kernel_rule_stats.get(&rule1.id).cloned().unwrap_or_default();
    assert!(stats.active_conns == 7 && stats.total_conns == 13, "{stats:?}");
    let counts = st.kernel_stats.kernel_stats_snapshot.by_rule_id.get(&(rule1.id as u32)).copied().unwrap_or_default();
    assert_eq!(counts.tcp_active_conns, 7, "{counts:?}");
    assert!(st.kernel_stats.kernel_stats_snapshot_at.equal(&prev_snapshot_at), "{:?}, want {prev_snapshot_at:?}", st.kernel_stats.kernel_stats_snapshot_at);
}

// TestRetryNetlinkTriggeredKernelFallbackOwnersPreservesRetainedStatsOnRefreshFailure.
#[test]
fn retry_netlink_triggered_kernel_fallback_owners_preserves_retained_stats_on_refresh_failure() {
    let (_db, rule1, rule2, rt, pm) = stats_fixture(
        rule_between("eno1", "192.0.2.70", 15001, "eno2", "198.51.100.70", 25001),
        rule_between("eno1", "192.0.2.71", 15002, "eno2", "198.51.100.71", 25002),
        |s, _| s.snapshot_err = Some("snapshot failed".into()),
    );
    {
        let mut st = pm.state.lock();
        st.kernel_stats.kernel_rule_stats.insert(
            rule1.id,
            RuleStatsReport { rule_id: rule1.id, active_conns: 11, total_conns: 22, nat_table_size: 3, rejected_conns: 1, ..Default::default() },
        );
        st.kernel_stats.kernel_stats_snapshot = KernelRuleStatsSnapshot {
            by_rule_id: BTreeMap::from([(rule1.id as u32, KernelRuleStats { tcp_active_conns: 11, udp_nat_entries: 3, total_conns: 22, ..Default::default() })]),
        };
        st.kernel_stats.kernel_stats_at = GoTime::now().add(-GoDuration::from_secs(3));
        st.kernel_stats.kernel_stats_snapshot_at = GoTime::now();
    }
    let result = pm.retry_netlink_triggered_kernel_fallback_owners();
    assert!(result.handled, "requested a full redistribute: {result:?}");
    assert_eq!(result.recovered_rule_owners, 1);
    assert_eq!(rt.s.lock().snapshot_calls, 1, "the stats were not sampled after the recovery");
    let st = pm.state.lock();
    let stats = st.kernel_stats.kernel_rule_stats.get(&rule1.id).cloned().unwrap_or_default();
    assert!(stats.active_conns == 11 && stats.total_conns == 22 && stats.nat_table_size == 3, "{stats:?}");
    assert_eq!(st.kernel_stats.kernel_rule_stats.get(&rule2.id).cloned().unwrap_or_default().rule_id, rule2.id, "no zero placeholder for the recovered rule 2");
    assert_eq!(st.kernel_stats.kernel_stats_last_error, "snapshot failed");
}
