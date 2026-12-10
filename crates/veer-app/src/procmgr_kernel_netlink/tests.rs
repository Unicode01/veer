//! Port of procmgr_kernel_netlink_test.go, with the tests that run the
//! incremental retry against a database.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Notify;
use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::dataplane::{KernelAddressRefreshMetadata, KernelTransientFallbackMetadata, RULE_ENGINE_USERSPACE};
use crate::gosync::Mutex;
use crate::kernel_runtime::{
    empty_kernel_rule_stats_snapshot, KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleStatsSnapshot,
    KernelRuleSupportRuntime, KERNEL_ENGINE_TC,
};
use crate::model::{Config, Rule};
use crate::procmgr::{KernelCandidateOwner, WORKER_KIND_RULE};

const NEIGHBOR_REASON: &str = r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 192.0.2.10 on "eno1"; tc: skipped"#;
const FDB_REASON: &str = r#"xdp: skip; tc: resolve outbound path on "vmbr1": no forwarding database entry matched the backend MAC"#;
const PRESSURE_REASON: &str =
    "kernel dataplane pressure: flows 242000/262144 (92.3%) exceeded 92% high watermark, routing new sessions back to userspace until usage drops below 85%";

/// Go `stubNetlinkFallbackRuntime`.
#[derive(Default)]
pub(crate) struct StubNetlinkFallbackRuntime {
    pub assignments: Mutex<BTreeMap<i64, String>>,
}

impl KernelRuleRuntime for StubNetlinkFallbackRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ready".into())
    }
    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        let results = rules.iter().map(|rule| (rule.id, KernelRuleApplyResult::running(KERNEL_ENGINE_TC))).collect();
        *self.assignments.lock() = rules.iter().map(|rule| (rule.id, KERNEL_ENGINE_TC.to_string())).collect();
        Ok(results)
    }
    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(empty_kernel_rule_stats_snapshot())
    }
    fn maintain(&self) -> Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        self.assignments.lock().clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleSupportRuntime for StubNetlinkFallbackRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (true, String::new())
    }
}

fn fallback_plan(reason: &str) -> RuleDataplanePlan {
    RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_USERSPACE.into(), fallback_reason: reason.into(), ..Default::default() }
}

fn pm_with_runtime() -> ProcessManager {
    ProcessManager {
        cfg: Some(Arc::new(Config { default_engine: RULE_ENGINE_KERNEL.into(), max_workers: 3, ..Default::default() })),
        kernel_runtime: Some(Arc::new(StubNetlinkFallbackRuntime::default())),
        ..ProcessManager::bare()
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn is_netlink_triggered_kernel_fallback_reason_matches_go() {
    assert!(is_netlink_triggered_kernel_fallback_reason(NEIGHBOR_REASON));
    assert!(is_netlink_triggered_kernel_fallback_reason(FDB_REASON));
    assert!(!is_netlink_triggered_kernel_fallback_reason(PRESSURE_REASON));
}

#[test]
fn summarize_netlink_triggered_kernel_fallbacks_locked_counts_reasons() {
    let mut st = PmState::default();
    st.plans.rule_plans = BTreeMap::from([
        (1, fallback_plan(FDB_REASON)),
        (2, fallback_plan(NEIGHBOR_REASON)),
        (3, fallback_plan(PRESSURE_REASON)),
    ]);
    st.plans.range_plans = BTreeMap::from([(4, fallback_plan(r#"xdp: skip; tc: resolve outbound path on "vmbr2": no forwarding database entry matched the backend MAC"#))]);
    assert_eq!(st.summarize_netlink_triggered_kernel_fallbacks_locked(), "rules=2 ranges=1 reasons=fdb_missing=2,neighbor_missing=1");
}

#[test]
fn next_kernel_netlink_retry_state_debounces() {
    let now = GoTime::unix(100, 0);
    let summary = "rules=1 ranges=0 reasons=neighbor_missing=1";
    let (retry, at) = next_kernel_netlink_retry_state(&GoTime::default(), &now, summary);
    assert!(retry && at.equal(&now));
    let (retry, at) = next_kernel_netlink_retry_state(&at, &now.add(GoDuration(KERNEL_NETLINK_RETRY_DEBOUNCE.0 / 2)), summary);
    assert!(!retry, "retry allowed inside the debounce window");
    let boundary = now.add(KERNEL_NETLINK_RETRY_DEBOUNCE);
    let (retry, at) = next_kernel_netlink_retry_state(&at, &boundary, summary);
    assert!(retry && at.equal(&boundary));
    let (retry, next_at) = next_kernel_netlink_retry_state(&at, &boundary.add(GoDuration::from_secs(1)), "");
    assert!(!retry && next_at.equal(&at));
}

#[test]
fn merge_kernel_netlink_recovery_summaries_skips_empty_parts() {
    assert_eq!(
        merge_kernel_netlink_recovery_summaries(&["rules=1 ranges=0 reasons=neighbor_missing=1", "", "egress_nat_parents=vmbr1"]),
        "rules=1 ranges=0 reasons=neighbor_missing=1; egress_nat_parents=vmbr1"
    );
    assert_eq!(merge_kernel_netlink_recovery_sources("neighbor", "fdb"), "neighbor,fdb");
    assert_eq!(merge_kernel_netlink_recovery_sources("neighbor,fdb", " fdb "), "neighbor,fdb");
    assert_eq!(merge_kernel_netlink_recovery_sources("", "link"), "link");
}

#[test]
fn summarize_dynamic_egress_nat_parent_interfaces_compacts() {
    assert_eq!(summarize_dynamic_egress_nat_parent_interfaces(&set(&["vmbr1", "vmbr0", "vmbr2", "vmbr3"])), "egress_nat_parents=vmbr0,vmbr1,vmbr2,+1");
}

#[test]
fn dynamic_egress_nat_parents_without_hints_is_conservative() {
    let trigger = new_kernel_netlink_recovery_trigger("link");
    assert_eq!(kernel_netlink_trigger_matches_dynamic_egress_nat_parents(&trigger, &set(&["vmbr1", "vmbr0"])), set(&["vmbr0", "vmbr1"]));
}

#[test]
fn dynamic_egress_nat_parents_filter_unrelated_interfaces() {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("eno2");
    trigger.add_link_neighbor_interface("eno2");
    trigger.add_link_fdb_interface("vmbr9");
    assert!(kernel_netlink_trigger_matches_dynamic_egress_nat_parents(&trigger, &set(&["vmbr1"])).is_empty());
}

#[test]
fn dynamic_egress_nat_parents_return_matched_subset() {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("eno2");
    trigger.add_link_neighbor_interface("tap100i0");
    trigger.add_link_fdb_interface("vmbr1");
    assert_eq!(kernel_netlink_trigger_matches_dynamic_egress_nat_parents(&trigger, &set(&["vmbr1", "vmbr2"])), set(&["vmbr1"]));
}

#[test]
fn queue_kernel_netlink_recovery_locked_coalesces_pending_work() {
    let pm = ProcessManager::bare();
    pm.state.lock().kernel_netlink.kernel_netlink_recover_wake = Some(Arc::new(Notify::new()));
    let first_at = GoTime::unix(100, 0);
    let second_at = first_at.add(GoDuration::from_secs(2));

    let mut first = new_kernel_netlink_recovery_trigger("neighbor");
    first.add_interface_name("eno2");
    first.add_backend_ip("198.51.100.31");
    let wake = pm.state.lock().queue_kernel_netlink_recovery_locked("neighbor", "rules=1 ranges=0 reasons=neighbor_missing=1", &first, second_at);
    assert!(wake.is_some());
    let mut second = new_kernel_netlink_recovery_trigger("fdb");
    second.add_interface_name("vmbr1");
    second.add_backend_mac("02:00:5e:10:00:31");
    pm.state.lock().queue_kernel_netlink_recovery_locked("fdb", "rules=1 ranges=1 reasons=fdb_missing=2", &second, first_at.clone());

    let pending = pm.take_pending_kernel_netlink_recovery().expect("queued work");
    assert_eq!(pending.source, "neighbor,fdb");
    assert_eq!(pending.summary, "rules=1 ranges=1 reasons=fdb_missing=2");
    assert!(pending.requested_at.equal(&first_at), "the earliest queue time wins");
    let trigger = pending.trigger;
    assert!(trigger.has_source("neighbor") && trigger.has_source("fdb"));
    assert!(trigger.matches_out_interface("eno2") && trigger.matches_out_interface("vmbr1"));
    assert!(trigger.matches_backend_ip("198.51.100.31"));
    assert!(trigger.matches_backend_mac("02:00:5e:10:00:31"));
    assert!(pm.take_pending_kernel_netlink_recovery().is_none(), "the queue was drained");
}

#[test]
fn queue_without_a_monitor_returns_no_wake() {
    let mut st = PmState::default();
    assert!(st.queue_kernel_netlink_recovery_locked("link", "x", &KernelNetlinkRecoveryTrigger::default(), GoTime::now()).is_none());
    assert!(!st.kernel_netlink.kernel_netlink_recover_pending);
}

#[test]
fn summarize_kernel_netlink_recovery_trigger_lists_hints() {
    let mut trigger = new_kernel_netlink_recovery_trigger("neighbor");
    trigger.add_interface_name("eno2");
    trigger.add_interface_name("vmbr1");
    trigger.add_link_index(11);
    trigger.add_link_neighbor_interface("eno2");
    trigger.add_link_neighbor_index(11);
    trigger.add_link_fdb_interface("vmbr1");
    trigger.add_link_fdb_index(7);
    trigger.add_backend_ip("198.51.100.31");
    trigger.add_backend_mac("02:00:5e:10:00:31");
    assert_eq!(
        summarize_kernel_netlink_recovery_trigger(&trigger),
        "if=eno2,vmbr1; ifindex=11; neigh_if=eno2; neigh_ifindex=11; fdb_if=vmbr1; fdb_ifindex=7; backend_ip=198.51.100.31; backend_mac=02:00:5e:10:00:31"
    );
}

#[test]
fn summarize_kernel_netlink_recovery_trigger_compacts_long_lists() {
    let trigger = KernelNetlinkRecoveryTrigger { interface_names: set(&["eno1", "eno2", "eno3", "eno10"]), ..Default::default() };
    assert_eq!(summarize_kernel_netlink_recovery_trigger(&trigger), "if=eno1,eno10,eno2,+1");
    let indexes = KernelNetlinkRecoveryTrigger { link_indexes: [3, 1, 20, 4].into(), ..Default::default() };
    assert_eq!(summarize_kernel_netlink_recovery_trigger(&indexes), "ifindex=1,3,4,+1");
}

fn transient_plan(class: &str, out: &str, reason: &str) -> RuleDataplanePlan {
    RuleDataplanePlan {
        transient_fallback: KernelTransientFallbackMetadata { reason_class: class.into(), out_interface: out.into(), ..Default::default() },
        ..fallback_plan(reason)
    }
}

#[test]
fn recovery_trigger_matches_link_bridge_member_hints() {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_link_neighbor_interface("eno2");
    trigger.add_link_fdb_interface("vmbr1");
    let neighbor_member = transient_plan("neighbor_missing", "eno2", r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.51 on "eno2"; tc: skipped"#);
    let neighbor_bridge = transient_plan("neighbor_missing", "vmbr1", r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.52 on "vmbr1"; tc: skipped"#);
    let fdb_bridge = transient_plan("fdb_missing", "vmbr1", FDB_REASON);
    assert!(trigger.matches_plan(&neighbor_member), "member link trigger did not match the member's neighbour fallback");
    assert!(!trigger.matches_plan(&neighbor_bridge), "member link trigger matched the bridge's neighbour fallback");
    assert!(trigger.matches_plan(&fdb_bridge), "member link trigger did not match the owning bridge's FDB fallback");
}

#[test]
fn recovery_trigger_matches_link_bridge_master_hints() {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_link_neighbor_interface("vmbr1");
    trigger.add_link_fdb_interface("vmbr1");
    let neighbor_bridge = transient_plan("neighbor_missing", "vmbr1", r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.61 on "vmbr1"; tc: skipped"#);
    let fdb_bridge = transient_plan("fdb_missing", "vmbr1", FDB_REASON);
    assert!(trigger.matches_plan(&neighbor_bridge));
    assert!(trigger.matches_plan(&fdb_bridge));
}

#[test]
fn recovery_trigger_matches_neighbor_and_fdb_events() {
    let mut plan = transient_plan("neighbor_missing", "eno2", NEIGHBOR_REASON);
    plan.transient_fallback.backend_ip = "198.51.100.31".into();
    let mut neighbor = new_kernel_netlink_recovery_trigger("neighbor");
    neighbor.add_interface_name("ENO2");
    neighbor.add_backend_ip("198.51.100.31");
    assert!(neighbor.matches_plan(&plan));
    let mut other = new_kernel_netlink_recovery_trigger("neighbor");
    other.add_backend_ip("198.51.100.32");
    assert!(!other.matches_plan(&plan));
    // An FDB plan without a known MAC does not match MAC hints.
    let fdb_plan = transient_plan("fdb_missing", "vmbr1", FDB_REASON);
    let mut fdb = new_kernel_netlink_recovery_trigger("fdb");
    fdb.add_backend_mac("02:00:5e:10:00:31");
    assert!(!fdb.matches_plan(&fdb_plan));
    // Kernel-backed and ineligible plans never match.
    assert!(!new_kernel_netlink_recovery_trigger("netlink").matches_plan(&RuleDataplanePlan { effective_engine: RULE_ENGINE_KERNEL.into(), ..plan.clone() }));
    assert!(new_kernel_netlink_recovery_trigger("netlink").matches_plan(&plan));
    assert!(KernelNetlinkRecoveryTrigger::default().matches_plan(&plan));
}

#[test]
fn kernel_netlink_link_snapshot_changed_compares_every_field() {
    let base = KernelNetlinkLinkSnapshot {
        name: "eno2".into(),
        link_type: "device".into(),
        master_index: 10,
        admin_up: true,
        lower_up: true,
        oper_state: "up".into(),
    };
    assert!(!kernel_netlink_link_snapshot_changed(&base, &base.clone()));
    assert!(kernel_netlink_link_snapshot_changed(&base, &KernelNetlinkLinkSnapshot { master_index: 20, ..base.clone() }));
    assert!(kernel_netlink_link_snapshot_changed(&base, &KernelNetlinkLinkSnapshot { lower_up: false, ..base.clone() }));
    assert!(kernel_netlink_link_snapshot_changed(&base, &KernelNetlinkLinkSnapshot { oper_state: "dormant".into(), ..base.clone() }));
}

#[test]
fn apply_kernel_netlink_link_state_update_suppresses_unchanged_noise() {
    let snapshot = KernelNetlinkLinkSnapshot {
        name: "eno2".into(),
        link_type: "device".into(),
        master_index: 7,
        admin_up: true,
        lower_up: true,
        oper_state: "up".into(),
    };
    let mut states = BTreeMap::from([(11, snapshot.clone())]);
    assert!(!apply_kernel_netlink_link_state_update(&mut states, 11, snapshot.clone(), false), "unchanged snapshot noise");
    assert!(apply_kernel_netlink_link_state_update(
        &mut states,
        11,
        KernelNetlinkLinkSnapshot { lower_up: false, oper_state: "down".into(), ..snapshot.clone() },
        false
    ));
    assert!(apply_kernel_netlink_link_state_update(&mut states, 11, KernelNetlinkLinkSnapshot::default(), true));
    assert!(!states.contains_key(&11), "the delete kept the link state");
    assert!(apply_kernel_netlink_link_state_update(&mut states, 0, snapshot, false), "an unknown index always counts");
}

#[test]
fn handle_kernel_addr_recovery_queues_transition_during_debounce() {
    let pm = pm_with_runtime();
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_rules.insert(1, true);
        st.plans.rule_plans.insert(
            1,
            RuleDataplanePlan {
                kernel_eligible: true,
                effective_engine: RULE_ENGINE_KERNEL.into(),
                addr_refresh: KernelAddressRefreshMetadata { out_interface: "eno2".into(), family: IP_FAMILY_IPV4.into() },
                ..Default::default()
            },
        );
        st.kernel_netlink.kernel_netlink_retry_at = GoTime::now();
        st.kernel_netlink.kernel_netlink_recover_wake = Some(Arc::new(Notify::new()));
    }
    let mut trigger = new_kernel_netlink_recovery_trigger("addr");
    trigger.add_interface_name("eno2");
    trigger.add_addr_family(IP_FAMILY_IPV4);
    pm.handle_kernel_netlink_recovery_trigger(trigger);
    let queued = pm.take_pending_kernel_netlink_recovery().expect("the address transition was dropped during the debounce");
    assert!(queued.trigger.has_source("addr") && queued.trigger.matches_out_interface("eno2") && queued.trigger.matches_addr_family(IP_FAMILY_IPV4));
    assert_eq!(queued.summary, "addr_active_rule_owners=1");
}

#[test]
fn link_change_for_dynamic_egress_nat_queues_incremental_refresh() {
    let pm = pm_with_runtime();
    {
        let mut st = pm.state.lock();
        st.plans.dynamic_egress_nat_parents = set(&["vmbr1"]);
        st.kernel_netlink.kernel_netlink_recover_wake = Some(Arc::new(Notify::new()));
    }
    pm.handle_kernel_netlink_recovery_trigger(new_kernel_netlink_recovery_trigger("link"));
    let st = pm.state.lock();
    assert!(!st.redistribute.redistribute_pending, "a parent-scope egress NAT link change queues an incremental refresh");
    assert!(st.kernel_netlink.kernel_netlink_recover_pending);
    assert_eq!(st.kernel_retry.kernel_retry_count, 1);
    assert_eq!(st.kernel_retry.last_kernel_retry_reason, "egress_nat_parents=vmbr1");
    assert_eq!(st.kernel_netlink.kernel_netlink_recover_source, "link");
    assert_eq!(st.kernel_netlink.kernel_netlink_recover_summary, "egress_nat_parents=vmbr1");
}

#[test]
fn dynamic_egress_nat_bypasses_debounce() {
    let pm = pm_with_runtime();
    {
        let mut st = pm.state.lock();
        st.plans.dynamic_egress_nat_parents = set(&["vmbr1"]);
        st.kernel_netlink.kernel_netlink_recover_wake = Some(Arc::new(Notify::new()));
        st.kernel_netlink.kernel_netlink_retry_at = GoTime::now();
    }
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("vmbr1");
    pm.handle_kernel_netlink_recovery_trigger(trigger);
    let st = pm.state.lock();
    assert!(!st.redistribute.redistribute_pending);
    assert!(st.kernel_netlink.kernel_netlink_recover_pending, "the refresh must queue even inside the debounce window");
    assert_eq!(st.kernel_retry.kernel_retry_count, 1);
    assert_eq!(st.kernel_retry.last_kernel_retry_reason, "egress_nat_parents=vmbr1");
}

#[test]
fn link_change_for_unrelated_dynamic_egress_nat_skips_redistribute() {
    let pm = pm_with_runtime();
    {
        let mut st = pm.state.lock();
        st.plans.dynamic_egress_nat_parents = set(&["vmbr1"]);
        st.kernel_netlink.kernel_netlink_recover_wake = Some(Arc::new(Notify::new()));
        st.kernel.kernel_attachment_check_at = GoTime::now();
    }
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("eno2");
    trigger.add_link_neighbor_interface("eno2");
    trigger.add_link_fdb_interface("vmbr9");
    pm.handle_kernel_netlink_recovery_trigger(trigger);
    let st = pm.state.lock();
    assert!(!st.redistribute.redistribute_pending);
    assert!(!st.kernel_netlink.kernel_netlink_recover_pending);
    assert_eq!(st.kernel_retry.kernel_retry_count, 0);
    assert_eq!(st.kernel_retry.last_kernel_retry_reason, "");
    assert!(st.kernel.kernel_attachment_check_at.is_zero(), "a link change schedules an attachment check");
}

#[test]
fn should_log_kernel_netlink_recovery_result_matches_go() {
    let handled = |f: &dyn Fn(&mut KernelIncrementalRetryResult)| {
        let mut result = KernelIncrementalRetryResult::handled();
        f(&mut result);
        should_log_kernel_netlink_recovery_result(&result)
    };
    assert!(!handled(&|r| r.recovered_rule_owners = 1), "a clean recovery is not logged");
    assert!(handled(&|r| r.cooldown_rule_owners = 1));
    assert!(handled(&|r| r.backoff_rule_owners = 1));
    assert!(handled(&|_| {}), "no recovery is logged");
    assert!(handled(&|r| {
        r.recovered_egress_nats = 1;
        r.deferred_egress_nats = 1;
    }));
    assert!(should_log_kernel_netlink_recovery_result(&KernelIncrementalRetryResult::default()));
}

#[test]
fn observe_kernel_incremental_retry_records_attempts() {
    let pm = ProcessManager::bare();
    pm.observe_kernel_incremental_retry(GoTime::default(), &KernelIncrementalRetryResult::handled());
    assert_eq!(pm.state.lock().kernel_retry.kernel_incremental_retry_count, 0, "an unattempted retry is not recorded");
    let result = KernelIncrementalRetryResult {
        attempted: true,
        handled: false,
        detail: "load rules: boom".into(),
        matched_rule_owners: 2,
        backoff_max_duration: GoDuration::from_secs(12),
        ..Default::default()
    };
    pm.observe_kernel_incremental_retry(GoTime::unix(5, 0), &result);
    let st = pm.state.lock();
    let r = &st.kernel_retry;
    assert_eq!((r.kernel_incremental_retry_count, r.kernel_incremental_retry_fallback_count), (1, 1));
    assert_eq!(r.last_kernel_incremental_retry_result, "load rules: boom");
    assert_eq!(r.last_kernel_incremental_retry_matched_rule_owners, 2);
    assert_eq!(r.last_kernel_incremental_retry_backoff_max_delay, GoDuration::from_secs(12));
    assert!(r.last_kernel_incremental_retry_at.equal(&GoTime::unix(5, 0)));
}

/// The fixture of the Go tests that retry against rules in a database
/// (keep the guard alive while the manager uses the pool).
fn db_fixture(rules: &[Rule]) -> (crate::db::test_support::TestDb, Vec<i64>) {
    let db = crate::db::test_support::open_test_db();
    let ids = rules.iter().map(|rule| crate::db::db_add_rule(&*db, rule).unwrap()).collect();
    (db, ids)
}

fn neighbor_rule(in_ip: &str, in_port: i64, out_ip: &str, out_port: i64) -> Rule {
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

// TestHandleKernelNetlinkRecoveryEventFallsBackToFullRedistribute.
#[test]
fn handle_kernel_netlink_recovery_event_falls_back_to_full_redistribute() {
    let (db, ids) = db_fixture(&[neighbor_rule("192.0.2.30", 12001, "198.51.100.30", 22001), neighbor_rule("192.0.2.31", 12002, "198.51.100.31", 22002)]);
    let (id1, id2) = (ids[0], ids[1]);
    let rt = StubNetlinkFallbackRuntime::default();
    rt.assignments.lock().insert(id1, KERNEL_ENGINE_TC.into());
    let pm = ProcessManager { db: Some(db.db.clone()), kernel_runtime: Some(Arc::new(rt)), ..pm_with_runtime() };
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_rules.insert(id1, true);
        st.kernel.kernel_rule_engines.insert(id1, KERNEL_ENGINE_TC.into());
        st.kernel.kernel_flow_owners.insert(id1 as u32, KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: id1 });
        st.plans.rule_plans.insert(id1, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        st.plans.rule_plans.insert(
            id2,
            fallback_plan(r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.31 on "eno2"; tc: skipped"#),
        );
    }
    pm.handle_kernel_netlink_recovery_event("neighbor");
    let st = pm.state.lock();
    assert!(st.redistribute.redistribute_pending, "the incremental retry fell back to a full redistribute");
    assert_eq!(st.kernel_retry.kernel_incremental_retry_count, 1);
    assert_eq!(st.kernel_retry.kernel_incremental_retry_fallback_count, 1);
    assert!(!st.kernel_retry.last_kernel_incremental_retry_at.is_zero());
    assert!(st.kernel_retry.last_kernel_incremental_retry_result.contains("cannot retain current kernel owners"));
    assert_eq!(st.kernel_retry.kernel_retry_count, 1);
    assert_eq!(st.kernel_retry.last_kernel_retry_reason, "rules=1 ranges=0 reasons=neighbor_missing=1");
}

// TestHandleKernelNetlinkRecoveryEventQueuesAsyncRetry.
#[test]
fn handle_kernel_netlink_recovery_event_queues_async_retry() {
    let (db, ids) = db_fixture(&[neighbor_rule("192.0.2.40", 13001, "198.51.100.40", 23001), neighbor_rule("192.0.2.41", 13002, "198.51.100.41", 23002)]);
    let (id1, id2) = (ids[0], ids[1]);
    let rt = StubNetlinkFallbackRuntime::default();
    rt.assignments.lock().insert(id1, KERNEL_ENGINE_TC.into());
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), kernel_runtime: Some(Arc::new(rt)), ..pm_with_runtime() });
    let stop = Arc::new(Latch::new());
    let wake = Arc::new(Notify::new());
    {
        let mut st = pm.state.lock();
        st.kernel.kernel_rules.insert(id1, true);
        st.kernel.kernel_rule_engines.insert(id1, KERNEL_ENGINE_TC.into());
        st.kernel.kernel_flow_owners.insert(id1 as u32, KernelCandidateOwner { kind: WORKER_KIND_RULE.into(), id: id1 });
        st.plans.rule_plans.insert(id1, RuleDataplanePlan { kernel_eligible: true, effective_engine: RULE_ENGINE_KERNEL.into(), ..Default::default() });
        st.plans.rule_plans.insert(
            id2,
            fallback_plan(r#"xdp: xdp dataplane requires a learned IPv4 neighbor entry for 198.51.100.41 on "eno2"; tc: skipped"#),
        );
        st.kernel_netlink.kernel_netlink_stop = Some(stop.clone());
        st.kernel_netlink.kernel_netlink_recover_wake = Some(wake.clone());
    }
    pm.handle_kernel_netlink_recovery_event("neighbor");
    {
        let st = pm.state.lock();
        assert!(!st.redistribute.redistribute_pending, "the retry ran before the loop did");
        assert!(st.kernel_netlink.kernel_netlink_recover_pending);
        assert_eq!(st.kernel_netlink.kernel_netlink_recover_source, "neighbor");
        assert_eq!(st.kernel_netlink.kernel_netlink_recover_summary, "rules=1 ranges=0 reasons=neighbor_missing=1");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_recovery_loop(stop.clone(), wake));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        {
            let st = pm.state.lock();
            if st.redistribute.redistribute_pending && st.kernel_retry.kernel_incremental_retry_count == 1 && !st.kernel_netlink.kernel_netlink_recover_pending {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "the recovery loop did not process the queued work in time");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    stop.close();
    runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(1), task).await }).expect("the loop did not exit").unwrap();
}

/// A rule active in the kernel behind vmbr1 (the link-change tests).
fn active_link_rule_fixture() -> (ProcessManager, i64, crate::db::test_support::TestDb) {
    let rule = Rule {
        in_interface: "vmbr1".into(),
        in_ip: "0.0.0.0".into(),
        in_port: 10000,
        out_interface: "eno1".into(),
        out_ip: "203.0.113.10".into(),
        out_port: 10000,
        protocol: "tcp".into(),
        enabled: true,
        engine_preference: RULE_ENGINE_KERNEL.into(),
        ..Default::default()
    };
    let (db, ids) = db_fixture(&[rule]);
    let pm = ProcessManager { db: Some(db.db.clone()), ..pm_with_runtime() };
    pm.state.lock().kernel.kernel_rules.insert(ids[0], true);
    (pm, ids[0], db)
}

// TestHandleKernelNetlinkRecoveryTriggerLinkChangeWithActiveKernelOwnersQueuesFullRedistribute.
#[test]
fn link_change_with_active_kernel_owners_queues_full_redistribute() {
    let (pm, _, _db) = active_link_rule_fixture();
    pm.handle_kernel_netlink_recovery_trigger(new_kernel_netlink_recovery_trigger("link"));
    let st = pm.state.lock();
    assert!(st.redistribute.redistribute_pending, "an active kernel link change needs a full re-evaluation");
    assert_eq!(st.kernel_retry.kernel_retry_count, 1);
    assert!(st.kernel_retry.last_kernel_retry_reason.contains("active_kernel_entries=1"));
    assert_eq!(st.kernel_retry.kernel_incremental_retry_count, 1);
    assert!(st.kernel_retry.last_kernel_incremental_retry_result.contains("link change requires full kernel re-evaluation"));
}

// TestHandleKernelNetlinkRecoveryTriggerLinkChangeWithUnrelatedActiveKernelOwnersSkipsFullRedistribute.
#[test]
fn link_change_with_unrelated_active_kernel_owners_skips_full_redistribute() {
    let (pm, _, _db) = active_link_rule_fixture();
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_interface_name("tap104i0");
    trigger.add_link_neighbor_interface("tap104i0");
    trigger.add_link_fdb_interface("vmbr9");
    pm.handle_kernel_netlink_recovery_trigger(trigger);
    let st = pm.state.lock();
    assert!(!st.redistribute.redistribute_pending);
    assert_eq!(st.kernel_retry.kernel_retry_count, 1);
    assert_eq!(st.kernel_retry.kernel_incremental_retry_count, 0, "no active owner matched the link change");
    assert_eq!(st.kernel_retry.last_kernel_incremental_retry_result, "");
}

// ---- egress targets (not in Go) ----

/// A runtime with egress targets: their exits, and the refreshes the
/// recovery asks for.
#[derive(Default)]
struct StubEgressTargetRuntime {
    exits: Mutex<BTreeMap<String, bool>>,
    refreshes: Mutex<Vec<BTreeSet<String>>>,
    outcome: Mutex<crate::dataplane_policy::EgressTargetRefresh>,
}

impl KernelRuleRuntime for StubEgressTargetRuntime {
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
    fn as_policy(&self) -> Option<&dyn crate::dataplane_policy::KernelPolicyRuntime> {
        Some(self)
    }
}

impl crate::dataplane_policy::KernelPolicyRuntime for StubEgressTargetRuntime {
    fn egress_target_exits(&self) -> BTreeMap<String, bool> {
        self.exits.lock().clone()
    }
    fn refresh_egress_targets(&self, exits: &BTreeSet<String>) -> crate::dataplane_policy::EgressTargetRefresh {
        self.refreshes.lock().push(exits.clone());
        self.outcome.lock().clone()
    }
    fn evict_flows(&self, _filter: &crate::dataplane_policy::FlowEvictFilter) -> Result<crate::dataplane_policy::FlowEvictResult> {
        Ok(Default::default())
    }
}

/// A manager whose only kernel state is egress targets leaving by these
/// exits (no rule or Egress NAT uses them).
fn pm_with_egress_targets(exits: &[(&str, bool)]) -> (ProcessManager, Arc<StubEgressTargetRuntime>) {
    let rt = Arc::new(StubEgressTargetRuntime::default());
    *rt.exits.lock() = exits.iter().map(|(name, running)| (name.to_string(), *running)).collect();
    (ProcessManager { kernel_runtime: Some(rt.clone()), ..pm_with_runtime() }, rt)
}

fn link_trigger(name: &str, index: i64) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("link");
    trigger.add_link_index(index);
    trigger.add_link_neighbor_interface(name);
    trigger.add_link_neighbor_index(index);
    trigger
}

fn addr_trigger(family: &str, names: &[&str]) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("addr");
    trigger.add_addr_family(family);
    for name in names {
        trigger.add_interface_name(name);
    }
    trigger
}

/// A neighbour event as normalization leaves it: the index and its name.
fn neighbor_trigger(name: &str, index: i64) -> KernelNetlinkRecoveryTrigger {
    let mut trigger = new_kernel_netlink_recovery_trigger("neighbor");
    trigger.add_link_index(index);
    trigger.add_interface_name(name);
    trigger.add_backend_ip("198.20.0.2");
    trigger
}

#[test]
fn egress_target_exits_match_links_ipv4_addresses_and_neighbours_of_stopped_targets() {
    assert!(trigger_matches_egress_target_exit(&link_trigger("wan2", 7), "wan2", true));
    assert!(!trigger_matches_egress_target_exit(&link_trigger("eth9", 8), "wan2", false));
    // A link event without attributes names nothing: every exit.
    let mut bare = new_kernel_netlink_recovery_trigger("link");
    bare.add_link_neighbor_index(9);
    let named = {
        let mut named = bare.clone();
        named.add_interface_name("wan2");
        named
    };
    assert!(trigger_matches_egress_target_exit(&named, "wan2", true));
    assert!(trigger_matches_egress_target_exit(&addr_trigger(IP_FAMILY_IPV4, &["wan2"]), "wan2", true));
    assert!(!trigger_matches_egress_target_exit(&addr_trigger(IP_FAMILY_IPV6, &["wan2"]), "wan2", false), "targets are IPv4");
    assert!(!trigger_matches_egress_target_exit(&addr_trigger(IP_FAMILY_IPV4, &["lan0"]), "wan2", false));
    // Neighbours: only an exit whose targets do not all run.
    assert!(!trigger_matches_egress_target_exit(&neighbor_trigger("wan2", 7), "wan2", true));
    assert!(trigger_matches_egress_target_exit(&neighbor_trigger("wan2", 7), "wan2", false));
    assert!(!trigger_matches_egress_target_exit(&neighbor_trigger("lan0", 3), "wan2", false));
    // A retry of everything.
    assert!(trigger_matches_egress_target_exit(&KernelNetlinkRecoveryTrigger::default(), "wan2", true));
    assert!(trigger_matches_egress_target_exit(&new_kernel_netlink_recovery_trigger("netlink"), "wan2", true));

    let exits = BTreeMap::from([("wan2".to_string(), true), ("ppp0".to_string(), false)]);
    assert_eq!(kernel_netlink_trigger_egress_target_exits(&addr_trigger(IP_FAMILY_IPV4, &["wan2", "ppp0"]), &exits), set(&["ppp0", "wan2"]));
    assert_eq!(kernel_netlink_trigger_egress_target_exits(&neighbor_trigger("wan2", 7), &exits), set(&[]));

    // Index lookups only where they can matter.
    let mut neighbor_by_index = new_kernel_netlink_recovery_trigger("neighbor");
    neighbor_by_index.add_link_index(7);
    assert!(!egress_target_exits_need_link_names(&neighbor_by_index, &BTreeMap::from([("wan2".to_string(), true)])));
    assert!(egress_target_exits_need_link_names(&neighbor_by_index, &exits));
    assert!(egress_target_exits_need_link_names(&link_trigger("wan2", 7), &exits));
    assert!(!egress_target_exits_need_link_names(&addr_trigger(IP_FAMILY_IPV4, &["wan2"]), &exits));
    assert!(!egress_target_exits_need_link_names(&link_trigger("wan2", 7), &BTreeMap::new()));
}

// The exit of an egress target that no rule or Egress NAT uses: a link
// change refreshes its targets in place, again within the debounce window.
#[test]
fn link_change_on_an_egress_target_exit_refreshes_its_targets() {
    let (pm, rt) = pm_with_egress_targets(&[("wan2", true), ("ppp0", false)]);
    pm.handle_kernel_netlink_recovery_trigger(link_trigger("wan2", 7));
    assert_eq!(*rt.refreshes.lock(), vec![set(&["wan2"])]);
    {
        let st = pm.state.lock();
        assert!(!st.redistribute.redistribute_pending, "a refresh in place needs no full redistribute");
        assert_eq!(st.kernel_retry.kernel_retry_count, 1);
        assert_eq!(st.kernel_retry.last_kernel_retry_reason, "egress_target_exits=wan2");
    }
    pm.handle_kernel_netlink_recovery_trigger(link_trigger("wan2", 7));
    assert_eq!(rt.refreshes.lock().len(), 2, "the second change within the debounce window was dropped");
}

#[test]
fn address_and_neighbour_events_refresh_the_exits_they_concern() {
    let (pm, rt) = pm_with_egress_targets(&[("wan2", true), ("ppp0", false)]);
    // An IPv4 address that went away or changed on the exit.
    pm.handle_kernel_netlink_recovery_trigger(addr_trigger(IP_FAMILY_IPV4, &["wan2"]));
    assert_eq!(*rt.refreshes.lock(), vec![set(&["wan2"])]);
    assert_eq!(pm.state.lock().kernel_retry.last_kernel_retry_reason, "egress_target_exits=wan2");
    // A neighbour on an exit whose target is down retries it; on one whose
    // targets run, nothing happens.
    pm.handle_kernel_netlink_recovery_trigger(neighbor_trigger("ppp0", 11));
    pm.handle_kernel_netlink_recovery_trigger(neighbor_trigger("wan2", 7));
    assert_eq!(*rt.refreshes.lock(), vec![set(&["wan2"]), set(&["ppp0"])]);
    assert_eq!(pm.state.lock().kernel_retry.kernel_retry_count, 2);
}

#[test]
fn events_on_other_interfaces_leave_egress_targets_alone() {
    let (pm, rt) = pm_with_egress_targets(&[("wan2", false)]);
    pm.handle_kernel_netlink_recovery_trigger(link_trigger("eth9", 8));
    pm.handle_kernel_netlink_recovery_trigger(addr_trigger(IP_FAMILY_IPV6, &["wan2"]));
    pm.handle_kernel_netlink_recovery_trigger(addr_trigger(IP_FAMILY_IPV4, &["lan0"]));
    pm.handle_kernel_netlink_recovery_trigger(neighbor_trigger("lan0", 3));
    assert!(rt.refreshes.lock().is_empty(), "refreshes = {:?}", rt.refreshes.lock());
    let st = pm.state.lock();
    assert_eq!(st.kernel_retry.kernel_retry_count, 0);
    assert!(!st.redistribute.redistribute_pending);
}

// A target that can run again only on new reply attachments (its exit was
// created again) waits for a full reconcile, which the refresh asks for.
#[test]
fn egress_target_needing_new_attachments_falls_back_to_full_redistribute() {
    let (pm, rt) = pm_with_egress_targets(&[("ppp0", false)]);
    rt.outcome.lock().needs_reconcile = true;
    pm.handle_kernel_netlink_recovery_trigger(link_trigger("ppp0", 12));
    assert_eq!(*rt.refreshes.lock(), vec![set(&["ppp0"])]);
    assert!(pm.state.lock().redistribute.redistribute_pending);
}

// Through the recovery loop: the queued refresh runs there.
#[test]
fn egress_target_refresh_runs_in_the_recovery_loop() {
    let (pm, rt) = pm_with_egress_targets(&[("wan2", true)]);
    let pm = Arc::new(pm);
    let stop = Arc::new(Latch::new());
    let wake = Arc::new(Notify::new());
    {
        let mut st = pm.state.lock();
        st.kernel_netlink.kernel_netlink_stop = Some(stop.clone());
        st.kernel_netlink.kernel_netlink_recover_wake = Some(wake.clone());
    }
    pm.handle_kernel_netlink_recovery_trigger(addr_trigger(IP_FAMILY_IPV4, &["wan2"]));
    assert!(rt.refreshes.lock().is_empty(), "the refresh ran before the loop did");
    assert!(pm.state.lock().kernel_netlink.kernel_netlink_recover_pending);
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let task = runtime.spawn(pm.clone().run_kernel_netlink_recovery_loop(stop.clone(), wake));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while rt.refreshes.lock().is_empty() {
        assert!(std::time::Instant::now() < deadline, "the recovery loop did not refresh the egress targets in time");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(*rt.refreshes.lock(), vec![set(&["wan2"])]);
    stop.close();
    runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(1), task).await }).expect("the loop did not exit").unwrap();
}
