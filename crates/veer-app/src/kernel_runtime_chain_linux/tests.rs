//! kernel_runtime_chain_test.go, with the ordered runtime's other methods
//! (stats, assignments, support, retained assignments, the views of its
//! optional interfaces).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{anyhow, Result};

use super::*;
use crate::gosync::Mutex;
use crate::kernel_runtime::{KernelRuleStats, KernelRuleStatsSnapshot};

/// Go `mockKernelRuntime`.
#[derive(Default)]
struct MockKernelRuntime {
    available: bool,
    reason: String,
    reconcile_result: KernelRuleApplyResults,
    reconcile_err: Option<String>,
    assignments: BTreeMap<i64, String>,
    stats: BTreeMap<u32, KernelRuleStats>,
    supports: Option<(bool, String)>,
    reconcile_calls: Mutex<Vec<Vec<Rule>>>,
}

impl KernelRuleRuntime for MockKernelRuntime {
    fn available(&self) -> (bool, String) {
        (self.available, self.reason.clone())
    }

    fn reconcile(&self, rules: &[Rule]) -> Result<KernelRuleApplyResults> {
        self.reconcile_calls.lock().push(rules.to_vec());
        if rules.is_empty() {
            return Ok(KernelRuleApplyResults::new());
        }
        match &self.reconcile_err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(self.reconcile_result.clone()),
        }
    }

    fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
        Ok(KernelRuleStatsSnapshot { by_rule_id: self.stats.clone() })
    }

    fn maintain(&self) -> Result<()> {
        Ok(())
    }

    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        self.assignments.clone()
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        self.supports.as_ref().map(|_| self as &dyn KernelRuleSupportRuntime)
    }
}

impl KernelRuleSupportRuntime for MockKernelRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        self.supports.clone().unwrap_or_default()
    }
}

fn ordered(xdp: &Arc<MockKernelRuntime>, tc: &Arc<MockKernelRuntime>) -> OrderedKernelRuleRuntime {
    OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_XDP.into(), rt: xdp.clone() },
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: tc.clone() },
    ])
}

fn rule(id: i64) -> Rule {
    Rule { id, ..Default::default() }
}

/// Go `assertReconcileCallPrefix`: the calls start with the wanted rule IDs;
/// only empty cleanup calls may follow.
fn assert_reconcile_call_prefix(got: &[Vec<Rule>], want: &[&[i64]]) {
    assert!(got.len() >= want.len(), "reconcile calls = {got:?}, want at least {} call(s)", want.len());
    for (i, want_ids) in want.iter().enumerate() {
        let ids: Vec<i64> = got[i].iter().map(|rule| rule.id).collect();
        assert_eq!(ids, want_ids.to_vec(), "reconcile calls[{i}]");
    }
    for (i, call) in got.iter().enumerate().skip(want.len()) {
        assert!(call.is_empty(), "reconcile calls[{i}] = {call:?}, want only optional empty cleanup calls after primary requests");
    }
}

// TestOrderedKernelRuleRuntimeFallsBackToTC.
#[test]
fn ordered_kernel_rule_runtime_falls_back_to_tc() {
    let xdp = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::error("xdp dataplane currently supports only transparent rules"))].into(),
        ..Default::default()
    });
    let tc = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_TC))].into(),
        assignments: [(1, KERNEL_ENGINE_TC.to_string())].into(),
        ..Default::default()
    });
    let rt = ordered(&xdp, &tc);
    let results = rt.reconcile(&[rule(1)]).unwrap();
    assert_eq!(results[&1], KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
    assert_reconcile_call_prefix(&xdp.reconcile_calls.lock(), &[&[1]]);
    assert_reconcile_call_prefix(&tc.reconcile_calls.lock(), &[&[1]]);
    assert_eq!(rt.snapshot_assignments(), [(1, KERNEL_ENGINE_TC.to_string())].into());
    assert!(!rt.core_engine_pinned_to_tc());
}

// TestOrderedKernelRuleRuntimeSelectsTCWhenXDPUnavailable.
#[test]
fn ordered_kernel_rule_runtime_selects_tc_when_xdp_unavailable() {
    let xdp = Arc::new(MockKernelRuntime { available: false, reason: "xdp unavailable".into(), ..Default::default() });
    let tc = Arc::new(MockKernelRuntime { available: true, reason: "tc ready".into(), ..Default::default() });
    let rt = ordered(&xdp, &tc);
    assert_eq!(rt.available(), (true, "selected tc kernel engine: tc ready (skipped: xdp=xdp unavailable)".to_string()));

    let none = OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_XDP.into(), rt: xdp.clone() },
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: Arc::new(MockKernelRuntime::default()) },
    ]);
    assert_eq!(none.available(), (false, "no kernel dataplane engines available: xdp=xdp unavailable; tc=unavailable".to_string()));
    assert_eq!(OrderedKernelRuleRuntime::with_entries(vec![]).available(), (false, "no kernel dataplane engines configured".to_string()));
    let ready = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry {
        name: KERNEL_ENGINE_TC.into(),
        rt: Arc::new(MockKernelRuntime { available: true, ..Default::default() }),
    }]);
    assert_eq!(ready.available(), (true, "selected tc kernel engine: ready".to_string()));
}

// TestOrderedKernelRuleRuntimeReconcileRetainingAssignmentsKeepsPinnedOwnersOffHigherPriorityEngine.
#[test]
fn ordered_kernel_rule_runtime_reconcile_retaining_assignments_keeps_pinned_owners_off_higher_priority_engine() {
    let xdp = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(2, KernelRuleApplyResult::error("xdp neighbor missing"))].into(),
        ..Default::default()
    });
    let tc = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_TC)), (2, KernelRuleApplyResult::running(KERNEL_ENGINE_TC))].into(),
        assignments: [(1, KERNEL_ENGINE_TC.to_string()), (2, KERNEL_ENGINE_TC.to_string())].into(),
        ..Default::default()
    });
    let rt = ordered(&xdp, &tc);
    let retained: BTreeMap<String, Vec<Rule>> = [(KERNEL_ENGINE_TC.to_string(), vec![rule(1)])].into();
    let results = rt.as_retained_assignment().unwrap().reconcile_retaining_assignments(&retained, &[rule(2)]).unwrap();
    assert_reconcile_call_prefix(&xdp.reconcile_calls.lock(), &[&[2]]);
    assert_reconcile_call_prefix(&tc.reconcile_calls.lock(), &[&[1, 2]]);
    assert_eq!(results[&2], KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
    assert!(!results.contains_key(&1), "the retained rule is no new result");
}

#[test]
fn ordered_kernel_rule_runtime_reports_every_engine_failure() {
    let xdp = Arc::new(MockKernelRuntime { available: false, reason: String::new(), ..Default::default() });
    let tc = Arc::new(MockKernelRuntime { available: true, reconcile_err: Some("load failed".into()), ..Default::default() });
    let rt = ordered(&xdp, &tc);
    let results = rt.reconcile(&[rule(5)]).unwrap();
    assert_eq!(results[&5].error, "xdp unavailable: unavailable; tc: load failed");
    // The unavailable engine was cleaned up with an empty request.
    assert_reconcile_call_prefix(&xdp.reconcile_calls.lock(), &[]);
    assert!(!xdp.reconcile_calls.lock().is_empty());

    let silent = Arc::new(MockKernelRuntime { available: true, ..Default::default() });
    let rt = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: silent }]);
    assert_eq!(rt.reconcile(&[rule(6)]).unwrap()[&6].error, "tc: rule was not accepted by the engine");
    assert_eq!(
        OrderedKernelRuleRuntime::with_entries(vec![]).reconcile(&[rule(7)]).unwrap()[&7].error,
        "no kernel dataplane engines accepted the rule"
    );
}

#[test]
fn retained_assignments_fail_when_their_engine_cannot_keep_them() {
    let tc = Arc::new(MockKernelRuntime { available: false, reason: " ".into(), ..Default::default() });
    let rt = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: tc }]);
    let retained: BTreeMap<String, Vec<Rule>> = [(KERNEL_ENGINE_TC.to_string(), vec![rule(1)])].into();
    let err = rt.reconcile_retaining_assignments_with_optional_plugin_catalog(&retained, &[], None).unwrap_err();
    assert_eq!(format!("{err:#}"), "retained tc kernel assignments became unavailable: unavailable");

    let tc = Arc::new(MockKernelRuntime { available: true, reconcile_result: [(1, KernelRuleApplyResult::error("gone"))].into(), ..Default::default() });
    let rt = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: tc }]);
    let err = rt.reconcile_retaining_assignments_with_optional_plugin_catalog(&retained, &[], None).unwrap_err();
    assert_eq!(format!("{err:#}"), "retained tc kernel rule 1 could not be preserved: gone");

    // Rules retained on an engine the reconcile does not use become new
    // rules, first.
    let entries = vec![OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: Arc::new(MockKernelRuntime::default()) }];
    let retained: BTreeMap<String, Vec<Rule>> = [(KERNEL_ENGINE_XDP.to_string(), vec![rule(3)]), (KERNEL_ENGINE_TC.to_string(), vec![rule(4)])].into();
    let (kept, rules) = retained_kernel_assignments_for_runtime_entries(&entries, &retained, &[rule(5)]);
    assert_eq!(kept.keys().cloned().collect::<Vec<_>>(), vec![KERNEL_ENGINE_TC.to_string()]);
    assert_eq!(rules.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 5]);
}

#[test]
fn ordered_kernel_rule_runtime_sums_stats_and_asks_every_engine_for_support() {
    let stats = |tcp, bytes| KernelRuleStats { tcp_active_conns: tcp, bytes_in: bytes, ..Default::default() };
    let xdp = Arc::new(MockKernelRuntime {
        stats: [(1, stats(1, 10))].into(),
        supports: Some((false, " ".into())),
        ..Default::default()
    });
    let tc = Arc::new(MockKernelRuntime {
        stats: [(1, stats(2, 5)), (2, stats(1, 1))].into(),
        supports: Some((false, "tc says no".into())),
        ..Default::default()
    });
    let rt = ordered(&xdp, &tc);
    let snapshot = rt.snapshot_stats().unwrap();
    assert_eq!(snapshot.by_rule_id[&1], stats(3, 15));
    assert_eq!(snapshot.by_rule_id[&2], stats(1, 1));
    let (supported, reason) = rt.as_rule_support().unwrap().supports_rule(&rule(1));
    assert!(!supported);
    assert_eq!(reason, "xdp: rule was not accepted by the engine; tc: tc says no");

    let plain = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry { name: "tc".into(), rt: Arc::new(MockKernelRuntime::default()) }]);
    assert_eq!(plain.as_rule_support().unwrap().supports_rule(&rule(1)), (false, "kernel dataplane could not evaluate rule eligibility".to_string()));
    assert!(plain.maintain().is_ok() && plain.close().is_ok());
    assert!(!plain.as_reconcile_progress().unwrap().reconcile_in_progress());
    assert!(!plain.as_path_hold_releaser().unwrap().take_kernel_path_hold_release());
}

#[test]
fn static_unavailable_runtime_fails_every_rule() {
    let rt = StaticUnavailableKernelRuleRuntime { reason: "no supported kernel dataplane engines configured".into() };
    let results = rt.reconcile(&[rule(1), rule(2)]).unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[&2].error, "no supported kernel dataplane engines configured");
    assert_eq!(rt.available(), (false, "no supported kernel dataplane engines configured".to_string()));
    assert!(rt.snapshot_assignments().is_empty() && rt.snapshot_stats().unwrap().by_rule_id.is_empty());
    assert_eq!(rt.as_rule_support().unwrap().supports_rule(&rule(1)).0, false);
    let none = new_ordered_kernel_rule_runtime(&["bogus".to_string()], None);
    // An unknown name normalizes to the default order (tc).
    assert!(none.as_ordered_view().is_some());
}

#[test]
fn failure_reasons_follow_go() {
    let failed = KernelRuleApplyResult::error("why");
    assert_eq!(kernel_runtime_reconcile_failure_reason(Some(&failed), Some(&anyhow!("err"))), "why");
    assert_eq!(kernel_runtime_reconcile_failure_reason(Some(&KernelRuleApplyResult::default()), Some(&anyhow!("err"))), "err");
    assert_eq!(kernel_runtime_reconcile_failure_reason(None, None), "rule was not accepted by the engine");
    assert!(kernel_runtime_failure_results(&[], "x").is_empty());
}

#[test]
fn plugin_map_methods_without_controllers_are_not_loaded() {
    let rt = OrderedKernelRuleRuntime::with_entries(vec![OrderedKernelRuntimeEntry { name: "tc".into(), rt: Arc::new(MockKernelRuntime::default()) }]);
    let err = rt.get_plugin_map_value("p", "o", "m", &[1]).unwrap_err();
    assert!(is_plugin_runtime_target_not_loaded(&err));
    assert_eq!(format!("{err:#}"), "plugin runtime target is not loaded");
    assert!(is_plugin_runtime_target_not_loaded(&rt.clear_plugin_map("p", "o", "m").unwrap_err()));
}

// ---- the TC plugin hooks pin the core engine to TC (kernel_runtime_plugin_pipeline_linux_test.go) ----

/// Go `assertKernelRuntimeOnlyCleanupCalls`.
fn assert_kernel_runtime_only_cleanup_calls(got: &[Vec<Rule>]) {
    assert!(!got.is_empty(), "reconcile calls = none, want at least one cleanup call");
    for (i, call) in got.iter().enumerate() {
        assert!(call.is_empty(), "reconcile calls[{i}] = {call:?}, want cleanup-only empty calls");
    }
}

fn ordered_with_tc_plugin_hooks(xdp: &Arc<MockKernelRuntime>, tc: &Arc<MockKernelRuntime>) -> (OrderedKernelRuleRuntime, PluginCatalog) {
    let mut rt = ordered(xdp, tc);
    rt.cfg = Some(Arc::new(crate::kernel_plugin_pipeline_linux::tests::enabled_config()));
    let catalog = crate::kernel_plugin_pipeline_linux::tests::catalog(vec![crate::kernel_plugin_pipeline_linux::tests::stable_tc_hook_plugin_for_order_test()]);
    (rt, catalog)
}

// TestOrderedKernelRuntimeDoesNotFallbackToXDPWhenRuntimeTCPluginHooksActive.
#[test]
fn ordered_kernel_runtime_does_not_fallback_to_xdp_when_runtime_tc_plugin_hooks_active() {
    let xdp = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_XDP))].into(),
        ..Default::default()
    });
    let tc = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::error("tc attach failed"))].into(),
        ..Default::default()
    });
    let (rt, catalog) = ordered_with_tc_plugin_hooks(&xdp, &tc);
    let results = rt.reconcile_with_plugin_catalog(&[Rule { id: 1, enabled: true, ..Default::default() }], &catalog).unwrap();
    let result = &results[&1];
    assert!(
        !result.running && result.engine != KERNEL_ENGINE_XDP && result.error.contains("tc attach failed"),
        "rule result = {result:?}, want tc failure without xdp bypass"
    );
    assert_kernel_runtime_only_cleanup_calls(&xdp.reconcile_calls.lock());
    assert_reconcile_call_prefix(&tc.reconcile_calls.lock(), &[&[1]]);
}

// TestOrderedKernelRuntimeMigratesRetainedXDPAssignmentsWhenRuntimeTCPluginHooksActive.
#[test]
fn ordered_kernel_runtime_migrates_retained_xdp_assignments_when_runtime_tc_plugin_hooks_active() {
    let xdp = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_XDP))].into(),
        assignments: [(1, KERNEL_ENGINE_XDP.to_string())].into(),
        ..Default::default()
    });
    let tc = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_TC)), (2, KernelRuleApplyResult::running(KERNEL_ENGINE_TC))].into(),
        assignments: [(1, KERNEL_ENGINE_TC.to_string()), (2, KERNEL_ENGINE_TC.to_string())].into(),
        ..Default::default()
    });
    let (rt, catalog) = ordered_with_tc_plugin_hooks(&xdp, &tc);
    let retained: BTreeMap<String, Vec<Rule>> = [(KERNEL_ENGINE_XDP.to_string(), vec![Rule { id: 1, enabled: true, ..Default::default() }])].into();
    let results = rt
        .reconcile_retaining_assignments_with_plugin_catalog(&retained, &[Rule { id: 2, enabled: true, ..Default::default() }], &catalog)
        .unwrap();
    for id in [1, 2] {
        let result = &results[&id];
        assert!(result.running && result.engine == KERNEL_ENGINE_TC, "rule {id} result = {result:?}, want migrated/running tc");
    }
    assert_kernel_runtime_only_cleanup_calls(&xdp.reconcile_calls.lock());
    assert_reconcile_call_prefix(&tc.reconcile_calls.lock(), &[&[1, 2]]);
}
