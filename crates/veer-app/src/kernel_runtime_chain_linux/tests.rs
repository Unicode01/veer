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

// A transparent forward TC keeps: the Egress NAT its backend's replies meet
// goes to TC as well without XDP being asked, another interface's does not;
// with TC first the Egress NAT is XDP's when TC does not take it.
#[test]
fn retained_transparent_forwards_keep_their_egress_nat_off_xdp() {
    let forward = Rule { id: 1, out_interface: "lan-a".into(), out_ip: "192.0.2.9".into(), protocol: "tcp".into(), transparent: true, ..Default::default() };
    let nat = |id: i64, inside: &str| Rule { id, in_interface: inside.into(), protocol: "tcp".into(), kernel_mode: "egress_nat".into(), ..Default::default() };
    let retained: BTreeMap<String, Vec<Rule>> = [(KERNEL_ENGINE_TC.to_string(), vec![forward])].into();
    let running = |ids: &[i64], engine: &str| ids.iter().map(|&id| (id, KernelRuleApplyResult::running(engine))).collect::<KernelRuleApplyResults>();

    let xdp = Arc::new(MockKernelRuntime { available: true, reconcile_result: running(&[2, 3], KERNEL_ENGINE_XDP), ..Default::default() });
    let tc = Arc::new(MockKernelRuntime { available: true, reconcile_result: running(&[1, 2, 3], KERNEL_ENGINE_TC), ..Default::default() });
    let results = ordered(&xdp, &tc).as_retained_assignment().unwrap().reconcile_retaining_assignments(&retained, &[nat(2, "lan-a"), nat(3, "lan-b")]).unwrap();
    assert_reconcile_call_prefix(&xdp.reconcile_calls.lock(), &[&[3]]);
    assert_reconcile_call_prefix(&tc.reconcile_calls.lock(), &[&[1, 2]]);
    assert_eq!((results[&2].engine.as_str(), results[&3].engine.as_str()), (KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP));
    // Nothing is left for XDP; TC refuses it too: both reasons are given.
    let tc = Arc::new(MockKernelRuntime {
        available: true,
        reconcile_result: [(1, KernelRuleApplyResult::running(KERNEL_ENGINE_TC)), (2, KernelRuleApplyResult::error("no source address"))].into(),
        ..Default::default()
    });
    let results = ordered(&xdp, &tc).as_retained_assignment().unwrap().reconcile_retaining_assignments(&retained, &[nat(2, "lan-a")]).unwrap();
    assert!(results[&2].error.contains(XDP_EGRESS_NAT_TRANSPARENT_FORWARD_REASON) && results[&2].error.contains("no source address"), "{:?}", results[&2]);

    let xdp = Arc::new(MockKernelRuntime { available: true, reconcile_result: running(&[2], KERNEL_ENGINE_XDP), ..Default::default() });
    let tc_first = OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: tc.clone() },
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_XDP.into(), rt: xdp.clone() },
    ]);
    let results = tc_first.as_retained_assignment().unwrap().reconcile_retaining_assignments(&retained, &[nat(2, "lan-a")]).unwrap();
    assert_eq!(results[&2].engine, KERNEL_ENGINE_XDP);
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

/// A plugin whose hook has no interface yet attaches nothing, so without
/// rules the TC engine is drained in the same reconcile. What the hook waits
/// for stays known until no plugin has such a hook any more.
#[test]
fn a_drained_tc_engine_still_knows_what_a_plugin_hook_waits_for() {
    use crate::kernel_plugin_pipeline_linux::tests::{catalog, enabled_config, object, program, stable_tc_hook_plugin_for_order_test};
    use crate::kernel_runtime_hotrestart_linux::tests::{temp_dir, HotRestartTestEnv, ENV_LOCK};
    // The drain clears the TC engine's hot restart state.
    let _lock = ENV_LOCK.lock();
    let _env = HotRestartTestEnv::new(&temp_dir("drained-bpf"), &temp_dir("drained-state"));
    let dir = crate::db::test_support::TempDir::new();
    std::fs::write(dir.join("observer.o"), "never loaded").unwrap();
    let cfg = enabled_config();
    let xdp = Arc::new(MockKernelRuntime { available: true, ..Default::default() });
    let mut rt = OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_XDP.into(), rt: xdp.clone() },
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: Arc::new(new_tc_kernel_rule_runtime(Some(&cfg))) },
    ]);
    rt.cfg = Some(Arc::new(cfg));
    let bound = |name: &str| {
        let mut plugin = stable_tc_hook_plugin_for_order_test();
        plugin.root_dir = dir.0.to_string_lossy().into_owned();
        plugin.objects = vec![object("observer", "observer.o", "abc", vec![program("tc_observe", "tc/veer/pre_forward", KERNEL_ENGINE_TC)])].into();
        plugin.hooks[0].interfaces = vec![name.to_string()].into();
        catalog(vec![plugin])
    };
    let waits_for = |rt: &OrderedKernelRuleRuntime| rt.plugin_hook_links().names.into_iter().collect::<Vec<_>>();
    for name in ["veerabsent0", "veerabsent0", "veerabsent1"] {
        rt.reconcile_with_plugin_catalog(&[], &bound(name)).unwrap();
        assert_eq!(waits_for(&rt), [name]);
        assert!(rt.plugin_hook_links().unhooked.is_empty(), "it does not exist");
    }
    rt.reconcile_with_plugin_catalog(&[], &catalog(Vec::new())).unwrap();
    assert!(waits_for(&rt).is_empty(), "nobody waits any more");
    assert_kernel_runtime_only_cleanup_calls(&xdp.reconcile_calls.lock());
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

// With XDP first, a transparent forward XDP cannot run and the Egress NAT of
// its backend's interface end up on one engine: the backend answers the
// visitor's address, which an Egress NAT that does not know the connection
// takes for one of the backend's own and drops.
#[test]
#[ignore = "root: needs a forwarding topology and the wrapper's namespaces"]
fn root_transparent_forward_connects_whichever_engine_takes_it() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use crate::dataplane_perf_test_support::*;

    let topology = setup_dataplane_perf_topology();
    seed_dataplane_perf_neighbors(&topology);
    let (client_if, backend_if) = (topology.client_host_if.as_str(), topology.backend_host_if.as_str());
    let forward = Rule {
        id: 1,
        in_interface: client_if.into(),
        in_ip: DATAPLANE_PERF_FRONT_ADDR.into(),
        in_port: DATAPLANE_PERF_FRONT_PORT,
        out_interface: backend_if.into(),
        out_ip: DATAPLANE_PERF_BACKEND_ADDR.into(),
        out_port: DATAPLANE_PERF_BACKEND_PORT,
        protocol: "tcp".into(),
        transparent: true,
        enabled: true,
        ..Default::default()
    };
    let nat = Rule {
        id: 2,
        in_interface: backend_if.into(),
        in_ip: "0.0.0.0".into(),
        out_interface: client_if.into(),
        out_ip: "0.0.0.0".into(),
        protocol: "tcp".into(),
        kernel_mode: "egress_nat".into(),
        kernel_nat_type: crate::egress_nat::EGRESS_NAT_TYPE_SYMMETRIC.into(),
        enabled: true,
        ..Default::default()
    };
    let runtime = new_ordered_kernel_rule_runtime(&[KERNEL_ENGINE_XDP.to_string(), KERNEL_ENGINE_TC.to_string()], Some(&Config::default()));
    let listen = || TcpListener::bind((DATAPLANE_PERF_BACKEND_ADDR, DATAPLANE_PERF_BACKEND_PORT as u16)).expect("backend");
    let backend = spawn_in_named_netns(&topology.backend_ns, listen).join().unwrap();
    backend.set_nonblocking(true).unwrap();
    // One echo from the visitor, whose address the backend must see.
    let visit = |context: &str| {
        let visitor = spawn_in_named_netns(&topology.client_ns, || {
            let front = format!("{DATAPLANE_PERF_FRONT_ADDR}:{DATAPLANE_PERF_FRONT_PORT}").parse().unwrap();
            let mut conn = TcpStream::connect_timeout(&front, Duration::from_secs(4))?;
            conn.set_read_timeout(Some(Duration::from_secs(4)))?;
            conn.write_all(b"ping")?;
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).map(|()| buf)
        });
        while !visitor.is_finished() {
            if let Ok((mut conn, from)) = backend.accept() {
                assert_eq!(from.ip().to_string(), DATAPLANE_PERF_CLIENT_ADDR, "{context}: the backend sees the visitor");
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).and_then(|()| conn.write_all(&buf)).unwrap_or_else(|err| panic!("{context}: backend: {err}"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let answer = visitor.join().unwrap().unwrap_or_else(|err| panic!("{context}: visitor: {err}"));
        assert_eq!(&answer, b"ping", "{context}");
    };
    let engines = |context: &str| {
        let results = runtime.reconcile(&[nat.clone(), forward.clone()]).unwrap_or_else(|err| panic!("{context}: {err:#}"));
        [1, 2].map(|id| {
            assert!(results[&id].running, "{context}: rule {id} = {:?}", results[&id]);
            results[&id].engine.clone()
        })
    };

    // XDP wants to know the backend's MAC; TC asks the kernel.
    must_run_dataplane_perf_cmd(&["ip", "neigh", "del", DATAPLANE_PERF_BACKEND_ADDR, "dev", backend_if]);
    assert_eq!(engines("without a neighbour"), [KERNEL_ENGINE_TC, KERNEL_ENGINE_TC]);
    visit("without a neighbour");
    // With it both are XDP's.
    seed_dataplane_perf_neighbors(&topology);
    assert_eq!(engines("with a neighbour"), [KERNEL_ENGINE_XDP, KERNEL_ENGINE_XDP]);
    visit("with a neighbour");
    runtime.close().unwrap();
}
