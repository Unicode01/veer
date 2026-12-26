//! Port of procmgr_monitor_test.go, with monitor passes over workers in
//! their retry, stale and draining states.

use std::collections::BTreeMap;
use std::time::Duration;

use super::*;
use crate::model::{Rule, RuleStatsReport};
use crate::procmgr::{WORKER_CONTROL_STALE_TIMEOUT, WORKER_RETRY_BASE_DELAY};
use crate::procmgr_ipc::test_pipe::pipe;

// TestScheduleKernelDegradedIdleRebuildCheckThrottlesHealthyRuntime.
#[test]
fn schedule_kernel_degraded_idle_rebuild_check_throttles() {
    let now = GoTime::unix(1_700_000_000, 0);
    let (due, checked_at) = schedule_kernel_degraded_idle_rebuild_check(&GoTime::default(), &now, true);
    assert!(due && checked_at.equal(&now));
    let (due, next) = schedule_kernel_degraded_idle_rebuild_check(&checked_at, &now.add(KERNEL_DEGRADED_REBUILD_COOLDOWN - GoDuration::MILLISECOND), true);
    assert!(!due && next.equal(&checked_at));
    let want = now.add(KERNEL_DEGRADED_REBUILD_COOLDOWN);
    let (due, next) = schedule_kernel_degraded_idle_rebuild_check(&checked_at, &want, true);
    assert!(due && next.equal(&want));
}

// TestScheduleKernelDegradedIdleRebuildCheckSkipsMissingRuntime.
#[test]
fn schedule_kernel_degraded_idle_rebuild_check_skips_missing_runtime() {
    let last = GoTime::unix(1_700_000_000, 0);
    let (due, checked_at) = schedule_kernel_degraded_idle_rebuild_check(&last, &last.add(KERNEL_DEGRADED_REBUILD_COOLDOWN * 2), false);
    assert!(!due && checked_at.equal(&last));
}

#[test]
fn monitor_pass_retries_drops_stale_controls_and_stops_drained_workers() {
    let pm = Arc::new(ProcessManager::bare());
    let (server, client) = pipe();
    let (stale_server, _stale_client) = pipe();
    let reader = std::thread::spawn(move || client.read_line());
    let stale = WorkerConn::new(stale_server);
    let past = GoTime::now().add(-WORKER_CONTROL_STALE_TIMEOUT - GoDuration::SECOND);
    {
        let mut st = pm.state.lock();
        // An errored, connected slot whose retry is due gets its config again.
        st.workers.rule_workers.insert(
            0,
            WorkerInfo {
                rules: vec![Rule { id: 1, ..Default::default() }],
                conn: Some(WorkerConn::new(server)),
                errored: true,
                retry_count: 1,
                next_retry: GoTime::now().add(-WORKER_RETRY_BASE_DELAY),
                last_message_at: GoTime::now(),
                ..Default::default()
            },
        );
        // A silent connection is dropped.
        st.workers.rule_workers.insert(1, WorkerInfo { rules: vec![Rule { id: 2, ..Default::default() }], conn: Some(stale.clone()), last_message_at: past, ..Default::default() });
        // A drained worker is stopped, one still busy is kept.
        st.workers.draining_workers.push(WorkerInfo { kind: WORKER_KIND_RULE.into(), draining: true, ..Default::default() });
        st.workers.draining_workers.push(WorkerInfo {
            kind: WORKER_KIND_RULE.into(),
            draining: true,
            running: true,
            active_rule_ids: vec![3],
            rule_stats: BTreeMap::from([(3, RuleStatsReport { rule_id: 3, active_conns: 1, ..Default::default() })]),
            last_start: GoTime::now(),
            ..Default::default()
        });
        // A draining shared proxy never reports running; it ends by itself
        // once its connections did, and is kept until then.
        st.workers.draining_workers.push(WorkerInfo { kind: WORKER_KIND_SHARED.into(), draining: true, last_start: GoTime::now(), ..Default::default() });
    }
    assert!(pm.monitor_pass());
    let line = reader.join().unwrap().unwrap_or_default();
    assert!(line.contains(r#""type":"config""#), "retried config = {line:?}");
    let st = pm.state.lock();
    assert!(stale.is_closed() && st.workers.rule_workers[&1].conn.is_none());
    let kept: Vec<&str> = st.workers.draining_workers.iter().map(|dw| dw.kind.as_str()).collect();
    assert_eq!(kept, [WORKER_KIND_RULE, WORKER_KIND_SHARED]);
    assert!(!st.workers.rule_workers[&0].next_retry.is_zero());
    drop(st);
    pm.begin_shutdown();
    assert!(!pm.monitor_pass(), "a pass after shutdown stops the loop");
}

/// A manager state where every periodic item just ran at `now` and nothing
/// needs the 2 s pass.
fn settled_state(now: &GoTime) -> PmState {
    let mut st = PmState::default();
    st.kernel.kernel_maintenance_at = now.clone();
    st.kernel.kernel_attachment_check_at = now.clone();
    st.kernel.kernel_degraded_check_at = now.clone();
    st.managed.managed_runtime_drift_check_at = now.clone();
    st.plugin_catalog.plugin_catalog_check_at = now.clone();
    st.plugin_reconcile.plugin_probation_check_at = now.clone();
    st.plugin_reconcile.plugin_probation_idle = Some((crate::plugin_package_trust::plugin_package_state_generation(), now.clone()));
    st
}

const MAINTENANCE: Option<GoDuration> = Some(GoDuration::from_secs(10));

#[test]
fn an_idle_monitor_sleeps_until_the_next_item_is_due() {
    let now = GoTime::now();
    let st = settled_state(&now);
    assert_eq!(st.monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), GoDuration::from_secs(10), "kernel maintenance is next");
    assert_eq!(st.monitor_next_delay_locked(&now, None, false, true, false), MONITOR_IDLE_MAX, "without a kernel runtime only the cap is left");
    // Halfway to the attachment check it is the next item.
    let mut st = settled_state(&now);
    st.kernel.kernel_maintenance_at = now.add(GoDuration::from_secs(-9));
    st.kernel.kernel_attachment_check_at = now.add(GoDuration::from_secs(-11));
    assert_eq!(st.monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), MONITOR_INTERVAL, "a due item never brings passes closer than 2 s");
    st.kernel.kernel_maintenance_at = now.clone();
    assert_eq!(st.monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), GoDuration::from_secs(4));
    // Every item that was never run is due at once.
    assert_eq!(PmState::default().monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), MONITOR_INTERVAL);
}

#[test]
fn the_monitor_keeps_the_2s_pass_while_something_needs_it() {
    let now = GoTime::now();
    let fast = |st: &PmState, plugins: bool| st.monitor_next_delay_locked(&now, MAINTENANCE, plugins, true, false) == MONITOR_INTERVAL;
    let mut st = settled_state(&now);
    st.workers.rule_workers.insert(0, WorkerInfo { rules: vec![Rule { id: 1, ..Default::default() }], ..Default::default() });
    assert!(fast(&st, false), "rule workers");
    let mut st = settled_state(&now);
    st.workers.rule_workers.insert(0, WorkerInfo::default());
    assert!(!fast(&st, false), "an empty rule slot is not watched");
    let mut st = settled_state(&now);
    st.workers.shared_proxy = Some(WorkerInfo::default());
    assert!(fast(&st, false), "the shared proxy");
    let mut st = settled_state(&now);
    st.workers.draining_workers.push(WorkerInfo { kind: WORKER_KIND_RULE.into(), draining: true, ..Default::default() });
    assert!(fast(&st, false), "draining workers");
    let mut st = settled_state(&now);
    st.kernel.kernel_pressure_snapshot.active = true;
    assert!(fast(&st, false), "kernel pressure");
    let mut st = settled_state(&now);
    st.kernel.kernel_pressure_snapshot.level = crate::kernel_runtime_pressure::KernelRuntimePressureLevel::Hold;
    assert!(fast(&st, false), "a pressure level");
    let st = settled_state(&now);
    assert!(fast(&st, true), "a plugin directory without a watch is scanned every 2 s");
    let mut st = settled_state(&now);
    st.plugin_catalog.plugin_catalog_scan_running = true;
    assert!(fast(&st, true), "a scan in flight");
}

#[test]
fn the_monitor_wakes_for_retries_rechecks_and_stats() {
    let now = GoTime::now();
    let delay = |st: &PmState, watched: bool, dirty: bool| st.monitor_next_delay_locked(&now, None, false, watched, dirty);
    // Without netlink events, or after a change, the drift check is every 10 s.
    let mut st = settled_state(&now);
    st.managed.managed_runtime_drift_check_at = now.add(GoDuration::from_secs(-3));
    assert_eq!(delay(&st, true, false), MONITOR_IDLE_MAX);
    assert_eq!(delay(&st, false, false), GoDuration::from_secs(7));
    assert_eq!(delay(&st, true, true), GoDuration::from_secs(7));
    // A failed plugin reconcile is retried when its delay ends.
    let mut st = settled_state(&now);
    st.plugin_reconcile.plugin_reconcile_last_error = "plugin failed".into();
    st.plugin_reconcile.plugin_reconcile_next_retry_at = now.add(GoDuration::from_secs(6));
    assert_eq!(delay(&st, true, false), GoDuration::from_secs(6));
    // A scheduled inventory recheck.
    let mut st = settled_state(&now);
    st.inventory.network_inventory_stable_recheck_at = now.add(GoDuration::from_secs(5));
    assert_eq!(delay(&st, true, false), GoDuration::from_secs(5));
    // A probation in progress is checked every 5 s.
    let mut st = settled_state(&now);
    st.plugin_reconcile.plugin_probation_idle = None;
    assert_eq!(delay(&st, true, false), GoDuration::from_secs(5));
    // Kernel stats refresh every 5 s while someone reads them.
    let mut st = settled_state(&now);
    st.kernel.kernel_rules.insert(1, true);
    st.kernel_stats.kernel_stats_demand_at = now.clone();
    st.kernel_stats.kernel_stats_at = now.add(GoDuration::from_secs(-2));
    assert_eq!(st.monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), GoDuration::from_secs(3));
    st.kernel_stats.kernel_stats_demand_at = now.add(-crate::procmgr::KERNEL_STATS_DEMAND_WINDOW - GoDuration::SECOND);
    assert_eq!(st.monitor_next_delay_locked(&now, MAINTENANCE, false, true, false), GoDuration::from_secs(10), "no reader, no refresh");
}

#[test]
fn a_monitor_wake_ends_the_wait() {
    let wake = Arc::new(MonitorWake::default());
    let seen = wake.generation();
    let start = Instant::now();
    assert_eq!(wake.wait_until(seen, start + Duration::from_millis(30)), seen, "no wake: the wait times out");
    assert!(start.elapsed() >= Duration::from_millis(30), "the wait ended early");
    let waker = wake.clone();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        waker.wake();
    });
    let start = Instant::now();
    assert_ne!(wake.wait_until(seen, start + Duration::from_secs(10)), seen);
    assert!(start.elapsed() < Duration::from_secs(5), "the wake did not end the wait");
    thread.join().unwrap();
    // A wake before the wait counts too.
    let seen = wake.generation();
    wake.wake();
    assert_ne!(wake.wait_until(seen, Instant::now() + Duration::from_secs(10)), seen);
}

#[test]
fn monitor_loop_ends_on_shutdown() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let pm = Arc::new(ProcessManager::bare());
    let task = runtime.spawn(pm.clone().monitor_loop());
    std::thread::sleep(Duration::from_millis(20));
    pm.begin_shutdown();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(2), task).await }).expect("the monitor did not end").unwrap();
    assert!(pm.monitor_done.is_closed());
}

/// A kernel runtime whose plugin hooks run where the test says.
#[derive(Default)]
struct HookLinksRuntime(Mutex<PluginHookLinks>);

impl crate::kernel_runtime::KernelRuleRuntime for HookLinksRuntime {
    fn available(&self) -> (bool, String) {
        (true, "ready".into())
    }
    fn reconcile(&self, _rules: &[Rule]) -> anyhow::Result<crate::kernel_runtime::KernelRuleApplyResults> {
        Ok(Default::default())
    }
    fn snapshot_stats(&self) -> anyhow::Result<crate::kernel_runtime::KernelRuleStatsSnapshot> {
        Ok(Default::default())
    }
    fn maintain(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        BTreeMap::new()
    }
    fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn plugin_hook_links(&self) -> PluginHookLinks {
        self.0.lock().clone()
    }
}

/// `names` hooked by one plugin that runs on `hooked`, where `links` exist.
fn hook_links(names: &[&str], hooked: &[i64], links: &[(&str, i64)]) -> PluginHookLinks {
    let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
    let mut out = PluginHookLinks::default();
    out.add(&names, |index| hooked.contains(&index), |name| links.iter().find(|(link, _)| *link == name).map(|(_, index)| *index));
    out
}

#[test]
fn an_interface_only_a_plugin_hook_uses_is_hooked_again_once_it_is_back() {
    let runtime = Arc::new(HookLinksRuntime::default());
    let pm = Arc::new(ProcessManager { kernel_runtime: Some(runtime.clone()), ..ProcessManager::bare() });
    // The pass of the monitor that a change of the link brings; whether it
    // asks for a full re-evaluation.
    let pass = |links: PluginHookLinks| {
        *runtime.0.lock() = links;
        {
            let mut st = pm.state.lock();
            st.redistribute.redistribute_pending = false;
            st.kernel.kernel_attachment_check_at = GoTime::default();
        }
        assert!(pm.monitor_pass());
        pm.state.lock().redistribute.redistribute_pending
    };
    let names = ["eth0", "wg0"];
    assert!(!pass(hook_links(&names, &[2, 5], &[("eth0", 2), ("wg0", 5)])), "both are hooked");
    assert!(!pass(hook_links(&names, &[2, 5], &[("eth0", 2)])), "wg0 is gone: nothing to hook");
    // It is made again, with another ifindex.
    let back = hook_links(&names, &[2, 5], &[("eth0", 2), ("wg0", 9)]);
    assert!(pass(back.clone()));
    assert!(!pass(back.clone()), "asked for once: what stopped it may stay");
    pm.state.lock().kernel.unhooked_links_at = GoTime::now().add(GoDuration(-PLUGIN_HOOK_RETRY_EVERY.0));
    assert!(pass(back), "and again after a while");
    // Made again before that worked: news.
    assert!(pass(hook_links(&names, &[2, 5], &[("eth0", 2), ("wg0", 10)])));
    assert!(!pass(hook_links(&names, &[2, 10], &[("eth0", 2), ("wg0", 10)])), "hooked");
    // Gone and back once more, on the ifindex of the last request.
    assert!(pass(hook_links(&names, &[2], &[("eth0", 2), ("wg0", 10)])));
}

#[test]
fn a_change_of_a_hooked_interface_brings_the_check_forward() {
    let pm = ProcessManager { kernel_runtime: Some(Arc::new(HookLinksRuntime::default())), ..ProcessManager::bare() };
    pm.state.lock().kernel.plugin_hook_links = ["Wg0".to_string()].into();
    let changed = |name: &str| {
        let before = pm.monitor_wake.generation();
        // What an event of the link itself carries.
        let mut trigger = crate::procmgr_kernel_netlink::new_kernel_netlink_recovery_trigger("link");
        trigger.add_link_neighbor_interface(name);
        pm.handle_kernel_netlink_recovery_trigger(trigger);
        pm.monitor_wake.generation() != before
    };
    assert!(!changed("eth7"), "no plugin hook on it");
    assert!(changed("Wg0"));
}
