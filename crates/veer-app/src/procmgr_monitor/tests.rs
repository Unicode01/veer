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
