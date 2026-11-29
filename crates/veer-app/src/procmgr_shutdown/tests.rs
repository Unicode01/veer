//! Port of procmgr_shutdown_test.go's TestStopAllSendsStopToWorkerConnections
//! and ipv6_assignment_runtime_test.go's TestStopAllClosesIPv6AssignmentRuntime,
//! with the step helpers. The hot-restart hand-off test
//! (procmgr_shutdown_linux_test.go) is in procmgr_live/tests.rs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::*;
use crate::procmgr_ipc::test_pipe::pipe;
use crate::procmgr_ipc::WorkerConn;

/// A manager whose background loops are done (Go's tests closed or left
/// nil the done channels).
pub(crate) fn stoppable() -> ProcessManager {
    let pm = ProcessManager::bare();
    for latch in [&pm.monitor_done, &pm.managed_runtime_reload_done, &pm.redistribute_done, &pm.plugin_repository_refresh_done] {
        latch.close();
    }
    pm
}

// TestStopAllSendsStopToWorkerConnections.
#[test]
fn stop_all_sends_stop_to_worker_connections() {
    let pm = stoppable();
    let (server, client) = pipe();
    let reader = std::thread::spawn(move || client.read_line());
    pm.state.lock().workers.rule_workers.insert(1, WorkerInfo { conn: Some(WorkerConn::new(server)), ..Default::default() });
    pm.stop_all();
    let line = reader.join().unwrap().unwrap_or_default();
    assert!(line.contains(r#""type":"stop""#), "stop line = {line:?}");
    let st = pm.state.lock();
    assert!(st.shutting_down && st.workers.rule_workers.is_empty());
}

#[derive(Default)]
struct CountingIpv6Runtime {
    close_calls: AtomicUsize,
}

impl crate::ipv6_assignment_runtime::Ipv6AssignmentRuntime for CountingIpv6Runtime {
    fn reconcile(&self, _items: &[crate::model::IPv6Assignment]) -> Result<()> {
        Ok(())
    }
    fn snapshot_stats(&self) -> std::collections::BTreeMap<i64, crate::ipv6_assignment_runtime::Ipv6AssignmentRuntimeStats> {
        Default::default()
    }
    fn close(&self) -> Result<()> {
        self.close_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

// TestStopAllClosesIPv6AssignmentRuntime.
#[test]
fn stop_all_closes_ipv6_assignment_runtime() {
    let rt = Arc::new(CountingIpv6Runtime::default());
    let pm = ProcessManager { ipv6_runtime: Some(rt.clone()), ..stoppable() };
    pm.stop_all();
    assert_eq!(rt.close_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn shutdown_step_helpers_follow_go() {
    assert_eq!(round_duration(GoDuration::from_nanos(1_499_999), GoDuration::MILLISECOND), GoDuration::MILLISECOND);
    assert_eq!(round_duration(GoDuration::from_nanos(1_500_000), GoDuration::MILLISECOND), GoDuration::from_millis(2));
    assert_eq!(round_duration(GoDuration::from_nanos(-1_500_000), GoDuration::MILLISECOND), GoDuration::from_millis(-2));
    assert_eq!(round_duration(GoDuration::from_secs(30) + GoDuration::from_millis(600), GoDuration::SECOND).go_string(), "31s");
    let open = Latch::new();
    assert!(!wait_for_stop_channel(&open, GoDuration::from_millis(5)));
    open.close();
    assert!(wait_for_stop_channel(&open, GoDuration(0)));
    let mut ran = false;
    log_shutdown_step("noop", || {
        ran = true;
        Ok(())
    });
    assert!(ran);
}
