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

/// 5b: a hot restart hands the process keeper (and its sing-box) to the
/// successor, so a process the daemon forked outlives `stop_all`. A process
/// forked while the monitor's plugin catalog watch was open (here `sleep`,
/// standing for the keeper; the marker only decides which processes
/// survive) must not keep the monitor loop from ending: the background
/// wait ends at once instead of after its 2 s limit. Before the fix the
/// child held the watch's wake pipe and the loop never ended.
#[cfg(target_os = "linux")]
#[test]
fn stop_all_ends_the_monitor_loop_while_a_forked_process_survives() {
    use std::time::{Duration, Instant};

    use crate::model::Config;
    use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, TempDir};

    let dir = TempDir::new();
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let pm = Arc::new(ProcessManager { cfg: Some(Arc::new(cfg)), ..ProcessManager::bare() });
    for latch in [&pm.managed_runtime_reload_done, &pm.redistribute_done, &pm.plugin_repository_refresh_done] {
        latch.close();
    }
    runtime.spawn(pm.clone().monitor_loop());
    // The first pass (2 s in) opens the watch.
    let deadline = Instant::now() + Duration::from_secs(15);
    while pm.state.lock().plugin_catalog.plugin_catalog_watch.is_none() {
        assert!(Instant::now() < deadline, "the monitor did not open the plugin catalog watch");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    pm.stop_all();
    let took = start.elapsed();
    let monitor_ended = pm.monitor_done.is_closed();
    let _ = child.kill();
    let _ = child.wait();
    drop(runtime);
    assert!(monitor_ended, "the monitor loop had not ended when stop_all returned (after {took:?})");
    assert!(took < Duration::from_secs(1), "stop_all took {took:?}");
}
