//! The debounced reconcile requests and their loop (procmgr_shutdown_test.go's
//! TestRequestRedistributeWorkersIgnoredDuringShutdown) and the reconcile
//! error paths. Whole reconciles against a database are tested in
//! procmgr_kernel_retry_partial/tests.rs, ipv6_assignment_runtime/tests.rs
//! and procmgr_managed_network_reload/tests.rs; the live ones with real
//! workers in procmgr_live/tests.rs.

use std::time::Duration;

use super::*;

// TestRequestRedistributeWorkersIgnoredDuringShutdown.
#[test]
fn request_redistribute_workers_ignored_during_shutdown() {
    let pm = ProcessManager::bare();
    pm.begin_shutdown();
    assert!(pm.shutdown.is_closed() && pm.is_shutting_down());
    pm.request_redistribute_workers(GoDuration(0));
    assert!(!pm.state.lock().redistribute.redistribute_pending);
    pm.begin_shutdown();
}

#[test]
fn requests_keep_the_earliest_due_time_and_full_requests_win() {
    let pm = ProcessManager::bare();
    pm.request_redistribute_workers(GoDuration::from_secs(10));
    let late = pm.state.lock().redistribute.redistribute_due_at.clone();
    pm.request_redistribute_workers(GoDuration::from_secs(1));
    {
        let st = pm.state.lock();
        assert!(st.redistribute.redistribute_pending && st.redistribute.redistribute_due_at.before(&late));
        assert_eq!(st.redistribute.redistribute_generation, 0);
    }
    pm.request_redistribute_workers(GoDuration::from_secs(30));
    assert!(pm.state.lock().redistribute.redistribute_due_at.before(&late), "a later request does not postpone");

    // A retry of the current generation does not replace a full request...
    pm.state.lock().reconcile.desired_generation = 4;
    pm.request_redistribute_retry(4, GoDuration(0));
    assert_eq!(pm.state.lock().redistribute.redistribute_generation, 0);
    // ...but is queued on its own, and only for the current generation.
    pm.state.lock().redistribute = Default::default();
    pm.request_redistribute_retry(3, GoDuration(0));
    assert!(!pm.state.lock().redistribute.redistribute_pending, "a superseded generation");
    pm.request_redistribute_retry(4, GoDuration::from_millis(-5));
    let st = pm.state.lock();
    assert!(st.redistribute.redistribute_pending && st.redistribute.redistribute_generation == 4);
}

#[test]
fn reconcile_without_store_fails_and_schedules_a_retry() {
    let pm = ProcessManager::bare();
    pm.redistribute_workers();
    let st = pm.state.lock();
    assert_eq!(st.reconcile.desired_generation, 1);
    assert_eq!(st.reconcile.reconcile_last_error, "load rules: database access is required");
    assert_eq!(st.reconcile.reconcile_retry_count, 1);
    assert!(st.redistribute.redistribute_pending && st.redistribute.redistribute_generation == 1);
    drop(st);
    // A superseded generation does nothing.
    pm.run_dataplane_reconcile(7);
    assert_eq!(pm.state.lock().reconcile.reconcile_retry_count, 1);
    let err = pm.redistribute_workers_generation(9).unwrap_err();
    assert!(is_dataplane_reconcile_superseded(&err));
    assert_eq!(format!("{:#}", join_errors(vec![anyhow!("a"), anyhow!("b")]).unwrap_err()), "a\nb");
    assert!(join_errors(Vec::new()).is_ok());
}

#[test]
fn redistribute_loop_runs_due_requests_until_shutdown() {
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let pm = Arc::new(ProcessManager::bare());
    let task = runtime.spawn(pm.clone().redistribute_loop());
    pm.request_redistribute_workers(GoDuration::from_millis(20));
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while pm.state.lock().reconcile.desired_generation == 0 {
        assert!(std::time::Instant::now() < deadline, "the loop did not run the request");
        std::thread::sleep(Duration::from_millis(10));
    }
    pm.begin_shutdown();
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(2), task).await }).expect("the loop did not end").unwrap();
    assert!(pm.redistribute_done.is_closed());
}
