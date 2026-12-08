//! Readiness and worker retry state: readiness_grace_test.go
//! (TestReadinessHoldsWhileAReconcileSettles,
//! TestWorkerReadyForGenerationWhileSettling), the isReady halves of
//! controlplane_reconcile_test.go (TestDataplaneReconcileRequiresCurrentWorkerGeneration,
//! TestDataplaneReconcileWorkerErrorMakesAppliedGenerationUnready),
//! userspace_hotrestart_test.go's TestWorkerRegistrationFailureTemporarilyAffectsReadiness,
//! procmgr_worker_recovery_test.go's TestShouldRecoverStaleWorkerControl,
//! TestWaitForUserspaceWorkersRequiresRunningState (procmgr_warmup_test.go)
//! and the retry helpers.

use std::sync::Arc;

use super::*;
use crate::controlplane_reconcile::note_worker_generation_status_locked;
use crate::model::Rule;
use crate::procmgr::{READINESS_RECONCILE_GRACE, WORKER_CONTROL_STALE_RECOVER_EVERY, WORKER_CONTROL_STALE_TIMEOUT};
use crate::procmgr_ipc::WorkerConn;

fn conn() -> Option<Arc<WorkerConn>> {
    Some(Arc::new(WorkerConn::default()))
}

fn ready_at(pm: &ProcessManager, now: &GoTime) -> bool {
    pm.state.lock().is_ready_locked(now)
}

// TestReadinessHoldsWhileAReconcileSettles.
#[test]
fn readiness_holds_while_a_reconcile_settles() {
    let pm = ProcessManager::bare();
    pm.state.lock().reconcile.ready = true;
    // Nothing applied yet: the first reconcile still has to finish.
    let first = pm.begin_dataplane_reconcile();
    assert!(!ready_at(&pm, &GoTime::now()), "ready before the first generation was applied");
    pm.mark_dataplane_reconcile_prepared(first);
    assert!(ready_at(&pm, &GoTime::now()), "not ready after the first generation was applied");

    // A later reconcile keeps readiness while it settles, but not forever.
    let second = pm.begin_dataplane_reconcile();
    let started = GoTime::now();
    assert!(ready_at(&pm, &started) && ready_at(&pm, &started.add(READINESS_RECONCILE_GRACE - GoDuration::SECOND)));
    assert!(!ready_at(&pm, &started.add(READINESS_RECONCILE_GRACE + GoDuration::SECOND)), "still ready past the grace");

    // The clock starts when the applied state was left.
    pm.begin_dataplane_reconcile();
    assert!(!ready_at(&pm, &started.add(READINESS_RECONCILE_GRACE + GoDuration::SECOND)), "a queued generation restarted the grace");

    // A failure counts at once.
    let desired = pm.state.lock().reconcile.desired_generation;
    pm.mark_dataplane_reconcile_failed(desired, Some(&anyhow!("attach failed")));
    assert!(!ready_at(&pm, &GoTime::now()), "ready while the pending reconcile failed");

    pm.mark_dataplane_reconcile_prepared(desired);
    assert!(ready_at(&pm, &GoTime::now()), "not ready once the pending generations were applied");
    assert!(pm.state.lock().reconcile.reconcile_pending_since.is_zero() && second != 0);
}

// TestWorkerReadyForGenerationWhileSettling.
#[test]
fn worker_ready_for_generation_while_settling() {
    let behind = WorkerInfo { desired_generation: 4, applied_generation: 3, ..Default::default() };
    assert!(!worker_ready_for_generation(Some(&behind), 4, false));
    assert!(worker_ready_for_generation(Some(&behind), 4, true));
    let failed = WorkerInfo { desired_generation: 4, applied_generation: 3, errored: true, ..Default::default() };
    assert!(!worker_ready_for_generation(Some(&failed), 4, true));
    assert!(worker_ready_for_generation(None, 4, true) && worker_ready_for_generation(None, 4, false));
}

// TestDataplaneReconcileRequiresCurrentWorkerGeneration (the isReady half).
#[test]
fn readiness_requires_current_worker_generation() {
    let pm = ProcessManager::bare();
    let id;
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        (st.reconcile.desired_generation, st.reconcile.prepared_generation, st.reconcile.applied_generation) = (2, 2, 1);
        let wi = WorkerInfo { conn: conn(), running: true, desired_generation: 2, applied_generation: 1, ..Default::default() };
        id = wi.id;
        st.workers.rule_workers.insert(0, wi);
    }
    assert!(!pm.is_ready(), "ready before the current generation ACK");
    let ack = |generation: u64| {
        let mut st = pm.state.lock();
        let wi = st.workers.find_mut(id).unwrap();
        note_worker_generation_status_locked(wi, &IPCMessage { generation, status: "running".into(), ..Default::default() }, true);
        st.refresh_dataplane_applied_locked(GoTime::now());
    };
    ack(1);
    assert!(!pm.is_ready(), "ready after a stale generation ACK");
    ack(2);
    assert!(pm.is_ready(), "not ready after the current generation ACK");
}

// TestDataplaneReconcileWorkerErrorMakesAppliedGenerationUnready.
#[test]
fn errored_worker_makes_applied_generation_unready() {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        (st.reconcile.desired_generation, st.reconcile.prepared_generation, st.reconcile.applied_generation) = (3, 3, 3);
        st.workers.rule_workers.insert(
            0,
            WorkerInfo { conn: conn(), running: true, desired_generation: 3, applied_generation: 3, errored: true, last_error: "listen failed".into(), ..Default::default() },
        );
    }
    assert!(!pm.is_ready());
    let status = pm.dataplane_reconcile_status();
    assert!(status.status == "error" && status.last_error.contains("listen failed"));
}

// TestWorkerRegistrationFailureTemporarilyAffectsReadiness.
#[test]
fn worker_registration_failure_temporarily_affects_readiness() {
    let pm = ProcessManager::bare();
    {
        let mut st = pm.state.lock();
        st.reconcile.ready = true;
        st.workers.rule_workers.insert(1, WorkerInfo { rules: vec![Rule { id: 1, ..Default::default() }], conn: conn(), ..Default::default() });
    }
    assert!(pm.is_ready(), "not ready before the registration failure");
    pm.note_worker_registration_failure(&IPCMessage { r#type: "register".into(), worker_index: 1, ..Default::default() });
    assert!(!pm.is_ready(), "ready right after a registration failure");
    pm.note_worker_registration_failure(&IPCMessage { r#type: "config".into(), ..Default::default() });
    pm.state.lock().workers.last_worker_registration_failure_at = GoTime::now().add(-WORKER_REGISTRATION_FAILURE_UNHEALTHY_FOR - GoDuration::MILLISECOND);
    assert!(pm.is_ready(), "not ready after the failure's health window");
}

#[test]
fn readiness_needs_connected_workers_and_the_proxy() {
    let pm = ProcessManager::bare();
    assert!(!pm.is_ready(), "not ready before setReady");
    pm.set_ready(true);
    assert!(pm.is_ready());
    pm.state.lock().workers.range_workers.insert(0, WorkerInfo { ranges: vec![Default::default()], ..Default::default() });
    assert!(!pm.is_ready(), "a range slot without a connection");
    pm.state.lock().workers.range_workers.get_mut(&0).unwrap().conn = conn();
    assert!(pm.is_ready());
    pm.state.lock().workers.shared_proxy = Some(WorkerInfo::default());
    assert!(!pm.is_ready(), "a shared proxy without a connection");
    pm.state.lock().workers.shared_proxy.as_mut().unwrap().conn = conn();
    assert!(pm.is_ready());
    pm.state.lock().plugin_reconcile.plugin_reconcile_last_error = "boom".into();
    assert!(!pm.is_ready(), "a failed plugin reconcile");
    pm.state.lock().plugin_reconcile.plugin_reconcile_last_error = " ".into();
    pm.state.lock().plans.enabled_egress_nats.insert(4, true);
    assert!(!pm.is_ready(), "an enabled egress NAT without a plan");
}

#[test]
fn set_ready_restarts_the_reconnect_grace_of_idle_slots() {
    let pm = ProcessManager::bare();
    let old = GoTime::unix(1_000, 0);
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(0, WorkerInfo { last_start: old.clone(), ..Default::default() });
        st.workers.rule_workers.insert(1, WorkerInfo { last_start: old.clone(), conn: conn(), ..Default::default() });
        st.workers.shared_proxy = Some(WorkerInfo { last_start: old.clone(), ..Default::default() });
    }
    pm.set_ready(true);
    let st = pm.state.lock();
    assert!(st.workers.rule_workers[&0].last_start.after(&old));
    assert_eq!(st.workers.rule_workers[&1].last_start, old, "a connected slot keeps its start time");
    assert!(st.workers.shared_proxy.as_ref().unwrap().last_start.after(&old));
}

// TestShouldRecoverStaleWorkerControl.
#[test]
fn should_recover_stale_worker_control_debounces() {
    let now = GoTime::now();
    let mut wi = WorkerInfo { conn: conn(), last_message_at: now.add(-WORKER_CONTROL_STALE_TIMEOUT - GoDuration::SECOND), ..Default::default() };
    assert!(should_recover_stale_worker_control(&mut wi, &now));
    assert!(!should_recover_stale_worker_control(&mut wi, &now), "twice without the debounce");
    wi.stale_recover_at = now.add(-WORKER_CONTROL_STALE_RECOVER_EVERY - GoDuration::SECOND);
    assert!(should_recover_stale_worker_control(&mut wi, &now));
    let mut fresh = WorkerInfo { conn: conn(), last_message_at: now.clone(), ..Default::default() };
    assert!(!should_recover_stale_worker_control(&mut fresh, &now));
    let mut draining = WorkerInfo { conn: conn(), draining: true, last_message_at: GoTime::unix(1, 0), ..Default::default() };
    assert!(!should_recover_stale_worker_control(&mut draining, &now));
}

// TestWaitForUserspaceWorkersRequiresRunningState.
#[test]
fn wait_for_userspace_workers_requires_running_state() {
    let pm = ProcessManager::bare();
    pm.state.lock().workers.rule_workers.insert(0, WorkerInfo { rules: vec![Rule { id: 1, ..Default::default() }], errored: true, ..Default::default() });
    assert!(!pm.wait_for_userspace_workers(&[0], &[], GoDuration::MILLISECOND));
    {
        let mut st = pm.state.lock();
        let wi = st.workers.rule_workers.get_mut(&0).unwrap();
        wi.running = true;
        wi.errored = false;
    }
    assert!(pm.wait_for_userspace_workers(&[0], &[], GoDuration::MILLISECOND));
    assert!(pm.wait_for_userspace_workers(&[], &[], GoDuration(0)));
    assert!(pm.wait_for_userspace_workers(&[7], &[3], GoDuration(0)), "missing slots do not hold the warmup");
}

#[test]
fn retry_delay_and_issue_logging() {
    let secs = |n: i64| next_worker_retry_delay(n).0 / GoDuration::SECOND.0;
    assert_eq!([secs(0), secs(1), secs(2), secs(3), secs(6), secs(7), secs(50)], [1, 1, 2, 4, 32, 60, 60]);
    let now = GoTime::unix(5_000, 0);
    let mut wi = WorkerInfo::default();
    schedule_worker_retry(&mut wi, &now);
    schedule_worker_retry(&mut wi, &now);
    assert!(wi.errored && wi.retry_count == 2 && wi.next_retry == now.add(GoDuration::from_secs(2)));
    assert!(should_log_worker_issue(&mut wi, "  ", &now));
    assert_eq!(wi.last_issue_text, "unknown issue");
    assert!(!should_log_worker_issue(&mut wi, "unknown issue", &now.add(GoDuration::MINUTE)));
    assert!(should_log_worker_issue(&mut wi, "other", &now.add(GoDuration::MINUTE)));
    assert!(should_log_worker_issue(&mut wi, "other", &now.add(WORKER_ISSUE_LOG_EVERY + GoDuration::MINUTE)));
    let status = IPCMessage {
        error: " bind failed ".into(),
        rule_errors: veer_gocompat::json::GoMap::from(std::collections::BTreeMap::from([(1, "x".to_string()), (2, " ".to_string())])),
        ..Default::default()
    };
    record_worker_status_error(&mut wi, &status);
    assert_eq!(wi.last_error, "bind failed");
    assert_eq!(wi.rule_errors, std::collections::BTreeMap::from([(1, "x".to_string())]));
    reset_worker_retry_state(&mut wi);
    assert!(!wi.errored && wi.retry_count == 0 && wi.next_retry.is_zero() && wi.last_error.is_empty() && wi.rule_errors.is_empty());
}

#[test]
fn unique_worker_infos_by_process_keeps_one_per_pid() {
    let with_pid = |pid| WorkerInfo { process: Some(WorkerProcess { pid }), ..Default::default() };
    let a = with_pid(10);
    let no_process = WorkerInfo::default();
    let items = vec![a.clone(), with_pid(10), with_pid(11), no_process.clone(), no_process.clone(), WorkerInfo::default()];
    let unique = unique_worker_infos_by_process(items);
    let ids: Vec<_> = unique.iter().map(|wi| (wi.process.map(|p| p.pid), wi.id)).collect();
    assert_eq!(ids.len(), 4, "{ids:?}");
    assert_eq!(unique[0].id, a.id);
}
