//! Port of internal/app/controlplane_reconcile.go: the dataplane reconcile
//! generations (desired, prepared, applied) with the workers' generation
//! acknowledgements, the retry delay, and the reconcile statuses the
//! readiness endpoint and the API report (`DataplaneReconcileStatus`,
//! `PluginReconcileStatus` JSON are generated in model.rs).
//!
//! The fields live in [`PmState`] (Go `pm.mu`); the `...Locked` functions
//! are methods on it.

use std::fmt;

use anyhow::Error;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::model::{DataplaneReconcileStatus, IPCMessage, PluginReconcileStatus};
use crate::procmgr::{PmState, ProcessManager, WorkerInfo, REDISTRIBUTE_RETRY_DELAY, WORKER_RETRY_MAX_DELAY};


/// Go `errDataplaneReconcileSuperseded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrDataplaneReconcileSuperseded;

impl fmt::Display for ErrDataplaneReconcileSuperseded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dataplane reconcile generation superseded")
    }
}

impl std::error::Error for ErrDataplaneReconcileSuperseded {}

/// `errors.Is(err, errDataplaneReconcileSuperseded)`.
pub fn is_dataplane_reconcile_superseded(err: &Error) -> bool {
    err.chain().any(|cause| cause.is::<ErrDataplaneReconcileSuperseded>())
}

impl ProcessManager {
    /// Go `beginDataplaneReconcile`: a new desired generation.
    pub fn begin_dataplane_reconcile(&self) -> u64 {
        let mut st = self.state.lock();
        let r = &mut st.reconcile;
        if r.desired_generation <= r.applied_generation {
            r.reconcile_pending_since = GoTime::now();
        }
        r.desired_generation += 1;
        r.desired_generation
    }

    /// Go `markDataplaneReconcileAttempt`.
    pub fn mark_dataplane_reconcile_attempt(&self, generation: u64) {
        if generation == 0 {
            return;
        }
        let mut st = self.state.lock();
        if generation == st.reconcile.desired_generation {
            st.reconcile.reconcile_last_attempt_at = GoTime::now();
        }
    }

    /// Go `markDataplaneReconcilePrepared`.
    pub fn mark_dataplane_reconcile_prepared(&self, generation: u64) {
        if generation == 0 {
            return;
        }
        let mut st = self.state.lock();
        if generation > st.reconcile.prepared_generation {
            st.reconcile.prepared_generation = generation;
        }
        if generation == st.reconcile.desired_generation {
            st.reconcile.reconcile_last_error.clear();
            st.reconcile.reconcile_retry_count = 0;
            st.refresh_dataplane_applied_locked(GoTime::now());
        }
    }

    /// Go `markDataplaneReconcileFailed`: records the error of the current
    /// generation and schedules a retry with backoff.
    pub fn mark_dataplane_reconcile_failed(&self, generation: u64, err: Option<&Error>) {
        let Some(err) = err else { return };
        if generation == 0 {
            return;
        }
        let retry_count = {
            let mut st = self.state.lock();
            let current = generation == st.reconcile.desired_generation && !st.shutting_down;
            if !current {
                return;
            }
            st.reconcile.reconcile_last_error = go_trim_space(&format!("{err:#}")).to_string();
            st.reconcile.reconcile_retry_count += 1;
            st.reconcile.reconcile_retry_count
        };
        self.request_redistribute_retry(generation, next_dataplane_reconcile_retry_delay(retry_count));
    }

    /// Go `dataplaneReconcileStatus`.
    pub fn dataplane_reconcile_status(&self) -> DataplaneReconcileStatus {
        self.state.lock().dataplane_reconcile_status_locked()
    }

    /// Go `pluginReconcileStatus`.
    pub fn plugin_reconcile_status(&self) -> PluginReconcileStatus {
        self.state.lock().plugin_reconcile_status_locked()
    }

    /// Go `readinessReconcileSnapshot`.
    pub fn readiness_reconcile_snapshot(&self) -> (bool, DataplaneReconcileStatus, PluginReconcileStatus) {
        let st = self.state.lock();
        (st.is_ready_locked(&GoTime::now()), st.dataplane_reconcile_status_locked(), st.plugin_reconcile_status_locked())
    }
}

/// Go `nextDataplaneReconcileRetryDelay`: 250 ms doubling per retry, at
/// most a minute.
pub fn next_dataplane_reconcile_retry_delay(retry_count: i64) -> GoDuration {
    if retry_count <= 1 {
        return REDISTRIBUTE_RETRY_DELAY;
    }
    let mut delay = REDISTRIBUTE_RETRY_DELAY.0;
    let max = WORKER_RETRY_MAX_DELAY.0;
    for _ in 1..retry_count {
        if delay >= max / 2 {
            return WORKER_RETRY_MAX_DELAY;
        }
        delay *= 2;
    }
    GoDuration(delay.min(max))
}

impl PmState {
    /// Go `refreshDataplaneAppliedLocked`: the desired generation is
    /// applied once it is prepared and every worker acknowledged it.
    pub fn refresh_dataplane_applied_locked(&mut self, now: GoTime) {
        let generation = self.reconcile.desired_generation;
        if generation == 0 || self.reconcile.prepared_generation < generation {
            return;
        }
        let workers = &self.workers;
        if !workers.rule_workers.values().chain(workers.range_workers.values()).all(|wi| worker_generation_applied(Some(wi), generation)) {
            return;
        }
        if !worker_generation_applied(workers.shared_proxy.as_ref(), generation) {
            return;
        }
        let r = &mut self.reconcile;
        r.applied_generation = generation;
        r.reconcile_pending_since = GoTime::default();
        r.reconcile_last_error.clear();
        r.reconcile_retry_count = 0;
        r.reconcile_last_applied_at = now;
    }

    /// Go `dataplaneReconcileStatusLocked`.
    pub fn dataplane_reconcile_status_locked(&self) -> DataplaneReconcileStatus {
        let r = &self.reconcile;
        let (desired, applied) = (r.desired_generation, r.applied_generation);
        let mut last_error = go_trim_space(&r.reconcile_last_error).to_string();
        if last_error.is_empty() {
            last_error = self.worker_reconcile_error_locked();
        }
        let status = if !last_error.is_empty() {
            "error"
        } else if applied < desired {
            "pending"
        } else {
            "applied"
        };
        DataplaneReconcileStatus {
            status: status.to_string(),
            desired_generation: desired,
            applied_generation: applied,
            pending_generations: desired.saturating_sub(applied),
            retry_count: r.reconcile_retry_count,
            last_error,
            last_attempt_at: reconcile_timestamp(&r.reconcile_last_attempt_at),
            last_applied_at: reconcile_timestamp(&r.reconcile_last_applied_at),
        }
    }

    /// Go `pluginReconcileStatusLocked`.
    pub fn plugin_reconcile_status_locked(&self) -> PluginReconcileStatus {
        let p = &self.plugin_reconcile;
        let last_error = go_trim_space(&p.plugin_reconcile_last_error).to_string();
        PluginReconcileStatus {
            status: if last_error.is_empty() { "applied" } else { "error" }.to_string(),
            retry_count: p.plugin_reconcile_retry_count,
            last_error,
            last_attempt_at: reconcile_timestamp(&p.plugin_reconcile_last_attempt_at),
            last_applied_at: reconcile_timestamp(&p.plugin_reconcile_last_applied_at),
        }
    }

    /// Go `workerReconcileErrorLocked`: the first errored worker's error.
    /// (Go walked its maps in random order; this is the lowest index.)
    pub fn worker_reconcile_error_locked(&self) -> String {
        let workers = &self.workers;
        if let Some((idx, wi)) = workers.rule_workers.iter().find(|(_, wi)| wi.errored) {
            return worker_reconcile_error(&format!("rule worker[{idx}]"), wi);
        }
        if let Some((idx, wi)) = workers.range_workers.iter().find(|(_, wi)| wi.errored) {
            return worker_reconcile_error(&format!("range worker[{idx}]"), wi);
        }
        if let Some(wi) = workers.shared_proxy.as_ref().filter(|wi| wi.errored) {
            return worker_reconcile_error("shared proxy", wi);
        }
        String::new()
    }
}

/// Go `workerGenerationApplied`: a missing worker counts as applied.
pub fn worker_generation_applied(wi: Option<&WorkerInfo>, generation: u64) -> bool {
    match wi {
        None => true,
        Some(wi) => wi.desired_generation == generation && wi.applied_generation >= generation && !wi.errored,
    }
}

/// Go `workerConfigFullyApplied`.
pub fn worker_config_fully_applied(wi: &WorkerInfo) -> bool {
    if wi.conn.is_none() || !wi.running || wi.errored {
        return false;
    }
    wi.failed_rules.is_empty() && wi.failed_ranges.is_empty() && wi.failed_sites.is_empty()
}

/// Go `advanceWorkerGenerationLocked`: moves the worker to `generation`;
/// true when its configuration has to be sent.
pub fn advance_worker_generation_locked(wi: &mut WorkerInfo, generation: u64, config_changed: bool) -> bool {
    if generation == 0 || generation < wi.desired_generation {
        return false;
    }
    let previous_desired = wi.desired_generation;
    let previous_applied = wi.applied_generation;
    wi.desired_generation = generation;
    if !config_changed && previous_applied >= previous_desired && worker_config_fully_applied(wi) {
        wi.applied_generation = generation;
        return false;
    }
    wi.conn.is_some()
}

/// Go `noteWorkerGenerationStatusLocked`: a status for the worker's desired
/// generation ends the ACK wait and, when fully applied, applies it.
pub fn note_worker_generation_status_locked(wi: &mut WorkerInfo, status: &IPCMessage, fully_applied: bool) {
    if status.generation == 0 || status.generation != wi.desired_generation {
        return;
    }
    wi.config_sent_at = GoTime::default();
    if fully_applied {
        wi.applied_generation = status.generation;
    }
}

/// Go `reconcileTimestamp`: RFC 3339 (nanoseconds) in UTC, "" for zero.
pub fn reconcile_timestamp(value: &GoTime) -> String {
    if value.is_zero() {
        return String::new();
    }
    value.utc().format_rfc3339_nano()
}

/// Go `workerReconcileError`.
pub fn worker_reconcile_error(name: &str, wi: &WorkerInfo) -> String {
    let mut message = go_trim_space(&wi.last_error).to_string();
    if message.is_empty() {
        message = "configuration was not fully applied".to_string();
    }
    format!("{name}: {message}")
}

/// Items of other groups' files this module uses.
#[allow(unused_variables)]
pub mod pending {
    use veer_gocompat::time::{GoDuration, GoTime};

    use crate::procmgr::{PmState, ProcessManager};

    impl ProcessManager {
        /// RIIR-NEEDS(3d-1): procmgr.go `requestRedistributeRetry`.
        pub fn request_redistribute_retry(&self, generation: u64, delay: GoDuration) {
            todo!("RIIR-NEEDS(3d-1): request_redistribute_retry")
        }
    }

    impl PmState {
        /// RIIR-NEEDS(3d-1): procmgr.go `isReadyLocked`.
        pub fn is_ready_locked(&self, now: &GoTime) -> bool {
            todo!("RIIR-NEEDS(3d-1): is_ready_locked")
        }
    }
}

#[cfg(test)]
mod tests {
    //! Port of controlplane_reconcile_test.go. The ready checks go through
    //! procmgr.go's `isReady` (3d-1), and the IPC write and registration
    //! tests test procmgr.go's IPC helpers; those move with procmgr.go.
    use std::sync::Arc;

    use super::*;
    use crate::procmgr::pending::WorkerConn;

    fn conn() -> Option<Arc<WorkerConn>> {
        Some(Arc::new(WorkerConn::default()))
    }

    // TestDataplaneReconcileRequiresCurrentWorkerGeneration, without the
    // isReady checks (3d-1): the applied generation follows the ACKs.
    #[test]
    fn dataplane_reconcile_requires_current_worker_generation() {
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
        let ack = |generation: u64| {
            let mut st = pm.state.lock();
            let wi = st.workers.find_mut(id).unwrap();
            note_worker_generation_status_locked(wi, &IPCMessage { generation, status: "running".into(), ..Default::default() }, true);
            st.refresh_dataplane_applied_locked(GoTime::now());
            st.reconcile.applied_generation
        };
        assert_eq!(ack(1), 1, "a stale generation ACK must not apply the current generation");
        assert_eq!(ack(2), 2, "the current generation ACK applies it");
        let status = pm.dataplane_reconcile_status();
        assert_eq!((status.status.as_str(), status.pending_generations), ("applied", 0));
        assert!(!status.last_applied_at.is_empty());
    }

    // TestDataplaneReconcileWorkerErrorMakesAppliedGenerationUnready (the
    // status half).
    #[test]
    fn dataplane_reconcile_worker_error_reports_error() {
        let pm = ProcessManager::bare();
        {
            let mut st = pm.state.lock();
            (st.reconcile.desired_generation, st.reconcile.prepared_generation, st.reconcile.applied_generation) = (3, 3, 3);
            st.workers.rule_workers.insert(
                0,
                WorkerInfo {
                    conn: conn(),
                    running: true,
                    desired_generation: 3,
                    applied_generation: 3,
                    errored: true,
                    last_error: "listen failed".into(),
                    ..Default::default()
                },
            );
        }
        let status = pm.dataplane_reconcile_status();
        assert_eq!(status.status, "error");
        assert_eq!(status.last_error, "rule worker[0]: listen failed");
    }

    // TestAdvanceWorkerGenerationRejectsOlderGeneration.
    #[test]
    fn advance_worker_generation_rejects_older_generation() {
        let mut wi = WorkerInfo { conn: conn(), running: true, desired_generation: 5, applied_generation: 5, ..Default::default() };
        assert!(!advance_worker_generation_locked(&mut wi, 4, true), "requested a send for a stale generation");
        assert_eq!((wi.desired_generation, wi.applied_generation), (5, 5));
        // An unchanged, fully applied config moves along without a send.
        assert!(!advance_worker_generation_locked(&mut wi, 6, false));
        assert_eq!((wi.desired_generation, wi.applied_generation), (6, 6));
        // A changed config needs a send.
        assert!(advance_worker_generation_locked(&mut wi, 7, true));
        assert_eq!((wi.desired_generation, wi.applied_generation), (7, 6));
        wi.conn = None;
        assert!(!advance_worker_generation_locked(&mut wi, 8, true), "no connection, nothing to send to");
    }

    #[test]
    fn retry_delay_doubles_up_to_a_minute() {
        let ms = |n: i64| next_dataplane_reconcile_retry_delay(n).milliseconds();
        assert_eq!([ms(0), ms(1), ms(2), ms(3), ms(8)], [250, 250, 500, 1000, 32000]);
        assert_eq!(ms(9), 60000);
        assert_eq!(ms(100), 60000);
    }

    #[test]
    fn statuses_follow_the_generations() {
        let mut st = PmState::default();
        assert_eq!(st.dataplane_reconcile_status_locked().status, "applied");
        st.reconcile.desired_generation = 2;
        st.reconcile.applied_generation = 1;
        let status = st.dataplane_reconcile_status_locked();
        assert_eq!((status.status.as_str(), status.pending_generations), ("pending", 1));
        st.reconcile.reconcile_last_error = " boom ".into();
        st.reconcile.reconcile_retry_count = 2;
        let status = st.dataplane_reconcile_status_locked();
        assert_eq!((status.status.as_str(), status.last_error.as_str(), status.retry_count), ("error", "boom", 2));
        assert_eq!(
            veer_gocompat::json::marshal_string(&status).unwrap(),
            r#"{"status":"error","desired_generation":2,"applied_generation":1,"pending_generations":1,"retry_count":2,"last_error":"boom"}"#
        );
        st.plugin_reconcile.plugin_reconcile_last_error = "plugin failed".into();
        st.plugin_reconcile.plugin_reconcile_last_applied_at = GoTime::unix(1_700_000_000, 5);
        let plugins = st.plugin_reconcile_status_locked();
        assert_eq!((plugins.status.as_str(), plugins.last_applied_at.as_str()), ("error", "2023-11-14T22:13:20.000000005Z"));
        assert_eq!(reconcile_timestamp(&GoTime::default()), "");
    }

    #[test]
    fn begin_and_prepare_advance_the_generations() {
        let pm = ProcessManager::bare();
        assert_eq!(pm.begin_dataplane_reconcile(), 1);
        assert!(!pm.state.lock().reconcile.reconcile_pending_since.is_zero());
        pm.mark_dataplane_reconcile_attempt(1);
        pm.mark_dataplane_reconcile_prepared(1);
        let st = pm.state.lock();
        assert_eq!((st.reconcile.prepared_generation, st.reconcile.applied_generation), (1, 1));
        assert!(st.reconcile.reconcile_pending_since.is_zero() && !st.reconcile.reconcile_last_attempt_at.is_zero());
        drop(st);
        // A failure of a superseded generation is ignored.
        pm.begin_dataplane_reconcile();
        pm.mark_dataplane_reconcile_failed(1, Some(&anyhow::anyhow!("old")));
        assert!(pm.state.lock().reconcile.reconcile_last_error.is_empty());
        assert!(is_dataplane_reconcile_superseded(&anyhow::Error::new(ErrDataplaneReconcileSuperseded).context("reconcile")));
    }
}
