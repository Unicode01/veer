//! Port of internal/app/kernel_runtime_observability_linux.go: the
//! reconcile and maintenance metrics a kernel runtime keeps for its view
//! (`KernelEngineRuntimeView`'s last_reconcile_*, last_maintain_*,
//! last_prune_*, pressure/degraded "since" and attachment health counters).

use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::go_trim_space;
use crate::kernel_runtime::KernelRuleApplyResults;
use crate::model::KernelEngineRuntimeView;

/// Go `kernelFlowPruneMetrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelFlowPruneMetrics {
    pub budget: i64,
    pub scanned: i64,
    pub deleted: i64,
}

/// Go `kernelReconcileMetrics`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelReconcileMetrics {
    pub request_entries: i64,
    pub prepared_entries: i64,
    pub applied_entries: i64,
    pub upserts: i64,
    pub deletes: i64,
    pub attaches: i64,
    pub detaches: i64,
    pub preserved: i64,
    pub flow_purge_deleted: i64,
    pub prepare_duration: GoDuration,
    pub attach_duration: GoDuration,
    pub flow_purge_duration: GoDuration,
}

/// Go `kernelRuntimeObservabilitySnapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimeObservabilitySnapshot {
    pub pressure_since: GoTime,
    pub degraded_since: GoTime,
    pub last_reconcile_at: GoTime,
    pub last_reconcile_ms: i64,
    pub last_reconcile_error: String,
    pub last_reconcile_request_entries: i64,
    pub last_reconcile_prepared_entries: i64,
    pub last_reconcile_applied_entries: i64,
    pub last_reconcile_upserts: i64,
    pub last_reconcile_deletes: i64,
    pub last_reconcile_attaches: i64,
    pub last_reconcile_detaches: i64,
    pub last_reconcile_preserved: i64,
    pub last_reconcile_flow_purge_deleted: i64,
    pub last_reconcile_prepare_ms: i64,
    pub last_reconcile_attach_ms: i64,
    pub last_reconcile_flow_purge_ms: i64,
    pub last_maintain_at: GoTime,
    pub last_maintain_ms: i64,
    pub last_maintain_error: String,
    pub last_prune_budget: i64,
    pub last_prune_scanned: i64,
    pub last_prune_deleted: i64,
    pub attachments_unhealthy_count: i64,
    pub last_attachments_unhealthy_at: GoTime,
}

/// Go `kernelRuntimeObservabilityState` (guarded by the runtime's lock).
#[derive(Debug, Clone, Default)]
pub struct KernelRuntimeObservabilityState {
    pub pressure_since: GoTime,
    pub degraded_since: GoTime,
    pub last_reconcile_at: GoTime,
    pub last_reconcile_duration: GoDuration,
    pub last_reconcile_error: String,
    pub last_reconcile_request_entries: i64,
    pub last_reconcile_prepared_entries: i64,
    pub last_reconcile_applied_entries: i64,
    pub last_reconcile_upserts: i64,
    pub last_reconcile_deletes: i64,
    pub last_reconcile_attaches: i64,
    pub last_reconcile_detaches: i64,
    pub last_reconcile_preserved: i64,
    pub last_reconcile_flow_purge_deleted: i64,
    pub last_reconcile_prepare_duration: GoDuration,
    pub last_reconcile_attach_duration: GoDuration,
    pub last_reconcile_flow_purge_duration: GoDuration,
    pub last_maintain_at: GoTime,
    pub last_maintain_duration: GoDuration,
    pub last_maintain_error: String,
    pub last_prune_budget: i64,
    pub last_prune_scanned: i64,
    pub last_prune_deleted: i64,
    pub attachments_healthy: bool,
    pub attachments_healthy_known: bool,
    pub attachments_unhealthy_count: i64,
    pub last_attachments_unhealthy_at: GoTime,
}

impl KernelRuntimeObservabilityState {
    /// Go `updatePressure`.
    pub fn update_pressure(&mut self, active: bool, now: &GoTime) {
        if active {
            if self.pressure_since.is_zero() {
                self.pressure_since = now.clone();
            }
            return;
        }
        self.pressure_since = GoTime::default();
    }

    /// Go `updateDegraded`.
    pub fn update_degraded(&mut self, active: bool, now: &GoTime) {
        if active {
            if self.degraded_since.is_zero() {
                self.degraded_since = now.clone();
            }
            return;
        }
        self.degraded_since = GoTime::default();
    }

    /// Go `observeAttachmentsHealthy`: counts each transition to unhealthy.
    pub fn observe_attachments_healthy(&mut self, healthy: bool, now: &GoTime) {
        if !healthy {
            if !self.attachments_healthy_known || self.attachments_healthy {
                self.attachments_unhealthy_count += 1;
                self.last_attachments_unhealthy_at = now.clone();
            }
            self.attachments_healthy = false;
            self.attachments_healthy_known = true;
            return;
        }
        self.attachments_healthy = true;
        self.attachments_healthy_known = true;
    }

    /// Go `recordMaintain`.
    pub fn record_maintain(&mut self, start: &GoTime, duration: GoDuration, prune: &KernelFlowPruneMetrics, err: Option<&anyhow::Error>) {
        self.last_maintain_at = start.clone();
        self.last_maintain_duration = duration;
        self.last_prune_budget = prune.budget;
        self.last_prune_scanned = prune.scanned;
        self.last_prune_deleted = prune.deleted;
        self.last_maintain_error = match err {
            Some(err) => format!("{err:#}"),
            None => String::new(),
        };
    }

    /// Go `recordReconcile`.
    pub fn record_reconcile(
        &mut self,
        start: &GoTime,
        duration: GoDuration,
        metrics: &KernelReconcileMetrics,
        err: Option<&anyhow::Error>,
        results: &KernelRuleApplyResults,
    ) {
        self.last_reconcile_at = start.clone();
        self.last_reconcile_duration = duration;
        self.last_reconcile_request_entries = metrics.request_entries;
        self.last_reconcile_prepared_entries = metrics.prepared_entries;
        self.last_reconcile_applied_entries = metrics.applied_entries;
        self.last_reconcile_upserts = metrics.upserts;
        self.last_reconcile_deletes = metrics.deletes;
        self.last_reconcile_attaches = metrics.attaches;
        self.last_reconcile_detaches = metrics.detaches;
        self.last_reconcile_preserved = metrics.preserved;
        self.last_reconcile_flow_purge_deleted = metrics.flow_purge_deleted;
        self.last_reconcile_prepare_duration = metrics.prepare_duration;
        self.last_reconcile_attach_duration = metrics.attach_duration;
        self.last_reconcile_flow_purge_duration = metrics.flow_purge_duration;
        self.last_reconcile_error = summarize_kernel_reconcile_error(err, results);
    }

    /// Go `snapshot`.
    pub fn snapshot(&self) -> KernelRuntimeObservabilitySnapshot {
        let ms = |d: GoDuration| if d > GoDuration::default() { d.milliseconds() } else { 0 };
        KernelRuntimeObservabilitySnapshot {
            pressure_since: self.pressure_since.clone(),
            degraded_since: self.degraded_since.clone(),
            last_reconcile_at: self.last_reconcile_at.clone(),
            last_reconcile_ms: ms(self.last_reconcile_duration),
            last_reconcile_error: self.last_reconcile_error.clone(),
            last_reconcile_request_entries: self.last_reconcile_request_entries,
            last_reconcile_prepared_entries: self.last_reconcile_prepared_entries,
            last_reconcile_applied_entries: self.last_reconcile_applied_entries,
            last_reconcile_upserts: self.last_reconcile_upserts,
            last_reconcile_deletes: self.last_reconcile_deletes,
            last_reconcile_attaches: self.last_reconcile_attaches,
            last_reconcile_detaches: self.last_reconcile_detaches,
            last_reconcile_preserved: self.last_reconcile_preserved,
            last_reconcile_flow_purge_deleted: self.last_reconcile_flow_purge_deleted,
            last_reconcile_prepare_ms: ms(self.last_reconcile_prepare_duration),
            last_reconcile_attach_ms: ms(self.last_reconcile_attach_duration),
            last_reconcile_flow_purge_ms: ms(self.last_reconcile_flow_purge_duration),
            last_maintain_at: self.last_maintain_at.clone(),
            last_maintain_ms: ms(self.last_maintain_duration),
            last_maintain_error: self.last_maintain_error.clone(),
            last_prune_budget: self.last_prune_budget,
            last_prune_scanned: self.last_prune_scanned,
            last_prune_deleted: self.last_prune_deleted,
            attachments_unhealthy_count: self.attachments_unhealthy_count,
            last_attachments_unhealthy_at: self.last_attachments_unhealthy_at.clone(),
        }
    }
}

/// Go `summarizeKernelReconcileError`: the error, else the first rule
/// error. Go took the first of a map in random order; here it is the
/// lowest rule ID's.
pub fn summarize_kernel_reconcile_error(err: Option<&anyhow::Error>, results: &KernelRuleApplyResults) -> String {
    if let Some(err) = err {
        return format!("{err:#}");
    }
    for result in results.values() {
        let text = go_trim_space(&result.error);
        if !text.is_empty() {
            return text.to_string();
        }
    }
    String::new()
}

/// Go `applyKernelRuntimeObservabilityView`.
pub fn apply_kernel_runtime_observability_view(view: &mut KernelEngineRuntimeView, snapshot: &KernelRuntimeObservabilitySnapshot) {
    view.pressure_since = snapshot.pressure_since.clone();
    view.degraded_since = snapshot.degraded_since.clone();
    view.last_reconcile_at = snapshot.last_reconcile_at.clone();
    view.last_reconcile_ms = snapshot.last_reconcile_ms;
    view.last_reconcile_error = snapshot.last_reconcile_error.clone();
    view.last_reconcile_request_entries = snapshot.last_reconcile_request_entries;
    view.last_reconcile_prepared_entries = snapshot.last_reconcile_prepared_entries;
    view.last_reconcile_applied_entries = snapshot.last_reconcile_applied_entries;
    view.last_reconcile_upserts = snapshot.last_reconcile_upserts;
    view.last_reconcile_deletes = snapshot.last_reconcile_deletes;
    view.last_reconcile_attaches = snapshot.last_reconcile_attaches;
    view.last_reconcile_detaches = snapshot.last_reconcile_detaches;
    view.last_reconcile_preserved = snapshot.last_reconcile_preserved;
    view.last_reconcile_flow_purge_deleted = snapshot.last_reconcile_flow_purge_deleted;
    view.last_reconcile_prepare_ms = snapshot.last_reconcile_prepare_ms;
    view.last_reconcile_attach_ms = snapshot.last_reconcile_attach_ms;
    view.last_reconcile_flow_purge_ms = snapshot.last_reconcile_flow_purge_ms;
    view.last_maintain_at = snapshot.last_maintain_at.clone();
    view.last_maintain_ms = snapshot.last_maintain_ms;
    view.last_maintain_error = snapshot.last_maintain_error.clone();
    view.last_prune_budget = snapshot.last_prune_budget;
    view.last_prune_scanned = snapshot.last_prune_scanned;
    view.last_prune_deleted = snapshot.last_prune_deleted;
    view.attachments_unhealthy_count = snapshot.attachments_unhealthy_count;
    view.last_attachments_unhealthy_at = snapshot.last_attachments_unhealthy_at.clone();
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_observability_linux_test.go.
    use super::*;
    use crate::kernel_runtime::KernelRuleApplyResult;

    // TestKernelRuntimeObservabilityRecordReconcileUsesApplyResultError.
    #[test]
    fn record_reconcile_uses_apply_result_error() {
        let mut state = KernelRuntimeObservabilityState::default();
        let started_at = GoTime::now().add(GoDuration::from_millis(-150));
        let metrics = KernelReconcileMetrics {
            request_entries: 5,
            prepared_entries: 4,
            applied_entries: 4,
            upserts: 3,
            deletes: 1,
            attaches: 2,
            detaches: 1,
            preserved: 6,
            flow_purge_deleted: 9,
            prepare_duration: GoDuration::from_millis(11),
            attach_duration: GoDuration::from_millis(17),
            flow_purge_duration: GoDuration::from_millis(23),
        };
        let results = KernelRuleApplyResults::from([(7, KernelRuleApplyResult::error("attach failed"))]);
        state.record_reconcile(&started_at, GoDuration::from_millis(123), &metrics, None, &results);

        let snapshot = state.snapshot();
        assert!(!snapshot.last_reconcile_at.is_zero(), "LastReconcileAt is zero");
        assert_eq!(snapshot.last_reconcile_ms, 123);
        assert_eq!(snapshot.last_reconcile_error, "attach failed");
        assert_eq!(snapshot.last_reconcile_request_entries, metrics.request_entries);
        assert_eq!(snapshot.last_reconcile_prepared_entries, metrics.prepared_entries);
        assert_eq!(snapshot.last_reconcile_applied_entries, metrics.applied_entries);
        assert_eq!(snapshot.last_reconcile_upserts, metrics.upserts);
        assert_eq!(snapshot.last_reconcile_deletes, metrics.deletes);
        assert_eq!(snapshot.last_reconcile_attaches, metrics.attaches);
        assert_eq!(snapshot.last_reconcile_detaches, metrics.detaches);
        assert_eq!(snapshot.last_reconcile_preserved, metrics.preserved);
        assert_eq!(snapshot.last_reconcile_flow_purge_deleted, metrics.flow_purge_deleted);
        assert_eq!(snapshot.last_reconcile_prepare_ms, metrics.prepare_duration.milliseconds());
        assert_eq!(snapshot.last_reconcile_attach_ms, metrics.attach_duration.milliseconds());
        assert_eq!(snapshot.last_reconcile_flow_purge_ms, metrics.flow_purge_duration.milliseconds());
    }

    #[test]
    fn record_maintain_and_health_transitions() {
        let mut state = KernelRuntimeObservabilityState::default();
        let now = GoTime::now();
        let err = anyhow::anyhow!("inner").context("outer");
        state.record_maintain(&now, GoDuration::from_millis(7), &KernelFlowPruneMetrics { budget: 1, scanned: 2, deleted: 3 }, Some(&err));
        let snapshot = state.snapshot();
        assert_eq!((snapshot.last_maintain_ms, snapshot.last_maintain_error.as_str()), (7, "outer: inner"));
        assert_eq!((snapshot.last_prune_budget, snapshot.last_prune_scanned, snapshot.last_prune_deleted), (1, 2, 3));
        state.record_maintain(&now, GoDuration::default(), &KernelFlowPruneMetrics::default(), None);
        assert_eq!(state.snapshot().last_maintain_error, "");
        assert_eq!(state.snapshot().last_maintain_ms, 0);

        state.observe_attachments_healthy(false, &now);
        state.observe_attachments_healthy(false, &now);
        assert_eq!(state.attachments_unhealthy_count, 1, "a second unhealthy observation is the same episode");
        state.observe_attachments_healthy(true, &now);
        state.observe_attachments_healthy(false, &now);
        assert_eq!(state.attachments_unhealthy_count, 2);

        state.update_degraded(true, &now);
        let since = state.degraded_since.clone();
        state.update_degraded(true, &GoTime::now().add(GoDuration::from_secs(5)));
        assert_eq!(state.degraded_since, since, "degraded since moved while still degraded");
        state.update_degraded(false, &now);
        assert!(state.degraded_since.is_zero());
        state.update_pressure(true, &now);
        assert!(!state.pressure_since.is_zero());
        state.update_pressure(false, &now);
        assert!(state.pressure_since.is_zero());

        let mut view = KernelEngineRuntimeView::default();
        apply_kernel_runtime_observability_view(&mut view, &state.snapshot());
        assert_eq!(view.attachments_unhealthy_count, 2);
        assert_eq!(view.last_prune_budget, 0);
    }
}
