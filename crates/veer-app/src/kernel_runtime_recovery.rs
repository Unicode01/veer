//! Port of internal/app/kernel_runtime_recovery.go: attachment health and
//! self-heal results of the kernel engines, the adaptive maintenance
//! cadence and the heal backoff.
//!
//! Go's optional `kernelAttachmentHealthRuntime` and
//! `kernelAttachmentHealRuntime` interfaces are the
//! [`KernelRuleRuntime::as_attachment_health`] and
//! [`KernelRuleRuntime::as_attachment_heal`] accessors; the engines'
//! implementations are in kernel_runtime_recovery_linux.rs.

use veer_gocompat::time::GoTime;

use crate::config::go_trim_space;
use crate::kernel_runtime::KernelRuleRuntime;
use crate::procmgr::KERNEL_ATTACHMENT_HEAL_BACKOFF;

/// Go `kernelMaintenanceFullScanEvery`.
pub const KERNEL_MAINTENANCE_FULL_SCAN_EVERY: i64 = 6;
/// Go `kernelMaintenanceFullScanMinEvery`.
pub const KERNEL_MAINTENANCE_FULL_SCAN_MIN_EVERY: i64 = 3;
/// Go `kernelMaintenanceFullScanMaxEvery`.
pub const KERNEL_MAINTENANCE_FULL_SCAN_MAX_EVERY: i64 = 12;
/// Go `kernelErrnoNoDevice` (ENODEV).
pub const KERNEL_ERRNO_NO_DEVICE: i32 = 19;
/// Go `kernelErrnoNoSuchIO` (ENXIO).
pub const KERNEL_ERRNO_NO_SUCH_IO: i32 = 6;

/// Go `kernelAttachmentHealthSnapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAttachmentHealthSnapshot {
    pub engine: String,
    pub loaded: bool,
    pub active_entries: i64,
    pub healthy: bool,
}

/// Go `kernelAttachmentHealthRuntime`.
pub trait KernelAttachmentHealthRuntime {
    fn attachment_health_snapshot(&self) -> Vec<KernelAttachmentHealthSnapshot>;
}

/// Go `kernelAttachmentHealResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAttachmentHealResult {
    pub engine: String,
    pub reattached: i64,
    pub detached: i64,
}

/// Go `kernelAttachmentHealRuntime`. Go returns the results gathered so far
/// with an error; the ordered runtime does, so the error carries them.
pub trait KernelAttachmentHealRuntime {
    fn heal_attachments(&self) -> (Vec<KernelAttachmentHealResult>, Option<anyhow::Error>);
}

/// Go `kernelAdaptiveMaintenanceState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAdaptiveMaintenanceState {
    pub cycles_since_full: i64,
    pub force_full: bool,
    pub full_scan_every: i64,
}

/// Go `snapshotKernelAttachmentHealth`.
pub fn snapshot_kernel_attachment_health(rt: Option<&dyn KernelRuleRuntime>) -> Vec<KernelAttachmentHealthSnapshot> {
    match rt.and_then(|rt| rt.as_attachment_health()) {
        Some(aware) => aware.attachment_health_snapshot(),
        None => Vec::new(),
    }
}

/// Go `healKernelAttachments`.
pub fn heal_kernel_attachments(rt: Option<&dyn KernelRuleRuntime>) -> (Vec<KernelAttachmentHealResult>, Option<anyhow::Error>) {
    match rt.and_then(|rt| rt.as_attachment_heal()) {
        Some(healer) => healer.heal_attachments(),
        None => (Vec::new(), None),
    }
}

/// The engine's label, "kernel" when it has none.
fn engine_label(engine: &str) -> &str {
    let engine = go_trim_space(engine);
    if engine.is_empty() {
        "kernel"
    } else {
        engine
    }
}

/// Go `summarizeUnhealthyKernelAttachments`.
pub fn summarize_unhealthy_kernel_attachments(items: &[KernelAttachmentHealthSnapshot]) -> String {
    let mut labels: Vec<String> = items
        .iter()
        .filter(|item| item.active_entries > 0 && !item.healthy)
        .map(|item| format!("{}(active_entries={})", engine_label(&item.engine), item.active_entries))
        .collect();
    labels.sort();
    labels.join(", ")
}

/// Go `summarizeKernelAttachmentHealResults`.
pub fn summarize_kernel_attachment_heal_results(items: &[KernelAttachmentHealResult]) -> String {
    let mut labels: Vec<String> = items
        .iter()
        .filter(|item| item.reattached > 0 || item.detached > 0)
        .map(|item| format!("{}(reattach={} detach={})", engine_label(&item.engine), item.reattached, item.detached))
        .collect();
    labels.sort();
    labels.join(", ")
}

/// Go `kernelAttachmentHealOutcomeSummary`.
pub fn kernel_attachment_heal_outcome_summary(raw_summary: &str, remaining_issue: &str) -> String {
    let raw_summary = go_trim_space(raw_summary);
    if !raw_summary.is_empty() {
        return raw_summary.to_string();
    }
    if go_trim_space(remaining_issue).is_empty() {
        return "issue cleared without targeted attachment changes".to_string();
    }
    "no targeted attachment changes applied".to_string()
}

/// Go `kernelAttachmentHealErrorRequiresRedistribute`.
pub fn kernel_attachment_heal_error_requires_redistribute(err: Option<&anyhow::Error>) -> bool {
    err.is_some()
}

/// The errno in an error chain as Go's `errors.Is(err, syscall.Errno(n))`
/// sees it: a system call error of std, veer-sys' netlink or veer-ebpf.
pub fn kernel_error_chain_errno(err: &anyhow::Error) -> Option<i32> {
    for e in err.chain() {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if let Some(code) = io.raw_os_error() {
                return Some(code);
            }
        }
        if let Some(errno) = e.downcast_ref::<veer_sys::netlink::Errno>() {
            return Some(errno.0);
        }
        #[cfg(target_os = "linux")]
        if let Some(code) = e.downcast_ref::<veer_ebpf::Error>().and_then(|e| e.raw_os_error()) {
            return Some(code);
        }
    }
    None
}

/// Go `kernelAttachmentHealErrorIsDisappearingInterface`.
pub fn kernel_attachment_heal_error_is_disappearing_interface(err: Option<&anyhow::Error>) -> bool {
    let Some(err) = err else { return false };
    if matches!(kernel_error_chain_errno(err), Some(KERNEL_ERRNO_NO_DEVICE) | Some(KERNEL_ERRNO_NO_SUCH_IO)) {
        return true;
    }
    is_disappearing_kernel_interface_reason(&format!("{err:#}"))
}

/// Go `isDisappearingKernelInterfaceReason`.
pub fn is_disappearing_kernel_interface_reason(reason: &str) -> bool {
    let text = go_trim_space(reason).to_lowercase();
    text.contains("no such device") || text.contains("link not found") || text.contains("cannot find device")
}

impl KernelAdaptiveMaintenanceState {
    /// Go `requestFull`.
    pub fn request_full(&mut self) {
        self.force_full = true;
    }

    /// Go `reset`.
    pub fn reset(&mut self) {
        *self = KernelAdaptiveMaintenanceState::default();
    }

    /// Go `fullScanCadence`.
    pub fn full_scan_cadence(&self) -> i64 {
        if self.full_scan_every <= 0 {
            return KERNEL_MAINTENANCE_FULL_SCAN_EVERY;
        }
        self.full_scan_every.clamp(KERNEL_MAINTENANCE_FULL_SCAN_MIN_EVERY, KERNEL_MAINTENANCE_FULL_SCAN_MAX_EVERY)
    }

    /// Go `shouldRunFull`.
    pub fn should_run_full(&mut self, pressure_active: bool) -> bool {
        if pressure_active || self.force_full {
            self.cycles_since_full = 0;
            self.force_full = false;
            return true;
        }
        self.cycles_since_full += 1;
        if self.cycles_since_full >= self.full_scan_cadence() {
            self.cycles_since_full = 0;
            return true;
        }
        false
    }

    /// Go `observeFull`.
    pub fn observe_full(&mut self, pressure_active: bool, success: bool, drift_detected: bool) {
        if !success || drift_detected {
            self.full_scan_every = KERNEL_MAINTENANCE_FULL_SCAN_MIN_EVERY;
        } else if pressure_active {
            if self.full_scan_every <= 0 {
                self.full_scan_every = KERNEL_MAINTENANCE_FULL_SCAN_EVERY;
            }
        } else if self.full_scan_every <= 0 {
            self.full_scan_every = KERNEL_MAINTENANCE_FULL_SCAN_EVERY;
        } else if self.full_scan_every < KERNEL_MAINTENANCE_FULL_SCAN_MAX_EVERY {
            self.full_scan_every += 1;
        }
    }
}

/// Go `nextKernelAttachmentHealState`: (next issue, recovered issue, heal
/// now, next heal time).
pub fn next_kernel_attachment_heal_state(
    previous_issue: &str,
    last_heal_at: &GoTime,
    now: &GoTime,
    current_issue: &str,
) -> (String, String, bool, GoTime) {
    let mut next_heal_at = last_heal_at.clone();
    let mut recovered = String::new();
    let mut heal = false;
    let next_issue;
    if go_trim_space(current_issue).is_empty() {
        if !go_trim_space(previous_issue).is_empty() {
            recovered = previous_issue.to_string();
        }
        next_issue = String::new();
    } else if last_heal_at.is_zero() || now.sub(last_heal_at) >= KERNEL_ATTACHMENT_HEAL_BACKOFF {
        next_issue = current_issue.to_string();
        next_heal_at = now.clone();
        heal = true;
    } else {
        next_issue = current_issue.to_string();
    }
    (next_issue, recovered, heal, next_heal_at)
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_recovery_test.go.
    use anyhow::anyhow;
    use veer_gocompat::time::GoDuration;

    use super::*;

    // TestKernelAdaptiveMaintenanceStateShouldRunFull.
    #[test]
    fn kernel_adaptive_maintenance_state_should_run_full() {
        let mut state = KernelAdaptiveMaintenanceState::default();
        for i in 0..KERNEL_MAINTENANCE_FULL_SCAN_EVERY - 1 {
            assert!(!state.should_run_full(false), "pass {} unexpectedly requested full maintenance", i + 1);
        }
        assert!(state.should_run_full(false), "expected periodic full maintenance on cadence boundary");
        state.request_full();
        assert!(state.should_run_full(false), "requestFull() did not force the next full maintenance pass");
        assert!(!state.should_run_full(false), "forced full maintenance should reset cadence");
        assert!(state.should_run_full(true), "pressure-active maintenance should always run a full pass");
    }

    // TestKernelAdaptiveMaintenanceStateAdaptsCadence.
    #[test]
    fn kernel_adaptive_maintenance_state_adapts_cadence() {
        let mut state = KernelAdaptiveMaintenanceState::default();
        state.observe_full(false, true, false);
        assert_eq!(state.full_scan_cadence(), KERNEL_MAINTENANCE_FULL_SCAN_EVERY);
        state.observe_full(false, true, false);
        assert_eq!(state.full_scan_cadence(), KERNEL_MAINTENANCE_FULL_SCAN_EVERY + 1);
        state.observe_full(false, true, true);
        assert_eq!(state.full_scan_cadence(), KERNEL_MAINTENANCE_FULL_SCAN_MIN_EVERY);
        state.observe_full(true, true, false);
        assert_eq!(state.full_scan_cadence(), KERNEL_MAINTENANCE_FULL_SCAN_MIN_EVERY, "pressure-active clean full keeps the cadence");
    }

    // TestSummarizeUnhealthyKernelAttachments.
    #[test]
    fn summarize_unhealthy_kernel_attachments_follows_go() {
        let summary = summarize_unhealthy_kernel_attachments(&[
            KernelAttachmentHealthSnapshot { engine: "tc".into(), active_entries: 4, healthy: false, ..Default::default() },
            KernelAttachmentHealthSnapshot { engine: "xdp".into(), active_entries: 0, healthy: false, ..Default::default() },
            KernelAttachmentHealthSnapshot { engine: "xdp".into(), active_entries: 2, healthy: true, ..Default::default() },
        ]);
        assert_eq!(summary, "tc(active_entries=4)");
    }

    // TestSummarizeKernelAttachmentHealResults.
    #[test]
    fn summarize_kernel_attachment_heal_results_follows_go() {
        let summary = summarize_kernel_attachment_heal_results(&[
            KernelAttachmentHealResult { engine: "tc".into(), reattached: 1, ..Default::default() },
            KernelAttachmentHealResult { engine: "xdp".into(), detached: 2, ..Default::default() },
            KernelAttachmentHealResult { engine: "  ".into(), ..Default::default() },
        ]);
        assert_eq!(summary, "tc(reattach=1 detach=0), xdp(reattach=0 detach=2)");
    }

    // TestKernelAttachmentHealOutcomeSummary.
    #[test]
    fn kernel_attachment_heal_outcome_summary_follows_go() {
        assert_eq!(kernel_attachment_heal_outcome_summary("tc(reattach=1 detach=0)", ""), "tc(reattach=1 detach=0)");
        assert_eq!(kernel_attachment_heal_outcome_summary("", ""), "issue cleared without targeted attachment changes");
        assert_eq!(kernel_attachment_heal_outcome_summary("", "tc(active_entries=4)"), "no targeted attachment changes applied");
    }

    fn errno_err(code: i32) -> anyhow::Error {
        anyhow::Error::new(std::io::Error::from_raw_os_error(code)).context("repair attachment")
    }

    // TestKernelAttachmentHealErrorRequiresRedistribute and
    // TestKernelAttachmentHealErrorIsDisappearingInterface.
    #[test]
    fn kernel_attachment_heal_errors_follow_go() {
        let cases: Vec<(anyhow::Error, bool)> = vec![
            (errno_err(19), true),
            (anyhow!("repair attachment on ifindex 17: no such device"), true),
            (anyhow!("resolve inbound interface \"tap108i1\": Link not found"), true),
            (errno_err(1), false),
            (anyhow::Error::new(veer_sys::netlink::Errno(6)).context("repair attachment"), true),
        ];
        for (err, disappearing) in &cases {
            assert!(kernel_attachment_heal_error_requires_redistribute(Some(err)), "{err:#}");
            assert_eq!(kernel_attachment_heal_error_is_disappearing_interface(Some(err)), *disappearing, "{err:#}");
        }
        assert!(!kernel_attachment_heal_error_requires_redistribute(None));
        assert!(!kernel_attachment_heal_error_is_disappearing_interface(None));
    }

    // TestNextKernelAttachmentHealState.
    #[test]
    fn next_kernel_attachment_heal_state_follows_go() {
        let now = GoTime::unix(100, 0);
        let half = GoDuration(KERNEL_ATTACHMENT_HEAL_BACKOFF.nanoseconds() / 2);
        let (next_issue, recovered, heal, heal_at) = next_kernel_attachment_heal_state("", &GoTime::default(), &now, "tc(active_entries=4)");
        assert!(next_issue == "tc(active_entries=4)" && recovered.is_empty() && heal && heal_at.equal(&now));

        let (next_issue, recovered, heal, heal_at) = next_kernel_attachment_heal_state(&next_issue, &heal_at, &now.add(half), &next_issue.clone());
        assert!(recovered.is_empty() && !heal, "backoff window unexpectedly requested heal");

        let expiry = now.add(KERNEL_ATTACHMENT_HEAL_BACKOFF);
        let (next_issue, recovered, heal, heal_at) = next_kernel_attachment_heal_state(&next_issue, &heal_at, &expiry, &next_issue.clone());
        assert!(next_issue == "tc(active_entries=4)" && recovered.is_empty() && heal && heal_at.equal(&expiry));

        let (next_issue, recovered, heal, heal_at) = next_kernel_attachment_heal_state(&next_issue, &heal_at, &expiry, "");
        assert!(next_issue.is_empty() && !recovered.is_empty() && !heal && heal_at.equal(&expiry));
    }
}
