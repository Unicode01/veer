//! Port of internal/app/kernel_tcp_idle_timeout_linux.go: the TCP
//! established idle timeout of the kernel flows, configured or chosen by
//! flow-map usage tiers with hysteresis.
//!
//! The state is a field of each runtime's locked state (Go's
//! `rt.tcpIdleTimeout`, guarded by `rt.mu`).

use veer_gocompat::log;
use veer_gocompat::time::GoDuration;

use crate::config::{kernel_tcp_established_idle_timeout_mode, validate_kernel_tcp_established_idle_timeout_seconds};
use crate::kernel_runtime_linux::KERNEL_TCP_FLOW_IDLE_TIMEOUT;

pub use pending::*;

pub const KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_LOW: i64 = 0;
pub const KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_MODERATE: i64 = 1;
pub const KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_HIGH: i64 = 2;
pub const KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_CRITICAL: i64 = 3;

/// Go `kernelTCPAutoIdleTimeoutTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelTCPAutoIdleTimeoutTier {
    pub name: &'static str,
    pub enter_watermark: i64,
    pub release_watermark: i64,
    pub timeout_ns: u64,
}

/// Go `kernelTCPAutoIdleTimeoutTiers`.
pub const KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIERS: [KernelTCPAutoIdleTimeoutTier; 4] = [
    KernelTCPAutoIdleTimeoutTier { name: "low", enter_watermark: 0, release_watermark: 0, timeout_ns: KERNEL_TCP_FLOW_IDLE_TIMEOUT },
    KernelTCPAutoIdleTimeoutTier { name: "moderate", enter_watermark: 50, release_watermark: 45, timeout_ns: 6 * 60 * 60 * 1_000_000_000 },
    KernelTCPAutoIdleTimeoutTier { name: "high", enter_watermark: 70, release_watermark: 65, timeout_ns: 60 * 60 * 1_000_000_000 },
    KernelTCPAutoIdleTimeoutTier { name: "critical", enter_watermark: 85, release_watermark: 80, timeout_ns: 10 * 60 * 1_000_000_000 },
];

/// Go `kernelTCPIdleTimeoutState`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelTCPIdleTimeoutState {
    pub configured_seconds: i64,
    pub auto_tier: i64,
    pub flows_entries: i64,
    pub flows_capacity: i64,
}

/// Go `newKernelTCPIdleTimeoutState`: an invalid configured value means
/// auto.
pub fn new_kernel_tcp_idle_timeout_state(configured_seconds: i64) -> KernelTCPIdleTimeoutState {
    let configured_seconds = if validate_kernel_tcp_established_idle_timeout_seconds(configured_seconds).is_err() { 0 } else { configured_seconds };
    KernelTCPIdleTimeoutState { configured_seconds, ..Default::default() }
}

fn tier_or_low(tier: i64) -> usize {
    if tier < 0 || tier as usize >= KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIERS.len() {
        KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_LOW as usize
    } else {
        tier as usize
    }
}

impl KernelTCPIdleTimeoutState {
    /// Go `mode`.
    pub fn mode(&self) -> &'static str {
        kernel_tcp_established_idle_timeout_mode(self.configured_seconds)
    }

    /// Go `auto`.
    pub fn auto(&self) -> bool {
        self.configured_seconds == 0
    }

    /// Go `effectiveTimeoutNS`.
    pub fn effective_timeout_ns(&self) -> u64 {
        if self.configured_seconds > 0 {
            return self.configured_seconds as u64 * 1_000_000_000;
        }
        KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIERS[tier_or_low(self.auto_tier)].timeout_ns
    }

    /// Go `effectiveTimeoutSeconds`.
    pub fn effective_timeout_seconds(&self) -> i64 {
        (self.effective_timeout_ns() / 1_000_000_000) as i64
    }

    /// Go `autoTierName`: "" when the timeout is configured.
    pub fn auto_tier_name(&self) -> &'static str {
        if !self.auto() {
            return "";
        }
        KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIERS[tier_or_low(self.auto_tier)].name
    }

    /// Go `observeFlowUsage`: records the flow map usage and moves the auto
    /// tier; reports whether the tier changed.
    pub fn observe_flow_usage(&mut self, entries: i64, capacity: i64) -> bool {
        self.flows_entries = entries.max(0);
        self.flows_capacity = capacity.max(0);
        if !self.auto() {
            return false;
        }
        let previous_tier = self.auto_tier;
        let tiers = &KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIERS;
        if self.auto_tier < 0 || self.auto_tier as usize >= tiers.len() || capacity <= 0 {
            self.auto_tier = KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_LOW;
            return self.auto_tier != previous_tier;
        }
        while (self.auto_tier as usize) + 1 < tiers.len() {
            let next = tiers[self.auto_tier as usize + 1];
            if entries < kernel_runtime_pressure_threshold(capacity, next.enter_watermark) {
                break;
            }
            self.auto_tier += 1;
        }
        while self.auto_tier > KERNEL_TCP_AUTO_IDLE_TIMEOUT_TIER_LOW {
            let current = tiers[self.auto_tier as usize];
            if entries >= kernel_runtime_pressure_threshold(capacity, current.release_watermark) {
                break;
            }
            self.auto_tier -= 1;
        }
        self.auto_tier != previous_tier
    }
}

/// Go `logKernelTCPIdleTimeoutTransition`.
pub fn log_kernel_tcp_idle_timeout_transition(engine: &str, previous: &KernelTCPIdleTimeoutState, next: &KernelTCPIdleTimeoutState) {
    if previous.effective_timeout_ns() == next.effective_timeout_ns() {
        return;
    }
    log::printf!(
        "{engine} dataplane TCP established idle timeout auto-adjusted: {} ({}) -> {} ({}), flows={}",
        previous.auto_tier_name(),
        GoDuration::from_nanos(previous.effective_timeout_ns() as i64),
        next.auto_tier_name(),
        GoDuration::from_nanos(next.effective_timeout_ns() as i64),
        kernel_runtime_pressure_usage(next.flows_entries, next.flows_capacity),
    );
}

/// Items of other groups' files this module uses (3b-5: the pressure
/// arithmetic). Both are faithful copies so this module's tests run; 3b-5
/// replaces them with its own.
pub mod pending {
    /// RIIR-NEEDS(3b-5): kernel_runtime_pressure_linux.go `kernelRuntimePressureThreshold`.
    pub fn kernel_runtime_pressure_threshold(capacity: i64, watermark: i64) -> i64 {
        if capacity <= 0 {
            return 0;
        }
        ((capacity * watermark + 99) / 100).max(1)
    }

    /// RIIR-NEEDS(3b-5): `kernelRuntimePressureUsage` (Go `%.1f%%`).
    pub fn kernel_runtime_pressure_usage(entries: i64, capacity: i64) -> String {
        if capacity <= 0 {
            return format!("{entries}/0");
        }
        format!("{entries}/{capacity} ({:.1}%)", (entries as f64 * 100.0) / capacity as f64)
    }
}

#[cfg(test)]
mod tests {
    //! kernel_tcp_idle_timeout_linux_test.go.
    use super::*;
    use crate::config::{KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED};

    const HOUR: u64 = 60 * 60 * 1_000_000_000;
    const MINUTE: u64 = 60 * 1_000_000_000;

    fn check(state: &KernelTCPIdleTimeoutState, mode: &str, tier: &str, timeout_ns: u64) {
        assert_eq!(state.mode(), mode);
        assert_eq!(state.auto_tier_name(), tier);
        assert_eq!(state.effective_timeout_ns(), timeout_ns);
    }

    // TestKernelTCPIdleTimeoutAutoTiersAndHysteresis.
    #[test]
    fn kernel_tcp_idle_timeout_auto_tiers_and_hysteresis() {
        let auto = KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_AUTO;
        let mut state = new_kernel_tcp_idle_timeout_state(0);
        check(&state, auto, "low", 24 * HOUR);
        for (name, entries, tier, timeout) in [
            ("below moderate watermark", 49, "low", 24 * HOUR),
            ("enter moderate", 50, "moderate", 6 * HOUR),
            ("moderate hysteresis", 46, "moderate", 6 * HOUR),
            ("release moderate", 44, "low", 24 * HOUR),
            ("jump to critical", 85, "critical", 10 * MINUTE),
            ("critical hysteresis", 84, "critical", 10 * MINUTE),
            ("release critical to high", 79, "high", HOUR),
            ("high hysteresis", 66, "high", HOUR),
            ("release high to moderate", 64, "moderate", 6 * HOUR),
            ("release moderate to low", 44, "low", 24 * HOUR),
        ] {
            state.observe_flow_usage(entries, 100);
            assert_eq!((state.auto_tier_name(), state.effective_timeout_ns()), (tier, timeout), "{name}");
        }
        state.observe_flow_usage(90, 100);
        state.observe_flow_usage(0, 0);
        check(&state, auto, "low", 24 * HOUR);
        assert_eq!(state.effective_timeout_seconds(), 24 * 60 * 60);
    }

    // TestKernelTCPIdleTimeoutFixedValueIgnoresFlowUsage.
    #[test]
    fn kernel_tcp_idle_timeout_fixed_value_ignores_flow_usage() {
        let mut state = new_kernel_tcp_idle_timeout_state(1234);
        assert!(!state.observe_flow_usage(99, 100));
        check(&state, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED, "", 1234 * 1_000_000_000);
        assert_eq!(new_kernel_tcp_idle_timeout_state(-5), new_kernel_tcp_idle_timeout_state(0));
    }

    // TestKernelRuntimeConstructorsPropagateFixedTCPIdleTimeout (the TC
    // half; the XDP half is in kernel_runtime_xdp_linux's tests).
    #[test]
    fn kernel_runtime_constructors_propagate_fixed_tcp_idle_timeout() {
        let cfg = crate::model::Config { kernel_tcp_established_idle_timeout_seconds: 7200, ..Default::default() };
        let rt = crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(Some(&cfg));
        check(&rt.state.lock().tcp_idle_timeout, KERNEL_TCP_ESTABLISHED_IDLE_TIMEOUT_MODE_FIXED, "", 2 * HOUR);
    }

    #[test]
    fn pressure_helpers_follow_go() {
        assert_eq!(kernel_runtime_pressure_threshold(0, 50), 0);
        assert_eq!(kernel_runtime_pressure_threshold(1, 1), 1);
        assert_eq!(kernel_runtime_pressure_threshold(100, 85), 85);
        assert_eq!(kernel_runtime_pressure_threshold(101, 50), 51);
        assert_eq!(kernel_runtime_pressure_usage(5, 0), "5/0");
        assert_eq!(kernel_runtime_pressure_usage(85, 100), "85/100 (85.0%)");
        assert_eq!(kernel_runtime_pressure_usage(1, 3), "1/3 (33.3%)");
        let mut low = new_kernel_tcp_idle_timeout_state(0);
        let previous = low.clone();
        low.observe_flow_usage(90, 100);
        // Logs only when the timeout changes.
        log_kernel_tcp_idle_timeout_transition("tc", &previous, &previous);
        log_kernel_tcp_idle_timeout_transition("tc", &previous, &low);
        assert_eq!(GoDuration::from_nanos(low.effective_timeout_ns() as i64).to_string(), "10m0s");
    }
}
