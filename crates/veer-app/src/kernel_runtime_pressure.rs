//! Port of internal/app/kernel_runtime_pressure.go: the pressure levels a
//! kernel engine reports and the snapshot the ProcessManager keeps of them.
//!
//! Go's `kernelRuntimePressureLevel` is a string type; here it is an enum
//! whose [`KernelRuntimePressureLevel::as_str`] is that string ("" for
//! none). Go's optional `kernelPressureAwareRuntime` interface is the
//! [`KernelRuleRuntime::as_pressure_aware`] accessor.

use veer_gocompat::time::GoTime;

use crate::kernel_runtime::KernelRuleRuntime;

/// Go `kernelRuntimePressureLevel`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum KernelRuntimePressureLevel {
    /// `kernelRuntimePressureLevelNone` ("").
    #[default]
    None,
    /// `kernelRuntimePressureLevelHold` ("hold").
    Hold,
    /// `kernelRuntimePressureLevelShed` ("shed").
    Shed,
    /// `kernelRuntimePressureLevelFull` ("full").
    Full,
}

/// Go `kernelRuntimePressureShedFallbackDivisor`.
pub const KERNEL_RUNTIME_PRESSURE_SHED_FALLBACK_DIVISOR: i64 = 4;

impl KernelRuntimePressureLevel {
    /// The Go string value of the level.
    pub fn as_str(&self) -> &'static str {
        match self {
            KernelRuntimePressureLevel::None => "",
            KernelRuntimePressureLevel::Hold => "hold",
            KernelRuntimePressureLevel::Shed => "shed",
            KernelRuntimePressureLevel::Full => "full",
        }
    }

    /// Go `active`.
    pub fn active(&self) -> bool {
        *self != KernelRuntimePressureLevel::None
    }

    /// Go `blocksKernelAvailability`.
    pub fn blocks_kernel_availability(&self) -> bool {
        *self == KernelRuntimePressureLevel::Full
    }

    /// Go `requiresRedistribute`.
    pub fn requires_redistribute(&self) -> bool {
        matches!(self, KernelRuntimePressureLevel::Shed | KernelRuntimePressureLevel::Full)
    }
}

/// Go `kernelRuntimePressureSnapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelRuntimePressureSnapshot {
    pub engine: String,
    pub level: KernelRuntimePressureLevel,
    pub active: bool,
    pub reason: String,
    pub assigned_entries: i64,
    pub sampled_at: GoTime,
    pub flows_entries: i64,
    pub flows_capacity: i64,
    pub nat_entries: i64,
    pub nat_capacity: i64,
}

impl KernelRuntimePressureSnapshot {
    /// Go `level()`: the level, or hold for a snapshot that only says it is
    /// active.
    pub fn level(&self) -> KernelRuntimePressureLevel {
        if self.level != KernelRuntimePressureLevel::None {
            return self.level;
        }
        if self.active {
            return KernelRuntimePressureLevel::Hold;
        }
        KernelRuntimePressureLevel::None
    }

    /// Go `active()`.
    pub fn is_active(&self) -> bool {
        self.level().active()
    }
}

/// Go `kernelPressureAwareRuntime`.
pub trait KernelPressureAwareRuntime {
    fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot;
}

/// Go `snapshotKernelRuntimePressure`.
pub fn snapshot_kernel_runtime_pressure(rt: Option<&dyn KernelRuleRuntime>) -> KernelRuntimePressureSnapshot {
    match rt.and_then(|rt| rt.as_pressure_aware()) {
        Some(aware) => aware.pressure_snapshot(),
        None => KernelRuntimePressureSnapshot::default(),
    }
}

/// Go `kernelRuntimeNeedsRedistribute`.
pub fn kernel_runtime_needs_redistribute(rt: Option<&dyn KernelRuleRuntime>) -> (bool, String) {
    kernel_runtime_needs_redistribute_snapshot(&snapshot_kernel_runtime_pressure(rt))
}

/// Go `kernelRuntimeNeedsRedistributeSnapshot`. Never without userspace
/// forwarding: the redistribution would move no owner out of the kernel
/// (`apply_kernel_pressure_policy`), and come again at every check.
pub fn kernel_runtime_needs_redistribute_snapshot(snapshot: &KernelRuntimePressureSnapshot) -> (bool, String) {
    if !crate::edition::USERSPACE_FORWARD || !snapshot.level().requires_redistribute() || snapshot.assigned_entries <= 0 {
        return (false, String::new());
    }
    (true, snapshot.reason.clone())
}

/// Go `kernelRuntimePressureCleared`.
pub fn kernel_runtime_pressure_cleared(previous: &KernelRuntimePressureSnapshot, current: &KernelRuntimePressureSnapshot) -> bool {
    previous.is_active() && !current.is_active()
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_pressure_test.go.
    use std::collections::BTreeMap;

    use anyhow::Result;

    use super::*;
    use crate::kernel_runtime::{empty_kernel_rule_stats_snapshot, KernelRuleApplyResults, KernelRuleStatsSnapshot};
    use crate::model::Rule;

    struct PressureRuntime(KernelRuntimePressureSnapshot);

    impl KernelPressureAwareRuntime for PressureRuntime {
        fn pressure_snapshot(&self) -> KernelRuntimePressureSnapshot {
            self.0.clone()
        }
    }

    impl KernelRuleRuntime for PressureRuntime {
        fn available(&self) -> (bool, String) {
            (true, String::new())
        }
        fn reconcile(&self, _rules: &[Rule]) -> Result<KernelRuleApplyResults> {
            Ok(BTreeMap::new())
        }
        fn snapshot_stats(&self) -> Result<KernelRuleStatsSnapshot> {
            Ok(empty_kernel_rule_stats_snapshot())
        }
        fn maintain(&self) -> Result<()> {
            Ok(())
        }
        fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
            BTreeMap::new()
        }
        fn close(&self) -> Result<()> {
            Ok(())
        }
        fn as_pressure_aware(&self) -> Option<&dyn KernelPressureAwareRuntime> {
            Some(self)
        }
    }

    // TestKernelRuntimeNeedsRedistributeRequiresAssignedEntries.
    #[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
    #[test]
    fn kernel_runtime_needs_redistribute_requires_assigned_entries() {
        let mut rt = PressureRuntime(KernelRuntimePressureSnapshot {
            level: KernelRuntimePressureLevel::Shed,
            active: true,
            reason: "kernel dataplane pressure".into(),
            assigned_entries: 4,
            ..Default::default()
        });
        let (need, reason) = kernel_runtime_needs_redistribute(Some(&rt));
        assert!(need, "kernelRuntimeNeedsRedistribute() = false, want true");
        assert!(!reason.is_empty());

        rt.0.level = KernelRuntimePressureLevel::Hold;
        assert!(!kernel_runtime_needs_redistribute(Some(&rt)).0, "true for hold pressure");

        rt.0.level = KernelRuntimePressureLevel::Shed;
        rt.0.assigned_entries = 0;
        assert!(!kernel_runtime_needs_redistribute(Some(&rt)).0, "true without assigned entries");

        rt.0.active = false;
        rt.0.level = KernelRuntimePressureLevel::None;
        rt.0.assigned_entries = 2;
        assert!(!kernel_runtime_needs_redistribute(Some(&rt)).0, "true without active pressure");

        assert_eq!(kernel_runtime_needs_redistribute(None), (false, String::new()));
    }

    // TestKernelRuntimePressureCleared.
    #[test]
    fn kernel_runtime_pressure_cleared_follows_go() {
        let previous = KernelRuntimePressureSnapshot {
            level: KernelRuntimePressureLevel::Hold,
            active: true,
            reason: "kernel dataplane pressure".into(),
            engine: "tc".into(),
            ..Default::default()
        };
        let current = KernelRuntimePressureSnapshot::default();
        assert!(kernel_runtime_pressure_cleared(&previous, &current), "active -> inactive");
        assert!(!kernel_runtime_pressure_cleared(&KernelRuntimePressureSnapshot::default(), &current));
        let still = KernelRuntimePressureSnapshot { level: KernelRuntimePressureLevel::Hold, active: true, ..Default::default() };
        assert!(!kernel_runtime_pressure_cleared(&previous, &still));
    }

    #[test]
    fn levels_follow_go() {
        use KernelRuntimePressureLevel::*;
        assert_eq!([None.as_str(), Hold.as_str(), Shed.as_str(), Full.as_str()], ["", "hold", "shed", "full"]);
        assert!(!None.active() && Hold.active() && Shed.active() && Full.active());
        assert!(Full.blocks_kernel_availability() && !Shed.blocks_kernel_availability());
        assert!(Shed.requires_redistribute() && Full.requires_redistribute() && !Hold.requires_redistribute());
    }
}
