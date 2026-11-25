//! Port of internal/app/kernel_runtime_capability_linux.go: whether the
//! kernel can run the TC and XDP dataplanes, from internal/kernelcap's
//! detection (veer_sys::kernelcap, detected once per process).
//!
//! Go's `detectKernelRuntimeCapabilities` is a package variable tests
//! replace; here it is a process-wide override (`None` = detect).

use veer_sys::kernelcap::{self, KernelCapabilities};

use crate::gosync::RwLock;

static KERNEL_RUNTIME_CAPABILITIES_OVERRIDE: RwLock<Option<KernelCapabilities>> = RwLock::new(None);

/// Go `detectKernelRuntimeCapabilities`.
pub fn detect_kernel_runtime_capabilities() -> KernelCapabilities {
    if let Some(caps) = KERNEL_RUNTIME_CAPABILITIES_OVERRIDE.read().as_ref() {
        return caps.clone();
    }
    kernelcap::detect_kernel_capabilities()
}

/// Go `tcKernelRuntimeCapabilityUnavailableReason`: "" when the TC
/// dataplane is available.
pub fn tc_kernel_runtime_capability_unavailable_reason() -> String {
    let caps = detect_kernel_runtime_capabilities();
    if caps.tc.available {
        return String::new();
    }
    if !caps.tc.reason.is_empty() {
        return caps.tc.reason;
    }
    "TC dataplane unavailable on this kernel".to_string()
}

/// Go `xdpKernelRuntimeCapabilityUnavailableReason`: checks the XDP
/// dataplane for the attach modes the runtime may use. Without generic
/// mode it attaches in driver mode only, which the generic attach probe on
/// lo says nothing about.
pub fn xdp_kernel_runtime_capability_unavailable_reason(allow_generic: bool) -> String {
    let caps = detect_kernel_runtime_capabilities();
    let (check, label) = if allow_generic {
        (caps.xdp_generic.clone(), "XDP generic dataplane")
    } else {
        (kernelcap::xdp_driver_dataplane(&caps), "XDP driver dataplane")
    };
    if check.available {
        return String::new();
    }
    if !check.reason.is_empty() {
        return check.reason;
    }
    format!("{label} unavailable on this kernel")
}

/// Go `setKernelRuntimeCapabilitiesForTest`: runs `f` with the detection
/// replaced; tests that replace it serialize on a lock.
#[cfg(test)]
pub fn with_kernel_runtime_capabilities_for_test<R>(caps: KernelCapabilities, f: impl FnOnce() -> R) -> R {
    static TEST_LOCK: crate::gosync::Mutex<()> = crate::gosync::Mutex::new(());
    let _serial = TEST_LOCK.lock();
    let previous = KERNEL_RUNTIME_CAPABILITIES_OVERRIDE.write().replace(caps);
    struct Restore(Option<KernelCapabilities>);
    impl Drop for Restore {
        fn drop(&mut self) {
            *KERNEL_RUNTIME_CAPABILITIES_OVERRIDE.write() = self.0.take();
        }
    }
    let _restore = Restore(previous);
    f()
}

#[cfg(test)]
mod tests {
    //! kernel_runtime_capability_linux_test.go.
    use veer_sys::kernelcap::{CapabilityCheck, NetlinkCapabilities};

    use super::*;
    use crate::kernel_runtime::KernelRuleRuntime;
    use crate::model::Config;

    fn check(available: bool, reason: &str) -> CapabilityCheck {
        CapabilityCheck { available, reason: reason.into() }
    }

    // TestTCKernelRuntimeUnavailableWhenCapabilitiesMissing.
    #[test]
    #[ignore = "RIIR-NEEDS(3b-5): Available reaches the current_availability_locked stub"]
    fn tc_kernel_runtime_unavailable_when_capabilities_missing() {
        let caps = KernelCapabilities {
            tc: check(false, "TC dataplane unavailable: missing sched_cls"),
            xdp_generic: check(true, ""),
            ..Default::default()
        };
        with_kernel_runtime_capabilities_for_test(caps, || {
            let rt = crate::kernel_runtime_linux::new_tc_kernel_rule_runtime(Some(&Config::default()));
            let (available, reason) = rt.available();
            assert!(!available, "Available() = true, want false when TC capability is missing");
            assert!(reason.contains("missing sched_cls"), "{reason}");
        });
    }

    #[test]
    fn tc_reason_falls_back_to_a_generic_text() {
        with_kernel_runtime_capabilities_for_test(KernelCapabilities::default(), || {
            assert_eq!(tc_kernel_runtime_capability_unavailable_reason(), "TC dataplane unavailable on this kernel");
            assert_eq!(xdp_kernel_runtime_capability_unavailable_reason(true), "XDP generic dataplane unavailable on this kernel");
        });
        let caps = KernelCapabilities { tc: check(true, ""), ..Default::default() };
        with_kernel_runtime_capabilities_for_test(caps, || assert_eq!(tc_kernel_runtime_capability_unavailable_reason(), ""));
    }

    // TestXDPKernelRuntimeDriverOnlyIgnoresTheGenericAttachProbe.
    #[test]
    fn xdp_kernel_runtime_driver_only_ignores_the_generic_attach_probe() {
        let ok = check(true, "");
        let probe = check(false, "XDP generic attach unavailable: operation not permitted");
        let caps = KernelCapabilities {
            bpf_map_array: ok.clone(),
            bpf_map_hash: ok.clone(),
            bpf_map_per_cpu_hash: ok.clone(),
            bpf_map_per_cpu_array: ok.clone(),
            bpf_map_prog_array: ok.clone(),
            bpf_map_dev_map_hash: ok.clone(),
            bpfxdp: ok.clone(),
            xdp_generic_attach: probe.clone(),
            xdp_generic: check(false, &format!("XDP generic dataplane unavailable: {}", probe.reason)),
            netlink: NetlinkCapabilities { route_socket: ok.clone(), link_list: ok.clone(), route_list: ok, ..Default::default() },
            ..Default::default()
        };
        with_kernel_runtime_capabilities_for_test(caps, || {
            assert_eq!(xdp_kernel_runtime_capability_unavailable_reason(false), "");
            let reason = xdp_kernel_runtime_capability_unavailable_reason(true);
            assert!(reason.contains("operation not permitted"), "{reason}");
        });
    }
}
