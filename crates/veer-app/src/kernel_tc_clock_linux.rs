//! Port of internal/app/kernel_tc_clock_linux.go.
//!
//! The TC programs only compare flow timestamps against windows of a second
//! or more. bpf_ktime_get_coarse_ns (Linux 5.11+) reads the same
//! CLOCK_MONOTONIC as bpf_ktime_get_ns at tick resolution, so it lags by at
//! most one tick, and it skips the clocksource read, which costs tens of
//! nanoseconds per packet on virtualised clocks such as kvm-clock. Older
//! kernels keep bpf_ktime_get_ns.
//!
//! The rewrite is veer-ebpf's (`CollectionSpec::use_coarse_clock`, which
//! changes every program of the spec: all TC programs share the flow maps,
//! so they must read the same clock); the probe runs once per process.

use std::sync::OnceLock;

use veer_ebpf::CollectionSpec;

pub use veer_ebpf::asm::{FN_KTIME_GET_COARSE_NS, FN_KTIME_GET_NS};

/// Go `kernelCoarseClockSupported`: the kernel has bpf_ktime_get_coarse_ns
/// for tc programs (probed once).
pub fn kernel_coarse_clock_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| veer_ebpf::features::have_program_helper(veer_ebpf::ProgramType::SCHED_CLS, FN_KTIME_GET_COARSE_NS).is_ok())
}

/// Go `useKernelCoarseClock`: switches every bpf_ktime_get_ns call in spec
/// to bpf_ktime_get_coarse_ns and reports how many calls it changed.
pub fn use_kernel_coarse_clock(spec: &mut CollectionSpec) -> usize {
    spec.use_coarse_clock()
}

#[cfg(test)]
mod tests {
    //! kernel_tc_clock_linux_test.go (the instruction-level test is
    //! veer-ebpf's fold::tests::coarse_clock_rewrites_helper_calls_only).
    use super::*;

    fn helper_calls(spec: &CollectionSpec, helper: i32) -> usize {
        let mut count = 0;
        for prog in spec.programs.values() {
            let mut i = 0;
            while i < prog.instructions.len() {
                let ins = &prog.instructions[i];
                if ins.is_ld_imm64() {
                    i += 2;
                    continue;
                }
                if ins.is_builtin_call() && ins.imm == helper {
                    count += 1;
                }
                i += 1;
            }
        }
        count
    }

    // TestEmbeddedTCObjectsReadTheClockThroughSwitchableCalls.
    #[test]
    fn embedded_tc_objects_read_the_clock_through_switchable_calls() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
        let object: &[u8] = &object;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        let mut spec = CollectionSpec::from_bytes(object).unwrap();
        let before = helper_calls(&spec, FN_KTIME_GET_NS);
        assert!(before > 0, "the tc object reads the clock through no bpf_ktime_get_ns call");
        assert_eq!(helper_calls(&spec, FN_KTIME_GET_COARSE_NS), 0);
        assert_eq!(use_kernel_coarse_clock(&mut spec), before);
        assert_eq!(helper_calls(&spec, FN_KTIME_GET_NS), 0);
        assert_eq!(helper_calls(&spec, FN_KTIME_GET_COARSE_NS), before);
    }
}
