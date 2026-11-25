//! Port of internal/app/kernel_load_settings_linux.go.
//!
//! The TC and XDP objects take their settings when they are loaded instead
//! of being built once per combination. Each setting is a const volatile
//! global in the object's .rodata, written into the spec before loading; the
//! loader then freezes .rodata, so the verifier reads the value as a
//! constant. The setting, the fold of its reads and the hash tag are
//! veer-ebpf's (`CollectionSpec::set_kernel_load_settings`,
//! `fold::load_settings_tag`); this module keeps Go's names.

use anyhow::Result;
use veer_ebpf::CollectionSpec;

/// Go `kernelLoadTrafficStatsVariable`.
pub const KERNEL_LOAD_TRAFFIC_STATS_VARIABLE: &str = veer_ebpf::fold::TRAFFIC_STATS_VARIABLE;

/// Go `setKernelLoadSettings`: writes the load-time settings into spec and
/// folds their reads.
pub fn set_kernel_load_settings(spec: &mut CollectionSpec, enable_traffic_stats: bool) -> Result<()> {
    spec.set_kernel_load_settings(enable_traffic_stats)?;
    Ok(())
}

/// Go `kernelLoadSettingsTag`: names the settings for the hot-restart
/// object hash.
pub fn kernel_load_settings_tag(enable_traffic_stats: bool) -> String {
    veer_ebpf::fold::load_settings_tag(enable_traffic_stats)
}

#[cfg(test)]
mod tests {
    //! kernel_load_settings_linux_test.go (the instruction-level fold tests
    //! are veer-ebpf's fold::tests).
    use super::*;

    #[test]
    fn load_settings_tag_names_the_setting() {
        assert_eq!(kernel_load_settings_tag(false), "forward_load_traffic_stats=0");
        assert_eq!(kernel_load_settings_tag(true), "forward_load_traffic_stats=1");
    }

    // TestEmbeddedObjectsFoldEveryTrafficStatsRead (the tc object; the xdp
    // object is in kernel_runtime_xdp_linux's tests): after the fold no program reads the
    // setting through a load right after its address any more.
    #[test]
    fn embedded_objects_fold_every_traffic_stats_read() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        for enable in [false, true] {
            let mut spec = CollectionSpec::from_bytes(object).unwrap();
            assert!(spec.variable(KERNEL_LOAD_TRAFFIC_STATS_VARIABLE).expect("the setting").constant(), "the setting is not read-only");
            let folded = spec.set_kernel_load_settings(enable).unwrap();
            assert!(folded > 0, "no read of the setting was folded");
            assert_eq!(spec.set_kernel_load_settings(enable).unwrap(), 0, "a second fold found reads left");
            assert_eq!(spec.variable_value(KERNEL_LOAD_TRAFFIC_STATS_VARIABLE).unwrap(), &(enable as u32).to_ne_bytes());
        }
    }

    #[test]
    fn an_object_without_the_setting_is_refused() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT;
        if object.is_empty() {
            return;
        }
        let mut spec = CollectionSpec::from_bytes(object).unwrap();
        spec.variables.clear();
        let err = set_kernel_load_settings(&mut spec, true).unwrap_err();
        assert_eq!(format!("{err:#}"), "eBPF object has no forward_load_traffic_stats setting");
    }
}
