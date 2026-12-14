//! Port of internal/app/kernel_load_settings_linux.go.
//!
//! The TC and XDP objects take their settings when they are loaded instead
//! of being built once per combination. Each setting is a const volatile
//! global in the object's .rodata, written into the spec before loading; the
//! loader then freezes .rodata, so the verifier reads the value as a
//! constant. The settings, the fold of their reads and the hash tag are
//! veer-ebpf's (`CollectionSpec::set_kernel_load_settings`,
//! `fold::load_settings_tag`); this module keeps Go's names.

use anyhow::Result;
use veer_ebpf::CollectionSpec;

pub use veer_ebpf::fold::LoadSettings as KernelLoadSettings;

/// Go `kernelLoadTrafficStatsVariable`.
pub const KERNEL_LOAD_TRAFFIC_STATS_VARIABLE: &str = veer_ebpf::fold::TRAFFIC_STATS_VARIABLE;
/// The terminal table's setting (TC object only, docs/DEVICES.md).
pub const KERNEL_LOAD_TERMINALS_VARIABLE: &str = veer_ebpf::fold::TERMINALS_VARIABLE;

/// Go `setKernelLoadSettings`: writes the load-time settings into spec and
/// folds their reads.
pub fn set_kernel_load_settings(spec: &mut CollectionSpec, settings: KernelLoadSettings) -> Result<()> {
    spec.set_kernel_load_settings(settings)?;
    Ok(())
}

/// Go `kernelLoadSettingsTag`: names the settings for the hot-restart
/// object hash.
pub fn kernel_load_settings_tag(settings: KernelLoadSettings) -> String {
    veer_ebpf::fold::load_settings_tag(settings)
}

#[cfg(test)]
mod tests {
    //! kernel_load_settings_linux_test.go (the instruction-level fold tests
    //! are veer-ebpf's fold::tests).
    use super::*;

    #[test]
    fn load_settings_tag_names_the_settings() {
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings::traffic_stats(false)),
            "forward_load_traffic_stats=0,forward_load_terminals=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings::traffic_stats(true)),
            "forward_load_traffic_stats=1,forward_load_terminals=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings { traffic_stats: false, terminals: true, bridge_kfunc: false }),
            "forward_load_traffic_stats=0,forward_load_terminals=1,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings { traffic_stats: false, terminals: false, bridge_kfunc: true }),
            "forward_load_traffic_stats=0,forward_load_terminals=0,forward_load_bridge_kfunc=1"
        );
    }

    // TestEmbeddedObjectsFoldEveryTrafficStatsRead (the tc object; the xdp
    // object is in kernel_runtime_xdp_linux's tests): after the fold no program reads
    // either setting through a load right after its address any more.
    #[test]
    fn embedded_objects_fold_every_setting_read() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        for (traffic_stats, terminals, bridge_kfunc) in [(false, false, false), (true, false, false), (false, true, false), (true, true, true)] {
            let settings = KernelLoadSettings { traffic_stats, terminals, bridge_kfunc };
            let mut spec = CollectionSpec::from_bytes(object).unwrap();
            for name in [KERNEL_LOAD_TRAFFIC_STATS_VARIABLE, KERNEL_LOAD_TERMINALS_VARIABLE, veer_ebpf::fold::BRIDGE_KFUNC_VARIABLE] {
                assert!(spec.variable(name).expect("the setting").constant(), "{name} is not read-only");
            }
            let folded = spec.set_kernel_load_settings(settings).unwrap();
            assert!(folded > 0, "no read of the settings was folded");
            assert_eq!(spec.set_kernel_load_settings(settings).unwrap(), 0, "a second fold found reads left");
            assert_eq!(spec.variable_value(KERNEL_LOAD_TRAFFIC_STATS_VARIABLE).unwrap(), &(traffic_stats as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(KERNEL_LOAD_TERMINALS_VARIABLE).unwrap(), &(terminals as u32).to_ne_bytes());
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
        let err = set_kernel_load_settings(&mut spec, KernelLoadSettings::traffic_stats(true)).unwrap_err();
        assert_eq!(format!("{err:#}"), "eBPF object has no forward_load_traffic_stats setting");
    }
}
