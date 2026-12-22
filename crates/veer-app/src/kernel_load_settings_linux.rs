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
#[path = "../build/line_info.rs"]
mod line_info;

#[cfg(test)]
mod tests {
    //! kernel_load_settings_linux_test.go (the instruction-level fold tests
    //! are veer-ebpf's fold::tests).
    use super::*;

    #[test]
    fn load_settings_tag_names_the_settings() {
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings::traffic_stats(false)),
            "forward_load_traffic_stats=0,forward_load_terminals=0,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings::traffic_stats(true)),
            "forward_load_traffic_stats=1,forward_load_terminals=0,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings { terminals: true, ..Default::default() }),
            "forward_load_traffic_stats=0,forward_load_terminals=1,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings { terminals: true, terminal_pacing: true, ..Default::default() }),
            "forward_load_traffic_stats=0,forward_load_terminals=1,forward_load_terminal_pacing=1,forward_load_tcp_latency=0,forward_load_bridge_kfunc=0"
        );
        assert_eq!(
            kernel_load_settings_tag(KernelLoadSettings { bridge_kfunc: true, ..Default::default() }),
            "forward_load_traffic_stats=0,forward_load_terminals=0,forward_load_terminal_pacing=0,forward_load_tcp_latency=0,forward_load_bridge_kfunc=1"
        );
    }

    // TestEmbeddedObjectsFoldEveryTrafficStatsRead (the tc object; the xdp
    // object is in kernel_runtime_xdp_linux's tests): after the fold no program reads
    // either setting through a load right after its address any more.
    #[test]
    fn embedded_objects_fold_every_setting_read() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
        let object: &[u8] = &object;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        for (traffic_stats, terminals, terminal_pacing, tcp_latency, bridge_kfunc) in [
            (false, false, false, false, false),
            (true, false, false, false, false),
            (false, true, false, false, false),
            (false, true, true, false, false),
            (false, false, false, true, false),
            (true, true, true, true, true),
        ] {
            let settings = KernelLoadSettings { traffic_stats, terminals, terminal_pacing, tcp_latency, bridge_kfunc };
            let mut spec = CollectionSpec::from_bytes(object).unwrap();
            for name in [
                KERNEL_LOAD_TRAFFIC_STATS_VARIABLE,
                KERNEL_LOAD_TERMINALS_VARIABLE,
                veer_ebpf::fold::TERMINAL_PACING_VARIABLE,
                veer_ebpf::fold::TCP_LATENCY_VARIABLE,
                veer_ebpf::fold::BRIDGE_KFUNC_VARIABLE,
            ] {
                assert!(spec.variable(name).expect("the setting").constant(), "{name} is not read-only");
            }
            let folded = spec.set_kernel_load_settings(settings).unwrap();
            assert!(folded > 0, "no read of the settings was folded");
            assert_eq!(spec.set_kernel_load_settings(settings).unwrap(), 0, "a second fold found reads left");
            assert_eq!(spec.variable_value(KERNEL_LOAD_TRAFFIC_STATS_VARIABLE).unwrap(), &(traffic_stats as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(KERNEL_LOAD_TERMINALS_VARIABLE).unwrap(), &(terminals as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(veer_ebpf::fold::TERMINAL_PACING_VARIABLE).unwrap(), &(terminal_pacing as u32).to_ne_bytes());
            assert_eq!(spec.variable_value(veer_ebpf::fold::TCP_LATENCY_VARIABLE).unwrap(), &(tcp_latency as u32).to_ne_bytes());
        }
    }

    /// VEER_EBPF_LINE_INFO=0 (build.rs) takes the source lines out and
    /// nothing else.
    #[test]
    fn an_object_without_line_info_loads_the_same_programs() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
        let object: &[u8] = &object;
        if object.is_empty() {
            eprintln!("skipped: forward-tc-bpf.o was not embedded");
            return;
        }
        let Some(stripped) = line_info::without_line_info(object) else {
            return; // This build has taken them out.
        };
        assert!(stripped.len() * 2 < object.len(), "{} of {} bytes left", stripped.len(), object.len());
        assert!(line_info::without_line_info(&stripped).is_none());
        let (full, small) = (CollectionSpec::from_bytes(object).unwrap(), CollectionSpec::from_bytes(&stripped).unwrap());
        assert_eq!(full.programs.keys().collect::<Vec<_>>(), small.programs.keys().collect::<Vec<_>>());
        assert_eq!(full.maps.keys().collect::<Vec<_>>(), small.maps.keys().collect::<Vec<_>>());
        for (name, program) in &full.programs {
            let other = &small.programs[name];
            assert_eq!(format!("{:?}", program.instructions), format!("{:?}", other.instructions), "{name}");
            assert_eq!(format!("{:?}", program.func_info), format!("{:?}", other.func_info), "{name}");
            assert!(!program.line_info.is_empty() && other.line_info.is_empty(), "{name}");
        }
    }

    #[test]
    fn an_object_without_the_setting_is_refused() {
        let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
        let object: &[u8] = &object;
        if object.is_empty() {
            return;
        }
        let mut spec = CollectionSpec::from_bytes(object).unwrap();
        spec.variables.clear();
        let err = set_kernel_load_settings(&mut spec, KernelLoadSettings::traffic_stats(true)).unwrap_err();
        assert_eq!(format!("{err:#}"), "eBPF object has no forward_load_traffic_stats setting");
    }
}
