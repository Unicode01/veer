//! kernel_plugin_xdp_tc_fallback_linux_test.go and
//! kernel_plugin_xdp_tc_egress_linux_test.go (the cases without root).

use super::*;
use crate::kernel_plugin_pipeline_linux::pending::PluginProgramHandle;
use crate::kernel_plugin_xdp_linux::{KernelXDPPluginHookPlan, LoadedKernelXDPPluginProgram};
use crate::kernel_runtime_linux::KERNEL_REPLY_FILTER_PRIO;

/// A program handle that names nothing (Go's `&ebpf.Program{}`).
fn placeholder() -> PluginProgramHandle {
    PluginProgramHandle { coll: Arc::new(veer_ebpf::Collection::default()), name: "placeholder".into() }
}

fn program(hook: &str, tc: bool, ifindexes: &[u32]) -> LoadedKernelXDPPluginProgram {
    LoadedKernelXDPPluginProgram {
        plan: KernelXDPPluginHookPlan { hook_id: hook.into(), interface_indexes: ifindexes.to_vec().into(), ..Default::default() },
        prog: None,
        tc_prog: tc.then(placeholder),
        egress_prog: None,
    }
}

fn hooks(items: &[LoadedKernelXDPPluginProgram]) -> String {
    items.iter().map(|item| item.plan.hook_id.as_str()).collect::<Vec<_>>().join(",")
}

// TestKernelXDPPluginTCFallbackCandidates.
#[test]
fn kernel_xdp_plugin_tc_fallback_candidates_follow_go() {
    let got = kernel_xdp_plugin_tc_fallback_candidates(&[program("a", true, &[2, 3, 5]), program("b", false, &[3, 5]), program("c", true, &[2, 4, 5])]);
    // 2: every hook has a fallback. 3: the chain ends in a hook without one,
    // so nothing can follow the dispatcher to TC. 5: a and b stay in the
    // dispatcher, c runs at TC.
    assert_eq!(got.len(), 3);
    assert_eq!((got[&2].in_xdp, hooks(&got[&2].tc)), (0, "a,c".to_string()));
    assert_eq!((got[&4].in_xdp, hooks(&got[&4].tc)), (0, "c".to_string()));
    assert_eq!((got[&5].in_xdp, hooks(&got[&5].tc)), (2, "c".to_string()));
    assert!(!got.contains_key(&3));
    let many: Vec<LoadedKernelXDPPluginProgram> = (0..=KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE).map(|i| program(&format!("h{i}"), true, &[7])).collect();
    let got = &kernel_xdp_plugin_tc_fallback_candidates(&many)[&7];
    assert_eq!((got.in_xdp, got.tc.len(), got.tc[0].plan.hook_id.as_str()), (1, KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE, "h1"));
}

// TestKernelXDPPluginTCFallbackKeys.
#[test]
fn kernel_xdp_plugin_tc_fallback_keys_round_trip() {
    for tcx in [false, true] {
        for position in 0..KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE {
            let key = kernel_xdp_plugin_tc_fallback_key(9, position, tcx);
            assert!(key.priority < KERNEL_REPLY_FILTER_PRIO, "position {position} priority {} is not ahead of the core", key.priority);
            let items = kernel_xdp_plugin_tc_fallback_metadata(&[KernelXDPPluginTCFallback { key, ..Default::default() }]);
            assert_eq!(kernel_xdp_plugin_tc_fallback_key_from_metadata(&items[0]), Some(key));
        }
    }
    let foreign = KernelHotRestartTCAttachment { link_index: 9, parent: HANDLE_MIN_INGRESS, priority: KERNEL_REPLY_FILTER_PRIO, handle: 1, tcx: false };
    assert_eq!(kernel_xdp_plugin_tc_fallback_key_from_metadata(&foreign), None);
    let key = kernel_xdp_plugin_tc_fallback_key(9, 2, false);
    assert_eq!((key.parent, key.priority, key.handle), (HANDLE_MIN_INGRESS, 3, 0xfa02));
}

// TestKernelXDPPluginTCEgressKeys.
#[test]
fn kernel_xdp_plugin_tc_egress_keys_stay_apart_from_ingress() {
    // After the NPTv6 program, ahead of the devices' IPv6 filter (whose
    // protocol differs, so no other filter can have its priority) and the
    // core.
    let first = kernel_xdp_plugin_tc_position_key(9, KERNEL_XDP_PLUGIN_TC_EGRESS_FIRST, false, true);
    let last = kernel_xdp_plugin_tc_position_key(9, KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE - 1, false, true);
    assert_eq!((first.priority, first.handle), (crate::kernel_nptv6_linux::KERNEL_NPTV6_FILTER_PRIO + 1, 0xfa02));
    assert!(last.priority < crate::kernel_device_v6_linux::KERNEL_DEVICE_V6_FILTER_PRIO);
    assert!(last.priority < KERNEL_REPLY_FILTER_PRIO);
    for tcx in [false, true] {
        for position in 0..KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE {
            let key = kernel_xdp_plugin_tc_position_key(9, position, tcx, true);
            let ingress = kernel_xdp_plugin_tc_fallback_key(9, position, tcx);
            assert_ne!(key, ingress);
            assert_ne!(kernel_xdp_plugin_tc_fallback_pin_path(&key), kernel_xdp_plugin_tc_fallback_pin_path(&ingress));
            let items = kernel_xdp_plugin_tc_fallback_metadata(&[KernelXDPPluginTCFallback { key, ..Default::default() }]);
            assert_eq!(kernel_xdp_plugin_tc_fallback_key_from_metadata(&items[0]), Some(key));
        }
    }
    let positions =
        vec![KernelXDPPluginTCFallback { key: kernel_xdp_plugin_tc_position_key(4, 0, true, true), plugin_id: "p".into(), hook_id: "h".into(), ..Default::default() }];
    assert!(kernel_xdp_plugin_tc_fallback_interfaces(&positions).is_empty());
    assert!(kernel_xdp_plugin_tc_fallback_hook_set(&positions).is_empty());
    assert!(kernel_xdp_plugin_tc_fallback_exclusions(&[XdpAttachment { ifindex: 4, flags: 0 }], &positions).is_empty());
    assert_eq!(kernel_xdp_plugin_tc_egress_count(&positions), 1);
}

// The pin names a successor of either daemon opens.
#[test]
fn kernel_xdp_plugin_tc_fallback_pin_paths_follow_go() {
    let ingress = kernel_xdp_plugin_tc_fallback_pin_path(&kernel_xdp_plugin_tc_fallback_key(7, 3, true));
    let egress = kernel_xdp_plugin_tc_fallback_pin_path(&kernel_xdp_plugin_tc_position_key(7, 3, true, true));
    assert!(ingress.ends_with("hot-restart/xdp-plugin/tc-fallback-links/7-3"), "{}", ingress.display());
    assert!(egress.ends_with("hot-restart/xdp-plugin/tc-fallback-links/7-e3"), "{}", egress.display());
    let plan = KernelXDPPluginHookPlan { plugin_id: "fw".into(), hook_id: "wan".into(), ..Default::default() };
    assert_eq!(kernel_xdp_plugin_tc_fallback_name(&plan, false), "veer_xdp_fallback:fw/wan");
    assert_eq!(kernel_xdp_plugin_tc_fallback_name(&plan, true), "veer_xdp_egress:fw/wan");
}

// The metadata order of kernelXDPPluginTCFallbackMetadata.
#[test]
fn kernel_xdp_plugin_tc_fallback_metadata_sorts_ingress_before_egress() {
    let positions: Vec<KernelXDPPluginTCFallback> = [(5, 1, true), (3, 0, true), (3, 1, false), (3, 0, false)]
        .into_iter()
        .map(|(ifindex, position, egress)| KernelXDPPluginTCFallback { key: kernel_xdp_plugin_tc_position_key(ifindex, position, false, egress), ..Default::default() })
        .collect();
    let got: Vec<(i64, u32, u16)> = kernel_xdp_plugin_tc_fallback_metadata(&positions).iter().map(|item| (item.link_index, item.parent, item.priority)).collect();
    assert_eq!(got, [(3, HANDLE_MIN_INGRESS, 1), (3, HANDLE_MIN_INGRESS, 2), (3, HANDLE_MIN_EGRESS, 1), (5, HANDLE_MIN_EGRESS, 2)]);
}

pub(crate) mod root;
