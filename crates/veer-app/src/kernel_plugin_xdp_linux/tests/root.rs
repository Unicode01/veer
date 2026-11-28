//! The root cases of kernel_plugin_xdp_linux_test.go (`#[ignore]`d; run
//! on the test box inside the wrapper, with clang on PATH):
//! TestKernelXDPPluginPipelineChainHotUpdateAndConflict. The orphan
//! recovery after SIGKILL and the hot-restart handoff cases
//! (TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL,
//! TestKernelXDPPluginPipelineHotRestartHandsOffInPlace) run as the live
//! differential test's crash/recover and pin/adopt phases instead (Go and
//! Rust in all four pairings); the XDP-to-TC chain of the
//! ordered runtime (TestOrderedKernelRuntimeChainsXDPIntoTCPlugin) needs
//! the ordered runtime's plugin snapshot combination, group 3c-10's.

use std::time::{Duration, Instant};

use super::super::*;
use crate::kernel_plugin_xdp_linux::live_tests::frame;
use crate::kernel_plugin_xdp_tc_fallback_linux::tests::root::{compile_bpf, Veth};

const XDP_CHAIN_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct xdp_md;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") xdp_prog_chain = {3, sizeof(__u32), sizeof(__u32), 24, 0};
struct bpf_map_def SEC("maps") counters = {2, sizeof(__u32), sizeof(__u64), 2, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static void (*bpf_tail_call)(void *, void *, __u32) = (void *)12;
static __inline int observe(struct xdp_md *ctx, __u32 key) {
  __u64 *value = bpf_map_lookup_elem(&counters, &key);
  if (value) __sync_fetch_and_add(value, 1);
  bpf_tail_call(ctx, &xdp_prog_chain, 7);
  return 0;
}
SEC("xdp/first") int xdp_first(struct xdp_md *ctx) { return observe(ctx, 0); }
SEC("xdp/second") int xdp_second(struct xdp_md *ctx) { return observe(ctx, 1); }
char __license[] SEC("license") = "GPL";
"#;

fn counter(rt: &KernelXDPPluginPipelineRuntime, key: u32) -> u64 {
    let st = rt.state.lock();
    st.loaded.iter().find_map(|item| item.map("counters")).and_then(|m| m.lookup::<u32, u64>(&key).ok()).unwrap_or(0)
}

/// Go `waitKernelXDPPluginCounterAdvance`: the first counter moves, the
/// second (a removed hook's) does not.
fn wait_advance(rt: &KernelXDPPluginPipelineRuntime, first_before: u64, second_want: u64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (first, second) = (counter(rt, 0), counter(rt, 1));
        if first > first_before {
            assert_eq!(second, second_want, "the removed hook kept running");
            return;
        }
        assert!(Instant::now() < deadline, "counter 0 stayed at {first}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

// TestKernelXDPPluginPipelineChainHotUpdateAndConflict.
#[test]
#[ignore = "needs root, clang and a private network namespace"]
fn root_kernel_xdp_plugin_pipeline_chain_hot_update_and_conflict() {
    let state_dir = crate::db::test_support::TempDir::new();
    std::env::set_var("VEER_RUNTIME_STATE_DIR", &state_dir.0);
    let dir = crate::db::test_support::TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vxp", 1500) else { return };
    let mut plugin = super::xdp_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
    let cfg = Arc::new(Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() });
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(cfg));
    let mut catalog = PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), plugin.clone()].into(), ..Default::default() };

    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 2, "{state:?}");
    let first_program_id = {
        let st = runtime.state.lock();
        assert!(xdp_attachment_exists(&st.attachments[0], st.program_id));
        st.program_id
    };
    assert!(frame(&veth.peer, &veth.target, 1), "the first packet did not pass");
    let deadline = Instant::now() + Duration::from_secs(2);
    while (counter(&runtime, 0) < 1 || counter(&runtime, 1) < 1) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let second_before_update = counter(&runtime, 1);
    assert!(counter(&runtime, 0) >= 1 && second_before_update >= 1);

    // Another dispatcher cannot take the interface.
    let second = load_kernel_xdp_plugin_dispatcher().expect("load a second dispatcher");
    let second_pieces = kernel_xdp_plugin_collection_pieces(Some(&second)).unwrap();
    let ifindex = veth.index();
    let err = attach_kernel_xdp_plugin_dispatcher(ifindex, Some(second_pieces.dispatcher), true).unwrap_err();
    assert!(format!("{err:#}").contains("already has xdp program"), "{err:#}");
    assert!(xdp_attachment_exists(&runtime.state.lock().attachments[0], first_program_id));
    drop(second);

    // A chain-only update keeps the dispatcher and the preserved counters.
    plugin.hooks.truncate(1);
    catalog.plugins[1] = plugin.clone();
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "{state:?}");
    assert_eq!(runtime.state.lock().program_id, first_program_id);
    let first_before = counter(&runtime, 0);
    let second_after_update = counter(&runtime, 1);
    assert!(second_after_update >= second_before_update);
    assert!(frame(&veth.peer, &veth.target, 2));
    wait_advance(&runtime, first_before, second_after_update);

    // The interface goes away and comes back with a new ifindex.
    let _ = std::process::Command::new("ip").args(["link", "del", &veth.target]).status();
    assert!(runtime.maintain().is_err(), "healthy after the interface disappeared");
    let ok = std::process::Command::new("ip")
        .args(["link", "add", &veth.target, "type", "veth", "peer", "name", &veth.peer])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(ok, "recreate the veth");
    for name in [&veth.target, &veth.peer] {
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
        let _ = std::process::Command::new("ip").args(["link", "set", name, "up"]).status();
    }
    let new_index = veth.index();
    assert_ne!(new_index, ifindex, "the recreated interface reused its ifindex");
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "{state:?}");
    {
        let st = runtime.state.lock();
        assert!(st.attachments.len() == 1 && st.attachments[0].ifindex == new_index && xdp_attachment_exists(&st.attachments[0], st.program_id), "{:?}", st.attachments);
    }
    let first_before = counter(&runtime, 0);
    let second_after = counter(&runtime, 1);
    assert!(frame(&veth.peer, &veth.target, 3));
    wait_advance(&runtime, first_before, second_after);

    runtime.close().unwrap();
    let link = veer_sys::netlink::link_by_name(&veth.target).unwrap();
    assert!(!link.attrs().xdp.as_ref().is_some_and(|xdp| xdp.attached), "the dispatcher stayed attached after close");
}
