//! The root cases of kernel_plugin_xdp_linux_test.go,
//! kernel_plugin_xdp_handoff_linux_test.go and plugin_dataplane_reconcile_linux_test.go's
//! TestPluginXDPDetachOwnershipLinuxIntegration (`#[ignore]`d `root_*`;
//! run on the test box inside the wrapper of docs/riir/CONVENTIONS.md
//! section 6, one at a time, with clang on PATH and VEER_TEST_BPFFS set):
//! the chain hot update and conflict, the orphan recovery after SIGKILL and
//! the hot-restart handoff in place (each with a helper process: this test
//! binary again, running an `#[ignore]`d `helper_*` test the way Go re-ran
//! its own binary), the ordered runtime's XDP-to-TC chain, the detach
//! ownership and BenchmarkKernelXDPPluginChain as a timing test.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use veer_ebpf::asm::Instruction;
use veer_ebpf::program::RunOptions;
use veer_ebpf::{AttachType, Collection, CollectionSpec, Program, ProgramSpec, ProgramType};

use super::super::*;
use crate::db::test_support::TempDir;
use crate::kernel_plugin_xdp_linux::live_tests::frame;
use crate::kernel_plugin_xdp_tc_fallback_linux::tests::root::{compile_bpf, Veth};
use crate::kernel_runtime_hotrestart_linux::tests::{test_bpf_state_root, ENV_LOCK};
use crate::kernel_runtime_hotrestart_linux::{
    clear_kernel_hot_restart_state, kernel_hot_restart_pin_path, VEER_BPF_STATE_DIR_ENV, VEER_HOT_RESTART_MARKER_ENV, VEER_RUNTIME_STATE_DIR_ENV,
};
use crate::kernel_runtime::KERNEL_ENGINE_TC;
use crate::kernel_runtime_xdp_linux::{kernel_program_id, xdp_attachment_exists, XdpAttachment};
use crate::model::{PluginHook, PluginObject, PluginObjectProgram, PluginObjectStateMap};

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

/// Go `compileKernelTCPluginTestObject`'s source.
const TC_CHAIN_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct __sk_buff;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") tc_prog_chain_v4 = {3, sizeof(__u32), sizeof(__u32), 111, 0};
struct bpf_map_def SEC("maps") tc_counters = {2, sizeof(__u32), sizeof(__u64), 1, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static void (*bpf_tail_call)(void *, void *, __u32) = (void *)12;
SEC("tc/first") int tc_first(struct __sk_buff *skb) {
  __u32 key = 0;
  __u64 *value = bpf_map_lookup_elem(&tc_counters, &key);
  if (value) __sync_fetch_and_add(value, 1);
  bpf_tail_call(skb, &tc_prog_chain_v4, 8);
  return 2;
}
char __license[] SEC("license") = "GPL";
"#;

/// Go `compileKernelXDPNoopBenchmarkObject`'s source.
const XDP_NOOP_BENCHMARK_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
struct xdp_md;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") xdp_prog_chain = {3, sizeof(__u32), sizeof(__u32), 24, 0};
static void (*bpf_tail_call)(void *, void *, __u32) = (void *)12;
SEC("xdp/noop") int xdp_chain_noop(struct xdp_md *ctx) {
  bpf_tail_call(ctx, &xdp_prog_chain, 7);
  return 0;
}
char __license[] SEC("license") = "GPL";
"#;

/// Go `t.Setenv` for the root cases: the variables set, put back when
/// dropped. Holds [`ENV_LOCK`] meanwhile.
pub(crate) struct EnvGuard {
    saved: Vec<(String, Option<std::ffi::OsString>)>,
    _lock: crate::gosync::MutexGuard<'static, ()>,
}

impl EnvGuard {
    pub(crate) fn set(vars: &[(&str, &str)]) -> EnvGuard {
        let lock = ENV_LOCK.lock();
        let mut saved = Vec::new();
        for (name, value) in vars {
            saved.push((name.to_string(), std::env::var_os(name)));
            std::env::set_var(name, value);
        }
        EnvGuard { saved, _lock: lock }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (name, value) in self.saved.iter().rev() {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

/// Runs a closure when dropped (Go's `t.Cleanup`).
pub(crate) struct Defer<F: FnMut()>(pub F);

impl<F: FnMut()> Drop for Defer<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

/// Go's `requireKernelHotRestartBPFStateRoot`: a fresh directory on the
/// private bpffs, removed when the guard drops; None skips the test.
pub(crate) fn bpf_state_root(test: &str) -> Option<(String, Defer<impl FnMut()>)> {
    let Some(root) = test_bpf_state_root(test) else {
        eprintln!("skipped: VEER_TEST_BPFFS is not set (run inside the wrapper)");
        return None;
    };
    let remove = root.clone();
    Some((root, Defer(move || {
        let _ = std::fs::remove_dir_all(&remove);
    })))
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Go's `exec.Command(os.Args[0], "-test.run=^Name$")`: this test binary
/// again, running only the `#[ignore]`d helper test `test` (its full libtest
/// path), with `envs` added; its output goes to `log`.
pub(crate) fn spawn_test_helper(test: &str, envs: &[(&str, String)], log: &Path) -> Child {
    let exe = std::env::current_exe().expect("test executable");
    let out = std::fs::File::create(log).expect("create helper log");
    let err = out.try_clone().expect("clone helper log");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test, "--ignored", "--nocapture", "--test-threads=1"]).stdin(Stdio::null()).stdout(out).stderr(err);
    for (name, value) in envs {
        cmd.env(name, value);
    }
    cmd.spawn().expect("start helper process")
}

fn helper_log(log: &Path) -> String {
    std::fs::read_to_string(log).unwrap_or_default()
}

/// Go `waitForKernelXDPPluginTestFile`.
pub(crate) fn wait_for_test_file(path: &Path, child: &mut Child, log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if path.exists() {
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("helper exited before {} appeared: {status}\n{}", path.file_name().unwrap().to_string_lossy(), helper_log(log));
        }
        if Instant::now() > deadline {
            panic!("helper did not create {}\n{}", path.file_name().unwrap().to_string_lossy(), helper_log(log));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Go's `select { case err := <-exited: ...; case <-time.After(10 *
/// time.Second): }` for a helper that should end on its own and pass.
pub(crate) fn wait_for_helper_exit(child: &mut Child, log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                assert!(status.success(), "handoff helper exited with {status}\n{}", helper_log(log));
                return;
            }
            Ok(None) if Instant::now() > deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("handoff helper did not exit\n{}", helper_log(log));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(err) => panic!("wait for the helper: {err}"),
        }
    }
}

/// A helper process killed when dropped (Go's `t.Cleanup(func() {
/// cmd.Process.Kill() })`).
pub(crate) struct HelperProcess(pub Child);

impl Drop for HelperProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn plugins_config() -> Arc<Config> {
    Arc::new(Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() })
}

fn test_catalog(plugin: &LoadedPlugin) -> PluginCatalog {
    PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), plugin.clone()].into(), ..Default::default() }
}

/// Go `kernelXDPPluginCounter`: through the runtime's map controller.
fn counter(rt: &KernelXDPPluginPipelineRuntime, plugin_id: &str, key: u32) -> u64 {
    let controllers = rt.plugin_map_controllers();
    let value = controllers.map.expect("map controller").get_plugin_map_value(plugin_id, "chain", "counters", &key.to_ne_bytes());
    let value = value.unwrap_or_else(|err| panic!("read xdp plugin counter {key}: {err:#}"));
    assert!(value.len() >= 8, "xdp plugin counter {key} returned {} bytes", value.len());
    u64::from_ne_bytes(value[..8].try_into().unwrap())
}

/// Go `waitKernelXDPPluginCountersAtLeast`.
fn wait_counters_at_least(rt: &KernelXDPPluginPipelineRuntime, plugin_id: &str, first: u64, second: u64) -> (u64, u64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (got_first, got_second) = (counter(rt, plugin_id, 0), counter(rt, plugin_id, 1));
        if got_first >= first && got_second >= second {
            return (got_first, got_second);
        }
        assert!(Instant::now() < deadline, "xdp plugin counters = {got_first},{got_second}, want at least {first},{second}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go `waitKernelXDPPluginCounterAdvance`: the first counter moves while
/// the second (a removed hook's) stays at `second_want`.
fn wait_advance(rt: &KernelXDPPluginPipelineRuntime, plugin_id: &str, first_before: u64, second_want: u64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (first, second) = (counter(rt, plugin_id, 0), counter(rt, plugin_id, 1));
        if first > first_before && second == second_want {
            return;
        }
        assert!(Instant::now() < deadline, "xdp plugin counters after update = {first},{second}, want first > {first_before} and second = {second_want}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn link_xdp(name: &str) -> Option<veer_sys::netlink::LinkXdp> {
    veer_sys::netlink::link_by_name(name).ok().and_then(|link| link.attrs().xdp.clone())
}

// TestKernelXDPPluginPipelineChainHotUpdateAndConflict.
#[test]
#[ignore = "root: needs clang and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_pipeline_chain_hot_update_and_conflict() {
    let state_dir = TempDir::new();
    let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &path_str(&state_dir.0))]);
    let dir = TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vxp", 1500) else { return };
    let mut plugin = super::xdp_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let _close = Defer(|| {
        let _ = runtime.close();
    });
    let mut catalog = test_catalog(&plugin);

    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 2, "initial xdp plugin state = {state:?}");
    let first_program_id = {
        let st = runtime.state.lock();
        assert!(xdp_attachment_exists(&st.attachments[0], st.program_id), "xdp plugin dispatcher is not attached after reconcile");
        st.program_id
    };
    assert!(frame(&veth.peer, &veth.target, 1), "first xdp plugin packet did not pass");
    let (_, second_before_update) = wait_counters_at_least(&runtime, plugin.id(), 1, 1);

    // Another dispatcher cannot take the interface.
    let second = load_kernel_xdp_plugin_dispatcher().expect("load conflicting dispatcher");
    let second_pieces = kernel_xdp_plugin_collection_pieces(Some(&second)).unwrap();
    let ifindex = veth.index();
    let err = attach_kernel_xdp_plugin_dispatcher(ifindex, Some(second_pieces.dispatcher), true).unwrap_err();
    assert!(format!("{err:#}").contains("already has xdp program"), "conflicting dispatcher attach error = {err:#}");
    assert!(xdp_attachment_exists(&runtime.state.lock().attachments[0], first_program_id), "conflict probe replaced the active xdp plugin dispatcher");
    drop(second);

    // A chain-only update keeps the dispatcher and the preserved counters.
    plugin.hooks.truncate(1);
    catalog.plugins[1] = plugin.clone();
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "updated xdp plugin state = {state:?}");
    assert_eq!(runtime.state.lock().program_id, first_program_id, "dispatcher program id changed across chain-only update");
    let first_before = counter(&runtime, plugin.id(), 0);
    let second_after_update = counter(&runtime, plugin.id(), 1);
    assert!(second_after_update >= second_before_update, "preserved second counter regressed during hot update: {second_before_update} -> {second_after_update}");
    assert!(frame(&veth.peer, &veth.target, 2), "updated xdp plugin packet did not pass");
    wait_advance(&runtime, plugin.id(), first_before, second_after_update);

    // Any plugin's update puts the whole catalog in another directory: the
    // same object there changes nothing.
    let chain = |plugin: &LoadedPlugin, dir: &Path, source: &str| {
        let mut plugin = plugin.clone();
        let object = compile_bpf(dir, "xdp_chain", source, false).expect("compile the chain again");
        plugin.root_dir = path_str(dir);
        plugin.objects[0].resolved_sha256 = crate::plugin_object::sha256_hex(&std::fs::read(object).unwrap());
        plugin
    };
    let counters_id = || runtime.state.lock().loaded[0].map("counters").unwrap().id().unwrap();
    let (kept_map, bank) = (counters_id(), runtime.state.lock().active_bank);
    let moved_dir = TempDir::new();
    let mut moved = plugin.clone();
    std::fs::copy(&object, moved_dir.0.join("xdp_chain.o")).unwrap();
    moved.root_dir = path_str(&moved_dir.0);
    let state = runtime.reconcile(&test_catalog(&moved)).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached, "state after the directory changed = {state:?}");
    assert_eq!(runtime.state.lock().active_bank, bank, "the same object in another directory was loaded again");

    // An update that cannot load keeps the chain, and leaves no error behind
    // once it is taken back.
    let mut broken = moved.clone();
    broken.objects[0].resolved_sha256 = "0".repeat(64);
    let state = runtime.reconcile(&test_catalog(&broken)).state_for(plugin.id()).unwrap();
    assert!(state.attached && !state.error.is_empty() && state.reason.contains("previous chain preserved"), "state of the refused update = {state:?}");
    let state = runtime.reconcile(&test_catalog(&moved)).state_for(plugin.id()).unwrap();
    assert!(state.attached && state.error.is_empty() && state.reason.is_empty(), "state after the refused update was taken back = {state:?}");

    // A new object in a new directory takes over the preserved counters.
    let update_dir = TempDir::new();
    plugin = chain(&moved, &update_dir.0, &XDP_CHAIN_TEST_SOURCE.replace("return 0;", "return 1;"));
    assert_ne!(plugin.objects[0].resolved_sha256, moved.objects[0].resolved_sha256, "the update has the same object");
    catalog.plugins[1] = plugin.clone();
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached, "state after the object update = {state:?}");
    assert_ne!(runtime.state.lock().active_bank, bank, "the new object was not installed");
    assert_eq!(counters_id(), kept_map, "the preserved map was made anew");

    // The interface goes away and comes back with a new ifindex.
    let _ = Command::new("ip").args(["link", "del", &veth.target]).status();
    assert!(runtime.maintain().is_err(), "xdp plugin runtime reported healthy after its interface disappeared");
    let ok = Command::new("ip").args(["link", "add", &veth.target, "type", "veth", "peer", "name", &veth.peer]).status().map(|status| status.success()).unwrap_or(false);
    assert!(ok, "recreate xdp test veth");
    for name in [&veth.target, &veth.peer] {
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
        let _ = Command::new("ip").args(["link", "set", name, "up"]).status();
    }
    let new_index = veth.index();
    assert_ne!(new_index, ifindex, "recreated interface reused ifindex {ifindex}; test cannot prove identity recovery");
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "xdp plugin state after interface recreation = {state:?}");
    {
        let st = runtime.state.lock();
        assert!(
            st.attachments.len() == 1 && st.attachments[0].ifindex == new_index && xdp_attachment_exists(&st.attachments[0], st.program_id),
            "xdp plugin attachment did not move to recreated interface: {:?}",
            st.attachments
        );
    }
    let first_before = counter(&runtime, plugin.id(), 0);
    let second_after = counter(&runtime, plugin.id(), 1);
    assert!(frame(&veth.peer, &veth.target, 3), "recreated-interface xdp plugin packet did not pass");
    wait_advance(&runtime, plugin.id(), first_before, second_after);

    runtime.close().expect("close xdp plugin runtime");
    let xdp = link_xdp(&veth.target);
    assert!(!xdp.as_ref().is_some_and(|xdp| xdp.attached), "xdp dispatcher remained attached after close: {xdp:?}");
}

/// A plugin on two interfaces of which the second one goes away: before its
/// hooks are attached, for good, or refuses them. The first one stays
/// filtered all the time.
#[test]
#[ignore]
fn root_a_chain_stays_on_one_interface_whatever_happens_to_the_other() {
    let state_dir = TempDir::new();
    let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &path_str(&state_dir.0))]);
    let dir = TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let (Some(first), Some(second)) = (Veth::new("vxa", 1500), Veth::new("vxb", 1500)) else { return };
    let mut plugin = super::xdp_test_plugin(&dir.0.to_string_lossy(), &object, &first.target);
    for hook in plugin.hooks.iter_mut() {
        hook.interfaces = vec![first.target.clone(), second.target.clone()].into();
    }
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let _close = Defer(|| {
        let _ = runtime.close();
    });
    let catalog = test_catalog(&plugin);
    let make_again = || {
        let _ = Command::new("ip").args(["link", "del", &second.target]).status();
        let ok = Command::new("ip").args(["link", "add", &second.target, "type", "veth", "peer", "name", &second.peer]).status().map(|status| status.success());
        assert!(ok.unwrap_or(false), "recreate the second veth");
        let _ = Command::new("ip").args(["link", "set", &second.target, "up"]).status();
    };
    let runs_on = |veth: &Veth| {
        let st = runtime.state.lock();
        let index = veth.index();
        st.attachments.iter().any(|att| att.ifindex == index && xdp_attachment_exists(att, st.program_id))
    };
    let unhooked = || runtime.hook_links().unhooked.into_keys().collect::<Vec<_>>();
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && runs_on(&first) && runs_on(&second), "{state:?}");
    assert!(unhooked().is_empty());

    // Made again, and gone once more between its lookup and the attach.
    make_again();
    assert_eq!(unhooked(), [second.target.clone()]);
    let gone = std::cell::Cell::new(false);
    let state = runtime
        .reconcile_with(&catalog, &|name| {
            let link = plugin_hook_link(name)?;
            if name == second.target && !gone.replace(true) {
                let _ = Command::new("ip").args(["link", "del", name]).status();
            }
            Ok(link)
        })
        .state_for(plugin.id())
        .unwrap();
    assert!(gone.get() && state.error.is_empty() && state.attached, "{state:?}");
    assert!(runs_on(&first), "the healthy interface lost its filter");
    assert!(unhooked().is_empty(), "nothing to hook while it is gone");
    let ok = Command::new("ip").args(["link", "add", &second.target, "type", "veth", "peer", "name", &second.peer]).status().map(|status| status.success());
    assert!(ok.unwrap_or(false), "recreate the second veth");
    assert_eq!(unhooked(), [second.target.clone()], "it is back without its hooks");

    // Somebody else's program is on it: the first one keeps its chain.
    let other = xdp_pass_program("other");
    set_xdp(second.index(), &other, XDP_FLAGS_SKB_MODE);
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(!state.error.is_empty() && state.reason.contains("previous chain preserved"), "{state:?}");
    assert!(runs_on(&first), "the healthy interface lost its filter");
    assert_eq!(unhooked(), [second.target.clone()], "it is asked for again");
    make_again();
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && runs_on(&first) && runs_on(&second), "{state:?}");

    // With none of its interfaces left the chain waits for them.
    for veth in [&first, &second] {
        let _ = Command::new("ip").args(["link", "del", &veth.target]).status();
    }
    runtime.reconcile(&catalog);
    make_again();
    assert_eq!(unhooked(), [second.target.clone()]);
    let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.attached && runs_on(&second), "{state:?}");
}

/// The test full name of a helper in this module.
fn helper_name(name: &str) -> String {
    format!("kernel_plugin_xdp_linux::tests::root::{name}")
}

// TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL.
#[test]
#[ignore = "root: needs clang and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_pipeline_recovers_orphan_after_sigkill() {
    let state_root = TempDir::new();
    let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &path_str(&state_root.0))]);
    let dir = TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vxr", 1500) else { return };

    let control = TempDir::new();
    let ready = control.0.join("ready");
    let log = control.0.join("helper.log");
    let mut helper = HelperProcess(spawn_test_helper(
        &helper_name("helper_kernel_xdp_plugin_crash"),
        &[
            ("VEER_XDP_PLUGIN_CRASH_HELPER", "1".into()),
            ("VEER_XDP_PLUGIN_TEST_ROOT", path_str(&dir.0)),
            ("VEER_XDP_PLUGIN_TEST_OBJECT", object.clone()),
            ("VEER_XDP_PLUGIN_TEST_INTERFACE", veth.target.clone()),
            ("VEER_XDP_PLUGIN_TEST_READY", path_str(&ready)),
        ],
        &log,
    ));
    wait_for_test_file(&ready, &mut helper.0, &log);
    let xdp = link_xdp(&veth.target);
    let Some(orphan) = xdp.filter(|xdp| xdp.attached) else { panic!("helper xdp attachment = {xdp:?}") };
    helper.0.kill().expect("SIGKILL the helper");
    let _ = helper.0.wait();
    let xdp = link_xdp(&veth.target);
    assert!(
        xdp.as_ref().is_some_and(|xdp| xdp.attached && xdp.prog_id == orphan.prog_id),
        "xdp attachment did not survive SIGKILL: xdp={xdp:?}, want program {}",
        orphan.prog_id
    );

    let plugin = super::xdp_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
    if !state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached) {
        let _ = runtime.close();
        panic!("recovered xdp plugin state = {state:?}");
    }
    let attached = {
        let st = runtime.state.lock();
        st.program_id != 0 && st.attachments.first().is_some_and(|att| xdp_attachment_exists(att, st.program_id))
    };
    if !attached {
        let _ = runtime.close();
        panic!("replacement xdp plugin dispatcher is not attached");
    }
    runtime.close().expect("close the recovered runtime");
}

/// Go `TestKernelXDPPluginCrashHelper`: attaches the plugins, reports ready
/// and waits to be killed.
#[test]
#[ignore = "helper process of root_kernel_xdp_plugin_pipeline_recovers_orphan_after_sigkill"]
fn helper_kernel_xdp_plugin_crash() {
    if std::env::var("VEER_XDP_PLUGIN_CRASH_HELPER").as_deref() != Ok("1") {
        return;
    }
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let plugin = super::xdp_test_plugin(&env("VEER_XDP_PLUGIN_TEST_ROOT"), &env("VEER_XDP_PLUGIN_TEST_OBJECT"), &env("VEER_XDP_PLUGIN_TEST_INTERFACE"));
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "helper xdp plugin state = {state:?}");
    std::fs::write(env("VEER_XDP_PLUGIN_TEST_READY"), "ready\n").expect("write ready file");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

// TestKernelXDPPluginPipelineHotRestartHandsOffInPlace.
#[test]
#[ignore = "root: needs clang, VEER_TEST_BPFFS and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_pipeline_hot_restart_hands_off_in_place() {
    let release = crate::kernel_runtime_linux::kernel_release();
    if !kernel_supports_xdp_plugin_replace(&release) {
        eprintln!("skipped: kernel {release} lacks XDP_FLAGS_REPLACE");
        return;
    }
    let Some((bpf_root, _remove_bpf_root)) = bpf_state_root("xdp-plugin-handoff") else { return };
    let state_root = TempDir::new();
    let _env = EnvGuard::set(&[(VEER_BPF_STATE_DIR_ENV, &bpf_root), (VEER_RUNTIME_STATE_DIR_ENV, &path_str(&state_root.0))]);
    let _clear = Defer(|| clear_kernel_hot_restart_state(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE));
    let dir = TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vxh", 1500) else { return };

    let control = TempDir::new();
    let (ready, close, marker, log) = (control.0.join("ready"), control.0.join("close"), control.0.join("hot-restart"), control.0.join("helper.log"));
    std::fs::write(&marker, "").unwrap();
    let mut helper = HelperProcess(spawn_test_helper(
        &helper_name("helper_kernel_xdp_plugin_handoff"),
        &[
            ("VEER_XDP_PLUGIN_HANDOFF_HELPER", "1".into()),
            ("VEER_XDP_PLUGIN_TEST_ROOT", path_str(&dir.0)),
            ("VEER_XDP_PLUGIN_TEST_OBJECT", object.clone()),
            ("VEER_XDP_PLUGIN_TEST_INTERFACE", veth.target.clone()),
            ("VEER_XDP_PLUGIN_TEST_READY", path_str(&ready)),
            ("VEER_XDP_PLUGIN_TEST_CLOSE", path_str(&close)),
            (VEER_HOT_RESTART_MARKER_ENV, path_str(&marker)),
        ],
        &log,
    ));
    wait_for_test_file(&ready, &mut helper.0, &log);
    let xdp = link_xdp(&veth.target);
    let Some(predecessor) = xdp.filter(|xdp| xdp.attached) else { panic!("predecessor xdp attachment = {xdp:?}") };
    let predecessor_id = predecessor.prog_id;

    std::fs::write(&close, "").unwrap();
    wait_for_helper_exit(&mut helper.0, &log);

    // The predecessor is gone, but its dispatcher stays attached with a
    // full chain.
    let xdp = link_xdp(&veth.target);
    assert!(
        xdp.as_ref().is_some_and(|xdp| xdp.prog_id == predecessor_id),
        "dispatcher after predecessor exit = {xdp:?}, want program {predecessor_id} still attached"
    );
    std::thread::sleep(Duration::from_millis(100));
    let chain_path = kernel_hot_restart_pin_path(KERNEL_XDP_PLUGIN_RUNTIME_ENGINE, KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME);
    let chain = Map::load_pinned(&path_str(&chain_path)).expect("load predecessor plugin chain");
    let continue_id = chain.lookup::<u32, u32>(&KERNEL_XDP_PLUGIN_CONTINUE_SLOT);
    drop(chain);
    assert!(matches!(continue_id, Ok(id) if id != 0), "predecessor continuation slot = {continue_id:?}, want the chain to survive the exit");
    assert!(frame(&veth.peer, &veth.target, 3), "packet during handoff did not pass");

    std::fs::remove_file(&marker).unwrap();
    let plugin = super::xdp_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let _close = Defer(|| {
        let _ = runtime.close();
    });
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "successor xdp plugin state = {state:?}");
    let program_id = runtime.state.lock().program_id;
    let xdp = link_xdp(&veth.target);
    assert!(
        xdp.as_ref().is_some_and(|xdp| xdp.prog_id == program_id) && program_id != predecessor_id,
        "dispatcher after takeover = {xdp:?}, want successor program {program_id}"
    );
    assert!(!chain_path.exists(), "predecessor chain pin still present after takeover");
    assert!(frame(&veth.peer, &veth.target, 4), "packet after takeover did not pass");
    wait_counters_at_least(&runtime, plugin.id(), 1, 1);
}

/// Go `TestKernelXDPPluginHandoffHelper`: attaches, reports ready, closes
/// for a hot restart once told to, and must have handed off.
#[test]
#[ignore = "helper process of root_kernel_xdp_plugin_pipeline_hot_restart_hands_off_in_place"]
fn helper_kernel_xdp_plugin_handoff() {
    if std::env::var("VEER_XDP_PLUGIN_HANDOFF_HELPER").as_deref() != Ok("1") {
        return;
    }
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let plugin = super::xdp_test_plugin(&env("VEER_XDP_PLUGIN_TEST_ROOT"), &env("VEER_XDP_PLUGIN_TEST_OBJECT"), &env("VEER_XDP_PLUGIN_TEST_INTERFACE"));
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(plugins_config()));
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached), "helper xdp plugin state = {state:?}");
    std::fs::write(env("VEER_XDP_PLUGIN_TEST_READY"), "ready\n").expect("write ready file");
    let close = env("VEER_XDP_PLUGIN_TEST_CLOSE");
    while !Path::new(&close).exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    runtime.close().expect("close the helper runtime");
    assert!(runtime.state.lock().handed_off, "helper did not hand off its dispatcher");
}

/// Go `kernelXDPAndTCPluginTestPlugin`.
fn xdp_and_tc_test_plugin(root: &str, xdp_object: &str, tc_object: &str, interface: &str) -> LoadedPlugin {
    let mut plugin = super::xdp_test_plugin(root, xdp_object, interface);
    let mut manifest = plugin.manifest();
    manifest.id = "xdp_tc_chain_test".into();
    manifest.name = "XDP TC Chain Test".into();
    plugin.set_manifest(manifest);
    let mut objects = plugin.objects.to_vec();
    objects[0].id = "xdp_chain".into();
    let data = std::fs::read(tc_object).expect("read tc object");
    objects.push(PluginObject {
        id: "tc_chain".into(),
        path: Path::new(tc_object).file_name().unwrap().to_string_lossy().into_owned(),
        resolved_sha256: crate::plugin_object::sha256_hex(&data),
        status: crate::plugin_runtime::PLUGIN_OBJECT_STATUS_VERIFIED.into(),
        programs: vec![PluginObjectProgram { id: "tc_first".into(), section: "tc/first".into(), r#type: KERNEL_ENGINE_TC.into(), ..Default::default() }].into(),
        state_maps: vec![PluginObjectStateMap { name: "tc_counters".into(), policy: crate::plugin_runtime::PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }].into(),
        ..Default::default()
    });
    plugin.objects = objects.into();
    let mut hooks: Vec<PluginHook> = plugin.hooks.to_vec();
    for hook in hooks.iter_mut() {
        hook.program = hook.program.replacen("chain:", "xdp_chain:", 1);
    }
    hooks.truncate(1);
    hooks.push(PluginHook {
        id: "tc_first".into(),
        engine: KERNEL_ENGINE_TC.into(),
        attach: "ingress".into(),
        stage: "pre_forward".into(),
        priority: 20,
        program: "tc_chain:tc_first".into(),
        mode: "observe".into(),
        interfaces: vec![interface.to_string()].into(),
        ..Default::default()
    });
    plugin.hooks = hooks.into();
    plugin
}

/// Go `orderedKernelPluginCounter`.
fn ordered_counter(rt: &dyn crate::kernel_runtime::KernelRuleRuntime, plugin_id: &str, object_id: &str, map_name: &str) -> u64 {
    let controllers = rt.plugin_map_controllers();
    let value = controllers.map.expect("ordered runtime map controller").get_plugin_map_value(plugin_id, object_id, map_name, &0u32.to_ne_bytes());
    let value = value.unwrap_or_else(|err| panic!("read ordered plugin counter {object_id}/{map_name}: {err:#}"));
    assert!(value.len() >= 8, "ordered plugin counter {object_id}/{map_name} returned {} bytes", value.len());
    u64::from_ne_bytes(value[..8].try_into().unwrap())
}

/// Go `kernelTCXProgramAttached`.
fn kernel_tcx_program_attached(ifindex: i32, attach: AttachType, matches: impl Fn(&str) -> bool) -> bool {
    let Ok(result) = veer_ebpf::link::query_programs(ifindex, attach) else { return false };
    result.programs.iter().any(|attached| Program::from_id(attached.id).ok().and_then(|prog| prog.info().ok()).is_some_and(|info| matches(&info.name)))
}

// TestOrderedKernelRuntimeChainsXDPIntoTCPlugin.
#[test]
#[ignore = "root: needs clang and the wrapper's private network namespace"]
fn root_ordered_kernel_runtime_chains_xdp_into_tc_plugin() {
    let state_root = TempDir::new();
    let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &path_str(&state_root.0))]);
    let dir = TempDir::new();
    let Some(xdp_object) = compile_bpf(&dir.0, "xdp_chain", XDP_CHAIN_TEST_SOURCE, false) else { return };
    let Some(tc_object) = compile_bpf(&dir.0, "tc_chain", TC_CHAIN_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vxc", 1500) else { return };
    let plugin = xdp_and_tc_test_plugin(&dir.0.to_string_lossy(), &xdp_object, &tc_object, &veth.target);
    let cfg = plugins_config();
    let runtime = crate::kernel_runtime_chain_linux::new_ordered_kernel_rule_runtime(&[KERNEL_ENGINE_XDP.to_string(), KERNEL_ENGINE_TC.to_string()], Some(&cfg));
    assert!(runtime.as_plugin_pipeline().is_some(), "ordered kernel runtime was not created");
    let _close = Defer(|| {
        let _ = runtime.close();
    });
    let catalog = test_catalog(&plugin);
    let results = runtime.as_with_plugin_catalog().expect("ordered runtime takes a plugin catalog").reconcile_with_plugin_catalog(&[], &catalog);
    assert!(matches!(&results, Ok(results) if results.is_empty()), "reconcile xdp-to-tc plugin chain: {results:?}");
    let snapshot = runtime.as_plugin_pipeline().unwrap().plugin_snapshot();
    let state = snapshot.state_for(plugin.id()).unwrap_or_default();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 2, "combined xdp-to-tc plugin state = {state:?}");
    let engines: std::collections::BTreeSet<&str> = state.attachments.iter().map(|attachment| attachment.engine.as_str()).collect();
    assert!(engines.contains(KERNEL_ENGINE_XDP) && engines.contains(KERNEL_ENGINE_TC), "combined xdp-to-tc attachments = {:?}", state.attachments);

    assert!(frame(&veth.peer, &veth.target, 4), "xdp-to-tc packet did not pass");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let xdp_count = ordered_counter(runtime.as_ref(), plugin.id(), "xdp_chain", "counters");
        let tc_count = ordered_counter(runtime.as_ref(), plugin.id(), "tc_chain", "tc_counters");
        if xdp_count > 0 && tc_count > 0 {
            break;
        }
        assert!(Instant::now() < deadline, "xdp-to-tc counters = xdp:{xdp_count} tc:{tc_count}");
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.close().expect("close the ordered runtime");
    let xdp = link_xdp(&veth.target);
    assert!(!xdp.as_ref().is_some_and(|xdp| xdp.attached), "xdp program remained after combined runtime close: {xdp:?}");
    let ifindex = veth.index() as i32;
    let filters = veer_ebpf::netlink::filter_list(ifindex, veer_ebpf::netlink::HANDLE_MIN_INGRESS).expect("list ingress filters");
    for filter in &filters {
        if let Some(bpf) = filter.bpf.as_ref().filter(|bpf| bpf.name.starts_with("veer")) {
            panic!("Veer TC filter remained after combined runtime close: {bpf:?}");
        }
    }
    assert!(
        !kernel_tcx_program_attached(ifindex, AttachType::TCX_INGRESS, |name| name.starts_with("forward_") || name.starts_with("reply_")),
        "Veer tcx program remained after combined runtime close"
    );
}

/// A dummy link deleted when dropped (Go's `makeLink` with its cleanup).
struct DummyLink(String);

impl Drop for DummyLink {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.0]).output();
    }
}

fn xdp_pass_program(name: &str) -> Program {
    Program::new(&ProgramSpec::new(name, ProgramType::XDP, AttachType::NONE, vec![Instruction::mov64_imm(0, 2), Instruction::exit()], "GPL"))
        .unwrap_or_else(|err| panic!("load {name}: {err}"))
}

fn set_xdp(ifindex: i64, prog: &Program, flags: u32) {
    veer_ebpf::netlink::link_set_xdp_fd_with_flags(ifindex as i32, prog.fd(), flags).unwrap_or_else(|err| panic!("attach xdp to {ifindex}: {err}"));
}

// TestPluginXDPDetachOwnershipLinuxIntegration
// (plugin_dataplane_reconcile_linux_test.go): a detach removes only the
// program the caller owns, tolerates a vanished interface, and one failed
// detach neither loses its record nor blocks another attachment.
#[test]
#[ignore = "root: needs the wrapper's private network namespace"]
fn root_plugin_xdp_detach_ownership_linux_integration() {
    veer_ebpf::features::remove_memlock().expect("remove memlock");
    let old = xdp_pass_program("old_owner");
    let next = xdp_pass_program("next_owner");
    let make_link = || {
        let name = crate::plugin_integration_test_support::integration_link_name("vpx");
        let output = Command::new("ip").args(["link", "add", &name, "type", "dummy"]).output().expect("ip link add");
        assert!(output.status.success(), "create dummy {name}: {}", String::from_utf8_lossy(&output.stderr));
        let index = veer_sys::netlink::link_by_name(&name).unwrap_or_else(|err| panic!("LinkByName({name}): {err:#}")).attrs().index as i64;
        (DummyLink(name), index)
    };
    let (first, first_index) = make_link();
    let (_second, second_index) = make_link();
    let att = XdpAttachment { ifindex: first_index, flags: 2 }; // XDP_FLAGS_SKB_MODE
    set_xdp(first_index, &old, att.flags);
    set_xdp(first_index, &next, att.flags);
    detach_owned_xdp_plugin_attachment(&att, kernel_program_id(Some(&old))).expect("detach the replaced owner");
    assert!(xdp_attachment_exists(&att, kernel_program_id(Some(&next))), "old ownership deleted external replacement");
    detach_owned_xdp_plugin_attachment(&att, kernel_program_id(Some(&next))).expect("detach the owner");
    assert!(!xdp_attachment_exists(&att, kernel_program_id(Some(&next))), "owned attachment not detached");
    set_xdp(first_index, &old, att.flags);
    drop(first);
    detach_owned_xdp_plugin_attachment(&att, kernel_program_id(Some(&old))).unwrap_or_else(|err| panic!("removed interface cleanup: {err:#}"));

    let valid = XdpAttachment { ifindex: second_index, flags: 2 };
    set_xdp(second_index, &old, valid.flags);
    let invalid = XdpAttachment { flags: 1 << 29, ..valid };
    let (pending, result) = detach_owned_xdp_plugin_attachments(&[invalid, valid], kernel_program_id(Some(&old)));
    assert!(result.is_err() && pending.len() == 1 && pending[0] == invalid, "failed detach record lost: {pending:?} {result:?}");
    assert!(!xdp_attachment_exists(&valid, kernel_program_id(Some(&old))), "one failed cleanup blocked another attachment");
}

/// One timed case of the benchmark: `repeat` runs of `program` on a 64-byte
/// IPv4 frame, each returning XDP_PASS.
fn bench_run(name: &str, program: &Program, repeat: u32) {
    let mut packet = vec![0u8; 64];
    packet[12] = 0x08;
    packet[13] = 0x00;
    let started = Instant::now();
    let result = program.run(&RunOptions { data: &packet, data_out_size: 0, repeat, context: None }).unwrap_or_else(|err| panic!("{name}: {err}"));
    let wall = started.elapsed();
    assert_eq!(result.retval, 2, "{name}: xdp benchmark result, want XDP_PASS");
    eprintln!("BenchmarkKernelXDPPluginChain/{name}\t{repeat}\t{} ns/op (kernel)\t{:.1} ns/op (wall)", result.duration_ns, wall.as_nanos() as f64 / repeat as f64);
}

// BenchmarkKernelXDPPluginChain as a timing test: the dispatcher with 0 to
// 8 no-op hooks against a plain XDP_PASS program, BPF_PROG_TEST_RUN with
// `VEER_XDP_PLUGIN_BENCH_REPEAT` repeats (default 1000000); it prints
// ns/op and checks every run passes.
#[test]
#[ignore = "root: a timing test (BenchmarkKernelXDPPluginChain); needs clang"]
fn root_benchmark_kernel_xdp_plugin_chain() {
    let repeat: u32 = std::env::var("VEER_XDP_PLUGIN_BENCH_REPEAT").ok().and_then(|raw| raw.parse().ok()).unwrap_or(1_000_000);
    let _ = veer_ebpf::features::remove_memlock();
    let dispatcher = load_kernel_xdp_plugin_dispatcher().expect("load the dispatcher");
    let pieces = kernel_xdp_plugin_collection_pieces(Some(&dispatcher)).expect("dispatcher pieces");
    let plain = xdp_pass_program("xdp_plain_pass");
    let dir = TempDir::new();
    let Some(noop_object) = compile_bpf(&dir.0, "xdp_noop", XDP_NOOP_BENCHMARK_SOURCE, false) else { return };
    let noop_spec = CollectionSpec::from_file(&noop_object).expect("load the no-op spec");
    let mut replacements = std::collections::HashMap::new();
    replacements.insert(KERNEL_XDP_PLUGIN_PROGRAM_CHAIN_MAP_NAME.to_string(), pieces.prog_chain);
    let noop = Collection::new_with_options(&noop_spec, &veer_ebpf::CollectionOptions::kernel(replacements)).expect("load the no-op collection");
    let continuing = noop.program("xdp_chain_noop").expect("xdp benchmark no-op program is missing");

    bench_run("plain_pass", &plain, repeat);
    for count in [0u32, 1, 2, 4, 8] {
        clear_kernel_xdp_plugin_bank(&pieces, 0).expect("clear bank 0");
        for i in 0..count {
            // Hooks live in their own map; the program chain holds the
            // continue slot the no-op tail-calls.
            pieces.hooks.put_fd(KERNEL_XDP_PLUGIN_BANK0_BASE + i, continuing.fd()).expect("install a no-op hook");
        }
        let mask = if count > 0 { (1u32 << count) - 1 } else { 0 };
        sync_kernel_xdp_plugin_config(Some(pieces.config), KernelXDPPluginConfig { count, active_bank: 0, global_mask: mask, ..Default::default() }).expect("sync the config");
        bench_run(&format!("dispatcher_{count}_plugins"), pieces.dispatcher, repeat);
    }
}
