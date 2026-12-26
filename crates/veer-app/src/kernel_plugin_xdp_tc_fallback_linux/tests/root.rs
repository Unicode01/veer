//! The root cases of kernel_plugin_xdp_tc_fallback_linux_test.go and
//! kernel_plugin_xdp_tc_egress_linux_test.go (`#[ignore]`d `root_*`; run on
//! the test box inside the wrapper of docs/riir/CONVENTIONS.md section 6,
//! one at a time, with clang on PATH and VEER_TEST_BPFFS set):
//! TestKernelXDPPluginTCFallbackRunsAheadOfCore, the TC fallback and TC
//! egress hot-restart handoffs (each with a helper process running an
//! `#[ignore]`d `helper_*` test of this binary, as Go re-ran its own), and
//! the TC egress attachment cases, with the test helpers they share.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use veer_ebpf::AttachType;

use super::super::*;
use crate::kernel_plugin_xdp_linux::live_tests::frame;
use crate::kernel_plugin_xdp_linux::tests::root::{bpf_state_root, spawn_test_helper, wait_for_helper_exit, wait_for_test_file, Defer, EnvGuard, HelperProcess};
use crate::kernel_plugin_xdp_linux::{new_kernel_xdp_plugin_pipeline_runtime, KernelXDPPluginPipelineRuntime};
use crate::kernel_runtime_hotrestart_linux::{clear_kernel_hot_restart_state, VEER_BPF_STATE_DIR_ENV, VEER_HOT_RESTART_MARKER_ENV, VEER_RUNTIME_STATE_DIR_ENV};
use crate::kernel_runtime_linux::KERNEL_REPLY_FILTER_PRIO;
use crate::model::{LoadedPlugin, PluginCatalog, PluginHook, PluginManifest, PluginObjectProgram, PluginObjectStateMap};

/// Go `compileBPFObjectFromSource`: None (the test skips) without clang;
/// with `VEER_TEST_REQUIRE_CLANG=1` a missing clang or a failed compile
/// fails the test instead, so a run cannot pass by skipping.
pub(crate) fn compile_bpf(dir: &std::path::Path, name: &str, source: &str, btf: bool) -> Option<String> {
    let skip = |message: String| {
        if std::env::var("VEER_TEST_REQUIRE_CLANG").as_deref() == Ok("1") {
            panic!("{message}");
        }
        eprintln!("skipped: {message}");
        None
    };
    let source_path = dir.join(format!("{name}.bpf.c"));
    let object_path = dir.join(format!("{name}.o"));
    std::fs::write(&source_path, source).ok()?;
    let mut args = vec!["-O2"];
    if btf {
        args.push("-g");
    }
    args.extend(["-target", "bpf", "-D__TARGET_ARCH_x86", "-c"]);
    match Command::new("clang").args(&args).arg(&source_path).arg("-o").arg(&object_path).output() {
        Ok(output) if output.status.success() => Some(object_path.to_string_lossy().into_owned()),
        Ok(output) => skip(format!("compile test bpf object: {}", String::from_utf8_lossy(&output.stderr))),
        Err(err) => skip(format!("clang unavailable: {err}")),
    }
}

/// A veth pair made with `ip`, deleted when dropped.
pub(crate) struct Veth {
    pub target: String,
    pub peer: String,
}

impl Veth {
    pub fn new(prefix: &str, mtu: u32) -> Option<Veth> {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let suffix = format!("{:04x}", (nanos & 0xffff) as u16);
        let veth = Veth { target: format!("{prefix}{suffix}"), peer: format!("{prefix}p{suffix}") };
        let mtu = mtu.to_string();
        let ok = Command::new("ip")
            .args(["link", "add", &veth.target, "mtu", &mtu, "type", "veth", "peer", "name", &veth.peer, "mtu", &mtu])
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !ok {
            eprintln!("skipped: create veth");
            return None;
        }
        for name in [&veth.target, &veth.peer] {
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
            let _ = Command::new("ip").args(["link", "set", name, "up"]).status();
        }
        Some(veth)
    }

    pub fn index(&self) -> i64 {
        veer_sys::netlink::link_by_name(&self.target).expect("veth").attrs().index as i64
    }
}

impl Drop for Veth {
    fn drop(&mut self) {
        let _ = Command::new("ip").args(["link", "del", &self.target]).status();
    }
}

pub(crate) const TC_FALLBACK_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct xdp_md;
struct __sk_buff;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") xdp_prog_chain = {3, sizeof(__u32), sizeof(__u32), 24, 0};
struct bpf_map_def SEC("maps") counters = {2, sizeof(__u32), sizeof(__u64), 3, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static void (*bpf_tail_call)(void *, void *, __u32) = (void *)12;
static long (*bpf_skb_load_bytes)(const void *, __u32, void *, __u32) = (void *)26;
static __inline void count(__u32 key) {
  __u64 *value = bpf_map_lookup_elem(&counters, &key);
  if (value) __sync_fetch_and_add(value, 1);
}
SEC("xdp/fw") int xdp_fw(struct xdp_md *ctx) { count(0); bpf_tail_call(ctx, &xdp_prog_chain, 7); return 2; }
SEC("xdp/plain") int xdp_plain(struct xdp_md *ctx) { count(2); bpf_tail_call(ctx, &xdp_prog_chain, 7); return 2; }
SEC("tc/fw") int tc_fw(struct __sk_buff *skb) {
  __u8 marker = 0;
  count(1);
  if (bpf_skb_load_bytes(skb, 14, &marker, 1) == 0 && marker == 0xdd) return 2;
  return -1;
}
char __license[] SEC("license") = "GPL";
"#;

const TEST_CORE_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct __sk_buff;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") core_counter = {2, sizeof(__u32), sizeof(__u64), 1, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
SEC("tc/core") int test_core(struct __sk_buff *skb) {
  __u32 key = 0;
  __u64 *value = bpf_map_lookup_elem(&core_counter, &key);
  if (value) __sync_fetch_and_add(value, 1);
  return -1;
}
char __license[] SEC("license") = "GPL";
"#;

/// Go `attachKernelXDPPluginTCFallbackTestCore`: a TC program that counts
/// what reaches it, attached the way the core attaches (tcx at the tail,
/// or cls_bpf at the core's priority); detached when dropped.
struct TestCore {
    coll: veer_ebpf::Collection,
    _link: Option<Link>,
    filter: Option<BpfFilter>,
}

impl TestCore {
    fn attach(object: &str, ifindex: i64, tcx: bool) -> TestCore {
        let spec = veer_ebpf::CollectionSpec::from_file(object).expect("core spec");
        let coll = veer_ebpf::Collection::new(&spec).expect("load core");
        let prog = coll.program("test_core").expect("core program");
        if tcx {
            let link = bpflink::attach_tcx(&bpflink::TcxOptions { interface: ifindex as i32, program: prog, attach: AttachType::TCX_INGRESS, anchor: None, expected_revision: 0 })
                .expect("attach core tcx");
            return TestCore { coll, _link: Some(link), filter: None };
        }
        crate::kernel_runtime_linux::ensure_clsact_qdisc(ifindex).expect("clsact");
        let filter = BpfFilter {
            link_index: ifindex as i32,
            parent: HANDLE_MIN_INGRESS,
            priority: crate::kernel_runtime_linux::KERNEL_FORWARD_FILTER_PRIO,
            handle: 1,
            protocol: ETH_P_ALL,
            fd: prog.fd(),
            name: "test_core".into(),
            direct_action: true,
            ..Default::default()
        };
        tcnl::filter_replace(&filter).expect("attach core filter");
        TestCore { coll, _link: None, filter: Some(filter) }
    }

    fn count(&self) -> u64 {
        self.coll.map("core_counter").unwrap().lookup::<u32, u64>(&0).unwrap_or(0)
    }
}

impl Drop for TestCore {
    fn drop(&mut self) {
        if let Some(filter) = &self.filter {
            let _ = tcnl::filter_del(filter);
        }
    }
}

/// Go `kernelXDPPluginTCFallbackTestPlugin`.
pub(crate) fn tc_fallback_test_plugin(root: &str, object_path: &str, interface: &str) -> LoadedPlugin {
    let data = std::fs::read(object_path).unwrap();
    let mut object = crate::kernel_plugin_pipeline_linux::tests::object(
        "fb",
        &std::path::Path::new(object_path).file_name().unwrap().to_string_lossy(),
        &crate::plugin_object::sha256_hex(&data),
        vec![
            PluginObjectProgram { id: "xdp_fw".into(), section: "xdp/fw".into(), r#type: "xdp".into(), ..Default::default() },
            PluginObjectProgram { id: "xdp_plain".into(), section: "xdp/plain".into(), r#type: "xdp".into(), ..Default::default() },
            PluginObjectProgram { id: "tc_fw".into(), section: "tc/fw".into(), r#type: "tc".into(), ..Default::default() },
        ],
    );
    object.state_maps = vec![PluginObjectStateMap { name: "counters".into(), policy: "preserve".into(), schema_version: 1, ..Default::default() }].into();
    crate::kernel_plugin_pipeline_linux::tests::loaded_plugin(
        PluginManifest {
            name: "XDP TC Fallback Test".into(),
            version: "1.0.0".into(),
            stability: "lab".into(),
            ..crate::kernel_plugin_pipeline_linux::tests::manifest("xdp_tc_fallback_test")
        },
        vec![object],
        vec![PluginHook {
            id: "fw".into(),
            engine: "xdp".into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 10,
            program: "fb:xdp_fw".into(),
            tc_fallback: "fb:tc_fw".into(),
            mode: "drop".into(),
            interfaces: vec![interface.to_string()].into(),
            ..Default::default()
        }],
        root,
    )
}

/// Go `kernelXDPPluginTCFallbackTestConfig`.
fn fallback_config(tcx: bool) -> std::sync::Arc<crate::model::Config> {
    let mut cfg = crate::model::Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() };
    if !tcx {
        cfg.experimental.insert(EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH.to_string(), true);
    }
    std::sync::Arc::new(cfg)
}

fn wait_counter(read: &dyn Fn() -> u64, want: u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let got = read();
        if got >= want || Instant::now() > deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn fb_counter(rt: &KernelXDPPluginPipelineRuntime, key: u32) -> u64 {
    let st = rt.state.lock();
    st.loaded.iter().find_map(|item| item.map("counters")).and_then(|m| m.lookup::<u32, u64>(&key).ok()).unwrap_or(0)
}

/// Go `assertKernelXDPPluginTCFallbackFirst`: the position runs before the
/// core.
fn assert_first(ifindex: i64, position: &KernelXDPPluginTCFallback) {
    if position.key.tcx {
        let result = bpflink::query_programs(ifindex as i32, AttachType::TCX_INGRESS).unwrap();
        assert!(result.programs.len() >= 2, "tcx runs {} programs", result.programs.len());
        assert_eq!(result.programs[0].link_id(), Some(position.link_id()), "the first tcx program is not the fallback's");
        return;
    }
    let filters = tcnl::filter_list(ifindex as i32, HANDLE_MIN_INGRESS).unwrap();
    let lowest = filters.iter().map(|filter| filter.priority).min().unwrap_or(0xffff);
    assert!(filters.iter().any(|filter| filter.priority == position.key.priority && filter.handle == position.key.handle), "{filters:?}");
    assert_eq!(lowest, position.key.priority);
    assert!(position.key.priority < KERNEL_REPLY_FILTER_PRIO);
}

/// Go `assertKernelXDPPluginTCFallbackGone`.
fn assert_gone(position: &KernelXDPPluginTCFallback, link_id: u32) {
    let ifindex = position.key.link_index as i32;
    if position.key.tcx {
        let result = bpflink::query_programs(ifindex, AttachType::TCX_INGRESS).unwrap();
        assert!(result.programs.iter().all(|prog| prog.link_id() != Some(link_id)), "tcx link {link_id} is still attached");
        return;
    }
    let filters = tcnl::filter_list(ifindex, HANDLE_MIN_INGRESS).unwrap();
    assert!(!filters.iter().any(|filter| filter.priority == position.key.priority && filter.handle == position.key.handle), "the filter is still attached");
}

fn generic_attachment(rt: &KernelXDPPluginPipelineRuntime) -> bool {
    let st = rt.state.lock();
    st.attachments.len() == 1 && st.attachments[0].flags == veer_ebpf::netlink::XDP_FLAGS_SKB_MODE
}

// TestKernelXDPPluginTCFallbackRunsAheadOfCore.
#[test]
#[ignore = "needs root, clang and a private network namespace"]
fn root_kernel_xdp_plugin_tc_fallback_runs_ahead_of_core() {
    let mut modes = vec![false];
    if kernel_tcx_supported() {
        modes.insert(0, true);
    }
    for tcx in modes {
        let runtime_dir = crate::db::test_support::TempDir::new();
        let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &*runtime_dir.0.to_string_lossy())]);
        let dir = crate::db::test_support::TempDir::new();
        let Some(object) = compile_bpf(&dir.0, "xdp_fallback", TC_FALLBACK_TEST_SOURCE, false) else { return };
        let Some(core_object) = compile_bpf(&dir.0, "core", TEST_CORE_SOURCE, false) else { return };
        let Some(veth) = Veth::new("vtf", 9000) else { return };
        let ifindex = veth.index();
        let core = TestCore::attach(&core_object, ifindex, tcx);
        let plugin = tc_fallback_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
        let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
        let _close = Defer(|| {
            let _ = runtime.close();
        });
        let mut catalog = PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), plugin.clone()].into(), ..Default::default() };

        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
        assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "tcx={tcx} {state:?}");
        assert_eq!(state.attachments[0].xdp_mode, KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE);
        let first = {
            let st = runtime.state.lock();
            assert!(st.attachments.is_empty() && st.tc_fallbacks.len() == 1 && st.tc_fallbacks[0].key.tcx == tcx, "{:?}", st.tc_fallbacks);
            st.tc_fallbacks[0].clone()
        };
        assert_first(ifindex, &first);
        let first_link = first.link_id();

        assert!(frame(&veth.peer, &veth.target, 1));
        assert!(wait_counter(&|| fb_counter(&runtime, 1), 1) >= 1);
        assert!(wait_counter(&|| core.count(), 1) >= 1);
        assert_eq!(fb_counter(&runtime, 0), 0, "the xdp program ran on an interface without native xdp");
        let core_before = core.count();
        assert!(frame(&veth.peer, &veth.target, 0xdd));
        assert!(wait_counter(&|| fb_counter(&runtime, 1), 2) >= 2);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(core.count(), core_before, "the core saw a packet the tc fallback dropped");

        // An unchanged catalog keeps the position as it is.
        runtime.reconcile(&catalog);
        {
            let st = runtime.state.lock();
            assert!(st.tc_fallbacks.len() == 1 && st.tc_fallbacks[0].key == first.key && st.tc_fallbacks[0].link_id() == first_link);
        }

        // A hook without a fallback on the same interface moves it to
        // generic XDP, which runs every hook; the tc position goes away.
        let mut mixed = plugin.clone();
        mixed.hooks.push(PluginHook {
            id: "plain".into(),
            engine: "xdp".into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 20,
            program: "fb:xdp_plain".into(),
            mode: "observe".into(),
            interfaces: vec![veth.target.clone()].into(),
            ..Default::default()
        });
        catalog.plugins[1] = mixed.clone();
        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
        assert!(state.error.is_empty() && generic_attachment(&runtime) && runtime.state.lock().tc_fallbacks.is_empty(), "{state:?}");
        assert_gone(&first, first_link);

        // The same hook ahead of fw splits the chain: the dispatcher runs
        // plain in generic mode and leaves fw to its tc fallback, which runs
        // once, ahead of the core.
        let mut split = mixed.clone();
        split.hooks[1].priority = 5;
        catalog.plugins[1] = split;
        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
        assert!(state.error.is_empty() && generic_attachment(&runtime) && runtime.state.lock().tc_fallbacks.len() == 1, "{state:?}");
        let position = runtime.state.lock().tc_fallbacks[0].clone();
        let modes: std::collections::BTreeMap<String, String> = state.attachments.iter().map(|a| (a.hook_id.clone(), a.xdp_mode.clone())).collect();
        assert_eq!((modes["fw"].as_str(), modes["plain"].as_str()), (KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE, "generic"));
        assert_first(ifindex, &position);
        let (xdp_before, tc_before, plain_before, core_before) = (fb_counter(&runtime, 0), fb_counter(&runtime, 1), fb_counter(&runtime, 2), core.count());
        assert!(frame(&veth.peer, &veth.target, 3));
        assert!(wait_counter(&|| fb_counter(&runtime, 2), plain_before + 1) > plain_before);
        assert!(wait_counter(&|| fb_counter(&runtime, 1), tc_before + 1) > tc_before);
        assert!(wait_counter(&|| core.count(), core_before + 1) > core_before);
        assert!(frame(&veth.peer, &veth.target, 0xdd));
        assert!(wait_counter(&|| fb_counter(&runtime, 2), plain_before + 2) >= plain_before + 2);
        assert!(wait_counter(&|| fb_counter(&runtime, 1), tc_before + 2) >= tc_before + 2);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(core.count(), core_before + 1, "the tc fallback drops the marked frame");
        assert_eq!(fb_counter(&runtime, 0), xdp_before, "the dispatcher ran fw's xdp program beside its tc fallback");

        catalog.plugins[1] = plugin.clone();
        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap();
        {
            let st = runtime.state.lock();
            assert!(state.error.is_empty() && st.attachments.is_empty() && st.tc_fallbacks.len() == 1, "{state:?}");
        }
        assert!(!crate::kernel_runtime_xdp_linux::xdp_attachment_exists(&XdpAttachment { ifindex, flags: veer_ebpf::netlink::XDP_FLAGS_SKB_MODE }, 0));
        let position = runtime.state.lock().tc_fallbacks[0].clone();
        assert_first(ifindex, &position);
        let link_id = position.link_id();
        runtime.close().unwrap();
        assert_gone(&position, link_id);
        drop(core);
        drop(veth);
    }
}

/// Go `waitKernelXDPPluginTCFallbackCounter` on the plugin's counters map:
/// counter `key` reaches `want` within 2 s.
fn wait_fb_counter(rt: &KernelXDPPluginPipelineRuntime, key: u32, want: u64) {
    let got = wait_counter(&|| fb_counter(rt, key), want);
    assert!(got >= want, "counter {key} = {got}, want at least {want}");
}

/// Go `kernelXDPPluginTCFallbackTestProgramID` and
/// `kernelXDPPluginTCEgressTestProgramID`: the program the kernel runs at
/// `key`, through the tcx link `link_id` or in the cls_bpf filter.
fn tc_position_program_id(key: &crate::kernel_runtime_linux::KernelAttachmentKey, link_id: u32) -> u32 {
    let egress = key.parent == HANDLE_MIN_EGRESS;
    if key.tcx {
        let attach = if egress { AttachType::TCX_EGRESS } else { AttachType::TCX_INGRESS };
        let result = bpflink::query_programs(key.link_index as i32, attach).expect("query tcx programs");
        return result.programs.iter().find(|prog| prog.link_id() == Some(link_id)).map(|prog| prog.id).unwrap_or(0);
    }
    let filters = tcnl::filter_list(key.link_index as i32, key.parent).expect("list filters");
    filters.iter().filter_map(|filter| filter.bpf.as_ref()).find(|bpf| bpf.priority == key.priority && bpf.handle == key.handle).map(|bpf| bpf.id).unwrap_or(0)
}

/// Go `sameKernelXDPPluginTCFallbackPosition`.
fn same_position(left: &KernelXDPPluginTCFallback, right: &KernelXDPPluginTCFallback) -> bool {
    left.key == right.key && left.link_id() == right.link_id()
}

pub(crate) fn test_catalog(plugin: &LoadedPlugin) -> PluginCatalog {
    PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), plugin.clone()].into(), ..Default::default() }
}

pub(crate) fn tcx_modes() -> Vec<bool> {
    let mut modes = vec![false];
    if kernel_tcx_supported() {
        modes.insert(0, true);
    }
    modes
}

pub(crate) fn mode_name(tcx: bool) -> &'static str {
    if tcx {
        "tcx"
    } else {
        "cls_bpf"
    }
}

/// The helper's ready file: "<link id> <program id>".
fn read_ready_ids(path: &Path) -> (u32, u32) {
    let data = std::fs::read_to_string(path).expect("read the helper ready file");
    let fields: Vec<&str> = data.split_whitespace().collect();
    assert_eq!(fields.len(), 2, "helper ready file = {data:?}");
    (fields[0].parse().unwrap_or(0), fields[1].parse().unwrap_or(0))
}

/// The parent side of the two handoff cases: a helper process attaches
/// the plugin and closes for a hot restart; returns its position's link
/// and program IDs.
#[allow(clippy::too_many_arguments)]
fn run_handoff_helper(helper: &str, flag: &str, dir: &Path, object: &str, veth: &Veth, tcx: bool, control: &Path, marker: &Path, first_position: bool) -> (u32, u32) {
    let (ready, close, log) = (control.join("ready"), control.join("close"), control.join("helper.log"));
    let mut child = HelperProcess(spawn_test_helper(
        &format!("kernel_plugin_xdp_tc_fallback_linux::tests::root::{helper}"),
        &[
            (flag, "1".into()),
            ("VEER_XDP_PLUGIN_TEST_ROOT", dir.to_string_lossy().into_owned()),
            ("VEER_XDP_PLUGIN_TEST_OBJECT", object.to_string()),
            ("VEER_XDP_PLUGIN_TEST_INTERFACE", veth.target.clone()),
            ("VEER_XDP_PLUGIN_TEST_READY", ready.to_string_lossy().into_owned()),
            ("VEER_XDP_PLUGIN_TEST_CLOSE", close.to_string_lossy().into_owned()),
            ("VEER_XDP_TC_FALLBACK_TEST_LEGACY", if tcx { "0" } else { "1" }.into()),
            ("VEER_XDP_TC_EGRESS_TEST_FIRST_POSITION", if first_position { "1" } else { "0" }.into()),
            (VEER_HOT_RESTART_MARKER_ENV, marker.to_string_lossy().into_owned()),
        ],
        &log,
    ));
    wait_for_test_file(&ready, &mut child.0, &log);
    let ids = read_ready_ids(&ready);
    std::fs::write(&close, "").unwrap();
    wait_for_helper_exit(&mut child.0, &log);
    ids
}

/// The helper side of the two handoff cases: attaches the plugin, writes
/// the position's link and program IDs, closes for a hot restart once told
/// to, and must have handed off.
fn handoff_helper(flag: &str, plugin: impl Fn(&str, &str, &str) -> LoadedPlugin, egress: bool) {
    if std::env::var(flag).as_deref() != Ok("1") {
        return;
    }
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let tcx = env("VEER_XDP_TC_FALLBACK_TEST_LEGACY") != "1";
    let plugin = plugin(&env("VEER_XDP_PLUGIN_TEST_ROOT"), &env("VEER_XDP_PLUGIN_TEST_OBJECT"), &env("VEER_XDP_PLUGIN_TEST_INTERFACE"));
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
    let all = runtime.state.lock().tc_fallbacks.clone();
    let positions: Vec<KernelXDPPluginTCFallback> = all.iter().filter(|position| position.egress() == egress).cloned().collect();
    if egress {
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty()) && positions.len() == 1, "helper state = {state:?} positions = {all:?}");
    } else {
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached) && all.len() == 1, "helper state = {state:?} tc fallbacks = {all:?}");
    }
    let mut position = positions[0].clone();
    if env("VEER_XDP_TC_EGRESS_TEST_FIRST_POSITION") == "1" {
        // Where the releases before KERNEL_XDP_PLUGIN_TC_EGRESS_FIRST had it.
        // A tcx hook takes a program only once.
        let prog = Program::from_id(tc_position_program_id(&position.key, position.link_id())).expect("the egress program");
        let key = kernel_xdp_plugin_tc_position_key(position.key.link_index, 0, tcx, true);
        position.detach().expect("detach the position");
        let first = attach_kernel_xdp_plugin_tc_fallback(&key, &position.name, Some(&prog), None, None).expect("attach at the first position");
        let first = KernelXDPPluginTCFallback { plugin_id: position.plugin_id.clone(), hook_id: position.hook_id.clone(), ..first };
        runtime.state.lock().tc_fallbacks.iter_mut().filter(|item| item.egress()).for_each(|item| *item = first.clone());
        position = first;
    }
    let prog_id = tc_position_program_id(&position.key, position.link_id());
    let ready = env("VEER_XDP_PLUGIN_TEST_READY");
    std::fs::write(format!("{ready}.new"), format!("{} {prog_id}\n", position.link_id())).expect("write ready file");
    std::fs::rename(format!("{ready}.new"), &ready).expect("show the ready file");
    let close = env("VEER_XDP_PLUGIN_TEST_CLOSE");
    while !Path::new(&close).exists() {
        std::thread::sleep(Duration::from_millis(20));
    }
    runtime.close().expect("close the helper runtime");
    assert!(runtime.state.lock().handed_off, "helper did not hand off its tc {}", if egress { "egress program" } else { "fallback" });
}

// TestKernelXDPPluginTCFallbackHotRestartHandsOffInPlace (the tcx and
// cls_bpf subtests, one after the other).
#[test]
#[ignore = "root: needs clang, VEER_TEST_BPFFS and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place() {
    for tcx in tcx_modes() {
        let name = mode_name(tcx);
        let Some((bpf_root, _remove_bpf_root)) = bpf_state_root(&format!("tc-fallback-handoff-{name}")) else { return };
        let state_root = crate::db::test_support::TempDir::new();
        let _env = EnvGuard::set(&[(VEER_BPF_STATE_DIR_ENV, &bpf_root), (VEER_RUNTIME_STATE_DIR_ENV, &*state_root.0.to_string_lossy())]);
        let _clear = Defer(|| clear_kernel_hot_restart_state(crate::kernel_plugin_xdp_linux::KERNEL_XDP_PLUGIN_RUNTIME_ENGINE));
        let dir = crate::db::test_support::TempDir::new();
        let Some(object) = compile_bpf(&dir.0, "xdp_fallback", TC_FALLBACK_TEST_SOURCE, false) else { return };
        let Some(core_object) = compile_bpf(&dir.0, "core", TEST_CORE_SOURCE, false) else { return };
        let Some(veth) = Veth::new("vth", 9000) else { return };
        let ifindex = veth.index();
        let core = TestCore::attach(&core_object, ifindex, tcx);

        let control = crate::db::test_support::TempDir::new();
        let marker = control.0.join("hot-restart");
        std::fs::write(&marker, "").unwrap();
        let (predecessor_link, predecessor_prog) =
            run_handoff_helper("helper_kernel_xdp_plugin_tc_fallback_handoff", "VEER_XDP_TC_FALLBACK_HANDOFF_HELPER", &dir.0, &object, &veth, tcx, &control.0, &marker, false);

        // The predecessor is gone; its tc fallback still runs ahead of the core.
        let key = kernel_xdp_plugin_tc_fallback_key(ifindex, 0, tcx);
        let got = tc_position_program_id(&key, predecessor_link);
        assert_eq!(got, predecessor_prog, "{name}: tc fallback after predecessor exit runs program {got}, want {predecessor_prog}");
        let core_before = core.count();
        assert!(frame(&veth.peer, &veth.target, 0xdd), "{name}: send the drop frame");
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(core.count(), core_before, "{name}: a packet reached the core while only the predecessor's tc fallback ran");

        std::fs::remove_file(&marker).unwrap();
        let plugin = tc_fallback_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
        let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
        let _close = Defer(|| {
            let _ = runtime.close();
        });
        let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
        let positions = runtime.state.lock().tc_fallbacks.clone();
        assert!(
            state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached) && positions.len() == 1,
            "{name}: successor state = {state:?} tc fallbacks = {positions:?}"
        );
        let position = &positions[0];
        if tcx {
            assert_eq!(position.link_id(), predecessor_link, "{name}: successor tcx link, want the predecessor's link taken over");
        }
        let got = tc_position_program_id(&key, position.link_id());
        assert!(got != predecessor_prog && got != 0, "{name}: tc fallback program after takeover = {got}, want the successor's program");
        assert!(!kernel_xdp_plugin_tc_fallback_pin_path(&key).exists(), "{name}: tc fallback pin still present after takeover");
        assert_first(ifindex, position);
        assert!(frame(&veth.peer, &veth.target, 2), "{name}: send frame 2");
        wait_fb_counter(&runtime, 1, 1);
        drop(core);
    }
}

/// Go `TestKernelXDPPluginTCFallbackHandoffHelper`.
#[test]
#[ignore = "helper process of root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place"]
fn helper_kernel_xdp_plugin_tc_fallback_handoff() {
    handoff_helper("VEER_XDP_TC_FALLBACK_HANDOFF_HELPER", tc_fallback_test_plugin, false);
}

/// Go `compileKernelXDPPluginTCEgressTestObject`'s source.
const TC_EGRESS_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct xdp_md;
struct __sk_buff;
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") xdp_prog_chain = {3, sizeof(__u32), sizeof(__u32), 24, 0};
struct bpf_map_def SEC("maps") counters = {2, sizeof(__u32), sizeof(__u64), 3, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
static void (*bpf_tail_call)(void *, void *, __u32) = (void *)12;
static __inline void count(__u32 key) {
  __u64 *value = bpf_map_lookup_elem(&counters, &key);
  if (value) __sync_fetch_and_add(value, 1);
}
SEC("xdp/fw") int xdp_fw(struct xdp_md *ctx) { count(0); bpf_tail_call(ctx, &xdp_prog_chain, 7); return 2; }
SEC("tc/fw") int tc_fw(struct __sk_buff *skb) { count(1); return -1; }
SEC("tc/eg") int tc_eg(struct __sk_buff *skb) { count(2); return -1; }
char __license[] SEC("license") = "GPL";
"#;

/// Go `kernelXDPPluginTCEgressTestPlugin`.
fn tc_egress_test_plugin(root: &str, object_path: &str, interface: &str) -> LoadedPlugin {
    let data = std::fs::read(object_path).unwrap();
    let program = |id: &str, section: &str, kind: &str| PluginObjectProgram { id: id.into(), section: section.into(), r#type: kind.into(), ..Default::default() };
    let mut object = crate::kernel_plugin_pipeline_linux::tests::object(
        "eg",
        &std::path::Path::new(object_path).file_name().unwrap().to_string_lossy(),
        &crate::plugin_object::sha256_hex(&data),
        vec![program("xdp_fw", "xdp/fw", "xdp"), program("tc_fw", "tc/fw", "tc"), program("tc_eg", "tc/eg", "tc")],
    );
    object.state_maps = vec![PluginObjectStateMap { name: "counters".into(), policy: "preserve".into(), schema_version: 1, ..Default::default() }].into();
    crate::kernel_plugin_pipeline_linux::tests::loaded_plugin(
        PluginManifest { name: "XDP TC Egress Test".into(), version: "1.0.0".into(), stability: "lab".into(), ..crate::kernel_plugin_pipeline_linux::tests::manifest("xdp_tc_egress_test") },
        vec![object],
        vec![PluginHook {
            id: "fw".into(),
            engine: "xdp".into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            priority: 10,
            program: "eg:xdp_fw".into(),
            tc_fallback: "eg:tc_fw".into(),
            tc_egress: "eg:tc_eg".into(),
            mode: "drop".into(),
            interfaces: vec![interface.to_string()].into(),
            ..Default::default()
        }],
        root,
    )
}

/// Go `kernelXDPPluginTCEgressPositions`.
fn egress_positions(rt: &KernelXDPPluginPipelineRuntime) -> Vec<KernelXDPPluginTCFallback> {
    rt.state.lock().tc_fallbacks.iter().filter(|position| position.egress()).cloned().collect()
}

/// Go `assertKernelXDPPluginTCEgressFirst`: the position runs first at TC
/// egress of its interface.
fn assert_egress_first(position: &KernelXDPPluginTCFallback) {
    let ifindex = position.key.link_index as i32;
    if position.key.tcx {
        let result = bpflink::query_programs(ifindex, AttachType::TCX_EGRESS).unwrap();
        assert!(!result.programs.is_empty(), "tcx egress runs no program");
        assert_eq!(result.programs[0].link_id(), Some(position.link_id()), "first tcx egress program belongs to another link, want the egress program's link");
        return;
    }
    let filters = tcnl::filter_list(ifindex, HANDLE_MIN_EGRESS).unwrap();
    let lowest = filters.iter().map(|filter| filter.priority).min().unwrap_or(0xffff);
    let found = filters.iter().any(|filter| filter.priority == position.key.priority && filter.handle == position.key.handle);
    assert!(found && lowest == position.key.priority, "cls_bpf egress filters = {filters:?}, want the egress program at priority {} first", position.key.priority);
}

/// Go `assertKernelXDPPluginTCEgressGone`.
fn assert_egress_gone(position: &KernelXDPPluginTCFallback, link_id: u32) {
    let got = tc_position_program_id(&position.key, link_id);
    assert_eq!(got, 0, "egress position {:?} still runs program {got}", position.key);
}

// TestKernelXDPPluginTCEgressAttachesOnBoundInterfaces (the tcx and
// cls_bpf subtests, one after the other).
#[test]
#[ignore = "root: needs clang and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_tc_egress_attaches_on_bound_interfaces() {
    for tcx in tcx_modes() {
        let name = mode_name(tcx);
        let state_root = crate::db::test_support::TempDir::new();
        let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &*state_root.0.to_string_lossy())]);
        let dir = crate::db::test_support::TempDir::new();
        let Some(object) = compile_bpf(&dir.0, "xdp_egress", TC_EGRESS_TEST_SOURCE, false) else { return };
        let Some(veth) = Veth::new("vte", 9000) else { return };
        let plugin = tc_egress_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
        let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
        let _close = Defer(|| {
            let _ = runtime.close();
        });
        let mut catalog = test_catalog(&plugin);

        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap_or_default();
        assert!(state.error.is_empty() && state.attachment_count == 2, "{name}: plugin state = {state:?}, want the ingress and the egress attachment");
        let egress_state = state.attachments.iter().find(|attachment| attachment.attach == "egress");
        assert!(
            egress_state.is_some_and(|a| a.program == "eg:tc_eg" && a.xdp_mode == KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE && a.interface == veth.target),
            "{name}: egress attachment = {egress_state:?}"
        );
        let egress = egress_positions(&runtime);
        let all = runtime.state.lock().tc_fallbacks.clone();
        assert!(egress.len() == 1 && egress[0].key.tcx == tcx && all.len() == 2, "{name}: positions = {all:?}");
        assert_egress_first(&egress[0]);
        let first = egress[0].clone();

        // Out of target: its egress program counts; into it: the fallback.
        assert!(frame(&veth.target, &veth.peer, 1), "{name}: send a frame out of the target");
        wait_fb_counter(&runtime, 2, 1);
        assert!(frame(&veth.peer, &veth.target, 1), "{name}: send a frame into the target");
        wait_fb_counter(&runtime, 1, 1);

        runtime.reconcile(&catalog);
        let egress = egress_positions(&runtime);
        assert!(egress.len() == 1 && same_position(&egress[0], &first), "{name}: egress position after a no-op reconcile = {egress:?}, want {first:?}");
        {
            let st = runtime.state.lock();
            assert!(st.attachments_healthy_locked(&st.desired), "{name}: runtime with its egress position reports unhealthy");
        }

        // A binding with tc_egress: false takes the egress program off; the
        // hook stays.
        let mut off = plugin.clone();
        let mut hook = plugin.hooks[0].clone();
        hook.tc_egress = String::new();
        off.hooks = vec![hook].into();
        catalog.plugins[1] = off;
        let state = runtime.reconcile(&catalog).state_for(plugin.id()).unwrap_or_default();
        let all = runtime.state.lock().tc_fallbacks.clone();
        assert!(
            state.error.is_empty() && state.attachment_count == 1 && egress_positions(&runtime).is_empty(),
            "{name}: without tc_egress: state {state:?}, positions {all:?}"
        );
        assert_egress_gone(&first, first.link_id());

        catalog.plugins[1] = plugin.clone();
        runtime.reconcile(&catalog);
        let egress = egress_positions(&runtime);
        assert_eq!(egress.len(), 1, "{name}: egress positions after turning it back on = {:?}", runtime.state.lock().tc_fallbacks);
        let link_id = egress[0].link_id();
        runtime.close().expect("close the runtime");
        assert_egress_gone(&egress[0], link_id);
    }
}

// TestKernelXDPPluginTCEgressBesideNativeXDP: with native XDP the
// dispatcher runs the hook; the egress program still goes on TC egress.
#[test]
#[ignore = "root: needs clang and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_tc_egress_beside_native_xdp() {
    let state_root = crate::db::test_support::TempDir::new();
    let _env = EnvGuard::set(&[(VEER_RUNTIME_STATE_DIR_ENV, &*state_root.0.to_string_lossy())]);
    let dir = crate::db::test_support::TempDir::new();
    let Some(object) = compile_bpf(&dir.0, "xdp_egress", TC_EGRESS_TEST_SOURCE, false) else { return };
    let Some(veth) = Veth::new("vtn", 1500) else { return };
    let plugin = tc_egress_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
    let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(kernel_tcx_supported())));
    let _close = Defer(|| {
        let _ = runtime.close();
    });
    let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id()).unwrap_or_default();
    let modes: std::collections::BTreeMap<String, String> = state.attachments.iter().map(|a| (a.attach.clone(), a.xdp_mode.clone())).collect();
    assert!(
        state.error.is_empty() && modes.get("ingress").map(String::as_str) == Some("driver") && modes.get("egress").map(String::as_str) == Some(KERNEL_XDP_PLUGIN_TC_FALLBACK_MODE),
        "state = {state:?}, want the dispatcher in driver mode and the egress program at TC"
    );
    assert!(frame(&veth.target, &veth.peer, 1), "send a frame out of the target");
    wait_fb_counter(&runtime, 2, 1);
}

// TestKernelXDPPluginTCEgressHotRestartHandsOffInPlace (the tcx and
// cls_bpf subtests, one after the other).
#[test]
#[ignore = "root: needs clang, VEER_TEST_BPFFS and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_tc_egress_hot_restart_hands_off_in_place() {
    for tcx in tcx_modes() {
        let name = mode_name(tcx);
        let Some((bpf_root, _remove_bpf_root)) = bpf_state_root(&format!("tc-egress-handoff-{name}")) else { return };
        let state_root = crate::db::test_support::TempDir::new();
        let _env = EnvGuard::set(&[(VEER_BPF_STATE_DIR_ENV, &bpf_root), (VEER_RUNTIME_STATE_DIR_ENV, &*state_root.0.to_string_lossy())]);
        let _clear = Defer(|| clear_kernel_hot_restart_state(crate::kernel_plugin_xdp_linux::KERNEL_XDP_PLUGIN_RUNTIME_ENGINE));
        let dir = crate::db::test_support::TempDir::new();
        let Some(object) = compile_bpf(&dir.0, "xdp_egress", TC_EGRESS_TEST_SOURCE, false) else { return };
        let Some(veth) = Veth::new("vtr", 9000) else { return };

        let control = crate::db::test_support::TempDir::new();
        let marker = control.0.join("hot-restart");
        std::fs::write(&marker, "").unwrap();
        let (predecessor_link, predecessor_prog) =
            run_handoff_helper("helper_kernel_xdp_plugin_tc_egress_handoff", "VEER_XDP_TC_EGRESS_HANDOFF_HELPER", &dir.0, &object, &veth, tcx, &control.0, &marker, false);

        // The predecessor is gone; its egress program still runs.
        let key = kernel_xdp_plugin_tc_position_key(veth.index(), KERNEL_XDP_PLUGIN_TC_EGRESS_FIRST, tcx, true);
        let got = tc_position_program_id(&key, predecessor_link);
        assert_eq!(got, predecessor_prog, "{name}: egress program after predecessor exit = {got}, want {predecessor_prog}");

        std::fs::remove_file(&marker).unwrap();
        let plugin = tc_egress_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
        let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
        let _close = Defer(|| {
            let _ = runtime.close();
        });
        let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
        let egress = egress_positions(&runtime);
        let all = runtime.state.lock().tc_fallbacks.clone();
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty()) && egress.len() == 1, "{name}: successor state = {state:?} positions = {all:?}");
        if tcx {
            assert_eq!(egress[0].link_id(), predecessor_link, "{name}: successor egress link, want the predecessor's link taken over");
        }
        let got = tc_position_program_id(&key, egress[0].link_id());
        assert!(got != predecessor_prog && got != 0, "{name}: egress program after takeover = {got}, want the successor's");
        assert!(!kernel_xdp_plugin_tc_fallback_pin_path(&key).exists(), "{name}: egress pin still present after takeover");
        assert_egress_first(&egress[0]);
        assert!(frame(&veth.target, &veth.peer, 2), "{name}: send a frame out of the target");
        wait_fb_counter(&runtime, 2, 1);
    }
}

/// Go `TestKernelXDPPluginTCEgressHandoffHelper`.
#[test]
#[ignore = "helper process of root_kernel_xdp_plugin_tc_egress_hot_restart_hands_off_in_place"]
fn helper_kernel_xdp_plugin_tc_egress_handoff() {
    handoff_helper("VEER_XDP_TC_EGRESS_HANDOFF_HELPER", tc_egress_test_plugin, true);
}

/// Stands in for the core's NPTv6 program.
const NPTV6_TEST_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
struct __sk_buff;
SEC("tc/nptv6") int nptv6_egress(struct __sk_buff *skb) { return -1; }
char __license[] SEC("license") = "GPL";
"#;

/// The programs of a hook as the kernel runs them, by link ID (tcx) or
/// handle (cls_bpf, whose filters it lists by priority).
fn egress_order(ifindex: i64, tcx: bool) -> Vec<u32> {
    if tcx {
        return bpflink::query_programs(ifindex as i32, AttachType::TCX_EGRESS).unwrap().programs.iter().filter_map(|prog| prog.link_id()).collect();
    }
    let mut filters: Vec<(u16, u32)> =
        tcnl::filter_list(ifindex as i32, HANDLE_MIN_EGRESS).unwrap().iter().filter(|filter| filter.bpf.is_some()).map(|filter| (filter.priority, filter.handle)).collect();
    filters.sort();
    filters.into_iter().map(|(_, handle)| handle).collect()
}

// An egress program that an earlier release attached first, ahead of the
// NPTv6 program, moves behind it in the hot restart to this one.
#[test]
#[ignore = "root: needs clang, VEER_TEST_BPFFS and the wrapper's private network namespace"]
fn root_kernel_xdp_plugin_tc_egress_hot_restart_moves_behind_nptv6() {
    use crate::kernel_nptv6_linux::{KERNEL_NPTV6_FILTER_HANDLE, KERNEL_NPTV6_FILTER_PRIO};
    for tcx in tcx_modes() {
        let name = mode_name(tcx);
        let Some((bpf_root, _remove_bpf_root)) = bpf_state_root(&format!("tc-egress-move-{name}")) else { return };
        let state_root = crate::db::test_support::TempDir::new();
        let _env = EnvGuard::set(&[(VEER_BPF_STATE_DIR_ENV, &bpf_root), (VEER_RUNTIME_STATE_DIR_ENV, &*state_root.0.to_string_lossy())]);
        let _clear = Defer(|| clear_kernel_hot_restart_state(crate::kernel_plugin_xdp_linux::KERNEL_XDP_PLUGIN_RUNTIME_ENGINE));
        let dir = crate::db::test_support::TempDir::new();
        let Some(object) = compile_bpf(&dir.0, "xdp_egress", TC_EGRESS_TEST_SOURCE, false) else { return };
        let Some(nptv6_object) = compile_bpf(&dir.0, "nptv6", NPTV6_TEST_SOURCE, false) else { return };
        let Some(veth) = Veth::new("vtm", 9000) else { return };

        let control = crate::db::test_support::TempDir::new();
        let marker = control.0.join("hot-restart");
        std::fs::write(&marker, "").unwrap();
        let (predecessor_link, predecessor_prog) =
            run_handoff_helper("helper_kernel_xdp_plugin_tc_egress_handoff", "VEER_XDP_TC_EGRESS_HANDOFF_HELPER", &dir.0, &object, &veth, tcx, &control.0, &marker, true);
        let old_key = kernel_xdp_plugin_tc_position_key(veth.index(), 0, tcx, true);
        assert_eq!(tc_position_program_id(&old_key, predecessor_link), predecessor_prog, "{name}: the predecessor's egress program");

        let coll = veer_ebpf::Collection::new(&veer_ebpf::CollectionSpec::from_file(&nptv6_object).unwrap()).unwrap();
        let prog = coll.program("nptv6_egress").unwrap();
        let mut nptv6_link = None;
        let nptv6 = if tcx {
            let options = bpflink::TcxOptions { interface: veth.index() as i32, program: prog, attach: AttachType::TCX_EGRESS, anchor: None, expected_revision: 0 };
            nptv6_link.insert(bpflink::attach_tcx(&options).unwrap()).id().unwrap()
        } else {
            let filter = BpfFilter {
                link_index: veth.index() as i32,
                parent: HANDLE_MIN_EGRESS,
                priority: KERNEL_NPTV6_FILTER_PRIO,
                handle: tcnl::make_handle(0, KERNEL_NPTV6_FILTER_HANDLE),
                protocol: ETH_P_ALL,
                fd: prog.fd(),
                name: "nptv6_egress".into(),
                direct_action: true,
                ..Default::default()
            };
            tcnl::filter_replace(&filter).unwrap();
            filter.handle
        };
        let old = if tcx { predecessor_link } else { old_key.handle };
        assert_eq!(egress_order(veth.index(), tcx), [old, nptv6], "{name}: before the takeover");

        std::fs::remove_file(&marker).unwrap();
        let plugin = tc_egress_test_plugin(&dir.0.to_string_lossy(), &object, &veth.target);
        let runtime = new_kernel_xdp_plugin_pipeline_runtime(Some(fallback_config(tcx)));
        let _close = Defer(|| {
            let _ = runtime.close();
        });
        let state = runtime.reconcile(&test_catalog(&plugin)).state_for(plugin.id());
        let egress = egress_positions(&runtime);
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty()) && egress.len() == 1, "{name}: successor state = {state:?} egress = {egress:?}");
        let new = if tcx { egress[0].link_id() } else { egress[0].key.handle };
        assert_eq!(egress_order(veth.index(), tcx), [nptv6, new], "{name}: after the takeover");
        assert!(!kernel_xdp_plugin_tc_fallback_pin_path(&old_key).exists(), "{name}: the old pin is still there");
        assert!(frame(&veth.target, &veth.peer, 2), "{name}: send a frame out of the target");
        wait_fb_counter(&runtime, 2, 1);
    }
}
