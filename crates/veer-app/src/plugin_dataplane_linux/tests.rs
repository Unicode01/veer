//! plugin_dataplane_linux_test.go and plugin_dataplane_reconcile_linux_test.go:
//! the direct TC plans and IDs, the stability gate, and (`root_*`,
//! `#[ignore]`d; run on the test box inside the wrapper, with clang) an
//! observe hook attached to `lo` and removed again. Go's attach test
//! registers the plugin through a control script; here the catalog is built
//! directly (the registration path is the control runtime's, tested there).

use super::*;
use crate::db::test_support::TempDir;
use crate::model::{PluginHook, PluginManifest, PluginObjectProgram};
use crate::plugin_ebpf_maps::PluginEBPFMapController;
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_runtime::{PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_RUNTIME_MODE_REGISTERED, PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB};

fn plugin(id: &str, stability: &str, objects: Vec<PluginObject>, hooks: Vec<PluginHook>) -> LoadedPlugin {
    let mut plugin = LoadedPlugin { objects: objects.into(), hooks: hooks.into(), status: PLUGIN_STATUS_ACTIVE.into(), ..Default::default() };
    plugin.set_manifest(PluginManifest { id: id.into(), name: id.into(), version: "0.1.0".into(), kind: "pipeline".into(), stability: stability.into(), ..Default::default() });
    plugin
}

fn observer_object(path: &str, sha: &str) -> PluginObject {
    PluginObject {
        id: "observer".into(),
        path: path.into(),
        resolved_sha256: sha.into(),
        status: PLUGIN_OBJECT_STATUS_VERIFIED.into(),
        programs: vec![PluginObjectProgram { id: "tc_ingress".into(), section: "tc/ingress".into(), r#type: KERNEL_ENGINE_TC.into(), ..Default::default() }].into(),
        ..Default::default()
    }
}

fn observe_hook(id: &str, engine: &str, attach: &str, interfaces: &[&str]) -> PluginHook {
    PluginHook {
        id: id.into(),
        engine: engine.into(),
        attach: attach.into(),
        stage: "pre_forward".into(),
        priority: 10,
        program: "observer:tc_ingress".into(),
        mode: "observe".into(),
        interfaces: interfaces.iter().map(|name| name.to_string()).collect::<Vec<_>>().into(),
        ..Default::default()
    }
}

fn runtime(cfg: Config) -> LinuxPluginDataplaneRuntime {
    LinuxPluginDataplaneRuntime {
        operation_mu: RwLock::new(()),
        cfg: Some(Arc::new(cfg)),
        state: Mutex::new(DirectTcState::default()),
        netfilter: None,
        combined: Mutex::new(PluginRuntimeSnapshot::default()),
    }
}

// TestAssignPluginTCFilterIDsAssignsStableSlots.
#[test]
fn assign_plugin_tc_filter_ids_assigns_stable_slots() {
    let mut items = vec![
        PluginDataplaneDesiredPlugin { attachments: vec![PluginTCAttachPlan::default(), PluginTCAttachPlan::default()], ..Default::default() },
        PluginDataplaneDesiredPlugin { attachments: vec![PluginTCAttachPlan::default()], ..Default::default() },
    ];
    assign_plugin_tc_filter_ids(&mut items).unwrap();
    assert_eq!(items[0].attachments[0].priority, PLUGIN_TC_FILTER_PRIORITY_BASE);
    assert_eq!(items[0].attachments[1].handle_minor, PLUGIN_TC_FILTER_HANDLE_BASE + 1);
    assert_eq!(items[1].attachments[0].priority, PLUGIN_TC_FILTER_PRIORITY_BASE + 2);
}

// TestAssignPluginTCFilterIDsRejectsGlobalOverflow.
#[test]
fn assign_plugin_tc_filter_ids_rejects_global_overflow() {
    let mut items = vec![
        PluginDataplaneDesiredPlugin { attachments: vec![PluginTCAttachPlan::default(); PLUGIN_TC_FILTER_MAX_COUNT], ..Default::default() },
        PluginDataplaneDesiredPlugin { attachments: vec![PluginTCAttachPlan::default()], ..Default::default() },
    ];
    let err = assign_plugin_tc_filter_ids(&mut items).unwrap_err();
    assert!(format!("{err:#}").contains("too many plugin tc attachments"), "err = {err:#}");
}

// TestPluginDataplaneStabilityGateAllowsLabByDefault and ...BlocksDeprecated.
#[test]
fn plugin_dataplane_stability_gate_allows_lab_and_blocks_deprecated() {
    assert_eq!(plugin_dataplane_stability_allowed(&plugin("lab_plugin", PLUGIN_STABILITY_LAB, vec![], vec![])), (true, String::new()));
    let (ok, reason) = plugin_dataplane_stability_allowed(&plugin("old_plugin", PLUGIN_STABILITY_DEPRECATED, vec![], vec![]));
    assert!(!ok && reason.contains("deprecated"), "reason = {reason}");
}

// TestBuildDesiredPluginsReportsMissingInterfaceForAllowedLabPlugin.
#[test]
fn build_desired_plugins_reports_missing_interface_for_allowed_lab_plugin() {
    let plugin = plugin(
        "lab_plugin",
        PLUGIN_STABILITY_LAB,
        vec![observer_object("observer.o", "")],
        vec![PluginHook { stage: "forward".into(), ..observe_hook("observe-ingress", KERNEL_ENGINE_TC, "ingress", &["definitely-missing0"]) }],
    );
    let rt = runtime(plugins_enabled_test_config(Config::default()));
    let (desired, states) = rt.build_desired_plugins(&PluginCatalog { plugins: vec![plugin].into(), ..Default::default() });
    assert!(desired.is_empty());
    let state = &states["lab_plugin"];
    assert!(state.mode == PLUGIN_RUNTIME_MODE_ERROR && state.error.contains("resolve plugin hook interface"), "state = {state:?}");
}

// TestBuildDesiredPluginDataplaneSkipsAttachNone.
#[test]
fn build_desired_plugin_dataplane_skips_attach_none() {
    let plugin = plugin("no_attach", "", vec![observer_object("observer.o", "")], vec![observe_hook("observe-none", KERNEL_ENGINE_TC, "none", &["lo"])]);
    let (item, state) = build_desired_plugin_dataplane(&plugin);
    assert!(item.attachments.is_empty());
    assert!(state.mode == PLUGIN_RUNTIME_MODE_REGISTERED && state.reason.contains("attach=none"), "state = {state:?}");
}

// TestBuildDesiredPluginDataplaneDelegatesXDPHooksToOrderedKernelPipeline.
#[test]
fn build_desired_plugin_dataplane_delegates_xdp_hooks_to_ordered_kernel_pipeline() {
    let plugin = plugin("xdp_probe", "", vec![observer_object("observer.o", "")], vec![observe_hook("xdp-pre", crate::kernel_runtime::KERNEL_ENGINE_XDP, "ingress", &["lo"])]);
    let (item, state) = build_desired_plugin_dataplane(&plugin);
    assert!(item.attachments.is_empty() && state.error.is_empty(), "item = {item:?} state = {state:?}");
    assert!(state.reason.contains("xdp hooks require the ordered kernel pipeline"), "state reason = {}", state.reason);
}

// The direct TC plan's fingerprint changes with what the filters carry.
#[test]
fn plugin_dataplane_fingerprint_follows_plans_and_states() {
    let item = PluginDataplaneDesiredPlugin {
        plugin: plugin("p", "", vec![], vec![]),
        attachments: vec![PluginTCAttachPlan { plugin_id: "p".into(), hook_id: "h".into(), priority: 40000, ..Default::default() }],
        warnings: Vec::new(),
    };
    let base = plugin_dataplane_fingerprint(std::slice::from_ref(&item), &BTreeMap::new());
    let mut moved = item.clone();
    moved.attachments[0].priority = 40001;
    assert_ne!(base, plugin_dataplane_fingerprint(&[moved], &BTreeMap::new()));
    let states = BTreeMap::from([("q".to_string(), plugin_runtime_error_state("x"))]);
    assert_ne!(base, plugin_dataplane_fingerprint(std::slice::from_ref(&item), &states));
    assert_eq!(base.len(), 64);
}

// The names Go gives the filters.
#[test]
fn plugin_tc_filter_names_follow_go() {
    let plan = PluginTCAttachPlan { plugin_id: "my.plugin".into(), hook_id: "a:b/c".into(), ..Default::default() };
    assert_eq!(plugin_tc_filter_name(&plan), "veerplug_my_plugin_a_b_c");
    let long = PluginTCAttachPlan { plugin_id: "p".repeat(40), hook_id: "h".repeat(40), ..Default::default() };
    assert_eq!(plugin_tc_filter_name(&long).len(), 63);
    assert_eq!(plugin_hook_attach_directions("both"), ["ingress", "egress"]);
    assert_eq!(plugin_hook_attach_directions(""), ["ingress"]);
}

const OBSERVER_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
struct __sk_buff;
SEC("tc/ingress") int tc_ingress(struct __sk_buff *skb) { return -1; }
char __license[] SEC("license") = "GPL";
"#;

fn tc_filter_present(name: &str, plugin_id: &str) -> bool {
    let index = veer_sys::netlink::link_by_name(name).expect("link").attrs().index;
    tcnl::filter_list(index, tcnl::HANDLE_MIN_INGRESS)
        .unwrap_or_default()
        .iter()
        .filter_map(|filter| filter.bpf.as_ref())
        .any(|bpf| bpf.name.starts_with(&format!("veerplug_{plugin_id}_")))
}

// TestPluginDataplaneRuntimeAttachesTCObservePlugin.
#[test]
#[ignore = "needs root, clang and a private network namespace"]
fn root_plugin_dataplane_runtime_attaches_tc_observe_plugin() {
    let dir = TempDir::new();
    let plugin_dir = dir.0.join("packet_observer");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let Some(object_path) = crate::kernel_plugin_xdp_tc_fallback_linux::tests::root::compile_bpf(&plugin_dir, "observer", OBSERVER_SOURCE, false) else { return };
    let sum = crate::plugin_object::sha256_hex(&std::fs::read(&object_path).unwrap());
    let mut observer = plugin("packet_observer", "", vec![observer_object("observer.o", &sum)], vec![observe_hook("observe-ingress", KERNEL_ENGINE_TC, "ingress", &["lo"])]);
    observer.root_dir = plugin_dir.to_string_lossy().into_owned();
    let cfg = plugins_enabled_test_config(Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_dataplane_setting: Some(Box::new(true)),
        ..Default::default()
    });
    let rt = new_plugin_dataplane_runtime(Some(Arc::new(cfg)));
    let catalog = PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), observer].into(), ..Default::default() };
    let snapshot = rt.reconcile(&catalog);
    let state = snapshot.state_for("packet_observer").expect("packet_observer state");
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attachable && state.attached && state.attachment_count == 1, "state = {state:?}");
    assert!(state.attachments.len() == 1 && state.attachments[0].interface == "lo" && state.attachments[0].attach == "ingress", "attachments = {:?}", state.attachments);
    assert!(tc_filter_present("lo", "packet_observer"), "plugin tc filter missing on lo");
    assert!(rt.as_health().unwrap().plugin_dataplane_healthy());
    // A second reconcile with the same plan keeps the filter as it is.
    let again = rt.reconcile(&catalog).state_for("packet_observer").unwrap();
    assert_eq!(again.attachments[0].filter_handle, state.attachments[0].filter_handle);
    rt.close().expect("close");
    assert!(!tc_filter_present("lo", "packet_observer"), "plugin tc filter remains after close");
}

// A filter that cannot be removed keeps its generation retired; the rest
// go, except the slots the next generation holds (Go's
// TestPluginDirectTCCleanupRetainsFailures is
// plugin_dataplane_reconcile_linux::tests::root_plugin_direct_tc_cleanup_retains_failures).
#[test]
fn plugin_direct_tc_retirement_keeps_what_could_not_be_removed() {
    let filter = |priority: u16| Arc::new(BpfFilter { link_index: 7, parent: tcnl::HANDLE_MIN_INGRESS, priority, handle: priority as u32, ..Default::default() });
    let plan = |priority: u16| PluginTCAttachPlan { plugin_id: "p".into(), priority, ..Default::default() };
    let previous = BTreeMap::from([(
        "p".to_string(),
        LoadedPluginDataplane { objects: Vec::new(), filters: vec![filter(1), filter(2), filter(3)], plans: vec![plan(1), plan(2), plan(3)] },
    )]);
    let next = BTreeMap::from([("p".to_string(), LoadedPluginDataplane { filters: vec![filter(3)], ..Default::default() })]);
    let mut removed = Vec::new();
    let (remaining, result) = crate::plugin_dataplane_reconcile_linux::retire_plugin_tc_generation_with_remove(&previous, Some(&next), &mut |f| {
        removed.push(f.priority);
        if f.priority == 2 {
            Err(anyhow!("busy"))
        } else {
            Ok(())
        }
    });
    assert_eq!(removed, [1, 2], "the slot the next generation holds stays");
    assert_eq!(format!("{:#}", result.unwrap_err()), "p: busy");
    let left = &remaining["p"];
    assert_eq!(left.filters.iter().map(|f| f.priority).collect::<Vec<_>>(), [2]);
    assert_eq!(left.plans.iter().map(|p| p.priority).collect::<Vec<_>>(), [2]);
}

// Stable handles: a hook keeps its handle, new ones skip reserved slots.
#[test]
fn assign_stable_plugin_tc_handles_keeps_known_and_skips_reserved() {
    let known = PluginTCAttachPlan { plugin_id: "p".into(), hook_id: "a".into(), interface: "lo".into(), attach: "ingress".into(), handle_minor: 40005, ..Default::default() };
    let reserved = PluginTCAttachPlan { plugin_id: "q".into(), hook_id: "b".into(), handle_minor: 40000, ..Default::default() };
    let previous = BTreeMap::from([
        ("p".to_string(), LoadedPluginDataplane { plans: vec![known.clone()], ..Default::default() }),
        ("retired/q".to_string(), LoadedPluginDataplane { plans: vec![reserved], ..Default::default() }),
    ]);
    let mut items = vec![PluginDataplaneDesiredPlugin {
        attachments: vec![PluginTCAttachPlan { handle_minor: 0, ..known }, PluginTCAttachPlan { plugin_id: "p".into(), hook_id: "c".into(), ..Default::default() }],
        ..Default::default()
    }];
    crate::plugin_dataplane_reconcile_linux::assign_stable_plugin_tc_handles(&mut items, &previous).unwrap();
    assert_eq!(items[0].attachments.iter().map(|plan| plan.handle_minor).collect::<Vec<_>>(), [40005, 40001]);
}

// ---- the netfilter hooks through the plugin dataplane runtime
// (kernel_plugin_netfilter_linux_test.go's integration cases) ----

const NETFILTER_SOURCE: &str = r#"
#define SEC(name) __attribute__((section(name), used))
typedef unsigned int __u32;
typedef unsigned long long __u64;
struct net_device {
  int ifindex;
} __attribute__((preserve_access_index));
struct nf_hook_state {
  const struct net_device *in;
  const struct net_device *out;
} __attribute__((preserve_access_index));
struct bpf_nf_ctx {
  const struct nf_hook_state *state;
  void *skb;
};
struct bpf_map_def { __u32 type, key_size, value_size, max_entries, map_flags; };
struct bpf_map_def SEC("maps") scope_ifindex = {2, sizeof(__u32), sizeof(__u32), 1, 0};
struct bpf_map_def SEC("maps") visit_count = {2, sizeof(__u32), sizeof(__u64), 1, 0};
static void *(*bpf_map_lookup_elem)(void *, const void *) = (void *)1;
SEC("netfilter/observe") int nf_observe(struct bpf_nf_ctx *ctx) { return 1; }
SEC("netfilter/drop") int nf_drop(struct bpf_nf_ctx *ctx) { return 0; }
SEC("netfilter/count") int nf_count(struct bpf_nf_ctx *ctx) {
  __u32 key = 0;
  __u64 *count = bpf_map_lookup_elem(&visit_count, &key);
  if (count)
    __sync_fetch_and_add(count, 1);
  return 1;
}
SEC("netfilter/scoped_drop") int nf_scoped_drop(struct bpf_nf_ctx *ctx) {
  __u32 key = 0;
  __u32 *scope = bpf_map_lookup_elem(&scope_ifindex, &key);
  if (!scope || *scope == 0 || !ctx || !ctx->state || !ctx->state->out)
    return 1;
  return (__u32)ctx->state->out->ifindex == *scope ? 0 : 1;
}
char __license[] SEC("license") = "GPL";
"#;

fn run(args: &[&str]) {
    let output = std::process::Command::new(args[0]).args(&args[1..]).output().expect("run command");
    assert!(output.status.success(), "{}: {}", args.join(" "), String::from_utf8_lossy(&output.stderr));
}

/// Go `runKernelNetfilterTestPing`.
fn ping(namespace: &str, family: &str, destination: &str) -> bool {
    std::process::Command::new("ip")
        .args(["netns", "exec", namespace, "ping", family, "-c", "1", "-W", "1", destination])
        .output()
        .is_ok_and(|output| output.status.success())
}

/// A named namespace with lo up, deleted on drop.
struct TestNamespace(String);

impl TestNamespace {
    fn add(name: &str) -> TestNamespace {
        let _ = std::process::Command::new("ip").args(["netns", "delete", name]).output();
        run(&["ip", "netns", "add", name]);
        run(&["ip", "-n", name, "link", "set", "lo", "up"]);
        TestNamespace(name.to_string())
    }
}

impl Drop for TestNamespace {
    fn drop(&mut self) {
        let _ = std::process::Command::new("ip").args(["netns", "delete", &self.0]).output();
    }
}

/// Go `kernelNetfilterPluginTestPlugin`.
fn netfilter_plugin(root: &std::path::Path, object_path: &str, namespace: &str) -> LoadedPlugin {
    let sum = crate::plugin_object::sha256_hex(&std::fs::read(object_path).unwrap());
    let mut hook = PluginHook {
        id: "loopback-filter".into(),
        engine: crate::plugin_runtime::PLUGIN_ENGINE_NETFILTER.into(),
        family: "inet".into(),
        netfilter_hook: "output".into(),
        phase: "filter".into(),
        namespace: namespace.into(),
        program: "chain:nf_observe".into(),
        mode: "observe".into(),
        ..Default::default()
    };
    crate::plugin_manifest::normalize_plugin_hook(&mut hook).expect("normalize netfilter test hook");
    let program = |id: &str, section: &str| PluginObjectProgram {
        id: id.into(),
        section: section.into(),
        r#type: crate::plugin_runtime::PLUGIN_ENGINE_NETFILTER.into(),
        ..Default::default()
    };
    let state_map = |name: &str| crate::model::PluginObjectStateMap {
        name: name.into(),
        policy: crate::plugin_runtime::PLUGIN_OBJECT_MAP_PRESERVE.into(),
        schema_version: 1,
        ..Default::default()
    };
    let object = PluginObject {
        id: "chain".into(),
        path: std::path::Path::new(object_path).file_name().unwrap().to_string_lossy().into_owned(),
        resolved_sha256: sum,
        status: PLUGIN_OBJECT_STATUS_VERIFIED.into(),
        programs: vec![
            program("nf_observe", "netfilter/observe"),
            program("nf_drop", "netfilter/drop"),
            program("nf_count", "netfilter/count"),
            program("nf_scoped_drop", "netfilter/scoped_drop"),
        ]
        .into(),
        state_maps: vec![state_map("scope_ifindex"), state_map("visit_count")].into(),
        ..Default::default()
    };
    let mut plugin = plugin("netfilter_chain_test", PLUGIN_STABILITY_LAB, vec![object], vec![hook]);
    plugin.root_dir = root.to_string_lossy().into_owned();
    plugin
}

fn with_hook(base: &LoadedPlugin, edit: impl FnOnce(&mut PluginHook)) -> LoadedPlugin {
    let mut plugin = base.clone();
    let mut hooks = plugin.hooks.to_vec();
    edit(&mut hooks[0]);
    plugin.hooks = hooks.into();
    plugin
}

/// Go `cloneKernelNetfilterTestPlugin`.
fn clone_netfilter_plugin(base: &LoadedPlugin, plugin_id: &str, hook_id: &str, program: &str, mode: &str) -> LoadedPlugin {
    let mut plugin = with_hook(base, |hook| {
        hook.id = hook_id.into();
        hook.program = program.into();
        hook.mode = mode.into();
    });
    let mut manifest = plugin.manifest();
    manifest.id = plugin_id.into();
    manifest.name = plugin_id.into();
    plugin.set_manifest(manifest);
    plugin
}

fn netfilter_runtime() -> LinuxPluginDataplaneRuntime {
    let cfg = Arc::new(plugins_enabled_test_config(Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_dataplane_setting: Some(Box::new(true)),
        ..Default::default()
    }));
    LinuxPluginDataplaneRuntime {
        operation_mu: RwLock::new(()),
        netfilter: Some(new_kernel_netfilter_plugin_pipeline_runtime(Some(cfg.clone()))),
        cfg: Some(cfg),
        state: Mutex::new(DirectTcState::default()),
        combined: Mutex::new(PluginRuntimeSnapshot::default()),
    }
}

fn with_builtin(plugins: Vec<LoadedPlugin>) -> PluginCatalog {
    let mut all = vec![crate::plugin_runtime::builtin_veer_plugin()];
    all.extend(plugins);
    PluginCatalog { plugins: all.into(), ..Default::default() }
}

fn compile_netfilter_object(dir: &std::path::Path) -> Option<String> {
    crate::kernel_plugin_xdp_tc_fallback_linux::tests::root::compile_bpf(dir, "netfilter_chain", NETFILTER_SOURCE, true)
}

/// Go `kernelNetfilterTestInterfaceIndex`.
fn namespace_ifindex(namespace: &str, name: &str) -> u32 {
    let output = std::process::Command::new("ip").args(["-n", namespace, "-o", "link", "show", name]).output().unwrap();
    String::from_utf8_lossy(&output.stdout).split(':').next().unwrap().trim().parse().unwrap()
}

// TestKernelNetfilterPluginPipelineIntegration.
#[test]
#[ignore = "needs root, clang, ping and a private network namespace"]
fn root_kernel_netfilter_plugin_pipeline_integration() {
    let ns = TestNamespace::add(&format!("veer-nf-{}", std::process::id()));
    // Go: an nftables output chain in the namespace beside the BPF hooks,
    // when nft is installed.
    if std::process::Command::new("nft").arg("--version").output().is_ok_and(|output| output.status.success()) {
        run(&["ip", "netns", "exec", &ns.0, "nft", "add", "table", "inet", "veer_nf_test"]);
        run(&["ip", "netns", "exec", &ns.0, "nft", "add", "chain", "inet", "veer_nf_test", "output", "{ type filter hook output priority 0; policy accept; }"]);
    }
    let root = TempDir::new();
    let Some(object) = compile_netfilter_object(&root.0) else { return };
    let plugin = netfilter_plugin(&root.0, &object, &ns.0);
    let rt = netfilter_runtime();
    let reconcile = |current: &LoadedPlugin, want: i64| {
        let state = rt.reconcile(&with_builtin(vec![current.clone()])).state_for(current.id()).unwrap();
        assert!(state.error.is_empty() && state.attached && state.attachment_count == want, "state = {state:?}");
        state
    };
    let state = reconcile(&plugin, 2);
    assert!(state.attachments.iter().all(|a| a.engine == "netfilter" && a.namespace == ns.0 && a.netfilter_hook == "output" && a.phase == "filter"));
    assert!(ping(&ns.0, "-4", "127.0.0.1") && ping(&ns.0, "-6", "::1"), "observe hook dropped traffic");

    let drop_plugin = with_hook(&plugin, |hook| {
        hook.program = "chain:nf_drop".into();
        hook.mode = "drop".into();
    });
    reconcile(&drop_plugin, 2);
    assert!(!ping(&ns.0, "-4", "127.0.0.1") && !ping(&ns.0, "-6", "::1"), "drop hook passed traffic");

    let mut broken = drop_plugin.clone();
    let mut objects = broken.objects.to_vec();
    objects[0].resolved_sha256 = "0".repeat(64);
    broken.objects = objects.into();
    let failed = rt.reconcile(&with_builtin(vec![broken])).state_for(drop_plugin.id()).unwrap();
    assert!(failed.attached && !failed.error.is_empty() && failed.reason.contains("previous links preserved"), "failed state = {failed:?}");
    assert!(!ping(&ns.0, "-4", "127.0.0.1"), "previous drop link was not preserved");
    let restored = reconcile(&drop_plugin, 2);
    assert!(restored.reason.is_empty(), "the refused update left its reason behind: {restored:?}");

    reconcile(&plugin, 2);
    assert!(ping(&ns.0, "-4", "127.0.0.1") && ping(&ns.0, "-6", "::1"));

    let scoped = with_hook(&plugin, |hook| {
        hook.program = "chain:nf_scoped_drop".into();
        hook.mode = "drop".into();
    });
    reconcile(&scoped, 2);
    let lo = namespace_ifindex(&ns.0, "lo");
    rt.put_plugin_map_value(scoped.id(), "chain", "scope_ifindex", &0u32.to_le_bytes(), &lo.to_le_bytes()).unwrap();
    assert!(!ping(&ns.0, "-4", "127.0.0.1") && !ping(&ns.0, "-6", "::1"), "scoped drop passed lo traffic");
    rt.put_plugin_map_value(scoped.id(), "chain", "scope_ifindex", &0u32.to_le_bytes(), &0u32.to_le_bytes()).unwrap();
    assert!(ping(&ns.0, "-4", "127.0.0.1") && ping(&ns.0, "-6", "::1"), "unscoped drop dropped traffic");

    rt.reconcile(&with_builtin(Vec::new()));
    {
        let st = rt.netfilter.as_ref().unwrap().state.lock();
        assert!(st.attachments.is_empty() && st.loaded.is_empty(), "netfilter runtime kept attachments after removal");
    }
    assert!(ping(&ns.0, "-4", "127.0.0.1") && ping(&ns.0, "-6", "::1"));
    rt.close().unwrap();
}

// TestKernelNetfilterPluginPriorityIntegration.
#[test]
#[ignore = "needs root, clang, ping and a private network namespace"]
fn root_kernel_netfilter_plugin_priority_integration() {
    let ns = TestNamespace::add(&format!("veer-nf-order-{}", std::process::id()));
    let root = TempDir::new();
    let Some(object) = compile_netfilter_object(&root.0) else { return };
    let base = with_hook(&netfilter_plugin(&root.0, &object, &ns.0), |hook| hook.family = "ipv4".into());
    let counter = clone_netfilter_plugin(&base, "nf_counter", "count", "chain:nf_count", "observe");
    let dropper = clone_netfilter_plugin(&base, "nf_dropper", "drop", "chain:nf_drop", "drop");
    let rt = netfilter_runtime();
    let assert_order = |name: &str, counter_priority: i64, drop_priority: i64, before: &[&str], want_counter: bool| {
        let current_counter = with_hook(&counter, |hook| {
            hook.priority = counter_priority;
            hook.before = before.iter().map(|value| value.to_string()).collect::<Vec<_>>().into();
            hook.after = Default::default();
        });
        let current_dropper = with_hook(&dropper, |hook| hook.priority = drop_priority);
        let snapshot = rt.reconcile(&with_builtin(vec![current_counter.clone(), current_dropper.clone()]));
        for id in [current_counter.id(), current_dropper.id()] {
            let state = snapshot.state_for(id).unwrap();
            assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "{name}: {id} state = {state:?}");
        }
        rt.put_plugin_map_value(current_counter.id(), "chain", "visit_count", &0u32.to_le_bytes(), &0u64.to_le_bytes()).unwrap();
        assert!(!ping(&ns.0, "-4", "127.0.0.1"), "{name}: the drop hook passed traffic");
        let value = rt.get_plugin_map_value(current_counter.id(), "chain", "visit_count", &0u32.to_le_bytes()).unwrap();
        assert_eq!(value != 0u64.to_le_bytes(), want_counter, "{name}: counter visited");
    };
    assert_order("priority-drop-first", 20, 10, &[], false);
    assert_order("priority-counter-first", 10, 20, &[], true);
    assert_order("explicit-before-overrides-priority", 100, 0, &["nf_dropper/drop"], true);
    rt.close().unwrap();
}

// TestKernelNetfilterPluginNamespaceRecreateIntegration (Go also checks
// that the old attachment's shared link pointer was cleared; here the old
// link went with its attachment).
#[test]
#[ignore = "needs root, clang, ping and a private network namespace"]
fn root_kernel_netfilter_plugin_namespace_recreate_integration() {
    let name = format!("veer-nf-recreate-{}", std::process::id());
    let ns = TestNamespace::add(&name);
    let root = TempDir::new();
    let Some(object) = compile_netfilter_object(&root.0) else { return };
    let plugin = with_hook(&netfilter_plugin(&root.0, &object, &ns.0), |hook| hook.family = "ipv4".into());
    let rt = netfilter_runtime();
    let catalog = with_builtin(vec![plugin.clone()]);
    let state = rt.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attachment_count == 1, "initial state = {state:?}");
    assert!(rt.plugin_dataplane_healthy(), "initial plugin dataplane is unhealthy");
    let old_identity = rt.netfilter.as_ref().unwrap().state.lock().attachments[0].namespace_identity.clone();

    run(&["ip", "netns", "delete", &name]);
    run(&["ip", "netns", "add", &name]);
    run(&["ip", "-n", &name, "link", "set", "lo", "up"]);
    assert!(!rt.plugin_dataplane_healthy(), "namespace identity drift was not detected");

    let state = rt.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "recreated namespace state = {state:?}");
    let new_identity = rt.netfilter.as_ref().unwrap().state.lock().attachments[0].namespace_identity.clone();
    assert!(!crate::plugin_control_netns::plugin_control_namespace_identity_equal(&old_identity, &new_identity), "namespace identity was not refreshed");
    assert!(ping(&name, "-4", "127.0.0.1"), "traffic failed after namespace recreation");
    assert!(rt.plugin_dataplane_healthy(), "plugin dataplane remained unhealthy after recovery");
    rt.close().unwrap();
}

// TestKernelNetfilterPluginInitialMissingNamespaceRecoversIntegration.
#[test]
#[ignore = "needs root, clang, ping and a private network namespace"]
fn root_kernel_netfilter_plugin_initial_missing_namespace_recovers_integration() {
    let name = format!("veer-nf-late-{}", std::process::id());
    let _ = std::process::Command::new("ip").args(["netns", "delete", &name]).output();
    let root = TempDir::new();
    let Some(object) = compile_netfilter_object(&root.0) else { return };
    let plugin = with_hook(&netfilter_plugin(&root.0, &object, &name), |hook| hook.family = "ipv4".into());
    let rt = netfilter_runtime();
    let catalog = with_builtin(vec![plugin.clone()]);
    let state = rt.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(!state.error.is_empty() && !state.attached, "state without the namespace = {state:?}");
    assert!(!rt.plugin_dataplane_healthy(), "missing namespace reported healthy");

    let _ns = TestNamespace::add(&name);
    let state = rt.reconcile(&catalog).state_for(plugin.id()).unwrap();
    assert!(state.error.is_empty() && state.attached && state.attachment_count == 1, "late namespace state = {state:?}");
    assert!(rt.plugin_dataplane_healthy(), "plugin dataplane is unhealthy after the namespace appeared");
    rt.close().unwrap();
}

/// Go `runKernelNetfilterIPerf`: one 2 s iperf3 run (1 s omitted) over lo
/// in the namespace: received bits per second, client and server CPU.
fn netfilter_iperf(namespace: &str) -> (f64, f64, f64) {
    struct Server(Option<std::process::Child>);
    impl Drop for Server {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut server = Server(Some(
        std::process::Command::new("ip")
            .args(["netns", "exec", namespace, "iperf3", "-s", "-1", "-B", "127.0.0.1"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap_or_else(|err| panic!("start iperf3 server: {err}")),
    ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let client = std::process::Command::new("ip")
        .args(["netns", "exec", namespace, "iperf3", "-c", "127.0.0.1", "-t", "2", "-O", "1", "-J"])
        .output()
        .unwrap_or_else(|err| panic!("run iperf3 client: {err}"));
    let stdout = String::from_utf8_lossy(&client.stdout);
    assert!(client.status.success(), "run iperf3 client: {}: {}{}", client.status, stdout.trim(), String::from_utf8_lossy(&client.stderr).trim());
    let output = server.0.take().unwrap().wait_with_output().unwrap();
    assert!(output.status.success(), "iperf3 server: {}: {}", output.status, String::from_utf8_lossy(&output.stdout).trim());
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("decode iperf3 JSON: {err}: {}", stdout.trim()));
    let error = report["error"].as_str().unwrap_or_default();
    let bits = report["end"]["sum_received"]["bits_per_second"].as_f64().unwrap_or_default();
    assert!(error.is_empty() && bits > 0.0, "invalid iperf3 report: error={error:?} throughput={bits}");
    let cpu = &report["end"]["cpu_utilization_percent"];
    (bits, cpu["host_total"].as_f64().unwrap_or_default(), cpu["remote_total"].as_f64().unwrap_or_default())
}

// TestKernelNetfilterPluginPerformance (the release gate's performance
// profile sets VEER_RUN_NETFILTER_PLUGIN_PERF=1 and
// VEER_NETFILTER_PLUGIN_MIN_RATIO, default 0.8): iperf3 over lo in a
// namespace without hooks, with 1, 4 and 8 observe hooks on its IPv4
// output, and without again; each hook count's throughput (the mean of two
// runs, Go's median of two) against the mean of the two baselines.
#[test]
#[ignore = "needs root, clang, iperf3 and a private network namespace; VEER_RUN_NETFILTER_PLUGIN_PERF=1"]
fn root_kernel_netfilter_plugin_performance() {
    if std::env::var("VEER_RUN_NETFILTER_PLUGIN_PERF").as_deref() != Ok("1") {
        eprintln!("skipped: set VEER_RUN_NETFILTER_PLUGIN_PERF=1 to run the privileged Netfilter plugin performance test");
        return;
    }
    if !std::process::Command::new("iperf3").arg("--version").output().is_ok_and(|output| output.status.success()) {
        eprintln!("skipped: iperf3 is unavailable");
        return;
    }
    let minimum_ratio = match std::env::var("VEER_NETFILTER_PLUGIN_MIN_RATIO").unwrap_or_default().trim() {
        "" => 0.8,
        value => match value.parse::<f64>() {
            Ok(ratio) if ratio > 0.0 && ratio <= 1.0 => ratio,
            _ => panic!("VEER_NETFILTER_PLUGIN_MIN_RATIO must be greater than 0 and no greater than 1, got {value:?}"),
        },
    };
    let ns = TestNamespace::add(&format!("veer-nf-perf-{}", std::process::id()));
    let root = TempDir::new();
    let Some(object) = compile_netfilter_object(&root.0) else { return };
    let base = with_hook(&netfilter_plugin(&root.0, &object, &ns.0), |hook| hook.family = "ipv4".into());
    let rt = netfilter_runtime();
    let apply_hooks = |count: usize| {
        let plugins: Vec<LoadedPlugin> = (0..count)
            .map(|index| {
                let plugin = clone_netfilter_plugin(&base, &format!("nf_perf_{index:02}"), "observe", "chain:nf_observe", "observe");
                with_hook(&plugin, |hook| hook.priority = index as i64)
            })
            .collect();
        let snapshot = rt.reconcile(&with_builtin(plugins.clone()));
        for plugin in &plugins {
            let state = snapshot.state_for(plugin.id());
            assert!(
                state.as_ref().is_some_and(|state| state.error.is_empty() && state.attached && state.attachment_count == 1),
                "{count}-hook state for {} = {state:?}",
                plugin.id()
            );
        }
    };
    let measure = |label: &str| -> f64 {
        let samples = [netfilter_iperf(&ns.0), netfilter_iperf(&ns.0)];
        let mean = |pick: fn(&(f64, f64, f64)) -> f64| samples.iter().map(pick).sum::<f64>() / samples.len() as f64;
        let (bits, client, server) = (mean(|s| s.0), mean(|s| s.1), mean(|s| s.2));
        eprintln!("{label}: {:.2} Gbps, client CPU {client:.2}%, server CPU {server:.2}%", bits / 1e9);
        bits
    };

    apply_hooks(0);
    let baseline_before = measure("baseline-before");
    let mut results = Vec::new();
    for hooks in [1, 4, 8] {
        apply_hooks(hooks);
        results.push((hooks, measure(&format!("{hooks}-hooks"))));
    }
    apply_hooks(0);
    let baseline_after = measure("baseline-after");
    rt.close().unwrap();
    let baseline = (baseline_before + baseline_after) / 2.0;
    assert!(baseline > 0.0, "invalid Netfilter baseline {:.2} Gbps", baseline / 1e9);
    for (hooks, bits) in results {
        let ratio = bits / baseline;
        eprintln!("{hooks}-hook paired baseline ratio: {ratio:.4} (minimum {minimum_ratio:.4})");
        assert!(
            ratio >= minimum_ratio,
            "{hooks}-hook throughput {:.2} Gbps is {:.2}% of {:.2} Gbps baseline, below {:.2}%",
            bits / 1e9,
            ratio * 100.0,
            baseline / 1e9,
            minimum_ratio * 100.0
        );
    }
}
