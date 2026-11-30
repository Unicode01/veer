//! kernel_plugin_xdp_linux_test.go and kernel_plugin_xdp_handoff_linux_test.go
//! (the cases without root), TestXDPPluginAttachOrderPrefersDriverMode of
//! kernel_runtime_xdp_linux_test.go, and the `root_*` cases (`#[ignore]`d;
//! run on the test box inside the wrapper) that need kernel maps.

use std::collections::BTreeMap;

use veer_ebpf::spec::{MapSection, MapSpec};
use veer_ebpf::{MapType, PinType};

use super::*;
use crate::db::test_support::TempDir;
use crate::kernel_plugin_pipeline_linux::tests::{loaded_plugin, manifest, object};
use crate::model::PluginHook;
use crate::plugin_runtime::{PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_STABILITY_LAB};

// TestNormalizeKernelXDPPluginStage.
#[test]
fn normalize_kernel_xdp_plugin_stage_follows_go() {
    for (stage, priority, want_err) in [
        ("pre_forward", 100, false),
        ("forward", PLUGIN_PIPELINE_CORE_PRIORITY - 1, false),
        ("forward", PLUGIN_PIPELINE_CORE_PRIORITY, true),
        ("post_lookup", 10, true),
        ("reply", 10, true),
    ] {
        match normalize_kernel_xdp_plugin_stage(stage, priority) {
            Ok(got) => {
                assert!(!want_err, "{stage} {priority}");
                assert_eq!(got, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD);
            }
            Err(err) => assert!(want_err, "{stage} {priority}: {err:#}"),
        }
    }
    assert_eq!(
        format!("{:#}", normalize_kernel_xdp_plugin_stage("forward", 1000).unwrap_err()),
        "stage=forward priority=1000 is not before Veer Core priority 1000"
    );
    assert_eq!(format!("{:#}", normalize_kernel_xdp_plugin_stage("reply", 1).unwrap_err()), "xdp plugins support stage=pre_forward or pre-core stage=forward only");
}

// TestEmbeddedKernelXDPPluginDispatcherSpec.
#[test]
fn embedded_kernel_xdp_plugin_dispatcher_spec_validates() {
    if EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT.is_empty() {
        eprintln!("skipped: plugin-xdp-dispatcher-bpf.o was not embedded");
        return;
    }
    let spec = CollectionSpec::from_bytes(EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT).expect("parse the embedded dispatcher");
    validate_kernel_xdp_plugin_dispatcher_spec(Some(&spec)).expect("validate the embedded dispatcher");
    let mut broken = spec.clone();
    broken.maps.get_mut(KERNEL_XDP_PLUGIN_CONFIG_MAP_NAME).unwrap().value_size = 8;
    assert_eq!(
        format!("{:#}", validate_kernel_xdp_plugin_dispatcher_spec(Some(&broken)).unwrap_err()),
        "xdp plugin dispatcher map \"xdp_plugin_config\" is incompatible: type=Array key=4 value=8 entries=3"
    );
    let mut missing = spec;
    missing.maps.remove(KERNEL_XDP_PLUGIN_METRICS_MAP_NAME);
    assert_eq!(format!("{:#}", validate_kernel_xdp_plugin_dispatcher_spec(Some(&missing)).unwrap_err()), "xdp plugin dispatcher map \"xdp_plugin_metrics\" is missing");
    assert_eq!(format!("{:#}", validate_kernel_xdp_plugin_dispatcher_spec(None).unwrap_err()), "xdp plugin dispatcher collection spec is nil");
}

fn base_desired() -> Vec<KernelXDPPluginDesiredPlugin> {
    let mut plugin = LoadedPlugin::default();
    plugin.set_manifest(crate::model::PluginManifest { id: "firewall".into(), ..Default::default() });
    vec![KernelXDPPluginDesiredPlugin {
        plugin,
        hooks: vec![KernelXDPPluginHookPlan {
            plugin_id: "firewall".into(),
            hook_id: "ingress".into(),
            object_id: "filter".into(),
            stage: "pre_forward".into(),
            mode: "drop".into(),
            priority: 10,
            interfaces: vec!["eth0".to_string()].into(),
            interface_indexes: vec![2u32].into(),
            ..Default::default()
        }],
        warnings: Vec::new(),
    }]
}

// TestKernelXDPPluginCanPreserveDesiredRequiresSameHookTopology.
#[test]
fn kernel_xdp_plugin_can_preserve_desired_requires_same_hook_topology() {
    let base = base_desired();
    let mut unchanged = base.clone();
    unchanged[0].hooks[0].object_sha256 = "a".repeat(64);
    assert!(kernel_xdp_plugin_can_preserve_desired(&base, &unchanged));
    assert!(!kernel_xdp_plugin_can_preserve_desired(&base, &[]));
    let mut changed_scope = base.clone();
    changed_scope[0].hooks[0].interfaces = vec!["eth1".to_string()].into();
    changed_scope[0].hooks[0].interface_indexes = vec![3u32].into();
    assert!(!kernel_xdp_plugin_can_preserve_desired(&base, &changed_scope));
    let mut changed_mode = base.clone();
    changed_mode[0].hooks[0].mode = "observe".into();
    assert!(!kernel_xdp_plugin_can_preserve_desired(&base, &changed_mode));
}

// TestKernelSupportsXDPPluginReplace.
#[test]
fn kernel_supports_xdp_plugin_replace_follows_go() {
    for (release, want) in [
        ("5.6.19", false),
        ("5.7.0", true),
        ("5.15.0-91-gen", true),
        ("6.8.12-4-pve", true),
        ("7.0.14-8-pve", true),
        ("4.19.0", false),
        ("", false),
        ("garbage", false),
    ] {
        assert_eq!(kernel_supports_xdp_plugin_replace(release), want, "{release:?}");
    }
}

// TestXDPPluginAttachOrderPrefersDriverMode (kernel_runtime_xdp_linux_test.go).
#[test]
fn xdp_plugin_attach_order_prefers_driver_mode() {
    assert_eq!(xdp_plugin_attach_order(true), vec![XDP_FLAGS_DRV_MODE, XDP_FLAGS_SKB_MODE]);
    assert_eq!(xdp_plugin_attach_order(false), vec![XDP_FLAGS_DRV_MODE]);
    assert_eq!(xdp_plugin_attachment_mode_label(XDP_FLAGS_DRV_MODE), "driver");
    assert_eq!(xdp_plugin_attachment_mode_label(XDP_FLAGS_SKB_MODE), "generic");
    assert_eq!(xdp_plugin_attachment_mode_label(0), "");
}

/// Go `kernelXDPPluginTestPlugin`.
pub(crate) fn xdp_test_plugin(root: &str, object_path: &str, interface: &str) -> LoadedPlugin {
    let data = std::fs::read(object_path).expect("read object");
    let mut chain = object(
        "chain",
        &std::path::Path::new(object_path).file_name().unwrap().to_string_lossy(),
        &crate::plugin_object::sha256_hex(&data),
        vec![
            crate::model::PluginObjectProgram { id: "xdp_first".into(), section: "xdp/first".into(), r#type: KERNEL_ENGINE_XDP.into(), ..Default::default() },
            crate::model::PluginObjectProgram { id: "xdp_second".into(), section: "xdp/second".into(), r#type: KERNEL_ENGINE_XDP.into(), ..Default::default() },
        ],
    );
    chain.state_maps = vec![PluginObjectStateMap { name: "counters".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }].into();
    let hook = |id: &str, priority: i64, program: &str| PluginHook {
        id: id.into(),
        engine: KERNEL_ENGINE_XDP.into(),
        attach: "ingress".into(),
        stage: "pre_forward".into(),
        priority,
        program: program.into(),
        mode: "observe".into(),
        interfaces: vec![interface.to_string()].into(),
        ..Default::default()
    };
    let mut plugin = loaded_plugin(
        crate::model::PluginManifest {
            name: "XDP Chain Test".into(),
            version: "1.0.0".into(),
            stability: PLUGIN_STABILITY_LAB.into(),
            ..manifest("xdp_chain_test")
        },
        vec![chain],
        vec![hook("first", 10, "chain:xdp_first"), hook("second", 20, "chain:xdp_second")],
        root,
    );
    plugin.plugin_manifest__name = "XDP Chain Test".into();
    plugin
}

// TestBuildKernelXDPPluginDesiredSkipsMissingInterfaces.
#[test]
fn build_kernel_xdp_plugin_desired_skips_missing_interfaces() {
    let root = TempDir::new();
    let object_path = root.join("xdp_chain.o");
    std::fs::write(&object_path, "placeholder object").unwrap();
    if plugin_control_net_link_by_name("lo").is_err() {
        eprintln!("skipped: loopback interface unavailable");
        return;
    }
    const MISSING: &str = "veermiss0";
    if plugin_control_net_link_by_name(MISSING).is_ok() {
        eprintln!("skipped: interface {MISSING} unexpectedly exists");
        return;
    }
    let mut plugin = xdp_test_plugin(&root.0.to_string_lossy(), &object_path, "lo");
    plugin.hooks[0].interfaces = vec!["lo".to_string(), MISSING.to_string()].into();
    plugin.hooks[1].interfaces = vec![MISSING.to_string()].into();
    let (item, state) = build_kernel_xdp_plugin_desired_plugin(&plugin);
    assert_eq!(state.error, "");
    assert_eq!(item.hooks.iter().map(|hook| hook.hook_id.as_str()).collect::<Vec<_>>(), ["first"]);
    assert_eq!(item.hooks[0].interfaces.as_slice(), ["lo"]);
    let warnings = item.warnings.join("; ");
    assert!(warnings.contains(&format!("hook first interface \"{MISSING}\"")) && warnings.contains(&format!("hook second interface \"{MISSING}\"")), "{warnings}");
    plugin.hooks[0].interfaces = vec![MISSING.to_string()].into();
    let (item, state) = build_kernel_xdp_plugin_desired_plugin(&plugin);
    assert!(item.hooks.is_empty() && !state.error.is_empty(), "{state:?}");
}

// The plan rules of buildKernelXDPPluginDesiredPlugin, with interfaces
// resolved by a stand-in lookup.
#[test]
fn build_kernel_xdp_plugin_desired_rejects_what_the_dispatcher_cannot_run() {
    let root = TempDir::new();
    let object_path = root.join("xdp_chain.o");
    std::fs::write(&object_path, "placeholder object").unwrap();
    let lookup = |name: &str| -> Result<(i64, String)> {
        match name {
            "eth0" => Ok((5, "eth0".into())),
            "eth0alias" => Ok((5, "eth0".into())),
            _ => Err(anyhow!("link not found: {name}")),
        }
    };
    let base = xdp_test_plugin(&root.0.to_string_lossy(), &object_path, "eth0");
    let run = |plugin: &LoadedPlugin| build_kernel_xdp_plugin_desired_plugin_with(plugin, &lookup);
    let (item, state) = run(&base);
    assert!(state.error.is_empty() && item.hooks.len() == 2);
    assert_eq!(item.hooks[0].interface_indexes.as_slice(), [5]);
    let mut dup = base.clone();
    dup.hooks[0].interfaces = vec!["eth0".to_string(), "eth0alias".to_string()].into();
    assert_eq!(run(&dup).0.hooks[0].interfaces.as_slice(), ["eth0"]);
    let cases: Vec<(Box<dyn Fn(&mut LoadedPlugin)>, &str)> = vec![
        (Box::new(|p| p.hooks[0].attach = "egress".into()), "hook first: xdp plugins support ingress attach only"),
        (Box::new(|p| p.hooks[0].context = vec!["tc_plugin_ctx_v4".to_string()].into()), "hook first: tc context is unavailable before the xdp dispatcher"),
        (Box::new(|p| p.hooks[0].interfaces = GoSlice::nil()), "hook first: interfaces is required for xdp plugins"),
        (Box::new(|p| p.hooks[0].program = "chain".into()), "program must use object:program for xdp pipeline hooks"),
        (Box::new(|p| p.hooks[0].program = "other:xdp_first".into()), "hook first references missing object \"other\""),
        (Box::new(|p| p.hooks[0].program = "chain:nope".into()), "hook first references missing program \"nope\" in object \"chain\""),
        (Box::new(|p| p.hooks[0].stage = "post_lookup".into()), "hook first: xdp plugins support stage=pre_forward or pre-core stage=forward only"),
    ];
    for (edit, want) in cases {
        let mut plugin = base.clone();
        edit(&mut plugin);
        let (item, state) = run(&plugin);
        assert!(item.hooks.is_empty() || !state.error.is_empty());
        assert_eq!(state.error, want);
    }
    let catalog = PluginCatalog { plugins: vec![crate::plugin_runtime::builtin_veer_plugin(), base.clone()].into(), ..Default::default() };
    let (desired, states) = build_kernel_xdp_plugin_desired_with(&catalog, &lookup);
    assert!(states.is_empty() && desired.len() == 1);
    assert_eq!(desired[0].hooks.iter().map(|hook| (hook.hook_id.as_str(), hook.order)).collect::<Vec<_>>(), [("first", 0), ("second", 1)]);
}

// The fingerprint is stable for the same plans and moves with them.
#[test]
fn kernel_xdp_plugin_fingerprint_follows_the_plans() {
    let base = base_desired();
    let first = kernel_xdp_plugin_fingerprint(&base, &BTreeMap::new());
    assert_eq!(first, kernel_xdp_plugin_fingerprint(&base.clone(), &BTreeMap::new()));
    let mut moved = base.clone();
    moved[0].hooks[0].interface_indexes = vec![3u32].into();
    assert_ne!(first, kernel_xdp_plugin_fingerprint(&moved, &BTreeMap::new()));
    let states = BTreeMap::from([("x".to_string(), PluginRuntimeState { error: "boom".into(), ..Default::default() })]);
    assert_ne!(first, kernel_xdp_plugin_fingerprint(&base, &states));
}

#[test]
fn kernel_xdp_plugin_metric_index_maps_both_banks() {
    assert_eq!(kernel_xdp_plugin_metric_index(0), Some(0));
    assert_eq!(kernel_xdp_plugin_metric_index(31), Some(31));
    assert_eq!(kernel_xdp_plugin_metric_index(32), Some(0));
    assert_eq!(kernel_xdp_plugin_metric_index(63), Some(31));
    assert_eq!(kernel_xdp_plugin_metric_index(64), None);
    assert_eq!(kernel_xdp_plugin_metric_index(-1), None);
    assert_eq!((kernel_xdp_plugin_bank_base(0), kernel_xdp_plugin_bank_base(1), kernel_xdp_plugin_bank_base(2)), (0, 32, 0));
}

fn test_array_map(name: &str, value_size: u32, max_entries: u32) -> Map {
    Map::new(&MapSpec {
        name: name.into(),
        map_type: MapType::ARRAY,
        key_size: 4,
        value_size,
        max_entries,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::BtfMaps,
    })
    .expect("create map")
}

// TestSyncKernelPluginConfigsWriteBankBeforeHeader.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_sync_kernel_plugin_configs_write_bank_before_header() {
    let xdp_config = test_array_map(KERNEL_XDP_PLUGIN_CONFIG_MAP_NAME, 16, KERNEL_XDP_PLUGIN_CONFIG_ENTRIES);
    let want = KernelXDPPluginConfig { count: 3, active_bank: 1, global_mask: 0, generation: 9 };
    sync_kernel_xdp_plugin_config(Some(&xdp_config), want).unwrap();
    for (key, expected) in [(0u32, want), (1, KernelXDPPluginConfig::default()), (2, want)] {
        assert_eq!(xdp_config.lookup::<u32, KernelXDPPluginConfig>(&key).unwrap(), expected, "xdp key {key}");
    }
    use crate::kernel_plugin_pipeline_linux::{sync_kernel_plugin_config_v4, KernelTCPluginConfigV4, KERNEL_TC_PLUGIN_CONFIG_ENTRIES};
    let tc_config = test_array_map("tc_plugin_config_v4", std::mem::size_of::<KernelTCPluginConfigV4>() as u32, KERNEL_TC_PLUGIN_CONFIG_ENTRIES);
    let tc_want = KernelTCPluginConfigV4 { pre_forward_count: 2, active_bank: 0, pre_forward_global_mask: 1, forward_core_enable: 1, ..Default::default() };
    sync_kernel_plugin_config_v4(Some(&tc_config), tc_want).unwrap();
    for (key, expected) in [(0u32, tc_want), (1, tc_want), (2, KernelTCPluginConfigV4::default())] {
        assert_eq!(tc_config.lookup::<u32, KernelTCPluginConfigV4>(&key).unwrap(), expected, "tc key {key}");
    }
}

// TestPinKernelHotRestartTailCallsKeepsChainAfterLastFD: only the pin keeps
// a user reference to the prog array once the predecessor's fds are gone,
// and the kernel must not clear its slots.
#[test]
#[ignore = "needs root and VEER_TEST_BPFFS"]
fn root_pin_kernel_hot_restart_tail_calls_keeps_chain_after_last_fd() {
    use veer_ebpf::asm::Instruction;
    use veer_ebpf::hotrestart;
    use veer_ebpf::{AttachType, Program, ProgramSpec, ProgramType};

    use crate::kernel_runtime::KERNEL_ENGINE_TC;
    use crate::kernel_runtime_hotrestart_linux::tests::{HotRestartTestEnv, ENV_LOCK};
    use crate::kernel_runtime_hotrestart_linux::{clear_kernel_hot_restart_state, kernel_hot_restart_engine_dir};
    use crate::kernel_runtime_linux::KERNEL_TC_PROGRAM_CHAIN_MAP_NAME;

    let _lock = ENV_LOCK.lock();
    let Ok(bpffs) = std::env::var("VEER_TEST_BPFFS") else { return };
    let bpf_root = format!("{bpffs}/veer-tail-pin-{}", std::process::id());
    std::fs::create_dir_all(&bpf_root).unwrap();
    let state = TempDir::new();
    let _env = HotRestartTestEnv::new(&bpf_root, &state.0.to_string_lossy());
    clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
    let _ = veer_ebpf::features::remove_memlock();

    let mut chain = Map::new(&MapSpec {
        name: KERNEL_TC_PROGRAM_CHAIN_MAP_NAME.into(),
        map_type: MapType::PROGRAM_ARRAY,
        key_size: 4,
        value_size: 4,
        max_entries: 4,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: MapSection::BtfMaps,
    })
    .expect("create the prog array");
    let prog = Program::new(&ProgramSpec::new(
        "veer_tail_pin",
        ProgramType::SCHED_CLS,
        AttachType::NONE,
        vec![Instruction::mov64_imm(0, 0), Instruction::exit()],
        "GPL",
    ))
    .expect("load the program");
    chain.put_fd(2, prog.fd()).unwrap();
    hotrestart::pin_tail_calls(KERNEL_ENGINE_TC, KERNEL_TC_PROGRAM_CHAIN_MAP_NAME, &mut chain).unwrap();
    // Drop every fd the "predecessor" held; the kernel clears an
    // unreferenced prog array from a work item, so give it time to run.
    drop(prog);
    drop(chain);
    std::thread::sleep(std::time::Duration::from_millis(100));

    let path = kernel_hot_restart_engine_dir(KERNEL_ENGINE_TC).join("tail-calls").join(KERNEL_TC_PROGRAM_CHAIN_MAP_NAME);
    let pinned = Map::load_pinned(&path.to_string_lossy()).expect("load pinned tail-call map");
    let program_id: u32 = pinned.lookup(&2u32).expect("pinned tail-call slot 2");
    assert_ne!(program_id, 0, "pinned tail-call slot 2, want the program to stay installed");
    drop(pinned);

    clear_kernel_hot_restart_state(KERNEL_ENGINE_TC);
    assert!(!path.exists(), "tail-call pin still present after clearing hot restart state");
    let _ = std::fs::remove_dir_all(&bpf_root);
}

pub(crate) mod root;
