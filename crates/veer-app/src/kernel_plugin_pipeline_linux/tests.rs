//! kernel_runtime_plugin_pipeline_linux_test.go: the plan, admission,
//! ordering, fingerprint, mask and slot cases, the ordered runtime's
//! engine choice with TC plugin hooks, and (`root_*`, `#[ignore]`d; run on
//! the test box inside the wrapper) the cases that need kernel maps or
//! programs. The privileged end-to-end Go cases that build plugins from
//! control scripts and C sources and forward traffic through a topology
//! are in tests/root.rs (group 4d).

use std::collections::BTreeMap;
use std::sync::Arc;

use veer_ebpf::asm::Instruction;
use veer_ebpf::{AttachType, Collection, Map, MapSpec, MapType, PinType, Program, ProgramSpec, ProgramType};
use veer_gocompat::json::GoSlice;

use super::*;
use crate::db::test_support::TempDir;
use crate::gosync::Mutex;
use crate::kernel_runtime::{KernelRuleApplyResult, KernelRuleApplyResults, KernelRuleRuntime, KernelRuleRuntimeWithPluginCatalog, KernelRuleStatsSnapshot, KernelRuleSupportRuntime};
use crate::kernel_runtime_chain_linux::{OrderedKernelRuleRuntime, OrderedKernelRuntimeEntry};
use crate::kernel_runtime_linux::{
    new_tc_kernel_rule_runtime, TC_PLUGIN_HOOK_SLOTS, TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_CONTINUE, TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_APPLY,
    TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_LOOKUP, TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_REPLY, TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_PRE_REPLY,
    TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_REPLY_POST_APPLY, TC_PROGRAM_CHAIN_INDEX_V4_REPLY_CORE, TC_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT,
};
use crate::model::{PluginHook, PluginObjectProgram, PluginManifest, Rule};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_runtime::{builtin_veer_plugin, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_STABLE};

pub(crate) fn manifest(id: &str) -> PluginManifest {
    PluginManifest { id: id.to_string(), name: id.to_string(), version: "0.1.0".to_string(), kind: "pipeline".to_string(), ..Default::default() }
}

pub(crate) fn program(id: &str, section: &str, kind: &str) -> PluginObjectProgram {
    PluginObjectProgram { id: id.to_string(), section: section.to_string(), r#type: kind.to_string(), ..Default::default() }
}

pub(crate) fn object(id: &str, path: &str, sha: &str, programs: Vec<PluginObjectProgram>) -> PluginObject {
    PluginObject {
        id: id.to_string(),
        path: path.to_string(),
        status: PLUGIN_OBJECT_STATUS_VERIFIED.to_string(),
        resolved_sha256: sha.to_string(),
        programs: programs.into(),
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn hook(id: &str, engine: &str, attach: &str, stage: &str, priority: i64, program: &str, mode: &str, interfaces: &[&str]) -> PluginHook {
    PluginHook {
        id: id.to_string(),
        engine: engine.to_string(),
        attach: attach.to_string(),
        stage: stage.to_string(),
        priority,
        program: program.to_string(),
        mode: mode.to_string(),
        interfaces: if interfaces.is_empty() { GoSlice::nil() } else { interfaces.iter().map(|name| name.to_string()).collect() },
        ..Default::default()
    }
}

pub(crate) fn loaded_plugin(manifest: PluginManifest, objects: Vec<PluginObject>, hooks: Vec<PluginHook>, root: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin { objects: objects.into(), hooks: hooks.into(), status: PLUGIN_STATUS_ACTIVE.to_string(), root_dir: root.to_string(), ..Default::default() };
    plugin.set_manifest(manifest);
    plugin
}

pub(crate) fn catalog(plugins: Vec<LoadedPlugin>) -> PluginCatalog {
    let mut all = vec![builtin_veer_plugin()];
    all.extend(plugins);
    PluginCatalog { plugins: all.into(), ..Default::default() }
}

fn fake_object(dir: &TempDir, name: &str, data: &str) {
    std::fs::write(dir.join(name), data).expect("write object");
}

pub(crate) fn enabled_config() -> Config {
    plugins_enabled_test_config(Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() })
}

fn lo_index() -> i64 {
    veer_sys::netlink::link_by_name("lo").expect("lo").attrs().index as i64
}

const TC: &str = KERNEL_ENGINE_TC;

// TestNewTCKernelRuleRuntimeEnablesPluginPipelineFromConfig.
#[test]
fn new_tc_kernel_rule_runtime_enables_plugin_pipeline_from_config() {
    let with = |plugins: bool, dataplane: bool| {
        let cfg = plugins_enabled_test_config(Config {
            plugins_enabled_setting: Some(Box::new(plugins)),
            plugins_dataplane_setting: Some(Box::new(dataplane)),
            ..Default::default()
        });
        new_tc_kernel_rule_runtime(Some(&cfg)).conf.plugin_pipeline_enabled
    };
    assert!(with(true, true));
    assert!(!with(false, true));
    assert!(!with(true, false));
}

// TestTCPluginPipelineABIV2SlotLayoutHasNoOverlap.
#[test]
fn tc_plugin_pipeline_abi_v2_slot_layout_has_no_overlap() {
    let mut owners: BTreeMap<u32, &str> = BTreeMap::new();
    let mut claim = |name: &'static str, base: u32, count: u32| {
        for slot in base..base + count {
            assert!(slot < TC_PROGRAM_CHAIN_V4_MAX_ENTRIES, "{name} claims slot {slot} outside [0,{TC_PROGRAM_CHAIN_V4_MAX_ENTRIES})");
            assert!(owners.insert(slot, name).is_none(), "slot {slot} is shared by two owners ({name})");
        }
    };
    claim("core-forward", TC_PROGRAM_CHAIN_INDEX_V4_TRANSPARENT, 10);
    claim("reserved-v2-forward-hooks", 10, 16);
    claim("reply-control", TC_PROGRAM_CHAIN_INDEX_V4_REPLY_CORE, 3);
    claim("reserved-v2-reply-hooks", 29, 48);
    claim("apply-control", TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_APPLY, 2);
    claim("reserved-v2-apply-hooks", 79, 32);
    assert_eq!(owners.len() as u32, TC_PROGRAM_CHAIN_V4_MAX_ENTRIES);
    for slot in [
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_CONTINUE,
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_LOOKUP,
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_PRE_REPLY,
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_REPLY,
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_POST_APPLY,
        TC_PROGRAM_CHAIN_INDEX_V4_PLUGIN_REPLY_POST_APPLY,
    ] {
        assert!(owners.get(&slot).is_some_and(|owner| !owner.starts_with("reserved")), "slot {slot} is not a control slot");
    }
    let mut hooks: BTreeMap<u32, String> = BTreeMap::new();
    for bank in 0..2u32 {
        for stage in STAGES {
            let base = kernel_plugin_pipeline_bank_stage_base(bank, stage).unwrap();
            for slot in base..base + TC_PLUGIN_HOOK_STAGE_CAPACITY {
                assert!(slot < TC_PLUGIN_HOOK_SLOTS, "bank {bank} {stage} slot {slot}");
                assert!(hooks.insert(slot, format!("bank {bank} {stage}")).is_none(), "hook slot {slot} shared");
            }
        }
    }
    assert_eq!(hooks.len() as u32, TC_PLUGIN_HOOK_SLOTS);
    assert!(PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT <= 14 && PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT <= PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT && TC_PLUGIN_HOOK_STAGE_CAPACITY <= 32);
    assert!(kernel_plugin_pipeline_bank_stage_base(0, "forward").is_err());
}

// TestKernelPluginMetricKeyMapsEveryPipelineStage.
#[test]
fn kernel_plugin_metric_key_maps_every_pipeline_stage() {
    let cases = [
        (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, TC_PLUGIN_HOOK_SLOT_PRE_FORWARD, TC_PLUGIN_METRIC_PRE_FORWARD_BASE),
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, TC_PLUGIN_HOOK_SLOT_POST_LOOKUP, TC_PLUGIN_METRIC_POST_LOOKUP_BASE),
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, TC_PLUGIN_HOOK_SLOT_POST_APPLY, TC_PLUGIN_METRIC_POST_APPLY_BASE),
        (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, TC_PLUGIN_HOOK_SLOT_PRE_REPLY, TC_PLUGIN_METRIC_PRE_REPLY_BASE),
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY, TC_PLUGIN_HOOK_SLOT_POST_REPLY, TC_PLUGIN_METRIC_POST_REPLY_BASE),
        (KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY, TC_PLUGIN_HOOK_SLOT_REPLY_APPLY, TC_PLUGIN_METRIC_REPLY_APPLY_BASE),
    ];
    for (stage, chain_base, metric_key) in cases {
        for index in 0..TC_PLUGIN_METRIC_STAGE_WIDTH {
            let state = PluginAttachmentState { stage: stage.into(), chain_slot: (chain_base + index) as i64, ..Default::default() };
            assert_eq!(kernel_plugin_metric_key(&state), Some(metric_key + index), "{stage} {index}");
        }
    }
    assert_eq!(kernel_plugin_metric_key(&PluginAttachmentState { stage: "unknown".into(), chain_slot: 1, ..Default::default() }), None);
    let past = PluginAttachmentState {
        stage: KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.into(),
        chain_slot: (TC_PLUGIN_HOOK_SLOT_PRE_FORWARD + TC_PLUGIN_METRIC_STAGE_WIDTH) as i64,
        ..Default::default()
    };
    assert_eq!(kernel_plugin_metric_key(&past), None);
}

// TestPluginPacketMetricsClassifiesTerminalPackets.
#[test]
fn plugin_packet_metrics_classifies_terminal_packets() {
    let got = plugin_packet_metrics(20, 2048, 12, 3, true);
    assert_eq!((got.packets, got.bytes, got.continued_packets, got.tail_call_misses, got.terminal_packets, got.dropped_packets), (20, 2048, 12, 3, 5, 5));
    let got = plugin_packet_metrics(2, 128, 4, 1, false);
    assert_eq!((got.terminal_packets, got.dropped_packets), (0, 0));
}

fn observer_plugin(dir: &TempDir, id: &str, programs: Vec<PluginObjectProgram>, hooks: Vec<PluginHook>) -> LoadedPlugin {
    fake_object(dir, "observer.o", "fake");
    loaded_plugin(manifest(id), vec![object("observer", "observer.o", "abc", programs)], hooks, &dir.0.to_string_lossy())
}

// TestBuildKernelPluginPipelineDesiredAllowsInterfaceFreePreForward.
#[test]
fn build_kernel_plugin_pipeline_desired_allows_interface_free_pre_forward() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "packet_observer",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC)],
        vec![hook("observe-ingress", TC, "ingress", "pre_forward", 10, "observer:tc_pre_forward", "observe", &[])],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty(), "{states:?}");
    assert_eq!(desired.len(), 1);
    assert_eq!(desired[0].hooks.len(), 1);
    let hook = &desired[0].hooks[0];
    assert_eq!((hook.plugin_id.as_str(), hook.program_ref.as_str()), ("packet_observer", "tc_pre_forward"));
    assert!(!hook.object_path.is_empty());
}

// TestKernelPluginPipelineExplicitInterfacesContributeAttachmentTargets.
#[test]
fn kernel_plugin_pipeline_explicit_interfaces_contribute_attachment_targets() {
    let lo = lo_index();
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "interface_observer",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC), program("tc_pre_reply", "tc/veer/pre_reply", TC)],
        vec![
            hook("forward-lo", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_pre_forward", "observe", &["lo"]),
            hook("reply-lo", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_REPLY, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_pre_reply", "observe", &["lo"]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    let (mut desired, states, forward, reply) = kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(desired, states);
    assert!(states.is_empty(), "{states:?}");
    assert_eq!(desired.len(), 1);
    assert_eq!(desired[0].hooks.len(), 2);
    assert!(forward.contains_key(&lo) && reply.contains_key(&lo), "{forward:?} {reply:?}");
    assert!(kernel_plugin_pipeline_has_attachment_targets(&forward, &reply));
    desired[0].hooks[0].interface_indexes = vec![999];
    let (desired, _, _, _) = kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(desired, states);
    assert_eq!(desired[0].hooks[0].interface_indexes, vec![lo as u32]);
}

// TestKernelPluginPipelineEgressInterfaceUsesEgressAttachment (the
// target part; the attachment plan needs a loaded program: see
// root_egress_interface_plans_the_egress_pipeline).
#[test]
fn kernel_plugin_pipeline_egress_interface_uses_egress_attachment() {
    let lo = lo_index();
    let dir = TempDir::new();
    fake_object(&dir, "egress.o", "fake");
    let plugin = loaded_plugin(
        manifest("egress_stage"),
        vec![object("egress", "egress.o", "abc", vec![program("tc_forward", "tc/veer/forward", TC)])],
        vec![hook("local-egress", TC, "egress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "egress:tc_forward", "transform", &["lo"])],
        &dir.0.to_string_lossy(),
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    let (desired, states, targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets(desired, states);
    assert!(states.is_empty() && desired.len() == 1, "{states:?}");
    assert!(targets.forward_ingress.is_empty() && targets.reply_ingress.is_empty() && targets.reply_egress.is_empty(), "{targets:?}");
    assert!(targets.forward_egress.contains_key(&lo));
}

// TestKernelAttachmentRuleSetsSameTargetsComparesInterfacesOnly.
#[test]
fn kernel_attachment_rule_sets_same_targets_compares_interfaces_only() {
    let a = KernelAttachmentRuleSets { forward_ingress: [(10, vec![1, 2])].into(), reply_ingress: [(11, vec![1])].into(), ..Default::default() };
    let b = KernelAttachmentRuleSets { forward_ingress: [(10, vec![3])].into(), reply_ingress: [(11, vec![])].into(), ..Default::default() };
    assert!(a.same_targets(&b) && b.same_targets(&a));
    let mut moved = b.clone();
    moved.reply_ingress = [(12, vec![])].into();
    assert!(!a.same_targets(&moved));
    let mut direction = b.clone();
    direction.forward_egress = [(10, vec![])].into();
    direction.forward_ingress = BTreeMap::new();
    assert!(!a.same_targets(&direction));
}

// kernel_attachment_vanished_linux_test.go: the TC rule set cases.
#[test]
fn without_gone_links_moves_targets_into_vanished() {
    let sets = KernelAttachmentRuleSets {
        forward_ingress: [(3, vec![1]), (5, vec![2])].into(),
        reply_egress: [(5, vec![2]), (7, vec![3])].into(),
        plugin_ingress_hooked: [3, 5].into(),
        ..Default::default()
    };
    let out = sets.without_gone_links(&|ifindex| ifindex == 5);
    assert_eq!(out.forward_ingress, BTreeMap::from([(3, vec![1])]));
    assert_eq!(out.reply_egress, BTreeMap::from([(7, vec![3])]));
    assert_eq!(out.plugin_ingress_hooked, [3].into());
    assert_eq!(out.vanished, [5].into());
    assert_eq!(out.vanished_summary(), "[5]");
    let mut forward = BTreeMap::new();
    let mut reply = BTreeMap::new();
    out.mark_vanished_ready(&mut forward, &mut reply);
    assert_eq!((forward, reply), (BTreeMap::from([(5, true)]), BTreeMap::from([(5, true)])));
    assert_eq!(sets.without_gone_links(&|_| false), sets);
    assert_eq!(sets.vanished_summary(), "");
    assert!(sets.has_targets() && !KernelAttachmentRuleSets::default().has_targets());
    assert_eq!(sets.rules(true, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS), &sets.reply_egress);
    assert_eq!(sets.rules(false, KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS), &sets.forward_ingress);
}

// TestKernelPluginPipelineNoRuleFilterRequiresExplicitPreCoreHook.
#[test]
fn kernel_plugin_pipeline_no_rule_filter_requires_explicit_pre_core_hook() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "interface_free",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC), program("tc_post_lookup", "tc/veer/post_lookup", TC)],
        vec![
            hook("interface-free-forward", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_pre_forward", "observe", &[]),
            hook("post-core-explicit", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 10, "observer:tc_post_lookup", "observe", &["lo"]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    let (desired, states, forward, reply) = kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(desired, states);
    assert!(states.is_empty());
    assert_eq!(desired.len(), 1);
    assert!(kernel_plugin_pipeline_has_attachment_targets(&forward, &reply));
    let filtered = kernel_plugin_pipeline_filter_no_rule_plugins(desired);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].hooks.iter().map(|hook| hook.hook_id.as_str()).collect::<Vec<_>>(), ["post-core-explicit"]);
}

// TestKernelPluginPipelineInvalidExplicitInterfaceFiltersPlugin.
#[test]
fn kernel_plugin_pipeline_invalid_explicit_interface_filters_plugin() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "bad_interface",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC)],
        vec![hook("forward-missing", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_pre_forward", "observe", &["forward_missing0"])],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    let (desired, states, forward, reply) = kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(desired, states);
    assert!(desired.is_empty());
    assert!(!kernel_plugin_pipeline_has_attachment_targets(&forward, &reply));
    let state = &states["bad_interface"];
    assert!(state.error.contains("forward_missing0"), "{state:?}");
    // Go's net.InterfaceByName error text.
    assert_eq!(state.error, "hook forward-missing interface \"forward_missing0\": route ip+net: no such network interface");
}

// TestKernelPluginPipelineMissingPostCoreInterfacePreservesHealthyHook.
#[test]
fn kernel_plugin_pipeline_missing_post_core_interface_preserves_healthy_hook() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "mixed_interface",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC), program("tc_post_lookup", "tc/veer/post_lookup", TC)],
        vec![
            hook("pre-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_pre_forward", "observe", &["lo"]),
            hook("post-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 10, "observer:tc_post_lookup", "observe", &["forward_missing0"]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    let desired = kernel_plugin_pipeline_filter_no_rule_plugins(desired);
    let (desired, states, forward, reply) = kernel_plugin_pipeline_resolve_explicit_attach_rule_sets(desired, states);
    assert_eq!(desired.len(), 1);
    assert_eq!(desired[0].hooks.iter().map(|hook| hook.hook_id.as_str()).collect::<Vec<_>>(), ["pre-core"]);
    assert!(kernel_plugin_pipeline_has_attachment_targets(&forward, &reply));
    assert!(states.is_empty() && desired[0].warnings.join("; ").contains("forward_missing0"));
}

// TestKernelPluginPipelineMissingInterfacePreservesOtherBindings.
#[test]
fn kernel_plugin_pipeline_missing_interface_preserves_other_bindings() {
    let lo = lo_index() as u32;
    for attach in ["ingress", "egress", "both"] {
        let mut plugin = LoadedPlugin::default();
        plugin.set_manifest(PluginManifest { id: "multi_wan".into(), ..Default::default() });
        let mut original = vec![KernelPluginPipelineDesiredPlugin {
            plugin,
            hooks: vec![KernelPluginPipelineHookPlan {
                plugin_id: "multi_wan".into(),
                hook_id: "adapter".into(),
                stage: KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.into(),
                attach: attach.into(),
                interfaces: vec!["forward_missing0".into(), "lo".into(), "lo".into()],
                interface_indexes: vec![999],
                ..Default::default()
            }],
            ..Default::default()
        }];
        let (desired, states, targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets(original.clone(), BTreeMap::new());
        assert!(desired.len() == 1 && desired[0].hooks.len() == 1 && states.is_empty(), "{attach}");
        let hook = &desired[0].hooks[0];
        assert_eq!(hook.interface_indexes, vec![lo], "{attach}");
        assert_eq!(original[0].hooks[0].interface_indexes, vec![999]);
        let masks = build_kernel_plugin_pipeline_interface_masks_for_plans(&[hook]).unwrap();
        assert!(masks.global_by_attach.is_empty(), "{masks:?}");
        for direction in kernel_plugin_pipeline_plan_attach_directions(attach) {
            assert_eq!(masks.by_interface[&KernelPluginPipelineInterfaceScope { if_index: lo, attach: direction }].pre_forward_mask, 1);
        }
        assert_eq!(!targets.forward_ingress.is_empty(), attach != "egress");
        assert_eq!(!targets.forward_egress.is_empty(), attach != "ingress");
        original[0].hooks[0].interfaces = vec!["lo".into()];
        let (desired, states, _) = kernel_plugin_pipeline_resolve_explicit_attach_targets(original, BTreeMap::new());
        assert!(states.is_empty() && desired[0].warnings.is_empty());
    }
}

// TestBuildKernelPluginPipelineDesiredMapsForwardPriorityAroundCore.
#[test]
fn build_kernel_plugin_pipeline_desired_maps_forward_priority_around_core() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "priority_observer",
        vec![program("tc_before_core", "tc/veer/pre_forward", TC), program("tc_after_core", "tc/veer/post_lookup", TC)],
        vec![
            hook("after-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 10, "observer:tc_after_core", "observe", &[]),
            hook("before-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_before_core", "observe", &[]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty());
    let hooks: Vec<(&str, &str)> = desired[0].hooks.iter().map(|hook| (hook.hook_id.as_str(), hook.stage.as_str())).collect();
    assert_eq!(hooks, [("before-core", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD), ("after-core", KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP)]);
}

// TestBuildKernelPluginPipelineDesiredMapsReplyPriorityAroundCore.
#[test]
fn build_kernel_plugin_pipeline_desired_maps_reply_priority_around_core() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "reply_observer",
        vec![program("tc_before_reply", "tc/veer/pre_reply", TC), program("tc_after_reply", "tc/veer/post_reply", TC)],
        vec![
            hook("after-reply-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_REPLY, PLUGIN_PIPELINE_CORE_PRIORITY + 10, "observer:tc_after_reply", "observe", &[]),
            hook("before-reply-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_REPLY, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_before_reply", "observe", &[]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty());
    let hooks = &desired[0].hooks;
    assert_eq!((hooks[0].hook_id.as_str(), hooks[0].stage.as_str()), ("before-reply-core", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY));
    assert!(hooks[0].context.is_empty());
    assert_eq!((hooks[1].hook_id.as_str(), hooks[1].stage.as_str()), ("after-reply-core", KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY));
    assert_eq!(hooks[1].context, [PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6]);
}

// TestBuildKernelPluginPipelineDesiredRejectsForwardCorePriorityCollision.
#[test]
fn build_kernel_plugin_pipeline_desired_rejects_forward_core_priority_collision() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "core_collision",
        vec![program("tc_forward", "tc/veer/pre_forward", TC)],
        vec![hook("same-as-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY, "observer:tc_forward", "observe", &[])],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(desired.is_empty());
    assert!(states["core_collision"].error.contains("collides with Veer Core priority"), "{:?}", states["core_collision"]);
}

// TestBuildKernelPluginPipelineDesiredAllowsPostLookup.
#[test]
fn build_kernel_plugin_pipeline_desired_allows_post_lookup() {
    let dir = TempDir::new();
    let plugin = observer_plugin(
        &dir,
        "rule_observer",
        vec![program("tc_post_lookup", "tc/veer/post_lookup", TC), program("tc_pre_forward", "tc/veer/pre_forward", TC)],
        vec![
            hook("after-rule", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, 5, "observer:tc_post_lookup", "observe", &[]),
            hook("before-parse", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, 10, "observer:tc_pre_forward", "observe", &[]),
        ],
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty());
    assert_eq!(desired[0].hooks[0].stage, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD);
    assert_eq!(desired[0].hooks[1].stage, KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP);
}

// TestBuildKernelPluginPipelineDesiredForRuntimeAllowsLabByDefault.
#[test]
fn build_kernel_plugin_pipeline_desired_for_runtime_allows_lab_by_default() {
    let dir = TempDir::new();
    let mut plugin = observer_plugin(
        &dir,
        "lab_observer",
        vec![program("tc_pre_forward", "tc/veer/pre_forward", TC)],
        vec![hook("before-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 100, "observer:tc_pre_forward", "observe", &[])],
    );
    plugin.plugin_manifest__stability = PLUGIN_STABILITY_LAB.into();
    let catalog = catalog(vec![plugin]);
    let cfg = enabled_config();
    let (desired, states) = build_kernel_plugin_pipeline_desired_for_runtime(&catalog, Some(&cfg));
    assert!(states.is_empty() && desired.len() == 1 && desired[0].hooks.len() == 1);
    assert!(kernel_plugin_pipeline_catalog_has_runtime_hooks(&catalog, Some(&cfg)));
}

// TestBuildKernelPluginPipelineDesiredAllowsFirewallStyleMultiObjectContext.
#[test]
fn build_kernel_plugin_pipeline_desired_allows_firewall_style_multi_object_context() {
    let dir = TempDir::new();
    fake_object(&dir, "firewall_pre.o", "fake-pre");
    fake_object(&dir, "firewall_post.o", "fake-post");
    let plugin = loaded_plugin(
        manifest("firewall"),
        vec![
            object("firewall_pre", "firewall_pre.o", "pre", vec![program("tc_pre_filter", "tc/veer/pre_filter", TC)]),
            object("firewall_post", "firewall_post.o", "post", vec![program("tc_post_filter", "tc/veer/post_filter", TC)]),
        ],
        vec![
            hook("pre-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 100, "firewall_pre:tc_pre_filter", "drop", &[]),
            hook("post-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 100, "firewall_post:tc_post_filter", "drop", &[]),
        ],
        &dir.0.to_string_lossy(),
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty());
    let (pre, post) = (&desired[0].hooks[0], &desired[0].hooks[1]);
    assert_eq!((pre.hook_id.as_str(), pre.object_id.as_str(), pre.stage.as_str()), ("pre-core", "firewall_pre", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD));
    assert!(pre.context.is_empty());
    assert_eq!((post.hook_id.as_str(), post.object_id.as_str(), post.stage.as_str()), ("post-core", "firewall_post", KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP));
    assert_eq!(post.context, [PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6]);
    assert_ne!(pre.object_path, post.object_path);
}

// TestBuildKernelPluginPipelineDesiredAllowsSameObjectPrePostContext.
#[test]
fn build_kernel_plugin_pipeline_desired_allows_same_object_pre_post_context() {
    let dir = TempDir::new();
    fake_object(&dir, "firewall.o", "fake");
    let plugin = loaded_plugin(
        manifest("firewall"),
        vec![object(
            "firewall",
            "firewall.o",
            "same-object",
            vec![program("tc_pre_filter", "tc/veer/pre_filter", TC), program("tc_post_filter", "tc/veer/post_filter", TC)],
        )],
        vec![
            hook("pre-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 100, "firewall:tc_pre_filter", "drop", &[]),
            hook("post-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 100, "firewall:tc_post_filter", "drop", &[]),
        ],
        &dir.0.to_string_lossy(),
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(states.is_empty());
    let (pre, post) = (&desired[0].hooks[0], &desired[0].hooks[1]);
    assert_eq!(pre.object_path, post.object_path);
    assert!(pre.context.is_empty());
    assert_eq!(post.context.len(), 2);
    assert_ne!(
        kernel_plugin_pipeline_object_cache_key(&pre.object_path, kernel_plugin_pipeline_hook_needs_context(pre, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4)),
        kernel_plugin_pipeline_object_cache_key(&post.object_path, kernel_plugin_pipeline_hook_needs_context(post, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4))
    );
}

// TestBuildKernelPluginPipelineDesiredRejectsPreForwardPluginContext.
#[test]
fn build_kernel_plugin_pipeline_desired_rejects_pre_forward_plugin_context() {
    let dir = TempDir::new();
    fake_object(&dir, "firewall_pre.o", "fake-pre");
    let mut bad = hook("pre-core", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, 10, "firewall_pre:tc_pre_filter", "drop", &[]);
    bad.context = vec![PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4.to_string()].into();
    let plugin = loaded_plugin(
        manifest("bad_firewall"),
        vec![object("firewall_pre", "firewall_pre.o", "pre", vec![program("tc_pre_filter", "tc/veer/pre_filter", TC)])],
        vec![bad],
        &dir.0.to_string_lossy(),
    );
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(desired.is_empty());
    assert!(states["bad_firewall"].error.contains("only available after Veer Core lookup"), "{:?}", states["bad_firewall"]);
}

// TestKernelPluginPipelineObjectCacheKeySeparatesContextNeed.
#[test]
fn kernel_plugin_pipeline_object_cache_key_separates_context_need() {
    let path = "plugins/runtime/firewall/firewall.o";
    let pre = kernel_plugin_pipeline_object_cache_key(path, false);
    let post = kernel_plugin_pipeline_object_cache_key(path, true);
    assert_ne!(pre, post);
    assert!(post.contains(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4) && !pre.contains(PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4));
}

// TestPreviousKernelPluginPipelineObjectTracksDefinitionChanges.
#[test]
fn previous_kernel_plugin_pipeline_object_tracks_definition_changes() {
    let hash = "a".repeat(64);
    let state_maps = vec![PluginObjectStateMap { name: "sessions".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }];
    let refs = vec![LoadedPluginObjectRef {
        plugin_id: "stateful_plugin".into(),
        object_id: "dataplane".into(),
        object_path: "/old/snapshot/dataplane.o".into(),
        object_sha256: hash.clone(),
        state_maps: state_maps.clone(),
        coll: Some(Arc::new(Collection::default())),
        ..Default::default()
    }];
    let mut plan = KernelPluginPipelineHookPlan {
        plugin_id: "stateful_plugin".into(),
        object_id: "dataplane".into(),
        object_path: "/new/snapshot/dataplane.o".into(),
        object_sha256: hash.to_uppercase(),
        object_state_maps: state_maps,
        ..Default::default()
    };
    let (got, unchanged) = previous_kernel_plugin_pipeline_object(&refs, &plan);
    assert!(got.is_some_and(|got| got.object_path == "/old/snapshot/dataplane.o") && unchanged);
    plan.object_sha256 = "b".repeat(64);
    let (got, unchanged) = previous_kernel_plugin_pipeline_object(&refs, &plan);
    assert!(got.is_some() && !unchanged);
    plan.object_sha256 = hash.to_uppercase();
    plan.object_state_maps[0].schema_version = 2;
    let (got, unchanged) = previous_kernel_plugin_pipeline_object(&refs, &plan);
    assert!(got.is_some() && !unchanged);
}

/// The bundled plugins' objects that run in the TC pipeline, relative to the
/// bundled plugins directory. scripts/verify-kernel-load-matrix.py copies
/// these files into its guests. Their -kfuncs and -direct builds need the
/// veer_kfuncs module and are not here.
const BUNDLED_PIPELINE_OBJECTS: &[(&str, &str)] = &[
    ("multiwan", "multiwan/multiwan_steer.o"),
    ("packet_observer", "packet_observer/packet_observer.o"),
    ("pppoe_client", "pppoe_client/pppoe_tunnel.o"),
    ("vpn_core", "vpn_core/tunnel_adapter.o"),
    ("vpn_core", "vpn_core/vpn_steer.o"),
];

// Each bundled plugin object loaded the way the pipeline does it, next to a
// loaded core object whose maps it shares: a verifier that rejects one fails
// here first, instead of when a user turns the plugin on.
// scripts/verify-kernel-load-matrix.py runs it on every pinned distribution
// kernel.
#[test]
#[ignore = "root: loads the bundled plugin objects into the kernel"]
fn root_load_bundled_pipeline_objects_smoke() {
    use crate::kernel_plugin_xdp_linux::hash_plugin_runtime_source;

    let _ = veer_ebpf::features::remove_memlock();
    let mut spec = crate::kernel_runtime_linux::load_embedded_kernel_collection_spec(false).expect("load the embedded spec");
    veer_ebpf::capacity::apply_map_capacities(&mut spec, veer_ebpf::capacity::MapCapacities::SMOKE, true, &veer_ebpf::capacity::MapNames::kernel()).unwrap();
    let core = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())).unwrap_or_else(|err| panic!("load the core object: {err}"));
    let pieces = crate::kernel_runtime_linux::lookup_kernel_collection_pieces(Some(&core)).unwrap();
    let plugins = crate::plugin_integration_test_support::bundled_plugins_source_dir();
    let mut cache = BTreeMap::new();
    for (plugin, object) in BUNDLED_PIPELINE_OBJECTS {
        let path = plugins.join(object);
        let data = std::fs::read(&path).unwrap_or_else(|err| panic!("{plugin}: {} is not built (scripts/build-plugin-ebpf.sh): {err}", path.display()));
        let declared = CollectionSpec::from_bytes(&data).unwrap_or_else(|err| panic!("{object}: {err}")).maps;
        let (context, policy) = (declared.contains_key(KERNEL_TC_PLUGIN_CONTEXT_MAP_NAME), declared.contains_key(KERNEL_TC_POLICY_MAP_NAME));
        let sha256 = hash_plugin_runtime_source(&data);
        let loaded = load_plugin_object_for_pipeline(&mut cache, plugin, object, &path.to_string_lossy(), &sha256, &pieces, context, policy, &[], &[], &[], None, false)
            .unwrap_or_else(|err| panic!("{object} on kernel {}: {err:#}", crate::kernel_runtime_linux::kernel_release()));
        let programs = &loaded.coll.as_ref().unwrap().programs;
        assert!(!programs.is_empty() && loaded.spec.programs.values().all(|program| program.program_type == ProgramType::SCHED_CLS), "{object}");
    }
}

/// A spec of only these maps (veer-ebpf builds specs from objects, so this
/// empties a parsed one; None when the TC object was not embedded).
fn spec_with_maps(maps: &[(&str, MapType, u32, u32, u32)]) -> Option<CollectionSpec> {
    let object = crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT.get();
    let object: &[u8] = &object;
    if object.is_empty() {
        eprintln!("skipped: forward-tc-bpf.o was not embedded");
        return None;
    }
    let mut spec = CollectionSpec::from_bytes(object).expect("parse the embedded tc object");
    spec.maps.clear();
    spec.programs.clear();
    for (name, map_type, key_size, value_size, max_entries) in maps {
        spec.maps.insert(
            name.to_string(),
            MapSpec {
                name: name.to_string(),
                map_type: *map_type,
                key_size: *key_size,
                value_size: *value_size,
                max_entries: *max_entries,
                flags: 0,
                pinning: PinType::NONE,
                contents: None,
                section: veer_ebpf::spec::MapSection::BtfMaps,
            },
        );
    }
    Some(spec)
}

// TestPluginPipelineVersionedMapReplacementsRequireExplicitReset.
#[test]
fn plugin_pipeline_versioned_map_replacements_require_explicit_reset() {
    let Some(spec) = spec_with_maps(&[]) else { return };
    let previous = LoadedPluginObjectRef {
        state_maps: vec![PluginObjectStateMap { name: "sessions".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }],
        coll: Some(Arc::new(Collection::default())),
        ..Default::default()
    };
    let err = plugin_pipeline_map_replacements(&spec, HashMap::new(), &[], &[], Some(&previous), false).unwrap_err();
    assert!(format!("{err:#}").contains("declare policy=reset"), "{err:#}");
    let changed = [PluginObjectStateMap { name: "sessions".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 2, ..Default::default() }];
    let err = plugin_pipeline_map_replacements(&spec, HashMap::new(), &changed, &[], Some(&previous), false).unwrap_err();
    assert!(format!("{err:#}").contains("schema changed from 1 to 2"), "{err:#}");
    let reset = [PluginObjectStateMap { name: "sessions".into(), policy: PLUGIN_OBJECT_MAP_RESET.into(), ..Default::default() }];
    assert!(plugin_pipeline_map_replacements(&spec, HashMap::new(), &reset, &[], Some(&previous), false).unwrap().is_empty());
}

fn test_hash_map(name: &str, value_size: u32) -> Map {
    Map::new(&MapSpec {
        name: name.into(),
        map_type: MapType::HASH,
        key_size: 4,
        value_size,
        max_entries: 16,
        flags: 0,
        pinning: PinType::NONE,
        contents: None,
        section: veer_ebpf::spec::MapSection::BtfMaps,
    })
    .expect("create map")
}

// TestPluginPipelineVersionedMapReplacementsReuseCompatibleStateMapFD.
#[test]
#[ignore = "needs root (creates a kernel map)"]
fn root_plugin_pipeline_versioned_map_replacements_reuse_compatible_state_map_fd() {
    let state = test_hash_map("sessions", 8);
    state.put(&7u32, &99u64).unwrap();
    let contract = vec![PluginObjectStateMap { name: "sessions".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }];
    let mut coll = Collection::default();
    coll.maps.insert("sessions".into(), state);
    let previous = LoadedPluginObjectRef { state_maps: contract.clone(), coll: Some(Arc::new(coll)), ..Default::default() };
    let Some(next) = spec_with_maps(&[("sessions", MapType::HASH, 4, 8, 16)]) else { return };
    let replacements = plugin_pipeline_map_replacements(&next, HashMap::new(), &contract, &[], Some(&previous), false).unwrap();
    let kept = replacements["sessions"];
    assert_eq!(kept.id().unwrap(), previous.map("sessions").unwrap().id().unwrap());
    assert_eq!(kept.lookup::<u32, u64>(&7).unwrap(), 99);
    let Some(incompatible) = spec_with_maps(&[("sessions", MapType::HASH, 4, 16, 16)]) else { return };
    let err = plugin_pipeline_map_replacements(&incompatible, HashMap::new(), &contract, &[], Some(&previous), false).unwrap_err();
    assert!(format!("{err:#}").contains("preserve state map"), "{err:#}");
}

// A map a hook binding calls idle is a placeholder of one entry; in use
// again it is made anew, and back. The object's other maps stay.
#[test]
#[ignore = "needs root (creates kernel maps)"]
fn root_idle_plugin_maps_are_made_anew_in_the_other_size() {
    let contract: Vec<PluginObjectStateMap> = ["sessions", "bans"]
        .map(|name| PluginObjectStateMap { name: name.into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() })
        .to_vec();
    let Some(spec) = spec_with_maps(&[("sessions", MapType::HASH, 4, 8, 16), ("bans", MapType::LRU_HASH, 4, 8, 1024), ("stats", MapType::ARRAY, 4, 8, 4)]) else { return };
    let idle = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
    let loaded = |idle_maps: &[String]| {
        let mut spec = spec.clone();
        shrink_idle_plugin_maps(&mut spec, &HashMap::new(), idle_maps);
        let mut coll = Collection::default();
        for (name, map) in &spec.maps {
            coll.maps.insert(name.clone(), Map::new(map).expect("create map"));
        }
        (spec, LoadedPluginObjectRef { state_maps: contract.clone(), idle_maps: idle_maps.to_vec(), coll: Some(Arc::new(coll)), ..Default::default() })
    };
    // "stats" is an array and "other" is no map: neither can be idle.
    let quiet = idle(&["bans", "stats", "other"]);
    let (idle_spec, idle_object) = loaded(&quiet);
    let (full_spec, full_object) = loaded(&[]);
    assert_eq!(["bans", "sessions", "stats"].map(|name| idle_spec.maps[name].max_entries), [1, 16, 4]);
    // (next object, its idle maps, the object before, the maps kept of it)
    for unchanged in [false, true] {
        let kept = |spec: &CollectionSpec, idle: &[String], previous: &LoadedPluginObjectRef| {
            let mut kept: Vec<String> = plugin_pipeline_map_replacements(spec, HashMap::new(), &contract, idle, Some(previous), unchanged).unwrap().into_keys().collect();
            kept.retain(|name| name != "stats"); // no state map: kept with an unchanged object only
            kept.sort();
            kept
        };
        assert_eq!(kept(&idle_spec, &quiet, &idle_object), ["bans", "sessions"]);
        assert_eq!(kept(&full_spec, &[], &full_object), ["bans", "sessions"]);
        assert_eq!(kept(&full_spec, &[], &idle_object), ["sessions"], "in use again");
        assert_eq!(kept(&idle_spec, &quiet, &full_object), ["sessions"], "not in use any more");
    }
    // Of another size for another reason: refused as before.
    let Some(other) = spec_with_maps(&[("sessions", MapType::HASH, 4, 8, 32), ("bans", MapType::LRU_HASH, 4, 8, 1024)]) else { return };
    let err = plugin_pipeline_map_replacements(&other, HashMap::new(), &contract, &[], Some(&idle_object), false).unwrap_err();
    assert!(format!("{err:#}").contains("sessions"), "{err:#}");
}

fn rebuild_state(state: Map, prog: Option<Program>) -> TcRuntimeState {
    let mut coll = Collection::default();
    coll.maps.insert("tunnel_links".into(), state);
    if let Some(prog) = prog {
        coll.programs.insert("tc_adapter".into(), prog);
    }
    let mut snapshot = BTreeMap::new();
    snapshot.insert("vpn_core".to_string(), PluginRuntimeState { attached: true, ..Default::default() });
    TcRuntimeState {
        coll: Some(Arc::new(Collection::default())),
        plugin_pipeline_active: true,
        plugin_pipeline_fingerprint: "applied".into(),
        plugin_pipeline_bank_switched_at: GoTime::now(),
        plugin_pipeline_loaded: vec![LoadedPluginObjectRef {
            plugin_id: "vpn_core".into(),
            object_id: "tunnel_adapter".into(),
            coll: Some(Arc::new(coll)),
            ..Default::default()
        }],
        plugin_runtime_snapshot: PluginRuntimeSnapshot { plugins: Some(snapshot), surfaces: None },
        ..Default::default()
    }
}

// TestKernelPluginPipelineRebuildRetainsPrivateMapsAfterFailure.
#[test]
#[ignore = "needs root (creates a kernel map and program)"]
fn root_kernel_plugin_pipeline_rebuild_retains_private_maps_after_failure() {
    let state = test_hash_map("tunnel_links", 8);
    state.put(&17u32, &99u64).unwrap();
    let prog = Program::new(&ProgramSpec::new("tc_adapter", ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, 0), Instruction::exit()], "GPL"))
        .expect("load program");
    let mut st = rebuild_state(state, Some(prog));
    for attempt in 0..3 {
        let restore = st.preserve_plugin_pipeline_for_rebuild_locked().unwrap();
        assert!(restore.holds_previous());
        // The attachment-failure path closes the replacement plugin objects
        // while retaining the original core and its active TC attachments.
        st.cleanup_plugin_pipeline_locked();
        restore.finish(&mut st, false);
        let got = st.plugin_pipeline_loaded[0].map("tunnel_links").expect("map kept").lookup::<u32, u64>(&17);
        assert_eq!(got.ok(), Some(99), "attempt {attempt} lost the live adapter map");
        assert!(st.plugin_pipeline_active && st.plugin_pipeline_fingerprint == "applied");
        assert!(st.plugin_runtime_snapshot.state_for("vpn_core").is_some_and(|state| state.attached));
        let coll = st.plugin_pipeline_loaded[0].coll.clone().unwrap();
        coll.programs["tc_adapter"].info().expect("program access kept");
    }
    st.cleanup_plugin_pipeline_locked();
}

// TestKernelPluginPipelineRebuildCommitKeepsReplacement.
#[test]
#[ignore = "needs root (creates a kernel map)"]
fn root_kernel_plugin_pipeline_rebuild_commit_keeps_replacement() {
    let mut st = rebuild_state(test_hash_map("tunnel_links", 8), None);
    let restore = st.preserve_plugin_pipeline_for_rebuild_locked().unwrap();
    st.cleanup_plugin_pipeline_locked();
    st.coll = Some(Arc::new(Collection::default()));
    st.plugin_pipeline_fingerprint = "replacement".into();
    restore.finish(&mut st, true);
    assert!(st.plugin_pipeline_fingerprint == "replacement" && st.plugin_pipeline_loaded.is_empty());
}

// TestKernelPluginPipelineRebuildDoesNotResurrectCleanedRuntime.
#[test]
#[ignore = "needs root (creates a kernel map)"]
fn root_kernel_plugin_pipeline_rebuild_does_not_resurrect_cleaned_runtime() {
    let mut st = rebuild_state(test_hash_map("tunnel_links", 8), None);
    let restore = st.preserve_plugin_pipeline_for_rebuild_locked().unwrap();
    st.cleanup_locked();
    restore.finish(&mut st, false);
    assert!(!st.plugin_pipeline_active && st.plugin_pipeline_loaded.is_empty());
}

// TestBuildKernelPluginPipelineDesiredRejectsHookLimitOverflow.
#[test]
fn build_kernel_plugin_pipeline_desired_rejects_hook_limit_overflow() {
    let dir = TempDir::new();
    let hooks = (0..=PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT)
        .map(|i| {
            let id = format!("pre-core-{}", (b'a' + i as u8) as char);
            hook(&id, TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, i, "observer:tc_pre_filter", "observe", &[])
        })
        .collect();
    let plugin = observer_plugin(&dir, "too_many_hooks", vec![program("tc_pre_filter", "tc/veer/pre_filter", TC)], hooks);
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![plugin]));
    assert!(desired.is_empty());
    assert!(states["too_many_hooks"].error.contains("limit 8 per interface"), "{:?}", states["too_many_hooks"]);
}

// TestBuildKernelPluginPipelineDesiredAdmitsPluginsPerInterface.
#[test]
fn build_kernel_plugin_pipeline_desired_admits_plugins_per_interface() {
    let dir = TempDir::new();
    let new_plugin = |id: &str, interfaces: &[&str], running: bool| {
        let mut plugin = observer_plugin(
            &dir,
            id,
            vec![program("tc_pre_filter", "tc/veer/pre_filter", TC)],
            vec![hook("pre", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, 10, "observer:tc_pre_filter", "observe", interfaces)],
        );
        plugin.runtime.attached = running;
        plugin
    };
    let names: Vec<String> = (0..12).map(|i| format!("veth{i}")).collect();
    let plugins = (0..12).map(|i| new_plugin(&format!("edge_{i:02}"), &[names[i].as_str()], false)).collect();
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(plugins));
    assert_eq!(desired.len(), 12, "{states:?}");

    let mut plugins = vec![new_plugin("aa_newcomer", &[], false)];
    plugins.extend((0..8).map(|i| new_plugin(&format!("running_{i}"), &[], true)));
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(plugins));
    assert_eq!(desired.len(), 8);
    assert!(states["aa_newcomer"].error.contains("other plugins keep running"), "{:?}", states["aa_newcomer"]);
    assert!(desired.iter().all(|item| item.plugin.id() != "aa_newcomer"));
}

fn fingerprint_plan() -> Vec<KernelPluginPipelineDesiredPlugin> {
    let mut plugin = LoadedPlugin::default();
    plugin.set_manifest(manifest("observer"));
    vec![KernelPluginPipelineDesiredPlugin {
        plugin,
        hooks: vec![KernelPluginPipelineHookPlan {
            plugin_id: "observer".into(),
            hook_id: "observe".into(),
            object_id: "observer".into(),
            object_path: "/tmp/observer.o".into(),
            program_ref: "tc_observe".into(),
            program_section: "tc/veer/pre_forward".into(),
            stage: KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.into(),
            attach: "ingress".into(),
            mode: "observe".into(),
            priority: 10,
            ..Default::default()
        }],
        ..Default::default()
    }]
}

// TestKernelPluginPipelineFingerprintIncludesCoreConfig.
#[test]
fn kernel_plugin_pipeline_fingerprint_includes_core_config() {
    let desired = fingerprint_plan();
    let disabled = kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default());
    let enabled = kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig { forward: true, reply: true });
    assert_ne!(disabled, enabled);
}

// TestKernelPluginPipelineFingerprintIncludesResolvedInterfaces.
#[test]
fn kernel_plugin_pipeline_fingerprint_includes_resolved_interfaces() {
    let mut desired = fingerprint_plan();
    desired[0].hooks[0].interfaces = vec!["tap0".into()];
    desired[0].hooks[0].interface_indexes = vec![10];
    let first = kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default());
    desired[0].hooks[0].interface_indexes = vec![11];
    assert_ne!(first, kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default()));
}

// TestKernelPluginPipelineFingerprintUsesVerifiedObjectContentAcrossCatalogSnapshots.
#[test]
fn kernel_plugin_pipeline_fingerprint_uses_verified_object_content_across_catalog_snapshots() {
    let mut desired = fingerprint_plan();
    desired[0].hooks[0].object_path = "/tmp/veer-plugin-catalog-a/pppoe_client/pppoe_tunnel.o".into();
    desired[0].hooks[0].object_sha256 = "a".repeat(64);
    let first = kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default());
    desired[0].hooks[0].object_path = "/tmp/veer-plugin-catalog-b/pppoe_client/pppoe_tunnel.o".into();
    let second = kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default());
    assert_eq!(first, second);
    desired[0].hooks[0].object_sha256 = "b".repeat(64);
    assert_ne!(second, kernel_plugin_pipeline_fingerprint(&desired, &BTreeMap::new(), KernelPluginPipelineCoreConfig::default()));
}

fn plan(plugin: &str, hook: &str, stage: &str, attach: &str, interfaces: &[(&str, u32)]) -> KernelPluginPipelineHookPlan {
    KernelPluginPipelineHookPlan {
        plugin_id: plugin.into(),
        hook_id: hook.into(),
        stage: stage.into(),
        attach: attach.into(),
        interfaces: interfaces.iter().map(|(name, _)| name.to_string()).collect(),
        interface_indexes: interfaces.iter().map(|(_, index)| *index).collect(),
        ..Default::default()
    }
}

// TestBuildKernelPluginPipelineInterfaceMasksSeparatesScopedHooks.
#[test]
fn build_kernel_plugin_pipeline_interface_masks_separates_scoped_hooks() {
    let plans = [
        plan("global", "global-pre", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "", &[]),
        plan("scoped", "scoped-pre", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "", &[("tap10", 10)]),
        plan("scoped", "scoped-post", KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, "", &[("tap10", 10), ("tap20", 20)]),
        plan("reply", "reply", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, "", &[("tap20", 20)]),
        plan("egress", "egress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "egress", &[("tap10", 10)]),
        plan("apply", "global-apply", KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, "", &[]),
        plan("apply", "scoped-apply", KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, "", &[("tap10", 10)]),
        plan("reply", "reply-apply", KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY, "egress", &[("tap20", 20)]),
    ];
    let refs: Vec<&KernelPluginPipelineHookPlan> = plans.iter().collect();
    let masks = build_kernel_plugin_pipeline_interface_masks_for_plans(&refs).unwrap();
    let global = masks.global_by_attach[&KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS];
    assert_eq!((global.pre_forward_mask, global.post_lookup_mask, global.pre_reply_mask, global.post_apply_mask), (0b01, 0, 0, 0b01));
    let scope = |if_index, attach| masks.by_interface[&KernelPluginPipelineInterfaceScope { if_index, attach }];
    let got = scope(10, KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS);
    assert_eq!((got.pre_forward_mask, got.post_lookup_mask, got.pre_reply_mask, got.post_apply_mask), (0b10, 0b1, 0, 0b10));
    let got = scope(20, KERNEL_PLUGIN_PIPELINE_ATTACH_INGRESS);
    assert_eq!((got.pre_forward_mask, got.post_lookup_mask, got.pre_reply_mask), (0, 0b1, 0b1));
    let got = scope(10, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS);
    assert_eq!((got.pre_forward_mask, got.post_lookup_mask, got.pre_reply_mask), (0b100, 0, 0));
    assert_eq!(scope(20, KERNEL_PLUGIN_PIPELINE_ATTACH_EGRESS).reply_apply_mask, 0b1);
}

// The per-packet depth check of installKernelPluginPipelinePrograms.
#[test]
fn validate_kernel_plugin_pipeline_interface_depth_follows_the_tail_call_budget() {
    let many: Vec<KernelPluginPipelineHookPlan> =
        (0..9).map(|i| plan("p", &format!("h{i}"), KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "", &[("tap10", 10)])).collect();
    let refs: Vec<&KernelPluginPipelineHookPlan> = many.iter().collect();
    let masks = build_kernel_plugin_pipeline_interface_masks_for_plans(&refs).unwrap();
    let err = validate_kernel_plugin_pipeline_interface_depth(&masks).unwrap_err();
    assert_eq!(format!("{err:#}"), "tc attach 0 on ifindex 10 runs 9 pre_forward hooks per packet, limit 8");
    let mut spread: Vec<KernelPluginPipelineHookPlan> = Vec::new();
    for stage in [KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP] {
        spread.extend((0..8).map(|i| plan("p", &format!("{stage}{i}"), stage, "", &[])));
    }
    let refs: Vec<&KernelPluginPipelineHookPlan> = spread.iter().collect();
    let masks = build_kernel_plugin_pipeline_interface_masks_for_plans(&refs).unwrap();
    let err = validate_kernel_plugin_pipeline_interface_depth(&masks).unwrap_err();
    assert_eq!(format!("{err:#}"), "tc attach 0 on every interface runs 16 forward and 0 reply hooks per packet, limit 14 per direction");
    let unresolved = plan("p", "h", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "", &[]);
    let mut unresolved = unresolved;
    unresolved.interfaces = vec!["tap9".into()];
    let err = build_kernel_plugin_pipeline_interface_masks_for_plans(&[&unresolved]).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin p hook h has unresolved interfaces");
}

// TestKernelPluginPipelineDelegatesXDPHooksToDispatcher.
#[test]
fn kernel_plugin_pipeline_delegates_xdp_hooks_to_dispatcher() {
    let cfg = enabled_config();
    let plugin = loaded_plugin(
        manifest("xdp_probe"),
        vec![object("probe", "probe.o", "", vec![program("xdp_ingress", "xdp", KERNEL_ENGINE_XDP_NAME)])],
        vec![hook("xdp-ingress", KERNEL_ENGINE_XDP_NAME, "ingress", "forward", 10, "probe:xdp_ingress", "observe", &["lo"])],
        "",
    );
    let catalog = catalog(vec![plugin]);
    assert!(!kernel_plugin_pipeline_catalog_has_runtime_hooks(&catalog, Some(&cfg)));
    let (desired, states) = build_kernel_plugin_pipeline_desired_with_config(&catalog, Some(&cfg), true);
    assert!(desired.is_empty() && !states.contains_key("xdp_probe"));
    // A build without XDP has no dispatcher to take them.
    assert_eq!(crate::kernel_plugin_xdp_linux::kernel_xdp_plugin_catalog_has_runtime_hooks(&catalog, Some(&cfg)), crate::edition::XDP);
}

const KERNEL_ENGINE_XDP_NAME: &str = crate::kernel_runtime::KERNEL_ENGINE_XDP;

// The packet metadata admission of applyKernelPluginPacketMetadataBindings
// (plugin_packet_metadata_linux.go, reached through the plans).
#[test]
fn packet_metadata_bindings_get_sorted_namespace_slots_and_reject_foreign_writers() {
    use crate::model::PluginPacketMetadataBinding;
    let dir = TempDir::new();
    let binding = |slot: i64, namespace: &str, access: &str| PluginPacketMetadataBinding {
        slot,
        namespace: namespace.into(),
        schema_version: 1,
        max_bytes: 16,
        access: access.into(),
    };
    let with_metadata = |id: &str, bindings: Vec<PluginPacketMetadataBinding>| {
        let mut h = hook("pre", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, 10, "observer:tc_pre_filter", "observe", &[]);
        h.packet_metadata = bindings.into();
        observer_plugin(&dir, id, vec![program("tc_pre_filter", "tc/veer/pre_filter", TC)], vec![h])
    };
    let writer = with_metadata("writer", vec![binding(0, "writer/flow", "read_write"), binding(1, "writer/aaa", "read_write")]);
    let reader = with_metadata("reader", vec![binding(3, "writer/flow", "read")]);
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![writer.clone(), reader]));
    assert!(states.is_empty(), "{states:?}");
    let slots: BTreeMap<String, u32> =
        desired.iter().flat_map(|item| item.hooks.iter()).flat_map(|hook| hook.packet_metadata.iter()).map(|b| (b.namespace.clone(), b.namespace_slot)).collect();
    assert_eq!(slots, BTreeMap::from([("writer/aaa".to_string(), 0), ("writer/flow".to_string(), 1)]));
    let foreign = with_metadata("foreign", vec![binding(0, "writer/flow", "read_write")]);
    let (desired, states) = build_kernel_plugin_pipeline_desired(&catalog(vec![writer, foreign]));
    assert_eq!(desired.len(), 1);
    assert_eq!(states["foreign"].error, "packet metadata namespace writer/flow is owned by plugin writer and cannot be opened read_write");
}

// ---- the ordered runtime with TC plugin hooks ----

/// Go `orderedKernelRuntimeEntryTestRuntime`.
#[derive(Default)]
struct EntryRuntime {
    engine: &'static str,
    reconcile_calls: Mutex<i64>,
    reconcile_with_catalog_calls: Mutex<i64>,
    assignments: Mutex<BTreeMap<i64, String>>,
}

impl EntryRuntime {
    fn apply(&self, rules: &[Rule]) -> KernelRuleApplyResults {
        let mut assignments = self.assignments.lock();
        assignments.clear();
        let mut results = KernelRuleApplyResults::new();
        for rule in rules {
            assignments.insert(rule.id, self.engine.to_string());
            results.insert(rule.id, KernelRuleApplyResult::running(self.engine));
        }
        results
    }
}

impl KernelRuleRuntime for EntryRuntime {
    fn available(&self) -> (bool, String) {
        (true, String::new())
    }
    fn reconcile(&self, rules: &[Rule]) -> anyhow::Result<KernelRuleApplyResults> {
        *self.reconcile_calls.lock() += 1;
        Ok(self.apply(rules))
    }
    fn snapshot_stats(&self) -> anyhow::Result<KernelRuleStatsSnapshot> {
        Ok(KernelRuleStatsSnapshot::default())
    }
    fn maintain(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn snapshot_assignments(&self) -> BTreeMap<i64, String> {
        self.assignments.lock().clone()
    }
    fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }
    fn as_with_plugin_catalog(&self) -> Option<&dyn KernelRuleRuntimeWithPluginCatalog> {
        Some(self)
    }
    fn as_rule_support(&self) -> Option<&dyn KernelRuleSupportRuntime> {
        Some(self)
    }
}

impl KernelRuleRuntimeWithPluginCatalog for EntryRuntime {
    fn reconcile_with_plugin_catalog(&self, rules: &[Rule], _catalog: &PluginCatalog) -> anyhow::Result<KernelRuleApplyResults> {
        *self.reconcile_with_catalog_calls.lock() += 1;
        Ok(self.apply(rules))
    }
}

impl KernelRuleSupportRuntime for EntryRuntime {
    fn supports_rule(&self, _rule: &Rule) -> (bool, String) {
        (true, String::new())
    }
}

/// Go `stableTCHookPluginForOrderTest`.
pub(crate) fn stable_tc_hook_plugin_for_order_test() -> LoadedPlugin {
    let mut plugin = loaded_plugin(
        PluginManifest { stability: PLUGIN_STABILITY_STABLE.into(), version: "1.0.0".into(), ..manifest("stable_observer") },
        Vec::new(),
        vec![hook("forward", TC, "ingress", KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY - 10, "observer:tc_observe", "observe", &[])],
        "",
    );
    plugin.plugin_manifest__name = "Stable Observer".into();
    plugin
}

fn ordered_with(cfg: Config, xdp: Arc<EntryRuntime>, tc: Arc<EntryRuntime>) -> OrderedKernelRuleRuntime {
    let mut rt = OrderedKernelRuleRuntime::with_entries(vec![
        OrderedKernelRuntimeEntry { name: crate::kernel_runtime::KERNEL_ENGINE_XDP.into(), rt: xdp },
        OrderedKernelRuntimeEntry { name: KERNEL_ENGINE_TC.into(), rt: tc },
    ]);
    rt.cfg = Some(Arc::new(cfg));
    rt
}

// TestOrderedKernelRuntimePrefersTCWhenRuntimeTCPluginHooksActive.
#[test]
fn ordered_kernel_runtime_prefers_tc_when_runtime_tc_plugin_hooks_active() {
    let xdp = Arc::new(EntryRuntime { engine: crate::kernel_runtime::KERNEL_ENGINE_XDP, ..Default::default() });
    let tc = Arc::new(EntryRuntime { engine: KERNEL_ENGINE_TC, ..Default::default() });
    let rt = ordered_with(enabled_config(), xdp.clone(), tc.clone());
    let rule = Rule { id: 1, enabled: true, ..Default::default() };
    let results = rt.reconcile_with_plugin_catalog(&[rule], &catalog(vec![stable_tc_hook_plugin_for_order_test()])).unwrap();
    assert_eq!(results[&1], KernelRuleApplyResult::running(KERNEL_ENGINE_TC));
    assert!(xdp.assignments.lock().is_empty());
    assert_eq!(*tc.reconcile_with_catalog_calls.lock(), 1);
    assert!(rt.core_engine_pinned_to_tc());
}

// TestOrderedKernelRuntimeKeepsEngineOrderWhenPluginDataplaneDisabled.
#[test]
fn ordered_kernel_runtime_keeps_engine_order_when_plugin_dataplane_disabled() {
    let xdp = Arc::new(EntryRuntime { engine: crate::kernel_runtime::KERNEL_ENGINE_XDP, ..Default::default() });
    let tc = Arc::new(EntryRuntime { engine: KERNEL_ENGINE_TC, ..Default::default() });
    let cfg = plugins_enabled_test_config(Config { plugins_dataplane_setting: Some(Box::new(false)), ..Default::default() });
    let rt = ordered_with(cfg, xdp.clone(), tc.clone());
    let rule = Rule { id: 1, enabled: true, ..Default::default() };
    let results = rt.reconcile_with_plugin_catalog(&[rule], &catalog(vec![stable_tc_hook_plugin_for_order_test()])).unwrap();
    assert_eq!(results[&1], KernelRuleApplyResult::running(crate::kernel_runtime::KERNEL_ENGINE_XDP));
    assert_eq!(*xdp.reconcile_with_catalog_calls.lock(), 1);
    assert_eq!(*tc.reconcile_calls.lock(), 1);
    assert!(!rt.core_engine_pinned_to_tc());
}

// ---- the core engine's choices with the plugin pipeline ----

// TestPreparedKernelRulesUseDispatchV4HonorsPluginPipeline.
#[test]
fn prepared_kernel_rules_use_dispatch_v4_honors_plugin_pipeline() {
    use crate::ip_family::IP_FAMILY_IPV4;
    use crate::kernel_prepared_rule::KernelPreparedRuleSpec;
    use crate::kernel_runtime_linux::{prepared_kernel_rules_use_dispatch_v4, PreparedKernelRule, TcRuleValueV4, KERNEL_RULE_FLAG_FULL_NAT};
    let rule = |flags| PreparedKernelRule {
        spec: KernelPreparedRuleSpec { family: IP_FAMILY_IPV4.into(), ..Default::default() },
        value: TcRuleValueV4 { flags, ..Default::default() },
        ..Default::default()
    };
    let transparent = [rule(0)];
    let full_nat = [rule(KERNEL_RULE_FLAG_FULL_NAT)];
    assert!(!prepared_kernel_rules_use_dispatch_v4(&transparent, false), "transparent IPv4 rule without plugin pipeline unexpectedly requires dispatch");
    assert!(prepared_kernel_rules_use_dispatch_v4(&transparent, true), "transparent IPv4 rule with plugin pipeline should use dispatch");
    assert!(prepared_kernel_rules_use_dispatch_v4(&full_nat, false), "full-NAT IPv4 rule should keep using dispatch without plugin pipeline");
}

// TestKernelSamePreparedRulesRejectsRemovedPluginBoundary: deleting a VPN
// removes its boundary from the plugin egress hook while the prepared rules
// stay identical; the stored set must still be replaced, or self-heal keeps
// repairing forward_egress_pipeline on the vanished ifindex.
#[test]
fn kernel_same_prepared_rules_rejects_removed_plugin_boundary() {
    use crate::kernel_runtime_linux::{desired_kernel_tc_attachment_program_mode, KernelAttachment, KernelAttachmentRuleSets};
    let stored = KernelAttachmentRuleSets {
        forward_ingress: BTreeMap::from([(10, vec![]), (202, vec![])]),
        forward_egress: BTreeMap::from([(20, vec![]), (201, vec![])]),
        ..Default::default()
    };
    let next = KernelAttachmentRuleSets {
        forward_ingress: BTreeMap::from([(10, vec![])]),
        forward_egress: BTreeMap::from([(20, vec![])]),
        ..Default::default()
    };
    let state = TcRuntimeState {
        coll: Some(Arc::new(Collection::default())),
        attachments: vec![KernelAttachment { filter: Some(veer_ebpf::netlink::BpfFilter::default()), tcx: None }],
        plugin_pipeline_active: true,
        attachment_mode: desired_kernel_tc_attachment_program_mode(&[], true),
        attachment_rule_sets: stored,
        ..Default::default()
    };
    assert!(!state.same_prepared_rules_locked(&[], &next), "same_prepared_rules_locked() = true, want a refresh after a plugin boundary disappears");
}

// TestNormalizePluginHookAllowsPhysicalPipelineStages.
#[test]
fn normalize_plugin_hook_allows_physical_pipeline_stages() {
    for stage in [
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY,
        KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY,
        KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY,
        KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY,
    ] {
        let mut hook = PluginHook {
            id: format!("hook-{}", stage.replace('_', "-")),
            engine: TC.into(),
            attach: "ingress".into(),
            stage: stage.into(),
            priority: 10,
            program: "observer:tc_observe".into(),
            mode: "observe".into(),
            ..Default::default()
        };
        crate::plugin_manifest::normalize_plugin_hook(&mut hook).unwrap_or_else(|err| panic!("normalize_plugin_hook(stage={stage}) error = {err:#}"));
        assert_eq!(hook.stage, stage, "normalize_plugin_hook(stage={stage}) normalized stage");
    }
}

mod root;

#[test]
fn policy_declarations_are_limited_to_the_stages_the_core_reads() {
    let policy = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
    validate_kernel_plugin_pipeline_hook_policy(&policy(&["accounting", "egress"]), KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "ingress").unwrap();
    validate_kernel_plugin_pipeline_hook_policy(&policy(&["accounting"]), KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, "ingress").unwrap();
    validate_kernel_plugin_pipeline_hook_policy(&policy(&["accounting"]), KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY, "ingress").unwrap();
    validate_kernel_plugin_pipeline_hook_policy(&[], KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, "ingress").unwrap();
    for (items, stage, attach, want) in [
        (&["egress"][..], KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, "ingress", "policy egress needs a forward hook before Veer Core"),
        (&["egress"][..], KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, "ingress", "policy egress needs a forward hook before Veer Core"),
        (&["egress"][..], KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "egress", "policy egress needs a forward hook before Veer Core"),
        (&["accounting"][..], KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, "ingress", "policy accounting needs"),
        (&["accounting"][..], KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY, "ingress", "policy accounting needs"),
    ] {
        let err = validate_kernel_plugin_pipeline_hook_policy(&policy(items), stage, attach).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{items:?} {stage} {attach}: {err:#}");
    }
}

/// An object whose hooks write the policy record loads apart, and the
/// list of loaded objects finds it under the same key (it once used the
/// metadata key alone and dropped such objects from the list).
#[test]
fn policy_objects_load_under_their_own_key() {
    let plain = kernel_plugin_pipeline_object_load_key("p", "o", "/p/o.o", true, false, &[]);
    assert_eq!(plain, kernel_plugin_pipeline_object_cache_key_with_metadata("p", "o", "/p/o.o", true, &[]));
    let policy = kernel_plugin_pipeline_object_load_key("p", "o", "/p/o.o", true, true, &[]);
    assert_ne!(policy, plain);
    assert!(policy.starts_with(&plain));
}

#[test]
fn policy_plans_report_what_the_hook_writes() {
    let plan = |stage: &str, policy: &[&str]| KernelPluginPipelineHookPlan {
        stage: stage.to_string(),
        policy: policy.iter().map(|item| item.to_string()).collect(),
        ..Default::default()
    };
    let plans = [
        plan(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, &[]),
        plan(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, &["accounting"]),
        plan(KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, &["accounting", "egress"]),
    ];
    assert!(!plans[0].writes_policy() && !plans[0].selects_egress());
    assert!(plans[1].writes_policy() && !plans[1].selects_egress());
    assert!(plans[2].writes_policy() && plans[2].selects_egress());
}

/// `flow_cache: "new_flows"` only where the core skips its flow cache
/// record for the hook: pre_forward, on ingress.
#[test]
fn flow_cache_declarations_are_limited_to_pre_forward_ingress() {
    for attach in ["ingress", "both"] {
        validate_kernel_plugin_pipeline_hook_flow_cache("new_flows", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, attach).unwrap();
    }
    for stage in STAGES {
        validate_kernel_plugin_pipeline_hook_flow_cache("", stage, "egress").unwrap();
    }
    for (stage, attach) in [
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_LOOKUP, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_APPLY, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_REPLY, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_POST_REPLY, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_REPLY_APPLY, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "egress"),
    ] {
        let err = validate_kernel_plugin_pipeline_hook_flow_cache("new_flows", stage, attach).unwrap_err();
        assert!(format!("{err:#}").contains("flow_cache new_flows needs a forward hook before Veer Core"), "{stage} {attach}: {err:#}");
    }
    let err = validate_kernel_plugin_pipeline_hook_flow_cache("all", KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD, "ingress").unwrap_err();
    assert_eq!(format!("{err:#}"), "unknown flow_cache \"all\"");
}

/// A refused flow_cache placement fails the plugin the way a refused
/// policy stage does: the error lands in the plugin's runtime state. An
/// accepted one reaches the plan, and its fingerprint differs from the
/// same hook without it (a switch rewrites the config and settles the
/// flow cache).
#[test]
fn flow_cache_reaches_the_plan_or_fails_the_plugin() {
    let dir = TempDir::new();
    fake_object(&dir, "steer.o", "fake");
    let build = |stage: &str, priority: i64, attach: &str, flow_cache: &str| {
        let mut steer = hook("steer", TC, attach, stage, priority, "steer:tc_steer", "redirect", &[]);
        steer.flow_cache = flow_cache.to_string();
        let plugin = loaded_plugin(
            manifest("steer"),
            vec![object("steer", "steer.o", "abc", vec![program("tc_steer", "tc/veer/steer", TC)])],
            vec![steer],
            &dir.0.to_string_lossy(),
        );
        build_kernel_plugin_pipeline_desired_plugin(&plugin)
    };
    let pre = PLUGIN_PIPELINE_CORE_PRIORITY - 10;
    for (stage, priority, attach) in [
        (KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, PLUGIN_PIPELINE_CORE_PRIORITY + 10, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_REPLY, pre, "ingress"),
        (KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, pre, "egress"),
    ] {
        let (item, state) = build(stage, priority, attach, "new_flows");
        assert!(item.hooks.is_empty(), "{stage}/{priority}/{attach}: {:?}", item.hooks);
        assert_eq!(state.mode, crate::plugin_runtime::PLUGIN_RUNTIME_MODE_ERROR, "{stage}/{priority}/{attach}");
        assert!(state.error.contains("hook steer: flow_cache new_flows needs a forward hook before Veer Core"), "{stage}/{priority}/{attach}: {}", state.error);
    }
    let (with, state) = build(KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, pre, "ingress", "new_flows");
    assert!(state.mode.is_empty(), "{state:?}");
    assert_eq!(with.hooks.len(), 1);
    assert_eq!(with.hooks[0].stage, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD);
    assert!(with.hooks[0].flow_cache_new_flows());
    let (without, _) = build(KERNEL_PLUGIN_PIPELINE_STAGE_FORWARD, pre, "ingress", "");
    assert!(!without.hooks[0].flow_cache_new_flows());
    let core = KernelPluginPipelineCoreConfig { forward: true, reply: true };
    assert_ne!(
        kernel_plugin_pipeline_fingerprint(&[with], &BTreeMap::new(), core),
        kernel_plugin_pipeline_fingerprint(&[without], &BTreeMap::new(), core)
    );
}

/// The new_flows mask is positional over the pre_forward stage like the
/// policy masks: hooks [plain, new_flows, new_flows+egress] give 0b110 and
/// the egress mask 0b100.
#[test]
fn flow_cache_new_flows_mask_follows_stage_positions() {
    let plan = |flow_cache: &str, policy: &[&str]| KernelPluginPipelineHookPlan {
        stage: KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.to_string(),
        flow_cache: flow_cache.to_string(),
        policy: policy.iter().map(|item| item.to_string()).collect(),
        ..Default::default()
    };
    let plans = [plan("", &[]), plan("new_flows", &[]), plan("new_flows", &["egress"])];
    assert!(!plans[0].flow_cache_new_flows() && plans[1].flow_cache_new_flows() && plans[2].flow_cache_new_flows());
    let pre_forward: Vec<&KernelPluginPipelineHookPlan> = plans.iter().collect();
    let mut config = KernelTCPluginConfigV4 { pre_forward_count: 3, ..Default::default() };
    set_kernel_plugin_config_plan_masks(&mut config, &pre_forward, &[], &[]);
    assert_eq!(config.pre_forward_new_flows_mask, 0b110);
    assert_eq!(config.pre_forward_egress_mask, 0b100);
    assert_eq!(config.pre_forward_policy_mask, 0b100);
    assert_eq!((config.pre_reply_policy_mask, config.post_reply_policy_mask), (0, 0));
}

/// struct tc_plugin_config_v4 is 128 bytes with pre_forward_new_flows_mask
/// last (forward-tc-bpf.c), and the mirror round-trips it.
#[test]
fn tc_plugin_config_mirror_carries_the_new_flows_mask() {
    assert_eq!(std::mem::size_of::<KernelTCPluginConfigV4>(), 128);
    let config = KernelTCPluginConfigV4 { pre_forward_count: 2, pre_forward_egress_mask: 0b10, pre_forward_new_flows_mask: 0b11, ..Default::default() };
    let bytes = veer_ebpf::pod::bytes_of(&config);
    assert_eq!(&bytes[124..128], &0b11u32.to_ne_bytes());
    let back: KernelTCPluginConfigV4 = veer_ebpf::pod::from_bytes(bytes).expect("decode config");
    assert_eq!(back, config);
}

#[test]
fn a_hook_without_any_of_its_interfaces_waits_for_them() {
    let mut desired = fingerprint_plan();
    desired[0].hooks[0].interfaces = vec!["eth0".into(), "tap0".into()];
    let mut second = desired[0].hooks[0].clone();
    second.hook_id = "late".into();
    second.interfaces = vec!["wg0".into()];
    desired[0].hooks.push(second);
    let mut states = BTreeMap::new();
    let (desired, _) = kernel_plugin_pipeline_resolve_explicit_attach_targets_with(desired, &mut states, &|name| match name {
        "eth0" => Ok(2),
        _ => Err(anyhow!("route ip+net: no such network interface")),
    });
    assert_eq!(desired[0].hooks.len(), 1, "the hook on wg0 is left out");
    let mut links = crate::kernel_runtime::PluginHookLinks::default();
    for (names, indexes) in kernel_plugin_pipeline_named_interfaces(&desired) {
        links.add(&names, |index| indexes.contains(&(index as u32)), |name| (name != "tap0").then_some(if name == "eth0" { 2 } else { 7 }));
    }
    assert_eq!(links.names, ["eth0", "tap0", "wg0"].map(String::from).into());
    assert_eq!(links.unhooked, [("wg0".to_string(), 7)].into(), "wg0 is there now");
}

/// A plugin with none of its interfaces is not among the running ones; the
/// runtime still knows what it waits for.
#[test]
fn a_plugin_without_any_of_its_interfaces_is_waited_for() {
    let mut desired = fingerprint_plan();
    desired[0].hooks[0].interfaces = vec!["wg0".into()];
    let mut other = desired[0].clone();
    other.plugin.set_manifest(crate::model::PluginManifest { id: "other".into(), ..Default::default() });
    other.hooks[0].interfaces = vec!["eth0".into(), "tap0".into()];
    let mut late = other.hooks[0].clone();
    late.hook_id = "late".into();
    late.interfaces = vec!["tun0".into()];
    other.hooks.push(late);
    desired.push(other);
    let wanted = kernel_plugin_pipeline_explicit_interfaces(&desired);
    let mut states = BTreeMap::new();
    let (desired, _) = kernel_plugin_pipeline_resolve_explicit_attach_targets_with(desired, &mut states, &|name| match name {
        "eth0" => Ok(2),
        _ => Err(anyhow!("route ip+net: no such network interface")),
    });
    assert_eq!(desired.len(), 1);
    assert_eq!(kernel_plugin_pipeline_left_out_interfaces(wanted, &desired), ["wg0"], "tap0 is missing on a plugin that runs");
    assert_eq!(kernel_plugin_pipeline_vanished_interfaces(&desired, &|index| index == 2), ["eth0", "tap0", "tun0"]);
    assert!(kernel_plugin_pipeline_vanished_interfaces(&desired, &|index| index == 3).is_empty());
}
