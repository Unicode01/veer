//! Group 3c-9 against the Go daemon: tests/fixtures/kernel_plugin/
//! cases.json holds generated cases, results.jsonl what Go makes of each,
//! from tests/gocompat/kernel_plugin_fixture_test.go.txt (made on Linux; it
//! needs `lo` and no root).
//!
//! A case is a plugin catalog (fake object files in a fixed temporary
//! root, since the fingerprints hash the object paths) run through the
//! TC pipeline, XDP or netfilter plan: admission, ordering, capacity,
//! interface resolution against `lo` and missing names, fingerprints,
//! interface masks and depth, XDP TC fallback candidates, positions and
//! exclusions, the attachment states the API shows; or the snapshot
//! helpers, or the keys, pin paths, priorities and stage tables. Every
//! value and error text must match Go byte for byte (the root masked).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use veer_ebpf::Collection;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoSlice, GoValue};

use super::*;
use crate::kernel_plugin_netfilter_linux::{
    build_kernel_netfilter_plugin_desired, kernel_netfilter_plugin_attachment_states, kernel_netfilter_plugin_fingerprint, kernel_netfilter_plugin_priority,
    LoadedKernelNetfilterPluginAttachment,
};
use crate::kernel_plugin_xdp_linux::{
    build_kernel_xdp_plugin_desired, complete_kernel_plugin_snapshot, kernel_supports_xdp_plugin_replace, kernel_xdp_plugin_attachment_states,
    kernel_xdp_plugin_catalog_has_runtime_hooks, kernel_xdp_plugin_fingerprint, kernel_xdp_plugin_hook_cmp, kernel_xdp_plugin_metric_index,
    normalize_kernel_xdp_plugin_stage, KernelXDPPluginHookPlan, LoadedKernelXDPPluginProgram,
};
use crate::kernel_plugin_xdp_tc_fallback_linux::{
    kernel_xdp_plugin_tc_egress_expected, kernel_xdp_plugin_tc_egress_plans, kernel_xdp_plugin_tc_fallback_candidates, kernel_xdp_plugin_tc_fallback_exclusions,
    kernel_xdp_plugin_tc_fallback_hook_key, kernel_xdp_plugin_tc_fallback_key_from_metadata, kernel_xdp_plugin_tc_fallback_metadata,
    kernel_xdp_plugin_tc_fallback_name, kernel_xdp_plugin_tc_fallback_pin_path, kernel_xdp_plugin_tc_fallback_position_key, kernel_xdp_plugin_tc_position_key,
    KernelXDPPluginTCFallback, KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE,
};
use crate::kernel_runtime_linux::KERNEL_REPLY_FILTER_PRIO;
use crate::kernel_runtime_xdp_linux::XdpAttachment;
use crate::model::{KernelHotRestartTCAttachment, PluginHook, PluginManifest};
use crate::plugin_runtime::{builtin_veer_plugin, PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT, PLUGIN_PIPELINE_CORE_PRIORITY};

const CASES: &[u8] = include_bytes!("../../tests/fixtures/kernel_plugin/cases.json");
const RESULTS: &str = include_str!("../../tests/fixtures/kernel_plugin/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CasePlugin ["app.riirKPPlugin"] {
        id: String => "id",
        stability: String => "stability",
        status: String => "status",
        attached: bool => "attached",
        objects: GoSlice<PluginObject> => "objects",
        hooks: GoSlice<PluginHook> => "hooks",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CasePosition ["app.riirKPPosition"] {
        ifindex: i64 => "ifindex" as "int",
        position: i64 => "position" as "int",
        egress: bool => "egress",
        tcx: bool => "tcx",
        plugin: String => "plugin",
        hook: String => "hook",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CaseAttachment ["app.xdpAttachmentCase"] {
        ifindex: i64 => "ifindex" as "int",
        flags: i64 => "flags" as "int",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CaseMetric ["app.kernelTCPluginMetricValue"] {
        packets_v4: u64 => "PacketsV4" as "uint64",
        bytes_v4: u64 => "BytesV4" as "uint64",
        continued_v4: u64 => "ContinuedV4" as "uint64",
        tail_call_misses_v4: u64 => "TailCallMissesV4" as "uint64",
        packets_v6: u64 => "PacketsV6" as "uint64",
        bytes_v6: u64 => "BytesV6" as "uint64",
        continued_v6: u64 => "ContinuedV6" as "uint64",
        tail_call_misses_v6: u64 => "TailCallMissesV6" as "uint64",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirKPCase"] {
        name: String => "name",
        kind: String => "kind",
        files: GoSlice<String> => "files",
        plugins: GoSlice<CasePlugin> => "plugins",
        attachments: GoSlice<CaseAttachment> => "attachments",
        positions: GoSlice<CasePosition> => "positions",
        states: BTreeMap<String, PluginRuntimeState> => "states",
        reason: String => "reason",
        metrics: GoSlice<CaseMetric> => "metrics",
        releases: GoSlice<String> => "releases",
    }
}

fn object<const N: usize>(entries: [(&str, GoValue); N]) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

fn text(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

/// Go `riirKPStrings`: a nil slice as `[]`.
fn strings(values: &[String]) -> GoValue {
    GoValue::Array(values.iter().map(|value| text(value)).collect())
}

/// Go `riirKPError`.
fn err_text<T>(result: &Result<T>) -> GoValue {
    text(&result.as_ref().err().map(|err| format!("{err:#}")).unwrap_or_default())
}

fn int(value: impl Into<i64>) -> GoValue {
    GoValue::Int(value.into())
}

fn uint(value: impl Into<u64>) -> GoValue {
    GoValue::Uint(value.into())
}

fn test_config() -> Config {
    Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() }
}

/// Go `riirKPCatalog`.
fn case_catalog(root: &str, case: &Case) -> PluginCatalog {
    let mut plugins = vec![builtin_veer_plugin()];
    for item in case.plugins.iter() {
        let manifest = PluginManifest {
            id: item.id.clone(),
            name: item.id.clone(),
            version: "1.0.0".to_string(),
            kind: "pipeline".to_string(),
            stability: item.stability.clone(),
            ..Default::default()
        };
        let status = if item.status.is_empty() { PLUGIN_STATUS_ACTIVE.to_string() } else { item.status.clone() };
        let mut plugin = LoadedPlugin { objects: item.objects.clone(), hooks: item.hooks.clone(), status, root_dir: root.to_string(), ..Default::default() };
        plugin.set_manifest(manifest);
        plugin.runtime.attached = item.attached;
        plugins.push(plugin);
    }
    PluginCatalog { plugins: plugins.into(), ..Default::default() }
}

/// A program handle for plans that only need one to be present.
fn placeholder() -> PluginProgramHandle {
    PluginProgramHandle { coll: Arc::new(Collection { maps: BTreeMap::new(), programs: BTreeMap::new(), btf: None }), name: String::new() }
}

fn tc_plan(rel: &dyn Fn(&str) -> String, hook: &KernelPluginPipelineHookPlan) -> GoValue {
    let metadata = hook
        .packet_metadata
        .iter()
        .map(|binding| {
            object([
                ("slot", int(binding.slot)),
                ("namespace", text(&binding.namespace)),
                ("schema_version", int(binding.schema_version)),
                ("max_bytes", int(binding.max_bytes)),
                ("access", text(&binding.access)),
                ("namespace_slot", uint(binding.namespace_slot)),
            ])
        })
        .collect();
    object([
        ("plugin_id", text(&hook.plugin_id)),
        ("hook_id", text(&hook.hook_id)),
        ("object_id", text(&hook.object_id)),
        ("object_path", text(&rel(&hook.object_path))),
        ("object_sha256", text(&hook.object_sha256)),
        ("state_maps", int(hook.object_state_maps.len() as i64)),
        ("program_ref", text(&hook.program_ref)),
        ("program_section", text(&hook.program_section)),
        ("stage", text(&hook.stage)),
        ("attach", text(&hook.attach)),
        ("mode", text(&hook.mode)),
        ("context", strings(&hook.context)),
        ("interfaces", strings(&hook.interfaces)),
        ("interface_indexes", GoValue::Array(hook.interface_indexes.iter().map(|index| uint(*index)).collect())),
        ("priority", int(hook.priority)),
        ("before", strings(&hook.before)),
        ("after", strings(&hook.after)),
        ("order", int(hook.order)),
        ("packet_metadata", GoValue::Array(metadata)),
    ])
}

fn sorted_keys(set: &BTreeMap<i64, Vec<i64>>) -> GoValue {
    GoValue::Array(set.keys().map(|ifindex| int(*ifindex)).collect())
}

/// Go `riirKPMasks`.
fn mask_lines(masks: &KernelPluginPipelineInterfaceMasks) -> GoValue {
    let value = |v: &KernelTCPluginInterfaceValueV4| {
        format!("[{},{},{},{},{},{}]", v.pre_forward_mask, v.post_lookup_mask, v.post_apply_mask, v.pre_reply_mask, v.post_reply_mask, v.reply_apply_mask)
    };
    let mut out = Vec::new();
    for (attach, v) in &masks.global_by_attach {
        out.push(format!("global/{attach}={}", value(v)));
    }
    for (scope, v) in &masks.by_interface {
        out.push(format!("scope[{},{}]={}", scope.if_index, scope.attach, value(v)));
    }
    out.sort();
    strings(&out)
}

fn run_tc(root: &str, rel: &dyn Fn(&str) -> String, case: &Case) -> GoValue {
    let cfg = test_config();
    let catalog = case_catalog(root, case);
    let (desired, states) = build_kernel_plugin_pipeline_desired_for_runtime(&catalog, Some(&cfg));
    let no_rule: Vec<GoValue> = kernel_plugin_pipeline_filter_no_rule_plugins(desired.clone())
        .iter()
        .flat_map(|item| item.hooks.iter().map(|hook| strings(&[hook.plugin_id.clone(), hook.hook_id.clone()])).collect::<Vec<_>>())
        .collect();
    let (desired, states, targets) = kernel_plugin_pipeline_resolve_explicit_attach_targets(desired, states);
    let mut items = Vec::new();
    let mut plans: Vec<&KernelPluginPipelineHookPlan> = Vec::new();
    for item in &desired {
        items.push(object([
            ("plugin", text(item.plugin.id())),
            ("hooks", GoValue::Array(item.hooks.iter().map(|hook| tc_plan(rel, hook)).collect())),
            ("warnings", strings(&item.warnings)),
        ]));
        plans.extend(item.hooks.iter());
    }
    plans.sort_by(|a, b| kernel_plugin_pipeline_cmp(a, b));
    let mut out = BTreeMap::new();
    out.insert("desired".to_string(), GoValue::Array(items));
    out.insert("states".to_string(), GoValue::dynamic(states.clone()));
    out.insert(
        "targets".to_string(),
        object([
            ("forward_ingress", sorted_keys(&targets.forward_ingress)),
            ("reply_ingress", sorted_keys(&targets.reply_ingress)),
            ("forward_egress", sorted_keys(&targets.forward_egress)),
            ("reply_egress", sorted_keys(&targets.reply_egress)),
            ("plugin_ingress_hooked", GoValue::Array(targets.plugin_ingress_hooked.iter().map(|ifindex| int(*ifindex)).collect())),
            ("plugin_ingress_hooked_all", GoValue::Bool(targets.plugin_ingress_hooked_all)),
        ]),
    );
    out.insert("no_rule".to_string(), GoValue::Array(no_rule));
    out.insert("fingerprint".to_string(), text(&kernel_plugin_pipeline_fingerprint(&desired, &states, KernelPluginPipelineCoreConfig { forward: true, reply: true })));
    out.insert("fingerprint_nocore".to_string(), text(&kernel_plugin_pipeline_fingerprint(&desired, &states, KernelPluginPipelineCoreConfig::default())));
    out.insert("runtime_hooks".to_string(), GoValue::Bool(kernel_plugin_pipeline_catalog_has_runtime_hooks(&catalog, Some(&cfg))));
    let masks = build_kernel_plugin_pipeline_interface_masks_for_plans(&plans);
    out.insert("masks_error".to_string(), err_text(&masks));
    if let Ok(masks) = &masks {
        out.insert("masks".to_string(), mask_lines(masks));
        out.insert("depth_error".to_string(), err_text(&validate_kernel_plugin_pipeline_interface_depth(masks)));
    }
    GoValue::Object(out)
}

fn run_xdp(root: &str, rel: &dyn Fn(&str) -> String, case: &Case) -> GoValue {
    let cfg = test_config();
    let catalog = case_catalog(root, case);
    let (desired, states) = build_kernel_xdp_plugin_desired(&catalog, Some(&cfg));
    let mut items = Vec::new();
    let mut programs = Vec::new();
    for item in &desired {
        let mut hooks = Vec::new();
        for hook in &item.hooks {
            let mut hook = hook.clone();
            hook.object_path = rel(&hook.object_path);
            programs.push(LoadedKernelXDPPluginProgram {
                plan: hook.clone(),
                prog: Some(placeholder()),
                tc_prog: (!hook.tc_fallback_ref.is_empty()).then(placeholder),
                egress_prog: (!hook.tc_egress_ref.is_empty()).then(placeholder),
            });
            hooks.push(hook);
        }
        items.push(object([("plugin", text(item.plugin.id())), ("hooks", GoValue::dynamic(hooks)), ("warnings", strings(&item.warnings))]));
    }
    programs.sort_by(|a, b| kernel_xdp_plugin_hook_cmp(&a.plan, &b.plan));
    let mut out = BTreeMap::new();
    out.insert("desired".to_string(), GoValue::Array(items));
    out.insert("states".to_string(), GoValue::dynamic(states.clone()));
    out.insert("fingerprint".to_string(), text(&kernel_xdp_plugin_fingerprint(&desired, &states)));
    out.insert("runtime_hooks".to_string(), GoValue::Bool(kernel_xdp_plugin_catalog_has_runtime_hooks(&catalog, Some(&cfg))));
    out.insert("egress_expected".to_string(), int(kernel_xdp_plugin_tc_egress_expected(&desired) as i64));
    let name = |item: &LoadedKernelXDPPluginProgram| text(&format!("{}/{}", item.plan.plugin_id, item.plan.hook_id));
    let candidates = kernel_xdp_plugin_tc_fallback_candidates(&programs)
        .iter()
        .map(|(ifindex, split)| (ifindex.to_string(), object([("in_xdp", int(split.in_xdp as i64)), ("tc", GoValue::Array(split.tc.iter().map(name).collect()))])))
        .collect();
    out.insert("candidates".to_string(), GoValue::Object(candidates));
    let egress = kernel_xdp_plugin_tc_egress_plans(&programs)
        .iter()
        .map(|plan| object([("ifindex", int(plan.ifindex)), ("egress", GoValue::Bool(plan.egress)), ("hooks", GoValue::Array(plan.programs.iter().map(name).collect()))]))
        .collect();
    out.insert("egress_plans".to_string(), GoValue::Array(egress));
    let attachments: Vec<XdpAttachment> = case.attachments.iter().map(|att| XdpAttachment { ifindex: att.ifindex, flags: att.flags as u32 }).collect();
    let positions: Vec<KernelXDPPluginTCFallback> = case
        .positions
        .iter()
        .map(|p| KernelXDPPluginTCFallback {
            key: kernel_xdp_plugin_tc_position_key(p.ifindex, p.position as usize, p.tcx, p.egress),
            name: String::new(),
            plugin_id: p.plugin.clone(),
            hook_id: p.hook.clone(),
            filter: None,
            slot: None,
        })
        .collect();
    let states2: BTreeMap<String, GoValue> = kernel_xdp_plugin_attachment_states(&programs, 1, &attachments, &positions)
        .into_iter()
        .map(|(id, list)| (id, GoValue::dynamic(sorted_plugin_attachment_states(&list))))
        .collect();
    out.insert("attachment_states".to_string(), GoValue::Object(states2));
    let exclusions = kernel_xdp_plugin_tc_fallback_exclusions(&attachments, &positions)
        .into_iter()
        .map(|(ifindex, hooks)| (ifindex.to_string(), GoValue::Array(hooks.iter().map(|hook| text(hook)).collect())))
        .collect();
    out.insert("exclusions".to_string(), GoValue::Object(exclusions));
    out.insert("metadata".to_string(), GoValue::dynamic(kernel_xdp_plugin_tc_fallback_metadata(&positions)));
    GoValue::Object(out)
}

fn run_netfilter(root: &str, rel: &dyn Fn(&str) -> String, case: &Case) -> GoValue {
    let catalog = case_catalog(root, case);
    let (desired, mut groups, states) = build_kernel_netfilter_plugin_desired(&catalog, None);
    let mut items = Vec::new();
    let mut attachments = Vec::new();
    let mut index = 0;
    for item in &desired {
        let mut hooks = Vec::new();
        for hook in &item.hooks {
            let mut hook = hook.clone();
            hook.object_path = rel(&hook.object_path);
            let staging = index % 2 == 1;
            let offset = if staging { PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT } else { 0 };
            attachments.push(LoadedKernelNetfilterPluginAttachment {
                kernel_priority: kernel_netfilter_plugin_priority(&hook.group.phase, hook.order, offset),
                plan: hook.clone(),
                prog: placeholder(),
                link: None,
                program_id: 0,
                staging,
                namespace_identity: Default::default(),
            });
            hooks.push(hook);
            index += 1;
        }
        items.push(object([("plugin", text(item.plugin.id())), ("hooks", GoValue::dynamic(hooks))]));
    }
    for group in &mut groups {
        for hook in &mut group.hooks {
            hook.object_path = rel(&hook.object_path);
        }
    }
    let mut out = BTreeMap::new();
    out.insert("desired".to_string(), GoValue::Array(items));
    out.insert("groups".to_string(), GoValue::dynamic(if groups.is_empty() { GoSlice::nil() } else { GoSlice::from_vec(groups.clone()) }));
    out.insert("states".to_string(), GoValue::dynamic(states.clone()));
    out.insert("fingerprint".to_string(), text(&kernel_netfilter_plugin_fingerprint(&desired, &groups, &states)));
    let states2: BTreeMap<String, GoValue> = kernel_netfilter_plugin_attachment_states(&attachments)
        .into_iter()
        .map(|(id, list)| (id, GoValue::dynamic(sorted_plugin_attachment_states(&list))))
        .collect();
    out.insert("attachment_states".to_string(), GoValue::Object(states2));
    GoValue::Object(out)
}

fn run_snapshot(root: &str, case: &Case) -> GoValue {
    let catalog = case_catalog(root, case);
    let mut out = BTreeMap::new();
    out.insert("inactive".to_string(), GoValue::dynamic(kernel_plugin_pipeline_inactive_snapshot(&catalog, &case.states).plugins));
    out.insert("unavailable".to_string(), GoValue::dynamic(kernel_plugin_pipeline_unavailable_snapshot(&catalog, &case.reason).plugins));
    out.insert("manifest_only".to_string(), GoValue::dynamic(kernel_plugin_pipeline_manifest_only_snapshot(&catalog).plugins));
    out.insert("complete".to_string(), GoValue::dynamic(complete_kernel_plugin_snapshot(&catalog, case.states.clone()).plugins));
    let cloned = clone_plugin_runtime_snapshot(&PluginRuntimeSnapshot { plugins: Some(case.states.clone()), surfaces: None });
    out.insert("cloned".to_string(), GoValue::dynamic(cloned.plugins));
    out.insert("error_all".to_string(), GoValue::dynamic(kernel_plugin_pipeline_error_all(&catalog, &case.reason, case.states.clone())));
    let mut metrics = Vec::new();
    for m in case.metrics.iter() {
        let value = KernelTCPluginMetricValue {
            packets_v4: m.packets_v4,
            bytes_v4: m.bytes_v4,
            continued_v4: m.continued_v4,
            tail_call_misses_v4: m.tail_call_misses_v4,
            packets_v6: m.packets_v6,
            bytes_v6: m.bytes_v6,
            continued_v6: m.continued_v6,
            tail_call_misses_v6: m.tail_call_misses_v6,
        };
        metrics.push(GoValue::dynamic(plugin_attachment_metrics_from_kernel(&value, "drop")));
        metrics.push(GoValue::dynamic(plugin_attachment_metrics_from_kernel(&value, " Observe ")));
    }
    out.insert("metrics".to_string(), GoValue::Array(metrics));
    let mut keys = Vec::new();
    for state in case.states.values() {
        for attachment in state.attachments.iter() {
            let key = kernel_plugin_metric_key(attachment);
            let xdp = kernel_xdp_plugin_metric_index(attachment.chain_slot);
            keys.push((
                attachment.hook_id.clone(),
                GoValue::Array(vec![
                    text(&attachment.hook_id),
                    uint(key.unwrap_or(0)),
                    GoValue::Bool(key.is_some()),
                    int(xdp.unwrap_or(0)),
                    GoValue::Bool(xdp.is_some()),
                ]),
            ));
        }
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    out.insert("metric_keys".to_string(), GoValue::Array(keys.into_iter().map(|(_, value)| value).collect()));
    out.insert("join".to_string(), strings(&[join_plugin_runtime_text(&[" a ", "b", "a", "", "c; d"]), join_plugin_runtime_text(&[])]));
    GoValue::Object(out)
}

fn run_keys(case: &Case) -> GoValue {
    let mut out = BTreeMap::new();
    let mut keys = Vec::new();
    for tcx in [false, true] {
        for egress in [false, true] {
            for position in 0..KERNEL_XDP_PLUGIN_TC_FALLBACK_MAX_PER_INTERFACE + 1 {
                let key = kernel_xdp_plugin_tc_position_key(7, position, tcx, egress);
                let fallback = KernelXDPPluginTCFallback { key, name: String::new(), plugin_id: String::new(), hook_id: String::new(), filter: None, slot: None };
                let meta = kernel_xdp_plugin_tc_fallback_metadata(&[fallback]).remove(0);
                let back = kernel_xdp_plugin_tc_fallback_key_from_metadata(&meta);
                let pin = kernel_xdp_plugin_tc_fallback_pin_path(&key);
                keys.push(GoValue::Array(vec![
                    uint(key.parent),
                    uint(key.priority),
                    uint(key.handle),
                    GoValue::Bool(back == Some(key)),
                    text(&pin.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()),
                ]));
            }
        }
    }
    out.insert("tc_positions".to_string(), GoValue::Array(keys));
    let foreign = [
        KernelHotRestartTCAttachment { link_index: 9, parent: 0xfffffff2, priority: KERNEL_REPLY_FILTER_PRIO, handle: 1, tcx: false },
        KernelHotRestartTCAttachment { link_index: 0, parent: 0xfffffff2, priority: 1, handle: 0xfa00, tcx: false },
        KernelHotRestartTCAttachment { link_index: 9, parent: 0xfffffff1, priority: 1, handle: 0xfa00, tcx: false },
        KernelHotRestartTCAttachment { link_index: 9, parent: 0xfffffff3, priority: 2, handle: 0xfa00, tcx: false },
        KernelHotRestartTCAttachment { link_index: 9, parent: 0xfffffff3, priority: 2, handle: 0xfa01, tcx: true },
    ];
    out.insert("from_metadata".to_string(), GoValue::Array(foreign.iter().map(|item| GoValue::Bool(kernel_xdp_plugin_tc_fallback_key_from_metadata(item).is_some())).collect()));
    let plan = KernelXDPPluginHookPlan { plugin_id: "fw".to_string(), hook_id: "wan".to_string(), ..Default::default() };
    out.insert(
        "names".to_string(),
        strings(&[
            kernel_xdp_plugin_tc_fallback_name(&plan, false),
            kernel_xdp_plugin_tc_fallback_name(&plan, true),
            kernel_xdp_plugin_tc_fallback_hook_key("p", "h"),
            kernel_xdp_plugin_tc_fallback_position_key("p", "h", 3),
        ]),
    );
    out.insert("replace".to_string(), GoValue::Array(case.releases.iter().map(|release| GoValue::Bool(kernel_supports_xdp_plugin_replace(release))).collect()));
    let mut priorities = Vec::new();
    for phase in ["early", "raw", "mangle", "dstnat", "filter", "security", "srcnat", "late", "other"] {
        priorities.push(int(kernel_netfilter_plugin_priority(phase, 2, 0)));
        priorities.push(int(kernel_netfilter_plugin_priority(phase, 2, PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT)));
    }
    out.insert("netfilter_priorities".to_string(), GoValue::Array(priorities));
    let mut stages = Vec::new();
    for stage in ["pre_forward", "post_lookup", "post_apply", "pre_reply", "post_reply", "post_reply_apply", "forward", "reply", "other"] {
        for priority in [10, PLUGIN_PIPELINE_CORE_PRIORITY, 2000] {
            let (normalized, supported, err) = kernel_plugin_pipeline_normalize_stage(stage, priority);
            let xdp = normalize_kernel_xdp_plugin_stage(stage, priority);
            let base0 = kernel_plugin_pipeline_bank_stage_base(0, &normalized);
            let base1 = kernel_plugin_pipeline_bank_stage_base(1, &normalized);
            stages.push(GoValue::Array(vec![
                text(stage),
                int(priority),
                text(&normalized),
                GoValue::Bool(supported),
                text(&err.map(|err| format!("{err:#}")).unwrap_or_default()),
                text(xdp.as_deref().unwrap_or("")),
                err_text(&xdp),
                uint(*base0.as_ref().unwrap_or(&0)),
                uint(base1.unwrap_or(0)),
                err_text(&base0),
                int(kernel_plugin_pipeline_stage_rank(stage)),
            ]));
        }
    }
    out.insert("stages".to_string(), GoValue::Array(stages));
    let mut contexts = Vec::new();
    let values: [Option<Vec<String>>; 4] = [
        None,
        Some(vec!["TC_PLUGIN_CTX_V6 ".to_string(), "tc_plugin_ctx_v4".to_string()]),
        Some(vec!["bogus".to_string()]),
        Some(vec!["tc_plugin_ctx_v6".to_string()]),
    ];
    for value in &values {
        for stage in ["pre_forward", "post_lookup", "post_reply_apply"] {
            let list = value.clone().unwrap_or_default();
            let got = effective_kernel_plugin_pipeline_hook_context(&list, stage);
            contexts.push(GoValue::Array(vec![
                value.as_ref().map(|list| strings(list)).unwrap_or(GoValue::Nil),
                text(stage),
                strings(got.as_deref().unwrap_or(&[])),
                err_text(&got),
            ]));
        }
    }
    out.insert("contexts".to_string(), GoValue::Array(contexts));
    let binding = KernelPluginPacketMetadataBinding {
        slot: 1,
        namespace: "p/x".to_string(),
        schema_version: 1,
        max_bytes: 8,
        access: "read".to_string(),
        namespace_slot: 3,
    };
    out.insert(
        "cache_keys".to_string(),
        strings(&[
            kernel_plugin_pipeline_object_cache_key("/p/o.o", false),
            kernel_plugin_pipeline_object_cache_key("/p/o.o", true),
            kernel_plugin_pipeline_object_cache_key_with_metadata("p", "o", "/p/o.o", true, &[binding]),
        ]),
    );
    GoValue::Object(out)
}

/// The case's plugin root (Go: the same fixed path).
/// Where the cases run: /tmp, as when Go generated the results (object
/// paths reach the plan fingerprints, so another TMPDIR changes them).
fn fixture_base() -> PathBuf {
    if cfg!(unix) {
        PathBuf::from("/tmp/riir-kp-fixture")
    } else {
        std::env::temp_dir().join("riir-kp-fixture")
    }
}

fn case_root(name: &str) -> PathBuf {
    fixture_base().join(name)
}

fn run_case(case: &Case) -> String {
    let root = case_root(&case.name);
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create the case root");
    for name in case.files.iter() {
        std::fs::write(root.join(name), format!("fake {name}")).expect("write a fake object");
    }
    let root_text = root.to_string_lossy().into_owned();
    let real = std::fs::canonicalize(&root).map(|path| path.to_string_lossy().into_owned()).unwrap_or_else(|_| root_text.clone());
    let prefix = format!("{real}/");
    let rel = move |path: &str| path.strip_prefix(&prefix).unwrap_or(path).to_string();
    let result = match case.kind.as_str() {
        "tc" => run_tc(&root_text, &rel, case),
        "xdp" => run_xdp(&root_text, &rel, case),
        "netfilter" => run_netfilter(&root_text, &rel, case),
        "snapshot" => run_snapshot(&root_text, case),
        "keys" => run_keys(case),
        other => panic!("case {}: unknown kind {other:?}", case.name),
    };
    let line = object([("name", text(&case.name)), ("result", result)]);
    let text = String::from_utf8(json::marshal(&line).expect("marshal the result")).unwrap();
    text.replace(&real, "ROOT").replace(&root_text, "ROOT")
}

#[test]
#[cfg_attr(not(feature = "xdp"), ignore = "Go's cases include XDP hooks")]
fn kernel_plugin_plans_match_go() {
    let cases: Vec<Case> = json::from_slice(CASES).expect("decode cases.json");
    let expected: Vec<&str> = RESULTS.lines().filter(|line| !line.trim().is_empty()).collect();
    assert_eq!(cases.len(), expected.len(), "cases.json and results.jsonl differ in length");
    let mut failures = Vec::new();
    for (case, want) in cases.iter().zip(expected) {
        let got = run_case(case);
        if got != want {
            failures.push(format!("{}:\n  go:   {want}\n  rust: {got}", case.name));
        }
    }
    let _ = std::fs::remove_dir_all(fixture_base());
    assert!(failures.is_empty(), "{} of {} cases differ from Go:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
