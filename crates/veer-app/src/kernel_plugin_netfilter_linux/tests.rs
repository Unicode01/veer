//! kernel_plugin_netfilter_linux_test.go (the cases without root; the
//! privileged netfilter integration runs in the live differential test).

use std::collections::BTreeMap;

use super::*;
use crate::model::{PluginHook, PluginManifest, PluginObjectProgram};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_runtime::{builtin_veer_plugin, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_STABILITY_STABLE, PLUGIN_STATUS_ACTIVE};

// TestPreviousKernelNetfilterPluginObjectUsesIDHashAndStateContract.
#[test]
fn previous_kernel_netfilter_plugin_object_uses_id_hash_and_state_contract() {
    let state_maps = vec![PluginObjectStateMap { name: "rules".into(), policy: PLUGIN_OBJECT_MAP_PRESERVE.into(), schema_version: 1, ..Default::default() }];
    let refs = vec![LoadedPluginObjectRef {
        plugin_id: "firewall".into(),
        object_id: "filter".into(),
        object_path: "/old/filter.o".into(),
        object_sha256: "a".repeat(64),
        state_maps: state_maps.clone(),
        coll: Some(Arc::new(Collection::default())),
        ..Default::default()
    }];
    let mut plan = KernelNetfilterPluginHookPlan {
        plugin_id: "firewall".into(),
        object_id: "filter".into(),
        object_path: "/new/filter.o".into(),
        object_sha256: "A".repeat(64),
        object_state_maps: state_maps.clone(),
        ..Default::default()
    };
    let is_first = |got: Option<&LoadedPluginObjectRef>| got.is_some_and(|got| std::ptr::eq(got, &refs[0]));
    let (previous, unchanged) = previous_kernel_netfilter_plugin_object(&refs, &plan);
    assert!(is_first(previous) && unchanged);
    plan.object_state_maps[0].schema_version = 2;
    let (previous, unchanged) = previous_kernel_netfilter_plugin_object(&refs, &plan);
    assert!(is_first(previous) && !unchanged);
    plan.object_state_maps = state_maps;
    plan.object_sha256 = String::new();
    let (previous, unchanged) = previous_kernel_netfilter_plugin_object(&refs, &plan);
    assert!(is_first(previous) && !unchanged);
    plan.object_id = "other".into();
    assert!(previous_kernel_netfilter_plugin_object(&refs, &plan).0.is_none());
}

// TestKernelNetfilterPluginRuntimeNoHooksNoResources.
#[test]
fn kernel_netfilter_plugin_runtime_no_hooks_no_resources() {
    let cfg = plugins_enabled_test_config(Config { plugins_enabled_setting: Some(Box::new(true)), plugins_dataplane_setting: Some(Box::new(true)), ..Default::default() });
    let runtime = new_kernel_netfilter_plugin_pipeline_runtime(Some(Arc::new(cfg)));
    let mut plugin = LoadedPlugin { status: PLUGIN_STATUS_ACTIVE.into(), ..Default::default() };
    plugin.set_manifest(PluginManifest {
        id: "control_only".into(),
        name: "Control Only".into(),
        version: "1.0.0".into(),
        kind: "control".into(),
        stability: PLUGIN_STABILITY_STABLE.into(),
        ..Default::default()
    });
    let snapshot = runtime.reconcile(&PluginCatalog { plugins: vec![builtin_veer_plugin(), plugin].into(), ..Default::default() });
    {
        let st = runtime.state.lock();
        assert!(st.attachments.is_empty() && st.loaded.is_empty() && st.desired.is_empty());
    }
    // The plugin keeps its manifest-only (registered) state.
    assert_eq!(snapshot.state_for("control_only").map(|state| state.mode), Some(crate::plugin_runtime::PLUGIN_RUNTIME_MODE_REGISTERED.to_string()));
    runtime.close().unwrap();
}

// TestKernelNetfilterPluginPriorityBandsDoNotOverlap.
#[test]
fn kernel_netfilter_plugin_priority_bands_do_not_overlap() {
    let limit = PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT;
    let mut bands = Vec::new();
    for phase in ["early", "raw", "mangle", "dstnat", "filter", "security", "srcnat", "late"] {
        bands.push((format!("{phase}/final"), kernel_netfilter_plugin_priority(phase, 0, 0), kernel_netfilter_plugin_priority(phase, limit - 1, 0)));
        bands.push((format!("{phase}/staging"), kernel_netfilter_plugin_priority(phase, 0, limit), kernel_netfilter_plugin_priority(phase, limit - 1, limit)));
    }
    for (i, a) in bands.iter().enumerate() {
        assert!(a.1 <= a.2, "invalid band {a:?}");
        for b in &bands[i + 1..] {
            assert!(!(a.1 <= b.2 && b.1 <= a.2), "priority bands overlap: {a:?} and {b:?}");
        }
    }
}

fn netfilter_plugin(id: &str, root: &str, hooks: Vec<PluginHook>) -> LoadedPlugin {
    let mut plugin = LoadedPlugin {
        objects: vec![crate::model::PluginObject {
            id: "filter".into(),
            path: "filter.o".into(),
            status: crate::plugin_runtime::PLUGIN_OBJECT_STATUS_VERIFIED.into(),
            resolved_sha256: "abc".into(),
            programs: vec![PluginObjectProgram { id: "nf_filter".into(), section: "netfilter".into(), r#type: PLUGIN_ENGINE_NETFILTER.into(), ..Default::default() }].into(),
            ..Default::default()
        }]
        .into(),
        hooks: hooks.into(),
        status: PLUGIN_STATUS_ACTIVE.into(),
        root_dir: root.to_string(),
        ..Default::default()
    };
    plugin.set_manifest(PluginManifest { id: id.into(), name: id.into(), version: "1.0.0".into(), kind: "pipeline".into(), ..Default::default() });
    plugin
}

fn nf_hook(id: &str, family: &str, hook: &str, phase: &str, priority: i64) -> PluginHook {
    PluginHook {
        id: id.into(),
        engine: PLUGIN_ENGINE_NETFILTER.into(),
        family: family.into(),
        netfilter_hook: hook.into(),
        phase: phase.into(),
        namespace: "host".into(),
        priority,
        program: "filter:nf_filter".into(),
        mode: "drop".into(),
        ..Default::default()
    }
}

// The grouping, order and limits of buildKernelNetfilterPluginDesired.
#[test]
fn build_kernel_netfilter_plugin_desired_groups_orders_and_limits() {
    let dir = crate::db::test_support::TempDir::new();
    std::fs::write(dir.join("filter.o"), "fake").unwrap();
    let root = dir.0.to_string_lossy().into_owned();
    let a = netfilter_plugin("aa", &root, vec![nf_hook("in", "inet", "input", "filter", 20), nf_hook("fwd", "ipv4", "forward", "raw", 5)]);
    let b = netfilter_plugin("bb", &root, vec![nf_hook("in", "ipv4", "input", "filter", 10)]);
    let catalog = PluginCatalog { plugins: vec![builtin_veer_plugin(), b, a].into(), ..Default::default() };
    let (desired, groups, states) = build_kernel_netfilter_plugin_desired(&catalog, None);
    assert!(states.is_empty(), "{states:?}");
    assert_eq!(desired.iter().map(|item| item.plugin.id()).collect::<Vec<_>>(), ["aa", "bb"]);
    let keys: Vec<String> = groups.iter().map(|group| group.key.to_string()).collect();
    assert_eq!(keys, ["host/ipv4/forward/raw", "host/ipv4/input/filter", "host/ipv6/input/filter"]);
    let input_v4: Vec<(&str, &str, i64)> = groups[1].hooks.iter().map(|hook| (hook.plugin_id.as_str(), hook.hook_id.as_str(), hook.order)).collect();
    assert_eq!(input_v4, [("bb", "in", 0), ("aa", "in", 1)]);
    assert_eq!(kernel_netfilter_plugin_priority("filter", 1, 0), 11);
    // Over the hook limit of one placement.
    let many = (0..=PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT).map(|i| nf_hook(&format!("h{i}"), "ipv4", "input", "filter", i)).collect();
    let over = netfilter_plugin("over", &root, many);
    let catalog = PluginCatalog { plugins: vec![builtin_veer_plugin(), over].into(), ..Default::default() };
    let (desired, groups, states) = build_kernel_netfilter_plugin_desired(&catalog, None);
    assert!(desired.is_empty() && groups.is_empty());
    assert_eq!(states["over"].error, "netfilter placement host/ipv4/input/filter has 9 hooks, limit is 8");
    assert_eq!(kernel_netfilter_plugin_fingerprint(&[], &[], &BTreeMap::new()).len(), 64);
}

#[test]
fn kernel_netfilter_hook_and_family_follow_go() {
    use veer_ebpf::link as l;
    assert_eq!(kernel_netfilter_protocol_family("ipv6"), l::NETFILTER_PROTO_IPV6);
    assert_eq!(kernel_netfilter_protocol_family("ipv4"), l::NETFILTER_PROTO_IPV4);
    assert_eq!(kernel_netfilter_protocol_family("other"), l::NETFILTER_PROTO_IPV4);
    for (hook, want) in [
        ("prerouting", l::NETFILTER_INET_PRE_ROUTING),
        ("input", l::NETFILTER_INET_LOCAL_IN),
        ("output", l::NETFILTER_INET_LOCAL_OUT),
        ("postrouting", l::NETFILTER_INET_POST_ROUTING),
        ("forward", l::NETFILTER_INET_FORWARD),
        ("x", l::NETFILTER_INET_FORWARD),
    ] {
        assert_eq!(kernel_netfilter_hook(hook), want, "{hook}");
    }
    assert_eq!(expand_kernel_netfilter_plugin_families("inet"), ["ipv4", "ipv6"]);
    assert_eq!(expand_kernel_netfilter_plugin_families("ipv6"), ["ipv6"]);
    let key = KernelNetfilterPluginGroupKey { namespace: "host".into(), family: "ipv4".into(), hook: "input".into(), phase: "filter".into() };
    assert_eq!(key.to_string(), "host/ipv4/input/filter");
    assert_eq!(veer_gocompat::json::marshal_string(&key).unwrap(), r#"{"namespace":"host","family":"ipv4","hook":"input","phase":"filter"}"#);
}
