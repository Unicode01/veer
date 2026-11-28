//! Port of internal/app/plugin_netfilter_test.go: the netfilter placement
//! of hooks in the manifest, the required host feature and the hook
//! bindings. TestPluginControlNetfilterHookRequiresNamespacePermission and
//! TestPluginControlNetfilterHookEnforcesNamespaceAccess load a catalog with
//! control registration (`loadPluginCatalogWithControlRegistration`), which
//! is group 3c-10's.

use veer_app::model::{LoadedPlugin, PluginCatalog, PluginHook, PluginManifest, PluginObject, PluginObjectProgram, PluginResource};
use veer_app::plugin_hook_bindings::{apply_plugin_hook_bindings_from_db, PLUGIN_HOOK_BINDINGS_RESOURCE_ID};
use veer_app::plugin_host_preflight::plugin_required_host_features;
use veer_app::plugin_manifest::{normalize_plugin_hook, normalize_plugin_object};
use veer_app::plugin_runtime::{PLUGIN_ENGINE_NETFILTER, PLUGIN_PIPELINE_DIRECTION_FORWARD, PLUGIN_STATUS_ACTIVE};

fn netfilter_hook() -> PluginHook {
    PluginHook { id: "firewall".into(), engine: PLUGIN_ENGINE_NETFILTER.into(), program: "dataplane:firewall".into(), ..Default::default() }
}

// TestNormalizePluginHookNetfilterPlacement.
#[test]
fn normalize_plugin_hook_netfilter_placement() {
    let mut hook = PluginHook { netfilter_hook: "LOCAL_IN".into(), mode: "drop".into(), ..netfilter_hook() };
    normalize_plugin_hook(&mut hook).unwrap();
    assert_eq!(
        (hook.attach.as_str(), hook.stage.as_str(), hook.family.as_str(), hook.netfilter_hook.as_str(), hook.phase.as_str(), hook.namespace.as_str()),
        ("none", "", "inet", "input", "filter", "host")
    );
}

// TestNormalizePluginObjectRejectsMixedDataplaneEngines.
#[test]
fn normalize_plugin_object_rejects_mixed_dataplane_engines() {
    let mut object = PluginObject {
        id: "mixed".into(),
        path: "mixed.o".into(),
        programs: vec![
            PluginObjectProgram { id: "tc_filter".into(), section: "tc/filter".into(), r#type: "tc".into(), ..Default::default() },
            PluginObjectProgram { id: "nf_filter".into(), section: "netfilter/filter".into(), r#type: PLUGIN_ENGINE_NETFILTER.into(), ..Default::default() },
        ]
        .into(),
        ..Default::default()
    };
    let err = normalize_plugin_object(&mut object).unwrap_err();
    assert!(format!("{err:#}").contains("cannot mix tc and netfilter"), "{err:#}");
}

// TestNormalizePluginHookNetfilterRejectsAttachTargets.
#[test]
fn normalize_plugin_hook_netfilter_rejects_attach_targets() {
    let cases = [
        (
            PluginHook { netfilter_hook: "forward".into(), interfaces: vec!["eth0".to_string()].into(), ..netfilter_hook() },
            "match input/output interfaces inside the plugin program",
        ),
        (PluginHook { attach: "ingress".into(), netfilter_hook: "forward".into(), ..netfilter_hook() }, "do not use attach targets"),
        (
            PluginHook { stage: PLUGIN_PIPELINE_DIRECTION_FORWARD.into(), netfilter_hook: "forward".into(), ..netfilter_hook() },
            "use hook and phase instead of stage",
        ),
    ];
    for (mut hook, want) in cases {
        let err = normalize_plugin_hook(&mut hook).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{err:#} does not contain {want:?}");
    }
}

// TestNormalizePluginHookRejectsNetfilterPlacementOnOtherEngines.
#[test]
fn normalize_plugin_hook_rejects_netfilter_placement_on_other_engines() {
    for engine in ["tc", "xdp", "control"] {
        let mut hook = PluginHook {
            id: "wrong-placement".into(),
            engine: engine.into(),
            stage: PLUGIN_PIPELINE_DIRECTION_FORWARD.into(),
            program: if engine == "control" { String::new() } else { "dataplane:program".into() },
            netfilter_hook: "forward".into(),
            ..Default::default()
        };
        let err = normalize_plugin_hook(&mut hook).unwrap_err();
        assert!(format!("{err:#}").contains("only available to netfilter"), "{engine}: {err:#}");
    }
}

// TestPluginRequiredHostFeaturesInfersNetfilterPipeline.
#[test]
fn plugin_required_host_features_infers_netfilter_pipeline() {
    let plugin = LoadedPlugin { hooks: vec![PluginHook { engine: PLUGIN_ENGINE_NETFILTER.into(), ..Default::default() }].into(), ..Default::default() };
    assert!(plugin_required_host_features(&plugin).contains(&"dataplane.netfilter_pipeline.v1".to_string()));
}

// TestApplyPluginHookBindingsDoesNotInjectInterfacesIntoNetfilterHook.
#[test]
fn apply_plugin_hook_bindings_does_not_inject_interfaces_into_netfilter_hook() {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let dir = std::env::temp_dir().join(format!("veer-app-netfilter-bindings-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = veer_store::init_db(&dir.join("test.db").to_string_lossy()).unwrap();
    veer_store::add_plugin_record(
        &db,
        &veer_store::PluginRecord {
            plugin_id: "firewall".into(),
            resource_id: PLUGIN_HOOK_BINDINGS_RESOURCE_ID.into(),
            record_key: "nf-input".into(),
            data_json: r#"{"hook_id":"nf-input","interfaces":["eth0"]}"#.into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut plugin = LoadedPlugin {
        status: PLUGIN_STATUS_ACTIVE.into(),
        resources: vec![PluginResource { id: PLUGIN_HOOK_BINDINGS_RESOURCE_ID.into(), ..Default::default() }].into(),
        hooks: vec![PluginHook {
            id: "nf-input".into(),
            engine: PLUGIN_ENGINE_NETFILTER.into(),
            netfilter_hook: "input".into(),
            namespace: "host".into(),
            ..Default::default()
        }]
        .into(),
        ..Default::default()
    };
    plugin.set_manifest(PluginManifest { id: "firewall".into(), ..Default::default() });
    let catalog = apply_plugin_hook_bindings_from_db(PluginCatalog { plugins: vec![plugin].into(), ..Default::default() }, Some(&db));
    assert_eq!(catalog.plugins[0].hooks.len(), 1);
    assert!(catalog.plugins[0].hooks[0].interfaces.is_empty());
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
