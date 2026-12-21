//! Ports of the catalog loader cases of plugin_runtime_test.go
//! (TestLoadPluginCatalog*, TestReadPluginControlScriptRejectsChangeAfterCatalogVerification,
//! TestPluginControlMainRejectsSymlinkEscape) and the catalog cases of
//! plugin_catalog_cache_test.go and plugin_compatibility_test.go that
//! waited for the loader. The cases that compile an eBPF object with clang
//! (TestLoadPluginCatalogAllowsLabObjectWithoutSHA256, ...ParsesBPFObjectSpec,
//! ...ReportsMissingHookProgramRef, ...RejectsHookProgramTypeMismatch) run
//! in phase 4; the Go loader's whole space of documents is compared with Go
//! in tests/plugin_catalog_fixtures.rs.

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::plugin_control_runtime::test_support::{
    load_plugin_catalog_with_control_registration_for_test as with_registration, open_test_db, plugins_enabled_test_config, set_test_plugin_control_sha,
    test_sha256_hex, write_plugin_control_script, write_test_plugin, TempDir,
};

fn cfg_for(dir: &Path) -> Arc<Config> {
    Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.to_string_lossy().into_owned(), ..Default::default() }))
}

/// Go TestLoadPluginCatalogDefaultsToBuiltinVeerOnly.
#[test]
fn defaults_to_builtin_veer_only() {
    let dir = TempDir::new();
    let catalog = load_plugin_catalog(Some(&Config { plugins_dir: dir.join("missing"), ..Default::default() }));
    assert!(!catalog.external_plugins_enabled);
    assert!(catalog.runtime.builtin_pipeline_id == BUILTIN_PLUGIN_PIPELINE_ID && !catalog.runtime.external_dataplane_attach);
    assert_eq!(catalog.runtime.core_priority, PLUGIN_PIPELINE_CORE_PRIORITY);
    assert_eq!(catalog.runtime.external_dataplane_engines.join(","), "tc,xdp,netfilter");
    assert!(catalog.runtime.registration_only_engines.is_empty());
    assert_eq!(catalog.runtime.stability_levels.join(","), "lab,preview,stable,deprecated");
    assert_eq!(catalog.plugins.len(), 1);
    let plugin = &catalog.plugins[0];
    assert!(plugin.id() == BUILTIN_PLUGIN_ID && plugin.status == PLUGIN_STATUS_BUILTIN && plugin.builtin);
    assert_eq!(plugin.plugin_manifest__stability, PLUGIN_STABILITY_STABLE);
    assert!(plugin.runtime.mode == PLUGIN_RUNTIME_MODE_BUILTIN && plugin.runtime.attached && plugin.runtime.attachable);
    assert_eq!(plugin.hooks[0].priority, PLUGIN_PIPELINE_CORE_PRIORITY);
    // Go's JSON of the built-in entry (nil slices omitted, empty kernel
    // release left out off Linux).
    let json = String::from_utf8(veer_gocompat::json::marshal(plugin).unwrap()).unwrap();
    assert!(json.starts_with(r#"{"api_version":"v1","id":"veer_core","name":"Veer Core","version":"builtin","description":"Built-in logical pipeline for the Veer TC/XDP dataplane.","kind":"pipeline","stability":"stable","builtin":true,"capabilities":["port_forward""#), "{json}");
}

/// Go TestLoadPluginCatalogSkipsNonPluginSubdirectories.
#[test]
fn skips_non_plugin_subdirectories() {
    let dir = TempDir::new();
    std::fs::create_dir(dir.0.join("include")).unwrap();
    std::fs::write(dir.0.join("include").join("helper.h"), "#pragma once\n").unwrap();
    std::fs::write(dir.0.join("loose-file"), "x").unwrap();
    write_test_plugin(&dir.0, "packet_observer", r#"{"api_version":"v1","id":"packet_observer","name":"Packet Observer","version":"0.1.0"}"#);
    let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
    assert_eq!(catalog.plugins.len(), 2, "plugins = {:?}", catalog.plugins.iter().map(|p| p.id().to_string()).collect::<Vec<_>>());
    for plugin in catalog.plugins.iter() {
        assert!(!plugin.id().starts_with("invalid-") && plugin.source != "include", "catalog included non-plugin directory: {}", plugin.id());
    }
    assert_eq!(catalog.plugins[1].source, "packet_observer");
}

/// Go TestLoadPluginCatalogLoadsExternalPlugin.
#[test]
fn loads_external_plugin() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "packet_observer",
        r#"{"api_version":"v1","id":"packet_observer","name":"Packet Observer","version":"0.1.0","kind":"pipeline","control":{"main":"control.js","permissions":["plugin.register","ui"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "packet_observer",
        "\nplugin.capabilities(['observe', 'observe']);\nplugin.pipelineNode({id: 'vtap0'});\nui.register({static_dir: 'ui', entry: 'index.html'});\n",
    );
    let catalog = with_registration(&cfg_for(&dir.0));
    assert_eq!(catalog.plugins.len(), 2);
    let plugin = &catalog.plugins[1];
    assert!(plugin.id() == "packet_observer" && plugin.status == PLUGIN_STATUS_ACTIVE, "external plugin = {} {} {}", plugin.id(), plugin.status, plugin.error);
    assert_eq!(plugin.plugin_manifest__stability, PLUGIN_STABILITY_LAB);
    assert!(plugin.runtime.mode == PLUGIN_RUNTIME_MODE_REGISTERED && !plugin.runtime.attachable && !plugin.runtime.attached);
    assert_eq!(plugin.asset_base_path, "/api/plugins/packet_observer/assets/");
    assert_eq!(plugin.capabilities.to_vec(), vec!["observe".to_string()]);
    assert!(plugin.virtual_interfaces.len() == 1 && plugin.virtual_interfaces[0].r#type == "pipeline");
}

/// Go TestLoadPluginCatalogReportsInvalidPlugin.
#[test]
fn reports_invalid_plugin() {
    let dir = TempDir::new();
    std::fs::create_dir_all(dir.0.join("bad")).unwrap();
    std::fs::write(dir.0.join("bad").join(PLUGIN_MANIFEST_FILE), r#"{"id":"veer_core","name":"bad","version":"0.1.0"}"#).unwrap();
    let catalog = with_registration(&cfg_for(&dir.0));
    assert_eq!(catalog.plugins.len(), 2);
    let plugin = &catalog.plugins[1];
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("reserved"), "invalid plugin = {} {}", plugin.status, plugin.error);
    assert_eq!(plugin.runtime.mode, PLUGIN_RUNTIME_MODE_INVALID);
    assert_eq!((plugin.id(), plugin.source.as_str(), plugin.plugin_manifest__name.as_str()), ("invalid-1", "bad", "bad"));
}

fn single(catalog: &PluginCatalog) -> &LoadedPlugin {
    assert_eq!(catalog.plugins.len(), 2, "want builtin + one plugin");
    &catalog.plugins[1]
}

/// Go TestLoadPluginCatalogReportsObjectHashMismatch.
#[test]
fn reports_object_hash_mismatch() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "bad_hash",
        r#"{"api_version":"v1","id":"bad_hash","name":"Bad Hash","version":"0.1.0","kind":"pipeline","control":{"main":"control.js","permissions":["ebpf.load"]}}"#,
    );
    write_plugin_control_script(&dir.0, "bad_hash", &format!("\nebpf.loadObject({{\n  id: 'observer',\n  path: 'observer.o',\n  sha256: '{}'\n}});\n", test_sha256_hex("different object")));
    let catalog = with_registration(&cfg_for(&dir.0));
    let plugin = single(&catalog);
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("sha256 mismatch"), "plugin = {} {}", plugin.status, plugin.error);
    assert!(plugin.asset_base_path.is_empty());
}

/// Go TestLoadPluginCatalogRejectsStableObjectWithoutSHA256.
#[test]
fn rejects_stable_object_without_sha256() {
    for stability in [PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_PREVIEW] {
        let dir = TempDir::new();
        let plugin_dir = dir.0.join("trusted_pipe");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join("observer.o"), "not an elf; sha gate should fail first").unwrap();
        std::fs::write(
            plugin_dir.join(PLUGIN_MANIFEST_FILE),
            format!(r#"{{"api_version":"v1","id":"trusted_pipe","name":"Trusted Pipe","version":"1.0.0","kind":"pipeline","stability":"{stability}","control":{{"main":"control.js","permissions":["ebpf.load"]}}}}"#),
        )
        .unwrap();
        write_plugin_control_script(&dir.0, "trusted_pipe", "\nebpf.loadObject({id:'observer', path:'observer.o'});\n");
        set_test_plugin_control_sha(&dir.0, "trusted_pipe");
        let catalog = with_registration(&cfg_for(&dir.0));
        let plugin = single(&catalog);
        assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("sha256 is required"), "{stability}: plugin = {} {}", plugin.status, plugin.error);
    }
}

/// Go TestLoadPluginCatalogRejectsStableControlWithoutSHA256.
#[test]
fn rejects_stable_control_without_sha256() {
    for stability in [PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_PREVIEW] {
        let dir = TempDir::new();
        write_test_plugin(
            &dir.0,
            "trusted_control",
            &format!(r#"{{"api_version":"v1","id":"trusted_control","name":"Trusted Control","version":"1.0.0","kind":"control","stability":"{stability}","control":{{"main":"control.js","permissions":["kv"]}}}}"#),
        );
        write_plugin_control_script(&dir.0, "trusted_control", "function onAction() { return {ok: true}; }");
        let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
        let plugin = single(&catalog);
        assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("control.sha256 is required"), "{stability}: {}", plugin.error);
        assert_eq!(plugin.runtime.mode, PLUGIN_RUNTIME_MODE_INVALID);
        assert!(plugin.control_main_path.is_empty());
    }
}

/// Go TestLoadPluginCatalogReportsControlHashMismatch.
#[test]
fn reports_control_hash_mismatch() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "bad_control_hash",
        &format!(
            r#"{{"api_version":"v1","id":"bad_control_hash","name":"Bad Control Hash","version":"1.0.0","kind":"control","stability":"stable","control":{{"main":"control.js","sha256":"{}","permissions":["kv"]}}}}"#,
            test_sha256_hex("different control")
        ),
    );
    write_plugin_control_script(&dir.0, "bad_control_hash", "function onAction() { return {ok: true}; }");
    let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
    let plugin = single(&catalog);
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("control.sha256 mismatch"), "{}", plugin.error);
}

/// Go TestLoadPluginCatalogAllowsLabControlWithoutSHA256.
#[test]
fn allows_lab_control_without_sha256() {
    let dir = TempDir::new();
    let source = "function onAction() { return {ok: true}; }";
    write_test_plugin(
        &dir.0,
        "lab_control",
        r#"{"api_version":"v1","id":"lab_control","name":"Lab Control","version":"0.1.0","kind":"control","stability":"lab","control":{"main":"control.js","permissions":["kv"]}}"#,
    );
    write_plugin_control_script(&dir.0, "lab_control", source);
    let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
    let plugin = single(&catalog);
    assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "{}", plugin.error);
    assert_eq!(plugin.control().unwrap().resolved_sha256, test_sha256_hex(source));
    assert!(!plugin.control_digest.is_empty() && !plugin.source_fingerprint.is_empty());
}

/// Go TestReadPluginControlScriptRejectsChangeAfterCatalogVerification.
#[test]
fn read_control_script_rejects_change_after_catalog_verification() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "changed_control",
        r#"{"api_version":"v1","id":"changed_control","name":"Changed Control","version":"0.1.0","kind":"control","stability":"lab","control":{"main":"control.js"}}"#,
    );
    write_plugin_control_script(&dir.0, "changed_control", r#"exports.value = "catalog";"#);
    let plugin = load_plugin_from_dir(&dir.join("changed_control"), "changed_control").expect("loadPluginFromDir");
    write_plugin_control_script(&dir.0, "changed_control", r#"exports.value = "changed";"#);
    let err = crate::plugin_control_runtime::read_plugin_control_script(&plugin).expect_err("changed control rejection");
    assert!(format!("{err:#}").contains("sha256 changed after catalog verification"), "{err:#}");
}

/// Go TestLoadPluginCatalogRejectsStableUIWithoutSHA256.
#[test]
fn rejects_stable_ui_without_sha256() {
    for stability in [PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_PREVIEW] {
        let dir = TempDir::new();
        write_test_plugin(
            &dir.0,
            "trusted_ui",
            &format!(r#"{{"api_version":"v1","id":"trusted_ui","name":"Trusted UI","version":"1.0.0","kind":"ui","stability":"{stability}","control":{{"main":"control.js","permissions":["ui"]}}}}"#),
        );
        write_plugin_control_script(&dir.0, "trusted_ui", "\nui.register({static_dir: 'ui', entry: 'index.html'});\n");
        set_test_plugin_control_sha(&dir.0, "trusted_ui");
        let catalog = with_registration(&cfg_for(&dir.0));
        let plugin = single(&catalog);
        assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("ui.sha256 is required"), "{stability}: {} {}", plugin.status, plugin.error);
    }
}

/// Go TestLoadPluginCatalogReportsUIHashMismatch.
#[test]
fn reports_ui_hash_mismatch() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "bad_ui_hash",
        r#"{"api_version":"v1","id":"bad_ui_hash","name":"Bad UI Hash","version":"1.0.0","kind":"ui","stability":"stable","control":{"main":"control.js","permissions":["ui"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "bad_ui_hash",
        &format!("\nui.register({{\n  static_dir: 'ui',\n  entry: 'index.html',\n  sha256: '{}'\n}});\n", test_sha256_hex("different ui")),
    );
    set_test_plugin_control_sha(&dir.0, "bad_ui_hash");
    let catalog = with_registration(&cfg_for(&dir.0));
    let plugin = single(&catalog);
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("ui.sha256 mismatch"), "{} {}", plugin.status, plugin.error);
}

/// Go TestLoadPluginCatalogAllowsLabUIWithoutSHA256.
#[test]
fn allows_lab_ui_without_sha256() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "lab_ui",
        r#"{"api_version":"v1","id":"lab_ui","name":"Lab UI","version":"0.1.0","kind":"ui","stability":"lab","control":{"main":"control.js","permissions":["ui"]}}"#,
    );
    write_plugin_control_script(&dir.0, "lab_ui", "\nui.register({static_dir: 'ui', entry: 'index.html'});\n");
    let catalog = with_registration(&cfg_for(&dir.0));
    let plugin = single(&catalog);
    assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "{}", plugin.error);
    assert_eq!(plugin.ui.as_ref().map(|ui| ui.resolved_sha256.clone()).unwrap_or_default(), test_sha256_hex("plugin asset ok"));
}

/// Go TestLoadPluginCatalogRejectsObjectPathTraversal.
#[test]
fn rejects_object_path_traversal() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "bad_path",
        r#"{"api_version":"v1","id":"bad_path","name":"Bad Path","version":"0.1.0","kind":"pipeline","control":{"main":"control.js","permissions":["ebpf.load"]}}"#,
    );
    write_plugin_control_script(&dir.0, "bad_path", "\nebpf.loadObject({id: 'observer', path: '../observer.o'});\n");
    let catalog = with_registration(&cfg_for(&dir.0));
    let plugin = single(&catalog);
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("path traversal"), "{} {}", plugin.status, plugin.error);
}

/// Go TestLoadPluginCatalogRejectsManifestSymlinkEscape.
#[cfg(unix)]
#[test]
fn rejects_manifest_symlink_escape() {
    let dir = TempDir::new();
    let plugin_dir = dir.0.join("bad_manifest_link");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let outside = dir.0.join("outside-plugin.json");
    std::fs::write(&outside, r#"{"id":"bad_manifest_link","name":"Bad Manifest Link","version":"0.1.0"}"#).unwrap();
    std::os::unix::fs::symlink(&outside, plugin_dir.join(PLUGIN_MANIFEST_FILE)).unwrap();
    let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
    let plugin = single(&catalog);
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("plugin.json escapes plugin root"), "{} {}", plugin.status, plugin.error);
}

/// Go TestPluginControlMainRejectsSymlinkEscape.
#[cfg(unix)]
#[test]
fn control_main_rejects_symlink_escape() {
    let dir = TempDir::new();
    let outside = dir.0.join("outside.js");
    std::fs::write(&outside, "exports.onAction = function () {};").unwrap();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["kv"]}}"#,
    );
    let link = dir.0.join("control_plugin").join("control.js");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let plugin = load_plugin_from_dir(&dir.join("control_plugin"), "control_plugin").expect("loadPluginFromDir");
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("control.main escapes plugin root"), "{} {}", plugin.status, plugin.error);
}

#[test]
fn duplicate_ids_and_load_errors() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "a_first", r#"{"api_version":"v1","id":"dup","name":"First","version":"1.0.0"}"#);
    write_test_plugin(&dir.0, "b_second", r#"{"api_version":"v1","id":"dup","name":"Second","version":"1.0.0"}"#);
    std::fs::create_dir(dir.0.join("c_broken")).unwrap();
    std::fs::write(dir.0.join("c_broken").join(PLUGIN_MANIFEST_FILE), "{not json").unwrap();
    let catalog = load_plugin_catalog(Some(&cfg_for(&dir.0)));
    let entries: Vec<(String, String, String)> =
        catalog.plugins.iter().skip(1).map(|plugin| (plugin.id().to_string(), plugin.source.clone(), plugin.status.clone())).collect();
    assert_eq!(
        entries,
        vec![
            ("dup".to_string(), "a_first".to_string(), PLUGIN_STATUS_ACTIVE.to_string()),
            ("dup".to_string(), "b_second".to_string(), PLUGIN_STATUS_ERROR.to_string()),
            ("invalid-1".to_string(), "c_broken".to_string(), PLUGIN_STATUS_ERROR.to_string()),
        ]
    );
    assert_eq!(catalog.plugins[2].error, r#"duplicate plugin id "dup""#);
    assert!(catalog.plugins[3].error.starts_with("decode manifest: "), "{}", catalog.plugins[3].error);
}

#[test]
fn enabled_states_disable_plugins_and_report_usage() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "alpha", r#"{"api_version":"v1","id":"alpha","name":"Alpha","version":"1.0.0"}"#);
    write_test_plugin(&dir.0, "beta", r#"{"api_version":"v1","id":"beta","name":"Beta","version":"1.0.0"}"#);
    let db = open_test_db();
    veer_store::set_plugin_enabled(&db.db, "beta", false).unwrap();
    veer_store::set_plugin_enabled(&db.db, "alpha", true).unwrap();
    let catalog = load_plugin_catalog_with_state(Some(&cfg_for(&dir.0)), Some(&db.db as &dyn veer_store::RuleStore));
    let states: Vec<(String, bool, String)> = catalog.plugins.iter().map(|plugin| (plugin.id().to_string(), plugin.enabled, plugin.status.clone())).collect();
    assert_eq!(
        states,
        vec![
            (BUILTIN_PLUGIN_ID.to_string(), true, PLUGIN_STATUS_BUILTIN.to_string()),
            ("alpha".to_string(), true, PLUGIN_STATUS_ACTIVE.to_string()),
            ("beta".to_string(), false, PLUGIN_STATUS_DISABLED.to_string()),
        ]
    );
    assert_eq!(catalog.plugins[2].runtime.reason, "plugin is disabled");
    // The database usage is reported for every external plugin.
    assert!(catalog.plugins[1].resource_usage.is_some());
    // Without the usage scan (the cache's path).
    let catalog = apply_plugin_enabled_states_from_db(load_plugin_catalog(Some(&cfg_for(&dir.0))), Some(&db.db as &dyn veer_store::RuleStore));
    assert!(catalog.plugins[1].resource_usage.is_none() && !catalog.plugins[2].enabled);
}

#[test]
fn capabilities_follow_the_config() {
    let none = plugin_runtime_capabilities(None);
    assert!(!none.exec_enabled && none.require_signed_packages && none.minimum_sandbox_level == PLUGIN_SANDBOX_LEVEL_FULL);
    let cfg = Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_dataplane_setting: Some(Box::new(true)),
        plugins_remote_install_enabled: true,
        plugins_min_sandbox_level: "Partial".into(),
        ..Default::default()
    };
    // The retired switch: plugins are installed on the host only, and may exec.
    let caps = plugin_runtime_capabilities(Some(&cfg));
    assert!(caps.external_dataplane_attach && !caps.remote_install_enabled && caps.exec_enabled);
    assert_eq!(caps.minimum_sandbox_level, PLUGIN_SANDBOX_LEVEL_PARTIAL);
    assert_eq!(caps.features.len(), crate::plugin_compatibility::PLUGIN_RUNTIME_FEATURES.len());
    assert_eq!(caps.limitations.len(), PLUGIN_RUNTIME_LIMITATIONS.len());
}

#[test]
fn load_error_entries() {
    let plugin = plugin_load_error("plugins", "", " read plugin directory: boom ");
    assert_eq!((plugin.id(), plugin.plugin_manifest__name.as_str(), plugin.error.as_str()), ("plugins", "plugins", "read plugin directory: boom"));
    let plugin = plugin_load_error("Not Valid!", "src", "x");
    assert_eq!((plugin.id(), plugin.plugin_manifest__name.as_str()), ("invalid", "src"));
    assert!(plugin.enabled && plugin.status == PLUGIN_STATUS_ERROR && plugin.runtime.mode == PLUGIN_RUNTIME_MODE_INVALID);
}
