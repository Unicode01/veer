//! The plugin test harness (Go's helpers in plugin_runtime_test.go and
//! plugin_test_config_test.go): test plugins on disk, a loader for them,
//! and runtime helpers. Later groups port their JS-driven Go tests on it.
//!
//! The catalog loader is 3c-3's; until it lands, [`test_catalog`] stands
//! in for it in the crate's tests (`load_plugin_catalog_with_state` and
//! the control-registration loader route here under `cfg(test)`): it reads
//! each plugin directory's manifest with 3c-1's decoder, normalises it,
//! and sets what Go's scan sets (root, control path, status, limits,
//! enabled state from the database). It does not verify hashes, objects
//! or UI assets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json::{self, GoValue};
use veer_store::Db;

use super::{new_plugin_control_manager, PluginControlControllers, PluginControlManager};
use crate::model::{Config, LoadedPlugin, PluginCatalog};
use crate::plugin_manifest::pending::{PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_DISABLED, PLUGIN_STATUS_ERROR};
use crate::plugin_manifest::{normalize_plugin_manifest, unmarshal_plugin_manifest, PLUGIN_MANIFEST_RUNTIME_FIELDS};

pub use crate::db::test_support::{open_test_db, TempDir, TestDb};

/// Go `pluginsEnabledTestConfig`.
pub fn plugins_enabled_test_config(mut cfg: Config) -> Config {
    if cfg.plugins_enabled_setting.is_none() {
        cfg.plugins_enabled_setting = Some(Box::new(true));
    }
    if cfg.plugins_min_sandbox_level.is_empty() {
        cfg.plugins_min_sandbox_level = "none".to_string();
    }
    if cfg.plugins_require_signed.is_none() {
        cfg.plugins_require_signed = Some(Box::new(false));
    }
    if cfg.plugin_admin_token.is_empty() {
        cfg.plugin_admin_token = "test-plugin-admin".to_string();
    }
    cfg
}

/// A plugins-enabled config for a plugins directory, as an `Arc`.
pub fn test_config(plugins_dir: &Path) -> Arc<Config> {
    Arc::new(plugins_enabled_test_config(Config { plugins_dir: plugins_dir.to_string_lossy().into_owned(), ..Default::default() }))
}

/// A control runtime as Go's `newPluginControlRuntime(db, cfg, nil)`.
pub fn new_test_runtime(db: &Db, cfg: &Arc<Config>) -> Arc<PluginControlManager> {
    new_plugin_control_manager(Some(db.clone()), Some(cfg.clone()), PluginControlControllers::default()).expect("plugins are enabled")
}

/// Go `writeTestPlugin`: the manifest without its runtime-owned fields,
/// which become a registration prelude of the control script (and a
/// default `control.js` exporting `onReconcile`).
pub fn write_test_plugin(plugins_dir: &Path, name: &str, manifest: &str) {
    let plugin_dir = plugins_dir.join(name);
    let ui_dir = plugin_dir.join("ui");
    std::fs::create_dir_all(&ui_dir).expect("create plugin dir");
    let (clean_manifest, prelude) = test_plugin_manifest_and_registration_prelude(manifest);
    std::fs::write(plugin_dir.join("plugin.json"), clean_manifest).expect("write manifest");
    if !prelude.is_empty() {
        std::fs::write(plugin_dir.join(".runtime-register.js"), &prelude).expect("write prelude");
        std::fs::write(plugin_dir.join("control.js"), format!("{prelude}\nexports.onReconcile = function () {{}};\n")).expect("write control.js");
    }
    std::fs::write(ui_dir.join("index.html"), "plugin asset ok").expect("write index.html");
    std::fs::write(ui_dir.join("asset.txt"), "plugin asset ok").expect("write asset.txt");
    std::fs::write(plugin_dir.join("observer.o"), "fake ebpf object").expect("write observer.o");
}

/// Go `testPluginManifestAndRegistrationPrelude`.
fn test_plugin_manifest_and_registration_prelude(manifest: &str) -> (String, String) {
    let mut doc: BTreeMap<String, GoValue> = json::from_slice(manifest.as_bytes()).expect("decode test manifest");
    let mut surface: BTreeMap<String, GoValue> = BTreeMap::new();
    for field in PLUGIN_MANIFEST_RUNTIME_FIELDS {
        if let Some(value) = doc.remove(*field) {
            surface.insert(field.to_string(), value);
        }
    }
    if !surface.is_empty() {
        let mut control = match doc.remove("control") {
            Some(GoValue::Object(control)) => control,
            _ => BTreeMap::from([("main".to_string(), GoValue::String("control.js".to_string()))]),
        };
        if control.get("main").map(|main| main.sprint()).unwrap_or_default().trim().is_empty() {
            control.insert("main".to_string(), GoValue::String("control.js".to_string()));
        }
        let mut permissions: Vec<String> = match control.get("permissions") {
            Some(GoValue::Array(items)) => items.iter().map(|item| item.sprint().trim().to_string()).filter(|item| !item.is_empty()).collect(),
            _ => Vec::new(),
        };
        if ["capabilities", "virtual_interfaces", "resources", "actions", "services"].iter().any(|field| surface.contains_key(*field)) {
            permissions.push("plugin.register".to_string());
        }
        if surface.contains_key("objects") {
            permissions.push("ebpf.load".to_string());
        }
        if surface.contains_key("hooks") {
            permissions.push("hook.attach".to_string());
        }
        if surface.contains_key("ui") {
            permissions.push("ui".to_string());
        }
        let mut unique: Vec<String> = Vec::new();
        for permission in permissions {
            if !unique.contains(&permission) {
                unique.push(permission);
            }
        }
        control.insert("permissions".to_string(), GoValue::Array(unique.into_iter().map(GoValue::String).collect()));
        doc.insert("control".to_string(), GoValue::Object(control));
    }
    let clean = String::from_utf8(json::marshal_indent(&GoValue::Object(doc), "", "  ").expect("encode test manifest")).expect("utf8");
    if surface.is_empty() {
        return (clean, String::new());
    }
    let surface_json = String::from_utf8(json::marshal(&GoValue::Object(surface)).expect("encode surface")).expect("utf8");
    let prelude = format!(
        r#"(function () {{
  var surface = {surface_json};
  if (surface.capabilities) plugin.capabilities(surface.capabilities);
  (surface.virtual_interfaces || []).forEach(function (item) {{ plugin.virtualInterface(item); }});
  (surface.resources || []).forEach(function (item) {{ plugin.resource(item); }});
  (surface.actions || []).forEach(function (item) {{ plugin.action(item); }});
  (surface.services || []).forEach(function (item) {{ plugin.service(item); }});
  (surface.objects || []).forEach(function (item) {{ ebpf.loadObject(item); }});
  (surface.hooks || []).forEach(function (item) {{ hooks.attach(item); }});
  if (surface.ui) {{
    var uiSpec = surface.ui || {{}};
    ui.register(uiSpec);
  }}
}})();"#
    );
    (clean, prelude)
}

/// Go `writePluginControlScript`: the source after the registration
/// prelude, if the plugin has one.
pub fn write_plugin_control_script(plugins_dir: &Path, name: &str, source: &str) {
    let dir = plugins_dir.join(name);
    std::fs::create_dir_all(&dir).expect("create plugin dir");
    let source = match std::fs::read_to_string(dir.join(".runtime-register.js")) {
        Ok(prelude) if !prelude.is_empty() => format!("{prelude}\n{source}"),
        _ => source.to_string(),
    };
    std::fs::write(dir.join("control.js"), source).expect("write control.js");
}

/// One test plugin directory as Go's catalog scan would load it.
pub fn load_test_plugin_dir(dir: &Path, cfg: Option<&Config>) -> LoadedPlugin {
    let data = std::fs::read(dir.join("plugin.json")).expect("read plugin.json");
    let mut plugin = match unmarshal_plugin_manifest(&data).and_then(|mut manifest| normalize_plugin_manifest(&mut manifest).map(|_| manifest)) {
        Ok(manifest) => LoadedPlugin::from_manifest(manifest),
        Err(err) => LoadedPlugin { status: PLUGIN_STATUS_ERROR.to_string(), error: format!("{err:#}"), ..Default::default() },
    };
    plugin.root_dir = dir.to_string_lossy().into_owned();
    plugin.source = "external".to_string();
    plugin.resource_limits = crate::plugin_resource_limits::plugin_resource_limits_from_config(cfg);
    if plugin.status.is_empty() {
        plugin.status = PLUGIN_STATUS_ACTIVE.to_string();
        plugin.enabled = true;
    }
    if let Some(main) = plugin.control().map(|control| control.main.clone()).filter(|main| !main.is_empty()) {
        plugin.control_main_path = dir.join(main).to_string_lossy().into_owned();
    }
    plugin
}

/// The test stand-in for 3c-3's catalog loader over `cfg.plugins_dir`
/// (plugins sorted by id; the database's disabled states applied).
pub fn test_catalog(cfg: &Config, db: Option<&Db>) -> PluginCatalog {
    let mut plugins: Vec<LoadedPlugin> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&cfg.plugins_dir) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|entry| entry.ok()).map(|entry| entry.path()).filter(|path| path.join("plugin.json").is_file()).collect();
        dirs.sort();
        for dir in dirs {
            plugins.push(load_test_plugin_dir(&dir, Some(cfg)));
        }
    }
    if let Some(db) = db {
        for plugin in plugins.iter_mut() {
            if let Ok(Some(state)) = veer_store::plugin_state_or_nil(db, plugin.id()) {
                if !state.enabled {
                    plugin.enabled = false;
                    plugin.status = PLUGIN_STATUS_DISABLED.to_string();
                }
            }
        }
    }
    PluginCatalog { external_plugins_enabled: cfg.plugins_enabled(), directory: cfg.plugins_dir.clone(), plugins: plugins.into(), ..Default::default() }
}

/// The hook of the pending catalog loaders: the test catalog when the
/// config names a directory.
pub fn test_catalog_override(cfg: &Config, db: Option<&Db>) -> Option<PluginCatalog> {
    Some(test_catalog(cfg, db))
}

/// Go `loadTestPluginByID`: the catalog reconciled in a throwaway runtime,
/// the registered surface applied, the plugin active.
pub fn load_test_plugin_by_id(cfg: &Arc<Config>, id: &str) -> LoadedPlugin {
    let mut catalog = test_catalog(cfg, None);
    let db = open_test_db();
    let rt = new_test_runtime(&db, cfg);
    let snapshot = rt.reconcile_catalog(&catalog);
    let _ = rt.close_runtime();
    super::pending::apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == id).cloned().unwrap_or_else(|| panic!("plugin {id} not found in catalog"));
    assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "plugin {id} status = {} error={}, want active", plugin.status, plugin.error);
    plugin
}

/// Go `pluginControlVMExistsForTest` (used by the reconcile tests that
/// come with ProcessManager, 3c-10).
#[allow(dead_code)]
pub fn plugin_control_vm_exists_for_test(rt: &PluginControlManager, plugin_id: &str) -> bool {
    rt.mu.lock().control_vms.as_ref().is_some_and(|vms| vms.contains_key(plugin_id))
}

/// Go `waitForPluginRecordForTest`.
pub fn wait_for_plugin_record_for_test(db: &Db, plugin_id: &str, resource_id: &str, key: &str, timeout: Duration) -> veer_store::PluginRecord {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(record) = veer_store::get_plugin_record(db, plugin_id, resource_id, key) {
            return record;
        }
        assert!(Instant::now() < deadline, "plugin record {plugin_id}/{resource_id}/{key} did not appear");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The JSON of a kv record's data (Go tests read `record.DataJSON`).
pub fn kv_data(db: &Db, plugin_id: &str, key: &str) -> Option<String> {
    veer_store::get_plugin_record(db, plugin_id, super::PLUGIN_CONTROL_KV_RESOURCE_ID, key).ok().map(|record| record.data_json)
}

