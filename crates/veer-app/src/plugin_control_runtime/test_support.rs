//! The plugin test harness (Go's helpers in plugin_runtime_test.go and
//! plugin_test_config_test.go): test plugins on disk, a loader for them,
//! and runtime helpers. Later groups port their JS-driven Go tests on it.
//!
//! [`test_catalog`] is the real catalog loader (3c-3's
//! `load_plugin_catalog_with_state`); the control-registration loader
//! (3c-10's) routes to it under `cfg(test)` until 3c-10 lands, so its
//! catalog has no registered surfaces.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json::{self, GoValue};
use veer_store::Db;

use super::{new_plugin_control_manager, PluginControlControllers, PluginControlManager};
use crate::model::{Config, LoadedPlugin, PluginCatalog};
use crate::plugin_manifest::pending::{PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR};
use crate::plugin_manifest::PLUGIN_MANIFEST_RUNTIME_FIELDS;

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

/// Go `kernelHelperTestELF`: a minimal ELF64 relocatable for `machine` (62
/// for x86-64, 247 for eBPF) with the given sections.
pub fn test_elf(machine: u16, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let mut names = vec![0u8];
    let mut name_offsets = Vec::new();
    for (name, _) in sections {
        name_offsets.push(names.len() as u32);
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    let shstrtab_name = names.len() as u32;
    names.extend_from_slice(b".shstrtab\0");

    let mut body = vec![0u8; 64];
    let mut offsets = Vec::new();
    for (_, data) in sections {
        offsets.push(body.len() as u64);
        body.extend_from_slice(data);
    }
    let names_offset = body.len() as u64;
    body.extend_from_slice(&names);
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let section_headers = body.len() as u64;
    let mut write_header = |name: u32, kind: u32, offset: u64, size: usize| {
        body.extend_from_slice(&name.to_le_bytes());
        body.extend_from_slice(&kind.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // flags
        body.extend_from_slice(&0u64.to_le_bytes()); // addr
        body.extend_from_slice(&offset.to_le_bytes());
        body.extend_from_slice(&(size as u64).to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // link
        body.extend_from_slice(&0u32.to_le_bytes()); // info
        body.extend_from_slice(&1u64.to_le_bytes()); // addralign
        body.extend_from_slice(&0u64.to_le_bytes()); // entsize
    };
    write_header(0, 0, 0, 0); // SHT_NULL
    for (i, (_, data)) in sections.iter().enumerate() {
        write_header(name_offsets[i], 1, offsets[i], data.len()); // SHT_PROGBITS
    }
    write_header(shstrtab_name, 3, names_offset, names.len()); // SHT_STRTAB

    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    header.extend_from_slice(&machine.to_le_bytes());
    header.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    header.extend_from_slice(&0u64.to_le_bytes()); // entry
    header.extend_from_slice(&0u64.to_le_bytes()); // phoff
    header.extend_from_slice(&section_headers.to_le_bytes());
    header.extend_from_slice(&0u32.to_le_bytes()); // flags
    header.extend_from_slice(&64u16.to_le_bytes()); // ehsize
    header.extend_from_slice(&0u16.to_le_bytes()); // phentsize
    header.extend_from_slice(&0u16.to_le_bytes()); // phnum
    header.extend_from_slice(&64u16.to_le_bytes()); // shentsize
    header.extend_from_slice(&((sections.len() + 2) as u16).to_le_bytes());
    header.extend_from_slice(&((sections.len() + 1) as u16).to_le_bytes());
    body[..64].copy_from_slice(&header);
    body
}

/// The catalog of `cfg.plugins_dir` with the database's enabled states
/// (Go `loadPluginCatalogWithState`).
pub fn test_catalog(cfg: &Config, db: Option<&Db>) -> PluginCatalog {
    crate::plugin_runtime::load_plugin_catalog_with_state(Some(cfg), db.map(|db| db as &dyn veer_store::RuleStore))
}

/// Go `setTestPluginControlSHA`: the control script's sha256 written into
/// the manifest.
pub fn set_test_plugin_control_sha(plugins_dir: &Path, name: &str) {
    let manifest_path = plugins_dir.join(name).join("plugin.json");
    let data = std::fs::read(&manifest_path).expect("read plugin.json");
    let mut doc: BTreeMap<String, GoValue> = json::from_slice(&data).expect("decode plugin.json");
    let mut control = match doc.remove("control") {
        Some(GoValue::Object(control)) => control,
        _ => BTreeMap::from([("main".to_string(), GoValue::String("control.js".to_string()))]),
    };
    if control.contains_key("library") {
        doc.insert("control".to_string(), GoValue::Object(control));
        return;
    }
    let mut main = control.get("main").map(|main| main.sprint().trim().to_string()).unwrap_or_default();
    if main.is_empty() {
        main = "control.js".to_string();
        control.insert("main".to_string(), GoValue::String(main.clone()));
    }
    let sum = crate::plugin_object::sha256_file(&plugins_dir.join(name).join(&main).to_string_lossy()).expect("sha256 of control.main");
    control.insert("sha256".to_string(), GoValue::String(sum));
    doc.insert("control".to_string(), GoValue::Object(control));
    std::fs::write(&manifest_path, json::marshal_indent(&GoValue::Object(doc), "", "  ").expect("encode plugin.json")).expect("write plugin.json");
}

/// Go `testSHA256Hex`.
pub fn test_sha256_hex(value: &str) -> String {
    crate::plugin_object::sha256_hex(value.as_bytes())
}

/// Go `loadPluginCatalogWithControlRegistration` (plugin_dataplane.go,
/// 3c-10's) for the tests: the catalog with every executable plugin
/// registered in a throwaway runtime and its surface applied, then Go's
/// global map budget.
pub fn load_plugin_catalog_with_control_registration_for_test(cfg: &Arc<Config>) -> PluginCatalog {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog(Some(cfg));
    apply_plugin_control_registration_surfaces_for_test(&mut catalog, cfg);
    catalog
}

/// Go `applyPluginControlRegistrationSurfaces` (plugin_dataplane.go, 3c-10's)
/// for the tests; see [`load_plugin_catalog_with_control_registration_for_test`].
pub fn apply_plugin_control_registration_surfaces_for_test(catalog: &mut PluginCatalog, cfg: &Config) {
    use crate::plugin_compatibility::{current_plugin_host_environment, plugin_catalog_execution_indexes, resolve_plugin_catalog_relationships};
    let Some(rt) = new_plugin_control_manager(None, Some(Arc::new(cfg.clone())), PluginControlControllers::default()) else { return };
    for index in plugin_catalog_execution_indexes(catalog) {
        let plugin = catalog.plugins[index].clone();
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.control_main_path.is_empty() {
            continue;
        }
        if !crate::plugin_control::plugin_control_registration_allowed(&plugin).0 {
            continue;
        }
        match rt.run_plugin_control_with_surface(&plugin, super::PluginControlEvent::kind("register"), true) {
            Err(err) => {
                let entry = &mut catalog.plugins[index];
                entry.status = PLUGIN_STATUS_ERROR.to_string();
                entry.runtime = crate::plugin_runtime::invalid_plugin_runtime_state();
                entry.error = format!("{err:#}");
                entry.static_dir.clear();
                entry.asset_base_path.clear();
                *catalog = resolve_plugin_catalog_relationships(std::mem::take(catalog), &current_plugin_host_environment());
            }
            Ok(surface) => {
                super::pending::apply_plugin_runtime_surface(&mut catalog.plugins[index], &surface);
                if catalog.plugins[index].status != PLUGIN_STATUS_ACTIVE {
                    *catalog = resolve_plugin_catalog_relationships(std::mem::take(catalog), &current_plugin_host_environment());
                }
            }
        }
    }
    let _ = rt.close_runtime();
    crate::plugin_resource_limits::enforce_plugin_catalog_global_resource_limits(catalog);
    *catalog = resolve_plugin_catalog_relationships(std::mem::take(catalog), &current_plugin_host_environment());
}

/// The hook of the pending control-registration loader (3c-10's
/// `loadPluginCatalogWithControlRegistrationAndState`): the catalog with
/// the stored states and the registration surfaces, then the relationships
/// resolved again (Go `resolvePluginCatalogAfterRuntimeSurfaces`).
pub fn test_catalog_override(cfg: &Config, db: Option<&Db>) -> Option<PluginCatalog> {
    let mut catalog = test_catalog(cfg, db);
    apply_plugin_control_registration_surfaces_for_test(&mut catalog, cfg);
    crate::plugin_compatibility::clear_plugin_resolution_errors(&mut catalog);
    Some(crate::plugin_compatibility::resolve_plugin_catalog_relationships(catalog, &crate::plugin_compatibility::current_plugin_host_environment()))
}

/// Go `loadTestPluginByID`: the catalog reconciled in a throwaway runtime,
/// the registered surface applied, the plugin active.
pub fn load_test_plugin_by_id(cfg: &Arc<Config>, id: &str) -> LoadedPlugin {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog(Some(cfg));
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


/// Go's test hosts `&pluginControlHost{vm: hv.New(), db: runtime.db, cfg:
/// runtime.cfg, runtime: runtime, plugin: plugin, workerVM: worker}` after
/// `install()`: a host bound to the runtime outside any handler. It is
/// built through a throwaway VM (stopped at once), then given `plugin` and
/// taken out of the registration phase.
pub fn runtime_test_host(rt: &Arc<PluginControlManager>, plugin: &LoadedPlugin, worker: bool) -> Arc<super::PluginControlHost> {
    let mut keyed = plugin.clone();
    if keyed.control_main_path.is_empty() {
        keyed.control_main_path = "unused".to_string();
    }
    let control = keyed.plugin_manifest__control.get_or_insert_with(Default::default);
    if control.resolved_sha256.is_empty() {
        control.resolved_sha256 = "0".repeat(64);
    }
    let (mode, worker_name) = if worker { ("worker", "test") } else { ("control", "") };
    let vm = super::PluginControlVM::new(rt, plugin.id(), "k", mode, worker_name);
    let host = super::PluginControlHost::new_for_vm(&vm, rt, &keyed).expect("bind the test host");
    vm.stop_vm();
    host.set_plugin(plugin.clone());
    host.set_registration_phase(false);
    host
}

/// Go `pluginByIDForTest`.
pub fn plugin_by_id_for_test(catalog: &PluginCatalog, id: &str) -> LoadedPlugin {
    catalog.plugins.iter().find(|plugin| plugin.id() == id).cloned().unwrap_or_else(|| panic!("plugin {id} not found in catalog"))
}

/// Go `pluginWithRuntimeSurfaceForTest`: the plugin with its registered
/// surface applied.
pub fn plugin_with_runtime_surface_for_test(plugin: &LoadedPlugin) -> LoadedPlugin {
    if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.control_main_path.is_empty() {
        return plugin.clone();
    }
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default())
        .expect("plugins are enabled");
    let surface = rt
        .run_plugin_control_with_surface(plugin, super::PluginControlEvent::kind("register"), true)
        .unwrap_or_else(|err| panic!("register plugin {} runtime surface: {err:#}", plugin.id()));
    let _ = rt.close_runtime();
    let mut out = plugin.clone();
    super::pending::apply_plugin_runtime_surface(&mut out, &surface);
    out
}

/// Go `pluginActionByIDForTest`.
pub fn plugin_action_by_id_for_test(plugin: &LoadedPlugin, id: &str) -> crate::model::PluginAction {
    if let Some(action) = plugin.actions.iter().find(|action| action.id == id) {
        return action.clone();
    }
    let plugin = plugin_with_runtime_surface_for_test(plugin);
    plugin.actions.iter().find(|action| action.id == id).cloned().unwrap_or_else(|| panic!("plugin {} action {id} not found", plugin.id()))
}

/// Go `loadPluginCatalogWithControlRegistrationAndState` (3c-10's) for the
/// tests: the stored states, the registered surfaces, the relationships
/// resolved again.
pub fn load_plugin_catalog_with_control_registration_and_state_for_test(cfg: &Config, db: &Db) -> PluginCatalog {
    super::pending::load_plugin_catalog_with_control_registration_and_state(Some(cfg), Some(db))
}

/// Waits until `check` holds (polling every 10 ms) or panics with `what`.
pub fn wait_until(what: &str, timeout: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}
