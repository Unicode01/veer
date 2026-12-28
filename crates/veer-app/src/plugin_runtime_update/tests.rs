//! Ports of the runtime update cases of plugin_control_test.go and
//! plugin_runtime_test.go that need no kernel runtime or reconcile pass,
//! and (4c, at the end) those with Go's kernel runtime data applier fake.

use std::sync::{Arc, Mutex as StdMutex};

use super::*;
use crate::model::{PluginControl, PluginRuntimeState};
use crate::plugin_control_runtime::test_support::{load_test_plugin_by_id, open_test_db, plugins_enabled_test_config, write_test_plugin, TempDir};
use crate::plugin_runtime::{PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB};

/// Go TestPluginRuntimeApplyAllowsPrivilegedLabControlByDefault.
#[test]
fn runtime_apply_allows_privileged_lab_control_by_default() {
    let db = open_test_db();
    let mut plugin = LoadedPlugin {
        plugin_manifest_id: "privileged_l2_lab".into(),
        plugin_manifest__name: "Privileged L2 Lab".into(),
        plugin_manifest__version: "0.1.0".into(),
        plugin_manifest__stability: PLUGIN_STABILITY_LAB.into(),
        plugin_manifest__control: Some(Box::new(PluginControl { permissions: vec!["net.l2".to_string()].into(), ..Default::default() })),
        status: PLUGIN_STATUS_ACTIVE.into(),
        ..Default::default()
    };
    plugin.control_main_path = "control.js".into();
    let action = PluginAction { id: "dial".into(), runtime_update: "runtime_apply".into(), ..Default::default() };
    let err = apply_plugin_action_runtime_update(&db.db, None, &plugin, &action, b"{}").expect_err("applier unavailable");
    assert!(format!("{err:#}").contains("plugin runtime data applier is unavailable"), "{err:#}");
    // A deprecated plugin is stopped by the stability gate first.
    plugin.plugin_manifest__stability = PLUGIN_STABILITY_DEPRECATED.into();
    let err = apply_plugin_action_runtime_update(&db.db, None, &plugin, &action, b"{}").expect_err("stability gate");
    assert_eq!(format!("{err:#}"), "plugin stability is deprecated; control execution is disabled");
}

fn runtime_status(db: &veer_store::Db, plugin: &str, target_type: &str, target: &str) -> veer_store::PluginRuntimeStatus {
    veer_store::plugin_runtime_status_or_nil(db, plugin, target_type, target).unwrap().expect("runtime status")
}

/// Go TestApplyPluginResourceRuntimeUpdatePluginReconcileRequiresProcessManager.
#[test]
fn resource_plugin_reconcile_requires_process_manager() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control",
          "resources":[{"id":"hook_bindings","methods":["list","create","update","delete","get"],"runtime_update":"plugin_reconcile"}]}"#,
    );
    let db = open_test_db();
    veer_store::add_plugin_record(
        &db.db,
        &veer_store::PluginRecord {
            plugin_id: "control_plugin".into(),
            resource_id: "hook_bindings".into(),
            record_key: "forward".into(),
            data_json: r#"{"hook_id":"forward","interfaces":["eth0"]}"#.into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    veer_store::bump_plugin_resource_pending(&db.db, "control_plugin", "hook_bindings").unwrap();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    // Go loadTestPluginByID reconciles in a throwaway database, which runs the
    // first resource schema migration (3c-8's); the registration surface is
    // the same without one.
    let catalog = crate::plugin_control_runtime::test_support::load_plugin_catalog_with_control_registration_for_test(&cfg);
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == "control_plugin").cloned().unwrap();
    assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "{}", plugin.error);
    let resource = plugin.resources.iter().find(|resource| resource.id == "hook_bindings").cloned().unwrap();
    let err = apply_plugin_resource_runtime_update(&db.db, None, &plugin, &resource).expect_err("requires process manager");
    assert!(format!("{err:#}").contains("requires process manager"), "{err:#}");
    let status = runtime_status(&db.db, "control_plugin", "resource", "hook_bindings");
    assert!(
        status.status == "error" && status.applied_revision != status.revision && status.last_error.contains("requires process manager"),
        "hook_bindings runtime status after unavailable reconcile = {status:?}"
    );
}

/// A reconcile that did not run, here because the states of the plugins could
/// not be read, leaves a change unapplied, which its status and answer say.
#[test]
fn plugin_reconcile_that_did_not_run_is_an_error() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control",
          "resources":[{"id":"hook_bindings","methods":["list","create"],"runtime_update":"plugin_reconcile"}],
          "actions":[{"id":"reload_hooks","runtime_update":"plugin_reconcile"}]}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let catalog = crate::plugin_control_runtime::test_support::load_plugin_catalog_with_control_registration_for_test(&cfg);
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == "control_plugin").cloned().unwrap();
    let pm = ProcessManager { db: Some(db.db.clone()), cfg: Some(cfg.clone()), ..ProcessManager::bare() };
    veer_store::set_plugin_enabled(&db.db, "control_plugin", true).unwrap();
    RuleStore::exec(&db.db, "UPDATE plugin_states SET enabled = 'unreadable'", &[]).unwrap();

    let resource = apply_plugin_resource_runtime_update(&db.db, Some(&pm), &plugin, &plugin.resources[0]).expect_err("resource without a reconcile");
    let action = apply_plugin_action_runtime_update(&db.db, Some(&pm), &plugin, &plugin.actions[0], b"{}").expect_err("action without a reconcile");
    for (err, target_type, target) in [(resource, "resource", "hook_bindings"), (action, "action", "reload_hooks")] {
        assert!(format!("{err:#}").contains("read plugin states"), "{target}: {err:#}");
        assert_eq!(runtime_status(&db.db, "control_plugin", target_type, target).status, "error", "{target}");
    }
}

/// Go TestApplyPluginActionRuntimeUpdatePluginReconcileRequiresProcessManager.
#[test]
fn action_plugin_reconcile_requires_process_manager() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control",
          "actions":[{"id":"reload_hooks","runtime_update":"plugin_reconcile"}]}"#,
    );
    let db = open_test_db();
    veer_store::upsert_plugin_runtime_status(
        &db.db,
        veer_store::PluginRuntimeStatus {
            plugin_id: "control_plugin".into(),
            target_type: "action".into(),
            target_id: "reload_hooks".into(),
            status: "pending".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let action = plugin.actions.iter().find(|action| action.id == "reload_hooks").cloned().unwrap();
    let err = apply_plugin_action_runtime_update(&db.db, None, &plugin, &action, b"{}").expect_err("requires process manager");
    assert!(format!("{err:#}").contains("requires process manager"), "{err:#}");
    let status = runtime_status(&db.db, "control_plugin", "action", "reload_hooks");
    assert!(
        status.status == "error" && status.applied_revision != status.revision && status.last_error.contains("requires process manager"),
        "reload_hooks runtime status after unavailable reconcile = {status:?}"
    );
}

struct RecordingApplier {
    loaded: bool,
    calls: StdMutex<Vec<String>>,
}

impl PluginRuntimeDataApplier for RecordingApplier {
    fn apply_plugin_resource_data(&self, plugin: &LoadedPlugin, resource: &PluginResource, records: &[PluginResourceRecord]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("{}/{}:{}", plugin.id(), resource.id, records.len()));
        if self.loaded {
            Ok(())
        } else {
            Err(err_plugin_runtime_target_not_loaded())
        }
    }
    fn apply_plugin_action(&self, plugin: &LoadedPlugin, action: &PluginAction, payload: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("{}/{}:{}", plugin.id(), action.id, String::from_utf8_lossy(payload)));
        if self.loaded {
            Ok(())
        } else {
            Err(anyhow!("{}: wrapped", err_plugin_runtime_target_not_loaded()).context("outer"))
        }
    }
}

#[test]
fn appliers_pass_on_targets_they_have_not_loaded() {
    let plugin = LoadedPlugin { plugin_manifest_id: "p".into(), ..Default::default() };
    let resource = PluginResource { id: "r".into(), ..Default::default() };
    let missing = Arc::new(RecordingApplier { loaded: false, calls: StdMutex::new(Vec::new()) });
    let present = Arc::new(RecordingApplier { loaded: true, calls: StdMutex::new(Vec::new()) });
    let appliers: Vec<Arc<dyn PluginRuntimeDataApplier>> = vec![missing.clone(), present.clone()];
    apply_plugin_resource_data_with_appliers(&appliers, &plugin, &resource, &[]).unwrap();
    assert_eq!(present.calls.lock().unwrap().len(), 1);
    let only_missing: Vec<Arc<dyn PluginRuntimeDataApplier>> = vec![missing.clone()];
    let err = apply_plugin_resource_data_with_appliers(&only_missing, &plugin, &resource, &[]).unwrap_err();
    assert!(is_plugin_runtime_target_not_loaded(&err));
    assert_eq!(format!("{err:#}"), "plugin runtime target is not loaded");
    let err = apply_plugin_resource_data_with_appliers(&[], &plugin, &resource, &[]).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin runtime data applier is unavailable");
    // A wrapped sentinel that lost its type still reads as Go's text.
    let action = PluginAction { id: "a".into(), ..Default::default() };
    let err = apply_plugin_action_with_appliers(&only_missing, &plugin, &action, b"{}").unwrap_err();
    assert!(format!("{err:#}").starts_with("outer: plugin runtime target is not loaded"));
}

#[test]
fn reconcile_errors_come_from_status_rows_and_snapshots() {
    let db = open_test_db();
    plugin_reconcile_resource_error(Some(&db.db), "p", "r").unwrap();
    veer_store::upsert_plugin_runtime_status(
        &db.db,
        veer_store::PluginRuntimeStatus { plugin_id: "p".into(), target_type: "resource".into(), target_id: "r".into(), status: "pending".into(), ..Default::default() },
    )
    .unwrap();
    plugin_reconcile_resource_error(Some(&db.db), "p", "r").unwrap();
    veer_store::mark_plugin_runtime_error(&db.db, "p", "resource", "r", "  ").unwrap();
    assert_eq!(format!("{:#}", plugin_reconcile_resource_error(Some(&db.db), "p", "r").unwrap_err()), "plugin reconcile failed");
    let mut snapshot = PluginRuntimeSnapshot::default();
    plugin_reconcile_action_error(&snapshot, "p").unwrap();
    snapshot.plugins = Some([("p".to_string(), PluginRuntimeState { error: " broke ".into(), ..Default::default() })].into_iter().collect());
    assert_eq!(format!("{:#}", plugin_reconcile_action_error(&snapshot, "p").unwrap_err()), "broke");
    // markPluginRuntimeAppliedToCurrentRevision creates an applied row.
    mark_plugin_runtime_applied_to_current_revision(&db.db, "p", "action", "x").unwrap();
    assert_eq!(runtime_status(&db.db, "p", "action", "x").status, "applied");
    assert_eq!(plugin_resource_mutation_status(&PluginResource { runtime_update: "runtime_apply".into(), ..Default::default() }), "pending");
    assert_eq!(plugin_resource_mutation_status(&PluginResource::default()), "stored");
}

// ---- the cases with Go's kernel runtime data applier fake (4c) ----

use crate::plugin_runtime_update::test_support::PluginRuntimeApplyTestRuntime;

/// Go TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError: a
/// runtime_apply action whose applier fails returns the error and marks
/// the action's status as an error without counting it applied.
#[test]
fn apply_plugin_action_runtime_update_runtime_apply_marks_runtime_error() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "apply_plugin",
        r#"{
  "api_version": "v1",
  "id": "apply_plugin",
  "name": "Apply Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply",
    "max_payload_bytes": 1024
  }]
}"#,
    );
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::with_action_err("action apply failed"));
    let pm = ProcessManager { kernel_runtime: Some(applier.clone()), ..ProcessManager::bare() };
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let plugin = load_test_plugin_by_id(&cfg, "apply_plugin");
    let action = crate::plugin_control_runtime::test_support::plugin_action_by_id_for_test(&plugin, "apply");
    let err = apply_plugin_action_runtime_update(&db.db, Some(&pm), &plugin, &action, br#"{"source":"direct"}"#).expect_err("the applier fails");
    assert!(format!("{err:#}").contains("action apply failed"), "applyPluginActionRuntimeUpdate() error = {err:#}, want action apply failed");
    let calls = applier.action_calls();
    assert!(calls.len() == 1 && String::from_utf8_lossy(&calls[0].payload).contains("direct"), "action apply calls = {calls:?}, want one direct payload call");
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "apply_plugin", "action", "apply").unwrap_or_else(|err| panic!("PluginRuntimeStatusOrNil(apply action) error = {err:#}"));
    assert!(
        status.as_ref().is_some_and(|status| status.status == "error" && status.applied_revision != status.revision && status.last_error.contains("action apply failed")),
        "action runtime status after direct failed apply = {status:?}, want error without applied overwrite"
    );
}

/// A manager with the fake as its kernel runtime and a control runtime
/// (Go `pm := &ProcessManager{db, cfg, kernelRuntime: applier};
/// pm.pluginControlRuntime = newPluginControlRuntime(db, cfg, pm)`).
fn applier_manager(db: &veer_store::Db, cfg: &Arc<Config>, applier: &Arc<PluginRuntimeApplyTestRuntime>) -> Arc<ProcessManager> {
    let pm = Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::clone(cfg)), kernel_runtime: Some(applier.clone()), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(db, cfg, Arc::downgrade(&pm)));
    pm
}

/// Go TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing:
/// a plugin without a resource handler that sets its own runtime_apply
/// resource with apply has the process's applier chain apply it (here the
/// kernel runtime's), and the resource's status is applied.
#[test]
fn control_resource_set_apply_uses_process_applier_when_handler_missing() {
    use crate::plugin_control_runtime::test_support::write_plugin_control_script;
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": [{
    "id": "settings",
    "methods": ["list", "create", "update", "get"],
    "runtime_update": "runtime_apply",
    "max_records": 4,
    "max_record_bytes": 2048
  }],
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["resource"]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "control_plugin", "\nexports.onAction = function () {\n  resources.set('settings', 'alpha', {name: 'alpha'}, true, true);\n};\n");
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::default());
    let pm = applier_manager(&db.db, &cfg, &applier);
    let rt = pm.plugin_control_runtime().cloned().expect("control runtime");
    rt.apply_plugin_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    let calls = applier.resource_calls();
    assert_eq!(calls.len(), 1, "resource applier calls = {calls:?}, want one resource apply");
    let call = &calls[0];
    assert!(
        call.plugin_id == "control_plugin" && call.resource_id == "settings" && call.records.len() == 1 && call.records[0].key == "alpha",
        "resource applier call = {call:?}, want control_plugin/settings alpha"
    );
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "control_plugin", "resource", "settings").unwrap_or_else(|err| panic!("PluginRuntimeStatusOrNil(settings) error = {err:#}"));
    assert!(status.as_ref().is_some_and(|status| status.status == "applied" && status.applied_revision == 1), "settings runtime status = {status:?}, want applied revision 1");
    let _ = rt.close();
}

/// Go TestPluginGojaControlPluginResourceSetUsesProcessApplierChain: a
/// plugin setting another plugin's runtime_apply resource (with access)
/// has the process's applier chain apply it for the target plugin.
#[test]
fn control_plugin_resource_set_uses_process_applier_chain() {
    use crate::plugin_control_runtime::test_support::write_plugin_control_script;
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "source_plugin",
        r#"{
  "api_version": "v1",
  "id": "source_plugin",
  "name": "Source Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["plugin.resource"],
    "resource_access": [{
      "plugin": "target_plugin",
      "resource": "settings",
      "methods": ["create", "update"]
    }]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "source_plugin",
        "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha'}, true, true);\n};\n",
    );
    write_test_plugin(
        &dir.0,
        "target_plugin",
        r#"{
  "api_version": "v1",
  "id": "target_plugin",
  "name": "Target Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": [{
    "id": "settings",
    "methods": ["list", "create", "update", "get"],
    "runtime_update": "runtime_apply"
  }]
}"#,
    );
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::default());
    let pm = applier_manager(&db.db, &cfg, &applier);
    let rt = pm.plugin_control_runtime().cloned().expect("control runtime");
    rt.apply_plugin_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    let calls = applier.resource_calls();
    assert_eq!(calls.len(), 1, "resource applier calls = {calls:?}, want one target resource apply");
    let call = &calls[0];
    assert!(
        call.plugin_id == "target_plugin" && call.resource_id == "settings" && call.records.len() == 1 && call.records[0].key == "alpha",
        "resource applier call = {call:?}, want target_plugin/settings alpha"
    );
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "target_plugin", "resource", "settings").unwrap_or_else(|err| panic!("PluginRuntimeStatusOrNil(target settings) error = {err:#}"));
    assert!(status.as_ref().is_some_and(|status| status.status == "applied" && status.applied_revision == 1), "target settings runtime status = {status:?}, want applied revision 1");
    let _ = rt.close();
}
