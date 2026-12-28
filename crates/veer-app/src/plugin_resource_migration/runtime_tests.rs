//! Cases of plugin_runtime_test.go that waited for the first resource
//! schema migration (Go's `loadTestPluginByID` reconciles in a throwaway
//! database, which stages and commits it): the resource writes of the
//! control host and the runtime_apply reconcile.

use std::sync::Arc;

use super::*;
use crate::model::Config;
use crate::plugin_control_runtime::test_support::{
    load_plugin_catalog_with_control_registration_and_state_for_test, load_test_plugin_by_id, new_test_runtime, open_test_db, plugin_action_by_id_for_test,
    plugin_control_vm_exists_for_test, plugins_enabled_test_config, write_plugin_control_script, write_test_plugin, TempDir,
};
use crate::plugin_control_runtime::{PluginControlTimerKey, PLUGIN_CONTROL_KV_RESOURCE_ID};

fn cfg_for(dir: &TempDir) -> Arc<Config> {
    Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }))
}

fn add_record(db: &Db, plugin_id: &str, resource_id: &str, key: &str, data: &str) {
    veer_store::add_plugin_record(
        db,
        &PluginRecord { plugin_id: plugin_id.into(), resource_id: resource_id.into(), record_key: key.into(), data_json: data.into(), enabled: true, ..Default::default() },
    )
    .unwrap();
}

fn missing(db: &Db, plugin_id: &str, resource_id: &str, key: &str) -> bool {
    matches!(veer_store::get_plugin_record(db, plugin_id, resource_id, key), Err(err) if veer_store::is_no_rows(&err))
}

fn control_plugin(dir: &TempDir, resources: &str, actions: &str, permissions: &str, script: &str) {
    write_test_plugin(
        &dir.0,
        "control_plugin",
        &format!(
            r#"{{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": {resources},
  {actions}
  "control": {{
    "main": "control.js",
    "permissions": {permissions}
  }}
}}"#
        ),
    );
    write_plugin_control_script(&dir.0, "control_plugin", script);
}

/// Go `firePluginTimerForTest`.
fn fire_plugin_timer_for_test(rt: &crate::plugin_control_runtime::PluginControlManager, plugin_id: &str, name: &str) {
    let key = PluginControlTimerKey { plugin_id: plugin_id.into(), name: name.into() };
    let generation = rt.mu.lock().timers.get(&key).map(|state| state.generation).unwrap_or_else(|| panic!("plugin timer {plugin_id}/{name} not found"));
    rt.fire_plugin_timer(&key, generation);
}

/// Go TestPluginGojaControlDisabledCurrentPluginStopsStaleEvents.
#[test]
fn disabled_current_plugin_stops_stale_events() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["list", "get", "create", "update", "delete"], "runtime_update": "runtime_apply"}]"#,
        r#""actions": [{"id": "apply", "runtime_update": "runtime_apply"}],"#,
        r#"["kv", "timer"]"#,
        r#"
exports.onReconcile = function () {
  timer.setInterval('stale_timer', 60000, {});
};
exports.onAction = function () {
  kv.set('action_ran', {value: true});
};
exports.onResourceApply = function () {
  kv.set('resource_ran', {value: true});
};
exports.onTimer = function () {
  kv.set('timer_ran', {value: true});
};
"#,
    );
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    assert!(plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM missing after initial reconcile");
    let timers = rt.plugin_timer_list("control_plugin");
    let names: Vec<&str> = timers.as_array().unwrap().iter().filter_map(|timer| timer.get("name").and_then(|name| name.as_str())).collect();
    assert_eq!(names, vec!["stale_timer"], "timers after initial reconcile");
    veer_store::set_plugin_enabled(&db.db, "control_plugin", false).unwrap();

    fire_plugin_timer_for_test(&rt, "control_plugin", "stale_timer");
    let err = rt.apply_action(&plugin, &plugin_action_by_id_for_test(&plugin, "apply"), b"{}").unwrap_err();
    assert!(format!("{err:#}").contains("plugin is disabled"), "ApplyPluginAction(disabled current plugin) error = {err:#}");
    let resource = plugin.resources.iter().find(|resource| resource.id == "settings").cloned().unwrap();
    let records = vec![PluginResourceRecord { key: "alpha".into(), enabled: true, data: RawJson::new(r#"{"name":"alpha"}"#), ..Default::default() }];
    let err = rt.apply_resource_data(&plugin, &resource, &records).unwrap_err();
    assert!(format!("{err:#}").contains("plugin is disabled"), "ApplyPluginResourceData(disabled current plugin) error = {err:#}");
    for key in ["timer_ran", "action_ran", "resource_ran"] {
        assert!(missing(&db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, key), "GetPluginRecord({key}) should be missing");
    }
    // Refused, but not taken down: that is the reconcile's part, which runs onDeactivate first.
    assert!(plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM gone before the reconcile that follows a disable");
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    assert!(!plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM still present after the plugin was disabled");
    assert!(rt.plugin_timer_list("control_plugin").as_array().unwrap().is_empty(), "timers after the plugin was disabled");
    let _ = rt.close_runtime();
}

/// Go TestPluginGojaControlReconcileAppliesRuntimeApplyResources.
#[test]
fn reconcile_applies_runtime_apply_resources() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["list", "get", "create", "update"], "runtime_update": "runtime_apply"}]"#,
        "",
        r#"["kv"]"#,
        r#"
exports.onResourceApply = function (ctx) {
  kv.set('reconciled_resource', {
    resource: ctx.resource.id,
    count: ctx.records.length,
    first: ctx.records[0].data.name
  });
};
"#,
    );
    let db = open_test_db();
    add_record(&db, "control_plugin", "settings", "alpha", r#"{"name":"alpha"}"#);
    veer_store::mark_plugin_runtime_error(&db.db, "control_plugin", "resource", "settings", "previous runtime failure").unwrap();
    let cfg = cfg_for(&dir);
    let rt = new_test_runtime(&db, &cfg);
    let snapshot = rt.reconcile_catalog(&crate::plugin_runtime::load_plugin_catalog(Some(&cfg)));
    let state = snapshot.state_for("control_plugin");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty()), "control_plugin reconcile state = {state:?}");
    let record = veer_store::get_plugin_record(&db.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "reconciled_resource").unwrap();
    for want in [r#""resource":"settings""#, r#""count":1"#, r#""first":"alpha""#] {
        assert!(record.data_json.contains(want), "reconciled_resource data = {}, want {want}", record.data_json);
    }
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "control_plugin", "resource", "settings").unwrap();
    assert!(
        status.as_ref().is_some_and(|status| status.status == "applied" && status.last_error.is_empty() && status.applied_revision == status.revision),
        "settings runtime status after reconcile = {status:?}"
    );
    let _ = rt.close_runtime();
}

/// Go TestPluginGojaControlReconcileSkipsEmptyRuntimeApplyResourceWithoutStatus.
#[test]
fn reconcile_skips_empty_runtime_apply_resource_without_status() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["list", "get", "create", "update"], "runtime_update": "runtime_apply"}]"#,
        "",
        "[]",
        "\nexports.onReconcile = function () {};\n",
    );
    let db = open_test_db();
    let cfg = cfg_for(&dir);
    let rt = new_test_runtime(&db, &cfg);
    let snapshot = rt.reconcile_catalog(&crate::plugin_runtime::load_plugin_catalog(Some(&cfg)));
    let state = snapshot.state_for("control_plugin");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty()), "control_plugin reconcile state = {state:?}");
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "control_plugin", "resource", "settings").unwrap();
    assert!(status.is_none(), "settings runtime status = {status:?}, want nil for untouched empty resource");
    let _ = rt.close_runtime();
}

/// One plugin action through a runtime on a fresh database (Go's pattern
/// of the resources.set/delete tests).
struct ActionRun {
    _dir: TempDir,
    db: crate::db::test_support::TestDb,
    rt: Arc<crate::plugin_control_runtime::PluginControlManager>,
    plugin: LoadedPlugin,
}

impl ActionRun {
    fn new(dir: TempDir, seed: &[(&str, &str, &str)]) -> ActionRun {
        let cfg = cfg_for(&dir);
        let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
        let db = open_test_db();
        for (resource, key, data) in seed {
            add_record(&db, "control_plugin", resource, key, data);
        }
        let rt = new_test_runtime(&db, &cfg);
        ActionRun { _dir: dir, db, rt, plugin }
    }

    fn apply(&self) -> anyhow::Result<()> {
        self.rt.apply_action(&self.plugin, &self.plugin.actions[0], b"{}")
    }

    fn status(&self) -> Option<PluginRuntimeStatus> {
        veer_store::plugin_runtime_status_or_nil(&self.db.db, "control_plugin", "resource", "settings").unwrap()
    }
}

impl Drop for ActionRun {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

const APPLY_ACTION: &str = r#""actions": [{"id": "apply", "runtime_update": "runtime_apply"}],"#;
const DELETE_ACTION: &str = r#""actions": [{"id": "delete", "runtime_update": "runtime_apply"}],"#;

/// Go TestPluginGojaControlResourceSetHonorsMaxRecordBytes.
#[test]
fn resource_set_honors_max_record_bytes() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["create", "update"], "runtime_update": "none", "max_records": 4, "max_record_bytes": 16}]"#,
        APPLY_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.set('settings', 'alpha', {value: 'this payload is too large'});\n};\n",
    );
    let run = ActionRun::new(dir, &[]);
    let err = run.apply().unwrap_err();
    assert!(format!("{err:#}").contains("resources.set: data exceeds resource max_record_bytes"), "ApplyPluginAction() error = {err:#}");
    assert!(missing(&run.db, "control_plugin", "settings", "alpha"), "settings/alpha was written");
}

/// Go TestPluginGojaControlResourceSetUsesControlMethods.
#[test]
fn resource_set_uses_control_methods() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "status", "methods": ["list", "get"], "control_methods": ["list", "get", "create", "update", "delete"], "runtime_update": "manual"}]"#,
        APPLY_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.set('status', 'last', {phase: 'applied'});\n};\n",
    );
    let run = ActionRun::new(dir, &[]);
    run.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    let record = veer_store::get_plugin_record(&run.db.db, "control_plugin", "status", "last").unwrap();
    assert_eq!(record.data_json, r#"{"phase":"applied"}"#, "status/last data");
}

/// Go TestPluginGojaControlResourceSetMarksResourcePending.
#[test]
fn resource_set_marks_resource_pending() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["create", "update", "get"], "runtime_update": "manual"}]"#,
        APPLY_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.set('settings', 'alpha', {name: 'alpha'});\n};\n",
    );
    let run = ActionRun::new(dir, &[]);
    run.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    let status = run.status();
    assert!(status.as_ref().is_some_and(|status| status.status == "pending" && status.revision == 1 && status.last_error.is_empty()), "settings runtime status = {status:?}");
}

/// Go TestPluginGojaControlResourceSetNoopsUnchangedRecord.
#[test]
fn resource_set_noops_unchanged_record() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["create", "update", "get"], "runtime_update": "manual"}]"#,
        APPLY_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.set('settings', 'alpha', {name: 'alpha'});\n};\n",
    );
    let run = ActionRun::new(dir, &[]);
    for pass in ["first", "second"] {
        run.apply().unwrap_or_else(|err| panic!("{pass} ApplyPluginAction() error = {err:#}"));
        let record = veer_store::get_plugin_record(&run.db.db, "control_plugin", "settings", "alpha").unwrap();
        assert_eq!(record.revision, 1, "{pass}: settings/alpha revision");
        let status = run.status();
        assert!(status.as_ref().is_some_and(|status| status.revision == 1), "{pass}: settings runtime status = {status:?}");
    }
}

/// Go TestPluginGojaControlResourceDeleteMarksResourcePending.
#[test]
fn resource_delete_marks_resource_pending() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["create", "update", "delete", "get"], "runtime_update": "manual"}]"#,
        DELETE_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.delete('settings', 'alpha');\n};\n",
    );
    let run = ActionRun::new(dir, &[("settings", "alpha", r#"{"name":"alpha"}"#)]);
    run.apply().unwrap_or_else(|err| panic!("ApplyPluginAction() error = {err:#}"));
    assert!(missing(&run.db, "control_plugin", "settings", "alpha"), "settings/alpha still present");
    let status = run.status();
    assert!(status.as_ref().is_some_and(|status| status.status == "pending" && status.revision == 1 && status.last_error.is_empty()), "settings runtime status = {status:?}");
}

/// Go TestPluginGojaControlResourceDeleteNoopsMissingRecord.
#[test]
fn resource_delete_noops_missing_record() {
    let dir = TempDir::new();
    control_plugin(
        &dir,
        r#"[{"id": "settings", "methods": ["create", "update", "delete", "get"], "runtime_update": "manual"}]"#,
        DELETE_ACTION,
        r#"["resource"]"#,
        "\nexports.onAction = function () {\n  resources.delete('settings', 'alpha');\n};\n",
    );
    let run = ActionRun::new(dir, &[("settings", "alpha", r#"{"name":"alpha"}"#)]);
    for pass in ["first", "second"] {
        run.apply().unwrap_or_else(|err| panic!("{pass} ApplyPluginAction() error = {err:#}"));
        let status = run.status();
        assert!(status.as_ref().is_some_and(|status| status.revision == 1), "{pass}: settings runtime status = {status:?}");
    }
}


/// A source plugin calling `plugins.resources.*` on a target plugin (Go's
/// pattern of the cross-plugin resource tests).
fn cross_plugin(dir: &TempDir, action: &str, permissions: &str, access: &str, script: &str, target_resources: &str) {
    let access = if access.is_empty() { String::new() } else { format!(r#", "resource_access": {access}"#) };
    write_test_plugin(
        &dir.0,
        "source_plugin",
        &format!(
            r#"{{
  "api_version": "v1",
  "id": "source_plugin",
  "name": "Source Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{{"id": "{action}", "runtime_update": "runtime_apply"}}],
  "control": {{"main": "control.js", "permissions": {permissions}{access}}}
}}"#
        ),
    );
    write_plugin_control_script(&dir.0, "source_plugin", script);
    write_test_plugin(
        &dir.0,
        "target_plugin",
        &format!(
            r#"{{
  "api_version": "v1",
  "id": "target_plugin",
  "name": "Target Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": {target_resources}
}}"#
        ),
    );
}

fn run_source_action(dir: &TempDir, seed: &[(&str, &str, &str)]) -> (crate::db::test_support::TestDb, anyhow::Result<()>) {
    let cfg = cfg_for(dir);
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    for (resource, key, data) in seed {
        add_record(&db, "target_plugin", resource, key, data);
    }
    let rt = new_test_runtime(&db, &cfg);
    let result = rt.apply_action(&plugin, &plugin.actions[0], b"{}");
    let _ = rt.close_runtime();
    (db, result)
}

const TARGET_SETTINGS: &str = r#"[{"id": "settings", "methods": ["create", "update", "get"], "runtime_update": "manual"}]"#;
const SET_ALPHA: &str = "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha'});\n};\n";

/// Go TestPluginGojaControlPluginResourceSetRequiresPermission.
#[test]
fn plugin_resource_set_requires_permission() {
    let dir = TempDir::new();
    cross_plugin(&dir, "apply", r#"["kv"]"#, "", SET_ALPHA, TARGET_SETTINGS);
    let (db, result) = run_source_action(&dir, &[]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("permission plugin.resource is required"), "ApplyPluginAction() error = {err:#}");
    assert!(missing(&db, "target_plugin", "settings", "alpha"));
}

/// Go TestPluginGojaControlPluginResourceSetRequiresResourceAccess.
#[test]
fn plugin_resource_set_requires_resource_access() {
    let dir = TempDir::new();
    cross_plugin(&dir, "apply", r#"["plugin.resource"]"#, "", SET_ALPHA, TARGET_SETTINGS);
    let (db, result) = run_source_action(&dir, &[]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("resource access target_plugin/settings method create is not declared"), "ApplyPluginAction() error = {err:#}");
    assert!(missing(&db, "target_plugin", "settings", "alpha"));
}

/// Go TestPluginGojaControlPluginResourceListRequiresResourceAccessMethod.
#[test]
fn plugin_resource_list_requires_resource_access_method() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "read",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["get"]}]"#,
        "\nexports.onAction = function () {\n  plugins.resources.list('target_plugin', 'settings');\n};\n",
        r#"[{"id": "settings", "methods": ["list", "get"], "runtime_update": "manual"}]"#,
    );
    let (_db, result) = run_source_action(&dir, &[]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("resource access target_plugin/settings method list is not declared"), "ApplyPluginAction() error = {err:#}");
}

/// Go TestPluginGojaControlPluginResourceSetRequiresUpdateAccessForExistingRecord.
#[test]
fn plugin_resource_set_requires_update_access_for_existing_record() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["create"]}]"#,
        "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha'});\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha2'});\n};\n",
        TARGET_SETTINGS,
    );
    let (db, result) = run_source_action(&dir, &[]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("resource access target_plugin/settings method update is not declared"), "ApplyPluginAction() error = {err:#}");
    let record = veer_store::get_plugin_record(&db.db, "target_plugin", "settings", "alpha").unwrap();
    assert!(record.data_json.contains(r#""name":"alpha""#) && !record.data_json.contains("alpha2"), "target settings/alpha = {}", record.data_json);
}

/// Go TestPluginGojaControlPluginResourceSetRequiresCreateAccessForNewRecord.
#[test]
fn plugin_resource_set_requires_create_access_for_new_record() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["update"]}]"#,
        "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha2'});\n  plugins.resources.set('target_plugin', 'settings', 'beta', {name: 'beta'});\n};\n",
        TARGET_SETTINGS,
    );
    let (db, result) = run_source_action(&dir, &[("settings", "alpha", r#"{"name":"alpha"}"#)]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("resource access target_plugin/settings method create is not declared"), "ApplyPluginAction() error = {err:#}");
    let alpha = veer_store::get_plugin_record(&db.db, "target_plugin", "settings", "alpha").unwrap();
    assert!(alpha.data_json.contains(r#""name":"alpha2""#), "target settings/alpha = {}", alpha.data_json);
    assert!(missing(&db, "target_plugin", "settings", "beta"));
}

/// Go TestPluginGojaControlPluginResourceSetDoesNotUseTargetControlMethods.
#[test]
fn plugin_resource_set_does_not_use_target_control_methods() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "status", "methods": ["create", "update"]}]"#,
        "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'status', 'last', {phase: 'spoofed'});\n};\n",
        r#"[{"id": "status", "methods": ["list", "get"], "control_methods": ["list", "get", "create", "update", "delete"], "runtime_update": "manual"}]"#,
    );
    let (db, result) = run_source_action(&dir, &[]);
    let err = result.unwrap_err();
    assert!(format!("{err:#}").contains("resource target_plugin/status does not allow create"), "ApplyPluginAction() error = {err:#}");
    assert!(missing(&db, "target_plugin", "status", "last"));
}

fn target_status(db: &Db) -> Option<PluginRuntimeStatus> {
    veer_store::plugin_runtime_status_or_nil(db, "target_plugin", "resource", "settings").unwrap()
}

const SET_ACCESS: &str = r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["create", "update"]}]"#;

/// Go TestPluginGojaControlPluginResourceSetRejectsDisabledTarget.
#[test]
fn plugin_resource_set_rejects_disabled_target() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["create", "update", "get"]}]"#,
        SET_ALPHA,
        TARGET_SETTINGS,
    );
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    veer_store::set_plugin_enabled(&db.db, "target_plugin", false).unwrap();
    let rt = new_test_runtime(&db, &cfg);
    let err = rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    let _ = rt.close_runtime();
    assert!(format!("{err:#}").contains("plugin target_plugin is not active"), "ApplyPluginAction() error = {err:#}, want disabled target error");
    assert!(missing(&db, "target_plugin", "settings", "alpha"));
}

/// Go TestPluginGojaControlPluginResourceSetAppliesTargetResource.
#[test]
fn plugin_resource_set_applies_target_resource() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        SET_ACCESS,
        "\nexports.onAction = function () {\n  plugins.resources.set('target_plugin', 'settings', 'alpha', {name: 'alpha'}, true, true);\n};\n",
        "[]",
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
  }, {
    "id": "status",
    "methods": ["create", "update", "get"],
    "runtime_update": "manual"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["resource"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "target_plugin",
        "\nexports.onResourceApply = function (ctx) {\n  resources.set('status', 'last', {\n    resource: ctx.resource.id,\n    count: ctx.records.length,\n    first: ctx.records[0].data.name\n  });\n};\n",
    );
    let (db, result) = run_source_action(&dir, &[]);
    result.expect("ApplyPluginAction()");
    let record = veer_store::get_plugin_record(&db.db, "target_plugin", "settings", "alpha").unwrap();
    assert!(record.data_json.contains(r#""name":"alpha""#), "target settings/alpha = {}", record.data_json);
    let status_record = veer_store::get_plugin_record(&db.db, "target_plugin", "status", "last").unwrap();
    for want in [r#""resource":"settings""#, r#""count":1"#, r#""first":"alpha""#] {
        assert!(status_record.data_json.contains(want), "target status/last = {}, missing {want}", status_record.data_json);
    }
    let status = target_status(&db.db);
    assert!(status.as_ref().is_some_and(|status| status.status == "applied" && status.applied_revision == 1), "target settings runtime status = {status:?}");
}

/// Go TestPluginGojaControlPluginResourceSetNoopsUnchangedTargetRecord.
#[test]
fn plugin_resource_set_noops_unchanged_target_record() {
    let dir = TempDir::new();
    cross_plugin(&dir, "apply", r#"["plugin.resource"]"#, SET_ACCESS, SET_ALPHA, TARGET_SETTINGS);
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    for pass in ["first", "second"] {
        rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("{pass} ApplyPluginAction() error = {err:#}"));
        let record = veer_store::get_plugin_record(&db.db, "target_plugin", "settings", "alpha").unwrap();
        assert_eq!(record.revision, 1, "{pass}: target settings/alpha revision");
        let status = target_status(&db.db);
        assert!(status.as_ref().is_some_and(|status| status.revision == 1), "{pass}: target settings runtime status = {status:?}");
    }
    let _ = rt.close_runtime();
}

/// Go TestPluginGojaControlPluginResourceDeleteNoopsMissingTargetRecord.
#[test]
fn plugin_resource_delete_noops_missing_target_record() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "delete",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["delete"]}]"#,
        "\nexports.onAction = function () {\n  plugins.resources.delete('target_plugin', 'settings', 'alpha');\n};\n",
        r#"[{"id": "settings", "methods": ["create", "update", "delete", "get"], "runtime_update": "manual"}]"#,
    );
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    add_record(&db, "target_plugin", "settings", "alpha", r#"{"name":"alpha"}"#);
    let rt = new_test_runtime(&db, &cfg);
    for pass in ["first", "second"] {
        rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("{pass} ApplyPluginAction(delete) error = {err:#}"));
        let status = target_status(&db.db);
        assert!(status.as_ref().is_some_and(|status| status.revision == 1), "{pass}: target settings runtime status = {status:?}");
    }
    let _ = rt.close_runtime();
}

/// Go TestPluginGojaControlPluginResourceSetRejectsStaleRuntimeDisabledTarget.
#[test]
fn plugin_resource_set_rejects_stale_runtime_disabled_target() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "apply",
        r#"["plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["create", "update", "get"]}]"#,
        SET_ALPHA,
        TARGET_SETTINGS,
    );
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "source_plugin");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    // Disabled after the runtime reconciled with the target active.
    veer_store::set_plugin_enabled(&db.db, "target_plugin", false).unwrap();
    let err = rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    let _ = rt.close_runtime();
    assert!(format!("{err:#}").contains("plugin target_plugin is not active"), "ApplyPluginAction() error = {err:#}, want disabled target error");
    assert!(missing(&db, "target_plugin", "settings", "alpha"));
}

/// Go TestPluginGojaControlPluginResourceGetList.
#[test]
fn plugin_resource_get_list() {
    let dir = TempDir::new();
    cross_plugin(
        &dir,
        "read",
        r#"["kv", "plugin.resource"]"#,
        r#"[{"plugin": "target_plugin", "resource": "settings", "methods": ["get", "list"]}]"#,
        r#"
exports.onAction = function () {
  var alpha = plugins.resources.get('target_plugin', 'settings', 'alpha');
  var missing = plugins.resources.get('target_plugin', 'settings', 'missing');
  var all = plugins.resources.list('target_plugin', 'settings');
  kv.set('read_result', {
    alpha_name: alpha && alpha.data && alpha.data.name,
    missing_is_null: missing === null,
    count: all.length,
    second_key: all[1] && all[1].key
  });
};
"#,
        r#"[{"id": "settings", "methods": ["list", "get"], "runtime_update": "manual"}]"#,
    );
    let (db, result) = run_source_action(&dir, &[("settings", "alpha", r#"{"name":"alpha"}"#), ("settings", "beta", r#"{"name":"beta"}"#)]);
    result.expect("ApplyPluginAction()");
    let record = veer_store::get_plugin_record(&db.db, "source_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "read_result").unwrap();
    for want in [r#""alpha_name":"alpha""#, r#""missing_is_null":true"#, r#""count":2"#, r#""second_key":"beta""#] {
        assert!(record.data_json.contains(want), "read_result = {}, missing {want}", record.data_json);
    }
}
