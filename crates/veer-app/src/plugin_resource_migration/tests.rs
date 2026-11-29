//! Port of plugin_resource_migration_test.go.
//!
//! TestBundledVPNProfileSourceIPUpgradePreservesExistingRecords runs the
//! bundled vpn_core native plugin's `onResourceMigrate` and needs its built
//! library (the bundled-plugin runs).

use std::sync::Arc;

use super::test_support::*;
use super::*;
use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir};

fn add_record(db: &Db, plugin_id: &str, resource_id: &str, key: &str, data: &str, enabled: bool) {
    veer_store::add_plugin_record(
        db,
        &PluginRecord {
            plugin_id: plugin_id.into(),
            resource_id: resource_id.into(),
            record_key: key.into(),
            data_json: data.into(),
            enabled,
            ..Default::default()
        },
    )
    .unwrap();
}

const MIGRATE_ADD_PORT: &str = r#"
exports.onResourceMigrate = function (ctx) {
  return {records: ctx.records.map(function (record) {
    return {key: record.key, data: {name: record.data.name, port: 443}, enabled: record.enabled};
  })};
};
"#;

/// Go TestPluginResourceMigrationCommitsAfterSuccessfulReconcile.
#[test]
fn migration_commits_after_successful_reconcile() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_resource_migration_plugin(&dir.0, "1.0.0", 1, MIGRATION_SCHEMA_V1, "");
    let rt = new_test_runtime(&db, &cfg);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    add_record(&db, "migration_plugin", "profiles", "default", r#"{"name":"edge"}"#, true);

    write_resource_migration_plugin(&dir.0, "2.0.0", 2, MIGRATION_SCHEMA_V2, MIGRATE_ADD_PORT);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    let state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_plugin", "profiles").unwrap();
    assert!(
        state.as_ref().is_some_and(|state| state.schema_version == 2 && state.status == "active" && state.transaction_id.is_empty()),
        "schema state after migration = {state:?}"
    );
    let record = veer_store::get_plugin_record(&db.db, "migration_plugin", "profiles", "default").unwrap();
    assert!(record.data_json == r#"{"name":"edge","port":443}"# && record.revision == 2, "record after migration = {record:?}");
    assert_no_plugin_resource_migrations(&db.db);
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceMigrationRollsBackWhenReconcileFails.
#[test]
fn migration_rolls_back_when_reconcile_fails() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_resource_migration_plugin(&dir.0, "1.0.0", 1, MIGRATION_SCHEMA_V1, "");
    let rt = new_test_runtime(&db, &cfg);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    add_record(&db, "migration_plugin", "profiles", "default", r#"{"name":"edge"}"#, true);
    veer_store::upsert_plugin_runtime_status(
        &db.db,
        PluginRuntimeStatus {
            plugin_id: "migration_plugin".into(),
            target_type: "resource".into(),
            target_id: "profiles".into(),
            status: "applied".into(),
            applied_revision: 7,
            ..Default::default()
        },
    )
    .unwrap();
    let status_before = veer_store::get_plugin_runtime_status(&db.db, "migration_plugin", "resource", "profiles").unwrap();

    write_resource_migration_plugin(
        &dir.0,
        "2.0.0",
        2,
        MIGRATION_SCHEMA_V2,
        &format!(
            "{MIGRATE_ADD_PORT}{}",
            r#"
exports.onReconcile = function () {
  resources.set("profiles", "default", {name: "changed", port: 8443});
  throw new Error("injected reconcile failure");
};
"#
        ),
    );
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("migration_plugin");
    assert!(state.as_ref().is_some_and(|state| state.error.contains("injected reconcile failure")), "failed migration snapshot = {snapshot:?}");
    let schema_state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_plugin", "profiles").unwrap();
    assert!(
        schema_state.as_ref().is_some_and(|state| state.schema_version == 1 && state.status == "active"),
        "schema state after rollback = {schema_state:?}"
    );
    let record = veer_store::get_plugin_record(&db.db, "migration_plugin", "profiles", "default").unwrap();
    assert!(record.data_json == r#"{"name":"edge"}"# && record.revision == 1, "record after rollback = {record:?}");
    let status_after = veer_store::get_plugin_runtime_status(&db.db, "migration_plugin", "resource", "profiles").unwrap();
    assert_eq!(status_after, status_before, "runtime status after rollback");
    assert_no_plugin_resource_migrations(&db.db);
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceMigrationSurvivesCrashAndBlocksConcurrentWrites.
#[test]
fn migration_survives_crash_and_blocks_concurrent_writes() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(crate::model::Config {
        plugins_dir: dir.0.to_string_lossy().into_owned(),
        web_token: "migration-token".into(),
        ..Default::default()
    }));
    write_resource_migration_plugin(&dir.0, "1.0.0", 1, MIGRATION_SCHEMA_V1, "");
    let rt = new_test_runtime(&db, &cfg);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    add_record(&db, "migration_plugin", "profiles", "default", r#"{"name":"edge"}"#, true);
    write_resource_migration_plugin(
        &dir.0,
        "2.0.0",
        2,
        MIGRATION_SCHEMA_V2,
        &format!(
            "{MIGRATE_ADD_PORT}{}",
            r#"
exports.onReconcile = function () {
  resources.set("profiles", "default", {name: "pending", port: 443});
};
"#
        ),
    );
    rt.begin_plugin_resource_migration_transaction().unwrap();
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    let state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_plugin", "profiles").unwrap();
    assert!(state.as_ref().is_some_and(|state| state.status == "pending" && !state.transaction_id.is_empty()), "pending schema state = {state:?}");
    let pending_record = veer_store::get_plugin_record(&db.db, "migration_plugin", "profiles", "default").unwrap();
    assert_eq!(pending_record.data_json, r#"{"name":"pending","port":443}"#, "record written by migration owner");

    let handler = crate::api::build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), None);
    let mut req = crate::gohttp::Request::new("PUT", "/api/plugins/migration_plugin/resources/profiles/default", br#"{"data":{"name":"changed","port":8443}}"#.to_vec());
    req.header.set("Authorization", "Bearer migration-token");
    let mut rec = crate::gohttp::ResponseWriter::for_request(&req);
    crate::gohttp::Handler::serve_http(&*handler, &mut rec, &mut req);
    assert!(rec.code() == 409 && rec.body_string().contains("migration is pending"), "write during pending migration status = {} body={}", rec.code(), rec.body_string());

    recover_pending_plugin_resource_migrations(&db).unwrap_or_else(|err| panic!("recoverPendingPluginResourceMigrations() error = {err:#}"));
    rt.rollback_plugin_resource_migration_transaction().unwrap_or_else(|err| panic!("clear recovered runtime migration: {err:#}"));
    let state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_plugin", "profiles").unwrap();
    assert!(state.as_ref().is_some_and(|state| state.schema_version == 1 && state.status == "active"), "schema state after crash recovery = {state:?}");
    let record = veer_store::get_plugin_record(&db.db, "migration_plugin", "profiles", "default").unwrap();
    assert_eq!(record.data_json, r#"{"name":"edge"}"#, "record after crash recovery");
    assert_no_plugin_resource_migrations(&db.db);
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceMigrationAllowsReconcileRuntimeApplyWrites.
#[test]
fn migration_allows_reconcile_runtime_apply_writes() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_test_plugin(
        &dir.0,
        "migration_runtime_apply",
        r#"{
  "api_version":"v1","id":"migration_runtime_apply","name":"Migration Runtime Apply","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","resource"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "migration_runtime_apply",
        r#"
plugin.resource({id:"desired",methods:["list"],control_methods:["list","get","create","update","delete"],runtime_update:"runtime_apply"});
plugin.resource({id:"status",methods:["list"],control_methods:["list","get","create","update","delete"],runtime_update:"manual"});
exports.onReconcile = function () {};
exports.onResourceApply = function (ctx) {
  if (ctx.resource && ctx.resource.id === "desired") {
    resources.set("status", "active", {applied:true}, true, false);
  }
};
"#,
    );
    add_record(&db, "migration_runtime_apply", "desired", "active", r#"{"enabled":true}"#, true);

    let rt = new_test_runtime(&db, &cfg);
    rt.begin_plugin_resource_migration_transaction().unwrap();
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("migration_runtime_apply");
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty()), "runtime_apply during migration state = {state:?}");
    let status = veer_store::get_plugin_record(&db.db, "migration_runtime_apply", "status", "active").unwrap();
    assert_eq!(status.data_json, r#"{"applied":true}"#, "runtime_apply status record");
    for resource_id in ["desired", "status"] {
        let schema = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_runtime_apply", resource_id).unwrap();
        assert!(schema.as_ref().is_some_and(|schema| schema.status == "pending" && !schema.transaction_id.is_empty()), "pending schema {resource_id} = {schema:?}");
    }
    rt.commit_plugin_resource_migration_transaction().unwrap();
    for resource_id in ["desired", "status"] {
        let schema = veer_store::plugin_resource_schema_state_or_nil(&db.db, "migration_runtime_apply", resource_id).unwrap();
        assert!(schema.as_ref().is_some_and(|schema| schema.status == "active" && schema.transaction_id.is_empty()), "committed schema {resource_id} = {schema:?}");
    }
    assert_no_plugin_resource_migrations(&db.db);
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceSchemaChangeRequiresVersionBump.
#[test]
fn schema_change_requires_version_bump() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_resource_migration_plugin(&dir.0, "1.0.0", 1, MIGRATION_SCHEMA_V1, "");
    let rt = new_test_runtime(&db, &cfg);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    write_resource_migration_plugin(&dir.0, "1.1.0", 1, MIGRATION_SCHEMA_V2, "");
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("migration_plugin");
    assert!(
        state.as_ref().is_some_and(|state| state.error.contains("schema changed without increasing schema_version")),
        "same-version schema change snapshot = {snapshot:?}"
    );
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceMigrationCannotUseSideEffectAPIs.
#[test]
fn migration_cannot_use_side_effect_apis() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_resource_migration_plugin(&dir.0, "1.0.0", 1, MIGRATION_SCHEMA_V1, "");
    let rt = new_test_runtime(&db, &cfg);
    assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), "migration_plugin");
    write_resource_migration_plugin(
        &dir.0,
        "2.0.0",
        2,
        MIGRATION_SCHEMA_V2,
        r#"
exports.onResourceMigrate = function (ctx) {
  kv.set("forbidden", true);
  return {records: []};
};
"#,
    );
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("migration_plugin");
    assert!(
        state.as_ref().is_some_and(|state| state.error.contains("unavailable during plugin resource migration")),
        "migration side effect snapshot = {snapshot:?}"
    );
    let _ = rt.close_runtime();
}

// ---- the journal's JSON (Go json.Marshal of the store structs) ----

#[test]
fn journal_json_matches_go_encoding() {
    assert_eq!(marshal_plugin_records_json(&[]).unwrap(), "null");
    let record = PluginRecord {
        id: 3,
        plugin_id: "p".into(),
        resource_id: "r".into(),
        record_key: "k".into(),
        data_json: r#"{"a":"<b>"}"#.into(),
        enabled: true,
        revision: 2,
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-02T00:00:00Z".into(),
    };
    let text = marshal_plugin_records_json(std::slice::from_ref(&record)).unwrap();
    // Go's json.Marshal escapes <, > and & in strings.
    assert_eq!(
        text,
        r#"[{"ID":3,"PluginID":"p","ResourceID":"r","RecordKey":"k","DataJSON":"{\"a\":\"\u003cb\u003e\"}","Enabled":true,"Revision":2,"CreatedAt":"2026-01-01T00:00:00Z","UpdatedAt":"2026-01-02T00:00:00Z"}]"#
    );
    assert_eq!(unmarshal_plugin_records_json(&text).unwrap(), vec![record]);
    assert!(unmarshal_plugin_records_json("null").unwrap().is_empty());
    // Go matches field names case-insensitively.
    assert_eq!(unmarshal_plugin_records_json(r#"[{"id":1,"pluginid":"x"}]"#).unwrap()[0].plugin_id, "x");
    assert_eq!(marshal_plugin_runtime_status_json(None).unwrap(), "null");
    assert_eq!(unmarshal_plugin_runtime_status_json("null").unwrap(), None);
    let status = PluginRuntimeStatus { plugin_id: "p".into(), target_type: "resource".into(), target_id: "r".into(), status: "applied".into(), ..Default::default() };
    let text = marshal_plugin_runtime_status_json(Some(&status)).unwrap();
    assert_eq!(text, r#"{"ID":0,"PluginID":"p","TargetType":"resource","TargetID":"r","Status":"applied","Revision":0,"AppliedRevision":0,"LastError":"","UpdatedAt":""}"#);
    assert_eq!(unmarshal_plugin_runtime_status_json(&text).unwrap(), Some(status));
}

#[test]
fn migration_result_value_round_trips() {
    let result = PluginResourceMigrationResult {
        records: vec![PluginResourceMigrationOutputRecord { key: "a".into(), data_json: r#"{"x":1}"#.into(), enabled: false }],
    };
    assert_eq!(plugin_resource_migration_result_from_value(&plugin_resource_migration_result_value(&result)), Some(result));
    assert_eq!(plugin_resource_migration_result_from_value(&GoValue::Nil), None);
}

#[test]
fn begin_with_id_validates_and_refuses_a_second_transaction() {
    let dir = TempDir::new();
    let db = open_test_db();
    let rt = new_test_runtime(&db, &Arc::new((*test_config(&dir.0)).clone()));
    let err = rt.begin_plugin_resource_migration_transaction_with_id("nothex").unwrap_err();
    assert_eq!(format!("{err:#}"), "invalid plugin resource migration transaction id: invalid plugin package identifier");
    rt.begin_plugin_resource_migration_transaction_with_id(" 0123456789ABCDEF0123456789ABCDEF ").unwrap();
    assert_eq!(rt.plugin_resource_migration_transaction_id(), "0123456789abcdef0123456789abcdef");
    let err = rt.begin_plugin_resource_migration_transaction().unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin resource migration transaction 0123456789abcdef0123456789abcdef is already active");
    assert_eq!(rt.begin_implicit_plugin_resource_migration_transaction().unwrap(), ("0123456789abcdef0123456789abcdef".to_string(), false));
    rt.commit_plugin_resource_migration_transaction().unwrap();
    assert!(rt.plugin_resource_migration_transaction_id().is_empty());
    let _ = rt.close_runtime();
}
