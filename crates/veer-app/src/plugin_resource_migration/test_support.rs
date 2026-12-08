//! Go's helpers of plugin_resource_migration_test.go and
//! plugin_resource_transaction_test.go, used across the resource and
//! ownership tests.

use std::path::Path;

use veer_store::RuleStore;

use crate::model::{LoadedPlugin, PluginCatalog};
use crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot;
use crate::plugin_control_runtime::test_support::{write_plugin_control_script, write_test_plugin};
use crate::plugin_control_runtime::PluginControlManager;

/// Go `assertPluginReconcileSuccess`.
pub fn assert_plugin_reconcile_success(rt: &PluginControlManager, catalog: &PluginCatalog, plugin_id: &str) {
    let snapshot = rt.reconcile_catalog(catalog);
    let state = snapshot.state_for(plugin_id);
    assert!(state.as_ref().is_some_and(|state| state.error.is_empty()), "plugin reconcile failed: {snapshot:?}");
}

/// Go `assertNoPluginResourceMigrations`.
pub fn assert_no_plugin_resource_migrations(db: &dyn RuleStore) {
    let migrations = veer_store::get_plugin_resource_migrations(db, "").unwrap();
    assert!(migrations.is_empty(), "pending resource migrations = {migrations:?}");
}

/// Go `transactionPluginWithRuntimeSurfaceForTest`: the catalog plugin
/// with the runtime's registered surface.
pub fn transaction_plugin_with_runtime_surface_for_test(rt: &PluginControlManager, catalog: &PluginCatalog, plugin_id: &str) -> LoadedPlugin {
    let mut catalog = catalog.clone();
    apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
    catalog.plugins.iter().find(|plugin| plugin.id() == plugin_id).cloned().unwrap_or_else(|| panic!("plugin {plugin_id} not found"))
}

/// Go `assertPluginResourceRecordJSON`.
pub fn assert_plugin_resource_record_json(db: &dyn RuleStore, plugin_id: &str, resource_id: &str, key: &str, expected: &str) {
    let record = veer_store::get_plugin_record(db, plugin_id, resource_id, key).unwrap_or_else(|err| panic!("get {plugin_id}/{resource_id}/{key}: {err:#}"));
    assert_eq!(record.data_json, expected, "{plugin_id}/{resource_id}/{key} data");
}

/// Go `migrationSchemaV1`.
pub const MIGRATION_SCHEMA_V1: &str = r#"{
  type: "object",
  required: ["name"],
  properties: {name: {type: "string", minLength: 1}},
  additionalProperties: false
}"#;

/// Go `migrationSchemaV2`.
pub const MIGRATION_SCHEMA_V2: &str = r#"{
  type: "object",
  required: ["name", "port"],
  properties: {
    name: {type: "string", minLength: 1},
    port: {type: "integer", minimum: 1, maximum: 65535}
  },
  additionalProperties: false
}"#;

/// Go `writeResourceMigrationPlugin`.
pub fn write_resource_migration_plugin(dir: &Path, version: &str, schema_version: i64, schema: &str, handlers: &str) {
    let manifest = format!(
        r#"{{
  "api_version": "v1",
  "id": "migration_plugin",
  "name": "Migration Plugin",
  "version": {},
  "kind": "control",
  "control": {{"main": "control.js", "permissions": ["plugin.register", "kv", "resource"]}}
}}"#,
        veer_gocompat::fmt::quote(version)
    );
    write_test_plugin(dir, "migration_plugin", &manifest);
    let control = format!(
        r#"
plugin.resource({{
  id: "profiles",
  methods: ["list", "get", "create", "update", "delete"],
  control_methods: ["list", "get", "create", "update", "delete"],
  schema_version: {schema_version},
  schema: {schema}
}});
exports.onReconcile = function () {{}};
{handlers}
"#
    );
    write_plugin_control_script(dir, "migration_plugin", &control);
}
