//! The resource schemas of the bundled plugins against the databases of
//! their earlier versions.
//!
//! `tests/fixtures/plugin_schemas/history.json` lists, for each resource
//! with a schema, every schema that reached a release or the dev branch, by
//! `schema_version` and digest, with a record the plugin stored under it.
//! The last entry is the current one. The host refuses a plugin whose
//! schema differs from the stored one under the same version, so a changed
//! schema needs a higher version and a new entry here.

use std::collections::BTreeMap;
use std::path::Path;

use veer_gocompat::json::RawJson;
use veer_store::{Db, PluginRecord, PluginResourceSchemaState};

use super::test_support::*;
use crate::model::PluginResource;
use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_integration_test_support::bundled_plugins_source_dir;

const HISTORY: &str = include_str!("../../tests/fixtures/plugin_schemas/history.json");

struct Entry {
    /// The first plugin version with this schema.
    plugin: String,
    schema_version: i64,
    digest: String,
    /// A record it stored; the current schema needs none yet.
    record: serde_json::Value,
}

/// By `<plugin>/<resource>`.
fn history() -> BTreeMap<String, Vec<Entry>> {
    let history: serde_json::Value = serde_json::from_str(HISTORY).expect("history.json");
    let entry = |entry: &serde_json::Value| Entry {
        plugin: entry["plugin"].as_str().expect("plugin").into(),
        schema_version: entry["schema_version"].as_i64().expect("schema_version"),
        digest: entry["digest"].as_str().expect("digest").into(),
        record: entry["record"].clone(),
    };
    history.as_object().unwrap().iter().map(|(key, entries)| (key.clone(), entries.as_array().unwrap().iter().map(entry).collect())).collect()
}

/// The manifest's resources, as written there.
fn resources(plugin_dir: &Path) -> Vec<serde_json::Value> {
    let manifest = std::fs::read(plugin_dir.join("plugin.json")).unwrap_or_else(|err| panic!("{}: {err}", plugin_dir.display()));
    let manifest: serde_json::Value = serde_json::from_slice(&manifest).unwrap_or_else(|err| panic!("{}: {err}", plugin_dir.display()));
    manifest.pointer("/control/register/resources").and_then(|list| list.as_array()).cloned().unwrap_or_default()
}

/// A resource's schema as the host stores it: version and digest.
fn stored_schema(resource: &serde_json::Value) -> (i64, String) {
    let mut resource = PluginResource {
        schema_version: resource["schema_version"].as_i64().unwrap_or_default(),
        schema: RawJson::new(resource["schema"].to_string()),
        ..Default::default()
    };
    crate::plugin_resource_schema::normalize_plugin_resource_schema(&mut resource).expect("a valid schema");
    (resource.schema_version, resource.schema_digest)
}

/// A database as the plugin version of `entry` left it.
fn add_earlier_state(db: &Db, plugin: &str, resource: &str, entry: &Entry) -> PluginRecord {
    assert!(entry.record.is_object(), "history.json: {plugin}/{resource} of {} needs a record that version stored", entry.plugin);
    let state = PluginResourceSchemaState {
        plugin_id: plugin.into(),
        resource_id: resource.into(),
        schema_version: entry.schema_version,
        schema_digest: entry.digest.clone(),
        ..Default::default()
    };
    veer_store::upsert_plugin_resource_schema_state(db, state).unwrap();
    let record = PluginRecord {
        plugin_id: plugin.into(),
        resource_id: resource.into(),
        record_key: "default".into(),
        data_json: entry.record.to_string(),
        enabled: true,
        ..Default::default()
    };
    veer_store::add_plugin_record(db, &record).unwrap();
    veer_store::get_plugin_record(db, plugin, resource, "default").unwrap()
}

/// The schema is the current one and the record is as it was.
fn assert_upgraded(db: &Db, before: &PluginRecord, current: &Entry, from: &str) {
    let (plugin, resource) = (before.plugin_id.as_str(), before.resource_id.as_str());
    let state = veer_store::plugin_resource_schema_state_or_nil(db, plugin, resource).unwrap().expect("a schema state");
    assert_eq!(
        (state.schema_version, state.schema_digest.as_str(), state.status.as_str(), state.transaction_id.as_str()),
        (current.schema_version, current.digest.as_str(), "active", ""),
        "{plugin}/{resource} after an update from {from}"
    );
    let after = veer_store::get_plugin_record(db, plugin, resource, "default").unwrap();
    assert_eq!((&after.data_json, after.enabled), (&before.data_json, true), "{plugin}/{resource} record after an update from {from}");
    assert_no_plugin_resource_migrations(db);
}

/// Every schema of a bundled plugin is the last entry of its history, and
/// no earlier schema had its version.
#[test]
fn bundled_schemas_change_only_with_a_higher_version() {
    let mut history = history();
    let mut problems = Vec::new();
    for dir in std::fs::read_dir(bundled_plugins_source_dir()).unwrap().map(|entry| entry.unwrap().path()).filter(|dir| dir.join("plugin.json").exists()) {
        let plugin = dir.file_name().unwrap().to_string_lossy().into_owned();
        for resource in resources(&dir).iter().filter(|resource| resource["schema"].is_object()) {
            let key = format!("{plugin}/{}", resource["id"].as_str().unwrap());
            let (version, digest) = stored_schema(resource);
            let entries = history.remove(&key).unwrap_or_default();
            let Some((current, earlier)) = entries.split_last() else {
                problems.push(format!("{key} is not in history.json: add {{\"schema_version\": {version}, \"digest\": \"{digest}\"}}"));
                continue;
            };
            let highest = earlier.iter().map(|entry| entry.schema_version).max().unwrap_or_default();
            if version <= highest || (current.schema_version == version && current.digest != digest) {
                problems.push(format!(
                    "{key}: the schema changed, but databases have another one under schema_version {version}: raise it in plugin.json and add an entry with digest {digest} to history.json"
                ));
            } else if (current.schema_version, &current.digest) != (version, &digest) {
                problems.push(format!("{key}: add {{\"schema_version\": {version}, \"digest\": \"{digest}\"}} to history.json, and to the entry before it a record of that version"));
            }
        }
    }
    problems.extend(history.into_keys().map(|key| format!("{key} is in history.json, but no bundled plugin has it")));
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// A database of each earlier version goes on with the current schemas, and
/// its records stay. The plugin is a script with the manifest's resources,
/// so this runs without the plugin's library.
#[test]
fn bundled_plugins_take_over_databases_of_earlier_versions() {
    for (key, entries) in history() {
        let (plugin, resource) = key.split_once('/').unwrap();
        let (current, earlier) = entries.split_last().unwrap();
        for entry in earlier {
            let dir = TempDir::new();
            let manifest = serde_json::json!({
                "api_version": "v1", "id": plugin, "name": plugin, "version": current.plugin, "kind": "control",
                "control": {"main": "control.js", "permissions": ["plugin.register", "resource"]},
                "resources": resources(&bundled_plugins_source_dir().join(plugin)),
            });
            write_test_plugin(&dir.0, plugin, &manifest.to_string());
            write_plugin_control_script(&dir.0, plugin, "exports.onReconcile = function () {}; exports.onResourceApply = function () {};");
            let db = open_test_db();
            let before = add_earlier_state(&db, plugin, resource, entry);
            let cfg = test_config(&dir.0);
            let rt = new_test_runtime(&db, &cfg);
            assert_plugin_reconcile_success(&rt, &test_catalog(&cfg, Some(&db)), plugin);
            assert_upgraded(&db, &before, current, &entry.plugin);
            let _ = rt.close_runtime();
        }
    }
}

/// The same with the plugins' own libraries, which decide what becomes of
/// the records.
#[cfg(target_os = "linux")]
#[test]
fn bundled_plugin_libraries_take_over_databases_of_earlier_versions() {
    use crate::plugin_control_runtime::test_support::plugin_with_runtime_surface_for_test;
    use crate::plugin_integration_test_support::{load_plugin_integration_control_runtime_for_test, require_native_plugin_runtime_for_test};

    for (key, entries) in history() {
        let (plugin, resource) = key.split_once('/').unwrap();
        let (current, earlier) = entries.split_last().unwrap();
        if earlier.is_empty() || !require_native_plugin_runtime_for_test(&[plugin]) {
            continue;
        }
        for entry in earlier {
            let h = load_plugin_integration_control_runtime_for_test(plugin);
            let loaded = plugin_with_runtime_surface_for_test(&h.plugin);
            let before = add_earlier_state(&h.db, plugin, resource, entry);
            h.rt.begin_plugin_resource_migration_transaction().unwrap();
            h.rt.ensure_plugin_resource_schemas(&loaded).unwrap_or_else(|err| panic!("{key} from {}: {err:#}", entry.plugin));
            h.rt.commit_plugin_resource_migration_transaction().unwrap();
            assert_upgraded(&h.db, &before, current, &entry.plugin);
        }
    }
}
