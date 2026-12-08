//! Port of internal/store/db_plugin_storage_usage_test.go and
//! db_plugin_catalog_bench_test.go.

mod common;

use common::{now_unix_ms, open_db};
use veer_store::*;

fn record(plugin: &str, resource: &str, key: &str, data: &str) -> PluginRecord {
    PluginRecord {
        plugin_id: plugin.into(),
        resource_id: resource.into(),
        record_key: key.into(),
        data_json: data.into(),
        enabled: true,
        ..PluginRecord::default()
    }
}

fn operation(id: &str, plugin: &str) -> PluginOperation {
    PluginOperation {
        operation_id: id.into(),
        plugin_id: plugin.into(),
        operation_key: "apply".into(),
        kind: "test.run".into(),
        status: "pending".into(),
        input_json: "null".into(),
        state_json: "null".into(),
        result_json: "null".into(),
        error_json: "null".into(),
        ..PluginOperation::default()
    }
}

#[test]
fn get_plugin_record_storage_usages_matches_scoped_accounting() {
    let (_dir, db) = open_db("storage-usage.db");
    for item in [
        record("alpha", "settings", "default", r#"{"value":1}"#),
        record("beta", "settings", "default", r#"{"value":2}"#),
    ] {
        add_plugin_record(&db, &item).unwrap();
    }
    add_plugin_operation(&db, &operation("00000000000000000000000000000001", "alpha")).unwrap();

    let (by_plugin, global) = get_plugin_record_storage_usages(&db).unwrap();
    assert_eq!(by_plugin.len(), 2);
    for plugin_id in ["alpha", "beta"] {
        let want = get_plugin_record_storage_usage(&db, plugin_id).unwrap();
        assert_eq!(by_plugin[plugin_id], want, "{plugin_id} usage");
    }
    assert_eq!(global, get_global_plugin_record_storage_usage(&db).unwrap());
}

#[test]
fn get_plugin_records_by_plugin_ids_scopes_and_orders_results() {
    let (_dir, db) = open_db("records-by-plugins.db");
    for item in [
        record("alpha", "hooks", "first", "{}"),
        record("beta", "hooks", "only", "{}"),
        record("alpha", "other", "skip", "{}"),
        record("alpha", "hooks", "second", "{}"),
        record("ignored", "hooks", "skip", "{}"),
    ] {
        add_plugin_record(&db, &item).unwrap();
    }

    let ids: Vec<String> = [" beta ", "alpha", "missing", "alpha", ""].iter().map(|s| s.to_string()).collect();
    let records = get_plugin_records_by_plugin_ids(&db, &ids, "hooks").unwrap();
    assert_eq!(records.len(), 3);
    let alpha = &records["alpha"];
    assert!(
        alpha.len() == 2 && alpha[0].record_key == "first" && alpha[1].record_key == "second",
        "alpha records = {alpha:?}"
    );
    let beta = &records["beta"];
    assert!(beta.len() == 1 && beta[0].record_key == "only", "beta records = {beta:?}");
    assert!(records["missing"].is_empty());
}

/// Port of `BenchmarkPluginCatalogReadModel` as a timed smoke test.
#[test]
#[ignore = "benchmark; run with --ignored --nocapture"]
fn bench_plugin_catalog_read_model() {
    let (_dir, db) = open_db("plugin-catalog.db");
    let plugin_ids: Vec<String> = (0..32).map(|i| format!("plugin_{i:02}")).collect();
    for (i, plugin_id) in plugin_ids.iter().enumerate() {
        add_plugin_record(&db, &record(plugin_id, "settings", "default", r#"{"enabled":true}"#)).unwrap();
        add_plugin_operation(
            &db,
            &PluginOperation {
                kind: "router.apply".into(),
                ..operation(&format!("{:032x}", i + 1), plugin_id)
            },
        )
        .unwrap();
        add_plugin_owned_resource(
            &db,
            &PluginOwnedResource {
                plugin_id: plugin_id.clone(),
                resource_type: "link".into(),
                resource_key: format!("{plugin_id}_link"),
                metadata_json: "{}".into(),
                ..PluginOwnedResource::default()
            },
        )
        .unwrap();
    }
    let now = now_unix_ms();
    let n = 50;

    let start = std::time::Instant::now();
    for _ in 0..n {
        get_global_plugin_record_storage_usage(&db).unwrap();
        for plugin_id in &plugin_ids {
            get_plugin_record_storage_usage(&db, plugin_id).unwrap();
            plugin_operation_status_counts(&db, plugin_id).unwrap();
            count_resumable_plugin_operations(&db, plugin_id, now).unwrap();
            plugin_operation_storage_bytes(&db, plugin_id).unwrap();
            get_plugin_owned_resources(&db, plugin_id).unwrap();
            get_plugin_records(&db, plugin_id, "settings").unwrap();
        }
    }
    println!("per_plugin: {:?}/op", start.elapsed() / n);

    let start = std::time::Instant::now();
    for _ in 0..n {
        get_plugin_record_storage_usages(&db).unwrap();
        plugin_operation_summaries(&db, &plugin_ids, now).unwrap();
        get_plugin_owned_resources_by_plugin_ids(&db, &plugin_ids).unwrap();
        get_plugin_records_by_plugin_ids(&db, &plugin_ids, "settings").unwrap();
    }
    println!("batched: {:?}/op", start.elapsed() / n);
}
