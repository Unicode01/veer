//! Port of internal/store/db_plugin_operations_test.go.

mod common;

use std::sync::{Arc, Barrier};

use common::{now_unix_ms, open_db};
use veer_store::*;

fn op(id: &str, plugin: &str, key: &str, kind: &str, status: &str) -> PluginOperation {
    PluginOperation {
        operation_id: id.into(),
        plugin_id: plugin.into(),
        operation_key: key.into(),
        kind: kind.into(),
        status: status.into(),
        input_json: "null".into(),
        state_json: "null".into(),
        result_json: "null".into(),
        error_json: "null".into(),
        ..PluginOperation::default()
    }
}

#[test]
fn plugin_operation_claim_uses_revision_cas() {
    let (_dir, db) = open_db("operations.db");
    let item = PluginOperation {
        input_json: "{}".into(),
        state_json: "{}".into(),
        ..op("00000000000000000000000000000001", "plugin", "default", "router.apply", "pending")
    };
    add_plugin_operation(&db, &item).unwrap();

    let start = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let db = db.clone();
            let start = Arc::clone(&start);
            let id = item.operation_id.clone();
            std::thread::spawn(move || {
                start.wait();
                claim_plugin_operation(&db, "plugin", &id, "null", 1, now_unix_ms())
            })
        })
        .collect();
    let mut successes = 0;
    let mut stale = 0;
    for handle in handles {
        match handle.join().unwrap() {
            Ok(()) => successes += 1,
            Err(err) if is_no_rows(&err) => stale += 1,
            Err(err) => panic!("claim error = {err:#}"),
        }
    }
    assert!(successes == 1 && stale == 1, "claim outcomes success={successes} stale={stale}");
    let claimed = plugin_operation_by_id(&db, "plugin", &item.operation_id).unwrap().expect("claimed");
    assert!(
        claimed.status == "running" && claimed.attempts == 1 && claimed.revision == 2,
        "claimed operation = {claimed:?}"
    );
}

#[test]
fn delete_plugin_data_purges_plugin_operations() {
    let (_dir, db) = open_db("operations-purge.db");
    for plugin_id in ["remove", "keep"] {
        add_plugin_operation(
            &db,
            &op(&format!("{plugin_id}000000000000000000000000000"), plugin_id, "default", "test.run", "pending"),
        )
        .unwrap();
    }
    delete_plugin_data(Some(&db), "remove").unwrap();
    assert_eq!(count_plugin_operations(&db, "remove").unwrap(), 0);
    assert_eq!(count_plugin_operations(&db, "keep").unwrap(), 1);
}

#[test]
fn plugin_operation_stored_bytes_matches_database_accounting() {
    let (_dir, db) = open_db("operations-accounting.db");
    let item = PluginOperation {
        phase: "prepare".into(),
        input_json: r#"{"input":1}"#.into(),
        state_json: r#"{"state":2}"#.into(),
        ..op("00000000000000000000000000000001", "plugin", "default", "router.apply", "pending")
    };
    add_plugin_operation(&db, &item).unwrap();
    let used = plugin_operation_storage_bytes(&db, &item.plugin_id).unwrap();
    assert_eq!(used, plugin_operation_stored_bytes(&item));
}

#[test]
fn plugin_operation_summaries_batch_by_plugin() {
    let (_dir, db) = open_db("operation-summaries.db");
    let now = now_unix_ms();
    let items = [
        op("00000000000000000000000000000001", "alpha", "pending", "test.run", "pending"),
        PluginOperation {
            next_attempt_unix_ms: now + 60_000,
            ..op("00000000000000000000000000000002", "alpha", "retry", "test.run", "retry_wait")
        },
        PluginOperation {
            result_json: r#"{"ok":true}"#.into(),
            ..op("00000000000000000000000000000003", "alpha", "complete", "test.run", "completed")
        },
        PluginOperation {
            state_json: r#"{"step":1}"#.into(),
            ..op("00000000000000000000000000000004", "beta", "running", "test.run", "running")
        },
        op("00000000000000000000000000000005", "ignored", "pending", "test.run", "pending"),
    ];
    for item in &items {
        add_plugin_operation(&db, item).unwrap();
    }

    let ids: Vec<String> = [" beta ", "alpha", "missing", "alpha", ""].iter().map(|s| s.to_string()).collect();
    let summaries = plugin_operation_summaries(&db, &ids, now).unwrap();
    assert_eq!(summaries.len(), 3);
    let alpha = &summaries["alpha"];
    assert!(
        alpha.total == 3
            && alpha.resumable == 1
            && alpha.by_status.get("pending") == Some(&1)
            && alpha.by_status.get("retry_wait") == Some(&1)
            && alpha.by_status.get("completed") == Some(&1),
        "alpha summary = {alpha:?}"
    );
    assert_eq!(alpha.bytes, plugin_operation_storage_bytes(&db, "alpha").unwrap());
    let beta = &summaries["beta"];
    assert!(
        beta.total == 1 && beta.resumable == 1 && beta.by_status.get("running") == Some(&1),
        "beta summary = {beta:?}"
    );
    let missing = &summaries["missing"];
    assert!(
        missing.total == 0 && missing.resumable == 0 && missing.bytes == 0 && missing.by_status.is_empty(),
        "missing summary = {missing:?}"
    );
}
