//! The persisted log writer (Go has no test file of its own for
//! plugin_control_log_persistence.go; the runtime-restart case is in
//! plugin_control_logs' tests): batching, flushes, close and the row
//! format.

use std::collections::BTreeMap;
use std::time::Duration;

use veer_gocompat::json::{GoMap, GoValue};

use super::*;
use crate::db::test_support::open_test_db;

fn entry(message: &str, fields: Option<BTreeMap<String, GoValue>>) -> PluginLogEntry {
    PluginLogEntry {
        sequence: 1,
        plugin_id: "persist".to_string(),
        level: "info".to_string(),
        message: message.to_string(),
        fields: fields.map(GoMap::from).unwrap_or_else(GoMap::nil),
        event: "action:apply".to_string(),
        worker: "w".to_string(),
        created_at: "2026-11-26T10:00:00.123456789Z".to_string(),
    }
}

/// Rows keep Go's format: `{}` without fields, Go's JSON with them.
#[test]
fn rows_keep_go_format() {
    let row = plugin_log_row(&entry("plain", None));
    assert_eq!(row.fields_json, "{}");
    let row = plugin_log_row(&entry(
        "fields",
        Some(BTreeMap::from([("b".to_string(), GoValue::Float(2.5)), ("a".to_string(), GoValue::String("<x>".to_string()))])),
    ));
    assert_eq!(row.fields_json, r#"{"a":"\u003cx\u003e","b":2.5}"#);
    assert_eq!((row.event.as_str(), row.worker.as_str(), row.created_at.as_str()), ("action:apply", "w", "2026-11-26T10:00:00.123456789Z"));
}

/// Entries are written after the batch delay, at once on a flush, and
/// what is queued at close is written before it returns.
#[test]
fn writer_batches_flushes_and_closes() {
    let db = open_test_db();
    let persistence = new_plugin_log_persistence(Some(&*db)).expect("a writer with a database");
    for i in 0..3 {
        assert!(persistence.enqueue(entry(&format!("entry {i}"), None)));
    }
    assert!(persistence.flush_pending(PLUGIN_LOG_PERSIST_TIMEOUT), "flush");
    assert_eq!(veer_store::count_plugin_logs(Some(&*db), "persist").unwrap(), 3);

    assert!(persistence.enqueue(entry("timed", None)));
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while veer_store::count_plugin_logs(Some(&*db), "persist").unwrap() < 4 {
        assert!(std::time::Instant::now() < deadline, "the batch timer did not write the entry");
        std::thread::sleep(Duration::from_millis(10));
    }

    for i in 0..(PLUGIN_LOG_PERSIST_BATCH_SIZE + 5) {
        assert!(persistence.enqueue(entry(&format!("bulk {i}"), None)));
    }
    assert!(persistence.close_and_flush(PLUGIN_LOG_PERSIST_TIMEOUT), "close");
    assert_eq!(veer_store::count_plugin_logs(Some(&*db), "persist").unwrap(), 4 + PLUGIN_LOG_PERSIST_BATCH_SIZE as u64 + 5);
    assert!(!persistence.enqueue(entry("late", None)), "a closed writer takes nothing");
    assert!(persistence.close_and_flush(PLUGIN_LOG_PERSIST_TIMEOUT), "a second close is a no-op");
    assert_eq!(persistence.dropped_entries("persist"), 0);
}

/// A failed write counts every entry of the batch as dropped.
#[test]
fn failed_writes_count_as_dropped() {
    let db = open_test_db();
    let persistence = new_plugin_log_persistence(Some(&*db)).unwrap();
    db.close().unwrap();
    assert!(persistence.enqueue(entry("lost", None)));
    assert!(persistence.flush_pending(PLUGIN_LOG_PERSIST_TIMEOUT));
    assert_eq!(persistence.dropped_entries("persist"), 1);
    assert!(new_plugin_log_persistence(None).is_none(), "no writer without a database");
}
