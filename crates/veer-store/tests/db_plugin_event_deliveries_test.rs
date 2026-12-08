//! Port of internal/store/db_plugin_event_deliveries_test.go and
//! db_plugin_event_delivery_bench_test.go.

mod common;

use common::{now_rfc3339, now_unix_ms, open_db};
use veer_store::*;

fn make_delivery(id: &str, plugin_id: &str) -> PluginEventDelivery {
    PluginEventDelivery {
        delivery_id: id.to_string(),
        plugin_id: plugin_id.to_string(),
        subscription_id: "critical".to_string(),
        topic: "plugin.source.changed".to_string(),
        sequence: 1,
        published_at: now_rfc3339(),
        source_plugin: "source".to_string(),
        target_plugin: plugin_id.to_string(),
        schema_version: 1,
        payload_json: "{}".to_string(),
        max_attempts: 2,
        next_attempt_unix_ms: now_unix_ms(),
        ..PluginEventDelivery::default()
    }
}

#[test]
fn plugin_event_delivery_quota_includes_dead_letters() {
    let (_dir, db) = open_db("events.db");

    let a1 = make_delivery("00000000000000000000000000000001", "sink_a");
    let a2 = make_delivery("00000000000000000000000000000002", "sink_a");
    create_plugin_event_deliveries(Some(&db), &[a1.clone(), a2], 2, 3).unwrap();
    let err = create_plugin_event_deliveries(
        Some(&db),
        &[make_delivery("00000000000000000000000000000003", "sink_a")],
        2,
        3,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("record limit 2"), "per-plugin quota error = {err:#}");
    let b1 = make_delivery("00000000000000000000000000000004", "sink_b");
    create_plugin_event_deliveries(Some(&db), &[b1], 2, 3).unwrap();
    mark_plugin_event_delivery_failure(Some(&db), "sink_a", &a1.delivery_id, 2, now_unix_ms(), true, "failed").unwrap();
    let err = create_plugin_event_deliveries(
        Some(&db),
        &[make_delivery("00000000000000000000000000000005", "sink_b")],
        2,
        3,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("record limit 3"), "global quota with dead letter error = {err:#}");
    assert!(delete_plugin_event_delivery(Some(&db), "sink_a", &a1.delivery_id).unwrap());
    create_plugin_event_deliveries(
        Some(&db),
        &[make_delivery("00000000000000000000000000000006", "sink_b")],
        2,
        3,
    )
    .expect("create after dead letter deletion");
}

#[test]
fn delete_plugin_data_removes_sourced_and_targeted_event_deliveries() {
    let (_dir, db) = open_db("purge.db");
    let now = now_unix_ms();
    let items = [
        PluginEventDelivery {
            delivery_id: "10000000000000000000000000000001".into(),
            plugin_id: "target".into(),
            subscription_id: "events".into(),
            topic: "plugin.source.changed".into(),
            published_at: now_rfc3339(),
            source_plugin: "source".into(),
            target_plugin: "target".into(),
            schema_version: 1,
            payload_json: "{}".into(),
            max_attempts: 2,
            next_attempt_unix_ms: now,
            ..PluginEventDelivery::default()
        },
        PluginEventDelivery {
            delivery_id: "10000000000000000000000000000002".into(),
            plugin_id: "source".into(),
            subscription_id: "events".into(),
            topic: "plugin.source.changed".into(),
            published_at: now_rfc3339(),
            source_plugin: "source".into(),
            target_plugin: "source".into(),
            schema_version: 1,
            payload_json: "{}".into(),
            max_attempts: 2,
            next_attempt_unix_ms: now,
            ..PluginEventDelivery::default()
        },
    ];
    create_plugin_event_deliveries(Some(&db), &items, 10, 20).unwrap();
    delete_plugin_data(Some(&db), "source").unwrap();
    for plugin_id in ["source", "target"] {
        let count = count_plugin_event_deliveries(Some(&db), plugin_id, "", PLUGIN_EVENT_DELIVERY_PENDING).unwrap();
        assert_eq!(count, 0, "pending deliveries for {plugin_id}");
    }
}

#[test]
fn list_and_delete_dead_plugin_event_deliveries() {
    let (_dir, db) = open_db("dead.db");
    let now = now_unix_ms();
    let make = |id: &str, plugin: &str| PluginEventDelivery {
        delivery_id: id.into(),
        plugin_id: plugin.into(),
        subscription_id: "critical".into(),
        topic: "plugin.source.changed".into(),
        published_at: now_rfc3339(),
        source_plugin: "source".into(),
        target_plugin: plugin.into(),
        schema_version: 1,
        payload_json: "{}".into(),
        max_attempts: 2,
        next_attempt_unix_ms: now,
        ..PluginEventDelivery::default()
    };
    let items = [
        make("20000000000000000000000000000001", "sink_a"),
        make("20000000000000000000000000000002", "sink_b"),
        make("20000000000000000000000000000003", "sink_a"),
    ];
    create_plugin_event_deliveries(Some(&db), &items, 10, 20).unwrap();
    for item in &items[..2] {
        mark_plugin_event_delivery_failure(Some(&db), &item.plugin_id, &item.delivery_id, 2, now, true, "handler failed")
            .unwrap();
    }
    let all = list_dead_plugin_event_deliveries(Some(&db), "", 0, 10).unwrap();
    assert!(all.len() == 2 && all[0].id > all[1].id, "ListDeadPluginEventDeliveries(all) = {all:?}");
    let filtered = list_dead_plugin_event_deliveries(Some(&db), "sink_a", 0, 10).unwrap();
    assert!(filtered.len() == 1 && filtered[0].plugin_id == "sink_a", "filtered = {filtered:?}");
    let older = list_dead_plugin_event_deliveries(Some(&db), "", all[0].id, 10).unwrap();
    assert!(older.len() == 1 && older[0].id == all[1].id, "cursor = {older:?}");
    assert!(!delete_dead_plugin_event_delivery(Some(&db), "sink_a", &items[2].delivery_id).unwrap());
    assert!(delete_dead_plugin_event_delivery(Some(&db), "sink_a", &items[0].delivery_id).unwrap());
}

/// Port of `BenchmarkEmptyPluginEventDeliveryQuery` as a timed smoke test.
#[test]
#[ignore = "benchmark; run with --ignored --nocapture"]
fn bench_empty_plugin_event_delivery_query() {
    let (_dir, db) = open_db("events.db");
    let n = 20_000;
    let start = std::time::Instant::now();
    for _ in 0..n {
        let items = get_due_plugin_event_deliveries(Some(&db), "idle_plugin", "events", now_unix_ms(), 128).unwrap();
        assert!(items.is_empty());
    }
    println!("empty due query: {:?}/op", start.elapsed() / n);
}
