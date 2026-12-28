//! Ports of plugin_control_events_test.go, plugin_event_schedule_test.go
//! and the event half of plugin_action_schema_test.go's
//! TestPluginActionAndEventSchemaVersionsAreImmutable. The JavaScript test
//! plugins port verbatim, except that busy waits spin in a helper (the
//! test engine stops a call frame after LOOP_ITERATION_LIMIT iterations).

use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use veer_gocompat::json::{self, GoSlice, RawJson};

use super::*;
use crate::model::{PluginControl, PluginEventAccess, PluginNetAccess};
use crate::plugin_control_runtime::test_support::{
    kv_data, load_plugin_catalog_with_control_registration_and_state_for_test, load_plugin_catalog_with_control_registration_for_test, new_test_runtime,
    open_test_db, plugin_action_by_id_for_test, plugin_by_id_for_test, test_config, wait_for_plugin_record_for_test, wait_until,
    write_plugin_control_script, write_test_plugin, TempDir,
};
use crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID;
use crate::plugin_manifest::pending::PLUGIN_STATUS_ERROR;

/// Go's `t.Cleanup(func() { _ = rt.Close() })`.
struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn kv_record(db: &Db, plugin_id: &str, key: &str) -> String {
    wait_for_plugin_record_for_test(db, plugin_id, PLUGIN_CONTROL_KV_RESOURCE_ID, key, Duration::from_secs(2)).data_json
}

fn assert_contains_all(data: &str, wants: &[&str]) {
    for want in wants {
        assert!(data.contains(want), "data = {data}, want {want}");
    }
}

fn publication(topic: &str, source: &str, target: &str, schema_version: i64, payload: &str) -> PluginControlEventPublication {
    PluginControlEventPublication {
        topic: topic.to_string(),
        source_plugin: source.to_string(),
        target_plugin: target.to_string(),
        schema_version,
        payload: payload.as_bytes().to_vec(),
        ..Default::default()
    }
}

/// Go TestPluginEventBusDeliversSystemEventToWorker.
#[test]
fn event_bus_delivers_system_event_to_worker() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "event_plugin",
        r#"{
  "api_version": "v1",
  "id": "event_plugin",
  "name": "Event Plugin",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "kv", "net.admin", "plugin.register", "worker"],
    "net_access": [{"interfaces": ["eth*"], "operations": ["link.read"]}]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "event_plugin",
        r#"
events.subscribe({id: 'links', topic: 'net.link', worker: 'net_events', handler: 'onLink', queue_size: 4});
exports.onLink = function (ctx) {
  // A subscription starts with a resync; this test follows one link event.
  if (ctx.event.payload.operation === 'resync') return;
  kv.set('last_link', {
    topic: ctx.event.topic,
    sequence: ctx.event.sequence,
    operation: ctx.event.payload.operation,
    name: ctx.event.payload.name,
    worker: ctx.worker.name
  });
};
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let snapshot = rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let state = snapshot.state_for("event_plugin").expect("event plugin state");
    assert!(state.error.is_empty(), "event plugin reconcile state = {state:?}");

    let result = rt.publish_plugin_control_event(publication(PLUGIN_EVENT_TOPIC_NET_LINK, "veer", "", 0, r#"{"operation":"update","name":"eth0"}"#));
    assert!(result.matched == 1 && result.enqueued == 1 && result.dropped == 0, "publish result = {result:?}, want one enqueue");
    let record = kv_record(&db, "event_plugin", "last_link");
    assert_contains_all(&record, &[r#""topic":"net.link""#, r#""operation":"update""#, r#""name":"eth0""#, r#""worker":"net_events""#]);
    // The subscription also received the resync it gets when it starts (the
    // counter follows the handler's return; Go read it at once).
    wait_until("both deliveries counted", Duration::from_secs(2), || rt.plugin_event_bus_snapshot("event_plugin").delivered == 2);
    let stats = rt.plugin_event_bus_snapshot("event_plugin");
    assert!(stats.subscription_count == 1 && stats.delivered == 2 && stats.errors == 0 && stats.dropped == 0, "event stats = {stats:?}");
}

/// Go TestPluginEventBusFloodDropsWithoutBlockingPublisher.
#[test]
fn event_bus_flood_drops_without_blocking_publisher() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "slow_events",
        r#"{
  "api_version": "v1",
  "id": "slow_events",
  "name": "Slow Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.register", "worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "slow_events",
        r#"
events.subscribe({id: 'slow', topic: 'plugin.slow_events.test', worker: 'slow', handler: 'onEvent', queue_size: 1});
function spin() { for (var i = 0; i < 200; i++) {} }
exports.onEvent = function () {
  var until = Date.now() + 150;
  while (Date.now() < until) { spin(); }
};
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_for_test(&cfg));

    let started = Instant::now();
    for _ in 0..100 {
        rt.publish_plugin_control_event(publication("plugin.slow_events.test", "slow_events", "slow_events", 0, "{}"));
    }
    let elapsed = started.elapsed();
    assert!(elapsed <= Duration::from_millis(100), "100 event publishes blocked for {elapsed:?}");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let stats = rt.plugin_event_bus_snapshot("slow_events");
        if stats.dropped > 0 && stats.delivered > 0 {
            assert_eq!(stats.enqueued + stats.dropped, 100, "event accounting = {stats:?}, want 100 publications");
            break;
        }
        assert!(Instant::now() < deadline, "event flood did not drain/drop in time: {stats:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go TestPluginEventSubscriptionPermissionsAndCleanup/net topic requires
/// net admin.
#[test]
fn event_subscription_net_topic_requires_net_admin() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "denied_events",
        r#"{
  "api_version": "v1",
  "id": "denied_events",
  "name": "Denied Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.register", "worker"]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "denied_events", "events.subscribe({id: 'links', topic: 'net.link'});");
    let cfg = test_config(&dir.0);
    let catalog = load_plugin_catalog_with_control_registration_for_test(&cfg);
    let plugin = plugin_by_id_for_test(&catalog, "denied_events");
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("requires net.admin permission"), "denied event plugin = {plugin:?}");
}

/// Go TestPluginEventSubscriptionPermissionsAndCleanup/deactivate removes
/// subscriptions.
#[test]
fn event_subscription_deactivate_removes_subscriptions() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "cleanup_events",
        r#"{
  "api_version": "v1",
  "id": "cleanup_events",
  "name": "Cleanup Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.register", "worker"]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "cleanup_events", "\nevents.subscribe({id: 'own', topic: 'plugin.cleanup_events.test'});\nexports.onEvent = function () {};\n");
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_for_test(&cfg));
    assert_eq!(rt.plugin_event_bus_snapshot("cleanup_events").subscription_count, 1, "subscription count before deactivate");
    rt.reconcile_catalog(&crate::model::PluginCatalog::default());
    assert_eq!(rt.plugin_event_bus_snapshot("cleanup_events").subscription_count, 0, "subscription count after deactivate");
    let result = rt.publish_plugin_control_event(publication("plugin.cleanup_events.test", "cleanup_events", "cleanup_events", 0, "{}"));
    assert!(result.matched == 0 && result.enqueued == 0, "publish after deactivate = {result:?}");
}

/// The subscriptions of a disabled plugin last until the end of the reconcile
/// that takes it down, after its onDeactivate and its instance. What one still
/// holds is refused: it would run after the one, or start the other again.
#[test]
fn a_subscription_of_a_disabled_plugin_delivers_nothing() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "event_plugin",
        r#"{
  "api_version": "v1",
  "id": "event_plugin",
  "name": "Event Plugin",
  "version": "1.0.0",
  "kind": "control",
  "control": {"main": "control.js", "permissions": ["event", "kv", "plugin.register", "worker"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "event_plugin",
        "events.subscribe({id: 'own', topic: 'plugin.event_plugin.test'});\nexports.onEvent = function () { kv.set('ran', {value: true}); };\n",
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let sub = rt.plugin_event_subscriptions("event_plugin").remove(0);
    let event = PluginControlBusEvent {
        topic: "plugin.event_plugin.test".into(),
        source_plugin: "event_plugin".into(),
        schema_version: sub.spec.schema_version,
        payload: b"{}".to_vec(),
        ..Default::default()
    };
    let ran = || kv_data(&db, "event_plugin", "ran").is_some();

    veer_store::set_plugin_enabled(&db.db, "event_plugin", false).unwrap();
    rt.deliver_plugin_control_event(&sub, event.clone());
    assert!(!ran() && sub.last.lock().error == "plugin is no longer active", "an event reached a disabled plugin: {}", sub.last.lock().error);
    rt.deliver_plugin_control_event_batch(&sub, vec![event.clone()]);
    assert!(!ran() && sub.errors.load(Ordering::SeqCst) == 2, "a batch of events reached a disabled plugin");

    veer_store::set_plugin_enabled(&db.db, "event_plugin", true).unwrap();
    rt.deliver_plugin_control_event(&sub, event);
    assert!(ran(), "no event reached the plugin that is enabled again");
}

/// Nor a durable one, which costs it no attempt: it is delivered when the
/// plugin is enabled again.
#[test]
fn a_durable_event_waits_for_a_disabled_plugin() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "durable_wait",
        r#"{
  "api_version": "v1",
  "id": "durable_wait",
  "name": "Durable Wait",
  "version": "1.0.0",
  "kind": "control",
  "control": {"main": "control.js", "permissions": ["event", "kv", "plugin.register", "worker"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "durable_wait",
        r#"
events.subscribe({id: 'kept', topic: 'plugin.durable_wait.changed', delivery: 'durable', max_attempts: 1});
exports.onEvent = function (ctx) { kv.set('delivered', {attempt: ctx.event.attempt}); };
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let reconcile = || rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    reconcile();
    let sub = rt.plugin_event_subscriptions("durable_wait").remove(0);

    veer_store::set_plugin_enabled(&db.db, "durable_wait", false).unwrap();
    let result = rt.publish_plugin_control_event(publication("plugin.durable_wait.changed", "durable_wait", "durable_wait", 1, "{}"));
    assert!(result.persisted == 1 && result.enqueued == 1, "durable publication = {result:?}");
    wait_until("the delivery refused", Duration::from_secs(5), || sub.durable_in_flight.lock().is_empty());
    assert!(kv_data(&db, "durable_wait", "delivered").is_none(), "a durable event reached a disabled plugin");
    let stats = rt.plugin_event_bus_snapshot("durable_wait");
    assert!(stats.durable_pending == 1 && stats.dead_letters == 0 && stats.errors == 0, "stats of the refused delivery = {stats:?}");
    reconcile();
    assert!(rt.plugin_event_subscriptions("durable_wait").is_empty(), "the disabled plugin is still subscribed");

    veer_store::set_plugin_enabled(&db.db, "durable_wait", true).unwrap();
    reconcile();
    assert_contains_all(&kv_record(&db, "durable_wait", "delivered"), &[r#""attempt":1"#]);
}

/// Go TestPluginEventBusCrossPluginAccessIsExplicitAndSourceBound.
#[test]
fn event_bus_cross_plugin_access_is_explicit_and_source_bound() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "event_source",
        r#"{
  "api_version": "v1",
  "id": "event_source",
  "name": "Event Source",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.register"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "event_source",
        r#"
plugin.action({id: 'publish', runtime_update: 'runtime_query'});
exports.onAction = function (ctx) {
  return events.publish('plugin.event_source.session.changed', ctx.payload);
};
"#,
    );
    write_test_plugin(
        &dir.0,
        "event_sink",
        r#"{
  "api_version": "v1",
  "id": "event_sink",
  "name": "Event Sink",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "kv", "plugin.event", "plugin.register", "worker"],
    "event_access": [{
      "plugin": "event_source",
      "topic_prefixes": ["plugin.event_source.session"]
    }]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "event_sink",
        r#"
events.subscribe({id: 'source_sessions', topic: 'plugin.event_source.session', match: 'prefix', worker: 'events'});
exports.onEvent = function (ctx) {
  kv.set('last_cross_event', {
    topic: ctx.event.topic,
    source_plugin: ctx.event.source_plugin,
    value: ctx.event.payload.value
  });
};
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let catalog = load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let snapshot = rt.reconcile_catalog(&catalog);
    for plugin_id in ["event_source", "event_sink"] {
        let state = snapshot.state_for(plugin_id).unwrap_or_default();
        assert!(state.error.is_empty(), "{plugin_id} reconcile state = {state:?}");
    }

    let source = plugin_by_id_for_test(&catalog, "event_source");
    let result = rt.query_action(&source, &plugin_action_by_id_for_test(&source, "publish"), br#"{"value":7}"#).expect("publish cross-plugin event");
    let result_json = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    assert!(result_json.contains(r#""enqueued":1"#), "publish result = {result_json}, want one enqueue");
    let record = kv_record(&db, "event_sink", "last_cross_event");
    assert_contains_all(&record, &[r#""topic":"plugin.event_source.session.changed""#, r#""source_plugin":"event_source""#, r#""value":7"#]);

    for publication in [
        publication("plugin.event_source.private.changed", "event_source", "", 0, "{}"),
        publication("plugin.event_source.session.changed", "spoofed_source", "", 0, "{}"),
    ] {
        let topic = publication.topic.clone();
        let got = rt.publish_plugin_control_event(publication);
        assert!(got.matched == 0 && got.enqueued == 0, "unauthorized publication {topic} matched: {got:?}");
    }
}

/// Go TestPluginEventAccessManifestAndSubscriptionValidation/event access
/// requires cross-plugin permission.
#[test]
fn event_access_requires_cross_plugin_permission() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "missing_event_permission",
        r#"{
  "api_version": "v1",
  "id": "missing_event_permission",
  "name": "Missing Event Permission",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.register", "worker"],
    "event_access": [{"plugin":"source","topic_prefixes":["plugin.source.status"]}]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "missing_event_permission", "");
    let catalog = crate::plugin_runtime::load_plugin_catalog(Some(&test_config(&dir.0)));
    let plugin = catalog.plugins.iter().find(|candidate| candidate.source == "missing_event_permission").cloned().unwrap_or_default();
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("event_access requires plugin.event permission"), "plugin = {plugin:?}");
}

/// Go TestPluginEventAccessManifestAndSubscriptionValidation/subscription
/// must stay under declared prefix.
#[test]
fn event_subscription_must_stay_under_declared_prefix() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "narrow_event_access",
        r#"{
  "api_version": "v1",
  "id": "narrow_event_access",
  "name": "Narrow Event Access",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "plugin.event", "plugin.register", "worker"],
    "event_access": [{"plugin":"source","topic_prefixes":["plugin.source.status"]}]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "narrow_event_access", "events.subscribe({id:'private',topic:'plugin.source.private'});");
    let plugin = plugin_by_id_for_test(&load_plugin_catalog_with_control_registration_for_test(&test_config(&dir.0)), "narrow_event_access");
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("is not declared in event_access"), "plugin = {plugin:?}");
}

fn event_plugin(id: &str, permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: strings(permissions), ..Default::default() }));
    plugin
}

/// Go TestPluginEventAccessManifestAndSubscriptionValidation/plugin
/// lifecycle remains a system topic, and /plugin lifecycle cannot be
/// claimed as custom access.
#[test]
fn plugin_lifecycle_remains_a_system_topic() {
    let plugin = event_plugin("lifecycle_sink", &["event", "worker"]);
    let mut spec = PluginEventSubscription { id: "lifecycle".to_string(), topic: PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE.to_string(), ..Default::default() };
    normalize_plugin_event_subscription(&plugin, &mut spec).expect("normalize lifecycle subscription");

    let mut control = PluginControl {
        main: "control.js".to_string(),
        permissions: strings(&["event", "plugin.event", "worker"]),
        event_access: vec![PluginEventAccess { plugin: "lifecycle".to_string(), topic_prefixes: strings(&[PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE]) }].into(),
        ..Default::default()
    };
    let err = crate::plugin_manifest::normalize_plugin_control(&mut control).expect_err("lifecycle event access must be refused");
    assert!(format!("{err:#}").contains("reserved for the Veer lifecycle event"), "normalize lifecycle event access error = {err:#}");
}

/// Not in Go: `readonly.changed` needs no permission and reaches every
/// plugin; `plugin.host()` reports the mode.
#[test]
fn read_only_mode_in_plugin_host_and_events() {
    use crate::api_read_only::{write_read_only_file, ReadOnlyMode, ReadOnlyRecord};
    use crate::plugin_control_runtime::test_support::{kv_data, load_test_plugin_by_id};

    let plugin = event_plugin("readonly_sink", &["event", "worker"]);
    let event = PluginControlBusEvent {
        topic: PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED.to_string(),
        source_plugin: "veer".to_string(),
        payload: br#"{"read_only":true,"paused_until":0}"#.to_vec(),
        ..Default::default()
    };
    assert!(plugin_event_delivery_allowed(&plugin, &event) && plugin_event_delivery_allowed(&event_plugin("other", &[]), &event));
    for (topic, r#match) in [(PLUGIN_EVENT_TOPIC_READ_ONLY_CHANGED, ""), ("readonly", PLUGIN_EVENT_MATCH_PREFIX)] {
        let mut spec = PluginEventSubscription { id: "ro".to_string(), topic: topic.to_string(), r#match: r#match.to_string(), ..Default::default() };
        normalize_plugin_event_subscription(&plugin, &mut spec).unwrap_or_else(|err| panic!("{topic}: {err:#}"));
    }
    assert!(!valid_plugin_system_event_subscription_topic("readonly.other", ""));

    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "readonly_sink",
        r#"{"api_version":"v1","id":"readonly_sink","name":"Read-only Sink","version":"1.0.0","kind":"control","actions":[{"id":"host","runtime_update":"runtime_apply"}],"control":{"main":"control.js","permissions":["event","kv","plugin.register","worker"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "readonly_sink",
        r#"
events.subscribe({id: 'ro', topic: 'readonly.changed'});
exports.onEvent = function (ctx) { kv.set('last_event', {topic: ctx.event.topic, payload: ctx.event.payload}); };
exports.onAction = function () { var h = plugin.host(); kv.set('host', {read_only: h.read_only, paused_until: h.read_only_paused_until}); };
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let host = |rt: &PluginControlManager| {
        let plugin = load_test_plugin_by_id(&cfg, "readonly_sink");
        rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
        kv_data(&db, "readonly_sink", "host").expect("host")
    };
    // Not wired: off.
    assert_eq!(host(&rt), r#"{"paused_until":0,"read_only":false}"#);
    let state = TempDir::new();
    let mode = ReadOnlyMode::in_dir(&state.0.to_string_lossy());
    rt.set_read_only_mode(Arc::clone(&mode));
    let snapshot = rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    assert!(snapshot.state_for("readonly_sink").is_some_and(|state| state.error.is_empty()), "{snapshot:?}");
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, ..Default::default() }).unwrap();
    #[cfg(target_os = "linux")]
    {
        let record = kv_record(&db, "readonly_sink", "last_event");
        assert_contains_all(&record, &[r#""topic":"readonly.changed""#, r#""read_only":true"#, r#""paused_until":0"#]);
    }
    mode.invalidate();
    assert_eq!(host(&rt), r#"{"paused_until":0,"read_only":true}"#);
    let until = veer_gocompat::time::GoTime::now().unix_sec() + 3600;
    write_read_only_file(mode.path(), &ReadOnlyRecord { enabled: true, paused_until: until, ..Default::default() }).unwrap();
    mode.invalidate();
    assert_eq!(host(&rt), format!(r#"{{"paused_until":{until},"read_only":false}}"#));
    #[cfg(target_os = "linux")]
    wait_until("the pause event", Duration::from_secs(3), || {
        kv_data(&db, "readonly_sink", "last_event").is_some_and(|record| record.contains(&format!(r#""paused_until":{until}"#)))
    });
}

/// Go TestPluginNetworkEventRequiresAccessToEveryReferencedInterface.
#[test]
fn network_event_requires_access_to_every_referenced_interface() {
    let mut plugin = event_plugin("route_sink", &["event", "net.admin", "worker"]);
    plugin.plugin_manifest__control.as_mut().unwrap().net_access =
        vec![PluginNetAccess { interfaces: strings(&["eth*"]), operations: strings(&["link.read"]), ..Default::default() }].into();
    assert!(
        plugin_event_net_access_allowed(&plugin, br#"{"interfaces":["eth0","eth1"],"interface_resolution_complete":true}"#),
        "authorized multipath event was rejected"
    );
    assert!(
        !plugin_event_net_access_allowed(&plugin, br#"{"interfaces":["eth0","wan0"],"interface_resolution_complete":true}"#),
        "partially authorized multipath event was accepted"
    );
    assert!(!plugin_event_net_access_allowed(&plugin, br#"{"interface_resolution_complete":false,"interfaces":["eth0"]}"#), "incompletely resolved route event was accepted");
}

/// Go TestStoppedPluginEventSubscriptionDiscardsQueuedEvents.
#[test]
fn stopped_subscription_discards_queued_events() {
    let sub = PluginControlEventSubscriptionRuntime::new(
        "stopped_events",
        PluginEventSubscription { id: "events".to_string(), queue_size: 1, ..Default::default() },
    );
    let event = PluginControlBusEvent { topic: "plugin.stopped_events.test".to_string(), payload: b"{}".to_vec(), ..Default::default() };
    assert_eq!(sub.try_send(event), SendOutcome::Queued);
    sub.stop_runtime();
    sub.stop_runtime();
    let (done_tx, done_rx) = mpsc::channel();
    let runner = sub.clone();
    std::thread::spawn(move || {
        run_plugin_event_subscription(Weak::new(), runner);
        let _ = done_tx.send(());
    });
    done_rx.recv_timeout(Duration::from_secs(1)).expect("stopped subscription did not exit");
    assert!(
        sub.delivered.load(Ordering::SeqCst) == 0 && sub.errors.load(Ordering::SeqCst) == 0,
        "stopped subscription processed queued event: delivered={} errors={}",
        sub.delivered.load(Ordering::SeqCst),
        sub.errors.load(Ordering::SeqCst)
    );
}

/// Go TestPluginEventSchemaRejectsBeforeQueueAndAcceptsMatchingVersion.
#[test]
fn event_schema_rejects_before_queue_and_accepts_matching_version() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "schema_events",
        r#"{
  "api_version": "v1",
  "id": "schema_events",
  "name": "Schema Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "kv", "plugin.register", "worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "schema_events",
        r#"
events.subscribe({
  id: 'updates',
  topic: 'plugin.schema_events.updated',
  worker: 'events',
  schema_version: 2,
  schema: {
    type: 'object',
    required: ['value'],
    properties: {value: {type: 'integer'}},
    additionalProperties: false
  }
});
plugin.action({id: 'publish', runtime_update: 'runtime_query'});
exports.onAction = function (ctx) {
  return events.publish('plugin.schema_events.updated', ctx.payload, {schema_version: 2});
};
exports.onEvent = function (ctx) {
  kv.set('schema_event', {value: ctx.event.payload.value, schema_version: ctx.event.schema_version});
};
"#,
    );
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let catalog = load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db);
    let snapshot = rt.reconcile_catalog(&catalog);
    let state = snapshot.state_for("schema_events").unwrap_or_default();
    assert!(state.error.is_empty(), "schema event reconcile = {state:?}");

    let wrong_payload = rt.publish_plugin_control_event(publication("plugin.schema_events.updated", "schema_events", "schema_events", 2, r#"{"value":"bad"}"#));
    assert!(wrong_payload.matched == 1 && wrong_payload.rejected == 1 && wrong_payload.enqueued == 0, "wrong payload publication = {wrong_payload:?}");
    let wrong_version = rt.publish_plugin_control_event(publication("plugin.schema_events.updated", "schema_events", "schema_events", 1, r#"{"value":7}"#));
    assert!(wrong_version.matched == 1 && wrong_version.rejected == 1 && wrong_version.enqueued == 0, "wrong version publication = {wrong_version:?}");
    let stats = rt.plugin_event_bus_snapshot("schema_events");
    assert!(stats.rejected == 2 && stats.enqueued == 0 && stats.pending == 0, "rejected event stats = {stats:?}");

    let plugin = plugin_by_id_for_test(&catalog, "schema_events");
    let result = rt.query_action(&plugin, &plugin_action_by_id_for_test(&plugin, "publish"), br#"{"value":7}"#).expect("publish schema event action");
    let accepted = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    assert_contains_all(&accepted, &[r#""matched":1"#, r#""enqueued":1"#, r#""rejected":0"#]);
    let record = kv_record(&db, "schema_events", "schema_event");
    assert_contains_all(&record, &[r#""value":7"#, r#""schema_version":2"#]);
}

/// Go TestPluginDurableEventRetriesDeadLettersAndManualRecovery.
#[test]
fn durable_event_retries_dead_letters_and_manual_recovery() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "durable_events",
        r#"{
  "api_version":"v1",
  "id":"durable_events",
  "name":"Durable Events",
  "version":"1.0.0",
  "kind":"control",
  "control":{
    "main":"control.js",
    "permissions":["event","kv","plugin.register","worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "durable_events",
        r#"
events.subscribe({
  id: 'critical',
  topic: 'plugin.durable_events.changed',
  worker: 'critical_events',
  handler: 'onCritical',
  queue_size: 2,
  delivery: 'durable',
  max_attempts: 2,
  retry_delay_ms: 100
});
plugin.action({id: 'dead_letters', runtime_update: 'runtime_query'});
plugin.action({id: 'allow_delivery', runtime_update: 'runtime_query'});
plugin.action({id: 'retry_delivery', runtime_update: 'runtime_query'});
plugin.action({id: 'discard_delivery', runtime_update: 'runtime_query'});
exports.onCritical = function (ctx) {
  var allowed = kv.get('allow_delivery');
  if (!allowed || allowed.data !== true) throw new Error('delivery is intentionally blocked');
  kv.set('delivered', {
    delivery_id: ctx.event.delivery_id,
    delivery: ctx.event.delivery,
    attempt: ctx.event.attempt,
    value: ctx.event.payload.value
  });
};
exports.onAction = function (ctx) {
  if (ctx.action.id === 'dead_letters') return events.deadLetters({limit: 10});
  if (ctx.action.id === 'allow_delivery') {
    kv.set('allow_delivery', true);
    return {allowed: true};
  }
  if (ctx.action.id === 'retry_delivery') return events.retry(ctx.payload.delivery_id);
  if (ctx.action.id === 'discard_delivery') return events.discard(ctx.payload.delivery_id);
};
"#,
    );
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let catalog = load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db);
    let snapshot = rt.reconcile_catalog(&catalog);
    let state = snapshot.state_for("durable_events").unwrap_or_default();
    assert!(state.error.is_empty(), "durable event reconcile = {state:?}");

    let result = rt.publish_plugin_control_event(publication("plugin.durable_events.changed", "durable_events", "durable_events", 1, r#"{"value":17}"#));
    assert!(result.matched == 1 && result.persisted == 1 && result.enqueued == 1 && result.dropped == 0, "durable publication = {result:?}");

    let deadline = Instant::now() + Duration::from_secs(4);
    let dead = loop {
        let items = store::get_dead_plugin_event_deliveries(Some(&*db), "durable_events", 10).unwrap();
        if items.len() == 1 {
            break items[0].clone();
        }
        assert!(Instant::now() < deadline, "durable event did not reach dead letter: {:?}", rt.plugin_event_bus_snapshot("durable_events"));
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        dead.attempts == 2 && dead.max_attempts == 2 && dead.status == store::PLUGIN_EVENT_DELIVERY_DEAD && dead.last_error.contains("intentionally blocked"),
        "dead delivery = {dead:?}"
    );

    let plugin = plugin_by_id_for_test(&catalog, "durable_events");
    let dead_result = rt.query_action(&plugin, &plugin_action_by_id_for_test(&plugin, "dead_letters"), b"{}").expect("list dead letters");
    let dead_json = String::from_utf8(json::marshal(&dead_result).unwrap()).unwrap();
    assert!(dead_json.contains(&dead.delivery_id) && dead_json.contains(r#""value":17"#), "dead letter API result = {dead_json}");
    rt.query_action(&plugin, &plugin_action_by_id_for_test(&plugin, "allow_delivery"), b"{}").expect("allow durable delivery");
    let retry_payload = format!(r#"{{"delivery_id":"{}"}}"#, dead.delivery_id);
    rt.query_action(&plugin, &plugin_action_by_id_for_test(&plugin, "retry_delivery"), retry_payload.as_bytes()).expect("retry durable delivery");
    let record = kv_record(&db, "durable_events", "delivered");
    assert_contains_all(&record, &[&dead.delivery_id, r#""delivery":"durable""#, r#""value":17"#]);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match store::get_plugin_event_delivery(Some(&*db), "durable_events", &dead.delivery_id) {
            Err(err) if store::is_no_rows(&err) => break,
            Err(err) => panic!("{err:#}"),
            Ok(_) => assert!(Instant::now() < deadline, "acknowledged durable delivery remained in the outbox"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    wait_until("the acknowledgement counted", Duration::from_secs(2), || rt.plugin_event_bus_snapshot("durable_events").delivered == 1);
    let stats = rt.plugin_event_bus_snapshot("durable_events");
    assert!(
        stats.delivered == 1 && stats.retried == 1 && stats.durable_pending == 0 && stats.dead_letters == 0 && stats.errors == 2,
        "durable event stats = {stats:?}"
    );
}

/// Go TestPluginDurableEventRecoversPendingDeliveryAfterRuntimeStart.
#[test]
fn durable_event_recovers_pending_delivery_after_runtime_start() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "durable_restart",
        r#"{
  "api_version":"v1",
  "id":"durable_restart",
  "name":"Durable Restart",
  "version":"1.0.0",
  "kind":"control",
  "control":{
    "main":"control.js",
    "permissions":["event","kv","plugin.register","worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "durable_restart",
        r#"
events.subscribe({
  id: 'restart',
  topic: 'plugin.durable_restart.pending',
  worker: 'events',
  delivery: 'durable'
});
exports.onEvent = function (ctx) {
  kv.set('recovered', {delivery_id: ctx.event.delivery_id, attempt: ctx.event.attempt, value: ctx.event.payload.value});
};
"#,
    );
    let db = open_test_db();
    let delivery_id = new_plugin_package_id().unwrap();
    store::create_plugin_event_deliveries(
        Some(&*db),
        &[store::PluginEventDelivery {
            delivery_id: delivery_id.clone(),
            plugin_id: "durable_restart".to_string(),
            subscription_id: "restart".to_string(),
            topic: "plugin.durable_restart.pending".to_string(),
            sequence: 41,
            published_at: published_at_now(),
            source_plugin: "durable_restart".to_string(),
            target_plugin: "durable_restart".to_string(),
            schema_version: 1,
            payload_json: r#"{"value":23}"#.to_string(),
            max_attempts: 8,
            next_attempt_unix_ms: unix_milli_now() - 1000,
            ..Default::default()
        }],
        PLUGIN_EVENT_DURABLE_PER_PLUGIN_MAX,
        PLUGIN_EVENT_DURABLE_GLOBAL_MAX,
    )
    .unwrap();

    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let snapshot = rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let state = snapshot.state_for("durable_restart").unwrap_or_default();
    assert!(state.error.is_empty(), "restart event reconcile = {state:?}");
    let record = kv_record(&db, "durable_restart", "recovered");
    assert_contains_all(&record, &[&delivery_id, r#""attempt":1"#, r#""value":23"#]);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match store::get_plugin_event_delivery(Some(&*db), "durable_restart", &delivery_id) {
            Err(err) if store::is_no_rows(&err) => break,
            Err(err) => panic!("{err:#}"),
            Ok(_) => assert!(Instant::now() < deadline, "recovered durable delivery was not acknowledged"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go TestPluginDurableEventQueueDefersWithoutDropping.
#[test]
fn durable_event_queue_defers_without_dropping() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "durable_queue",
        r#"{
  "api_version":"v1",
  "id":"durable_queue",
  "name":"Durable Queue",
  "version":"1.0.0",
  "kind":"control",
  "control":{
    "main":"control.js",
    "permissions":["event","kv","plugin.register","worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "durable_queue",
        r#"
events.subscribe({
  id: 'queue',
  topic: 'plugin.durable_queue.item',
  worker: 'events',
  queue_size: 1,
  delivery: 'durable'
});
function spin() { for (var i = 0; i < 200; i++) {} }
exports.onEvent = function () {
  var until = Date.now() + 30;
  while (Date.now() < until) { spin(); }
  var current = kv.get('count');
  kv.set('count', {value: current ? Number(current.data.value) + 1 : 1});
};
"#,
    );
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let mut deferred = 0;
    for i in 0..12 {
        let result = rt.publish_plugin_control_event(publication("plugin.durable_queue.item", "durable_queue", "durable_queue", 1, "{}"));
        assert!(result.persisted == 1 && result.dropped == 0 && result.rejected == 0, "durable queue publication {i} = {result:?}");
        deferred += result.deferred;
    }
    assert!(deferred > 0, "durable queue never exercised deferred persistence");
    let deadline = Instant::now() + Duration::from_secs(5);
    let stats = loop {
        let record = store::get_plugin_record(&*db, "durable_queue", PLUGIN_CONTROL_KV_RESOURCE_ID, "count");
        let stats = rt.plugin_event_bus_snapshot("durable_queue");
        if let Ok(record) = &record {
            if record.data_json.contains(r#""value":12"#) && stats.delivered == 12 && stats.durable_pending == 0 {
                break stats;
            }
        }
        if let Err(err) = &record {
            assert!(store::is_no_rows(err), "{err:#}");
        }
        assert!(Instant::now() < deadline, "durable queue did not drain: record={:?} stats={stats:?}", record.map(|record| record.data_json));
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(stats.delivered == 12 && stats.dropped == 0 && stats.durable_pending == 0 && stats.errors == 0, "durable queue stats = {stats:?}");
}

/// Go TestPluginDurableEventSchedulesNextRetryAndIdleRecovery
/// (plugin_event_schedule_test.go).
#[test]
fn durable_event_schedules_next_retry_and_idle_recovery() {
    let db = open_test_db();
    let sub = PluginControlEventSubscriptionRuntime::new(
        "scheduler",
        PluginEventSubscription { id: "events".to_string(), delivery: PLUGIN_EVENT_DELIVERY_DURABLE.to_string(), queue_size: 2, ..Default::default() },
    );
    let delay = enqueue_due_durable_plugin_events(Some(&*db), &sub);
    assert_eq!(delay, PLUGIN_EVENT_DURABLE_RECOVERY_INTERVAL, "idle recovery");
    let next = unix_milli_now() + 3000;
    let item = store::PluginEventDelivery {
        delivery_id: "11111111111111111111111111111111".to_string(),
        plugin_id: sub.plugin_id.clone(),
        subscription_id: sub.spec.id.clone(),
        topic: "plugin.scheduler.pending".to_string(),
        published_at: published_at_now(),
        source_plugin: sub.plugin_id.clone(),
        schema_version: 1,
        payload_json: "{}".to_string(),
        max_attempts: 3,
        next_attempt_unix_ms: next,
        ..Default::default()
    };
    store::create_plugin_event_deliveries(Some(&*db), &[item.clone()], 10, 20).unwrap();
    let delay = enqueue_due_durable_plugin_events(Some(&*db), &sub);
    assert!(delay >= Duration::from_secs(1) && delay <= Duration::from_secs(3), "retry schedule = {delay:?}, want remaining time until stored retry");
    assert_eq!(sub.queue_len(), 0, "future event delivered early");
    store::mark_plugin_event_delivery_failure(Some(&*db), &item.plugin_id, &item.delivery_id, 1, unix_milli_now() - 1000, false, "retry").unwrap();
    enqueue_due_durable_plugin_events(Some(&*db), &sub);
    assert_eq!(sub.queue_len(), 1, "due delivery was not queued");
    // A partially drained batch must not query the database or enqueue
    // duplicates.
    db.close().unwrap();
    enqueue_due_durable_plugin_events(Some(&*db), &sub);
    assert!(sub.queue_len() == 1 && sub.last_error().is_empty(), "queued batch reread database: {:?}", sub.last_error());
}

/// A runtime that knows the plugin without its files, and the plugin with
/// `count` durable subscriptions to its own `changed` topic.
fn durable_subscriptions_runtime(db: &Db, plugin_id: &str, count: usize) -> (Arc<PluginControlManager>, BTreeMap<String, LoadedPlugin>) {
    let mut plugin = event_plugin(plugin_id, &["event", "worker"]);
    let subscriptions: Vec<PluginEventSubscription> = (0..count)
        .map(|i| {
            let mut spec = PluginEventSubscription {
                id: format!("changes{i}"),
                topic: format!("plugin.{plugin_id}.changed"),
                delivery: PLUGIN_EVENT_DELIVERY_DURABLE.to_string(),
                max_attempts: 1,
                ..Default::default()
            };
            normalize_plugin_event_subscription(&plugin, &mut spec).expect("normalize durable subscription");
            spec
        })
        .collect();
    plugin.event_subscriptions = subscriptions.into();
    let rt = new_test_runtime(db, &test_config(std::path::Path::new("")));
    let plugins = BTreeMap::from([(plugin_id.to_string(), plugin)]);
    rt.mu.lock().plugins = Some(plugins.clone());
    (rt, plugins)
}

/// Adds the plugin's first subscription without its delivery thread.
fn add_subscription_without_thread(rt: &PluginControlManager, plugins: &BTreeMap<String, LoadedPlugin>, plugin_id: &str) -> Arc<PluginControlEventSubscriptionRuntime> {
    let sub = PluginControlEventSubscriptionRuntime::new(plugin_id, plugins[plugin_id].event_subscriptions[0].clone());
    rt.ext.events.subscriptions.lock().insert(subscription_key(plugin_id, &sub.spec.id), sub.clone());
    sub
}

/// The recovery scan reads the store at any moment, also right after a
/// publication has stored its delivery and before it has queued it. The
/// delivery still belongs to the publication: it counts as enqueued, runs
/// once, and is pending before anything can acknowledge it.
#[test]
fn durable_publications_keep_their_deliveries_from_the_recovery_scan() {
    const EVENTS: u64 = 200;
    let db = open_test_db();
    let (rt, plugins) = durable_subscriptions_runtime(&db, "durable_race", 1);
    let _closer = Closer(rt.clone());
    let sub = add_subscription_without_thread(&rt, &plugins, "durable_race");

    // The delivery thread, but scanning the store all the time and
    // acknowledging at once.
    let done = Arc::new(AtomicBool::new(false));
    let scanner = {
        let (rt, db, sub, done) = (rt.clone(), db.clone(), sub.clone(), done.clone());
        std::thread::spawn(move || {
            let mut lowest = 0;
            while !done.load(Ordering::SeqCst) {
                enqueue_due_durable_plugin_events(Some(&db), &sub);
                while let Some(event) = sub.try_recv() {
                    rt.finish_durable_plugin_event_delivery(&sub, &event, None);
                    lowest = lowest.min(sub.durable_pending.load(Ordering::SeqCst));
                }
            }
            lowest
        })
    };
    let mut wrong = Vec::new();
    for value in 0..EVENTS {
        let result = rt.publish_plugin_control_event(publication("plugin.durable_race.changed", "durable_race", "durable_race", 1, &format!(r#"{{"value":{value}}}"#)));
        if result.persisted != 1 || result.enqueued != 1 || result.deferred != 0 {
            wrong.push(result);
        }
        // Never a full queue, which defers for good reason.
        let deadline = Instant::now() + Duration::from_secs(5);
        while sub.delivered.load(Ordering::SeqCst) <= value {
            assert!(Instant::now() < deadline, "delivery {value} did not finish: {:?}", rt.plugin_event_bus_snapshot("durable_race"));
            std::thread::yield_now();
        }
    }
    done.store(true, Ordering::SeqCst);
    let lowest = scanner.join().expect("recovery scanner");
    let stats = rt.plugin_event_bus_snapshot("durable_race");
    assert!(wrong.is_empty(), "{} of {EVENTS} publications lost their delivery to the scan, first {:?}; lowest pending {lowest}, stats = {stats:?}", wrong.len(), wrong[0]);
    assert_eq!(lowest, 0, "pending deliveries fell below zero");
    assert!(
        stats.delivered == EVENTS && stats.enqueued == EVENTS && stats.errors == 0 && stats.durable_pending == 0,
        "stats after {EVENTS} publications = {stats:?}"
    );
}

/// A publication the store refuses leaves nothing claimed or pending.
#[test]
fn durable_publication_that_is_not_stored_leaves_nothing_pending() {
    let db = open_test_db();
    let (rt, plugins) = durable_subscriptions_runtime(&db, "durable_refused", 1);
    let _closer = Closer(rt.clone());
    let sub = add_subscription_without_thread(&rt, &plugins, "durable_refused");
    db.close().unwrap();
    let result = rt.publish_plugin_control_event(publication("plugin.durable_refused.changed", "durable_refused", "durable_refused", 1, "{}"));
    assert!(result.matched == 1 && result.rejected == 1 && result.persisted == 0 && result.enqueued == 0 && result.deferred == 0, "refused publication = {result:?}");
    assert!(sub.last_error().contains("persist durable event"), "last error = {:?}", sub.last_error());
    assert_eq!(sub.durable_pending.load(Ordering::SeqCst), 0, "a refused delivery is not pending");
    assert!(sub.durable_in_flight.lock().is_empty(), "a refused delivery is not in flight");
}

/// Publications go on while subscriptions start: what the store already
/// holds and what is published meanwhile are each counted once.
#[test]
fn durable_subscription_start_counts_concurrent_publications_once() {
    let db = open_test_db();
    let (rt, plugins) = durable_subscriptions_runtime(&db, "durable_start", 8);
    let _closer = Closer(rt.clone());
    let in_store = |id: &str, status: &str| store::count_plugin_event_deliveries(Some(&*db), "durable_start", id, status).unwrap();
    for round in 1..=10 {
        let publisher = {
            let rt = rt.clone();
            std::thread::spawn(move || {
                let mut published = 0;
                while published < 3 {
                    published += rt.publish_plugin_control_event(publication("plugin.durable_start.changed", "durable_start", "durable_start", 1, "{}")).matched.min(1);
                }
            })
        };
        reconcile_plugin_event_subscriptions(&rt, &plugins);
        publisher.join().expect("publisher");
        // The plugin has no files: the one attempt of every delivery fails.
        for sub in rt.plugin_event_subscriptions("durable_start") {
            wait_until("every delivery finished", Duration::from_secs(5), || sub.errors.load(Ordering::SeqCst) == 3);
            let counted = (sub.durable_pending.load(Ordering::SeqCst), sub.dead_letters.load(Ordering::SeqCst));
            assert_eq!(counted, (0, 3 * round), "pending and dead deliveries of {} after round {round}", sub.spec.id);
            assert_eq!(counted, (in_store(&sub.spec.id, store::PLUGIN_EVENT_DELIVERY_PENDING), in_store(&sub.spec.id, store::PLUGIN_EVENT_DELIVERY_DEAD)));
        }
        reconcile_plugin_event_subscriptions(&rt, &BTreeMap::new());
    }
}

/// Go TestPluginActionAndEventSchemaVersionsAreImmutable (the event half).
#[test]
fn event_schema_versions_are_immutable() {
    let normalized_subscription = |version: i64, schema: &str| {
        let plugin = event_plugin("schema_events", &["event", "worker"]);
        let mut subscription = PluginEventSubscription {
            id: "updates".to_string(),
            topic: "plugin.schema_events.updated".to_string(),
            schema_version: version,
            schema: RawJson::new(schema.as_bytes().to_vec()),
            ..Default::default()
        };
        normalize_plugin_event_subscription(&plugin, &mut subscription).unwrap();
        subscription
    };
    let previous = LoadedPlugin {
        event_subscriptions: vec![normalized_subscription(1, r#"{"type":"object","properties":{"value":{"type":"integer"}}}"#)].into(),
        ..Default::default()
    };
    let mut candidate = LoadedPlugin {
        event_subscriptions: vec![normalized_subscription(1, r#"{"type":"object","properties":{"value":{"type":"string"}}}"#)].into(),
        ..Default::default()
    };
    let err = validate_plugin_event_contract_upgrade(&previous, &candidate).expect_err("same-version event schema change");
    assert!(format!("{err:#}").contains("without increasing schema_version 1"), "same-version event schema change error = {err:#}");
    candidate.event_subscriptions[0] = normalized_subscription(2, r#"{"type":"object","properties":{"value":{"type":"string"}}}"#);
    validate_plugin_event_contract_upgrade(&previous, &candidate).expect("versioned event schema change");
}

/// The durable retry schedule: the base delay doubled per earlier attempt,
/// capped at 60 s, at least 100 ms.
#[test]
fn durable_event_retry_delay_doubles_to_the_cap() {
    let cases = [(100, 1, 100), (100, 2, 200), (500, 3, 2000), (50, 1, 100), (40_000, 2, 60_000), (500, 16, 60_000), (60_000, 1, 60_000)];
    for (base, attempt, want) in cases {
        assert_eq!(plugin_durable_event_retry_delay(base, attempt), Duration::from_millis(want), "base {base} attempt {attempt}");
    }
}

/// A full volatile network queue marks the subscription for a resync,
/// which follows once the queue has drained.
#[test]
fn net_queue_overflow_marks_a_resync() {
    let rt = crate::plugin_control_runtime::new_plugin_control_manager(
        None,
        Some(Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Default::default()))),
        Default::default(),
    )
    .unwrap();
    let _closer = Closer(rt.clone());
    let sub = PluginControlEventSubscriptionRuntime::new(
        "net_sink",
        PluginEventSubscription { id: "links".to_string(), topic: "net".to_string(), r#match: "prefix".to_string(), queue_size: 1, schema_version: 1, ..Default::default() },
    );
    rt.queue_plugin_net_resync(&sub, "subscription_started");
    assert_eq!(sub.queue_len(), 1, "the start resync is queued");
    let queued = sub.try_recv().unwrap();
    assert_eq!(queued.topic, PLUGIN_EVENT_TOPIC_NET_LINK, "a prefix subscription resyncs on net.link");
    assert_eq!(String::from_utf8(queued.payload).unwrap(), r#"{"operation":"resync","reason":"subscription_started"}"#);
    assert_eq!(sub.try_send(PluginControlBusEvent::default()), SendOutcome::Queued);
    rt.queue_plugin_net_resync(&sub, "again");
    assert!(sub.lost.load(Ordering::SeqCst), "a full queue marks the subscription lost");
}

/// A `resource.changed` event as `publish_plugin_control_event` queues it.
fn record_change(source: &str, target: &str, key: &str, sequence: u64) -> PluginControlBusEvent {
    PluginControlBusEvent {
        topic: PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED.to_string(),
        source_plugin: source.to_string(),
        target_plugin: target.to_string(),
        resource_id: "status".to_string(),
        record_key: key.to_string(),
        sequence,
        ..Default::default()
    }
}

fn record_subscription(queue_size: i64) -> Arc<PluginControlEventSubscriptionRuntime> {
    let topic = PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED.to_string();
    PluginControlEventSubscriptionRuntime::new("records", PluginEventSubscription { id: "records".to_string(), topic, queue_size, schema_version: 1, ..Default::default() })
}

fn drain(sub: &PluginControlEventSubscriptionRuntime) -> Vec<u64> {
    std::iter::from_fn(|| sub.try_recv()).map(|event| event.sequence).collect()
}

/// A full queue holds the last change of every record, in the order of those
/// last changes. While there is room, every change stays.
#[test]
fn full_queue_keeps_the_last_change_of_every_record() {
    let sub = record_subscription(3);
    let steps = [
        (record_change("a", "a", "x", 1), SendOutcome::Queued),
        (record_change("a", "a", "x", 2), SendOutcome::Queued),
        (record_change("a", "a", "y", 3), SendOutcome::Queued),
        // Full from here on.
        (record_change("a", "a", "y", 4), SendOutcome::Replaced),
        (record_change("wan", "wan", "x", 5), SendOutcome::Queued),
        (record_change("veer", "a", "y", 6), SendOutcome::Queued),
        (record_change("a", "a", "x", 7), SendOutcome::Replaced),
        (record_change("a", "a", "z", 8), SendOutcome::Queued),
        (record_change("wan", "wan", "x", 9), SendOutcome::Replaced),
        // No record of its own: nothing takes it in.
        (PluginControlBusEvent { topic: "plugin.a.test".to_string(), sequence: 10, ..Default::default() }, SendOutcome::Full),
        (record_change("a", "a", "", 11), SendOutcome::Full),
        (PluginControlBusEvent { durable: true, ..record_change("a", "a", "new", 12) }, SendOutcome::Full),
    ];
    for (event, want) in steps {
        let sequence = event.sequence;
        assert_eq!(sub.try_send(event), want, "event {sequence}");
    }
    assert_eq!(drain(&sub), [2, 4, 6, 7, 8, 9]);
}

#[test]
fn records_beyond_the_queue_have_a_bound() {
    let sub = record_subscription(2);
    let room = 2 + PLUGIN_EVENT_RESOURCE_OVERFLOW_MAX as u64;
    for sequence in 1..=room {
        assert_eq!(sub.try_send(record_change("a", "a", &format!("r{sequence}"), sequence)), SendOutcome::Queued, "record {sequence}");
    }
    assert_eq!(sub.try_send(record_change("a", "a", "one more", room + 1)), SendOutcome::Full);
    assert_eq!(sub.try_send(record_change("a", "a", "r1", room + 2)), SendOutcome::Replaced);
    let left = drain(&sub);
    assert_eq!((left.len() as u64, left.first(), left.last()), (room, Some(&2), Some(&(room + 2))));
}

/// A plugin that is busy while it and others change more records than its
/// queue holds: nothing is dropped, and the counters add up.
#[test]
fn burst_of_record_changes_drops_none() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "busy_events",
        r#"{
  "api_version": "v1",
  "id": "busy_events",
  "name": "Busy Events",
  "version": "1.0.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["event", "kv", "plugin.register", "worker"]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "busy_events",
        r#"
events.subscribe({id: 'changes', topic: 'resource.changed', worker: 'changes', handler: 'onEvent', queue_size: 4});
function told() {
  for (var i = 0; i < 100; i++) { if (kv.get('go')) return true; }
  return false;
}
exports.onEvent = function (ctx) {
  var until = Date.now() + 10000;
  while (ctx.event.payload.key === 'first' && !told() && Date.now() < until) {}
};
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.reconcile_catalog(&load_plugin_catalog_with_control_registration_for_test(&cfg));
    let change = |key: &str| {
        let payload = format!(r#"{{"plugin_id":"busy_events","resource_id":"status","operation":"set","key":"{key}"}}"#);
        let result = rt.publish_plugin_control_event(PluginControlEventPublication {
            resource_id: "status".to_string(),
            ..publication(PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED, "busy_events", "busy_events", 0, &payload)
        });
        assert!(result.matched == 1 && result.enqueued == 1 && result.dropped == 0, "{key}: {result:?}");
    };
    change("first");
    wait_until("the handler is busy", Duration::from_secs(2), || rt.plugin_event_bus_snapshot("busy_events").pending == 0);
    // Twice every record: four of them fill the queue, and from then on a
    // second change takes the place of the first.
    for round in 0..2 {
        for record in 0..40 {
            change(&format!("record{record}"));
        }
        assert_eq!(rt.plugin_event_bus_snapshot("busy_events").pending, 40, "round {round}");
    }
    // The handler of the first change has waited for this.
    let go = veer_store::PluginRecord {
        plugin_id: "busy_events".into(),
        resource_id: PLUGIN_CONTROL_KV_RESOURCE_ID.into(),
        record_key: "go".into(),
        data_json: "true".into(),
        enabled: true,
        ..Default::default()
    };
    veer_store::add_plugin_record(&*db, &go).expect("let the handler go on");
    wait_until("every record told", Duration::from_secs(5), || rt.plugin_event_bus_snapshot("busy_events").delivered == 41);
    let stats = rt.plugin_event_bus_snapshot("busy_events");
    assert!(stats.enqueued == 41 && stats.dropped == 0 && stats.errors == 0 && stats.pending == 0, "event stats = {stats:?}");
}
