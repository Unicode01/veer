//! Ports of plugin_control_ring_test.go, plugin_control_ring_reconcile_test.go
//! (TestPluginReconcileResourceFromControlReconcilesRingSubscriptions needs
//! the process manager's `ApplyPluginResourceReconcileFromControl`,
//! plugin_dataplane.go: 3c-10) and plugin_runtime_test.go's
//! TestPluginGojaControlReadsBoundedMapScanAndRingBuffer and
//! TestPluginGojaControlRejectsUnboundedMapAndRingReads.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::hostvalue::FunctionCall;

use super::*;
use crate::model::{PluginControl, PluginObject, PluginRuntimeState};
use crate::plugin_control_runtime::pending::{
    PluginEBPFMapScanController, PluginEBPFMapScanEntry, PluginEBPFMapScanRequest, PluginEBPFMapScanResult, PluginEBPFRingRecord,
};
use crate::plugin_control_runtime::test_support::{
    load_test_plugin_by_id, open_test_db, test_config, write_plugin_control_script, write_test_plugin, TempDir,
};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers};
use crate::plugin_manifest::pending::{PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_STATUS_ACTIVE};

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

fn ring_plugin(id: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        permissions: ["ebpf.load", "ebpf.map_read", "worker"].iter().map(|value| value.to_string()).collect(),
        ..Default::default()
    }));
    plugin.objects = vec![PluginObject { id: "main".to_string(), ..Default::default() }].into();
    plugin
}

fn spec(id: &str, worker: &str, queue_size: i64, max_records: i64, max_bytes: i64, poll_timeout_ms: i64) -> PluginRingSubscription {
    PluginRingSubscription {
        id: id.to_string(),
        object: "main".to_string(),
        map: "events".to_string(),
        worker: worker.to_string(),
        handler: "onRing".to_string(),
        queue_size,
        max_records,
        max_bytes,
        poll_timeout_ms,
    }
}

/// Go TestPluginRingSubscribeRegistersBoundedWorkerPush.
#[test]
fn ring_subscribe_registers_bounded_worker_push() {
    let mut plugin = ring_plugin("ring_register");
    let host = PluginControlHost::new_unbound(plugin.clone());
    host.install().unwrap();
    host.set_registration_phase(true);
    let spec_value = hv::to_value(GoValue::Object(BTreeMap::from([
        ("id".to_string(), GoValue::from("events")),
        ("object".to_string(), GoValue::from("main")),
        ("map".to_string(), GoValue::from("events")),
        ("worker".to_string(), GoValue::from("reader")),
        ("handler".to_string(), GoValue::from("onRing")),
    ])));
    host.ebpf_ring_subscribe(&FunctionCall { arguments: vec![spec_value], ..Default::default() }).unwrap();
    let surface = host.surface();
    assert_eq!(surface.ring_subscriptions.len(), 1, "ring subscriptions = {:?}", surface.ring_subscriptions);
    let registered = &surface.ring_subscriptions[0];
    assert!(
        registered.queue_size == PLUGIN_RING_DEFAULT_QUEUE_SIZE
            && registered.max_records == PLUGIN_RING_DEFAULT_BATCH_RECORDS
            && registered.max_bytes == PLUGIN_RING_DEFAULT_BATCH_BYTES
            && registered.poll_timeout_ms == PLUGIN_RING_DEFAULT_POLL_TIMEOUT_MS,
        "normalized ring subscription = {registered:?}"
    );
    plugin.ring_subscriptions = surface.ring_subscriptions.clone();
    validate_plugin_ring_subscriptions(&mut plugin).unwrap();
    let err = plugin_ring_read_conflict_error(&plugin, "main", "events").unwrap_err();
    assert!(format!("{err:#}").contains("second consumer"), "ring read conflict error = {err:#}");
}

/// Go TestPluginRingSubscriptionsRejectDuplicateMapConsumer.
#[test]
fn ring_subscriptions_reject_duplicate_map_consumer() {
    let mut plugin = ring_plugin("ring_duplicate");
    plugin.ring_subscriptions = vec![spec("first", "one", 0, 0, 0, 0), spec("second", "two", 0, 0, 0, 0)].into();
    let err = validate_plugin_ring_subscriptions(&mut plugin).unwrap_err();
    assert!(format!("{err:#}").contains("multiple consumers"), "duplicate ring consumer error = {err:#}");
}

/// Go `pluginRingReadControllerTest`.
#[derive(Default)]
struct RingReadControllerTest {
    responses: Mutex<VecDeque<std::result::Result<PluginEBPFRingReadResult, String>>>,
    burst: Mutex<i64>,
}

impl PluginEBPFRingReadController for RingReadControllerTest {
    fn read_plugin_ring_buffer(&self, _plugin_id: &str, _object_id: &str, _map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        if let Some(response) = self.responses.lock().pop_front() {
            return response.map_err(|err| anyhow!(err));
        }
        {
            let mut burst = self.burst.lock();
            if *burst > 0 {
                *burst -= 1;
                return Ok(PluginEBPFRingReadResult { records: vec![PluginEBPFRingRecord { raw_sample: vec![1], remaining: 0 }], bytes: 1, ..Default::default() });
            }
        }
        std::thread::sleep(Duration::from_millis(request.timeout_ms as u64));
        Ok(PluginEBPFRingReadResult { timed_out: true, ..Default::default() })
    }
}

/// Go `newPluginRingRuntimeForTest`.
fn new_plugin_ring_runtime_for_test(
    dir: &TempDir,
    controller: Arc<RingReadControllerTest>,
    spec: PluginRingSubscription,
    handler: &str,
) -> (Arc<PluginControlManager>, LoadedPlugin, crate::db::test_support::TestDb) {
    write_test_plugin(
        &dir.0,
        "ring_push",
        r#"{
  "api_version":"v1","id":"ring_push","name":"Ring Push","version":"1.0.0","kind":"control","stability":"lab",
  "control":{"main":"control.js","permissions":["ebpf.load","ebpf.map_read","metrics","worker"]}
}"#,
    );
    write_plugin_control_script(&dir.0, "ring_push", handler);
    let mut plugin = crate::plugin_runtime::load_plugin_from_dir(&dir.0.join("ring_push").to_string_lossy(), "ring_push").expect("load ring push plugin");
    assert_eq!(plugin.status, PLUGIN_STATUS_ACTIVE, "load ring push plugin = {plugin:?}");
    plugin.objects = vec![PluginObject { id: "main".to_string(), ..Default::default() }].into();
    plugin.ring_subscriptions = vec![spec].into();
    validate_plugin_ring_subscriptions(&mut plugin).unwrap();
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let controllers = PluginControlControllers { ring_read: Some(controller), ..Default::default() };
    let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg), controllers).unwrap();
    {
        let mut st = rt.mu.lock();
        st.plugins = Some(BTreeMap::from([(plugin.id().to_string(), plugin.clone())]));
        st.snapshot = attached_plugin_ring_snapshot(plugin.id());
    }
    (rt, plugin, db)
}

/// Go `attachedPluginRingSnapshot`.
fn attached_plugin_ring_snapshot(plugin_id: &str) -> PluginRuntimeSnapshot {
    PluginRuntimeSnapshot {
        plugins: Some(BTreeMap::from([(
            plugin_id.to_string(),
            PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(), attached: true, attachable: true, ..Default::default() },
        )])),
        surfaces: None,
    }
}

/// Go `waitForPluginMetricValue`.
fn wait_for_plugin_metric_value(rt: &PluginControlManager, plugin_id: &str, name: &str, want: f64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if rt.plugin_metric_snapshot(plugin_id).iter().any(|metric| metric.name == name && metric.value == want) {
            return;
        }
        assert!(Instant::now() < deadline, "metric {name} did not reach {want}; ring state={:?}", rt.plugin_ring_bus_snapshot(plugin_id));
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go `waitForPluginRingState`.
fn wait_for_plugin_ring_state(rt: &PluginControlManager, plugin_id: &str, timeout: Duration, ready: impl Fn(&PluginRingBusState) -> bool) -> PluginRingBusState {
    let deadline = Instant::now() + timeout;
    loop {
        let state = rt.plugin_ring_bus_snapshot(plugin_id);
        if ready(&state) {
            return state;
        }
        assert!(Instant::now() < deadline, "ring state did not become ready: {state:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go TestPluginRingPushDeliversBatchesAndRecoversReadErrors.
#[test]
fn ring_push_delivers_batches_and_recovers_read_errors() {
    let dir = TempDir::new();
    let controller = Arc::new(RingReadControllerTest::default());
    controller.responses.lock().extend([
        Err("temporary reader failure".to_string()),
        Ok(PluginEBPFRingReadResult { records: vec![PluginEBPFRingRecord { raw_sample: vec![1, 2, 3], remaining: 0 }], bytes: 3, ..Default::default() }),
    ]);
    let (rt, plugin, _db) = new_plugin_ring_runtime_for_test(
        &dir,
        controller,
        spec("events", "reader", 4, 4, 4096, 10),
        r#"
exports.onRing = function (ctx) {
  metrics.counter("ring_batches", 1);
  metrics.counter("ring_records", ctx.payload.records.length);
};"#,
    );
    let _closer = Closer(rt.clone());
    reconcile_plugin_ring_subscriptions(&rt, &BTreeMap::from([(plugin.id().to_string(), plugin.clone())]), &attached_plugin_ring_snapshot(plugin.id()));
    wait_for_plugin_metric_value(&rt, plugin.id(), "ring_records", 1.0, Duration::from_secs(3));
    let state = wait_for_plugin_ring_state(&rt, plugin.id(), Duration::from_secs(3), |state| state.delivered_batches == 1);
    assert!(
        state.subscription_count == 1
            && state.read_errors == 1
            && state.read_records == 1
            && state.read_bytes == 3
            && state.enqueued_batches == 1
            && state.delivered_batches == 1
            && state.handler_errors == 0,
        "ring push state = {state:?}"
    );
    assert!(!state.subscriptions[0].last_read_at.is_empty() && !state.subscriptions[0].last_delivery_at.is_empty(), "ring timestamps = {:?}", state.subscriptions[0]);
}

/// Go TestPluginRingPushDropsBatchesUnderWorkerBackpressure.
#[test]
fn ring_push_drops_batches_under_worker_backpressure() {
    let dir = TempDir::new();
    let controller = Arc::new(RingReadControllerTest { burst: Mutex::new(80), ..Default::default() });
    let (rt, plugin, _db) = new_plugin_ring_runtime_for_test(
        &dir,
        controller,
        spec("events", "reader", 1, 1, 128, 10),
        r#"
function spin() { for (var i = 0; i < 200; i++) {} }
exports.onRing = function () {
  var until = Date.now() + 25;
  while (Date.now() < until) { spin(); }
};"#,
    );
    let _closer = Closer(rt.clone());
    reconcile_plugin_ring_subscriptions(&rt, &BTreeMap::from([(plugin.id().to_string(), plugin.clone())]), &attached_plugin_ring_snapshot(plugin.id()));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let state = rt.plugin_ring_bus_snapshot(plugin.id());
        if state.dropped_batches > 0 && state.dropped_records > 0 && state.delivered_batches > 0 {
            assert!(
                state.pending_bytes <= state.pending_byte_limit && state.subscriptions[0].peak_pending_bytes <= state.pending_byte_limit,
                "ring pending byte budget exceeded: {state:?}"
            );
            return;
        }
        assert!(Instant::now() < deadline, "ring backpressure state = {state:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go TestPluginRingReconcileAfterDataplaneFollowsAttachState.
#[test]
fn ring_reconcile_after_dataplane_follows_attach_state() {
    let dir = TempDir::new();
    let controller = Arc::new(RingReadControllerTest::default());
    controller.responses.lock().push_back(Ok(PluginEBPFRingReadResult {
        records: vec![PluginEBPFRingRecord { raw_sample: vec![1, 2, 3], remaining: 0 }],
        bytes: 3,
        ..Default::default()
    }));
    let (rt, plugin, _db) = new_plugin_ring_runtime_for_test(
        &dir,
        controller,
        spec("events", "reader", 4, 4, 4096, 10),
        r#"
exports.onRing = function (ctx) {
  metrics.counter("ring_records", ctx.payload.records.length);
};"#,
    );
    let _closer = Closer(rt.clone());
    let detached = PluginRuntimeSnapshot {
        plugins: Some(BTreeMap::from([(plugin.id().to_string(), PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DATAPLANE.to_string(), ..Default::default() })])),
        surfaces: None,
    };
    rt.reconcile_plugin_ring_subscriptions_after_dataplane(&detached);
    let state = rt.plugin_ring_bus_snapshot(plugin.id());
    assert_eq!(state.subscription_count, 0, "ring readers before the object attached: {state:?}");
    rt.reconcile_plugin_ring_subscriptions_after_dataplane(&attached_plugin_ring_snapshot(plugin.id()));
    wait_for_plugin_metric_value(&rt, plugin.id(), "ring_records", 1.0, Duration::from_secs(3));
    rt.reconcile_plugin_ring_subscriptions_after_dataplane(&detached);
    let state = rt.plugin_ring_bus_snapshot(plugin.id());
    assert_eq!(state.subscription_count, 0, "ring readers after the object detached: {state:?}");
}

/// Go `pluginControlMapControllerTest` with its scan and ring results.
#[derive(Default)]
struct MapScanRingControllerTest {
    calls: Mutex<Vec<String>>,
    scan_result: PluginEBPFMapScanResult,
    ring_result: PluginEBPFRingReadResult,
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

impl PluginEBPFMapScanController for MapScanRingControllerTest {
    fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        self.calls.lock().push(format!("scan:{plugin_id}:{object_id}:{map_name}:{}:{}:{}", hex(&request.cursor), request.limit, request.max_bytes));
        Ok(self.scan_result.clone())
    }
}

impl PluginEBPFRingReadController for MapScanRingControllerTest {
    fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        self.calls.lock().push(format!("ring:{plugin_id}:{object_id}:{map_name}:{}:{}:{}", request.max_records, request.max_bytes, request.timeout_ms));
        Ok(self.ring_result.clone())
    }
}

fn scan_ring_runtime(dir: &TempDir, controller: Arc<MapScanRingControllerTest>) -> (Arc<PluginControlManager>, crate::db::test_support::TestDb) {
    let db = open_test_db();
    let controllers = PluginControlControllers { scan: Some(controller.clone()), ring_read: Some(controller), ..Default::default() };
    (new_plugin_control_manager(Some(db.db.clone()), Some(test_config(&dir.0)), controllers).unwrap(), db)
}

/// Go TestPluginGojaControlReadsBoundedMapScanAndRingBuffer.
#[test]
fn control_reads_bounded_map_scan_and_ring_buffer() {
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
  "actions": [{"id":"stats","runtime_update":"runtime_query"}],
  "control": {"main":"control.js","permissions":["ebpf.map_read"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        r#"
exports.onAction = function () {
  return {
    scan: ebpf.mapScan('flow_stats', {cursor:'0102', limit:2, max_bytes:128}),
    ring: ebpf.ringRead('events', {max_records:4, max_bytes:512, timeout_ms:3000})
  };
};
"#,
    );
    let plugin = load_test_plugin_by_id(&test_config(&dir.0), "control_plugin");
    let controller = Arc::new(MapScanRingControllerTest {
        scan_result: PluginEBPFMapScanResult { entries: vec![PluginEBPFMapScanEntry { key: vec![0x02], value: vec![0xaa, 0xbb] }], cursor: vec![0x02], done: false },
        ring_result: PluginEBPFRingReadResult {
            records: vec![PluginEBPFRingRecord { raw_sample: vec![0x10, 0x20, 0x30], remaining: 7 }],
            bytes: 3,
            remaining: 7,
            limit_reached: true,
            dropped_records: 1,
            ..Default::default()
        },
        ..Default::default()
    });
    let (rt, _db) = scan_ring_runtime(&dir, controller.clone());
    let _closer = Closer(rt.clone());
    let result = rt.query_action(&plugin, &plugin.actions[0], b"{}").expect("QueryPluginAction()");
    let raw = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    for want in [
        r#""entries":[{"key":"02","value":"aabb"}]"#,
        r#""cursor":"02""#,
        r#""records":[{"data":"102030","remaining":7,"size":3}]"#,
        r#""dropped_records":1"#,
        r#""limit_reached":true"#,
    ] {
        assert!(raw.contains(want), "result = {raw}, want {want}");
    }
    let calls = controller.calls.lock().clone();
    assert_eq!(calls.len(), 2, "controller calls = {calls:?}, want scan and ring");
    assert_eq!(calls[0], "scan:control_plugin::flow_stats:0102:2:128");
    assert_eq!(calls[1], "ring:control_plugin::events:4:512:3000");
}

/// Go TestPluginGojaControlRejectsUnboundedMapAndRingReads.
#[test]
fn control_rejects_unbounded_map_and_ring_reads() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{
  "api_version":"v1",
  "id":"control_plugin",
  "name":"Control Plugin",
  "version":"0.1.0",
  "kind":"control",
  "actions":[{"id":"stats","runtime_update":"runtime_query"}],
  "control":{"main":"control.js","permissions":["ebpf.map_read"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        r#"
exports.onAction = function (ctx) {
  if (ctx.payload.kind === 'scan') return ebpf.mapScan('stats', {limit:257});
  return ebpf.ringRead('events', {max_bytes:1048577, timeout_ms:1});
};
"#,
    );
    let plugin = load_test_plugin_by_id(&test_config(&dir.0), "control_plugin");
    let controller = Arc::new(MapScanRingControllerTest::default());
    let (rt, _db) = scan_ring_runtime(&dir, controller.clone());
    let _closer = Closer(rt.clone());
    for (payload, want) in [
        (r#"{"kind":"scan"}"#, "ebpf.mapScan: limit must be between 1 and 256"),
        (r#"{"kind":"ring"}"#, "ebpf.ringRead: max_bytes must be between 1 and 1048576"),
    ] {
        let err = rt.query_action(&plugin, &plugin.actions[0], payload.as_bytes()).expect_err(payload);
        assert!(format!("{err:#}").contains(want), "QueryPluginAction({payload}) error = {err:#}, want {want}");
    }
    assert!(controller.calls.lock().is_empty(), "controller calls = {:?}, want none", controller.calls.lock());
}

/// The ring batch payload a handler receives (Go `pluginRingBatchPayload`).
#[test]
fn ring_batch_payload_matches_go() {
    let spec = spec("events", "reader", 4, 4, 4096, 10);
    let result = PluginEBPFRingReadResult {
        records: vec![PluginEBPFRingRecord { raw_sample: vec![0xde, 0xad], remaining: 3 }, PluginEBPFRingRecord { raw_sample: vec![], remaining: 0 }],
        bytes: 2,
        dropped_records: 4,
        remaining: 3,
        limit_reached: true,
        timed_out: false,
    };
    let payload = plugin_ring_batch_payload_at(&spec, &result, "2026-11-26T10:00:00Z").unwrap();
    assert_eq!(
        String::from_utf8(payload).unwrap(),
        r#"{"bytes":2,"dropped_records":4,"limit_reached":true,"map":"events","object":"main","read_at":"2026-11-26T10:00:00Z","records":[{"data":"dead","remaining":3,"size":2},{"data":"","remaining":0,"size":0}],"remaining":3,"subscription":"events"}"#
    );
}
