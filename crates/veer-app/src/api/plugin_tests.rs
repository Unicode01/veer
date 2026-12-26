//! Ports of the Go tests of the plugin routes (group 3d-3):
//! api_plugin_audit_test.go, api_plugin_events_test.go,
//! api_plugin_metrics_test.go, api_plugin_packages_test.go,
//! api_plugin_repositories_test.go, api_plugin_sdk_contract_test.go,
//! api_plugin_install_policy_test.go's TestPluginRemoteInstallPolicy (it
//! stages through 3d-3's handlers), plugin_default_disabled_test.go's API
//! tests, api_plugin_control_gate_test.go's tests without the kernel
//! runtime data applier (see below), plugin_runtime_test.go's API
//! cases that run on the catalog and the store (and the control runtime's
//! test JS engine), and the HTTP parts of plugin_resource_schema_test.go,
//! plugin_action_schema_test.go and plugin_mutation_gate_test.go
//! (TestPluginActionWaitsForBackgroundReconcilePass).
//!
//! The cases whose fake is a kernel runtime that applies plugin data (Go
//! `pluginRuntimeApplyTestRuntime`:
//! TestPluginResourceAPIAllowsPrivilegedLabRuntimeApplyByDefault,
//! TestPluginActionAPIAllowsPrivilegedLabRuntimeApplyByDefault,
//! TestPluginActionRuntimeApplyReportsError,
//! TestPluginRuntimeApplyStatusPreservesAppliedRevision) are at the end
//! (4c): the fake says so through
//! `KernelRuleRuntime::as_plugin_runtime_data_applier`, as Go's did by
//! implementing the interface.

use std::sync::Arc;

use veer_gocompat::json::{self, GoValue, Unmarshal};
use veer_store::Db;

use super::*;
use crate::db::test_support::{open_test_db, TempDir};
use crate::model::{
    LoadedPlugin, PluginActionResponse, PluginAttachmentMetrics, PluginAttachmentState, PluginCatalog, PluginControlHealthState, PluginControlIsolationState,
    PluginControlWorkerQueueState, PluginEventBusState, PluginManifest, PluginMetricState, PluginOperationRuntimeState, PluginPacketMetrics, PluginPackageApplyRequest,
    PluginPackageBatchApplyRequest, PluginPackageBatchOperationResult, PluginPackageHistoryEntry, PluginPackageOperationResult, PluginPackageProbation,
    PluginPackageProbationGroup, PluginPackageProvenanceStatus, PluginPackageRollbackRequest, PluginPackageStage, PluginPackageUninstallRequest, PluginRecordResponse,
    PluginRecordsResponse, PluginResourceUsage, PluginRingBusState, PluginRuntimeState, PluginTrustKey, PluginTrustKeyRequest, PluginTrustScope,
};
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, write_plugin_control_script, write_test_plugin};
use crate::plugin_package_trust::test_support::{
    build_plugin_package_for_test, build_signed_plugin_package_for_test, plugin_package_provenance_for_test, sign_plugin_package_for_test, PluginPackageTestSpec,
    TestSigner,
};

fn serve(handler: &BoxHandler, mut req: Request) -> ResponseWriter {
    let mut rec = ResponseWriter::for_request(&req);
    handler.serve_http(&mut rec, &mut req);
    rec
}

fn request(method: &str, path: &str, body: &[u8], headers: &[(&str, &str)]) -> Request {
    let mut req = Request::new(method, path, body.to_vec());
    for (k, v) in headers {
        req.header.set(k, v);
    }
    req
}

fn decode<T: Unmarshal + Default>(rec: &ResponseWriter) -> T {
    json::from_slice(rec.body()).unwrap_or_else(|e| panic!("decode {:?}: {e:#}", rec.body_string()))
}

fn body_has(rec: &ResponseWriter, want: &str) -> bool {
    rec.body_string().contains(want)
}

fn handler(cfg: Config, db: Option<&Db>, pm: Option<Arc<ProcessManager>>) -> BoxHandler {
    build_api_handler(Arc::new(cfg), db.cloned(), pm)
}

/// The local socket as root: where plugins are installed.
fn local_handler(cfg: Config, db: Option<&Db>, pm: Option<Arc<ProcessManager>>) -> BoxHandler {
    crate::api::local_api_handler_for_test(Arc::new(cfg), db.cloned(), pm)
}

// ---- api_plugin_audit_test.go ----

#[test]
fn plugin_audit_persists_redacted_operations_and_api() {
    let db = open_test_db();
    let nested = GoValue::Object([("password".to_string(), GoValue::from("plain-password")), ("result".to_string(), GoValue::from("ok"))].into());
    plugin_audit::record_plugin_audit(
        Some(&db.db),
        "audit_plugin",
        "package.install",
        "api",
        "success",
        plugin_audit::audit_details([("version", GoValue::from("1.0.0")), ("token", GoValue::from("plain-token")), ("nested", nested)]),
    );
    plugin_audit::record_plugin_audit(Some(&db.db), "other_plugin", "plugin.state", "api", "success", plugin_audit::audit_details([("enabled", GoValue::Bool(false))]));
    let items = veer_store::get_plugin_audit_logs(&db.db, "audit_plugin", 10, 0).unwrap();
    assert_eq!(items.len(), 1, "{items:?}");
    let details = &items[0].details_json;
    assert!(!details.contains("plain-token") && !details.contains("plain-password"), "{details}");
    for want in [r#""token":"__redacted__""#, r#""password":"__redacted__""#, r#""result":"ok""#] {
        assert!(details.contains(want), "{details} lacks {want}");
    }
    let mut req = Request::new("GET", "/api/plugin-audit?plugin_id=audit_plugin&limit=1", Vec::new());
    let mut rec = ResponseWriter::for_request(&req);
    plugin_audit::handle_plugin_audit_api(&mut rec, &mut req, Some(&db.db));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let response: plugin_audit::PluginAuditListResponse = decode(&rec);
    assert_eq!(response.logs.len(), 1);
    assert_eq!((response.logs[0].plugin_id.as_str(), response.logs[0].operation.as_str()), ("audit_plugin", "package.install"));
}

#[test]
fn plugin_audit_api_rejects_invalid_pagination() {
    let db = open_test_db();
    for target in ["/api/plugin-audit?limit=0", "/api/plugin-audit?before_id=-1", "/api/plugin-audit?plugin_id=../escape"] {
        let mut req = Request::new("GET", target, Vec::new());
        let mut rec = ResponseWriter::for_request(&req);
        plugin_audit::handle_plugin_audit_api(&mut rec, &mut req, Some(&db.db));
        assert_eq!(rec.code(), 400, "{target}");
    }
}

// ---- api_plugin_events_test.go ----

#[test]
fn plugin_event_dead_letter_admin_api() {
    let db = open_test_db();
    let now = veer_gocompat::time::GoTime::now();
    let make_dead = |id: &str| {
        let item = veer_store::PluginEventDelivery {
            delivery_id: id.into(),
            plugin_id: "event_sink".into(),
            subscription_id: "critical".into(),
            topic: "plugin.source.changed".into(),
            published_at: now.utc().format(veer_gocompat::time::RFC3339_NANO),
            source_plugin: "source".into(),
            target_plugin: "event_sink".into(),
            schema_version: 1,
            payload_json: r#"{"value":1}"#.into(),
            max_attempts: 2,
            next_attempt_unix_ms: now.unix_milli(),
            ..Default::default()
        };
        veer_store::create_plugin_event_deliveries(Some(&db.db), &[item.clone()], 10, 20).unwrap();
        veer_store::mark_plugin_event_delivery_failure(Some(&db.db), &item.plugin_id, &item.delivery_id, 2, now.unix_milli(), true, "handler failed").unwrap();
    };
    make_dead("30000000000000000000000000000001");
    let dir = TempDir::new();
    let cfg = plugins_enabled_test_config(Config { api_key: "event-token".into(), plugins_dir: dir.join("plugins"), ..Default::default() });
    let handler = handler(cfg, Some(&db.db), None);
    // The API key is all a retry or a discard takes.
    let call = |method: &str, path: &str, body: &str, key: bool| {
        let headers: &[(&str, &str)] = if key { &[("Authorization", "Bearer event-token")] } else { &[] };
        serve(&handler, request(method, path, body.as_bytes(), headers))
    };
    let listed = call("GET", "/api/plugin-event-dead-letters?plugin_id=event_sink&limit=10", "", true);
    assert!(listed.code() == 200 && body_has(&listed, r#""last_error":"handler failed""#) && body_has(&listed, r#""id":"#), "{}", listed.body_string());
    let body = r#"{"plugin_id":"event_sink","delivery_id":"30000000000000000000000000000001"}"#;
    assert_eq!(call("POST", "/api/plugin-event-dead-letters/retry", body, false).code(), 401);
    let retried = call("POST", "/api/plugin-event-dead-letters/retry", body, true);
    assert!(retried.code() == 200 && body_has(&retried, r#""status":"pending""#), "{}", retried.body_string());
    make_dead("30000000000000000000000000000002");
    let body = r#"{"plugin_id":"event_sink","delivery_id":"30000000000000000000000000000002"}"#;
    let discarded = call("POST", "/api/plugin-event-dead-letters/discard", body, true);
    assert!(discarded.code() == 200 && body_has(&discarded, r#""discarded":true"#), "{}", discarded.body_string());
    let listed = call("GET", "/api/plugin-event-dead-letters", "", true);
    assert_eq!((listed.code(), listed.body_string().trim()), (200, "[]"));
}

// ---- api_plugin_metrics_test.go ----

#[test]
fn plugin_prometheus_metrics_requires_auth() {
    let db = open_test_db();
    let handler = handler(Config { api_key: "metrics-token".into(), ..Default::default() }, Some(&db.db), None);
    assert_eq!(serve(&handler, request("GET", "/metrics", b"", &[])).code(), 401);
    let bearer = [("Authorization", "Bearer metrics-token")];
    assert_eq!(serve(&handler, request("POST", "/metrics", b"", &bearer)).code(), 405);
    let rec = serve(&handler, request("GET", "/metrics", b"", &bearer));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert!(rec.result_header().get("Content-Type").contains("text/plain"));
    assert!(body_has(&rec, "veer_plugin_info{"), "{}", rec.body_string());
}

#[test]
fn render_plugin_prometheus_metrics_exports_bounded_runtime_state() {
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
        id: "metrics_plugin".into(),
        name: "Metrics Plugin".into(),
        version: "1.2.3".into(),
        stability: crate::plugin_runtime::PLUGIN_STABILITY_STABLE.into(),
        ..Default::default()
    });
    plugin.status = crate::plugin_runtime::PLUGIN_STATUS_ACTIVE.into();
    plugin.runtime = PluginRuntimeState {
        attached: true,
        attachment_count: 1,
        control_health: Some(Box::new(PluginControlHealthState {
            calls: 9,
            failures: 2,
            rejected: 1,
            open_circuits: 1,
            dropped_logs: 3,
            last_error: "must-not-export".into(),
            ..Default::default()
        })),
        worker_queue: Some(Box::new(PluginControlWorkerQueueState { pending_requests: 2, pending_bytes: 128, rejected_requests: 4, ..Default::default() })),
        event_bus: Some(Box::new(PluginEventBusState { delivered: 7, dropped: 1, rejected: 2, errors: 3, retried: 4, durable_pending: 5, dead_letters: 6, ..Default::default() })),
        operations: Some(Box::new(PluginOperationRuntimeState {
            total: 4,
            resumable: 2,
            bytes: 8192,
            by_status: [("completed".to_string(), 1), ("running".to_string(), 3)].into_iter().collect::<std::collections::BTreeMap<_, _>>().into(),
        })),
        ring_buffers: Some(Box::new(PluginRingBusState { pending_bytes: 256, dropped_records: 8, read_dropped_records: 9, read_errors: 1, handler_errors: 2, ..Default::default() })),
        isolation: Some(Box::new(PluginControlIsolationState { process_count: 2, rss_bytes: 4096, restart_count: 3, last_error: "private-host-error".into(), ..Default::default() })),
        attachments: vec![PluginAttachmentState {
            hook_id: "guard".into(),
            engine: "tc".into(),
            interface: "eth0".into(),
            attach: "ingress".into(),
            stage: "pre_forward".into(),
            metrics: Some(Box::new(PluginAttachmentMetrics {
                total: PluginPacketMetrics { packets: 100, bytes: 6400, dropped_packets: 3, tail_call_misses: 1, ..Default::default() },
                ..Default::default()
            })),
            ..Default::default()
        }]
        .into(),
        metrics: vec![PluginMetricState {
            name: "session.count".into(),
            r#type: "gauge".into(),
            value: 12.5,
            labels: [("zone".to_string(), "a\"b\nc".to_string())].into_iter().collect::<std::collections::BTreeMap<_, _>>().into(),
            ..Default::default()
        }]
        .into(),
        ..Default::default()
    };
    plugin.resource_usage = Some(Box::new(PluginResourceUsage { database_bytes: 1024, estimated_map_memory_bytes: 2048, ..Default::default() }));
    let catalog = PluginCatalog { plugins: vec![plugin].into(), ..Default::default() };
    let output = String::from_utf8(plugin_metrics::render_plugin_prometheus_metrics(&catalog)).unwrap();
    for want in [
        r#"veer_plugin_runtime_attached{plugin_id="metrics_plugin"} 1"#,
        r#"veer_plugin_control_failures_total{plugin_id="metrics_plugin"} 2"#,
        r#"veer_plugin_event_durable_pending{plugin_id="metrics_plugin"} 5"#,
        r#"veer_plugin_event_dead_letters{plugin_id="metrics_plugin"} 6"#,
        r#"veer_plugin_operations_resumable{plugin_id="metrics_plugin"} 2"#,
        r#"veer_plugin_operation_bytes{plugin_id="metrics_plugin"} 8192"#,
        r#"veer_plugin_operations{plugin_id="metrics_plugin",status="running"} 3"#,
        r#"veer_plugin_ring_dropped_records_total{plugin_id="metrics_plugin"} 17"#,
        r#"veer_plugin_hook_packets_total{attach="ingress",engine="tc",hook_id="guard",interface="eth0",plugin_id="metrics_plugin",stage="pre_forward"} 100"#,
        r#"veer_plugin_custom_metric{label_zone="a\"b\nc",metric="session.count",metric_type="gauge",plugin_id="metrics_plugin"} 12.5"#,
    ] {
        assert!(output.contains(want), "metrics output is missing {want}:\n{output}");
    }
    for secret in ["must-not-export", "private-host-error"] {
        assert!(!output.contains(secret), "leaked {secret}");
    }
}

#[test]
fn plugin_prometheus_identifiers_and_values_follow_go() {
    assert_eq!(plugin_metrics::plugin_prometheus_identifier("9zone.é-x1"), "_zone___x1");
    assert_eq!(plugin_metrics::plugin_prometheus_identifier(""), "_");
    let mut out = String::new();
    plugin_metrics::plugin_prometheus_sample(&mut out, "m", &Default::default(), 1e21);
    plugin_metrics::plugin_prometheus_sample(&mut out, "m", &Default::default(), 0.000001);
    plugin_metrics::plugin_prometheus_sample(&mut out, "m", &Default::default(), 123456789.0);
    assert_eq!(out, "m 1e+21\nm 1e-06\nm 1.23456789e+08\n");
}

// ---- api_plugin_packages_test.go ----

const PACKAGE_TOKEN: &str = "package-token";

fn package_config(dir: &TempDir) -> Config {
    plugins_enabled_test_config(Config { api_key: PACKAGE_TOKEN.into(), plugins_dir: dir.join("plugins"), ..Default::default() })
}

/// Go `performPluginPackageAPIRequest`.
fn package_request(handler: &BoxHandler, method: &str, path: &str, body: &[u8]) -> ResponseWriter {
    serve(handler, request(method, path, body, &[("Authorization", "Bearer package-token")]))
}

fn to_json<T: json::Marshal + ?Sized>(value: &T) -> Vec<u8> {
    json::marshal(value).unwrap()
}

#[test]
fn plugin_package_apis_require_authentication() {
    let dir = TempDir::new();
    let db = open_test_db();
    // The retired switch opens nothing; the network asks for credentials first.
    let mut cfg = Config { api_key: PACKAGE_TOKEN.into(), plugins_dir: dir.join("plugins"), ..Default::default() };
    cfg.plugins_remote_install_enabled = true;
    let handler = handler(cfg, Some(&db.db), None);
    for (index, (method, path)) in [
        ("POST", "/api/plugin-packages/stage"),
        ("POST", "/api/plugin-packages/apply"),
        ("POST", "/api/plugin-packages/apply-batch"),
        ("GET", "/api/plugin-packages/history?plugin_id=test_plugin"),
        ("GET", "/api/plugin-packages/provenance?plugin_id=test_plugin"),
        ("GET", "/api/plugin-packages/probations?plugin_id=test_plugin"),
        ("GET", "/api/plugin-packages/probation-groups?plugin_id=test_plugin"),
        ("POST", "/api/plugin-packages/rollback"),
        ("POST", "/api/plugin-packages/uninstall"),
        ("GET", "/api/plugin-trust"),
        ("POST", "/api/plugin-trust"),
        ("DELETE", "/api/plugin-trust"),
        ("GET", "/api/plugin-repositories"),
        ("POST", "/api/plugin-repositories"),
        ("DELETE", "/api/plugin-repositories"),
        ("GET", "/api/plugin-repositories/catalog?repository_id=official"),
        ("POST", "/api/plugin-repositories/refresh"),
        ("POST", "/api/plugin-repositories/stage"),
        ("POST", "/api/plugin-repositories/plan"),
        ("GET", "/api/plugin-repository-policies"),
        ("PUT", "/api/plugin-repository-policies"),
        ("DELETE", "/api/plugin-repository-policies"),
        ("GET", "/api/plugin-repositories/updates"),
        ("GET", "/api/plugin-event-dead-letters"),
        ("POST", "/api/plugin-event-dead-letters/retry"),
        ("POST", "/api/plugin-event-dead-letters/discard"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = request(method, path, b"{}", &[]);
        req.remote_addr = format!("192.0.2.{}:1234", index + 1);
        assert_eq!(serve(&handler, req).code(), 401, "{method} {path}");
    }
}

/// Over the network not even the API key installs a package; root on the
/// host does, through the local socket.
#[test]
fn plugin_packages_install_only_from_the_host() {
    let dir = TempDir::new();
    let db = open_test_db();
    let network = handler(package_config(&dir), Some(&db.db), None);
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("admin_gate", "1.0.0"));
    let stage = |headers: &[(&str, &str)]| serve(&network, request("POST", "/api/plugin-packages/stage", &archive, headers));
    assert_eq!(stage(&[]).code(), 401);
    assert_eq!(stage(&[("Authorization", "Bearer wrong")]).code(), 401);
    // A header of the old plugin administrator token neither helps nor hurts.
    let rec = stage(&[("Authorization", "Bearer package-token"), ("X-Veer-Plugin-Admin", "whatever")]);
    assert!(rec.code() == 403 && body_has(&rec, "veer plugin install"), "{} {}", rec.code(), rec.body_string());
    let rec = serve(&network, request("GET", "/api/plugin-admin/status", b"", &[("Authorization", "Bearer package-token")]));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert_eq!(rec.body_string().trim(), r#"{"exec_enabled":true,"remote_install_enabled":false}"#);
    let host = local_handler(package_config(&dir), Some(&db.db), None);
    let rec = serve(&host, request("POST", "/api/plugin-packages/stage", &archive, &[]));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
}

#[test]
fn plugin_package_apply_api_rejects_legacy_approval_field() {
    let dir = TempDir::new();
    let db = open_test_db();
    let handler = local_handler(package_config(&dir), Some(&db.db), None);
    let rec = package_request(&handler, "POST", "/api/plugin-packages/apply", b"{\n  \"stage_id\": \"0123456789abcdef0123456789abcdef\",\n  \"allow_unsigned\": true\n}");
    assert!(rec.code() == 400 && body_has(&rec, "invalid request body"), "{}", rec.body_string());
}

#[test]
fn plugin_package_api_stages_first_seen_signed_publisher_without_pretrust() {
    let dir = TempDir::new();
    let db = open_test_db();
    let mut cfg = package_config(&dir);
    cfg.plugins_require_signed = Some(Box::new(true));
    let handler = local_handler(cfg, Some(&db.db), None);
    let signer = TestSigner::generate();
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("api_first_seen", "1.0.0"));
    let signature = sign_plugin_package_for_test(&signer, &archive);
    let signed = build_signed_plugin_package_for_test(&archive, &signature);
    let rec = package_request(&handler, "POST", "/api/plugin-packages/stage", &signed);
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let stage: PluginPackageStage = decode(&rec);
    assert!(
        stage.signed && !stage.trusted && stage.publisher_status == crate::plugin_package_types::PLUGIN_PACKAGE_PUBLISHER_UNKNOWN && stage.signer_public_key == signature.public_key,
        "{stage:?}"
    );
    let rec = package_request(&handler, "POST", "/api/plugin-packages/apply", &to_json(&PluginPackageApplyRequest { stage_id: stage.id.clone(), ..Default::default() }));
    assert!(rec.code() == 409 && body_has(&rec, "approve_publisher"), "{}", rec.body_string());
    let rec =
        package_request(&handler, "POST", "/api/plugin-packages/apply", &to_json(&PluginPackageApplyRequest { stage_id: stage.id.clone(), approve_publisher: true, ..Default::default() }));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
}

#[test]
fn plugin_package_api_rejects_detached_signature_headers() {
    let dir = TempDir::new();
    let db = open_test_db();
    let handler = local_handler(package_config(&dir), Some(&db.db), None);
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("detached_signature", "1.0.0"));
    let rec = serve(
        &handler,
        request(
            "POST",
            "/api/plugin-packages/stage",
            &archive,
            &[("Authorization", "Bearer package-token"), ("X-Veer-Plugin-Signature", "legacy-sidecar")],
        ),
    );
    assert!(rec.code() == 400 && body_has(&rec, ".veerpkg"), "{}", rec.body_string());
}

#[test]
fn plugin_package_batch_api_end_to_end() {
    let dir = TempDir::new();
    let db = open_test_db();
    let handler = local_handler(package_config(&dir), Some(&db.db), None);
    let mut requests = Vec::new();
    for plugin_id in ["api_batch_a", "api_batch_b"] {
        let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new(plugin_id, "1.0.0"));
        let rec = package_request(&handler, "POST", "/api/plugin-packages/stage?defer_relationships=true", &archive);
        assert_eq!(rec.code(), 201, "{}", rec.body_string());
        let stage: PluginPackageStage = decode(&rec);
        assert!(stage.deferred_relationships, "{plugin_id}");
        requests.push(PluginPackageApplyRequest { stage_id: stage.id, approve_unsigned: true, ..Default::default() });
    }
    let rec = package_request(&handler, "POST", "/api/plugin-packages/apply-batch", &to_json(&PluginPackageBatchApplyRequest { stages: requests.into() }));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let result: PluginPackageBatchOperationResult = decode(&rec);
    assert!(result.operation == "batch_apply" && result.plugins.len() == 2, "{result:?}");
    let rec = package_request(&handler, "GET", &format!("/api/plugin-packages/probation-groups?group_id={}", result.id), b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let groups: Vec<PluginPackageProbationGroup> = decode(&rec);
    assert!(groups.len() == 1 && groups[0].id == result.id && groups[0].members.len() == 2, "{groups:?}");
}

#[test]
fn plugin_package_provenance_api_reports_installed_trust_state() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = plugins_enabled_test_config(Config { api_key: PACKAGE_TOKEN.into(), plugins_dir: dir.join("plugins"), ..Default::default() });
    {
        let manager = crate::plugin_package_trust::new_plugin_package_manager(Some(Arc::new(cfg.clone())), Some(db.db.clone()), None).unwrap();
        let provenance = plugin_package_provenance_for_test("api_origin", "1.0.0", "c");
        manager.apply_plugin_package_provenance("api_origin", Some(&provenance), &veer_gocompat::time::GoTime::now().utc().format(veer_gocompat::time::RFC3339_NANO)).unwrap();
    }
    let handler = handler(cfg, Some(&db.db), None);
    let rec = package_request(&handler, "GET", "/api/plugin-packages/provenance?plugin_id=api_origin", b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let statuses: Vec<PluginPackageProvenanceStatus> = decode(&rec);
    assert!(statuses.len() == 1 && statuses[0].plugin_package_provenance__plugin_id == "api_origin" && statuses[0].status == "repository_unavailable", "{statuses:?}");
    assert_eq!(package_request(&handler, "GET", "/api/plugin-packages/provenance?plugin_id=../escape", b"").code(), 400);
}

#[test]
fn plugin_package_api_end_to_end() {
    let dir = TempDir::new();
    let db = open_test_db();
    let handler = local_handler(package_config(&dir), Some(&db.db), None);
    let signer = TestSigner::generate();
    let trust_body = to_json(&PluginTrustKeyRequest {
        name: "API Publisher".into(),
        public_key: signer.public_key_base64(),
        scope: Some(Box::new(PluginTrustScope {
            plugin_ids: vec!["api_*".to_string()].into(),
            execution_tiers: vec![crate::plugin_package_types::PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL.to_string()].into(),
            ..Default::default()
        })),
        ..Default::default()
    });
    let rec = package_request(&handler, "POST", "/api/plugin-trust", &trust_body);
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let trust_key: PluginTrustKey = decode(&rec);
    let rec = package_request(&handler, "GET", "/api/plugin-trust", b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let keys: Vec<PluginTrustKey> = decode(&rec);
    assert!(keys.len() == 1 && keys[0].id == trust_key.id && crate::plugin_package_trust::equal_plugin_trust_scopes(keys[0].scope.as_deref(), trust_key.scope.as_deref()), "{keys:?}");

    let install = |version: &'static str| -> PluginPackageOperationResult {
        let spec = PluginPackageTestSpec {
            permissions: vec!["plugin.register"],
            control: "exports.onReconcile = function () {};".into(),
            ..PluginPackageTestSpec::new("api_managed", version)
        };
        let rec = package_request(&handler, "POST", "/api/plugin-packages/stage", &build_plugin_package_for_test(&spec));
        assert_eq!(rec.code(), 201, "stage {version}: {}", rec.body_string());
        let stage: PluginPackageStage = decode(&rec);
        let apply = PluginPackageApplyRequest { stage_id: stage.id, approved_privilege_digest: stage.privilege_digest, approve_unsigned: true, ..Default::default() };
        let rec = package_request(&handler, "POST", "/api/plugin-packages/apply", &to_json(&apply));
        assert_eq!(rec.code(), 200, "apply {version}: {}", rec.body_string());
        decode(&rec)
    };
    let result = install("1.0.0");
    assert!(result.operation == "install" && result.version == "1.0.0", "{result:?}");
    let result = install("2.0.0");
    assert!(result.operation == "update" && result.version == "2.0.0" && !result.history_id.is_empty(), "{result:?}");
    let rec = package_request(&handler, "GET", "/api/plugin-packages/probations?plugin_id=api_managed", b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let probations: Vec<PluginPackageProbation> = decode(&rec);
    assert!(probations.len() == 1 && probations[0].version == "2.0.0" && probations[0].pending && !probations[0].previous_history_id.is_empty(), "{probations:?}");
    let rec = package_request(&handler, "GET", "/api/plugin-packages/history?plugin_id=api_managed", b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let history: Vec<PluginPackageHistoryEntry> = decode(&rec);
    assert!(history.len() == 1 && history[0].version == "1.0.0", "{history:?}");
    let rollback = PluginPackageRollbackRequest { plugin_id: "api_managed".into(), history_id: history[0].id.clone() };
    let rec = package_request(&handler, "POST", "/api/plugin-packages/rollback", &to_json(&rollback));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let rollback_stage: PluginPackageStage = decode(&rec);
    let rec = package_request(
        &handler,
        "POST",
        "/api/plugin-packages/apply",
        &to_json(&PluginPackageApplyRequest { stage_id: rollback_stage.id, approved_privilege_digest: rollback_stage.privilege_digest, ..Default::default() }),
    );
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let rollback_result: PluginPackageOperationResult = decode(&rec);
    assert!(rollback_result.operation == "rollback" && rollback_result.version == "1.0.0", "{rollback_result:?}");
    let rec = package_request(
        &handler,
        "POST",
        "/api/plugin-packages/uninstall",
        &to_json(&PluginPackageUninstallRequest { plugin_id: "api_managed".into(), purge_data: true, ..Default::default() }),
    );
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let uninstall: PluginPackageOperationResult = decode(&rec);
    assert_eq!(uninstall.operation, "uninstall");
    let rec = package_request(&handler, "GET", "/api/plugin-packages/probations?plugin_id=api_managed", b"");
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let probations: Vec<PluginPackageProbation> = decode(&rec);
    assert!(probations.is_empty(), "{probations:?}");
    let rec = package_request(&handler, "DELETE", "/api/plugin-trust", &to_json(&string_map(&[("id", &trust_key.id)])));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
}

// ---- api_plugin_repositories_test.go ----

#[test]
fn plugin_repository_api_manages_pinned_repository_configuration() {
    let server = crate::plugin_repository::test_support::PluginRepositoryTestServer::new();
    server.publish(1, &[]);
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = plugins_enabled_test_config(Config { api_key: "repository-token".into(), plugins_dir: dir.join("plugins"), ..Default::default() });
    let network = handler(cfg.clone(), Some(&db.db), None);
    let handler = local_handler(cfg, Some(&db.db), None);
    let body = to_json(&server.request("official", "stable"));
    // Repositories are kept on the host: the network is refused even with the key.
    let remote = |method: &str, target: &str, key: bool| {
        let headers: &[(&str, &str)] = if key { &[("Authorization", "Bearer repository-token")] } else { &[] };
        serve(&network, request(method, target, &body, headers)).code()
    };
    assert_eq!(remote("POST", "/api/plugin-repositories", false), 401);
    assert_eq!(remote("POST", "/api/plugin-repositories", true), 403);
    assert_eq!(remote("GET", "/api/plugin-repositories/updates", true), 403);
    assert_eq!(remote("PUT", "/api/plugin-repository-policies", true), 403);
    let perform = |method: &str, target: &str, body: &[u8], _root: bool| serve(&handler, request(method, target, body, &[]));
    let added = perform("POST", "/api/plugin-repositories", &body, true);
    assert!(added.code() == 201 && body_has(&added, r#""root_sha256""#) && !body_has(&added, r#""root":"#), "{}", added.body_string());
    let listed = perform("GET", "/api/plugin-repositories", b"", true);
    assert!(listed.code() == 200 && body_has(&listed, r#""id":"official""#), "{}", listed.body_string());
    let catalog = perform("GET", "/api/plugin-repositories/catalog?repository_id=official", b"", true);
    assert!(catalog.code() == 404 && body_has(&catalog, "has not been refreshed"), "{}", catalog.body_string());
    let policy_body = br#"{"plugin_id":"demo_plugin","repository_id":"official","channel":"stable","pinned_version":"1.0.0","hold":true}"#;
    let policy = perform("PUT", "/api/plugin-repository-policies", policy_body, true);
    assert!(policy.code() == 200 && body_has(&policy, r#""pinned_version":"1.0.0""#) && body_has(&policy, r#""hold":true"#), "{}", policy.body_string());
    let policies = perform("GET", "/api/plugin-repository-policies", b"", true);
    assert!(policies.code() == 200 && body_has(&policies, r#""plugin_id":"demo_plugin""#), "{}", policies.body_string());
    let updates = perform("GET", "/api/plugin-repositories/updates", b"", true);
    assert_eq!((updates.code(), updates.body_string().trim()), (200, "[]"));
    let rec = perform("DELETE", "/api/plugin-repositories", br#"{"id":"official"}"#, true);
    assert!(rec.code() == 409 && body_has(&rec, "referenced by policy"), "{}", rec.body_string());
    assert_eq!(perform("DELETE", "/api/plugin-repository-policies", br#"{"plugin_id":"demo_plugin"}"#, true).code(), 200);
    let deleted = perform("DELETE", "/api/plugin-repositories", br#"{"id":"official"}"#, true);
    assert!(deleted.code() == 200 && body_has(&deleted, r#""status":"deleted""#), "{}", deleted.body_string());
}

/// The repository calls block on a runtime of their own; a handler runs
/// them on the API server's blocking pool (gohttp): a refresh served over
/// a real listener fetches the repository's metadata over HTTPS.
#[test]
fn repository_fetch_from_a_handler_on_the_blocking_pool_works() {
    let server = Arc::new(crate::plugin_repository::test_support::PluginRepositoryTestServer::new());
    server.publish(1, &[]);
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.join("plugins"), ..Default::default() }));
    {
        let manager = crate::plugin_package_trust::new_plugin_package_manager(Some(Arc::clone(&cfg)), Some(db.db.clone()), None).unwrap();
        manager.add_repository(&server.request("official", "stable")).unwrap();
    }
    let (handler_cfg, handler_db, handler_server) = (Arc::clone(&cfg), db.db.clone(), Arc::clone(&server));
    let handler: BoxHandler = Arc::new(move |w: &mut ResponseWriter, _r: &mut Request| {
        let mut manager = crate::plugin_package_trust::new_plugin_package_manager(Some(Arc::clone(&handler_cfg)), Some(handler_db.clone()), None).unwrap();
        manager.repository_http_client = Some(handler_server.server.client());
        match manager.refresh_repository("official") {
            Ok(catalog) => write_json(w, 200, &catalog),
            Err(err) => super::support::write_error(w, 502, &format!("{err:#}")),
        }
    });
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let _enter = rt.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let api = crate::api_listener::serve_api_listener(listener, handler, None, None, api_server_params()).unwrap();
    let response = crate::gohttp::testclient::raw_exchange(addr, format!("POST /refresh HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes(), false).unwrap();
    api.close();
    assert_eq!(response.status, 200, "{}", response.body_string());
    assert!(response.body_string().contains(r#""repository_id":"official""#), "{}", response.body_string());
}

// ---- api_plugin_sdk_contract_test.go ----

#[test]
fn plugin_sdk_contract_api_requires_auth_and_matches_runtime() {
    let db = open_test_db();
    let handler = handler(Config { api_key: "contract-token".into(), ..Default::default() }, Some(&db.db), None);
    assert_eq!(serve(&handler, request("GET", "/api/plugin-sdk-contract", b"", &[])).code(), 401);
    let bearer = [("Authorization", "Bearer contract-token")];
    assert_eq!(serve(&handler, request("POST", "/api/plugin-sdk-contract", b"", &bearer)).code(), 405);
    let rec = serve(&handler, request("GET", "/api/plugin-sdk-contract", b"", &bearer));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let mut want = json::marshal(&crate::plugin_sdk_contract::current_plugin_sdk_api_contract()).unwrap();
    want.push(b'\n');
    assert_eq!(rec.body(), &want[..]);
}

// ---- api_plugin_install_policy_test.go ----

/// Go's switch opened these routes to the network; nothing does now, the
/// switch least of all. Reading what was installed stays.
#[test]
fn plugin_remote_install_policy() {
    let dir = TempDir::new();
    let db = open_test_db();
    let mut cfg = Config { api_key: "web-token".into(), plugins_dir: dir.join("plugins"), ..Default::default() };
    cfg.plugins_remote_install_enabled = true;
    cfg.plugins_require_signed = Some(Box::new(false));
    let disabled = handler(cfg.clone(), Some(&db.db), None);
    let admin = [("Authorization", "Bearer web-token")];
    for path in [
        "/api/plugins/reload",
        "/api/plugin-packages/stage",
        "/api/plugin-packages/apply",
        "/api/plugin-packages/apply-batch",
        "/api/plugin-packages/rollback",
        "/api/plugin-packages/uninstall",
        "/api/plugin-trust",
        "/api/plugin-repositories",
        "/api/plugin-repositories/refresh",
        "/api/plugin-repositories/stage",
        "/api/plugin-repositories/plan",
        "/api/plugin-repository-policies",
    ] {
        // Reading the package routes stays (their own method check answers).
        let methods: &[&str] = if path.starts_with("/api/plugin-packages/") { &["POST", "PUT", "DELETE"] } else { &["GET", "POST", "PUT", "DELETE"] };
        for &method in methods {
            let rec = serve(&disabled, request(method, path, b"{}", &admin));
            assert!(rec.code() == 403 && body_has(&rec, "veer plugin install"), "{method} {path}: {} {}", rec.code(), rec.body_string());
        }
    }
    for path in ["/api/plugins", "/api/plugin-admin/status", "/api/plugin-packages/history?plugin_id=demo", "/api/plugin-audit"] {
        let rec = serve(&disabled, request("GET", path, b"", &[("Authorization", "Bearer web-token")]));
        assert_eq!(rec.code(), 200, "{path}: {}", rec.body_string());
    }
    let archive = build_plugin_package_for_test(&PluginPackageTestSpec::new("policy_plugin", "1.0.0"));
    let rec = serve(&disabled, request("POST", "/api/plugin-packages/stage", &archive, &admin));
    assert_eq!(rec.code(), 403, "{}", rec.body_string());
    let host = local_handler(cfg, Some(&db.db), None);
    let rec = serve(&host, request("POST", "/api/plugin-packages/stage", &archive, &[]));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
}

// ---- plugin_default_disabled_test.go ----

#[test]
fn plugins_default_disabled_do_not_scan_and_core_api_stays_available() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "disabled_plugin",
        r#"{"api_version":"v1","id":"disabled_plugin","name":"Disabled Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    write_plugin_control_script(&dir.0, "disabled_plugin", r#"throw new Error("must not execute");"#);
    let cfg = Config { api_key: "test-token".into(), plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() };
    assert!(!cfg.plugins_enabled(), "explicit opt-in");
    let catalog = crate::plugin_dataplane::load_plugin_catalog_with_control_registration(Some(&cfg));
    assert!(!catalog.external_plugins_enabled);
    assert!(catalog.plugins.len() == 1 && catalog.plugins[0].builtin, "{:?}", catalog.plugins.len());
    let nil_catalog = crate::plugin_runtime::load_plugin_catalog(None);
    assert!(!nil_catalog.external_plugins_enabled && nil_catalog.plugins.len() == 1 && nil_catalog.plugins[0].builtin);
    let (fingerprint, err) = crate::plugin_hot_reload::build_plugin_catalog_fingerprint(Some(&cfg));
    assert!(err.is_none(), "{err:?}");
    assert_eq!(fingerprint, "plugins-disabled");
    let (snapshot_dir, snapshot_fingerprint, err) = crate::plugin_hot_reload::snapshot_plugin_catalog_directory(Some(&cfg));
    assert!(err.is_none(), "{err:?}");
    assert_eq!((snapshot_dir.as_str(), snapshot_fingerprint.as_str()), ("", "plugins-disabled"));
    for cfg in [Some(&cfg), None] {
        assert!(
            !crate::plugin_forward_rule_plan::plugin_forward_rule_plans_enabled(cfg)
                && !crate::plugin_egress_nat_plan::plugin_egress_nat_plans_enabled(cfg)
                && !crate::plugin_dhcpv4_plan::plugin_dhcpv4_plans_enabled(cfg)
                && !crate::plugin_ipv6_assignment_plan::plugin_ipv6_assignment_plans_enabled(cfg),
            "plugin plans enabled without explicit opt-in"
        );
    }
    let db = open_test_db();
    let cfg = Arc::new(cfg);
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(pm));
    let bearer = [("Authorization", "Bearer test-token")];
    for path in ["/api/plugins", "/api/rules", "/api/sites", "/api/ranges", "/api/egress-nats", "/api/managed-networks", "/api/ipv6-assignments", "/api/tags"] {
        let rec = serve(&handler, request("GET", path, b"", &bearer));
        let managed = path.starts_with("/api/managed") || path == "/api/ipv6-assignments";
        let missing = (path == "/api/sites" && !crate::edition::SITES) || (managed && !crate::edition::MANAGED_NET);
        let want = if missing { 501 } else { 200 };
        assert_eq!(rec.code(), want, "{path}: {}", rec.body_string());
        if path == "/api/plugins" {
            let response: GoValue = decode(&rec);
            let plugins = match &response {
                GoValue::Object(map) => map.get("plugins").cloned().unwrap_or(GoValue::Nil),
                _ => GoValue::Nil,
            };
            let external = matches!(&response, GoValue::Object(map) if matches!(map.get("external_plugins_enabled"), Some(GoValue::Bool(true))));
            let builtin_only = matches!(&plugins, GoValue::Array(items) if items.len() == 1 && matches!(&items[0], GoValue::Object(p) if matches!(p.get("builtin"), Some(GoValue::Bool(true)))));
            assert!(!external && builtin_only, "{}", rec.body_string());
        }
    }
    assert_eq!(serve(&handler, request("GET", "/api/plugins/disabled_plugin/assets/index.html", b"", &bearer)).code(), 404);
    for (method, path) in [("GET", "/api/plugins/disabled_plugin/state"), ("GET", "/api/plugins/disabled_plugin/resources/settings"), ("POST", "/api/plugins/disabled_plugin/actions/apply")] {
        assert_eq!(serve(&handler, request(method, path, b"", &bearer)).code(), 404, "{method} {path}");
    }
}

#[test]
fn plugins_can_be_enabled_explicitly() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "enabled_plugin", r#"{"api_version":"v1","id":"enabled_plugin","name":"Enabled Plugin","version":"0.1.0"}"#);
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let catalog = crate::plugin_runtime::load_plugin_catalog(Some(&cfg));
    assert!(catalog.external_plugins_enabled, "ExternalPluginsEnabled = false, want true after explicit opt-in");
    assert!(catalog.plugins.len() == 2 && catalog.plugins[1].id() == "enabled_plugin", "catalog plugins = {}, want builtin plus enabled_plugin", catalog.plugins.len());
}

#[test]
fn plugins_default_disabled_do_not_initialize_control_or_dataplane_state() {
    let root = TempDir::new();
    let plugins_dir = root.join("plugins");
    let database_path = root.join("forward.db");
    let db = crate::db::init_db(&database_path).unwrap();
    let cfg = Arc::new(Config { plugins_dir: plugins_dir.clone(), api_key: "test-token".into(), ..Default::default() });
    let control = crate::plugin_control_runtime::new_plugin_control_runtime(&db, &cfg, std::sync::Weak::new());
    assert!(control.as_plugin_control_manager().is_none(), "plugins-disabled control runtime is the disabled one");
    let snapshot = control.reconcile(&crate::plugin_runtime::load_plugin_catalog(Some(&cfg)));
    assert!(snapshot.plugins.as_ref().is_none_or(|p| p.is_empty()) && snapshot.surfaces.as_ref().is_none_or(|s| s.is_empty()));
    let err = control.apply_plugin_action(&LoadedPlugin::default(), &Default::default(), b"").unwrap_err();
    assert!(crate::plugin_runtime_update::is_plugin_runtime_target_not_loaded(&err), "{err:#}");
    control.close().unwrap();
    let dataplane = crate::plugin_dataplane::new_plugin_dataplane_runtime(Some(Arc::clone(&cfg)));
    let snapshot = dataplane.reconcile(&crate::plugin_runtime::load_plugin_catalog(Some(&cfg)));
    assert!(snapshot.plugins.as_ref().is_none_or(|p| p.is_empty()) && snapshot.surfaces.as_ref().is_none_or(|s| s.is_empty()));
    dataplane.close().unwrap();
    let key_path = format!("{database_path}{}", crate::plugin_secrets::PLUGIN_SECRET_KEY_FILE_SUFFIX);
    for path in [plugins_dir.clone(), format!("{plugins_dir}{}", crate::plugin_package_types::PLUGIN_PACKAGE_STATE_SUFFIX), key_path.clone()] {
        assert!(std::fs::symlink_metadata(&path).is_err(), "plugins-disabled initialization created {path}");
    }
    let pm = Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(control);
    let rec = serve(&build_api_handler(Arc::clone(&cfg), Some(db.clone()), Some(pm)), request("GET", "/api/plugin-secrets", b"", &[("Authorization", "Bearer test-token")]));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert!(std::fs::symlink_metadata(&key_path).is_ok(), "the explicit secret request initializes the keyring");
    let _ = db.close();
}

// ---- api_plugin_control_gate_test.go (without the applier fake) ----

#[test]
fn plugin_runtime_update_accepts_lab_egress_nat_plans_without_process_manager() {
    let db = open_test_db();
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "lab_router".into(), stability: crate::plugin_runtime::PLUGIN_STABILITY_LAB.into(), ..Default::default() });
    plugin.resources = vec![crate::model::PluginResource {
        id: crate::plugin_egress_nat_plan::PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID.into(),
        runtime_update: "manual".into(),
        ..Default::default()
    }]
    .into();
    plugin.status = crate::plugin_runtime::PLUGIN_STATUS_ACTIVE.into();
    let resource = plugin.resources[0].clone();
    crate::plugin_runtime_update::apply_plugin_resource_runtime_update(&db.db, None, &plugin, &resource).unwrap();
    let action = crate::model::PluginAction { id: "noop".into(), runtime_update: "none".into(), ..Default::default() };
    crate::plugin_runtime_update::apply_plugin_action_runtime_update(&db.db, None, &plugin, &action, b"{}").unwrap();
}

#[test]
fn plugin_catalog_core_plan_detection_allows_lab_by_default() {
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "lab_router".into(), stability: crate::plugin_runtime::PLUGIN_STABILITY_LAB.into(), ..Default::default() });
    plugin.resources = vec![crate::model::PluginResource { id: crate::plugin_egress_nat_plan::PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID.into(), ..Default::default() }].into();
    plugin.status = crate::plugin_runtime::PLUGIN_STATUS_ACTIVE.into();
    let mut catalog = PluginCatalog { plugins: vec![plugin].into(), ..Default::default() };
    let cfg = plugins_enabled_test_config(Config::default());
    assert!(crate::plugin_runtime_update::plugin_catalog_may_affect_active_core_plans(&catalog, Some(&cfg)));
    catalog.plugins.as_vec_mut()[0].plugin_manifest__stability = crate::plugin_runtime::PLUGIN_STABILITY_STABLE.into();
    assert!(crate::plugin_runtime_update::plugin_catalog_may_affect_active_core_plans(&catalog, Some(&cfg)));
    catalog.plugins.as_vec_mut()[0].status = crate::plugin_runtime::PLUGIN_STATUS_ERROR.into();
    assert!(!crate::plugin_runtime_update::plugin_catalog_may_affect_active_core_plans(&catalog, Some(&cfg)));
}

#[test]
fn plugin_reconcile_handles_lab_egress_nat_plan_by_default() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "lab_router",
        r#"{"api_version":"v1","id":"lab_router","name":"Lab Router","version":"0.1.0","kind":"control","stability":"lab","resources":[{"id":"egress_nat_plans","methods":["list","get","create","update","delete"],"runtime_update":"manual"}]}"#,
    );
    let db = open_test_db();
    let pm = ProcessManager {
        db: Some(db.db.clone()),
        cfg: Some(Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }))),
        ..ProcessManager::bare()
    };
    pm.reconcile_plugins_for_runtime();
}

// ---- plugin_runtime_test.go's API cases ----

fn plugin_cfg(dir: &TempDir) -> Config {
    plugins_enabled_test_config(Config {
        web_bind: "127.0.0.1".into(),
        web_port: 8080,
        api_key: "test-token".into(),
        plugins_dir: dir.0.to_string_lossy().into_owned(),
        ..Default::default()
    })
}

fn bearer_request(method: &str, path: &str, body: &str) -> Request {
    request(method, path, body.as_bytes(), &[("Authorization", "Bearer test-token")])
}

/// Go `getPluginRecordsForTest`.
fn get_plugin_records(handler: &BoxHandler, path: &str) -> PluginRecordsResponse {
    let rec = serve(handler, bearer_request("GET", path, ""));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    decode(&rec)
}

fn add_record(db: &Db, plugin: &str, resource: &str, key: &str, data: &str) {
    veer_store::add_plugin_record(
        db,
        &veer_store::PluginRecord { plugin_id: plugin.into(), resource_id: resource.into(), record_key: key.into(), data_json: data.into(), enabled: true, ..Default::default() },
    )
    .unwrap();
}

#[test]
fn plugin_api_lists_catalog_and_serves_assets() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "ui_plugin", r#"{"api_version":"v1","id":"ui_plugin","name":"UI Plugin","version":"0.1.0","kind":"ui","ui":{"static_dir":"ui","entry":"index.html"}}"#);
    let db = open_test_db();
    let handler = handler(plugin_cfg(&dir), Some(&db.db), Some(Arc::new(ProcessManager::bare())));
    let rec = serve(&handler, bearer_request("GET", "/api/plugins", ""));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let catalog: PluginCatalog = decode(&rec);
    assert!(catalog.plugins.len() == 2 && catalog.plugins[1].id() == "ui_plugin", "{}", rec.body_string());
    assert!(!catalog.runtime.external_dataplane_attach, "external dataplane attach disabled");
    assert_eq!(serve(&handler, request("GET", "/api/plugins/ui_plugin/assets/asset.txt", b"", &[])).code(), 401);
    let rec = serve(&handler, bearer_request("GET", "/api/plugins/ui_plugin/assets/asset.txt", ""));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert!(body_has(&rec, "plugin asset ok"), "{}", rec.body_string());
    // Go's FileServer behind StripPrefix: no-store, a content type, the
    // directory's index, 404 for missing files and the wrong id case.
    assert_eq!(rec.result_header().get("Cache-Control"), "no-store");
    assert_eq!(rec.result_header().get("Content-Type"), "text/plain; charset=utf-8");
    assert!(rec.result_header().has("Last-Modified"));
    let rec = serve(&handler, bearer_request("GET", "/api/plugins/ui_plugin/assets/", ""));
    assert!(rec.code() == 200 && body_has(&rec, "plugin asset ok"), "{} {}", rec.code(), rec.body_string());
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/ui_plugin/assets/missing.js", "")).code(), 404);
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/UI_plugin/assets/asset.txt", "")).code(), 404);
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/ui_plugin/assets/asset.txt", "")).code(), 405);
    let rec = serve(&handler, bearer_request("HEAD", "/api/plugins/ui_plugin/assets/asset.txt", ""));
    assert!(rec.code() == 200 && rec.body().is_empty(), "{}", rec.code());
}

#[test]
fn plugin_data_api_rejects_unavailable_store() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "data_plugin",
        r#"{"api_version":"v1","id":"data_plugin","name":"Data Plugin","version":"0.1.0","kind":"control","resources":[{"id":"bindings","methods":["list"]}],"actions":[{"id":"apply","runtime_update":"none"}]}"#,
    );
    let handler = handler(plugin_cfg(&dir), None, Some(Arc::new(ProcessManager::bare())));
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/data_plugin/resources/bindings", "")).code(), 503);
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/data_plugin/actions/apply", r#"{"payload":{}}"#)).code(), 503);
}

#[test]
fn plugin_resource_api_control_methods_do_not_grant_http_writes() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","resources":[{"id":"status","methods":["list","get"],"control_methods":["list","get","create","update","delete"],"runtime_update":"manual"}]}"#,
    );
    let db = open_test_db();
    add_record(&db.db, "control_plugin", "status", "last", r#"{"phase":"applied"}"#);
    let handler = handler(plugin_cfg(&dir), Some(&db.db), Some(Arc::new(ProcessManager::bare())));
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/control_plugin/resources/status", "")).code(), 200);
    for (method, path, body) in [
        ("POST", "/api/plugins/control_plugin/resources/status", r#"{"key":"spoof","data":{"phase":"spoofed"}}"#),
        ("PUT", "/api/plugins/control_plugin/resources/status/last", r#"{"data":{"phase":"spoofed"}}"#),
        ("DELETE", "/api/plugins/control_plugin/resources/status/last", ""),
    ] {
        assert_eq!(serve(&handler, bearer_request(method, path, body)).code(), 403, "{method} {path}");
    }
    assert_eq!(veer_store::get_plugin_record(&db.db, "control_plugin", "status", "last").unwrap().data_json, r#"{"phase":"applied"}"#);
}

#[test]
fn plugin_resource_api_enforces_manifest_limits() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "limited_plugin",
        r#"{"api_version":"v1","id":"limited_plugin","name":"Limited Plugin","version":"0.1.0","kind":"control","resources":[{"id":"bindings","methods":["list","create"],"max_records":1,"max_record_bytes":32}],"actions":[{"id":"apply","runtime_update":"none","max_payload_bytes":16}]}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/limited_plugin/resources/bindings", "{\"key\":\"alpha\",\"data\":{\n        \"name\"        :        \"alpha\"\n      }}"));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let created: PluginRecordResponse = decode(&rec);
    assert_eq!(created.data.as_bytes(), br#"{"name":"alpha"}"#);
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/limited_plugin/resources/bindings", r#"{"key":"beta","data":{"name":"beta"}}"#)).code(), 409);
    assert_eq!(
        serve(&handler, bearer_request("POST", "/api/plugins/limited_plugin/resources/bindings", r#"{"key":"gamma","data":{"name":"this payload is too large for the resource"}}"#)).code(),
        400
    );
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/limited_plugin/actions/apply", r#"{"payload":{"message":"this payload is too large"}}"#)).code(), 400);
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

#[test]
fn plugin_resource_api_list_paginates_records() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "data_plugin",
        r#"{"api_version":"v1","id":"data_plugin","name":"Data Plugin","version":"0.1.0","kind":"control","resources":[{"id":"bindings","methods":["list"],"max_records":16}]}"#,
    );
    let db = open_test_db();
    for key in ["alpha", "beta", "gamma"] {
        add_record(&db.db, "data_plugin", "bindings", key, &format!(r#"{{"name":"{key}"}}"#));
    }
    let handler = handler(plugin_cfg(&dir), Some(&db.db), Some(Arc::new(ProcessManager::bare())));
    let listed = get_plugin_records(&handler, "/api/plugins/data_plugin/resources/bindings?limit=2&offset=1");
    assert!(listed.total == 3 && listed.limit == 2 && listed.offset == 1 && !listed.has_more, "{listed:?}");
    assert!(listed.records.len() == 2 && listed.records[0].key == "beta" && listed.records[1].key == "gamma", "{listed:?}");
    let listed = get_plugin_records(&handler, "/api/plugins/data_plugin/resources/bindings?limit=1&offset=0");
    assert!(listed.has_more && listed.total == 3 && listed.records.len() == 1 && listed.records[0].key == "alpha", "{listed:?}");
    for path in ["/api/plugins/data_plugin/resources/bindings?limit=5001", "/api/plugins/data_plugin/resources/bindings?offset=-1"] {
        assert_eq!(serve(&handler, bearer_request("GET", path, "")).code(), 400, "{path}");
    }
}

#[test]
fn plugin_resource_api_stores_records_and_marks_pending() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "data_plugin",
        r#"{"api_version":"v1","id":"data_plugin","name":"Data Plugin","version":"0.1.0","kind":"control","resources":[{"id":"bindings","methods":["list","get","create","update","delete"],"runtime_update":"manual","max_records":4,"max_record_bytes":2048,"secret_fields":["password"]},{"id":"readonly","methods":["list"]}],"actions":[{"id":"apply","runtime_update":"none"}]}"#,
    );
    let db = open_test_db();
    let cfg = plugin_cfg(&dir);
    let handler = handler(cfg.clone(), Some(&db.db), Some(Arc::new(ProcessManager::bare())));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/data_plugin/resources/bindings", r#"{"key":"alpha","data":{"name":"alpha","Password":"secret"}}"#));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let created: PluginRecordResponse = decode(&rec);
    assert!(created.key == "alpha" && created.revision == 1, "{created:?}");
    assert_eq!(created.runtime_status.as_ref().map(|s| s.status.as_str()), Some("pending"));
    let data = String::from_utf8_lossy(created.data.as_bytes()).into_owned();
    assert!(!data.contains("secret") && data.contains("__redacted__"), "{data}");
    let listed = get_plugin_records(&handler, "/api/plugins/data_plugin/resources/bindings");
    assert!(listed.records.len() == 1 && listed.records[0].key == "alpha", "{listed:?}");
    let status = listed.runtime_status.as_ref().expect("runtime status");
    assert!(status.status == "pending" && status.revision == 1, "{status:?}");
    let rec = serve(&handler, bearer_request("PUT", "/api/plugins/data_plugin/resources/bindings/alpha", r#"{"data":{"name":"alpha2","password":"new-secret"},"enabled":false}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let updated: PluginRecordResponse = decode(&rec);
    assert!(!updated.enabled && updated.revision == 2, "{updated:?}");
    let status = updated.runtime_status.as_ref().expect("runtime status");
    assert!(status.status == "pending" && status.revision == 2, "{status:?}");
    let resource = crate::plugin_control_runtime::test_support::load_test_plugin_by_id(&Arc::new(cfg.clone()), "data_plugin")
        .resources
        .iter()
        .find(|r| r.id == "bindings")
        .cloned()
        .expect("bindings resource");
    let decrypted = |db: &Db| {
        let stored = veer_store::get_plugin_record(db, "data_plugin", "bindings", "alpha").unwrap();
        assert!(!stored.data_json.contains("new-secret") && stored.data_json.contains(crate::plugin_secrets::PLUGIN_SECRET_ENVELOPE_FIELD), "not encrypted: {}", stored.data_json);
        let store = crate::plugin_secrets::new_plugin_secret_store(Some(db)).unwrap().expect("store");
        store.decrypt_record(stored, &resource).unwrap().data_json
    };
    for body in [r#"{"data":{"name":"alpha3"},"enabled":false}"#, r#"{"data":{"name":"alpha4","password":"__redacted__"},"enabled":false}"#] {
        let rec = serve(&handler, bearer_request("PUT", "/api/plugins/data_plugin/resources/bindings/alpha", body));
        assert_eq!(rec.code(), 200, "{}", rec.body_string());
        let data = decrypted(&db.db);
        assert!(data.contains(r#""password":"new-secret""#), "kept secret: {data}");
    }
    let rec = serve(&handler, bearer_request("PUT", "/api/plugins/data_plugin/resources/bindings/alpha", r#"{"data":{"name":"alpha5","password":""},"enabled":false}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let data = decrypted(&db.db);
    assert!(data.contains(r#""password":"""#) && !data.contains("new-secret"), "cleared secret: {data}");
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/data_plugin/resources/readonly", r#"{"data":{"name":"denied"}}"#)).code(), 403);
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/data_plugin/actions/apply", r#"{"payload":{"source":"test"}}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let action: PluginActionResponse = decode(&rec);
    assert!(action.status == "completed" && action.runtime_status.as_ref().is_some_and(|s| s.status == "completed"), "{action:?}");
    let rec = serve(&handler, bearer_request("DELETE", "/api/plugins/data_plugin/resources/bindings/alpha", ""));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let listed = get_plugin_records(&handler, "/api/plugins/data_plugin/resources/bindings");
    assert!(listed.records.is_empty(), "{listed:?}");
    let status = listed.runtime_status.as_ref().expect("runtime status");
    assert!(status.status == "pending" && status.revision == 6, "{status:?}");
}

#[test]
fn plugin_goja_control_action_persists_kv() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","actions":[{"id":"apply","runtime_update":"runtime_apply","max_payload_bytes":1024}],"control":{"main":"control.js","permissions":["kv"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        "\nexports.onAction = function (ctx) {\n  kv.set('last_action', {\n    action: ctx.action.id,\n    source: ctx.payload.source\n  });\n};\n",
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/control_plugin/actions/apply", r#"{"payload":{"source":"test"}}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let record = veer_store::get_plugin_record(&db.db, "control_plugin", crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID, "last_action").unwrap();
    assert!(record.data_json.contains(r#""source":"test""#) && record.data_json.contains(r#""action":"apply""#), "{}", record.data_json);
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "control_plugin", "action", "apply").unwrap().expect("status");
    assert!(status.status == "applied" && status.applied_revision == 1, "{status:?}");
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

#[test]
fn plugin_goja_control_resource_apply_receives_records() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","resources":[{"id":"settings","methods":["list","create","update"],"runtime_update":"runtime_apply","max_records":4,"max_record_bytes":2048}],"control":{"main":"control.js","permissions":["kv"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        "\nexports.onResourceApply = function (ctx) {\n  kv.set('last_resource', {\n    resource: ctx.resource.id,\n    count: ctx.records.length,\n    first: ctx.records[0].data.name\n  });\n};\n",
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/control_plugin/resources/settings", r#"{"key":"alpha","data":{"name":"alpha"}}"#));
    assert_eq!(rec.code(), 201, "{}", rec.body_string());
    let record = veer_store::get_plugin_record(&db.db, "control_plugin", crate::plugin_control_runtime::PLUGIN_CONTROL_KV_RESOURCE_ID, "last_resource").unwrap();
    for want in [r#""resource":"settings""#, r#""count":1"#, r#""first":"alpha""#] {
        assert!(record.data_json.contains(want), "{} lacks {want}", record.data_json);
    }
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

#[test]
fn plugin_runtime_query_returns_transient_action_result() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "query_plugin",
        r#"{"api_version":"v1","id":"query_plugin","name":"Query Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "query_plugin",
        "\nplugin.action({id: 'traffic_stats', runtime_update: 'runtime_query', max_payload_bytes: 1024});\nexports.onAction = function (ctx) {\n  return {profile_key: ctx.payload.profile_key, rx_bytes: 123, tx_bytes: 456};\n};\n",
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/query_plugin/actions/traffic_stats", r#"{"payload":{"profile_key":"wan-a"}}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let response: PluginActionResponse = decode(&rec);
    assert!(response.status == "completed" && response.runtime_update == "runtime_query" && response.runtime_status.is_none(), "{response:?}");
    let result = json::marshal(&response.result).unwrap();
    assert_eq!(String::from_utf8(result).unwrap(), r#"{"profile_key":"wan-a","rx_bytes":123,"tx_bytes":456}"#);
    assert!(veer_store::plugin_runtime_status_or_nil(&db.db, "query_plugin", "action", "traffic_stats").unwrap().is_none(), "a query leaves no status row");
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

// ---- HTTP parts of plugin_resource_schema_test.go and plugin_action_schema_test.go ----

/// Go TestPluginResourceSchemaIsEnforcedByHTTPAPI (the schema checks
/// themselves are in plugin_resource_schema.rs).
#[test]
fn plugin_resource_schema_is_enforced_by_http_api() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "schema_plugin",
        r#"{"api_version":"v1","id":"schema_plugin","name":"Schema Plugin","version":"1.0.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "schema_plugin",
        r#"
plugin.resource({
  id: "profiles",
  methods: ["list", "get", "create", "update", "delete"],
  schema_version: 3,
  schema: {
    type: "object",
    required: ["name", "enabled"],
    properties: {
      name: {type: "string", minLength: 1},
      enabled: {type: "boolean"}
    },
    additionalProperties: false
  }
});
"#,
    );
    let cfg = plugins_enabled_test_config(Config { api_key: "schema-token".into(), plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let db = open_test_db();
    let handler = handler(cfg.clone(), Some(&db.db), None);
    let post = |body: &str| serve(&handler, request("POST", "/api/plugins/schema_plugin/resources/profiles", body.as_bytes(), &[("Authorization", "Bearer schema-token")]));
    let invalid = post(r#"{"key":"default","data":{"name":"edge","enabled":"yes"}}"#);
    assert!(invalid.code() == 400 && body_has(&invalid, "does not match schema"), "invalid schema write status = {} body={}", invalid.code(), invalid.body_string());
    let valid = post(r#"{"key":"default","data":{"name":"edge","enabled":true}}"#);
    assert_eq!(valid.code(), 201, "valid schema write: {}", valid.body_string());
    let catalog = crate::plugin_control_runtime::pending::load_plugin_catalog_with_control_registration_and_state(Some(&cfg), Some(&db.db));
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == "schema_plugin").expect("schema plugin");
    let resources = plugin.resources.as_slice();
    assert!(resources.len() == 1 && resources[0].schema_version == 3 && resources[0].schema_digest.len() == 64, "schema plugin catalog = {plugin:?}");
}

/// Go TestPluginActionSchemasValidateHTTPRequestsAndQueryResponses (the
/// validators alone are in plugin_action_schema.rs).
#[test]
fn plugin_action_schemas_validate_http_requests_and_query_responses() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "schema_action",
        r#"{"api_version":"v1","id":"schema_action","name":"Schema Action","version":"1.0.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "schema_action",
        r#"
var calls = 0;
plugin.action({
  id: 'lookup',
  runtime_update: 'runtime_query',
  request_schema_version: 2,
  request_schema: {
    type: 'object',
    required: ['value'],
    properties: {value: {type: 'integer'}},
    additionalProperties: false
  },
  response_schema_version: 3,
  response_schema: {
    type: 'object',
    required: ['value', 'calls'],
    properties: {value: {type: 'integer'}, calls: {type: 'integer'}},
    additionalProperties: false
  }
});
plugin.action({
  id: 'broken_result',
  runtime_update: 'runtime_query',
  response_schema: {
    type: 'object',
    required: ['value'],
    properties: {value: {type: 'integer'}},
    additionalProperties: false
  }
});
exports.onAction = function (ctx) {
  calls++;
  if (ctx.action.id === 'broken_result') return {value: 'not-an-integer'};
  return {value: ctx.payload.value, calls: calls};
};
"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { api_key: "test-token".into(), plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let post = |action: &str, body: &str| serve(&handler, bearer_request("POST", &format!("/api/plugins/schema_action/actions/{action}"), body));

    let invalid = post("lookup", r#"{"payload":{"value":"bad"}}"#);
    assert!(invalid.code() == 400 && body_has(&invalid, "does not match schema"), "invalid action response = {} {}", invalid.code(), invalid.body_string());
    let valid = post("lookup", r#"{"payload":{"value":7}}"#);
    assert_eq!(valid.code(), 200, "valid action response: {}", valid.body_string());
    let response: PluginActionResponse = decode(&valid);
    assert_eq!(String::from_utf8(json::marshal(&response.result).unwrap()).unwrap(), r#"{"calls":1,"value":7}"#, "valid action result");
    let broken = post("broken_result", r#"{"payload":{}}"#);
    assert!(
        broken.code() == 500 && body_has(&broken, "response value does not match schema"),
        "broken action response = {} {}",
        broken.code(),
        broken.body_string()
    );

    let catalog = crate::plugin_dataplane::load_plugin_catalog_with_control_registration(Some(&cfg));
    let plugin = crate::plugin_control_runtime::test_support::plugin_by_id_for_test(&catalog, "schema_action");
    let action = crate::plugin_control_runtime::test_support::plugin_action_by_id_for_test(&plugin, "lookup");
    assert!(
        action.request_schema_version == 2 && action.response_schema_version == 3 && action.request_schema_digest.len() == 64 && action.response_schema_digest.len() == 64,
        "normalized action schema contract = {action:?}"
    );
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

// ---- plugin_runtime_test.go: plugin_reconcile errors and the state API ----

/// Go `pluginDataplaneRuntimeTest`, with a snapshot the test can replace
/// (Go swaps `pm.pluginRuntime`; the Rust field is set once).
struct SwappableDataplaneRuntime(crate::gosync::Mutex<crate::plugin_dataplane::PluginRuntimeSnapshot>);

impl crate::plugin_dataplane::PluginDataplaneRuntime for SwappableDataplaneRuntime {
    fn reconcile(&self, _catalog: &PluginCatalog) -> crate::plugin_dataplane::PluginRuntimeSnapshot {
        self.0.lock().clone()
    }
    fn snapshot(&self) -> crate::plugin_dataplane::PluginRuntimeSnapshot {
        self.0.lock().clone()
    }
    fn close(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

fn attach_failed_snapshot() -> crate::plugin_dataplane::PluginRuntimeSnapshot {
    let plugins = std::collections::BTreeMap::from([("control_plugin".to_string(), crate::plugin_dataplane::plugin_runtime_error_state("attach failed"))]);
    crate::plugin_dataplane::PluginRuntimeSnapshot { plugins: Some(plugins), ..Default::default() }
}

/// A process manager with the control runtime and a dataplane runtime
/// whose reconcile reports `attach failed` for control_plugin until the
/// test clears it.
fn reconcile_error_pm(db: &Db, cfg: &Arc<Config>) -> (Arc<ProcessManager>, Arc<SwappableDataplaneRuntime>) {
    let pm = Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::clone(cfg)), ..ProcessManager::bare() });
    let dataplane = Arc::new(SwappableDataplaneRuntime(crate::gosync::Mutex::new(attach_failed_snapshot())));
    let _ = pm.plugin_runtime.set(dataplane.clone());
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(db, cfg, Arc::downgrade(&pm)));
    (pm, dataplane)
}

/// Go TestPluginResourceAPIPluginReconcileReportsRuntimeError.
#[test]
fn plugin_resource_api_plugin_reconcile_reports_runtime_error() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","resources":[{"id":"hook_bindings","methods":["list","create","update","delete","get"],"runtime_update":"plugin_reconcile","max_records":4,"max_record_bytes":2048}]}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let (pm, dataplane) = reconcile_error_pm(&db.db, &cfg);
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));

    let rec = serve(&handler, bearer_request("POST", "/api/plugins/control_plugin/resources/hook_bindings", r#"{"key":"forward","data":{"hook_id":"forward","interfaces":["eth0"]}}"#));
    assert_eq!(rec.code(), 500, "POST plugin_reconcile resource: {}", rec.body_string());
    let failed: PluginRecordResponse = decode(&rec);
    assert!(!failed.error.is_empty() && failed.runtime_error.contains("attach failed"), "failed plugin_reconcile resource response = {failed:?}");
    let status = failed.runtime_status.as_deref().expect("runtime status");
    assert!(status.status == "error" && status.last_error.contains("attach failed"), "failed plugin_reconcile resource runtime status = {status:?}");

    let listed = get_plugin_records(&handler, "/api/plugins/control_plugin/resources/hook_bindings");
    assert!(listed.records.len() == 1 && listed.records[0].key == "forward", "records after failed plugin_reconcile = {:?}", listed.records);
    let status = listed.runtime_status.as_deref().expect("listed runtime status");
    assert!(status.status == "error" && status.applied_revision != status.revision, "listed plugin_reconcile runtime status = {status:?}");

    *dataplane.0.lock() = Default::default();
    let rec = serve(&handler, bearer_request("PUT", "/api/plugins/control_plugin/resources/hook_bindings/forward", r#"{"data":{"hook_id":"forward","interfaces":["eth0","eth1"]}}"#));
    assert_eq!(rec.code(), 200, "PUT recovered plugin_reconcile resource: {}", rec.body_string());
    let recovered: PluginRecordResponse = decode(&rec);
    assert!(
        recovered.runtime_error.is_empty() && recovered.error.is_empty() && recovered.runtime_status.as_deref().is_some_and(|status| status.status == "applied"),
        "recovered plugin_reconcile resource response = {recovered:?}"
    );
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

/// Go TestPluginActionAPIPluginReconcileReportsRuntimeError.
#[test]
fn plugin_action_api_plugin_reconcile_reports_runtime_error() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","actions":[{"id":"reload_hooks","runtime_update":"plugin_reconcile","max_payload_bytes":1024}]}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let (pm, dataplane) = reconcile_error_pm(&db.db, &cfg);
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));

    let rec = serve(&handler, bearer_request("POST", "/api/plugins/control_plugin/actions/reload_hooks", r#"{"payload":{"reason":"test"}}"#));
    assert_eq!(rec.code(), 500, "POST plugin_reconcile action: {}", rec.body_string());
    let failed: PluginActionResponse = decode(&rec);
    assert!(!failed.error.is_empty() && failed.runtime_error.contains("attach failed"), "failed plugin_reconcile action response = {failed:?}");
    let status = failed.runtime_status.as_deref().expect("runtime status");
    assert!(status.status == "error" && status.last_error.contains("attach failed"), "failed plugin_reconcile action runtime status = {status:?}");

    *dataplane.0.lock() = Default::default();
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/control_plugin/actions/reload_hooks", r#"{"payload":{"reason":"retry"}}"#));
    assert_eq!(rec.code(), 200, "POST recovered plugin_reconcile action: {}", rec.body_string());
    let recovered: PluginActionResponse = decode(&rec);
    assert!(
        recovered.runtime_error.is_empty() && recovered.error.is_empty() && recovered.runtime_status.as_deref().is_some_and(|status| status.status == "applied"),
        "recovered plugin_reconcile action response = {recovered:?}"
    );
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

fn timer_or_worker_names(list: &GoValue) -> Vec<String> {
    match list {
        GoValue::Array(items) => items
            .iter()
            .map(|item| match item {
                GoValue::Object(map) => match map.get("name") {
                    Some(GoValue::String(name)) => name.clone(),
                    other => panic!("name = {other:?}"),
                },
                other => panic!("entry = {other:?}"),
            })
            .collect(),
        GoValue::Nil => Vec::new(),
        other => panic!("list = {other:?}"),
    }
}

/// Go TestPluginStateAPIDisablesControlSurfaceAndRuntime.
#[test]
fn plugin_state_api_disables_control_surface_and_runtime() {
    use crate::plugin_control_runtime::test_support::plugin_control_vm_exists_for_test;
    use crate::plugin_runtime::{PLUGIN_RUNTIME_MODE_DISABLED, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_DISABLED};
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "control_plugin",
        r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","resources":[{"id":"settings","methods":["list","get","create","update","delete"],"runtime_update":"manual"}],"ui":{"static_dir":"ui","entry":"index.html"}}"#,
    );
    write_test_plugin(
        &dir.0,
        "lifecycle_plugin",
        r#"{"api_version":"v1","id":"lifecycle_plugin","name":"Lifecycle Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["kv","timer","worker"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "lifecycle_plugin",
        r#"
exports.onReconcile = function () {
  timer.setTimeout('disable_leak', 5000, {});
  worker.call('bg', 'onWorker', {});
};
exports.onWorker = function () {
  return {ok: true};
};
exports.onTimer = function () {
  kv.set('disable_timer_fired', {value: true});
};
"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let controllers = crate::plugin_control_runtime::pending::plugin_control_controllers_for_process_manager(Arc::downgrade(&pm));
    let rt = crate::plugin_control_runtime::new_plugin_control_manager(Some(db.db.clone()), Some(Arc::clone(&cfg)), controllers).expect("plugins are enabled");
    let _ = pm.plugin_control_runtime.set(rt.clone());
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));

    pm.reconcile_plugins_for_runtime();
    assert!(plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM missing after initial reconcile");
    assert!(plugin_control_vm_exists_for_test(&rt, "lifecycle_plugin"), "lifecycle control VM missing after initial reconcile");
    assert_eq!(timer_or_worker_names(&rt.plugin_timer_list("lifecycle_plugin")), ["disable_leak"], "lifecycle timers after initial reconcile");
    assert_eq!(timer_or_worker_names(&rt.plugin_worker_list("lifecycle_plugin")), ["bg"], "lifecycle workers after initial reconcile");

    let set_state = |plugin: &str, enabled: bool| {
        let rec = serve(
            &handler,
            request(
                "PUT",
                &format!("/api/plugins/{plugin}/state"),
                format!("{{\"enabled\":{enabled}}}").as_bytes(),
                &[("Authorization", "Bearer test-token")],
            ),
        );
        assert_eq!(rec.code(), 200, "set {plugin} enabled={enabled}: {}", rec.body_string());
        serde_json::from_slice::<serde_json::Value>(rec.body()).unwrap()
    };
    let surface = |state: &serde_json::Value| {
        let plugin = &state["plugin"];
        let resources = plugin["resources"].as_array().map_or(0, |items| items.len());
        (state["enabled"].as_bool(), plugin["enabled"].as_bool(), plugin["status"].as_str().map(str::to_string), plugin["runtime"]["mode"].as_str().map(str::to_string), resources)
    };

    let disabled = set_state("control_plugin", false);
    let (enabled, plugin_enabled, status, mode, resources) = surface(&disabled);
    assert!(
        enabled == Some(false) && plugin_enabled == Some(false) && status.as_deref() == Some(PLUGIN_STATUS_DISABLED) && mode.as_deref() == Some(PLUGIN_RUNTIME_MODE_DISABLED),
        "disabled plugin response = {disabled}"
    );
    let asset = disabled["plugin"]["asset_base_path"].as_str().unwrap_or_default();
    assert!(resources == 0 && disabled["plugin"]["ui"].is_null() && asset.is_empty(), "disabled plugin surface leaked: {disabled}");
    assert!(!plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM still present after plugin disable");
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/control_plugin/resources/settings", "")).code(), 404, "disabled plugin resource");

    let enabled_state = set_state("control_plugin", true);
    let (enabled, plugin_enabled, status, _, resources) = surface(&enabled_state);
    assert!(
        enabled == Some(true) && plugin_enabled == Some(true) && status.as_deref() == Some(PLUGIN_STATUS_ACTIVE) && resources == 1 && !enabled_state["plugin"]["ui"].is_null(),
        "enabled plugin response = {enabled_state}"
    );
    assert!(plugin_control_vm_exists_for_test(&rt, "control_plugin"), "control VM missing after plugin re-enable");

    let lifecycle = set_state("lifecycle_plugin", false);
    let (enabled, _, status, mode, _) = surface(&lifecycle);
    assert!(
        enabled == Some(false) && status.as_deref() == Some(PLUGIN_STATUS_DISABLED) && mode.as_deref() == Some(PLUGIN_RUNTIME_MODE_DISABLED),
        "disabled lifecycle plugin response = {lifecycle}"
    );
    assert!(!plugin_control_vm_exists_for_test(&rt, "lifecycle_plugin"), "lifecycle control VM still present after plugin disable");
    assert!(timer_or_worker_names(&rt.plugin_timer_list("lifecycle_plugin")).is_empty(), "lifecycle timers after disable");
    assert!(timer_or_worker_names(&rt.plugin_worker_list("lifecycle_plugin")).is_empty(), "lifecycle workers after disable");
    let leaked = rt.queue_mu.lock().as_ref().is_some_and(|usage| usage.contains_key("lifecycle_plugin"));
    assert!(!leaked, "lifecycle worker queue usage remained after plugin disable");

    set_state("lifecycle_plugin", true);
    assert!(plugin_control_vm_exists_for_test(&rt, "lifecycle_plugin"), "lifecycle control VM missing after plugin re-enable");
    assert_eq!(timer_or_worker_names(&rt.plugin_timer_list("lifecycle_plugin")), ["disable_leak"], "lifecycle timers after re-enable");
    assert_eq!(timer_or_worker_names(&rt.plugin_worker_list("lifecycle_plugin")), ["bg"], "lifecycle workers after re-enable");
    let _ = rt.close_runtime();
}

// ---- plugin_mutation_gate_test.go: an action during a background pass ----

/// Go TestPluginActionWaitsForBackgroundReconcilePass (the gate itself is
/// tested in plugin_mutation_gate/tests.rs).
#[test]
fn plugin_action_waits_for_background_reconcile_pass() {
    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), api_key: "gate-token".into(), ..Default::default() }));
    write_test_plugin(
        &dir.0,
        "gate_a_writer",
        r#"{"api_version":"v1","id":"gate_a_writer","name":"Gate Writer","version":"1.0.0","kind":"control","actions":[{"id":"set","runtime_update":"runtime_apply"}],"control":{"main":"control.js","permissions":["plugin.register","resource"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "gate_a_writer",
        r#"
plugin.resource({id:"items",methods:["list"],control_methods:["list","get","create","update","delete"],runtime_update:"manual"});
exports.onReconcile = function () { resources.set("items", "reconcile", {by:"reconcile"}, true, false); };
exports.onAction = function () { resources.set("items", "action", {by:"action"}, true, false); };
"#,
    );
    // Reconciled after the writer, it keeps the pass open with the writer's
    // resource journaled.
    write_test_plugin(
        &dir.0,
        "gate_b_slow",
        r#"{"api_version":"v1","id":"gate_b_slow","name":"Gate Slow","version":"1.0.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    // Go spins in one loop; the test engine stops a loop after
    // LOOP_ITERATION_LIMIT iterations of a call frame, so this spins the
    // same 700 ms in chunks.
    write_plugin_control_script(
        &dir.0,
        "gate_b_slow",
        r#"
exports.onReconcile = function () {
  var end = Date.now() + 700;
  function spin() { for (var i = 0; i < 5000 && Date.now() < end; i++) {} }
  for (var j = 0; j < 9000 && Date.now() < end; j++) { spin(); }
};
"#,
    );
    let control = crate::plugin_control_runtime::test_support::new_test_runtime(&db.db, &cfg);
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(control.clone());
    if let (_, Err(err)) = pm.reconcile_plugins_for_runtime_with_error() {
        panic!("first reconcile: {err:#}");
    }

    let pass = {
        let pm = Arc::clone(&pm);
        std::thread::spawn(move || match pm.reconcile_plugins_in_background() {
            (_, Err(err)) => Err(format!("{err:#}")),
            (false, Ok(())) => Err("the background pass did not run".to_string()),
            (true, Ok(())) => Ok(()),
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "gate_a_writer", "items").unwrap();
        if state.as_ref().is_some_and(|state| state.status == "pending") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the background pass never journaled the resource: {state:?}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, request("POST", "/api/plugins/gate_a_writer/actions/set", b"{}", &[("Authorization", "Bearer gate-token")]));
    assert_eq!(rec.code(), 200, "action during a background pass: {}", rec.body_string());
    pass.join().unwrap().unwrap_or_else(|err| panic!("background pass: {err}"));
    let record = veer_store::get_plugin_record(&db.db, "gate_a_writer", "items", "action").unwrap();
    assert_eq!(record.data_json, r#"{"by":"action"}"#, "action record");
    let state = veer_store::plugin_resource_schema_state_or_nil(&db.db, "gate_a_writer", "items").unwrap();
    assert!(state.as_ref().is_some_and(|state| state.status == "active"), "schema state after both = {state:?}");
    let _ = control.close_runtime();
}

// ---- the cases with Go's kernel runtime data applier fake ----

use crate::plugin_runtime_update::test_support::PluginRuntimeApplyTestRuntime;

/// Go `writePrivilegedLabRuntimePluginForAPITest`.
fn write_privileged_lab_runtime_plugin_for_api_test(dir: &TempDir) {
    write_test_plugin(
        &dir.0,
        "priv_lab",
        r#"{
  "api_version": "v1",
  "id": "priv_lab",
  "name": "Privileged Lab",
  "version": "0.1.0",
  "kind": "control",
  "stability": "lab",
  "resources": [{
    "id": "bindings",
    "methods": ["list", "get", "create", "update", "delete"],
    "runtime_update": "runtime_apply",
    "max_records": 8
  }],
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["net.l2"],
    "net_access": [{
      "interfaces": ["eth*"],
      "operations": ["l2"]
    }]
  }
}"#,
    );
    write_plugin_control_script(&dir.0, "priv_lab", "exports.onAction = function () {};");
}

/// A manager with the fake as its kernel runtime and nothing else (Go
/// `&ProcessManager{cfg: cfg, kernelRuntime: applyRuntime}`).
fn applier_pm(cfg: &Config, applier: &Arc<PluginRuntimeApplyTestRuntime>) -> Arc<ProcessManager> {
    Arc::new(ProcessManager { cfg: Some(Arc::new(cfg.clone())), kernel_runtime: Some(applier.clone()), ..ProcessManager::bare() })
}

/// Go TestPluginResourceAPIAllowsPrivilegedLabRuntimeApplyByDefault
/// (api_plugin_control_gate_test.go).
#[test]
fn plugin_resource_api_allows_privileged_lab_runtime_apply_by_default() {
    let dir = TempDir::new();
    write_privileged_lab_runtime_plugin_for_api_test(&dir);
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::default());
    let cfg = plugin_cfg(&dir);
    let handler = handler(cfg.clone(), Some(&db.db), Some(applier_pm(&cfg, &applier)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/priv_lab/resources/bindings", r#"{"key":"alpha","data":{"name":"alpha"}}"#));
    assert_eq!(rec.code(), 201, "POST privileged lab resource: {}", rec.body_string());
    let calls = applier.resource_calls();
    assert_eq!(calls.len(), 1, "resource apply calls");
    assert!(calls[0].records.iter().any(|record| record.key == "alpha"), "resource apply records = {:?}, want alpha record", calls[0].records);
}

/// Go TestPluginActionAPIAllowsPrivilegedLabRuntimeApplyByDefault
/// (api_plugin_control_gate_test.go).
#[test]
fn plugin_action_api_allows_privileged_lab_runtime_apply_by_default() {
    let dir = TempDir::new();
    write_privileged_lab_runtime_plugin_for_api_test(&dir);
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::default());
    let cfg = plugin_cfg(&dir);
    let handler = handler(cfg.clone(), Some(&db.db), Some(applier_pm(&cfg, &applier)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/priv_lab/actions/apply", r#"{"payload":{"source":"test"}}"#));
    assert_eq!(rec.code(), 200, "POST privileged lab action: {}", rec.body_string());
    let calls = applier.action_calls();
    assert!(calls.len() == 1 && String::from_utf8_lossy(&calls[0].payload).contains("test"), "action apply calls = {calls:?}, want one allowed payload");
}

/// A manager with a database, the fake as its kernel runtime and a control
/// runtime (Go's `pm.pluginControlRuntime = newPluginControlRuntime(db, cfg, pm)`).
fn applier_pm_with_control(db: &Db, cfg: &Arc<Config>, applier: &Arc<PluginRuntimeApplyTestRuntime>) -> Arc<ProcessManager> {
    let pm = Arc::new(ProcessManager { db: Some(db.clone()), cfg: Some(Arc::clone(cfg)), kernel_runtime: Some(applier.clone()), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(db, cfg, Arc::downgrade(&pm)));
    pm
}

/// Go TestPluginActionRuntimeApplyReportsError (plugin_runtime_test.go): a
/// runtime_apply action whose applier fails answers 500 with the error,
/// the runtime error and the error status, which the store keeps.
#[test]
fn plugin_action_runtime_apply_reports_error() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "apply_plugin",
        r#"{
  "api_version": "v1",
  "id": "apply_plugin",
  "name": "Apply Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply",
    "max_payload_bytes": 1024
  }]
}"#,
    );
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::with_action_err("action apply failed"));
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = applier_pm_with_control(&db.db, &cfg, &applier);
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/apply_plugin/actions/apply", r#"{"payload":{"source":"test"}}"#));
    assert_eq!(rec.code(), 500, "POST runtime_apply action: {}", rec.body_string());
    let failed: PluginActionResponse = decode(&rec);
    assert!(
        !failed.error.is_empty() && !failed.runtime_error.is_empty() && failed.runtime_error.contains("action apply failed"),
        "failed action response = {}, want error/runtime_error",
        rec.body_string()
    );
    assert!(
        failed.runtime_status.as_ref().is_some_and(|status| status.status == "error" && status.last_error.contains("action apply failed")),
        "failed action runtime status = {:?}, want error status",
        failed.runtime_status
    );
    let calls = applier.action_calls();
    assert!(calls.len() == 1 && String::from_utf8_lossy(&calls[0].payload).contains("test"), "action apply calls = {calls:?}, want one payload call");
    let status = veer_store::plugin_runtime_status_or_nil(&db.db, "apply_plugin", "action", "apply").unwrap();
    assert!(
        status.as_ref().is_some_and(|status| status.status == "error" && status.revision == 1 && status.last_error.contains("action apply failed")),
        "action runtime status = {status:?}, want error revision 1"
    );
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

/// Go TestPluginRuntimeApplyStatusPreservesAppliedRevision
/// (plugin_runtime_test.go): the resource's runtime status keeps the last
/// applied revision through a failed apply, an unchanged write applies
/// nothing, and a write after the status row was lost applies again and
/// starts the status over.
#[test]
fn plugin_runtime_apply_status_preserves_applied_revision() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "apply_plugin",
        r#"{
  "api_version": "v1",
  "id": "apply_plugin",
  "name": "Apply Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": [{
    "id": "bindings",
    "methods": ["list", "create", "update"],
    "runtime_update": "runtime_apply",
    "max_records": 4,
    "max_record_bytes": 2048
  }],
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }]
}"#,
    );
    let db = open_test_db();
    let applier = Arc::new(PluginRuntimeApplyTestRuntime::default());
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = applier_pm_with_control(&db.db, &cfg, &applier);
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    const BINDINGS: &str = "/api/plugins/apply_plugin/resources/bindings";
    let status_of = |listed: &PluginRecordsResponse| listed.runtime_status.as_deref().map(|s| (s.status.clone(), s.revision, s.applied_revision, s.last_error.clone()));

    let rec = serve(&handler, bearer_request("POST", BINDINGS, r#"{"key":"alpha","data":{"name":"alpha"}}"#));
    assert_eq!(rec.code(), 201, "POST runtime_apply resource: {}", rec.body_string());
    let calls = applier.resource_calls();
    assert_eq!(calls.len(), 1, "resource apply calls");
    assert!(
        calls[0].records.len() == 1 && calls[0].records[0].key == "alpha" && String::from_utf8_lossy(calls[0].records[0].data.as_bytes()).contains("alpha"),
        "resource apply records = {:?}, want alpha payload",
        calls[0].records
    );
    let listed = get_plugin_records(&handler, BINDINGS);
    assert!(matches!(status_of(&listed), Some((ref s, 1, 1, _)) if s == "applied"), "runtime status after successful apply = {:?}, want applied revision 1", listed.runtime_status);

    applier.set_resource_err(Some("runtime map update failed"));
    let rec = serve(&handler, bearer_request("PUT", &format!("{BINDINGS}/alpha"), r#"{"data":{"name":"alpha2","z":2,"a":1}}"#));
    assert_eq!(rec.code(), 500, "PUT runtime_apply resource: {}", rec.body_string());
    let failed: PluginRecordResponse = decode(&rec);
    assert!(failed.runtime_error.contains("runtime map update failed"), "failed runtime apply response = {}, want runtime_error", rec.body_string());
    assert!(failed.runtime_status.as_ref().is_some_and(|status| status.status == "error"), "failed runtime apply status = {:?}, want error", failed.runtime_status);
    let listed = get_plugin_records(&handler, BINDINGS);
    assert!(
        matches!(status_of(&listed), Some((ref s, 2, 1, _)) if s == "error"),
        "runtime status after failed apply = {:?}, want error revision 2 with applied revision 1",
        listed.runtime_status
    );
    let last_error = listed.runtime_status.as_ref().map(|status| status.last_error.clone()).unwrap_or_default();
    assert!(last_error.contains("runtime map update failed"), "runtime status last_error = {last_error:?}, want apply failure");

    applier.set_resource_err(None);
    let rec = serve(&handler, bearer_request("PUT", &format!("{BINDINGS}/alpha"), r#"{"data":{"name":"alpha2","z":2,"a":1}}"#));
    assert_eq!(rec.code(), 200, "PUT retry same runtime_apply resource: {}", rec.body_string());
    assert_eq!(applier.resource_calls().len(), 3, "resource apply calls after retry");
    let listed = get_plugin_records(&handler, BINDINGS);
    assert!(matches!(status_of(&listed), Some((ref s, 3, 3, _)) if s == "applied"), "runtime status after retry = {:?}, want applied revision 3", listed.runtime_status);
    assert!(listed.records.len() == 1 && listed.records[0].revision == 3, "records after retry = {:?}, want alpha revision 3", listed.records);

    let rec = serve(&handler, bearer_request("PUT", &format!("{BINDINGS}/alpha"), r#"{"data":{"z":2,"a":1,"name":"alpha2"}}"#));
    assert_eq!(rec.code(), 200, "PUT unchanged runtime_apply resource: {}", rec.body_string());
    assert_eq!(applier.resource_calls().len(), 3, "resource apply calls after unchanged PUT, want still 3");
    let listed = get_plugin_records(&handler, BINDINGS);
    assert!(
        matches!(status_of(&listed), Some((ref s, 3, 3, _)) if s == "applied"),
        "runtime status after unchanged PUT = {:?}, want unchanged applied revision 3",
        listed.runtime_status
    );
    assert!(listed.records.len() == 1 && listed.records[0].revision == 3, "records after unchanged PUT = {:?}, want alpha revision 3", listed.records);

    veer_store::delete_plugin_runtime_status(&db.db, "apply_plugin", "resource", "bindings").unwrap_or_else(|err| panic!("DeletePluginRuntimeStatus(apply_plugin bindings) error = {err:#}"));
    let rec = serve(&handler, bearer_request("PUT", &format!("{BINDINGS}/alpha"), r#"{"data":{"a":1,"name":"alpha2","z":2}}"#));
    assert_eq!(rec.code(), 200, "PUT unchanged resource with missing runtime status: {}", rec.body_string());
    assert_eq!(applier.resource_calls().len(), 4, "resource apply calls after missing status PUT");
    let listed = get_plugin_records(&handler, BINDINGS);
    assert!(
        matches!(status_of(&listed), Some((ref s, 1, 1, _)) if s == "applied"),
        "runtime status after missing status PUT = {:?}, want recreated applied status revision 1",
        listed.runtime_status
    );
    assert!(listed.records.len() == 1 && listed.records[0].revision == 4, "records after missing status PUT = {:?}, want alpha revision 4", listed.records);
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

// ---- plugin file areas (control.files.v1) ----

/// A raw upload streams into the area, the plugin's verify action reads
/// the staged data and accepts or refuses it, replaces are atomic, and the
/// area's size, count, suffix and SHA-256 checks answer with distinct
/// statuses.
#[test]
fn plugin_files_api_streams_verifies_and_replaces() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "files_plugin",
        r#"{"api_version":"v1","id":"files_plugin","name":"Files Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register","files"],"files":[{"area":"rules","max_bytes":64,"max_files":2,"extensions":[".txt"],"verify_action":"verify_file","ui":["list","get","put","delete"]}]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "files_plugin",
        r#"
plugin.action({id: 'verify_file', runtime_update: 'runtime_query', max_payload_bytes: 4096});
exports.onAction = function (ctx) {
  var p = ctx.payload;
  if (p.op === 'delete') {
    if (p.name === 'locked.txt') return {accept: false, error: 'the rule set is in use'};
    return {accept: true};
  }
  var head = files.read({upload: p.upload, encoding: 'text'});
  if (head.size !== p.bytes) return {accept: false, error: 'size mismatch'};
  if (head.text.substring(0, 3) === 'bad') return {accept: false, error: 'not a rule list'};
  return {accept: true};
};
"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let auth = ("Authorization", "Bearer test-token");
    let put = |name: &str, body: &[u8], headers: &[(&str, &str)]| {
        let mut all = vec![auth];
        all.extend_from_slice(headers);
        serve(&handler, request("PUT", &format!("/api/plugins/files_plugin/files/rules/{name}"), body, &all))
    };
    let sha = |data: &[u8]| -> String {
        use sha2::Digest;
        sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
    };
    let content = |rec: &ResponseWriter| {
        use std::io::Read as _;
        let mut data = Vec::new();
        (&*rec.file_body().expect("sent from the file").file).read_to_end(&mut data).unwrap();
        data
    };

    let good = b"DOMAIN-SUFFIX,example.com\n";
    let rec = put("good.txt", good, &[]);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    assert!(body_has(&rec, &sha(good)), "{}", rec.body_string());
    let rec = serve(&handler, bearer_request("GET", "/api/plugins/files_plugin/files/rules/good.txt", ""));
    assert_eq!(rec.code(), 200);
    assert_eq!(content(&rec), good);
    assert_eq!(rec.result_header().get("X-Veer-File-Sha256"), sha(good));
    assert_eq!(rec.result_header().get("Content-Type"), "application/octet-stream");
    let rec = serve(&handler, bearer_request("GET", "/api/plugins/files_plugin/files", ""));
    assert!(rec.code() == 200 && body_has(&rec, "\"good.txt\"") && body_has(&rec, "\"max_files\":2"), "{}", rec.body_string());

    // The plugin refuses what it does not accept; nothing is stored.
    let rec = put("bad.txt", b"bad data", &[]);
    assert!(rec.code() == 422 && body_has(&rec, "not a rule list"), "{} {}", rec.code(), rec.body_string());
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/files_plugin/files/rules/bad.txt", "")).code(), 404);
    // Host checks: size, suffix, digest, count, names.
    assert_eq!(put("big.txt", &[b'x'; 65], &[]).code(), 413);
    assert_eq!(put("rules.srs", b"x", &[]).code(), 400);
    // (`..` never gets here: the mux redirects to the clean path.)
    assert_eq!(put("-x.txt", b"x", &[]).code(), 400);
    assert_eq!(put(".hidden.txt", b"x", &[]).code(), 400);
    assert_eq!(put("digest.txt", b"x", &[("X-Veer-File-Sha256", &"0".repeat(64))]).code(), 400);
    assert_eq!(put("locked.txt", b"rules", &[("X-Veer-File-Sha256", &sha(b"rules"))]).code(), 200);
    assert_eq!(put("third.txt", b"x", &[]).code(), 409);
    // A replace keeps the count and swaps the content.
    assert_eq!(put("good.txt", b"replaced", &[]).code(), 200);
    assert_eq!(content(&serve(&handler, bearer_request("GET", "/api/plugins/files_plugin/files/rules/good.txt", ""))), b"replaced");

    // Over the network a file may take longer than one request is given, as
    // long as the client goes on: a rule set over a slow uplink.
    {
        use std::io::Write as _;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let _enter = rt.enter();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let wait = Some(Duration::from_millis(700));
        let params = crate::gohttp::server::ServerParams { read_timeout: wait, write_timeout: wait, ..api_server_params() };
        let api = crate::api_listener::serve_api_listener(listener, Arc::clone(&handler), None, None, params).unwrap();
        let slow = b"a rule set, sent in pieces";
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(stream, "PUT /api/plugins/files_plugin/files/rules/good.txt HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer test-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", slow.len()).unwrap();
        for piece in slow.chunks(6) {
            std::thread::sleep(Duration::from_millis(300));
            stream.write_all(piece).unwrap();
        }
        let answer = crate::gohttp::testclient::read_response(&mut std::io::BufReader::new(stream), false).unwrap();
        assert_eq!(answer.status, 200, "{}", answer.body_string());
        for (method, body) in [("GET", &slow[..]), ("HEAD", b"")] {
            let ask = format!("{method} /api/plugins/files_plugin/files/rules/good.txt HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n");
            let answer = crate::gohttp::testclient::raw_exchange(addr, ask.as_bytes(), method == "HEAD").unwrap();
            assert_eq!((answer.status, answer.body_string().as_bytes()), (200, body), "{method}");
            assert_eq!(answer.header("Content-Length"), slow.len().to_string(), "{method}");
        }
        api.close();
    }

    // Deletes ask the plugin too.
    let rec = serve(&handler, bearer_request("DELETE", "/api/plugins/files_plugin/files/rules/locked.txt", ""));
    assert!(rec.code() == 422 && body_has(&rec, "in use"), "{} {}", rec.code(), rec.body_string());
    assert_eq!(serve(&handler, bearer_request("DELETE", "/api/plugins/files_plugin/files/rules/good.txt", "")).code(), 200);
    assert_eq!(serve(&handler, bearer_request("DELETE", "/api/plugins/files_plugin/files/rules/good.txt", "")).code(), 404);
    // Unknown areas and plugins without areas.
    assert_eq!(serve(&handler, bearer_request("GET", "/api/plugins/files_plugin/files/other", "")).code(), 404);
    assert_eq!(serve(&handler, request("GET", "/api/plugins/files_plugin/files", b"", &[])).code(), 401);
    assert_eq!(serve(&handler, bearer_request("POST", "/api/plugins/files_plugin/files/rules/x.txt", "")).code(), 405);
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

/// The `files.*` host methods take names up to the store's 128 bytes (the
/// upload API's limit), not the 64-byte identifier limit.
#[test]
fn plugin_files_host_methods_take_names_up_to_128_bytes() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "files_names",
        r#"{"api_version":"v1","id":"files_names","name":"Files Names","version":"0.1.0","kind":"control","actions":[{"id":"roundtrip","runtime_update":"runtime_query","max_payload_bytes":4096}],"control":{"main":"control.js","permissions":["files"],"files":[{"area":"rules","max_bytes":64,"max_files":2,"ui":["list","get"]}]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "files_names",
        r#"
exports.onAction = function (ctx) {
  var name = ctx.payload.name;
  var put = files.put({area: 'rules', name: name, text: 'rules'});
  var stat = files.stat({area: 'rules', name: name});
  var read = files.read({area: 'rules', name: name, encoding: 'text'});
  var gone = files.delete({area: 'rules', name: name});
  return {put: put.name, stat: stat.name, text: read.text, deleted: gone.deleted};
};
"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let call = |name: &str| serve(&handler, bearer_request("POST", "/api/plugins/files_names/actions/roundtrip", &format!(r#"{{"payload":{{"name":"{name}"}}}}"#)));

    let name = format!("{}.txt", "r".repeat(124));
    assert_eq!(name.len(), 128);
    let rec = call(&name);
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    for want in [format!(r#""put":"{name}""#), format!(r#""stat":"{name}""#), r#""text":"rules""#.to_string(), r#""deleted":true"#.to_string()] {
        assert!(body_has(&rec, &want), "{} lacks {want}", rec.body_string());
    }
    let rec = call(&format!("r{name}"));
    assert!(rec.code() >= 400 && body_has(&rec, "name exceeds 128 bytes"), "{} {}", rec.code(), rec.body_string());
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}

/// A handler that keeps answering with its own error (an unreachable
/// upstream, a refused request) is working: the circuit stays closed and
/// every call reaches it. Only runtime faults open it
/// (plugin_control_health.rs).
#[test]
fn handler_errors_do_not_open_the_action_circuit() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "breaker_plugin",
        r#"{"api_version":"v1","id":"breaker_plugin","name":"Breaker Plugin","version":"0.1.0","kind":"control","actions":[{"id":"core_api","runtime_update":"runtime_query","max_payload_bytes":1024}],"control":{"main":"control.js","permissions":["kv"]}}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "breaker_plugin",
        "\nexports.onAction = function (ctx) {\n  if (ctx.payload.fail) throw new Error('[core_api_failed] Control API answered HTTP 502');\n  if (ctx.payload.huge) return {data: new Array(70 * 1024).join('x')};\n  return {status: 200};\n};\n",
    );
    let db = open_test_db();
    let cfg = Arc::new(plugin_cfg(&dir));
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(Arc::clone(&cfg)), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(crate::plugin_control_runtime::new_plugin_control_runtime(&db.db, &cfg, Arc::downgrade(&pm)));
    let handler = build_api_handler(Arc::clone(&cfg), Some(db.db.clone()), Some(Arc::clone(&pm)));
    let threshold = crate::plugin_control_health::PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD as usize;
    for i in 0..threshold * 3 {
        let rec = serve(&handler, bearer_request("POST", "/api/plugins/breaker_plugin/actions/core_api", r#"{"payload":{"fail":true}}"#));
        let body = rec.body_string();
        assert!(rec.code() >= 400 && body.contains("HTTP 502") && !body.contains("circuit"), "call {i}: {} {body}", rec.code());
    }
    // A result over the runtime-query limit is refused, but the handler ran:
    // it does not open the circuit either.
    for i in 0..threshold * 2 {
        let rec = serve(&handler, bearer_request("POST", "/api/plugins/breaker_plugin/actions/core_api", r#"{"payload":{"huge":true}}"#));
        let body = rec.body_string();
        assert!(rec.code() >= 400 && body.contains("exceeds") && !body.contains("circuit"), "huge call {i}: {} {body}", rec.code());
    }
    let rec = serve(&handler, bearer_request("POST", "/api/plugins/breaker_plugin/actions/core_api", r#"{"payload":{}}"#));
    assert_eq!(rec.code(), 200, "{}", rec.body_string());
    let _ = pm.plugin_control_runtime().map(|rt| rt.close());
}
