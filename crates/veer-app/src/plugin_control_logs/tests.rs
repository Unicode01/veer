//! Port of plugin_control_logs_test.go.

use std::sync::Arc;

use veer_gocompat::json::{self, GoMap, GoValue};

use super::*;
use crate::plugin_control_runtime::test_support::{
    load_test_plugin_by_id, new_test_runtime, open_test_db, plugin_action_by_id_for_test, test_config, write_plugin_control_script, write_test_plugin,
    TempDir,
};
use crate::plugin_control_runtime::PluginControlRuntime;

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

fn entry(plugin_id: &str, level: &str, message: &str) -> PluginLogEntry {
    PluginLogEntry { plugin_id: plugin_id.to_string(), level: level.to_string(), message: message.to_string(), ..Default::default() }
}

/// A process manager holding `rt` as its control runtime (Go
/// `&ProcessManager{cfg: cfg, pluginControlRuntime: rt}`).
fn process_manager(cfg: &Arc<Config>, rt: &Arc<PluginControlManager>) -> ProcessManager {
    let pm = ProcessManager { cfg: Some(cfg.clone()), ..ProcessManager::bare() };
    let _ = pm.plugin_control_runtime.set(rt.clone() as Arc<dyn PluginControlRuntime>);
    pm
}

fn query<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> String + 'a {
    move |name| pairs.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string()).unwrap_or_default()
}

fn decode_response(response: &PluginLogsApiResponse) -> PluginLogsResponse {
    assert_eq!(response.status, 200, "logs API status = {}: {}", response.status, String::from_utf8_lossy(&response.body));
    json::from_slice(&response.body).expect("decode logs response")
}

/// Go TestPluginStructuredLogsRedactSensitiveFields.
#[test]
fn structured_logs_redact_sensitive_fields() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "log_plugin",
        r#"{
  "api_version": "v1",
  "id": "log_plugin",
  "name": "Log Plugin",
  "version": "1.0.0",
  "kind": "control",
  "control": {"main": "control.js", "permissions": ["plugin.register"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "log_plugin",
        r#"
plugin.action({id: 'write_log', runtime_update: 'runtime_apply'});
exports.onAction = function () {
  log.warn('dial failed', {
    interface: 'eth0',
    password: 'plain-password',
    nested: {access_token: 'plain-token', attempt: 2}
  });
};
"#,
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "log_plugin");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    rt.apply_action(&plugin, &plugin_action_by_id_for_test(&plugin, "write_log"), b"{}").expect("ApplyPluginAction()");
    let (logs, state) = plugin_log_entries(&rt, "log_plugin", "warn", 10);
    assert!(logs.len() == 1 && state.entries == 1 && state.dropped == 0, "logs/state = {logs:?}/{state:?}");
    let text = String::from_utf8(json::marshal(&logs[0]).unwrap()).unwrap();
    assert!(!text.contains("plain-password") && !text.contains("plain-token"), "structured log leaked sensitive data: {text}");
    for want in [r#""password":"__redacted__""#, r#""access_token":"__redacted__""#, r#""interface":"eth0""#, r#""attempt":2"#] {
        assert!(text.contains(want), "structured log = {text}, want {want}");
    }
    let health = rt.plugin_control_health_snapshot("log_plugin");
    assert!(health.log_entries == 1 && health.dropped_logs == 0, "health log metrics = {health:?}");
}

/// Go TestPluginStructuredLogRateLimitAndAPI.
#[test]
fn structured_log_rate_limit_and_api() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "rate_logs",
        r#"{
  "api_version": "v1",
  "id": "rate_logs",
  "name": "Rate Logs",
  "version": "1.0.0",
  "kind": "control",
  "control": {"main": "control.js"}
}"#,
    );
    write_plugin_control_script(&dir.0, "rate_logs", "");
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    for _ in 0..PLUGIN_LOG_RATE_LIMIT + 7 {
        append_plugin_log(&rt, entry("rate_logs", "info", "entry"));
    }
    let (logs, state) = plugin_log_entries(&rt, "rate_logs", "", PLUGIN_LOG_MAX_LIST_LIMIT);
    assert!(
        logs.len() as i64 == PLUGIN_LOG_RATE_LIMIT && state.entries as i64 == PLUGIN_LOG_RATE_LIMIT && state.dropped == 7,
        "rate-limited logs/state = {}/{state:?}",
        logs.len()
    );

    let pm = process_manager(&cfg, &rt);
    let response = handle_plugin_logs_api("GET", &query(&[("limit", "3"), ("level", "info")]), Some(&cfg), None, Some(&pm), &["rate_logs", "logs"]);
    assert_eq!(response.content_type, "application/json");
    assert!(response.body.ends_with(b"\n"), "writeJSON ends the body with a newline");
    let response = decode_response(&response);
    assert!(response.plugin_id == "rate_logs" && response.logs.len() == 3 && response.state.dropped == 7, "logs API response = {response:?}");
}

/// Go TestPluginStructuredLogsPersistAcrossRuntimeRestart.
#[test]
fn structured_logs_persist_across_runtime_restart() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "persistent_logs",
        r#"{
  "api_version": "v1",
  "id": "persistent_logs",
  "name": "Persistent Logs",
  "version": "1.0.0",
  "kind": "control",
  "control": {"main": "control.js"}
}"#,
    );
    write_plugin_control_script(&dir.0, "persistent_logs", "");
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let first = new_test_runtime(&db, &cfg);
    append_plugin_log(&first, entry("persistent_logs", "info", "first"));
    let mut second_entry = entry("persistent_logs", "error", "second");
    second_entry.fields = GoMap::from(std::collections::BTreeMap::from([("attempt".to_string(), GoValue::Int(2))]));
    append_plugin_log(&first, second_entry);
    first.close_runtime().expect("Close(first runtime)");

    let second = new_test_runtime(&db, &cfg);
    let _closer = Closer(second.clone());
    let pm = process_manager(&cfg, &second);
    let request = |pairs: &[(&str, &str)]| decode_response(&handle_plugin_logs_api("GET", &query(pairs), Some(&cfg), Some(&db), Some(&pm), &["persistent_logs", "logs"]));
    let all = request(&[("limit", "10")]);
    assert!(
        all.logs.len() == 2 && all.logs[0].message == "second" && all.logs[1].message == "first" && all.state.entries == 2,
        "persistent logs = {all:?}"
    );
    assert!(
        all.logs[0].sequence != 0 && all.logs[1].sequence != 0 && all.logs[0].sequence > all.logs[1].sequence,
        "persistent log sequences = {:?}, want descending database IDs",
        all.logs
    );
    assert_eq!(all.logs[0].fields.get("attempt"), Some(&GoValue::Float(2.0)), "fields read back through JSON");
    let before = all.logs[0].sequence.to_string();
    let older = request(&[("limit", "10"), ("before_id", &before)]);
    assert!(older.logs.len() == 1 && older.logs[0].message == "first", "persistent log cursor response = {older:?}");
}

/// The handler's refusals (Go's texts and statuses).
#[test]
fn logs_api_rejects_bad_requests() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "api_logs",
        r#"{"api_version": "v1", "id": "api_logs", "name": "API Logs", "version": "1.0.0", "kind": "control", "control": {"main": "control.js"}}"#,
    );
    write_plugin_control_script(&dir.0, "api_logs", "");
    let cfg = test_config(&dir.0);
    let none = query(&[]);
    let not_found = handle_plugin_logs_api("GET", &none, Some(&cfg), None, None, &["Bad!", "logs"]);
    assert_eq!((not_found.status, not_found.body.as_slice()), (404, &b"404 page not found\n"[..]));
    let missing = handle_plugin_logs_api("GET", &none, Some(&cfg), None, None, &["missing_plugin", "logs"]);
    assert_eq!((missing.status, String::from_utf8(missing.body).unwrap()), (404, "{\"error\":\"plugin not found\"}\n".to_string()));
    let method = handle_plugin_logs_api("POST", &none, Some(&cfg), None, None, &["api_logs", "logs"]);
    assert_eq!((method.status, method.body.as_slice()), (405, &b"method not allowed\n"[..]));
    for (pairs, want) in [
        (vec![("limit", "0")], "limit must be between 1 and 500"),
        (vec![("limit", "x")], "limit must be between 1 and 500"),
        (vec![("level", "trace")], "level must be debug, info, warn, or error"),
        (vec![("before_id", "-1")], "before_id must be a positive integer"),
    ] {
        let response = handle_plugin_logs_api("GET", &query(&pairs), Some(&cfg), None, None, &["api_logs", "logs"]);
        assert_eq!(response.status, 400, "{pairs:?}");
        assert_eq!(String::from_utf8(response.body).unwrap(), format!("{{\"error\":\"{want}\"}}\n"), "{pairs:?}");
    }
    let empty = handle_plugin_logs_api("GET", &none, Some(&cfg), None, None, &["api_logs", "logs"]);
    assert_eq!(String::from_utf8(empty.body).unwrap(), "{\"plugin_id\":\"api_logs\",\"logs\":[],\"state\":{\"entries\":0,\"dropped\":0,\"persistence_dropped\":0}}\n");
}

/// Sensitive keys and nesting.
#[test]
fn log_fields_are_sanitized_like_go() {
    for (key, sensitive) in [("Password", true), ("x-api-token", true), ("db_password", true), ("api-key", true), ("tokens", false), ("secretive", false)] {
        assert_eq!(plugin_log_sensitive_field(key), sensitive, "{key}");
    }
    let mut nested = GoValue::String("leaf".to_string());
    for _ in 0..12 {
        nested = GoValue::Object(std::collections::BTreeMap::from([("next".to_string(), nested)]));
    }
    let fields = sanitize_plugin_log_fields(Some(std::collections::BTreeMap::from([("deep".to_string(), nested)])), 0).unwrap();
    let text = String::from_utf8(json::marshal(&GoValue::Object(fields)).unwrap()).unwrap();
    assert!(text.contains("__truncated__") || text.contains("null"), "deep fields are cut: {text}");
    assert_eq!(normalize_plugin_log_level(" WARN "), "warn");
    assert_eq!(normalize_plugin_log_level("trace"), "info");
}
