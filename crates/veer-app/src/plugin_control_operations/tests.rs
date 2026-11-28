//! Port of plugin_control_operations_test.go. Left for 3c-11 (they rotate
//! the secret keyring, plugin_secrets.go's `rotate`):
//! TestPluginOperationSecretsRotateWithoutLosingState and
//! TestPluginOperationWritesDoNotRaceSecretRotation.

use std::sync::Arc;

use veer_gocompat::json::{self, GoValue};

use super::*;
use crate::plugin_control_runtime::PluginControlManager;
use crate::model::{Config, LoadedPlugin, PluginControl, PluginResourceLimitConfig};
use crate::plugin_control_runtime::test_support::{
    new_test_runtime, open_test_db, plugins_enabled_test_config, runtime_test_host, test_catalog, test_config, write_plugin_control_script,
    write_test_plugin, TempDir,
};
use crate::plugin_control_script::test_engine::{run_test_js, set_test_js_global, TestJsValue};

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

/// Go `operationTestPlugin`.
fn operation_test_plugin(id: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control =
        Some(Box::new(PluginControl { main: "control.js".to_string(), permissions: vec!["operation".to_string()].into(), ..Default::default() }));
    plugin
}

fn runtime(db: &Db, cfg: Config) -> Arc<PluginControlManager> {
    crate::plugin_control_runtime::new_plugin_control_manager(Some(db.clone()), Some(Arc::new(plugins_enabled_test_config(cfg))), Default::default()).unwrap()
}

fn field<'a>(value: &'a TestJsValue, name: &str) -> &'a GoValue {
    value.json.as_ref().and_then(|json| json.get(name)).unwrap_or_else(|| panic!("result has no {name}: {value:?}"))
}

fn text(value: &GoValue) -> String {
    match value {
        GoValue::String(s) => s.clone(),
        other => other.sprint(),
    }
}

/// Go TestPluginOperationsLifecyclePersistsEncryptedCASState.
#[test]
fn operations_lifecycle_persists_encrypted_cas_state() {
    let db = open_test_db();
    let rt = runtime(&db, Config::default());
    let _closer = Closer(rt.clone());
    let plugin = operation_test_plugin("operation_lifecycle");
    let host = runtime_test_host(&rt, &plugin, false);
    let value = run_test_js(
        &host,
        r#"
var op = operations.begin({key: 'router_default', kind: 'router.apply', input: {password: 'secret-value'}, state: {step: 0}});
op = operations.claim(op.id, op.revision);
op = operations.checkpoint(op.id, op.revision, {phase: 'wan_ready', state: {step: 1}});
op = operations.retry(op.id, op.revision, {phase: 'wan_ready', state: {step: 1}, error: 'temporary failure', delay_ms: 0});
op = operations.claim(op.id, op.revision);
op = operations.complete(op.id, op.revision, {status: 'applied'});
op;
"#,
    )
    .unwrap();
    assert!(
        text(field(&value, "status")) == "completed" && text(field(&value, "phase")) == "wan_ready" && text(field(&value, "attempts")) == "2",
        "completed operation = {value:?}"
    );
    assert_eq!(text(field(&value, "revision")), "6", "operation revision");

    let raw = veer_store::plugin_operation_by_key(&*db, plugin.id(), "router_default").unwrap().expect("stored operation");
    for (label, value) in [("input", &raw.input_json), ("state", &raw.state_json), ("result", &raw.result_json), ("error", &raw.error_json)] {
        assert!(!value.contains("secret-value") && value.contains(crate::plugin_secrets::PLUGIN_SECRET_ENVELOPE_FIELD), "stored {label} is not an encrypted envelope: {value}");
    }

    let reloaded = runtime_test_host(&rt, &plugin, false);
    let loaded = run_test_js(&reloaded, "operations.getByKey('router_default')").unwrap();
    let input = field(&loaded, "input");
    assert!(input.get("password") == Some(&GoValue::String("secret-value".to_string())) && text(field(&loaded, "status")) == "completed", "reloaded operation = {loaded:?}");
    let err = run_test_js(&reloaded, "operations.claim(operations.getByKey('router_default').id, 1)").unwrap_err();
    assert!(err.contains("stale"), "stale claim error = {err}");

    let restarted = run_test_js(&reloaded, "operations.begin({key:'router_default', kind:'router.apply', input:{password:'next'}, state:{step:0}, restart:true})").unwrap();
    assert!(text(field(&restarted, "status")) == "pending" && text(field(&restarted, "attempts")) == "0", "restarted operation = {restarted:?}");
}

/// Go TestPluginOperationsResumeFilteringAndTerminalRemoval.
#[test]
fn operations_resume_filtering_and_terminal_removal() {
    let db = open_test_db();
    let rt = runtime(&db, Config::default());
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &operation_test_plugin("operation_resume"), false);
    run_test_js(
        &host,
        r#"
var pending = operations.begin({key:'pending', kind:'test.run'});
var running = operations.begin({key:'running', kind:'test.run'});
running = operations.claim(running.id, running.revision);
var delayed = operations.begin({key:'delayed', kind:'test.run'});
delayed = operations.claim(delayed.id, delayed.revision);
delayed = operations.retry(delayed.id, delayed.revision, {error:'later', delay_ms:60000});
var complete = operations.begin({key:'complete', kind:'test.run'});
complete = operations.claim(complete.id, complete.revision);
complete = operations.complete(complete.id, complete.revision, {ok:true});
"#,
    )
    .unwrap();
    let value = run_test_js(&host, "operations.list({kind:'test.run', resumable:true, limit:10}).map(function (item) { return item.key; }).join(',')").unwrap();
    assert_eq!(value.string, "pending,running", "resumable operations");
    let err = run_test_js(&host, "operations.remove(operations.getByKey('running').id)").unwrap_err();
    assert!(err.contains("nonterminal"), "nonterminal remove error = {err}");
    run_test_js(&host, "operations.remove(operations.getByKey('complete').id)").unwrap();
    let value = run_test_js(&host, "operations.getByKey('complete')").unwrap();
    assert_eq!(value.json, Some(GoValue::Nil), "removed operation = {value:?}");
}

/// Go TestPluginOperationsRequirePermissionMainVMAndBoundedPayload.
#[test]
fn operations_require_permission_main_vm_and_bounded_payload() {
    let db = open_test_db();
    let rt = runtime(&db, Config::default());
    let _closer = Closer(rt.clone());

    let mut no_permission = operation_test_plugin("operation_denied");
    no_permission.plugin_manifest__control.as_mut().unwrap().permissions = Default::default();
    let host = runtime_test_host(&rt, &no_permission, false);
    let err = run_test_js(&host, "operations.list()").unwrap_err();
    assert!(err.contains("permission operation is required"), "permission error = {err}");

    let worker = runtime_test_host(&rt, &operation_test_plugin("operation_worker"), true);
    let err = run_test_js(&worker, "operations.list()").unwrap_err();
    assert!(err.contains("main VM"), "worker operation error = {err}");

    let bounded = runtime_test_host(&rt, &operation_test_plugin("operation_bounded"), false);
    set_test_js_global(&bounded, "oversized", &GoValue::String("x".repeat(PLUGIN_OPERATION_MAX_FIELD_BYTES as usize + 1))).unwrap();
    let err = run_test_js(&bounded, "operations.begin({key:'large', kind:'test.run', input:oversized})").unwrap_err();
    assert!(err.contains("exceeds"), "oversized operation error = {err}");
}

/// Go TestPluginOperationsRespectCombinedDatabaseQuotas.
#[test]
fn operations_respect_combined_database_quotas() {
    for (name, record_plugin, plugin_limit_mb, global_limit_mb, want_error) in [
        ("plugin", "operation_quota", 1, 2, "plugin database quota exceeded"),
        ("global", "other_plugin", 1, 1, "global plugin database quota exceeded"),
    ] {
        let db = open_test_db();
        let large_record = veer_store::PluginRecord {
            plugin_id: record_plugin.to_string(),
            resource_id: "settings".to_string(),
            record_key: "large".to_string(),
            data_json: format!(r#"{{"padding":"{}"}}"#, "x".repeat(900 << 10)),
            enabled: true,
            ..Default::default()
        };
        veer_store::add_plugin_record(&*db, &large_record).unwrap();
        let cfg = Config {
            plugins_resource_limits: PluginResourceLimitConfig { plugin_database_mb: plugin_limit_mb, global_database_mb: global_limit_mb, ..Default::default() },
            ..Default::default()
        };
        let rt = runtime(&db, cfg);
        let _closer = Closer(rt.clone());
        let plugin = operation_test_plugin("operation_quota");
        let host = runtime_test_host(&rt, &plugin, false);
        set_test_js_global(&host, "largeInput", &GoValue::String("y".repeat(200 << 10))).unwrap();
        let err = run_test_js(&host, "operations.begin({key:'large', kind:'test.run', input:{value:largeInput}})").unwrap_err();
        assert!(err.contains(want_error), "{name}: operations.begin quota error = {err}, want {want_error}");
        assert_eq!(veer_store::count_plugin_operations(&*db, plugin.id()).unwrap(), 0, "{name}: operation count after rejected write");
    }
}

/// Go TestPluginOperationsCrossIsolatedHostBoundary.
#[test]
fn operations_cross_isolated_host_boundary() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "isolated_operations",
        r#"{
  "api_version":"v1",
  "id":"isolated_operations",
  "name":"Isolated Operations",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "control":{"main":"control.js","permissions":["operation"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "isolated_operations",
        r#"
exports.onReconcile = function () {
  var op = operations.begin({key:'resume', kind:'test.run', input:{secret:'hidden'}, state:{step:0}});
  if (!op.resumable) return;
  op = operations.claim(op.id, op.revision);
  op = operations.checkpoint(op.id, op.revision, {phase:'applied', state:{step:1}});
  operations.complete(op.id, op.revision, {ok:true});
};
"#,
    );
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("isolated_operations").expect("isolated operation plugin state");
    assert!(state.error.is_empty(), "isolated operation plugin state = {state:?}");
    let operations = state.operations.as_deref().expect("operations snapshot");
    assert!(
        operations.total == 1 && operations.by_status.get("completed") == Some(&1) && operations.bytes != 0,
        "isolated operation runtime snapshot = {operations:?}"
    );
    let item = veer_store::plugin_operation_by_key(&*db, "isolated_operations", "resume").unwrap().expect("isolated stored operation");
    assert!(item.status == "completed" && !item.input_json.contains("hidden"), "isolated stored operation = {item:?}");
}

/// Go `corruptPluginOperationCiphertextForTest`.
fn corrupt_plugin_operation_ciphertext_for_test(value: &str) -> String {
    let mut envelope: crate::plugin_secrets::PluginSecretEnvelopeObject = json::from_slice(value.as_bytes()).expect("decode operation envelope");
    let secret = envelope.secret.as_mut().expect("operation envelope");
    let mut ciphertext = veer_gocompat::base64::decode_string(&secret.ciphertext).unwrap();
    assert!(!ciphertext.is_empty());
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x01;
    secret.ciphertext = veer_gocompat::base64::encode_to_string(&ciphertext);
    String::from_utf8(json::marshal(&envelope).unwrap()).unwrap()
}

/// Go TestPluginOperationsRejectCorruptCiphertext.
#[test]
fn operations_reject_corrupt_ciphertext() {
    let db = open_test_db();
    let rt = runtime(&db, Config::default());
    let _closer = Closer(rt.clone());
    let plugin = operation_test_plugin("operation_corrupt");
    let host = runtime_test_host(&rt, &plugin, false);
    run_test_js(&host, "operations.begin({key:'corrupt', kind:'test.run', input:{secret:'private'}})").unwrap();
    let mut item = veer_store::plugin_operation_by_key(&*db, plugin.id(), "corrupt").unwrap().expect("stored operation");
    item.input_json = corrupt_plugin_operation_ciphertext_for_test(&item.input_json);
    veer_store::rewrite_plugin_operation_payloads(&*db, &item).unwrap();
    let err = run_test_js(&host, "operations.getByKey('corrupt')").unwrap_err();
    assert!(err.contains("authenticate plugin secret"), "corrupt operation read error = {err}");
}

/// The keyring lands next to the database with Go's format and is read
/// back by the next runtime: envelopes written by one decrypt in the next.
#[test]
fn keyring_persists_next_to_the_database() {
    let db = open_test_db();
    let first = crate::plugin_secrets::new_plugin_secret_store(Some(&db)).unwrap().expect("a store with a database");
    let keyring = std::fs::read_to_string(&first.key_path).expect("keyring file");
    assert!(first.key_path.ends_with(".veer-secrets.key"), "key path = {}", first.key_path);
    assert!(keyring.starts_with("{\n  \"version\": 1,\n  \"active_key\": \""), "keyring = {keyring}");
    let envelope = first.encrypt_json("p", PLUGIN_OPERATION_SECRET_RESOURCE_ID, "id", "input", br#"{"a":1}"#).unwrap();
    let second = crate::plugin_secrets::new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    assert_eq!(second.active_key_id(), first.active_key_id());
    let (plain, encrypted) = second.decrypt_json("p", PLUGIN_OPERATION_SECRET_RESOURCE_ID, "id", "input", &envelope).unwrap();
    assert!(encrypted && plain == br#"{"a":1}"#);
    let err = second.decrypt_json("p", PLUGIN_OPERATION_SECRET_RESOURCE_ID, "other", "input", &envelope).unwrap_err();
    assert_eq!(format!("{err:#}"), "authenticate plugin secret p/$operations/other: cipher: message authentication failed");
    let (plain, encrypted) = second.decrypt_json("p", "r", "k", "f", br#"{"plain":true}"#).unwrap();
    assert!(!encrypted && plain == br#"{"plain":true}"#);
    assert!(crate::plugin_secrets::new_plugin_secret_store(None).unwrap().is_none());
}

/// Go `normalizePluginOperationJSON`'s texts.
#[test]
fn operation_json_is_normalized_like_go() {
    assert_eq!(normalize_plugin_operation_json(b"", "x").unwrap(), b"null");
    assert_eq!(normalize_plugin_operation_json(br#" {"b":1.50,"a":"<"} "#, "x").unwrap(), br#"{"a":"\u003c","b":1.50}"#);
    assert_eq!(format!("{:#}", normalize_plugin_operation_json(b"{} {}", "x").unwrap_err()), "x contains trailing JSON values");
    assert_eq!(
        format!("{:#}", normalize_plugin_operation_json(b"{} 1", "x").unwrap_err()),
        "x contains invalid trailing JSON: json: cannot unmarshal number into Go value of type struct {}"
    );
    assert!(format!("{:#}", normalize_plugin_operation_json(b"{", "x").unwrap_err()).starts_with("x is invalid JSON: "));
    assert_eq!(PLUGIN_OPERATION_MAX_ENVELOPE_BYTES, 350_572);
}
