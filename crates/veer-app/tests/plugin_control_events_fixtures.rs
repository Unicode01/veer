//! Group 3c-5 against the Go daemon: tests/fixtures/plugin_control_events/
//! cases.json holds event topics, subscriptions (through the host and the
//! catalog validation), topic matching, delivery authorization, payload
//! contracts, the durable retry schedule, stored durable deliveries (their
//! public state and the handler context), host calls of events.*,
//! ebpf.ringSubscribe/ringStats/mapTransaction, metrics.* sequences, the
//! blob and operation gates and log.*, operation JSON and its script view,
//! secret envelopes, structured log messages, the log buffer and its
//! persisted rows, the logs API over a database, and ring batch payloads;
//! results.jsonl is what Go made of each (see
//! tests/gocompat/plugin_control_events_fixture_test.go.txt). Every line
//! must match byte for byte; wall-clock times are masked on both sides.
//! Secret cases also decrypt the random envelope Go wrote.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Result};
use veer_app::model::{
    Config, LoadedPlugin, PluginControl, PluginDependency, PluginEventAccess, PluginEventSubscription, PluginLogEntry, PluginNetAccess, PluginObject,
    PluginResourceAccess, PluginRingSubscription,
};
use veer_app::plugin_control_ebpf_transaction::PluginEBPFMapTransactionRequest;
use veer_app::plugin_control_events::{
    normalize_plugin_event_topic, plugin_control_bus_event_from_store, plugin_custom_event_source, plugin_durable_event_retry_delay,
    plugin_event_delivery_allowed, plugin_event_delivery_public_state, plugin_event_net_access_allowed, plugin_event_rule_access_allowed,
    plugin_event_subscription_matches, plugin_event_topic_requires_net_admin, valid_plugin_event_topic, valid_plugin_system_event_subscription_topic,
    validate_plugin_event_payload, validate_plugin_event_subscriptions, PluginControlBusEvent, PLUGIN_EVENT_MATCH_EXACT, PLUGIN_EVENT_MATCH_PREFIX,
};
use veer_app::plugin_control_log_persistence::plugin_log_row;
use veer_app::plugin_control_logs::{append_plugin_log, handle_plugin_logs_api, plugin_log_entries, structured_plugin_log_message};
use veer_app::plugin_secrets::PluginSecretStore;
use veer_app::plugin_control_operations::{normalize_plugin_operation_json, plugin_operation_for_script};
use veer_app::plugin_control_ring::{plugin_ring_batch_payload_at, validate_plugin_ring_subscriptions};
use veer_app::plugin_control_runtime::pending::{PluginEBPFMapTransactionController, PluginEBPFRingReadResult, PluginEBPFRingRecord};
use veer_app::plugin_control_runtime::{
    new_plugin_control_manager, plugin_control_bus_event_context, plugin_control_raw_json, PluginControlControllers, PluginControlHost, PluginControlManager,
    PluginControlVM,
};
use veer_app::plugin_host_protocol::decode_plugin_host_json_value;
use veer_app::plugin_schema::normalize_plugin_schema;
use veer_gocompat::go_json_struct;
use veer_gocompat::hostvalue::{self as hv, FunctionCall};
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, RawJson};

const CASES: &[u8] = include_bytes!("fixtures/plugin_control_events/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_control_events/results.jsonl");

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct Case ["app.riirEvCase"] {
        name: String => "name",
        kind: String => "kind",
        input: RawJson => "input",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirEvResult"] {
        name: String => "name",
        result: RawJson => "result" [omitempty],
        error: String => "error" [omitempty],
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CasePlugin ["app.riirEvPlugin"] {
        id: String => "id",
        permissions: GoSlice<String> => "permissions",
        net_access: GoSlice<PluginNetAccess> => "net_access",
        event_access: GoSlice<PluginEventAccess> => "event_access",
        resource_access: GoSlice<PluginResourceAccess> => "resource_access",
        dependencies: GoSlice<String> => "dependencies",
        objects: GoSlice<String> => "objects",
        ring_subscriptions: GoSlice<PluginRingSubscription> => "ring_subscriptions",
        native: bool => "native",
    }
}

impl CasePlugin {
    /// Go `riirEvPlugin.loaded`.
    fn loaded(&self) -> LoadedPlugin {
        let mut control = PluginControl {
            permissions: self.permissions.clone(),
            net_access: self.net_access.clone(),
            event_access: self.event_access.clone(),
            resource_access: self.resource_access.clone(),
            ..Default::default()
        };
        if self.native {
            let library: GoValue = json::from_slice(br#"{"x86_64-linux-gnu":{"path":"lib/libprobe.so"}}"#).unwrap();
            let mut decoded = PluginControl::default();
            json::unmarshal(&json::marshal(&GoValue::Object([("library".to_string(), library)].into())).unwrap(), &mut decoded).unwrap();
            control.library = decoded.library;
        } else {
            control.main = "control.js".to_string();
        }
        let mut plugin = LoadedPlugin::default();
        plugin.plugin_manifest_id = if self.id.is_empty() { "probe".to_string() } else { self.id.clone() };
        plugin.plugin_manifest__name = "Probe".to_string();
        plugin.plugin_manifest__version = "1.0.0".to_string();
        plugin.plugin_manifest__control = Some(Box::new(control));
        for dependency in self.dependencies.iter() {
            plugin.plugin_manifest__dependencies.push(PluginDependency { id: dependency.clone(), ..Default::default() });
        }
        for object in self.objects.iter() {
            plugin.objects.push(PluginObject { id: object.clone(), ..Default::default() });
        }
        plugin.ring_subscriptions = self.ring_subscriptions.clone();
        plugin
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CaseEvent ["app.riirEvEvent"] {
        topic: String => "topic",
        source_plugin: String => "source_plugin",
        target_plugin: String => "target_plugin",
        resource_id: String => "resource_id",
        schema_version: i64 => "schema_version" as "int",
        payload: RawJson => "payload",
    }
}

impl CaseEvent {
    fn bus(&self) -> PluginControlBusEvent {
        PluginControlBusEvent {
            topic: self.topic.clone(),
            source_plugin: self.source_plugin.clone(),
            target_plugin: self.target_plugin.clone(),
            resource_id: self.resource_id.clone(),
            schema_version: self.schema_version,
            payload: self.payload.as_bytes().to_vec(),
            ..Default::default()
        }
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct CaseCall ["struct { Method string; Args string }"] {
        method: String => "method",
        args: String => "args",
    }
}

go_json_struct! {
    #[derive(Debug, Default, Clone)]
    struct HostInput ["app.riirEvHostInput"] {
        plugin: CasePlugin => "plugin",
        method: String => "method",
        args: String => "args",
        phase: String => "phase",
        worker: bool => "worker",
        runtime: bool => "runtime",
        transaction: String => "transaction",
        calls: GoSlice<CaseCall> => "calls",
    }
}

/// Go `riirEvTransactionController`.
#[derive(Default)]
struct TransactionController {
    request: Mutex<Option<PluginEBPFMapTransactionRequest>>,
    fail: bool,
}

impl PluginEBPFMapTransactionController for TransactionController {
    fn transaction_plugin_maps(&self, _plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
        *self.request.lock().unwrap() = Some(request.clone());
        if self.fail {
            return Err(anyhow!("injected transaction failure"));
        }
        Ok(())
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn obj(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// Go `riirEvTransactionJSON`.
fn transaction_json(request: Option<&PluginEBPFMapTransactionRequest>) -> GoValue {
    let Some(request) = request else { return GoValue::Nil };
    let mutation = |m: &veer_app::plugin_control_ebpf_transaction::PluginEBPFMapMutation| {
        obj(vec![
            ("op", GoValue::from(m.operation.as_str())),
            ("object", GoValue::from(m.object_id.as_str())),
            ("map", GoValue::from(m.map_name.as_str())),
            ("key", GoValue::String(hex(&m.key))),
            ("value", GoValue::String(hex(&m.value))),
        ])
    };
    let mut out = BTreeMap::new();
    out.insert("operations".to_string(), GoValue::Array(request.operations.iter().map(mutation).collect()));
    if let Some(commit) = &request.commit {
        out.insert("commit".to_string(), mutation(commit));
    }
    GoValue::Object(out)
}

/// Go `riirEvMask`.
fn mask(value: GoValue) -> GoValue {
    match value {
        GoValue::Object(map) => GoValue::Object(
            map.into_iter()
                .map(|(key, item)| {
                    let timed = matches!(
                        key.as_str(),
                        "created_at" | "updated_at" | "published_at" | "read_at" | "last_event_at" | "last_read_at" | "last_delivery_at"
                    );
                    match item {
                        GoValue::String(s) if timed && !s.is_empty() => (key, GoValue::String("<time>".to_string())),
                        item => (key, mask(item)),
                    }
                })
                .collect(),
        ),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(mask).collect()),
        other => other,
    }
}

/// Go `riirEvMaskedJSON`: through JSON, times masked.
fn masked_json<T: json::Marshal + ?Sized>(value: &T) -> Result<RawJson> {
    let data = json::marshal(value)?;
    let decoded: GoValue = json::from_slice(&data)?;
    Ok(RawJson::new(json::marshal(&mask(decoded))?))
}

fn test_config(plugins_dir: &str) -> Config {
    Config {
        plugins_enabled_setting: Some(Box::new(true)),
        plugins_min_sandbox_level: "none".to_string(),
        plugins_require_signed: Some(Box::new(false)),
        plugin_admin_token: "test-plugin-admin".to_string(),
        plugins_dir: plugins_dir.to_string(),
        ..Default::default()
    }
}

/// Go `&pluginControlManager{...}`: a runtime without a database.
fn bare_runtime() -> Arc<PluginControlManager> {
    new_plugin_control_manager(None, Some(Arc::new(test_config(""))), PluginControlControllers::default()).unwrap()
}

/// Go `riirEvHost`: a host without a runtime, or with `runtime` (built
/// through a throwaway VM, as the host has no other way to hold one).
fn host_for(input: &HostInput, runtime: Option<&Arc<PluginControlManager>>, controller: &Arc<TransactionController>) -> Arc<PluginControlHost> {
    let plugin = input.plugin.loaded();
    let host = match runtime {
        None => {
            let host = if input.worker { PluginControlHost::new_unbound_worker(plugin, "bg") } else { PluginControlHost::new_unbound(plugin) };
            host.install().unwrap();
            host
        }
        Some(rt) => {
            let mut keyed = plugin.clone();
            keyed.control_main_path = "unused".to_string();
            keyed.plugin_manifest__control.as_mut().unwrap().resolved_sha256 = "0".repeat(64);
            let (mode, worker) = if input.worker { ("worker", "bg") } else { ("control", "") };
            let vm = PluginControlVM::new(rt, plugin.id(), "k", mode, worker);
            let host = PluginControlHost::new_for_vm(&vm, rt, &keyed).unwrap();
            vm.stop_vm();
            host.set_plugin(plugin);
            host.set_db(None);
            host.set_cfg(None);
            host
        }
    };
    let mut st = host.state.lock();
    st.registration_phase = false;
    if !input.transaction.is_empty() {
        st.controllers.transaction = Some(controller.clone());
    }
    match input.phase.as_str() {
        "registration" => st.registration_phase = true,
        "migration" => st.migration_phase = true,
        "dataplane_migration" => st.ebpf_migration_phase = true,
        "upgrade" => st.upgrade_phase = true,
        _ => {}
    }
    drop(st);
    host
}

/// Go `riirEvCall`.
fn call(host: &PluginControlHost, method: &str, args: &str) -> GoValue {
    let mut out = BTreeMap::new();
    let decoded = decode_plugin_host_json_value(args.as_bytes()).and_then(|value| match value {
        GoValue::Array(items) => Ok(items),
        GoValue::Nil => Ok(Vec::new()),
        _ => Err(anyhow!("arguments must be a JSON array")),
    });
    match decoded {
        Err(err) => {
            out.insert("error".to_string(), GoValue::String(format!("{err:#}")));
        }
        Ok(arguments) => match host.call_plugin_host_method(method, arguments) {
            Err(err) => {
                out.insert("error".to_string(), GoValue::String(format!("{err:#}")));
            }
            Ok((_, true)) => {
                out.insert("undefined".to_string(), GoValue::Bool(true));
            }
            Ok((value, false)) => match masked_json(&value) {
                Ok(raw) => {
                    out.insert("value".to_string(), GoValue::Raw(raw));
                }
                Err(err) => {
                    out.insert("error".to_string(), GoValue::String(format!("marshal result: {err:#}")));
                }
            },
        },
    }
    GoValue::Object(out)
}

fn parse<T: json::Unmarshal + Default>(input: &RawJson) -> Result<T> {
    let mut out = T::default();
    json::unmarshal(input.as_bytes(), &mut out)?;
    Ok(out)
}

fn raw<T: json::Marshal + ?Sized>(value: &T) -> Result<RawJson> {
    Ok(RawJson::new(json::marshal(value)?))
}

/// Go's `url.Query().Get` over the raw query.
fn query_get(query: &str, name: &str) -> String {
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if unescape(key) == name {
            return unescape(value);
        }
    }
    String::new()
}

fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).unwrap()
}

fn run(case: &Case, expected: &str) -> Result<RawJson> {
    match case.kind.as_str() {
        "topic" => {
            let topic: String = parse(&case.input)?;
            let normalized = normalize_plugin_event_topic(&topic);
            let source = plugin_custom_event_source(&normalized);
            raw(&obj(vec![
                ("normalized", GoValue::String(normalized.clone())),
                ("valid", GoValue::Bool(valid_plugin_event_topic(&normalized))),
                ("source", GoValue::String(source.clone().unwrap_or_default())),
                ("source_ok", GoValue::Bool(source.is_some())),
                ("net_admin", GoValue::Bool(plugin_event_topic_requires_net_admin(&normalized))),
                ("system_exact", GoValue::Bool(valid_plugin_system_event_subscription_topic(&normalized, PLUGIN_EVENT_MATCH_EXACT))),
                ("system_prefix", GoValue::Bool(valid_plugin_system_event_subscription_topic(&normalized, PLUGIN_EVENT_MATCH_PREFIX))),
            ]))
        }
        "host" | "host_runtime" => {
            let input: HostInput = parse(&case.input)?;
            let runtime = (case.kind == "host_runtime").then(bare_runtime);
            let controller = Arc::new(TransactionController { fail: input.transaction == "fail", ..Default::default() });
            let host = host_for(&input, runtime.as_ref(), &controller);
            let mut calls: Vec<CaseCall> = input.calls.iter().cloned().collect();
            if !input.method.is_empty() {
                calls.push(CaseCall { method: input.method.clone(), args: input.args.clone() });
            }
            let results: Vec<GoValue> = calls.iter().map(|c| call(&host, &c.method, &c.args)).collect();
            let mut out = vec![
                ("calls", GoValue::Array(results)),
                ("surface", json::from_slice(&json::marshal(&host.surface())?)?),
                ("transaction", transaction_json(controller.request.lock().unwrap().as_ref())),
            ];
            if let Some(rt) = &runtime {
                let snapshot: GoSlice<veer_app::model::PluginMetricState> = GoSlice::from_vec(rt.plugin_metric_snapshot(host.plugin().id()));
                out.push(("metrics", json::from_slice(&json::marshal(&snapshot)?)?));
                let _ = rt.close_runtime();
            }
            masked_json(&obj(out))
        }
        "subscriptions" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Plugin riirEvPlugin; Subscriptions []json.RawMessage }"] {
                    plugin: CasePlugin => "plugin",
                    subscriptions: GoSlice<RawJson> => "subscriptions",
                }
            }
            let input: Input = parse(&case.input)?;
            let mut plugin = input.plugin.loaded();
            for raw_spec in input.subscriptions.iter() {
                let spec: PluginEventSubscription = parse(raw_spec)?;
                plugin.event_subscriptions.push(spec);
            }
            validate_plugin_event_subscriptions(&mut plugin)?;
            raw(&plugin.event_subscriptions)
        }
        "ring_subscriptions" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Plugin riirEvPlugin }"] {
                    plugin: CasePlugin => "plugin",
                }
            }
            let input: Input = parse(&case.input)?;
            let mut plugin = input.plugin.loaded();
            validate_plugin_ring_subscriptions(&mut plugin)?;
            raw(&plugin.ring_subscriptions)
        }
        "match" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Topic, Match, Event string }"] {
                    topic: String => "topic",
                    r#match: String => "match",
                    event: String => "event",
                }
            }
            let input: Input = parse(&case.input)?;
            let spec = PluginEventSubscription { topic: input.topic, r#match: input.r#match, ..Default::default() };
            raw(&GoValue::Bool(plugin_event_subscription_matches(&spec, &input.event)))
        }
        "delivery" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Plugin riirEvPlugin; Event riirEvEvent }"] {
                    plugin: CasePlugin => "plugin",
                    event: CaseEvent => "event",
                }
            }
            let input: Input = parse(&case.input)?;
            let plugin = input.plugin.loaded();
            let event = input.event.bus();
            raw(&obj(vec![
                ("allowed", GoValue::Bool(plugin_event_delivery_allowed(&plugin, &event))),
                ("net", GoValue::Bool(plugin_event_net_access_allowed(&plugin, &event.payload))),
                ("rule", GoValue::Bool(plugin_event_rule_access_allowed(&plugin, &event.payload))),
            ]))
        }
        "payload" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Subscription PluginEventSubscription; Event riirEvEvent }"] {
                    subscription: PluginEventSubscription => "subscription",
                    event: CaseEvent => "event",
                }
            }
            let mut input: Input = parse(&case.input)?;
            let spec = &mut input.subscription;
            normalize_plugin_schema(&mut spec.schema_version, &mut spec.schema, &mut spec.schema_digest)?;
            validate_plugin_event_payload(spec, &input.event.bus())?;
            Ok(RawJson::new(b"null".to_vec()))
        }
        "retry_delay" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Base, Attempt int }"] {
                    base: i64 => "base" as "int",
                    attempt: i64 => "attempt" as "int",
                }
            }
            let input: Input = parse(&case.input)?;
            raw(&GoValue::Int(plugin_durable_event_retry_delay(input.base, input.attempt).as_millis() as i64))
        }
        "delivery_state" => {
            let row: DeliveryRow = parse(&case.input)?;
            let item = row.store();
            raw(&obj(vec![
                ("public", plugin_event_delivery_public_state(&item)),
                ("context", plugin_control_bus_event_context(&plugin_control_bus_event_from_store(&item), plugin_control_raw_json)),
            ]))
        }
        "operation_json" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Raw, Label string }"] {
                    raw: String => "raw",
                    label: String => "label",
                }
            }
            let input: Input = parse(&case.input)?;
            let normalized = normalize_plugin_operation_json(input.raw.as_bytes(), &input.label)?;
            raw(&GoValue::String(String::from_utf8(normalized)?))
        }
        "operation_script" => {
            let row: OperationRow = parse(&case.input)?;
            raw(&plugin_operation_for_script(&row.store()))
        }
        "secret" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Key, Nonce, Plugin, Resource, Record, Path, Plaintext string }"] {
                    key: String => "key",
                    nonce: String => "nonce",
                    plugin: String => "plugin",
                    resource: String => "resource",
                    record: String => "record",
                    path: String => "path",
                    plaintext: String => "plaintext",
                }
            }
            let input: Input = parse(&case.input)?;
            let store = PluginSecretStore::with_key(unhex(&input.key));
            let nonce: [u8; 12] = unhex(&input.nonce).try_into().unwrap();
            let envelope = store.encrypt_json_with_nonce(&input.plugin, &input.resource, &input.record, &input.path, input.plaintext.as_bytes(), &nonce)?;
            let (plain, encrypted) = store.decrypt_json(&input.plugin, &input.resource, &input.record, &input.path, &envelope)?;
            // Go's own envelope (random nonce) must decrypt here.
            let expected: GoValue = json::from_slice(expected.as_bytes())?;
            let go_envelope = match expected.get("result").and_then(|result| result.get("go_envelope")) {
                Some(GoValue::String(text)) => text.clone(),
                _ => String::new(),
            };
            let (go_plain, _) = store.decrypt_json(&input.plugin, &input.resource, &input.record, &input.path, go_envelope.as_bytes())?;
            assert_eq!(go_plain, input.plaintext.as_bytes(), "{}: Go's envelope decrypts to its plaintext", case.name);
            raw(&obj(vec![
                ("envelope", GoValue::String(String::from_utf8(envelope)?)),
                ("go_envelope", GoValue::String(go_envelope)),
                ("decrypted", GoValue::String(String::from_utf8(plain)?)),
                ("encrypted", GoValue::Bool(encrypted)),
            ]))
        }
        "secret_decrypt" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Key, Plugin, Resource, Record, Path, Value string }"] {
                    key: String => "key",
                    plugin: String => "plugin",
                    resource: String => "resource",
                    record: String => "record",
                    path: String => "path",
                    value: String => "value",
                }
            }
            let input: Input = parse(&case.input)?;
            let store = PluginSecretStore::with_key(unhex(&input.key));
            let (plain, encrypted) = store.decrypt_json(&input.plugin, &input.resource, &input.record, &input.path, input.value.as_bytes())?;
            raw(&obj(vec![("plain", GoValue::String(String::from_utf8(plain)?)), ("encrypted", GoValue::Bool(encrypted))]))
        }
        "log_message" => {
            let decoded = decode_plugin_host_json_value(case.input.as_bytes())?;
            let items = match decoded {
                GoValue::Array(items) => items,
                _ => Vec::new(),
            };
            let call = FunctionCall { arguments: items.into_iter().map(hv::to_value).collect(), ..Default::default() };
            let (message, fields) = structured_plugin_log_message(&call);
            raw(&obj(vec![("message", GoValue::String(message)), ("fields", fields.map(GoValue::Object).unwrap_or(GoValue::Nil))]))
        }
        "log_append" => {
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Entries []PluginLogEntry; Level string; Limit int }"] {
                    entries: GoSlice<PluginLogEntry> => "entries",
                    level: String => "level",
                    limit: i64 => "limit" as "int",
                }
            }
            let input: Input = parse(&case.input)?;
            let rt = bare_runtime();
            let appended: Vec<GoValue> = input.entries.iter().map(|entry| GoValue::Bool(append_plugin_log(&rt, entry.clone()))).collect();
            let plugin_id = input.entries.first().map(|entry| entry.plugin_id.clone()).unwrap_or_default();
            let (logs, state) = plugin_log_entries(&rt, &plugin_id, &input.level, input.limit);
            let rows: Vec<GoValue> = logs.iter().map(|entry| GoValue::String(plugin_log_row(entry).fields_json)).collect();
            let logs: GoSlice<PluginLogEntry> = GoSlice::from_vec(logs);
            let out = obj(vec![
                ("appended", GoValue::Array(appended)),
                ("logs", json::from_slice(&json::marshal(&logs)?)?),
                ("state", json::from_slice(&json::marshal(&state)?)?),
                ("rows", GoValue::Array(rows)),
            ]);
            let _ = rt.close_runtime();
            masked_json(&out)
        }
        "logs_api" => {
            go_json_struct! {
                #[derive(Debug, Default, Clone)]
                struct Query ["struct { Method, Query, Path string }"] {
                    method: String => "method",
                    query: String => "query",
                    path: String => "path",
                }
            }
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Rows []riirEvLogRow; Queries []struct }"] {
                    rows: GoSlice<LogRow> => "rows",
                    queries: GoSlice<Query> => "queries",
                }
            }
            let input: Input = parse(&case.input)?;
            let base = std::env::temp_dir().join(format!(
                "veer-events-fixture-{}-{}",
                std::process::id(),
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
            ));
            let plugin_dir = base.join("plugins").join("api_logs");
            std::fs::create_dir_all(&plugin_dir)?;
            std::fs::write(
                plugin_dir.join("plugin.json"),
                r#"{"api_version":"v1","id":"api_logs","name":"API Logs","version":"1.0.0","kind":"control","control":{"main":"control.js"}}"#,
            )?;
            std::fs::write(plugin_dir.join("control.js"), "exports.onReconcile = function () {};\n")?;
            let cfg = test_config(&base.join("plugins").to_string_lossy());
            let db = if input.rows.is_nil() {
                None
            } else {
                let db = veer_app::db::init_db(&base.join("logs.db").to_string_lossy())?;
                let rows: Vec<veer_store::PluginLog> = input.rows.iter().map(LogRow::store).collect();
                veer_store::add_plugin_logs(Some(&db), &rows)?;
                Some(db)
            };
            let mut responses = Vec::new();
            for query in input.queries.iter() {
                let path = if query.path.is_empty() { "api_logs/logs".to_string() } else { query.path.clone() };
                let parts: Vec<&str> = path.split('/').collect();
                let get = |name: &str| query_get(&query.query, name);
                let response = handle_plugin_logs_api(&query.method, &get, Some(&cfg), db.as_ref(), None, &parts);
                responses.push(obj(vec![
                    ("status", GoValue::Int(response.status as i64)),
                    ("content_type", GoValue::from(response.content_type)),
                    ("body", GoValue::String(String::from_utf8(response.body)?)),
                ]));
            }
            if let Some(db) = db {
                let _ = db.close();
            }
            let _ = std::fs::remove_dir_all(&base);
            raw(&GoValue::Array(responses))
        }
        "ring_payload" => {
            go_json_struct! {
                #[derive(Debug, Default, Clone)]
                struct Record ["struct { Data string; Remaining int }"] {
                    data: String => "data",
                    remaining: i64 => "remaining" as "int",
                }
            }
            go_json_struct! {
                #[derive(Debug, Default)]
                struct Input ["struct { Spec PluginRingSubscription; ... }"] {
                    spec: PluginRingSubscription => "spec",
                    records: GoSlice<Record> => "records",
                    bytes: i64 => "bytes" as "int",
                    dropped_records: u64 => "dropped_records" as "int",
                    remaining: i64 => "remaining" as "int",
                    limit_reached: bool => "limit_reached",
                }
            }
            let input: Input = parse(&case.input)?;
            let result = PluginEBPFRingReadResult {
                records: input.records.iter().map(|record| PluginEBPFRingRecord { raw_sample: unhex(&record.data), remaining: record.remaining }).collect(),
                bytes: input.bytes,
                dropped_records: input.dropped_records,
                remaining: input.remaining,
                limit_reached: input.limit_reached,
                timed_out: false,
            };
            let payload = plugin_ring_batch_payload_at(&input.spec, &result, "x")?;
            let mut fields: BTreeMap<String, RawJson> = json::from_slice(&payload)?;
            fields.remove("read_at").ok_or_else(|| anyhow!("payload has no read_at"))?;
            raw(&GoValue::String(String::from_utf8(json::marshal(&GoMap::from(fields))?)?))
        }
        other => Err(anyhow!("unknown case kind {}", veer_gocompat::fmt::quote(other))),
    }
}

go_json_struct! {
    /// Go `riirEvDelivery`.
    #[derive(Debug, Default, Clone)]
    struct DeliveryRow ["app.riirEvDelivery"] {
        id: i64 => "id",
        delivery_id: String => "delivery_id",
        plugin_id: String => "plugin_id",
        subscription_id: String => "subscription_id",
        topic: String => "topic",
        sequence: u64 => "sequence",
        published_at: String => "published_at",
        source_plugin: String => "source_plugin",
        target_plugin: String => "target_plugin",
        resource_id: String => "resource_id",
        schema_version: i64 => "schema_version" as "int",
        payload_json: String => "payload_json",
        attempts: i64 => "attempts" as "int",
        max_attempts: i64 => "max_attempts" as "int",
        next_attempt_unix_ms: i64 => "next_attempt_unix_ms",
        status: String => "status",
        last_error: String => "last_error",
        created_at: String => "created_at",
        updated_at: String => "updated_at",
    }
}

impl DeliveryRow {
    fn store(&self) -> veer_store::PluginEventDelivery {
        veer_store::PluginEventDelivery {
            id: self.id,
            delivery_id: self.delivery_id.clone(),
            plugin_id: self.plugin_id.clone(),
            subscription_id: self.subscription_id.clone(),
            topic: self.topic.clone(),
            sequence: self.sequence,
            published_at: self.published_at.clone(),
            source_plugin: self.source_plugin.clone(),
            target_plugin: self.target_plugin.clone(),
            resource_id: self.resource_id.clone(),
            schema_version: self.schema_version,
            payload_json: self.payload_json.clone(),
            attempts: self.attempts,
            max_attempts: self.max_attempts,
            next_attempt_unix_ms: self.next_attempt_unix_ms,
            status: self.status.clone(),
            last_error: self.last_error.clone(),
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

go_json_struct! {
    /// Go `riirEvOperation`.
    #[derive(Debug, Default, Clone)]
    struct OperationRow ["app.riirEvOperation"] {
        id: i64 => "id",
        operation_id: String => "operation_id",
        plugin_id: String => "plugin_id",
        operation_key: String => "operation_key",
        kind: String => "kind",
        status: String => "status",
        phase: String => "phase",
        input_json: String => "input_json",
        state_json: String => "state_json",
        result_json: String => "result_json",
        error_json: String => "error_json",
        attempts: i64 => "attempts" as "int",
        revision: i64 => "revision",
        next_attempt_unix_ms: i64 => "next_attempt_unix_ms",
        created_at: String => "created_at",
        updated_at: String => "updated_at",
    }
}

impl OperationRow {
    fn store(&self) -> veer_store::PluginOperation {
        veer_store::PluginOperation {
            id: self.id,
            operation_id: self.operation_id.clone(),
            plugin_id: self.plugin_id.clone(),
            operation_key: self.operation_key.clone(),
            kind: self.kind.clone(),
            status: self.status.clone(),
            phase: self.phase.clone(),
            input_json: self.input_json.clone(),
            state_json: self.state_json.clone(),
            result_json: self.result_json.clone(),
            error_json: self.error_json.clone(),
            attempts: self.attempts,
            revision: self.revision,
            next_attempt_unix_ms: self.next_attempt_unix_ms,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
        }
    }
}

go_json_struct! {
    /// Go `riirEvLogRow`.
    #[derive(Debug, Default, Clone)]
    struct LogRow ["app.riirEvLogRow"] {
        plugin_id: String => "plugin_id",
        level: String => "level",
        message: String => "message",
        fields_json: String => "fields_json",
        event: String => "event",
        worker: String => "worker",
        created_at: String => "created_at",
    }
}

impl LogRow {
    fn store(&self) -> veer_store::PluginLog {
        veer_store::PluginLog {
            id: 0,
            plugin_id: self.plugin_id.clone(),
            level: self.level.clone(),
            message: self.message.clone(),
            fields_json: self.fields_json.clone(),
            event: self.event.clone(),
            worker: self.worker.clone(),
            created_at: self.created_at.clone(),
        }
    }
}

#[cfg_attr(not(feature = "plugin-host"), ignore = "loads plugins from a directory")]
#[test]
fn plugin_control_events_match_go() {
    let cases: Vec<Case> = json::from_slice(CASES).unwrap();
    let expected: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(cases.len(), expected.len(), "cases and results differ in length");
    let mut mismatches: Vec<String> = Vec::new();
    for (case, want) in cases.iter().zip(expected.iter()) {
        let mut result = CaseResult { name: case.name.clone(), ..Default::default() };
        match run(case, want) {
            Ok(value) => result.result = value,
            Err(err) => result.error = format!("{err:#}"),
        }
        let got = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
        if got != *want {
            let at = want.bytes().zip(got.bytes()).position(|(a, b)| a != b).unwrap_or(want.len().min(got.len()));
            mismatches.push(format!("{} (first difference at byte {at}):\n  go:   {}\n  rust: {}", case.name, window(want, at), window(&got, at)));
        }
    }
    assert!(mismatches.is_empty(), "{} of {} cases differ:\n{}", mismatches.len(), cases.len(), mismatches.join("\n"));
}

/// About 400 bytes of `text` around byte `at`.
fn window(text: &str, at: usize) -> String {
    let mut start = at.saturating_sub(150);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 400).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    format!("{}{}{}", if start > 0 { "..." } else { "" }, &text[start..end], if end < text.len() { "..." } else { "" })
}
