//! Port of internal/app/plugin_control_logs.go: the plugins' structured
//! logs (`log.*` host methods, the per-plugin ring of 500 entries with a
//! rate limit of 100 a second, field redaction) and the logs API handler
//! (`GET /api/plugins/<id>/logs`), which reads the persisted rows when the
//! daemon has a database (see `plugin_control_log_persistence`).
//!
//! The handler is framework-neutral: it takes the method, the query and
//! the path parts and returns the status, content type and body Go wrote
//! (3d-3 mounts it).

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use veer_gocompat::hostvalue::{FunctionCall, Value};
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue};
use veer_gocompat::log;
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::config::go_trim_space;
use crate::model::{Config, LoadedPlugin, PluginLogEntry, PluginLogState, PluginLogsResponse};
use crate::plugin_control_health::{bounded_plugin_control_health_error, plugin_control_circuit_key};
use crate::plugin_control_log_persistence::PLUGIN_LOG_PERSIST_TIMEOUT;
use crate::plugin_control_runtime::{PluginControlEvent, PluginControlHost, PluginControlManager};
use crate::procmgr::ProcessManager;

pub const PLUGIN_LOG_MAX_ENTRIES_PER_PLUGIN: usize = 500;
pub const PLUGIN_LOG_MAX_FIELDS_BYTES: usize = 8 << 10;
pub const PLUGIN_LOG_RATE_WINDOW: Duration = Duration::from_secs(1);
pub const PLUGIN_LOG_RATE_LIMIT: i64 = 100;
pub const PLUGIN_LOG_DEFAULT_LIST_LIMIT: i64 = 100;
pub const PLUGIN_LOG_MAX_LIST_LIMIT: i64 = 500;

/// Go `pluginLogBuffer`.
#[derive(Default)]
pub struct PluginLogBuffer {
    pub entries: Vec<PluginLogEntry>,
    pub dropped: u64,
    pub total_entries: u64,
    window_start: Option<Instant>,
    window_count: i64,
}

/// Go's log fields of the manager (`logMu`, `pluginLogs`,
/// `pluginLogSequence`).
#[derive(Default)]
pub struct PluginLogs {
    pub buffers: HashMap<String, PluginLogBuffer>,
    pub sequence: u64,
}

/// Go `writePluginLog`: the entry goes to the plugin's log buffer (and the
/// persisted log) and to the daemon's log.
pub fn write_plugin_log(host: &PluginControlHost, level: &str, call: &FunctionCall) {
    let (message, fields) = structured_plugin_log_message(call);
    let plugin = host.plugin();
    let event = host.state.lock().event_stack.last().cloned().unwrap_or_default();
    let entry = PluginLogEntry {
        plugin_id: plugin.id().to_string(),
        level: level.to_string(),
        message: message.clone(),
        fields: fields.clone().map(GoMap::from).unwrap_or_else(GoMap::nil),
        worker: host.worker_name.clone(),
        event,
        ..Default::default()
    };
    if let Some(rt) = host.runtime() {
        append_plugin_log(&rt, entry);
    }
    match fields.filter(|fields| !fields.is_empty()) {
        None => log::printf!("plugin {} {}: {}", plugin.id(), level, message),
        Some(fields) => {
            let raw = json::marshal(&GoValue::Object(fields)).unwrap_or_default();
            log::printf!("plugin {} {}: {} fields={}", plugin.id(), level, message, String::from_utf8_lossy(&raw));
        }
    }
}

/// Go `structuredPluginLogMessage`: the arguments joined by spaces, a last
/// object argument as the fields (redacted, at most 8 KiB as JSON).
pub fn structured_plugin_log_message(call: &FunctionCall) -> (String, Option<BTreeMap<String, GoValue>>) {
    let mut arguments: &[Value] = &call.arguments;
    let mut fields: Option<BTreeMap<String, GoValue>> = None;
    if arguments.len() > 1 {
        if let GoValue::Object(candidate) = arguments[arguments.len() - 1].export() {
            fields = sanitize_plugin_log_fields(Some(candidate), 0);
            arguments = &arguments[..arguments.len() - 1];
        }
    }
    let parts: Vec<String> = arguments.iter().filter(|arg| !arg.is_undefined()).map(|arg| arg.string()).collect();
    let mut message = bounded_plugin_control_health_error(&parts.join(" "));
    if message.is_empty() {
        message = "plugin log".to_string();
    }
    if let Some(map) = &fields {
        if !map.is_empty() {
            match json::marshal(&GoValue::Object(map.clone())) {
                Ok(raw) if raw.len() <= PLUGIN_LOG_MAX_FIELDS_BYTES => {}
                _ => fields = Some([("_truncated".to_string(), GoValue::Bool(true))].into_iter().collect()),
            }
        }
    }
    (message, fields)
}

/// Go `sanitizePluginLogFields`: sensitive keys redacted, nesting cut at
/// depth 8.
pub fn sanitize_plugin_log_fields(fields: Option<BTreeMap<String, GoValue>>, depth: i64) -> Option<BTreeMap<String, GoValue>> {
    let fields = fields?;
    if depth > 8 {
        return None;
    }
    Some(
        fields
            .into_iter()
            .map(|(key, value)| {
                if plugin_log_sensitive_field(&key) {
                    (key, GoValue::String("__redacted__".to_string()))
                } else {
                    (key, sanitize_plugin_log_value(value, depth + 1))
                }
            })
            .collect(),
    )
}

/// Go `sanitizePluginLogValue`.
fn sanitize_plugin_log_value(value: GoValue, depth: i64) -> GoValue {
    if depth > 8 {
        return GoValue::String("__truncated__".to_string());
    }
    match value {
        GoValue::Object(map) => sanitize_plugin_log_fields(Some(map), depth).map(GoValue::Object).unwrap_or(GoValue::Nil),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(|item| sanitize_plugin_log_value(item, depth + 1)).collect()),
        other => other,
    }
}

/// Go `pluginLogSensitiveField`.
pub fn plugin_log_sensitive_field(key: &str) -> bool {
    let key = go_trim_space(&veer_gocompat::strings::to_lower(key)).replace('-', "_");
    matches!(
        key.as_str(),
        "authorization" | "cookie" | "password" | "passwd" | "private_key" | "secret" | "token" | "api_key" | "web_token" | "access_token" | "refresh_token"
    ) || key.ends_with("_password")
        || key.ends_with("_secret")
        || key.ends_with("_token")
}

/// Go `appendPluginLog`: numbers the entry, applies the rate limit and the
/// ring bound, and queues it for persistence. False when it was dropped.
pub fn append_plugin_log(rt: &PluginControlManager, mut entry: PluginLogEntry) -> bool {
    if entry.plugin_id.is_empty() {
        return false;
    }
    let now = Instant::now();
    let wall = GoTime::now().utc();
    let mut logs = rt.ext.logs.lock();
    let buffer = logs.buffers.entry(entry.plugin_id.clone()).or_default();
    if buffer.window_start.is_none_or(|start| now.duration_since(start) >= PLUGIN_LOG_RATE_WINDOW) {
        buffer.window_start = Some(now);
        buffer.window_count = 0;
    }
    if buffer.window_count >= PLUGIN_LOG_RATE_LIMIT {
        buffer.dropped += 1;
        return false;
    }
    buffer.window_count += 1;
    logs.sequence += 1;
    entry.sequence = logs.sequence;
    entry.created_at = wall.format_rfc3339_nano();
    entry.level = normalize_plugin_log_level(&entry.level);
    entry.message = bounded_plugin_control_health_error(&entry.message);
    entry.fields = sanitize_go_map(&entry.fields);
    let buffer = logs.buffers.get_mut(&entry.plugin_id).expect("inserted above");
    buffer.total_entries += 1;
    if buffer.entries.len() >= PLUGIN_LOG_MAX_ENTRIES_PER_PLUGIN {
        buffer.entries.remove(0);
    }
    buffer.entries.push(entry.clone());
    if let Some(persistence) = &rt.ext.log_persistence {
        persistence.enqueue(entry);
    }
    true
}

/// `sanitizePluginLogFields` of a nil-aware map (nil stays nil).
fn sanitize_go_map(fields: &GoMap<String, GoValue>) -> GoMap<String, GoValue> {
    if fields.is_nil() {
        return GoMap::nil();
    }
    sanitize_plugin_log_fields(Some(fields.clone().into_map()), 0).map(GoMap::from).unwrap_or_else(GoMap::nil)
}

/// Go `pluginControlFailureLogEntry`: the error entry of a failed handler.
pub fn plugin_control_failure_log_entry(plugin: &LoadedPlugin, worker: &str, event: &PluginControlEvent, err: &anyhow::Error) -> PluginLogEntry {
    let mut fields = GoMap::new();
    fields.insert("kind".to_string(), GoValue::String(event.kind.clone()));
    PluginLogEntry {
        plugin_id: plugin.id().to_string(),
        level: "error".to_string(),
        message: format!("{err:#}"),
        event: plugin_control_circuit_key(event),
        worker: worker.to_string(),
        fields,
        ..Default::default()
    }
}

/// Go `normalizePluginLogLevel`.
pub fn normalize_plugin_log_level(level: &str) -> String {
    let level = go_trim_space(&veer_gocompat::strings::to_lower(level)).to_string();
    match level.as_str() {
        "debug" | "info" | "warn" | "error" => level,
        _ => "info".to_string(),
    }
}

/// Go `pluginLogEntries`: the newest `limit` entries (newest first) at
/// `level` (all levels when empty), and the buffer's counters.
pub fn plugin_log_entries(rt: &PluginControlManager, plugin_id: &str, level: &str, limit: i64) -> (Vec<PluginLogEntry>, PluginLogState) {
    let limit = if limit <= 0 || limit > PLUGIN_LOG_MAX_LIST_LIMIT { PLUGIN_LOG_DEFAULT_LIST_LIMIT } else { limit } as usize;
    let level = go_trim_space(&veer_gocompat::strings::to_lower(level)).to_string();
    let logs = rt.ext.logs.lock();
    let Some(buffer) = logs.buffers.get(plugin_id) else { return (Vec::new(), PluginLogState::default()) };
    let mut state = PluginLogState { entries: buffer.total_entries, dropped: buffer.dropped, ..Default::default() };
    if let Some(persistence) = &rt.ext.log_persistence {
        state.persistence_dropped = persistence.dropped_entries(plugin_id);
    }
    let out: Vec<PluginLogEntry> = buffer
        .entries
        .iter()
        .rev()
        .filter(|entry| level.is_empty() || entry.level == level)
        .take(limit)
        .map(|entry| PluginLogEntry { fields: clone_plugin_log_fields(&entry.fields), ..entry.clone() })
        .collect();
    (out, state)
}

/// Go `clonePluginLogFields`: a deep copy through JSON.
pub fn clone_plugin_log_fields(fields: &GoMap<String, GoValue>) -> GoMap<String, GoValue> {
    if fields.is_nil() {
        return GoMap::nil();
    }
    let invalid = || GoMap::from(BTreeMap::from([("_invalid".to_string(), GoValue::Bool(true))]));
    let Ok(raw) = json::marshal(fields) else { return invalid() };
    let mut out: GoMap<String, GoValue> = GoMap::nil();
    if json::unmarshal(&raw, &mut out).is_err() {
        return invalid();
    }
    out
}

/// Go `pluginLogState`.
pub fn plugin_log_state(rt: &PluginControlManager, plugin_id: &str) -> PluginLogState {
    let logs = rt.ext.logs.lock();
    let Some(buffer) = logs.buffers.get(plugin_id) else { return PluginLogState::default() };
    let mut state = PluginLogState { entries: buffer.total_entries, dropped: buffer.dropped, ..Default::default() };
    if let Some(persistence) = &rt.ext.log_persistence {
        state.persistence_dropped = persistence.dropped_entries(plugin_id);
    }
    state
}

/// Go `clearAllPluginLogs`.
pub fn clear_all_plugin_logs(rt: &PluginControlManager) {
    rt.ext.logs.lock().buffers.clear();
}

/// What Go's handler wrote: status, `Content-Type` and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLogsApiResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl PluginLogsApiResponse {
    /// Go `writeJSON` (json.Encoder: a trailing newline).
    fn json<T: json::Marshal + ?Sized>(status: u16, value: &T) -> PluginLogsApiResponse {
        let mut body = json::marshal(value).unwrap_or_default();
        body.push(b'\n');
        PluginLogsApiResponse { status, content_type: "application/json", body }
    }

    fn error(status: u16, message: &str) -> PluginLogsApiResponse {
        Self::json(status, &GoValue::Object(BTreeMap::from([("error".to_string(), GoValue::String(message.to_string()))])))
    }

    /// Go `http.Error`.
    fn text(status: u16, message: &str) -> PluginLogsApiResponse {
        PluginLogsApiResponse { status, content_type: "text/plain; charset=utf-8", body: format!("{message}\n").into_bytes() }
    }
}

/// Go `handlePluginLogsAPI`: `parts` is the path after `/api/plugins/`
/// (`[<id>, "logs"]`); `query` is Go's `r.URL.Query().Get`. Reads the
/// persisted log when there is a database (after flushing what is
/// queued), else the in-memory buffer.
pub fn handle_plugin_logs_api(
    method: &str,
    query: &dyn Fn(&str) -> String,
    cfg: Option<&Config>,
    db: Option<&Db>,
    pm: Option<&ProcessManager>,
    parts: &[&str],
) -> PluginLogsApiResponse {
    if parts.len() != 2 || !crate::plugin_manifest::pending::plugin_id_matches(parts[0]) {
        return PluginLogsApiResponse::text(404, "404 page not found");
    }
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(parts[0])).to_string();
    if !pending::external_plugin_exists(cfg, pm, &plugin_id) {
        return PluginLogsApiResponse::error(404, "plugin not found");
    }
    if method != "GET" {
        return PluginLogsApiResponse::text(405, "method not allowed");
    }
    let mut limit = PLUGIN_LOG_DEFAULT_LIST_LIMIT;
    let raw = go_trim_space(&query("limit")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::atoi(&raw) {
            Ok(value) if (1..=PLUGIN_LOG_MAX_LIST_LIMIT).contains(&value) => limit = value,
            _ => return PluginLogsApiResponse::error(400, &format!("limit must be between 1 and {PLUGIN_LOG_MAX_LIST_LIMIT}")),
        }
    }
    let level = go_trim_space(&veer_gocompat::strings::to_lower(&query("level"))).to_string();
    if !level.is_empty() && normalize_plugin_log_level(&level) != level {
        return PluginLogsApiResponse::error(400, "level must be debug, info, warn, or error");
    }
    let mut before_id = 0;
    let raw = go_trim_space(&query("before_id")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::parse_int(&raw, 10, 64) {
            Ok(value) if value >= 1 => before_id = value,
            _ => return PluginLogsApiResponse::error(400, "before_id must be a positive integer"),
        }
    }
    let mut logs: Vec<PluginLogEntry> = Vec::new();
    let mut state = PluginLogState::default();
    if let Some(rt) = pm.and_then(|pm| pm.plugin_control_runtime()).and_then(|runtime| runtime.as_plugin_control_manager()) {
        state = plugin_log_state(rt, &plugin_id);
        if db.is_none() {
            (logs, state) = plugin_log_entries(rt, &plugin_id, &level, limit);
        } else if let Some(persistence) = &rt.ext.log_persistence {
            persistence.flush_pending(PLUGIN_LOG_PERSIST_TIMEOUT);
        }
    }
    if let Some(db) = db {
        let persisted = match veer_store::get_plugin_logs(Some(db), &plugin_id, &level, limit, before_id) {
            Ok(persisted) => persisted,
            Err(err) => return PluginLogsApiResponse::error(500, &format!("{err:#}")),
        };
        logs = persisted.into_iter().map(plugin_log_entry_from_store).collect();
        match veer_store::count_plugin_logs(Some(db), &plugin_id) {
            Ok(count) => state.entries = count,
            Err(err) => return PluginLogsApiResponse::error(500, &format!("{err:#}")),
        }
    }
    PluginLogsApiResponse::json(200, &PluginLogsResponse { plugin_id, logs: GoSlice::from_vec(logs), state })
}

/// A persisted row as the logs API returns it (Go's loop in
/// `handlePluginLogsAPI`): the row id is the sequence, `{}` fields are none.
pub fn plugin_log_entry_from_store(item: veer_store::PluginLog) -> PluginLogEntry {
    let mut fields: GoMap<String, GoValue> = GoMap::nil();
    if !item.fields_json.is_empty() && item.fields_json != "{}" && json::unmarshal(item.fields_json.as_bytes(), &mut fields).is_err() {
        fields = GoMap::from(BTreeMap::from([("_invalid".to_string(), GoValue::Bool(true))]));
    }
    PluginLogEntry {
        sequence: item.id as u64,
        plugin_id: item.plugin_id,
        level: item.level,
        message: item.message,
        fields,
        event: item.event,
        worker: item.worker,
        created_at: item.created_at,
    }
}

/// Items of other groups' Go files the logs API uses.
pub mod pending {
    use crate::model::Config;
    use crate::procmgr::ProcessManager;

    /// Go `externalPluginExists` (api_plugin_data.go, RIIR-NEEDS(3d-3),
    /// faithful): whether the catalog has a non-builtin plugin `plugin_id`.
    pub fn external_plugin_exists(cfg: Option<&Config>, pm: Option<&ProcessManager>, plugin_id: &str) -> bool {
        let catalog = match pm {
            Some(pm) => pm.plugin_catalog_with_state(cfg).0,
            None => crate::plugin_runtime::load_plugin_catalog(cfg),
        };
        catalog.plugins.iter().any(|plugin| plugin.id() == plugin_id && !plugin.builtin)
    }
}

#[cfg(test)]
mod tests;
