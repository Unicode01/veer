//! Port of internal/app/api_plugin_audit.go: `recordPluginAudit` (the audit
//! rows every plugin operation writes, details sanitized and bounded) and
//! `/api/plugin-audit`.

use std::collections::BTreeMap;

use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};
use veer_gocompat::log;
use veer_gocompat::strings::to_lower;
use veer_store::Db;

use super::support::{write_error, write_internal_error};
use super::write_json;
use crate::config::go_trim_space;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::PluginAuditLogResponse;
use crate::plugin_control_runtime::quote_to_ascii;
use crate::plugin_manifest::pending::plugin_id_matches;

pub const PLUGIN_AUDIT_DEFAULT_LIMIT: i64 = 100;
pub const PLUGIN_AUDIT_MAX_LIMIT: i64 = 500;
pub const PLUGIN_AUDIT_MAX_DETAILS_SIZE: usize = 16 << 10;

fn lower_trim(value: &str) -> String {
    go_trim_space(&to_lower(value)).to_string()
}

/// Go `recordPluginAudit`: an audit row with sanitized details (16 KiB at
/// most, else `{"_truncated":true}`); a failed write is logged.
pub fn record_plugin_audit(db: Option<&Db>, plugin_id: &str, operation: &str, actor: &str, outcome: &str, details: BTreeMap<String, GoValue>) {
    let Some(db) = db else { return };
    let plugin_id = lower_trim(plugin_id);
    let operation = lower_trim(operation);
    let mut actor = lower_trim(actor);
    let outcome = lower_trim(outcome);
    if actor.is_empty() {
        actor = "system".to_string();
    }
    let sanitized = match crate::plugin_control_logs::sanitize_plugin_log_fields(Some(details), 0) {
        Some(fields) => GoValue::Object(fields),
        None => GoValue::Nil,
    };
    let raw = match json::marshal(&sanitized) {
        Ok(raw) if raw.len() <= PLUGIN_AUDIT_MAX_DETAILS_SIZE => String::from_utf8_lossy(&raw).into_owned(),
        _ => r#"{"_truncated":true}"#.to_string(),
    };
    if let Err(err) = veer_store::add_plugin_audit_log(
        Some(db as &dyn veer_store::RuleStore),
        veer_store::PluginAuditLog { plugin_id: plugin_id.clone(), operation: operation.clone(), actor, outcome: outcome.clone(), details_json: raw, ..Default::default() },
    ) {
        log::printf!(
            "plugin audit write failed: plugin={} operation={} outcome={} error={}",
            quote_to_ascii(&plugin_id),
            quote_to_ascii(&operation),
            quote_to_ascii(&outcome),
            quote_to_ascii(&format!("{err:#}"))
        );
    }
}

/// `map[string]any{...}` for audit details.
pub fn audit_details<const N: usize>(pairs: [(&str, GoValue); N]) -> BTreeMap<String, GoValue> {
    pairs.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
}

/// Go `handlePluginAuditAPI`: newest first, `plugin_id`, `limit` (1..500,
/// default 100) and `before_id` filters; a row whose details are not JSON
/// shows `{"_invalid":true}`.
pub fn handle_plugin_audit_api(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(db) = db else { return write_error(w, 503, "plugin audit store is unavailable") };
    let query = r.query();
    let plugin_id = lower_trim(&query.get("plugin_id"));
    if !plugin_id.is_empty() && !plugin_id_matches(&plugin_id) {
        return write_error(w, 400, "invalid plugin_id");
    }
    let mut limit = PLUGIN_AUDIT_DEFAULT_LIMIT;
    let raw = go_trim_space(&query.get("limit")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::atoi(&raw) {
            Ok(value) if (1..=PLUGIN_AUDIT_MAX_LIMIT).contains(&value) => limit = value,
            _ => return write_error(w, 400, "invalid limit"),
        }
    }
    let mut before_id = 0;
    let raw = go_trim_space(&query.get("before_id")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::parse_int(&raw, 10, 64) {
            Ok(value) if value > 0 => before_id = value,
            _ => return write_error(w, 400, "invalid before_id"),
        }
    }
    let items = match veer_store::get_plugin_audit_logs(db, &plugin_id, limit, before_id) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let logs: Vec<PluginAuditLogResponse> = items
        .into_iter()
        .map(|item| {
            let details = if json::valid(item.details_json.as_bytes()) { item.details_json.into_bytes() } else { br#"{"_invalid":true}"#.to_vec() };
            PluginAuditLogResponse {
                id: item.id,
                plugin_id: item.plugin_id,
                operation: item.operation,
                actor: item.actor,
                outcome: item.outcome,
                details: RawJson::new(details),
                created_at: item.created_at,
            }
        })
        .collect();
    write_json(w, 200, &PluginAuditListResponse { limit, logs: logs.into() });
}

veer_gocompat::go_json_struct! {
    /// Go's `map[string]any{"logs": out, "limit": limit}` (map keys sorted).
    #[derive(Debug, Clone, Default)]
    pub struct PluginAuditListResponse ["map[string]any"] {
        pub limit: i64 => "limit" as "int",
        pub logs: GoSlice<PluginAuditLogResponse> => "logs",
    }
}
