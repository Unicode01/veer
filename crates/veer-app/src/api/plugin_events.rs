//! Port of internal/app/api_plugin_events.go: the durable plugin event
//! dead letters (list, retry, discard), each mutation audited and noted in
//! the control runtime's counters.

use std::collections::BTreeMap;

use veer_gocompat::json::GoValue;
use veer_gocompat::strings::to_lower;
use veer_store::{is_no_rows, Db, RuleStore};

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::support::{write_error, write_internal_error, write_invalid_request_body, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::config::go_trim_space;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::PluginEventDeadLetterMutationRequest;
use crate::plugin_control_events::plugin_event_delivery_public_state;
use crate::plugin_control_runtime::PluginControlManager;
use crate::plugin_manifest::pending::{plugin_id_matches, reserved_builtin_plugin_id};
use crate::plugin_package_stage::validate_plugin_package_id;
use crate::procmgr::ProcessManager;

pub const PLUGIN_EVENT_DEAD_LETTER_API_PAGE_SIZE: i64 = 100;

fn lower_trim(value: &str) -> String {
    go_trim_space(&to_lower(value)).to_string()
}

fn store(db: Option<&Db>) -> Option<&dyn RuleStore> {
    db.map(|db| db as &dyn RuleStore)
}

/// Go `handlePluginEventDeadLettersAPI`: newest first; `plugin_id`,
/// `limit` (1..500, default 100), `before_id`; each item is the public
/// state plus its row `id` (a map: keys sorted).
pub fn handle_plugin_event_dead_letters_api(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let query = r.query();
    let plugin_id = lower_trim(&query.get("plugin_id"));
    if !plugin_id.is_empty() && (!plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id)) {
        return write_error(w, 400, "plugin_id is invalid");
    }
    let mut limit = PLUGIN_EVENT_DEAD_LETTER_API_PAGE_SIZE;
    let raw = go_trim_space(&query.get("limit")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::atoi(&raw) {
            Ok(value) if (1..=500).contains(&value) => limit = value,
            _ => return write_error(w, 400, "limit must be between 1 and 500"),
        }
    }
    let mut before_id = 0;
    let raw = go_trim_space(&query.get("before_id")).to_string();
    if !raw.is_empty() {
        match veer_gocompat::strconv::parse_int(&raw, 10, 64) {
            Ok(value) if value >= 1 => before_id = value,
            _ => return write_error(w, 400, "before_id is invalid"),
        }
    }
    let items = match veer_store::list_dead_plugin_event_deliveries(store(db), &plugin_id, before_id, limit) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let out: Vec<GoValue> = items
        .iter()
        .map(|item| {
            let mut value = plugin_event_delivery_public_state(item);
            if let Some(map) = value.as_object_mut() {
                map.insert("id".to_string(), GoValue::Int(item.id));
            }
            value
        })
        .collect();
    write_json(w, 200, &out);
}

/// Go `pluginEventControlRuntime`.
pub fn plugin_event_control_runtime(pm: Option<&ProcessManager>) -> Option<&PluginControlManager> {
    pm?.plugin_control_runtime()?.as_plugin_control_manager()
}

/// Go `decodePluginEventDeadLetterMutation`: the lower-cased IDs, or the
/// 400 already written.
fn decode_plugin_event_dead_letter_mutation(w: &mut ResponseWriter, r: &mut Request) -> Option<PluginEventDeadLetterMutationRequest> {
    let mut request = PluginEventDeadLetterMutationRequest::default();
    if decode_json_request_body(w, r, &mut request, API_JSON_BODY_MAX_BYTES).is_err() {
        write_invalid_request_body(w);
        return None;
    }
    request.plugin_id = lower_trim(&request.plugin_id);
    request.delivery_id = lower_trim(&request.delivery_id);
    if !plugin_id_matches(&request.plugin_id) || reserved_builtin_plugin_id(&request.plugin_id) || validate_plugin_package_id(&request.delivery_id).is_err() {
        write_error(w, 400, "plugin_id or delivery_id is invalid");
        return None;
    }
    Some(request)
}

/// Go `handlePluginEventDeadLetterRetryAPI`: 409 with the store's error.
pub fn handle_plugin_event_dead_letter_retry_api(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_plugin_event_dead_letter_mutation(w, r) else { return };
    let now_ms = veer_gocompat::time::GoTime::now().unix_milli();
    let item = match veer_store::retry_dead_plugin_event_delivery(store(db), &request.plugin_id, &request.delivery_id, now_ms) {
        Ok(item) => item,
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "event.dead_letter.retry",
                "api",
                "error",
                audit_details([("delivery_id", GoValue::from(request.delivery_id.as_str())), ("error", GoValue::from(message.as_str()))]),
            );
            return write_error(w, 409, &message);
        }
    };
    if let Some(runtime) = plugin_event_control_runtime(pm.map(|pm| &**pm)) {
        runtime.note_retried_dead_plugin_event(&item);
    }
    record_plugin_audit(db, &request.plugin_id, "event.dead_letter.retry", "api", "success", audit_details([("delivery_id", GoValue::from(request.delivery_id.as_str()))]));
    write_json(w, 200, &plugin_event_delivery_public_state(&item));
}

/// Go `handlePluginEventDeadLetterDiscardAPI`: 404 unknown, 409 not dead
/// or changed meanwhile.
pub fn handle_plugin_event_dead_letter_discard_api(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_plugin_event_dead_letter_mutation(w, r) else { return };
    let item = match veer_store::get_plugin_event_delivery(store(db), &request.plugin_id, &request.delivery_id) {
        Ok(item) => item,
        Err(err) if is_no_rows(&err) => return write_error(w, 404, "dead-letter delivery was not found"),
        Err(err) => return write_internal_error(w, &err),
    };
    if item.status != veer_store::PLUGIN_EVENT_DELIVERY_DEAD {
        return write_error(w, 409, "delivery is not dead-lettered");
    }
    let deleted = match veer_store::delete_dead_plugin_event_delivery(store(db), &request.plugin_id, &request.delivery_id) {
        Ok(deleted) => deleted,
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "event.dead_letter.discard",
                "api",
                "error",
                audit_details([("delivery_id", GoValue::from(request.delivery_id.as_str())), ("error", GoValue::from(message.as_str()))]),
            );
            return write_error(w, 500, &message);
        }
    };
    if !deleted {
        return write_error(w, 409, "delivery changed while discarding");
    }
    if let Some(runtime) = plugin_event_control_runtime(pm.map(|pm| &**pm)) {
        runtime.note_discarded_plugin_event(&item);
    }
    record_plugin_audit(db, &request.plugin_id, "event.dead_letter.discard", "api", "success", audit_details([("delivery_id", GoValue::from(request.delivery_id.as_str()))]));
    let body: BTreeMap<String, GoValue> = [
        ("discarded".to_string(), GoValue::Bool(true)),
        ("plugin_id".to_string(), GoValue::from(request.plugin_id.as_str())),
        ("delivery_id".to_string(), GoValue::from(request.delivery_id.as_str())),
    ]
    .into_iter()
    .collect();
    write_json(w, 200, &body);
}
