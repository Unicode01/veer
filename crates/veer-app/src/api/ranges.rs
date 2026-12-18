//! Port of the port range handlers of internal/app/api.go: list (with the
//! kernel and worker runtime status), add, update, toggle and delete.

use std::collections::{BTreeMap, BTreeSet};

use veer_store::{is_no_rows, Db};

use super::support::{
    build_range_status, query_id, redistribute, require_db, trimmed, write_deleted, write_enabled_state, write_internal_error, write_invalid_request_body,
    write_validation_issue_response, Pm,
};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_validation_message, prepare_range_create, prepare_range_toggle, prepare_range_update, single_validation_issue};
use crate::config::go_trim_space;
use crate::db::{db_add_range, db_delete_range, db_get_range, db_get_ranges, db_set_range_enabled, db_update_range};
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{PortRange, PortRangeStatus};
use crate::runtime_support::transparent_routing_last_error;

/// The runtime status of the ranges: running (kernel or a running worker),
/// failed, and their errors (the range half of Go `handleListRanges`).
fn collect_range_runtime_status(pm: Pm<'_>) -> (BTreeSet<i64>, BTreeSet<i64>, BTreeMap<i64, String>) {
    let mut running = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut errors = BTreeMap::new();
    let Some(pm) = pm else { return (running, failed, errors) };
    let st = pm.state.lock();
    running.extend(st.kernel.kernel_ranges.keys().copied());
    for wi in st.workers.range_workers.values() {
        for pr in &wi.ranges {
            let range_failed = wi.failed_ranges.get(&pr.id).copied().unwrap_or(false);
            if range_failed || (!wi.running && wi.errored) {
                failed.insert(pr.id);
                let range_error = go_trim_space(wi.range_errors.get(&pr.id).map(String::as_str).unwrap_or(""));
                let last_error = go_trim_space(&wi.last_error);
                if !range_error.is_empty() {
                    errors.insert(pr.id, range_error.to_string());
                } else if !last_error.is_empty() {
                    errors.insert(pr.id, last_error.to_string());
                }
                continue;
            }
            if wi.running {
                running.insert(pr.id);
            }
        }
    }
    (running, failed, errors)
}

/// Go `handleListRanges`.
pub fn handle_list_ranges(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(db) = require_db(w, db) else { return };
    let ranges = match db_get_ranges(db) {
        Ok(ranges) => ranges,
        Err(err) => return write_internal_error(w, &err),
    };
    let (running, failed, range_errors) = collect_range_runtime_status(pm);
    let transparent_err = trimmed(&transparent_routing_last_error());
    let mut statuses: Vec<PortRangeStatus> = Vec::with_capacity(ranges.len());
    for pr in &ranges {
        let status = if failed.contains(&pr.id) {
            "error"
        } else if running.contains(&pr.id) {
            "running"
        } else {
            "stopped"
        };
        let mut item = build_range_status(pm, pr, status);
        if let Some(error) = range_errors.get(&pr.id) {
            item.runtime_error = error.clone();
        }
        if item.runtime_error.is_empty() && pr.enabled && pr.transparent {
            item.runtime_error = transparent_err.clone();
        }
        statuses.push(item);
    }
    write_json(w, 200, &statuses);
}

/// Go `handleAddRange`: created enabled.
pub fn handle_add_range(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut pr = PortRange::default();
    if decode_json_request_body(w, r, &mut pr, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut pr, issues) = match prepare_range_create(&tx, pr) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        return write_validation_issue_response(w, 400, issues);
    }
    match db_add_range(&tx, &pr) {
        Ok(id) => pr.id = id,
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &pr);
}

/// Go `handleUpdateRange`: keeps the stored enabled state; 404 for `range
/// not found`.
pub fn handle_update_range(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut pr = PortRange::default();
    if decode_json_request_body(w, r, &mut pr, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (pr, issues) = match prepare_range_update(&tx, pr) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "range not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_update_range(&tx, &pr) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &pr);
}

/// Go `handleToggleRange` (there is no `/api/ranges/enabled`).
pub fn handle_toggle_range(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("toggle", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (pr, issues) = match prepare_range_toggle(&tx, id) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "range not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_set_range_enabled(&tx, id, pr.enabled) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_enabled_state(w, id, pr.enabled);
}

/// Go `handleDeleteRange`.
pub fn handle_delete_range(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_range(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "range not found")),
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_range(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_deleted(w);
}
