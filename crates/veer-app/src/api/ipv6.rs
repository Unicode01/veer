//! Port of internal/app/api_ipv6.go: `/api/host-network` and the IPv6
//! assignment routes (list resolved against the host's current prefixes
//! with the runtime counters merged in, create, update, delete), whose
//! writes queue a managed network runtime reload.

use veer_store::{is_no_rows, Db};

use super::managed_networks::queue_managed_network_runtime_reload;
use super::support::{query_id, require_db, write_deleted, write_internal_error, write_invalid_request_body, write_validation_issue_response, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_validation_message, single_validation_issue};
use crate::db::{
    db_add_ipv6_assignment, db_delete_ipv6_assignment, db_get_enabled_ipv6_assignments, db_get_ipv6_assignment, db_get_ipv6_assignments,
    db_update_ipv6_assignment, SqlRuleStore,
};
use crate::gohttp::{Request, ResponseWriter};
use crate::host_network::{build_host_network_interface_map, load_current_host_network_interfaces};
use crate::host_summary::current_host_summary;
use crate::interface_visibility::user_host_network_interfaces;
use crate::ipv6_assignment::{load_ipv6_assignment_host_network_interfaces, normalize_and_validate_ipv6_assignment, resolve_ipv6_assignment_for_current_host};
use crate::model::{HostNetworkResponse, IPv6Assignment, RuleValidationIssue};
use crate::procmgr::ProcessManager;

/// Go `handleHostNetwork`: the host's interfaces (without the links
/// plugins mark internal unless `include_internal=true`) and the host
/// summary.
pub fn handle_host_network(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let items = match load_current_host_network_interfaces() {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let items = match db {
        Some(db) if r.query().get("include_internal") != "true" => {
            let admin = crate::plugin_control_net::new_plugin_control_net_admin();
            user_host_network_interfaces(db, &items, &|name| admin.link_get(name))
        }
        _ => items,
    };
    write_json(w, 200, &HostNetworkResponse { interfaces: items.into(), host: current_host_summary() });
}

/// Go `handleListIPv6Assignments`.
pub fn handle_list_ipv6_assignments(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(db) = require_db(w, db) else { return };
    let mut items = match db_get_ipv6_assignments(db) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Ok(host_ifaces) = load_ipv6_assignment_host_network_interfaces() {
        let iface_by_name = build_host_network_interface_map(&host_ifaces);
        for item in items.iter_mut() {
            if let Ok((resolved, _)) = resolve_ipv6_assignment_for_current_host(item.clone(), &iface_by_name) {
                *item = resolved;
            }
        }
    }
    // Go sort.Slice by the unique ID: any stable order is the same.
    items.sort_by_key(|item| item.id);
    if let Some(pm) = pm {
        let stats = pm.snapshot_ipv6_assignment_runtime_stats();
        for item in items.iter_mut() {
            if let Some(stat) = stats.get(&item.id) {
                item.ra_advertisement_count = stat.ra_advertisement_count;
                item.dhc_pv6_reply_count = stat.dhcpv6_reply_count;
                item.runtime_status = stat.runtime_status.clone();
                item.runtime_detail = stat.runtime_detail.clone();
            }
        }
    }
    write_json(w, 200, &items);
}

/// Go `queueIPv6AssignmentRedistribute`.
pub fn queue_ipv6_assignment_redistribute(pm: Option<&ProcessManager>) {
    if let Some(pm) = pm {
        queue_managed_network_runtime_reload(Some(pm));
    }
}

/// Go `prepareIPv6AssignmentCreate` (blocks: store, netlink).
pub fn prepare_ipv6_assignment_create(db: &dyn SqlRuleStore, item: IPv6Assignment) -> anyhow::Result<(IPv6Assignment, Vec<RuleValidationIssue>)> {
    let host_ifaces = load_ipv6_assignment_host_network_interfaces()?;
    let existing = db_get_enabled_ipv6_assignments(db)?;
    Ok(normalize_and_validate_ipv6_assignment(item, "create", false, &build_host_network_interface_map(&host_ifaces), &host_ifaces, &existing))
}

/// Go `prepareIPv6AssignmentUpdate` (blocks: store, netlink): the item
/// rebased onto the host's current parent prefix before validation.
pub fn prepare_ipv6_assignment_update(db: &dyn SqlRuleStore, mut item: IPv6Assignment) -> anyhow::Result<(IPv6Assignment, Vec<RuleValidationIssue>)> {
    if item.id <= 0 {
        return Ok((IPv6Assignment::default(), single_validation_issue("update", item.id, "id", "is required")));
    }
    match db_get_ipv6_assignment(db, item.id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => {
            return Ok((IPv6Assignment::default(), single_validation_issue("update", item.id, "id", "ipv6 assignment not found")));
        }
        Err(err) => return Err(err),
    }
    let host_ifaces = load_ipv6_assignment_host_network_interfaces()?;
    let iface_by_name = build_host_network_interface_map(&host_ifaces);
    if let Ok((current, _)) = resolve_ipv6_assignment_for_current_host(item.clone(), &iface_by_name) {
        item = current;
    }
    let existing = db_get_enabled_ipv6_assignments(db)?;
    Ok(normalize_and_validate_ipv6_assignment(item, "update", true, &iface_by_name, &host_ifaces, &existing))
}

/// Go `handleAddIPv6Assignment`. The stored `enabled` is the body's (Go
/// does not force it on create; the WebUI sends it).
pub fn handle_add_ipv6_assignment(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = IPv6Assignment::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut item, issues) = match prepare_ipv6_assignment_create(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        return write_validation_issue_response(w, 400, issues);
    }
    match db_add_ipv6_assignment(&tx, &item) {
        Ok(id) => item.id = id,
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    queue_ipv6_assignment_redistribute(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `handleUpdateIPv6Assignment`: 404 for `ipv6 assignment not found`.
pub fn handle_update_ipv6_assignment(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = IPv6Assignment::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (item, issues) = match prepare_ipv6_assignment_update(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "ipv6 assignment not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_update_ipv6_assignment(&tx, &item) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    queue_ipv6_assignment_redistribute(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `handleDeleteIPv6Assignment`.
pub fn handle_delete_ipv6_assignment(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_ipv6_assignment(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => {
            return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "ipv6 assignment not found"));
        }
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_ipv6_assignment(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    queue_ipv6_assignment_redistribute(pm.map(|pm| &**pm));
    write_deleted(w);
}
