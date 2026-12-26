//! Port of the egress NAT handlers of internal/app/api.go: list (the
//! stored NATs, normalized against the current interfaces), add, update,
//! toggle and delete, and the effective NAT lookups (stored, managed
//! network and plugin NATs) the workers and stats routes use.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use veer_store::{is_no_rows, Db};

use super::support::{
    build_egress_nat_status, process_manager_config, query_id, redistribute, require_db, running_catalog_for_plans, write_deleted, write_enabled_state, write_internal_error, write_invalid_request_body,
    write_validation_issue_response, Pm,
};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_validation_message, prepare_egress_nat_create, prepare_egress_nat_toggle, prepare_egress_nat_update, single_validation_issue};
use crate::db::{
    db_add_egress_nat, db_delete_egress_nat, db_get_egress_nat, db_get_egress_nat_protocol_map_by_ids, db_get_egress_nats, db_get_egress_nats_by_ids,
    db_get_enabled_egress_nats, db_get_enabled_ipv6_assignments, db_get_enabled_managed_networks, db_set_egress_nat_enabled, db_update_egress_nat, SqlRuleStore,
};
use crate::egress_nat::{load_egress_nat_interface_snapshot, normalize_egress_nat_items_with_current_interfaces, normalize_egress_nat_items_with_snapshot, EgressNATInterfaceSnapshot};
use crate::gohttp::{Request, ResponseWriter};
use crate::managed_network_runtime::compile_managed_network_runtime;
use crate::model::{EgressNAT, EgressNATStatus};
use crate::plugin_egress_nat_plan::{load_plugin_egress_nat_plans, PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID};

/// Go `handleListEgressNATs`: only the stored NATs.
pub fn handle_list_egress_nats(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(db) = require_db(w, db) else { return };
    let items = match db_get_egress_nats(db) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let items = normalize_egress_nat_items_with_current_interfaces(items);
    let statuses: Vec<EgressNATStatus> = items.iter().map(|item| build_egress_nat_status(pm, item)).collect();
    write_json(w, 200, &statuses);
}

/// The stored NATs (normalized with `snapshot`) plus the managed networks'
/// automatic NATs and the plugins' NAT plans compiled against them.
fn load_effective_egress_nat_items(db: &dyn SqlRuleStore, pm: Pm<'_>, explicit: Vec<EgressNAT>, snapshot: &EgressNATInterfaceSnapshot) -> Result<Vec<EgressNAT>> {
    let mut items = normalize_egress_nat_items_with_snapshot(explicit, snapshot);
    let managed_networks = if crate::edition::MANAGED_NET { db_get_enabled_managed_networks(db)? } else { Vec::new() };
    if !managed_networks.is_empty() {
        let ipv6_assignments = db_get_enabled_ipv6_assignments(db)?;
        let compiled = compile_managed_network_runtime(&managed_networks, &ipv6_assignments, &items, &snapshot.infos);
        items.extend(compiled.egress_nats);
    }
    let cfg = process_manager_config(pm);
    let catalog = running_catalog_for_plans(pm, db, PLUGIN_EGRESS_NAT_PLANS_RESOURCE_ID)?;
    let (plugin_items, _) = load_plugin_egress_nat_plans(db, cfg.as_ref(), catalog.as_ref(), &items, snapshot)?;
    items.extend(plugin_items);
    Ok(items)
}

/// Go `loadEffectiveEgressNATMetaByIDs`: the stored NATs by ID, plus the
/// synthetic ones (negative IDs) from the effective list.
pub fn load_effective_egress_nat_meta_by_ids(db: &dyn SqlRuleStore, ids: &[i64], pm: Pm<'_>) -> Result<BTreeMap<i64, EgressNAT>> {
    let mut result = BTreeMap::new();
    if ids.is_empty() {
        return Ok(result);
    }
    let snapshot = load_egress_nat_interface_snapshot();
    let items = normalize_egress_nat_items_with_snapshot(db_get_egress_nats_by_ids(db, ids)?, &snapshot);
    for item in items {
        result.insert(item.id, item);
    }
    if !ids.iter().any(|&id| id < 0) {
        return Ok(result);
    }
    let requested: BTreeSet<i64> = ids.iter().copied().collect();
    for item in load_effective_egress_nat_items(db, pm, db_get_egress_nats(db)?, &snapshot)? {
        if requested.contains(&item.id) {
            result.insert(item.id, item);
        }
    }
    Ok(result)
}

/// Go `loadEffectiveEgressNATProtocolByIDs`.
pub fn load_effective_egress_nat_protocol_by_ids(db: &dyn SqlRuleStore, ids: &[i64], pm: Pm<'_>) -> Result<BTreeMap<i64, String>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut result = db_get_egress_nat_protocol_map_by_ids(db, ids)?;
    if !ids.iter().any(|&id| id < 0) {
        return Ok(result);
    }
    let snapshot = load_egress_nat_interface_snapshot();
    let requested: BTreeSet<i64> = ids.iter().copied().collect();
    for item in load_effective_egress_nat_items(db, pm, db_get_egress_nats(db)?, &snapshot)? {
        if requested.contains(&item.id) {
            result.insert(item.id, item.protocol);
        }
    }
    Ok(result)
}

/// Go `loadEffectiveEnabledEgressNATItems`: every enabled NAT the dataplane
/// would run.
pub fn load_effective_enabled_egress_nat_items(db: &dyn SqlRuleStore, pm: Pm<'_>) -> Result<Vec<EgressNAT>> {
    let items = db_get_enabled_egress_nats(db)?;
    let snapshot = load_egress_nat_interface_snapshot();
    load_effective_egress_nat_items(db, pm, items, &snapshot)
}

/// Go `handleAddEgressNAT`: created enabled.
pub fn handle_add_egress_nat(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = EgressNAT::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut item, issues) = match prepare_egress_nat_create(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        return write_validation_issue_response(w, 400, issues);
    }
    match db_add_egress_nat(&tx, &item) {
        Ok(id) => item.id = id,
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &item);
}

/// Go `handleUpdateEgressNAT`: keeps the stored enabled state; 404 for
/// `egress nat not found`.
pub fn handle_update_egress_nat(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = EgressNAT::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (item, issues) = match prepare_egress_nat_update(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "egress nat not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_update_egress_nat(&tx, &item) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &item);
}

/// Go `handleToggleEgressNAT`.
pub fn handle_toggle_egress_nat(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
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
    let (item, issues) = match prepare_egress_nat_toggle(&tx, id) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "egress nat not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_set_egress_nat_enabled(&tx, id, item.enabled) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_enabled_state(w, id, item.enabled);
}

/// Go `handleDeleteEgressNAT`.
pub fn handle_delete_egress_nat(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_egress_nat(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "egress nat not found")),
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_egress_nat(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_deleted(w);
}
