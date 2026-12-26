//! Port of internal/app/api_managed_network_reservations.go: the DHCPv4
//! reservations of managed networks (validation against the network's IPv4
//! scope and the other reservations, the list with the network's name and
//! bridge, the candidates, create/update/delete and the issues the unique
//! indexes become).

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::{anyhow, Result};
use veer_store::{is_no_rows, query_row, Db};

use super::managed_networks::maybe_redistribute_managed_network_workers;
use super::support::{query_id, require_db, write_internal_error, write_invalid_request_body, write_validation_issue_response, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_validation_message, single_validation_issue, text_length_refusal, MAX_REMARK_CHARS};
use crate::config::go_trim_space;
use crate::db::{
    db_add_managed_network_reservation, db_delete_managed_network_reservation, db_get_managed_network, db_get_managed_network_reservation,
    db_get_managed_network_reservations, db_get_managed_network_reservations_by_managed_network_id, db_get_managed_networks_by_ids,
    db_update_managed_network_reservation, sqlite_unique_constraint_index_name, SqlRuleStore, DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4,
    DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC,
};
use crate::gohttp::{Request, ResponseWriter};
use crate::ip_family::parse_ip_literal;
use crate::managed_network_runtime::{
    is_managed_network_ipv4_reserved_host, normalize_managed_network_ipv4_cidr, normalize_managed_network_ipv4_gateway, normalize_managed_network_ipv4_literal,
};
use crate::managed_network_support::load_managed_network_reservation_candidates;
use crate::model::{ManagedNetwork, ManagedNetworkReservation, ManagedNetworkReservationStatus, RuleValidationIssue};
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_sys::goip::IpNet;

/// Go `managedNetworkReservationValidationScope`.
#[derive(Debug, Clone)]
pub struct ManagedNetworkReservationValidationScope {
    pub network: ManagedNetwork,
    pub server_ip: String,
    pub subnet: IpNet,
}

/// Go `normalizeManagedNetworkReservation`.
pub fn normalize_managed_network_reservation(mut item: ManagedNetworkReservation) -> ManagedNetworkReservation {
    item.mac_address = go_trim_space(&item.mac_address).to_string();
    item.i_pv4_address = go_trim_space(&item.i_pv4_address).to_string();
    item.remark = go_trim_space(&item.remark).to_string();
    item
}

/// Go `normalizeManagedNetworkReservationMACAddress`: an Ethernet MAC,
/// lower-case and colon-separated.
pub fn normalize_managed_network_reservation_mac_address(value: &str) -> Result<String> {
    match veer_sys::goip::parse_mac(go_trim_space(value)) {
        Some(hw) if hw.len() == 6 => Ok(to_lower(&veer_sys::goip::hardware_addr_string(&hw))),
        _ => Err(anyhow!("must be a valid Ethernet MAC address")),
    }
}

/// Go `resolveManagedNetworkReservationValidationScope`: the network must
/// exist and have a valid IPv4 configuration.
pub fn resolve_managed_network_reservation_validation_scope(
    db: &dyn SqlRuleStore,
    managed_network_id: i64,
) -> Result<(Option<ManagedNetworkReservationValidationScope>, Vec<RuleValidationIssue>)> {
    let issue = |message: &str| Ok((None, single_validation_issue("request", 0, "managed_network_id", message)));
    if managed_network_id <= 0 {
        return issue("is required");
    }
    let network = match db_get_managed_network(db, managed_network_id) {
        Ok(network) => network,
        Err(err) if is_no_rows(&err) => return issue("managed network not found"),
        Err(err) => return Err(err),
    };
    if !network.i_pv4_enabled {
        return issue("managed network ipv4 is disabled");
    }
    let Ok((_, server_ip, subnet)) = normalize_managed_network_ipv4_cidr(&network.i_pv4_cidr) else {
        return issue("managed network ipv4 configuration is invalid");
    };
    if normalize_managed_network_ipv4_gateway(&network.i_pv4_gateway, &server_ip).is_err() {
        return issue("managed network ipv4 configuration is invalid");
    }
    Ok((Some(ManagedNetworkReservationValidationScope { network, server_ip, subnet }), Vec::new()))
}

/// Go `validateManagedNetworkReservationFields`: the normalized
/// reservation, or the first issue.
pub fn validate_managed_network_reservation_fields(
    db: &dyn SqlRuleStore,
    item: ManagedNetworkReservation,
    scope_name: &str,
) -> Result<(ManagedNetworkReservation, Vec<RuleValidationIssue>)> {
    let mut item = normalize_managed_network_reservation(item);
    let (scope, mut issues) = resolve_managed_network_reservation_validation_scope(db, item.managed_network_id)?;
    if !issues.is_empty() {
        for issue in issues.iter_mut() {
            issue.scope = scope_name.to_string();
        }
        return Ok((ManagedNetworkReservation::default(), issues));
    }
    let scope = scope.expect("a scope without issues");
    let fail = |field: &str, message: &str| Ok((ManagedNetworkReservation::default(), single_validation_issue(scope_name, item.id, field, message)));
    if let Some(message) = text_length_refusal(&item.remark, MAX_REMARK_CHARS) {
        return fail("remark", &message);
    }
    let mac_address = match normalize_managed_network_reservation_mac_address(&item.mac_address) {
        Ok(mac) => mac,
        Err(err) => return fail("mac_address", &format!("{err:#}")),
    };
    let ipv4_address = match normalize_managed_network_ipv4_literal(&item.i_pv4_address) {
        Ok(ip) => ip,
        Err(err) => return fail("ipv4_address", &format!("{err:#}")),
    };
    let ip: Option<IpAddr> = parse_ip_literal(&ipv4_address);
    if !ip.as_ref().is_some_and(|ip| scope.subnet.contains(ip)) {
        return fail("ipv4_address", "must stay inside managed network ipv4_cidr");
    }
    if ipv4_address == scope.server_ip {
        return fail("ipv4_address", "must not use the managed network gateway address");
    }
    if is_managed_network_ipv4_reserved_host(ip.as_ref(), &scope.subnet) {
        return fail("ipv4_address", "must use a usable host address");
    }
    item.mac_address = mac_address;
    item.i_pv4_address = ipv4_address;
    for current in db_get_managed_network_reservations_by_managed_network_id(db, item.managed_network_id)? {
        if current.id == item.id {
            continue;
        }
        if equal_fold(&current.mac_address, &item.mac_address) {
            return fail("mac_address", &format!("conflicts with reservation #{}", current.id));
        }
        if current.i_pv4_address == item.i_pv4_address {
            return fail("ipv4_address", &format!("conflicts with reservation #{}", current.id));
        }
    }
    Ok((item, Vec::new()))
}

/// Go `prepareManagedNetworkReservationCreate`.
pub fn prepare_managed_network_reservation_create(db: &dyn SqlRuleStore, item: ManagedNetworkReservation) -> Result<(ManagedNetworkReservation, Vec<RuleValidationIssue>)> {
    let item = normalize_managed_network_reservation(item);
    if item.id != 0 {
        return Ok((ManagedNetworkReservation::default(), single_validation_issue("create", 0, "id", "must be omitted when creating a managed network reservation")));
    }
    validate_managed_network_reservation_fields(db, item, "create")
}

/// Go `prepareManagedNetworkReservationUpdate`.
pub fn prepare_managed_network_reservation_update(db: &dyn SqlRuleStore, item: ManagedNetworkReservation) -> Result<(ManagedNetworkReservation, Vec<RuleValidationIssue>)> {
    let item = normalize_managed_network_reservation(item);
    if item.id <= 0 {
        return Ok((ManagedNetworkReservation::default(), single_validation_issue("update", item.id, "id", "is required")));
    }
    match db_get_managed_network_reservation(db, item.id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => {
            return Ok((ManagedNetworkReservation::default(), single_validation_issue("update", item.id, "id", "managed network reservation not found")));
        }
        Err(err) => return Err(err),
    }
    validate_managed_network_reservation_fields(db, item, "update")
}

/// Go `ManagedNetworkReservationStatus{ManagedNetworkReservation: item}`.
pub fn managed_network_reservation_status_of(item: &ManagedNetworkReservation) -> ManagedNetworkReservationStatus {
    ManagedNetworkReservationStatus {
        managed_network_reservation_id: item.id,
        managed_network_reservation__managed_network_id: item.managed_network_id,
        managed_network_reservation_mac_address: item.mac_address.clone(),
        managed_network_reservation_i_pv4_address: item.i_pv4_address.clone(),
        managed_network_reservation__remark: item.remark.clone(),
        ..Default::default()
    }
}

/// Go `buildManagedNetworkReservationStatuses`: each reservation with its
/// network's name and bridge.
pub fn build_managed_network_reservation_statuses(db: &dyn SqlRuleStore, items: &[ManagedNetworkReservation]) -> Result<Vec<ManagedNetworkReservationStatus>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let network_ids: Vec<i64> = items.iter().map(|item| item.managed_network_id).collect();
    let networks: BTreeMap<i64, ManagedNetwork> = db_get_managed_networks_by_ids(db, &network_ids)?.into_iter().map(|network| (network.id, network)).collect();
    Ok(items
        .iter()
        .map(|item| {
            let mut status = managed_network_reservation_status_of(item);
            if let Some(network) = networks.get(&item.managed_network_id) {
                status.managed_network_name = network.name.clone();
                status.managed_network_bridge = network.bridge.clone();
            }
            status
        })
        .collect())
}

/// Go `handleListManagedNetworkReservations`.
pub fn handle_list_managed_network_reservations(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>) {
    let Some(db) = require_db(w, db) else { return };
    let items = match db_get_managed_network_reservations(db) {
        Ok(items) => items,
        Err(err) => return write_internal_error(w, &err),
    };
    let mut statuses = match build_managed_network_reservation_statuses(db, &items) {
        Ok(statuses) => statuses,
        Err(err) => return write_internal_error(w, &err),
    };
    statuses.sort_by_key(|status| status.managed_network_reservation_id);
    write_json(w, 200, &statuses);
}

/// Go `handleListManagedNetworkReservationCandidates` (blocks: store,
/// netlink, /etc/pve). Never null: Go returns `[]` without enabled
/// networks and builds the list with `make`.
pub fn handle_list_managed_network_reservation_candidates(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>) {
    let Some(db) = require_db(w, db) else { return };
    match load_managed_network_reservation_candidates(db) {
        Ok(items) => write_json(w, 200, &items),
        Err(err) => write_internal_error(w, &err),
    }
}

/// Go `handleAddManagedNetworkReservation`.
pub fn handle_add_managed_network_reservation(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = ManagedNetworkReservation::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut item, issues) = match prepare_managed_network_reservation_create(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "managed network not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    match db_add_managed_network_reservation(&tx, &item) {
        Ok(id) => item.id = id,
        Err(err) => {
            let issues = managed_network_reservation_constraint_issues_from_db_error(&tx, &item, &err, "create");
            if !issues.is_empty() {
                return write_validation_issue_response(w, 400, issues);
            }
            return write_internal_error(w, &err);
        }
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `handleUpdateManagedNetworkReservation`.
pub fn handle_update_managed_network_reservation(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut item = ManagedNetworkReservation::default();
    if decode_json_request_body(w, r, &mut item, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (item, issues) = match prepare_managed_network_reservation_update(&tx, item) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let not_found = has_validation_message(&issues, "managed network reservation not found") || has_validation_message(&issues, "managed network not found");
        return write_validation_issue_response(w, if not_found { 404 } else { 400 }, issues);
    }
    if let Err(err) = db_update_managed_network_reservation(&tx, &item) {
        let issues = managed_network_reservation_constraint_issues_from_db_error(&tx, &item, &err, "update");
        if !issues.is_empty() {
            return write_validation_issue_response(w, 400, issues);
        }
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &item);
}

/// Go `managedNetworkReservationConstraintIssuesFromDBError`: the issue a
/// unique index violation becomes (none for other errors).
pub fn managed_network_reservation_constraint_issues_from_db_error(
    db: &dyn SqlRuleStore,
    item: &ManagedNetworkReservation,
    err: &anyhow::Error,
    scope: &str,
) -> Vec<RuleValidationIssue> {
    let index_name = sqlite_unique_constraint_index_name(err);
    let (field, lookup) = if index_name == DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC {
        ("mac_address", db_find_conflicting_managed_network_reservation_id_by_mac(db, item))
    } else if index_name == DB_CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4 {
        ("ipv4_address", db_find_conflicting_managed_network_reservation_id_by_ipv4(db, item))
    } else {
        return Vec::new();
    };
    let message = match lookup {
        Ok(conflict_id) if conflict_id > 0 => format!("{field} conflicts with reservation #{conflict_id}"),
        _ => format!("{field} conflicts with an existing reservation"),
    };
    vec![single_managed_network_reservation_constraint_issue(scope, item.id, field, &message)]
}

/// Go `singleManagedNetworkReservationConstraintIssue`.
pub fn single_managed_network_reservation_constraint_issue(scope: &str, id: i64, field: &str, message: &str) -> RuleValidationIssue {
    RuleValidationIssue { scope: scope.into(), id, field: field.into(), message: message.into(), ..Default::default() }
}

fn first_id(db: &dyn SqlRuleStore, query: &str, item: &ManagedNetworkReservation, value: &str) -> Result<i64> {
    match query_row(db, query, &[&item.id, &item.managed_network_id, &value], |row| row.int64(0)) {
        Ok(id) => Ok(id),
        Err(err) if is_no_rows(&err) => Ok(0),
        Err(err) => Err(err),
    }
}

/// Go `dbFindConflictingManagedNetworkReservationIDByMAC`.
pub fn db_find_conflicting_managed_network_reservation_id_by_mac(db: &dyn SqlRuleStore, item: &ManagedNetworkReservation) -> Result<i64> {
    first_id(
        db,
        "SELECT id FROM managed_network_reservations WHERE id <> ? AND managed_network_id = ? AND lower(trim(mac_address)) = lower(trim(?)) ORDER BY id LIMIT 1",
        item,
        &item.mac_address,
    )
}

/// Go `dbFindConflictingManagedNetworkReservationIDByIPv4`.
pub fn db_find_conflicting_managed_network_reservation_id_by_ipv4(db: &dyn SqlRuleStore, item: &ManagedNetworkReservation) -> Result<i64> {
    first_id(
        db,
        "SELECT id FROM managed_network_reservations WHERE id <> ? AND managed_network_id = ? AND trim(ipv4_address) = trim(?) ORDER BY id LIMIT 1",
        item,
        &item.i_pv4_address,
    )
}

/// Go `handleDeleteManagedNetworkReservation`: 200 `{"id":N}`.
pub fn handle_delete_managed_network_reservation(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_managed_network_reservation(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => {
            return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "managed network reservation not found"));
        }
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_managed_network_reservation(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    maybe_redistribute_managed_network_workers(pm.map(|pm| &**pm));
    write_json(w, 200, &BTreeMap::from([("id".to_string(), id)]));
}
