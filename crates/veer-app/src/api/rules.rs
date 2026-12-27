//! Port of the rule handlers of internal/app/api.go: the list (the stored
//! rules plus the plugins' forward rules, their runtime status, the query
//! filters), validate, batch, add, update, toggle/enabled and delete, with
//! `loadEffectiveForwardRules` and the meta/protocol lookups the stats
//! routes use.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::to_lower;
use veer_store::{is_no_rows, Db};

use super::support::{
    build_rule_status, process_manager_config, query_id, redistribute, require_db, running_catalog_for_plans, trimmed, write_deleted, write_enabled_state, write_error, write_internal_error,
    write_invalid_request_body, write_validation_issue_response, Pm,
};
use super::{write_json, RuleFilter};
use crate::api_enabled::requested_resource_enabled;
use crate::api_request::{decode_json_request_body, API_JSON_BATCH_BODY_MAX_BYTES, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{has_rule_not_found_issue, prepare_rule_batch, single_validation_issue, summarize_rule_issues};
use crate::config::go_trim_space;
use crate::db::{
    db_add_rule, db_delete_rule, db_get_rule, db_get_rule_meta_by_ids, db_get_rule_protocol_map_by_ids, db_get_rules, db_get_ranges, db_get_sites, db_set_rule_enabled,
    db_update_rule, SqlRuleStore,
};
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{Rule, RuleBatchRequest, RuleBatchResponse, RuleSetEnabledRequest, RuleStatus, RuleValidateResponse};
use crate::plugin_forward_rule_plan::{load_plugin_forward_rules_with_catalog, max_rule_id, PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID};
use crate::procmgr::ProcessManager;
use crate::runtime_support::transparent_routing_last_error;

/// Go `handleListRules`.
pub fn handle_list_rules(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let filters = match parse_rule_filter(r) {
        Ok(filters) => filters,
        Err(message) => return write_error(w, 400, &message),
    };
    let Some(db) = require_db(w, db) else { return };
    let rules = match load_effective_forward_rules(db, pm) {
        Ok(rules) => rules,
        Err(err) => return write_internal_error(w, &err),
    };
    let (running_rules, failed_rules, rule_errors) = collect_rule_runtime_status(pm.map(|pm| &**pm));
    let transparent_err = trimmed(&transparent_routing_last_error());
    let mut statuses: Vec<RuleStatus> = Vec::new();
    for rule in &rules {
        let mut item = build_rule_status(pm, rule, rule_runtime_status(rule, &running_rules, &failed_rules));
        if let Some(error) = rule_errors.get(&rule.id) {
            item.runtime_error = error.clone();
        }
        if item.runtime_error.is_empty() && rule.enabled && rule.transparent {
            item.runtime_error = transparent_err.clone();
        }
        if matches_rule_filter(&item, &filters) {
            statuses.push(item);
        }
    }
    write_json(w, 200, &statuses);
}

/// Go `loadEffectiveForwardRules`: the stored rules and the plugins'
/// forward rule plans compiled against them.
pub fn load_effective_forward_rules(db: &dyn SqlRuleStore, pm: Pm<'_>) -> Result<Vec<Rule>> {
    let mut rules = db_get_rules(db)?;
    let sites = db_get_sites(db)?;
    let ranges = db_get_ranges(db)?;
    let mut next_synthetic_rule_id = max_rule_id(&rules) + 1;
    let cfg = process_manager_config(pm);
    let catalog = running_catalog_for_plans(pm, db, PLUGIN_FORWARD_RULE_PLANS_RESOURCE_ID)?;
    let (plugin_rules, _) = load_plugin_forward_rules_with_catalog(db, cfg.as_ref(), catalog.as_ref(), &rules, &sites, &ranges, &mut next_synthetic_rule_id)?;
    rules.extend(plugin_rules);
    Ok(rules)
}

/// Go `loadEffectiveRuleMetaByIDs`: the stored rules' metadata, then the
/// effective rules for IDs the store does not have (plugin rules).
pub fn load_effective_rule_meta_by_ids(db: &dyn SqlRuleStore, ids: &[i64], pm: Pm<'_>) -> Result<BTreeMap<i64, Rule>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut result = db_get_rule_meta_by_ids(db, ids)?;
    if result.len() == ids.len() {
        return Ok(result);
    }
    let requested: BTreeSet<i64> = ids.iter().copied().collect();
    for rule in load_effective_forward_rules(db, pm)? {
        if requested.contains(&rule.id) {
            result.insert(rule.id, rule);
        }
    }
    Ok(result)
}

/// Go `loadEffectiveRuleProtocolByIDs`.
pub fn load_effective_rule_protocol_by_ids(db: &dyn SqlRuleStore, ids: &[i64], pm: Pm<'_>) -> Result<BTreeMap<i64, String>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut result = db_get_rule_protocol_map_by_ids(db, ids)?;
    if result.len() == ids.len() {
        return Ok(result);
    }
    let requested: BTreeSet<i64> = ids.iter().copied().collect();
    for rule in load_effective_forward_rules(db, pm)? {
        if requested.contains(&rule.id) {
            result.insert(rule.id, rule.protocol);
        }
    }
    Ok(result)
}

/// Go `collectRuleRuntimeStatus`: the running rules (kernel or a running
/// worker), the failed ones and their errors.
pub fn collect_rule_runtime_status(pm: Option<&ProcessManager>) -> (BTreeSet<i64>, BTreeSet<i64>, BTreeMap<i64, String>) {
    let mut running = BTreeSet::new();
    let mut failed = BTreeSet::new();
    let mut errors = BTreeMap::new();
    let Some(pm) = pm else { return (running, failed, errors) };
    let st = pm.state.lock();
    running.extend(st.kernel.kernel_rules.keys().copied());
    for wi in st.workers.rule_workers.values() {
        for r in &wi.rules {
            let rule_failed = wi.failed_rules.get(&r.id).copied().unwrap_or(false);
            if rule_failed || (!wi.running && wi.errored) {
                failed.insert(r.id);
                let rule_error = go_trim_space(wi.rule_errors.get(&r.id).map(String::as_str).unwrap_or(""));
                let last_error = go_trim_space(&wi.last_error);
                if !rule_error.is_empty() {
                    errors.insert(r.id, rule_error.to_string());
                } else if !last_error.is_empty() {
                    errors.insert(r.id, last_error.to_string());
                }
                continue;
            }
            if wi.running {
                running.insert(r.id);
            }
        }
    }
    (running, failed, errors)
}

/// Go `ruleRuntimeStatus`.
pub fn rule_runtime_status(rule: &Rule, running: &BTreeSet<i64>, failed: &BTreeSet<i64>) -> &'static str {
    if failed.contains(&rule.id) {
        "error"
    } else if running.contains(&rule.id) {
        "running"
    } else {
        "stopped"
    }
}

/// Go `parseRuleFilter`: the query filters, or the 400 message.
pub fn parse_rule_filter(r: &Request) -> std::result::Result<RuleFilter, String> {
    let query = r.query();
    let mut filters = RuleFilter {
        in_interface: trimmed(&query.get("in_interface")),
        out_interface: trimmed(&query.get("out_interface")),
        in_ip: trimmed(&query.get("in_ip")),
        out_ip: trimmed(&query.get("out_ip")),
        out_source_ip: trimmed(&query.get("out_source_ip")),
        query: to_lower(go_trim_space(&query.get("q"))),
        ..Default::default()
    };
    filters.ids = parse_int64_set_query(&[&query.get("id"), &query.get("ids")]).map_err(|e| format!("invalid id filter: {e}"))?;
    filters.tags = merge_string_sets(parse_csv_set(&query.get("tag"), false), parse_csv_set(&query.get("tags"), false));
    filters.protocols = merge_string_sets(parse_csv_set(&query.get("protocol"), true), parse_csv_set(&query.get("protocols"), true));
    validate_csv_values(&filters.protocols, &["tcp", "udp", "tcp+udp"], "protocol")?;
    filters.statuses = merge_string_sets(parse_csv_set(&query.get("status"), true), parse_csv_set(&query.get("statuses"), true));
    validate_csv_values(&filters.statuses, &["running", "stopped", "error"], "status")?;
    filters.enabled = parse_optional_bool_query(&query.get("enabled")).map_err(|e| format!("invalid enabled filter: {e}"))?;
    filters.transparent = parse_optional_bool_query(&query.get("transparent")).map_err(|e| format!("invalid transparent filter: {e}"))?;
    let in_port = trimmed(&query.get("in_port"));
    if !in_port.is_empty() {
        filters.in_port = parse_port_value(&in_port).map_err(|e| format!("invalid in_port filter: {e}"))?;
    }
    let out_port = trimmed(&query.get("out_port"));
    if !out_port.is_empty() {
        filters.out_port = parse_port_value(&out_port).map_err(|e| format!("invalid out_port filter: {e}"))?;
    }
    Ok(filters)
}

/// Go `parseInt64SetQuery`: positive IDs from comma-separated values.
pub fn parse_int64_set_query(values: &[&str]) -> std::result::Result<BTreeSet<i64>, String> {
    let mut result = BTreeSet::new();
    for value in values {
        for part in value.split(',') {
            let part = go_trim_space(part);
            if part.is_empty() {
                continue;
            }
            match veer_gocompat::strconv::parse_int(part, 10, 64) {
                Ok(id) if id > 0 => {
                    result.insert(id);
                }
                _ => return Err(format!("invalid value {}", quote(part))),
            }
        }
    }
    Ok(result)
}

/// Go `parseCSVSet`.
pub fn parse_csv_set(value: &str, lower: bool) -> BTreeSet<String> {
    value
        .split(',')
        .map(go_trim_space)
        .filter(|part| !part.is_empty())
        .map(|part| if lower { to_lower(part) } else { part.to_string() })
        .collect()
}

/// Go `mergeStringSets`.
pub fn merge_string_sets(mut a: BTreeSet<String>, b: BTreeSet<String>) -> BTreeSet<String> {
    a.extend(b);
    a
}

/// Go `validateCSVValues` (the first bad value in sorted order, where Go
/// named any of them).
pub fn validate_csv_values(values: &BTreeSet<String>, allowed: &[&str], name: &str) -> std::result::Result<(), String> {
    match values.iter().find(|value| !allowed.contains(&value.as_str())) {
        Some(value) => Err(format!("invalid {name} value {}", quote(value))),
        None => Ok(()),
    }
}

/// Go `parseOptionalBoolQuery`: 1/true/yes/on, 0/false/no/off, "" for
/// none.
pub fn parse_optional_bool_query(value: &str) -> std::result::Result<Option<bool>, String> {
    match to_lower(go_trim_space(value)).as_str() {
        "" => Ok(None),
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        _ => Err(format!("invalid value {}", quote(value))),
    }
}

/// Go `parsePortValue`.
pub fn parse_port_value(value: &str) -> std::result::Result<i64, String> {
    match veer_gocompat::strconv::atoi(value) {
        Ok(port) if (1..=65535).contains(&port) => Ok(port),
        _ => Err("must be between 1 and 65535".into()),
    }
}

/// Go `matchesRuleFilter`.
pub fn matches_rule_filter(rule: &RuleStatus, filters: &RuleFilter) -> bool {
    if !filters.ids.is_empty() && !filters.ids.contains(&rule.rule_id) {
        return false;
    }
    if !filters.tags.is_empty() && !filters.tags.contains(&rule.rule__tag) {
        return false;
    }
    if !filters.protocols.is_empty() && !filters.protocols.contains(&to_lower(&rule.rule__protocol)) {
        return false;
    }
    if !filters.statuses.is_empty() && !filters.statuses.contains(&to_lower(&rule.status)) {
        return false;
    }
    if filters.enabled.is_some_and(|enabled| rule.rule__enabled != enabled) {
        return false;
    }
    if filters.transparent.is_some_and(|transparent| rule.rule__transparent != transparent) {
        return false;
    }
    let differs = |filter: &str, value: &str| !filter.is_empty() && value != filter;
    if differs(&filters.in_interface, &rule.rule__in_interface)
        || differs(&filters.out_interface, &rule.rule__out_interface)
        || differs(&filters.in_ip, &rule.rule__in_ip)
        || differs(&filters.out_ip, &rule.rule__out_ip)
        || differs(&filters.out_source_ip, &rule.rule__out_source_ip)
    {
        return false;
    }
    if filters.in_port > 0 && rule.rule__in_port != filters.in_port {
        return false;
    }
    if filters.out_port > 0 && rule.rule__out_port != filters.out_port {
        return false;
    }
    if !filters.query.is_empty() && !matches_rule_search_query(rule, &filters.query) {
        return false;
    }
    true
}

/// Go `matchesRuleSearchQuery`: a case-insensitive substring of any shown
/// field.
pub fn matches_rule_search_query(rule: &RuleStatus, query: &str) -> bool {
    let values = [
        rule.rule_id.to_string(),
        rule.rule__remark.clone(),
        rule.rule__tag.clone(),
        rule.rule__in_interface.clone(),
        rule.rule__in_ip.clone(),
        rule.rule__in_port.to_string(),
        rule.rule__out_interface.clone(),
        rule.rule__out_ip.clone(),
        rule.rule__out_source_ip.clone(),
        rule.rule__out_port.to_string(),
        rule.rule__protocol.clone(),
        rule.status.clone(),
        rule.rule__engine_preference.clone(),
        rule.effective_engine.clone(),
        rule.kernel_reason.clone(),
        rule.fallback_reason.clone(),
    ];
    values.iter().any(|value| to_lower(value).contains(query))
}

fn validate_response(prepared: crate::api_validation::PreparedRuleBatch, issues: Vec<crate::model::RuleValidationIssue>) -> RuleValidateResponse {
    RuleValidateResponse {
        valid: issues.is_empty(),
        error: summarize_rule_issues(&issues),
        create: prepared.create.into(),
        update: prepared.update.into(),
        delete_ids: prepared.delete_ids.into(),
        set_enabled: prepared.set_enabled.into(),
        issues: issues.into(),
    }
}

/// Go `handleValidateRules`: always 200 with the verdict (unless the body
/// or the database fails).
pub fn handle_validate_rules(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>) {
    let mut req = RuleBatchRequest::default();
    if decode_json_request_body(w, r, &mut req, API_JSON_BATCH_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    match prepare_rule_batch(db, &req) {
        Ok((prepared, issues)) => write_json(w, 200, &validate_response(prepared, issues)),
        Err(err) => write_internal_error(w, &err),
    }
}

/// Go `handleBatchRules`: the whole batch in one transaction, or 400 with
/// every issue.
pub fn handle_batch_rules(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut req = RuleBatchRequest::default();
    if decode_json_request_body(w, r, &mut req, API_JSON_BATCH_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (prepared, issues) = match prepare_rule_batch(&tx, &req) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let mut body = validate_response(prepared, issues);
        body.valid = false;
        return write_json(w, 400, &body);
    }
    let mut resp = RuleBatchResponse::default();
    for rule in &prepared.create {
        let mut item = rule.clone();
        match db_add_rule(&tx, &item) {
            Ok(id) => item.id = id,
            Err(err) => return write_internal_error(w, &err),
        }
        resp.created.push(item);
    }
    for rule in &prepared.update {
        if let Err(err) = db_update_rule(&tx, rule) {
            return write_internal_error(w, &err);
        }
        resp.updated.push(rule.clone());
    }
    for &id in &prepared.delete_ids {
        if let Err(err) = db_delete_rule(&tx, id) {
            return write_internal_error(w, &err);
        }
        resp.deleted_ids.push(id);
    }
    for change in &prepared.set_enabled {
        if let Err(err) = db_set_rule_enabled(&tx, change.id, change.enabled) {
            return write_internal_error(w, &err);
        }
        resp.set_enabled.push(change.clone());
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &resp);
}

/// Go `handleAddRule`: one create through the batch checks; created
/// enabled.
pub fn handle_add_rule(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut rule = Rule::default();
    if decode_json_request_body(w, r, &mut rule, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let req = RuleBatchRequest { create: vec![rule].into(), ..Default::default() };
    let (prepared, issues) = match prepare_rule_batch(&tx, &req) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() || prepared.create.is_empty() {
        let body = RuleValidateResponse { valid: false, error: summarize_rule_issues(&issues), create: prepared.create.into(), issues: issues.into(), ..Default::default() };
        return write_json(w, 400, &body);
    }
    let mut rule = prepared.create[0].clone();
    match db_add_rule(&tx, &rule) {
        Ok(id) => rule.id = id,
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &rule);
}

/// Go `handleUpdateRule`: one update through the batch checks; keeps the
/// stored enabled state; 404 for `rule not found`.
pub fn handle_update_rule(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut rule = Rule::default();
    if decode_json_request_body(w, r, &mut rule, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let req = RuleBatchRequest { update: vec![rule].into(), ..Default::default() };
    let (prepared, issues) = match prepare_rule_batch(&tx, &req) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() || prepared.update.is_empty() {
        let status = if has_rule_not_found_issue(&issues) { 404 } else { 400 };
        let body = RuleValidateResponse { valid: false, error: summarize_rule_issues(&issues), update: prepared.update.into(), issues: issues.into(), ..Default::default() };
        return write_json(w, status, &body);
    }
    let rule = prepared.update[0].clone();
    if let Err(err) = db_update_rule(&tx, &rule) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &rule);
}

/// Go `handleToggleRule` (`/api/rules/toggle` and `/api/rules/enabled`).
pub fn handle_toggle_rule(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let desired = match requested_resource_enabled(r) {
        Ok(desired) => desired,
        Err(err) => return write_validation_issue_response(w, 400, single_validation_issue("toggle", 0, "enabled", &format!("{err:#}"))),
    };
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("toggle", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let rule = match db_get_rule(&tx, id) {
        Ok(rule) => rule,
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("toggle", id, "id", "rule not found")),
        Err(err) => return write_internal_error(w, &err),
    };
    let new_enabled = desired.unwrap_or(!rule.enabled);
    let req = RuleBatchRequest { set_enabled: vec![RuleSetEnabledRequest { id, enabled: new_enabled }].into(), ..Default::default() };
    let (prepared, issues) = match prepare_rule_batch(&tx, &req) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() || prepared.set_enabled.is_empty() {
        let status = if has_rule_not_found_issue(&issues) { 404 } else { 400 };
        let body =
            RuleValidateResponse { valid: false, error: summarize_rule_issues(&issues), set_enabled: prepared.set_enabled.into(), issues: issues.into(), ..Default::default() };
        return write_json(w, status, &body);
    }
    if let Err(err) = db_set_rule_enabled(&tx, id, new_enabled) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_enabled_state(w, id, new_enabled);
}

/// Go `handleDeleteRule`.
pub fn handle_delete_rule(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_rule(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "rule not found")),
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_rule(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_deleted(w);
}
