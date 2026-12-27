//! Helpers the core API handlers (group 3d-2) share: Go's error bodies
//! (`map[string]string{"error": ...}`, `writeValidationIssueResponse`), the
//! `?id=` parse of the write handlers, and the process manager reads that
//! Go made on a manager the route table always had.
//!
//! Go deviation: Go's handlers dereference the database and the process
//! manager unconditionally (a nil one panics and net/http drops the
//! connection). Here a missing database answers 500 `{"error":"database is
//! not available"}` and a missing process manager reads as one with no
//! runtime state whose reconcile does nothing (Go's `redistributeWorkers`
//! is nil-safe).

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::Result;
use veer_gocompat::json::GoValue;
use veer_store::Db;

use crate::api::{string_map, write_json};
use crate::api_validation::summarize_rule_issues;
use crate::config::go_trim_space;
use crate::dataplane::{normalize_rule_engine_preference, RULE_ENGINE_FALLBACK, RULE_ENGINE_KERNEL};
use crate::db::SqlRuleStore;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{Config, EgressNAT, EgressNATStatus, PluginCatalog, PortRange, PortRangeStatus, Rule, RuleStatus, RuleValidationIssue, ValidationErrorResponse};
use crate::plugin_hot_reload::plugin_catalog_config_for_process;
use crate::procmgr::ProcessManager;
use crate::procmgr_status::{egress_nat_status_of, range_status_of, rule_status_of};

/// The process manager argument of the handlers.
pub type Pm<'a> = Option<&'a Arc<ProcessManager>>;

/// Go `writeJSON(w, code, map[string]string{"error": message})`.
pub fn write_error(w: &mut ResponseWriter, code: u16, message: &str) {
    write_json(w, code, &string_map(&[("error", message)]));
}

/// A 500 with Go's `err.Error()` text.
pub fn write_internal_error(w: &mut ResponseWriter, err: &anyhow::Error) {
    write_error(w, 500, &format!("{err:#}"));
}

/// Go's 400 for a body `decodeJSONRequestBody` refused.
pub fn write_invalid_request_body(w: &mut ResponseWriter) {
    write_error(w, 400, "invalid request body");
}

/// The database of a handler, or a 500 when there is none.
pub fn require_db<'a>(w: &mut ResponseWriter, db: Option<&'a Db>) -> Option<&'a Db> {
    if db.is_none() {
        write_error(w, 500, "database is not available");
    }
    db
}

/// Go `writeValidationIssueResponse`.
pub fn write_validation_issue_response(w: &mut ResponseWriter, status: u16, issues: Vec<RuleValidationIssue>) {
    let body = ValidationErrorResponse { error: summarize_rule_issues(&issues), issues: issues.into() };
    write_json(w, status, &body);
}

/// Go `strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)`.
pub fn query_id(r: &Request) -> Option<i64> {
    veer_gocompat::strconv::parse_int(&r.query().get("id"), 10, 64).ok()
}

/// The `{"enabled":...,"id":...}` body of the toggles (Go's map: keys
/// sorted).
pub fn write_enabled_state(w: &mut ResponseWriter, id: i64, enabled: bool) {
    let body: BTreeMap<String, GoValue> = [("id".to_string(), GoValue::Int(id)), ("enabled".to_string(), GoValue::Bool(enabled))].into_iter().collect();
    write_json(w, 200, &body);
}

/// The `{"status":"deleted"}` body of the deletes.
pub fn write_deleted(w: &mut ResponseWriter) {
    write_json(w, 200, &string_map(&[("status", "deleted")]));
}

/// Go `pm.redistributeWorkers()`: the synchronous dataplane reconcile after
/// a write (blocks).
pub fn redistribute(pm: Pm<'_>) {
    if let Some(pm) = pm {
        pm.redistribute_workers();
    }
}

/// Go `processManagerConfig`: the configuration the plugin catalog was
/// applied with.
pub fn process_manager_config(pm: Pm<'_>) -> Option<Config> {
    let pm = pm?;
    plugin_catalog_config_for_process(Some(pm), pm.cfg.as_deref())
}

/// The catalog the plugins run with, for reading their plans (records of
/// `resource_id`) without hashing every plugin file again; none without
/// such a record, or without a manager.
pub fn running_catalog_for_plans(pm: Pm<'_>, db: &dyn SqlRuleStore, resource_id: &str) -> Result<Option<PluginCatalog>> {
    let Some(pm) = pm.filter(|pm| pm.cfg.as_deref().is_some_and(Config::plugins_enabled)) else { return Ok(None) };
    if veer_store::get_plugin_records_by_resource(db, resource_id)?.is_empty() {
        return Ok(None);
    }
    Ok(Some(pm.plugin_catalog_with_control_surface(pm.cfg.as_deref())))
}

/// Go `pm.buildRuleStatus` (without a manager: no plan).
pub fn build_rule_status(pm: Pm<'_>, rule: &Rule, status: &str) -> RuleStatus {
    match pm {
        Some(pm) => pm.build_rule_status(rule, status),
        None => {
            let mut item = rule_status_of(rule, status);
            item.effective_engine = RULE_ENGINE_FALLBACK.into();
            item.rule__engine_preference = normalize_rule_engine_preference(&item.rule__engine_preference);
            item
        }
    }
}

/// Go `pm.buildRangeStatus`.
pub fn build_range_status(pm: Pm<'_>, pr: &PortRange, status: &str) -> PortRangeStatus {
    match pm {
        Some(pm) => pm.build_range_status(pr, status),
        None => {
            let mut item = range_status_of(pr, status);
            item.effective_engine = RULE_ENGINE_FALLBACK.into();
            item
        }
    }
}

/// Go `pm.buildEgressNATStatus(item, pm.egressNATRuntimeStatus(...))`.
pub fn build_egress_nat_status(pm: Pm<'_>, item: &EgressNAT) -> EgressNATStatus {
    match pm {
        Some(pm) => pm.build_egress_nat_status(item, &pm.egress_nat_runtime_status(item.id, item.enabled)),
        None => {
            let mut out = egress_nat_status_of(item, "stopped");
            out.effective_engine = RULE_ENGINE_KERNEL.into();
            out
        }
    }
}

/// `strings.TrimSpace` into an owned string.
pub fn trimmed(s: &str) -> String {
    go_trim_space(s).to_string()
}
