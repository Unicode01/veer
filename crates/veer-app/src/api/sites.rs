//! Port of the site handlers of internal/app/api.go: list (with the shared
//! proxy's status), add, update, toggle/enabled and delete, and the issue
//! the enabled-domain unique indexes become (`siteConstraintIssuesFromDBError`).

use std::collections::BTreeSet;

use veer_store::{is_no_rows, query_row, Db};

use super::support::{
    query_id, redistribute, require_db, trimmed, write_deleted, write_enabled_state, write_internal_error, write_invalid_request_body,
    write_validation_issue_response, Pm,
};
use super::write_json;
use crate::api_enabled::requested_resource_enabled;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::api_validation::{go_to_upper, has_validation_message, prepare_site_create, prepare_site_enabled_state, prepare_site_update, single_validation_issue};
use crate::db::{
    db_add_site, db_delete_site, db_get_site, db_get_sites, db_set_site_enabled, db_update_site, sqlite_unique_constraint_index_name, SqlRuleStore,
    DB_CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED, DB_CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED,
};
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{RuleValidationIssue, Site, SiteStatus};
use crate::runtime_support::transparent_routing_last_error;
use veer_gocompat::strings::to_lower;

/// Go `SiteStatus{Site: site, Status: status}`.
pub fn site_status_of(site: &Site, status: &str) -> SiteStatus {
    SiteStatus {
        site_id: site.id,
        site__domain: site.domain.clone(),
        site__listen_ip: site.listen_ip.clone(),
        site__listen_iface: site.listen_iface.clone(),
        site__backend_ip: site.backend_ip.clone(),
        site__backend_source_ip: site.backend_source_ip.clone(),
        site__backend_http: site.backend_http,
        site__backend_https: site.backend_https,
        site_quic: site.quic,
        site__tag: site.tag.clone(),
        site__enabled: site.enabled,
        site__transparent: site.transparent,
        status: status.to_string(),
        runtime_error: String::new(),
    }
}

/// Go `handleListSites`: enabled sites are running while the shared proxy
/// runs, error when they failed in it (or it failed as a whole).
pub fn handle_list_sites(w: &mut ResponseWriter, _r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(db) = require_db(w, db) else { return };
    let sites = match db_get_sites(db) {
        Ok(sites) => sites,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut proxy_running, mut proxy_errored, mut proxy_last_error) = (false, false, String::new());
    let mut failed_site_ids: BTreeSet<i64> = BTreeSet::new();
    if let Some(pm) = pm {
        let st = pm.state.lock();
        if let Some(proxy) = &st.workers.shared_proxy {
            proxy_running = proxy.running;
            proxy_errored = proxy.errored;
            proxy_last_error = trimmed(&proxy.last_error);
            failed_site_ids.extend(proxy.failed_sites.keys().copied());
        }
    }
    let transparent_err = trimmed(&transparent_routing_last_error());
    let mut statuses: Vec<SiteStatus> = Vec::with_capacity(sites.len());
    for site in &sites {
        let status = if site.enabled && failed_site_ids.contains(&site.id) {
            "error"
        } else if site.enabled && proxy_running {
            "running"
        } else if site.enabled && proxy_errored && failed_site_ids.is_empty() {
            "error"
        } else {
            "stopped"
        };
        let mut item = site_status_of(site, status);
        if status == "error" {
            item.runtime_error = proxy_last_error.clone();
        } else if site.enabled && site.transparent {
            item.runtime_error = transparent_err.clone();
        }
        statuses.push(item);
    }
    write_json(w, 200, &statuses);
}

/// Go `handleAddSite`: created enabled.
pub fn handle_add_site(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut site = Site::default();
    if decode_json_request_body(w, r, &mut site, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (mut site, issues) = match prepare_site_create(&tx, site) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        return write_validation_issue_response(w, 400, issues);
    }
    match db_add_site(&tx, &site) {
        Ok(id) => site.id = id,
        Err(err) => {
            let issues = site_constraint_issues_from_db_error(&tx, &site, &err, "create");
            if !issues.is_empty() {
                return write_validation_issue_response(w, 400, issues);
            }
            return write_internal_error(w, &err);
        }
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &site);
}

/// Go `handleUpdateSite`: keeps the stored enabled state; 404 for `site
/// not found`.
pub fn handle_update_site(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let mut site = Site::default();
    if decode_json_request_body(w, r, &mut site, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    let (site, issues) = match prepare_site_update(&tx, site) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "site not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_update_site(&tx, &site) {
        let issues = site_constraint_issues_from_db_error(&tx, &site, &err, "update");
        if !issues.is_empty() {
            return write_validation_issue_response(w, 400, issues);
        }
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_json(w, 200, &site);
}

/// Go `handleToggleSite` (`/api/sites/toggle` and `/api/sites/enabled`).
pub fn handle_toggle_site(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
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
    let (site, issues) = match prepare_site_enabled_state(&tx, id, desired) {
        Ok(out) => out,
        Err(err) => return write_internal_error(w, &err),
    };
    if !issues.is_empty() {
        let status = if has_validation_message(&issues, "site not found") { 404 } else { 400 };
        return write_validation_issue_response(w, status, issues);
    }
    if let Err(err) = db_set_site_enabled(&tx, id, site.enabled) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_enabled_state(w, id, site.enabled);
}

/// Go `handleDeleteSite`.
pub fn handle_delete_site(w: &mut ResponseWriter, r: &mut Request, db: Option<&Db>, pm: Pm<'_>) {
    let Some(id) = query_id(r) else {
        return write_validation_issue_response(w, 400, single_validation_issue("delete", 0, "id", "invalid id"));
    };
    let Some(db) = require_db(w, db) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    match db_get_site(&tx, id) {
        Ok(_) => {}
        Err(err) if is_no_rows(&err) => return write_validation_issue_response(w, 404, single_validation_issue("delete", id, "id", "site not found")),
        Err(err) => return write_internal_error(w, &err),
    }
    if let Err(err) = db_delete_site(&tx, id) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    redistribute(pm);
    write_deleted(w);
}

/// Go `siteConstraintIssuesFromDBError`: the issue an enabled-domain unique
/// index violation becomes (none for other errors).
pub fn site_constraint_issues_from_db_error(db: &dyn SqlRuleStore, site: &Site, err: &anyhow::Error, scope: &str) -> Vec<RuleValidationIssue> {
    let index_name = sqlite_unique_constraint_index_name(err);
    if index_name == DB_CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED {
        load_site_domain_constraint_issue(db, site, scope, "http")
    } else if index_name == DB_CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED {
        load_site_domain_constraint_issue(db, site, scope, "https")
    } else {
        Vec::new()
    }
}

/// Go `loadSiteDomainConstraintIssue`.
pub fn load_site_domain_constraint_issue(db: &dyn SqlRuleStore, site: &Site, scope: &str, kind: &str) -> Vec<RuleValidationIssue> {
    let kind_upper = go_to_upper(kind);
    let mut message = format!("{kind_upper} route conflicts with an existing enabled site domain");
    if let Ok(conflict_id) = db_find_conflicting_enabled_site_domain_id(db, site, kind) {
        if conflict_id > 0 {
            let domain = to_lower(&trimmed(&site.domain));
            message = format!("{kind_upper} route conflicts with site #{conflict_id} domain={domain} [{kind_upper}]");
        }
    }
    vec![single_site_constraint_issue(scope, site.id, "domain", &message)]
}

/// Go `singleSiteConstraintIssue`: index 1 for create and update.
pub fn single_site_constraint_issue(scope: &str, id: i64, field: &str, message: &str) -> RuleValidationIssue {
    RuleValidationIssue {
        scope: scope.into(),
        index: if scope == "create" || scope == "update" { 1 } else { 0 },
        id,
        field: field.into(),
        message: message.into(),
    }
}

/// Go `dbFindConflictingEnabledSiteDomainID`: another enabled site serving
/// the domain over `kind` (0 when none).
pub fn db_find_conflicting_enabled_site_domain_id(db: &dyn SqlRuleStore, site: &Site, kind: &str) -> anyhow::Result<i64> {
    let query = match kind {
        "http" => "SELECT id FROM sites WHERE id <> ? AND enabled = 1 AND backend_http > 0 AND lower(trim(domain)) = lower(trim(?)) ORDER BY id LIMIT 1",
        "https" => "SELECT id FROM sites WHERE id <> ? AND enabled = 1 AND backend_https > 0 AND lower(trim(domain)) = lower(trim(?)) ORDER BY id LIMIT 1",
        _ => return Ok(0),
    };
    match query_row(db, query, &[&site.id, &site.domain], |row| row.int64(0)) {
        Ok(id) => Ok(id),
        Err(err) if is_no_rows(&err) => Ok(0),
        Err(err) => Err(err),
    }
}
