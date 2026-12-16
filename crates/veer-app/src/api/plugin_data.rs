//! Port of internal/app/api_plugin_data.go and of the `/api/plugins/reload`
//! handler of api.go: the `/api/plugins/` sub-routes (a plugin's enabled
//! state, its resource records, its actions; `logs` is plugin_control_logs.rs,
//! `assets` plugin_assets.rs), the record helpers (pagination, path
//! tokens, canonical JSON, secret redaction, method permissions) and the
//! catalog the control API answers from.

use std::collections::BTreeMap;
use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};
use veer_gocompat::strings::to_lower;
use veer_store::{is_no_rows, Db, PluginRecord, RuleStore};

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::support::{write_error, write_internal_error, write_invalid_request_body, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::config::go_trim_space;
use crate::gohttp::url::Values;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{
    Config, LoadedPlugin, PluginAction, PluginActionRequest, PluginActionResponse, PluginCatalog, PluginRecordResponse, PluginRecordWriteRequest,
    PluginRecordsResponse, PluginResource, PluginRuntimeStatusResponse, PluginStateResponse, PluginStateWriteRequest,
};
use crate::plugin_control_events::PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED;
use crate::plugin_dataplane::apply_plugin_catalog_database_usage;
use crate::plugin_manifest::pending::{plugin_id_matches, plugin_token_matches, PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS, PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES, PLUGIN_TOKEN_PATTERN};
use crate::plugin_resource_migration::plugin_resource_migration_error_is_pending;
use crate::plugin_runtime::{BUILTIN_PLUGIN_ID, PLUGIN_STATUS_ACTIVE};
use crate::plugin_runtime_update::{apply_plugin_action_runtime_update, apply_plugin_resource_runtime_update, mark_plugin_resource_mutation, mark_plugin_runtime_error, query_plugin_action_runtime};
use crate::plugin_secrets::{decrypt_plugin_record_for_request, decrypt_plugin_records_for_request, encrypt_plugin_record_data_for_request};
use crate::plugin_storage_limits::{ensure_plugin_record_storage_quota, plugin_resource_limits_for_process_manager};
use crate::procmgr::ProcessManager;

pub const PLUGIN_RESOURCE_LIST_DEFAULT_LIMIT: i64 = 1000;
pub const PLUGIN_RESOURCE_LIST_HARD_LIMIT: i64 = 5000;

fn lower_trim(value: &str) -> String {
    go_trim_space(&to_lower(value)).to_string()
}

/// The guard of Go's `defer pm.enterPluginChange()()` (none without a
/// manager).
fn enter_plugin_change(pm: Option<&ProcessManager>) -> Option<crate::plugin_mutation_gate::PluginChangeGuard<'_>> {
    pm.map(|pm| pm.enter_plugin_change())
}

// ---- /api/plugins/reload (api.go) ----

veer_gocompat::go_json_struct! {
    /// Go's `struct{ PluginIDs []string `json:"plugin_ids"` }` of
    /// `/api/plugins/reload`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginReloadRequest ["struct { PluginIDs []string \"json:\\\"plugin_ids\\\"\" }"] {
        pub plugin_ids: GoSlice<String> => "plugin_ids",
    }
}

/// The `/api/plugins/reload` handler of api.go after its method check: an
/// optional `{"plugin_ids":[...]}` body (read only when Content-Length is
/// not 0), the selected catalog updates applied inside the plugin mutation
/// gate, then a synchronous redistribute; audited.
pub fn handle_plugins_reload(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Pm<'_>) {
    let mut plugin_ids: Option<Vec<String>> = None;
    if r.content_length != 0 {
        let mut req = PluginReloadRequest::default();
        if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
            return write_invalid_request_body(w);
        }
        plugin_ids = (!req.plugin_ids.is_nil()).then(|| req.plugin_ids.into_vec());
    }
    let Some(pm) = pm else {
        let store = db.map(|db| db as &dyn RuleStore);
        return write_json(w, 200, &crate::plugin_dataplane::load_plugin_catalog_with_control_registration_and_state(Some(cfg), store));
    };
    let ids_value = || match &plugin_ids {
        Some(ids) => GoValue::Array(ids.iter().map(|id| GoValue::from(id.as_str())).collect()),
        None => GoValue::Nil,
    };
    let _change = pm.enter_plugin_change();
    if let Err(err) = pm.apply_plugin_catalog_update_selection(plugin_ids.as_deref()) {
        let message = format!("{err:#}");
        record_plugin_audit(db, "", "catalog.reload", "api", "error", audit_details([("plugin_ids", ids_value()), ("error", GoValue::from(message.as_str()))]));
        let body: BTreeMap<String, GoValue> = [
            ("error".to_string(), GoValue::from(message.as_str())),
            ("catalog".to_string(), GoValue::dynamic(pm.plugin_catalog_with_config(Some(cfg)))),
        ]
        .into_iter()
        .collect();
        return write_json(w, 500, &body);
    }
    pm.redistribute_workers();
    record_plugin_audit(db, "", "catalog.reload", "api", "success", audit_details([("plugin_ids", ids_value())]));
    write_json(w, 200, &pm.plugin_catalog_with_config(Some(cfg)));
}

// ---- the dispatcher ----

/// Go `handlePluginAPIRoute`: true when the path is a state, resources,
/// actions or logs route (it answered); anything else (assets, fewer than
/// two parts) goes to the asset handler.
pub fn handle_plugin_api_route(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Pm<'_>) -> bool {
    let rest = r.url.path.strip_prefix("/api/plugins/").unwrap_or(&r.url.path).to_string();
    let parts: Vec<String> = rest.trim_matches('/').split('/').map(str::to_string).collect();
    if parts.len() < 2 || parts[1] == "assets" {
        return false;
    }
    let pm = pm.map(|pm| &**pm);
    match parts[1].as_str() {
        "state" => handle_plugin_state_api(w, r, cfg, db, pm, &parts),
        "resources" => handle_plugin_resource_api(w, r, cfg, db, pm, &parts),
        "actions" => handle_plugin_action_api(w, r, cfg, db, pm, &parts),
        "files" => super::plugin_files::handle_plugin_files_api(w, r, cfg, db, pm, &parts),
        "logs" => {
            let query = r.query();
            let get = |key: &str| query.get(key);
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            let resp = crate::plugin_control_logs::handle_plugin_logs_api(&r.method, &get, Some(cfg), db, pm, &parts);
            w.header().set("Content-Type", resp.content_type);
            if resp.content_type.starts_with("text/plain") {
                w.header().set("X-Content-Type-Options", "nosniff");
                w.header().del("Content-Length");
            }
            w.write_header(resp.status);
            let _ = w.write(&resp.body);
        }
        _ => return false,
    }
    true
}

// ---- the catalog of the control API ----

/// Go `externalPluginExists`: whether the catalog has a non-builtin plugin
/// `plugin_id`.
pub fn external_plugin_exists(cfg: Option<&Config>, pm: Option<&ProcessManager>, plugin_id: &str) -> bool {
    let catalog = match pm {
        Some(pm) => pm.plugin_catalog_with_state(cfg).0,
        None => crate::plugin_runtime::load_plugin_catalog(cfg),
    };
    catalog.plugins.iter().any(|plugin| plugin.id() == plugin_id && !plugin.builtin)
}

/// Go `controlAPIPluginCatalog`: the running process's catalog, or one
/// loaded from disk without one (no rescan, no database usage).
pub fn control_api_plugin_catalog(cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>) -> PluginCatalog {
    match pm {
        Some(pm) => pm.plugin_catalog_with_runtime_state(Some(cfg)),
        None => crate::plugin_dataplane::load_plugin_catalog_with_control_registration_and_state(Some(cfg), db.map(|db| db as &dyn RuleStore)),
    }
}

/// Go `pluginStateResponseForID`.
pub fn plugin_state_response_for_id(cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, plugin_id: &str) -> PluginStateResponse {
    let mut catalog = control_api_plugin_catalog(cfg, db, pm);
    if let Some(pm) = pm {
        apply_plugin_catalog_database_usage(&mut catalog, pm.db.as_ref().map(|db| db as &dyn RuleStore));
    }
    match catalog.plugins.iter().find(|plugin| plugin.id() == plugin_id) {
        Some(plugin) => PluginStateResponse { plugin_id: plugin_id.to_string(), enabled: plugin.enabled, plugin: plugin.clone() },
        None => PluginStateResponse { plugin_id: plugin_id.to_string(), enabled: true, ..Default::default() },
    }
}

/// Go `loadedPluginForControlAPI`: an active plugin of the catalog.
pub fn loaded_plugin_for_control_api(cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, plugin_id: &str) -> Option<LoadedPlugin> {
    control_api_plugin_catalog(cfg, db, pm).plugins.into_vec().into_iter().find(|plugin| plugin.id() == plugin_id && plugin.status == PLUGIN_STATUS_ACTIVE)
}

// ---- state ----

/// Go `handlePluginStateAPI`: GET the plugin's state; PUT/POST (plugin
/// admin) stores `enabled`, reconciles the plugins and redistributes.
fn handle_plugin_state_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, parts: &[String]) {
    let Some(db) = db else { return write_error(w, 503, "plugin data store is unavailable") };
    if parts.len() != 2 {
        return crate::gohttp::not_found(w, r);
    }
    let plugin_id = lower_trim(&parts[0]);
    if !plugin_id_matches(&plugin_id) {
        return write_error(w, 404, "plugin not found");
    }
    if plugin_id == BUILTIN_PLUGIN_ID {
        return write_error(w, 403, "built-in plugin cannot be disabled");
    }
    if !external_plugin_exists(Some(cfg), pm, &plugin_id) {
        return write_error(w, 404, "plugin not found");
    }
    match r.method.as_str() {
        "GET" => write_json(w, 200, &plugin_state_response_for_id(cfg, Some(db), pm, &plugin_id)),
        "PUT" | "POST" => {
            if !super::require_plugin_admin_request(w, r, Some(cfg)) {
                return;
            }
            let mut req = PluginStateWriteRequest::default();
            if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
                return write_invalid_request_body(w);
            }
            let Some(enabled) = req.enabled.as_deref().copied() else { return write_error(w, 400, "enabled is required") };
            let _change = enter_plugin_change(pm);
            if let Err(err) = veer_store::set_plugin_enabled(db, &plugin_id, enabled) {
                return write_internal_error(w, &err);
            }
            if let Some(pm) = pm {
                if let (_, Err(err)) = pm.reconcile_plugins_for_runtime_with_error() {
                    let message = format!("{err:#}");
                    record_plugin_audit(Some(db), &plugin_id, "plugin.state", "api", "error", audit_details([("enabled", GoValue::Bool(enabled)), ("error", GoValue::from(message.as_str()))]));
                    let body: BTreeMap<String, GoValue> = [
                        ("error".to_string(), GoValue::from(message.as_str())),
                        ("state".to_string(), GoValue::dynamic(plugin_state_response_for_id(cfg, Some(db), Some(pm), &plugin_id))),
                        ("stored".to_string(), GoValue::Bool(true)),
                    ]
                    .into_iter()
                    .collect();
                    return write_json(w, 503, &body);
                }
                pm.redistribute_workers();
            }
            record_plugin_audit(Some(db), &plugin_id, "plugin.state", "api", "success", audit_details([("enabled", GoValue::Bool(enabled))]));
            write_json(w, 200, &plugin_state_response_for_id(cfg, Some(db), pm, &plugin_id));
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}

// ---- resources ----

/// Go `handlePluginResourceAPI`: `<id>/resources/<res>[/<key>]`; the
/// method must be one the resource allows; writes enter the plugin
/// mutation gate.
fn handle_plugin_resource_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, parts: &[String]) {
    let Some(db) = db else { return write_error(w, 503, "plugin data store is unavailable") };
    if parts.len() < 3 || parts.len() > 4 {
        return crate::gohttp::not_found(w, r);
    }
    let Some((plugin, resource)) = plugin_resource_for_request(w, cfg, db, pm, &parts[0], &parts[2]) else { return };
    let mut record_key = String::new();
    if parts.len() == 4 {
        match plugin_path_token(&parts[3]) {
            Ok(key) => record_key = key,
            Err(err) => return write_error(w, 400, &format!("{err:#}")),
        }
    }
    let _change = if r.method != "GET" { enter_plugin_change(pm) } else { None };
    let deny = |w: &mut ResponseWriter, method: &str| write_error(w, 403, &format!("resource does not allow {method}"));
    match r.method.as_str() {
        "GET" if record_key.is_empty() => {
            if !plugin_resource_allows(&resource, "list") {
                return deny(w, "list");
            }
            handle_list_plugin_records(w, r, db, pm, &plugin, &resource);
        }
        "GET" => {
            if !plugin_resource_allows(&resource, "get") {
                return deny(w, "get");
            }
            handle_get_plugin_record(w, db, pm, &plugin, &resource, &record_key);
        }
        "POST" => {
            if !record_key.is_empty() {
                return crate::gohttp::not_found(w, r);
            }
            if !plugin_resource_allows(&resource, "create") {
                return deny(w, "create");
            }
            handle_create_plugin_record(w, r, db, pm, &plugin, &resource);
        }
        "PUT" => {
            if record_key.is_empty() {
                return crate::gohttp::not_found(w, r);
            }
            if !plugin_resource_allows(&resource, "update") {
                return deny(w, "update");
            }
            handle_update_plugin_record(w, r, db, pm, &plugin, &resource, &record_key);
        }
        "DELETE" => {
            if record_key.is_empty() {
                return crate::gohttp::not_found(w, r);
            }
            if !plugin_resource_allows(&resource, "delete") {
                return deny(w, "delete");
            }
            handle_delete_plugin_record(w, db, pm, &plugin, &resource, &record_key);
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}

/// Go `pluginResourceForRequest`: the active plugin and its resource, or
/// the 404 already written.
fn plugin_resource_for_request(
    w: &mut ResponseWriter,
    cfg: &Config,
    db: &Db,
    pm: Option<&ProcessManager>,
    plugin_id: &str,
    resource_id: &str,
) -> Option<(LoadedPlugin, PluginResource)> {
    let plugin_id = lower_trim(plugin_id);
    let resource_id = lower_trim(resource_id);
    if !plugin_id_matches(&plugin_id) || !plugin_token_matches(&resource_id) {
        write_error(w, 404, "not found");
        return None;
    }
    let Some(plugin) = loaded_plugin_for_control_api(cfg, Some(db), pm, &plugin_id) else {
        write_error(w, 404, "plugin not found");
        return None;
    };
    match plugin.resources.iter().find(|resource| resource.id == resource_id).cloned() {
        Some(resource) => Some((plugin, resource)),
        None => {
            write_error(w, 404, "resource not found");
            None
        }
    }
}

/// Go `pluginActionForRequest`.
fn plugin_action_for_request(
    w: &mut ResponseWriter,
    cfg: &Config,
    db: &Db,
    pm: Option<&ProcessManager>,
    plugin_id: &str,
    action_id: &str,
) -> Option<(LoadedPlugin, PluginAction)> {
    let plugin_id = lower_trim(plugin_id);
    let action_id = lower_trim(action_id);
    if !plugin_id_matches(&plugin_id) || !plugin_token_matches(&action_id) {
        write_error(w, 404, "not found");
        return None;
    }
    let Some(plugin) = loaded_plugin_for_control_api(cfg, Some(db), pm, &plugin_id) else {
        write_error(w, 404, "plugin not found");
        return None;
    };
    match plugin.actions.iter().find(|action| action.id == action_id).cloned() {
        Some(action) => Some((plugin, action)),
        None => {
            write_error(w, 404, "action not found");
            None
        }
    }
}

/// Go `pluginRuntimeStatusResponseFromStore`.
pub fn plugin_runtime_status_response_from_store(item: Option<&veer_store::PluginRuntimeStatus>) -> Option<Box<PluginRuntimeStatusResponse>> {
    let item = item?;
    Some(Box::new(PluginRuntimeStatusResponse {
        target_type: item.target_type.clone(),
        target_id: item.target_id.clone(),
        status: item.status.clone(),
        revision: item.revision,
        applied_revision: item.applied_revision,
        last_error: item.last_error.clone(),
        updated_at: item.updated_at.clone(),
    }))
}

/// Go `pluginRecordResponseFromStore`: the data redacted.
pub fn plugin_record_response_from_store(item: &PluginRecord, resource: &PluginResource) -> PluginRecordResponse {
    PluginRecordResponse {
        id: item.id,
        key: item.record_key.clone(),
        data: RawJson::new(redact_plugin_resource_data(&item.data_json, resource)),
        enabled: item.enabled,
        revision: item.revision,
        created_at: item.created_at.clone(),
        updated_at: item.updated_at.clone(),
        ..Default::default()
    }
}

fn runtime_status(db: &dyn RuleStore, plugin_id: &str, target_type: &str, target_id: &str) -> Result<Option<veer_store::PluginRuntimeStatus>> {
    veer_store::plugin_runtime_status_or_nil(db, plugin_id, target_type, target_id)
}

/// Go `handleListPluginRecords`.
fn handle_list_plugin_records(w: &mut ResponseWriter, r: &Request, db: &Db, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource) {
    let page = match plugin_record_list_page_from_query(&r.query()) {
        Ok(page) => page,
        Err(err) => return write_error(w, 400, &format!("{err:#}")),
    };
    let total = match veer_store::count_plugin_records(db, plugin.id(), &resource.id) {
        Ok(total) => total,
        Err(err) => return write_internal_error(w, &err),
    };
    let records = match veer_store::get_plugin_records_page(db, plugin.id(), &resource.id, page.limit, page.offset) {
        Ok(records) => records,
        Err(err) => return write_internal_error(w, &err),
    };
    let records = match decrypt_plugin_records_for_request(db, pm, records, resource) {
        Ok(records) => records,
        Err(err) => return write_internal_error(w, &err),
    };
    let status = match runtime_status(db, plugin.id(), "resource", &resource.id) {
        Ok(status) => status,
        Err(err) => return write_internal_error(w, &err),
    };
    let out: Vec<PluginRecordResponse> = records.iter().map(|item| plugin_record_response_from_store(item, resource)).collect();
    let has_more = page.offset + (out.len() as i64) < total;
    write_json(
        w,
        200,
        &PluginRecordsResponse {
            plugin_id: plugin.id().to_string(),
            resource_id: resource.id.clone(),
            records: out.into(),
            total,
            limit: page.limit,
            offset: page.offset,
            has_more,
            runtime_status: plugin_runtime_status_response_from_store(status.as_ref()),
        },
    );
}

/// Go `handleGetPluginRecord`.
fn handle_get_plugin_record(w: &mut ResponseWriter, db: &Db, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource, record_key: &str) {
    let item = match veer_store::get_plugin_record(db, plugin.id(), &resource.id, record_key) {
        Ok(item) => item,
        Err(err) if is_no_rows(&err) => return write_error(w, 404, "record not found"),
        Err(err) => return write_internal_error(w, &err),
    };
    match decrypt_plugin_record_for_request(db, pm, item, resource) {
        Ok(item) => write_json(w, 200, &plugin_record_response_from_store(&item, resource)),
        Err(err) => write_internal_error(w, &err),
    }
}

/// Go `decodePluginRecordWriteRequest`: `data` is required.
fn decode_plugin_record_write_request(w: &mut ResponseWriter, r: &mut Request) -> Option<PluginRecordWriteRequest> {
    let mut req = PluginRecordWriteRequest::default();
    if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
        write_invalid_request_body(w);
        return None;
    }
    if req.data.is_empty() {
        write_error(w, 400, "data is required");
        return None;
    }
    Some(req)
}

fn publish_resource_changed(pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource, operation: &str, key: &str, revision: Option<i64>) {
    let Some(pm) = pm else { return };
    let mut payload: BTreeMap<String, GoValue> = [
        ("plugin_id".to_string(), GoValue::from(plugin.id())),
        ("resource_id".to_string(), GoValue::from(resource.id.as_str())),
        ("operation".to_string(), GoValue::from(operation)),
        ("key".to_string(), GoValue::from(key)),
    ]
    .into_iter()
    .collect();
    if let Some(revision) = revision {
        payload.insert("revision".to_string(), GoValue::Int(revision));
    }
    pm.publish_plugin_system_event(PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED, plugin.id(), &resource.id, &GoValue::Object(payload));
}

/// Go `handleCreatePluginRecord`: 201 with the record and the runtime
/// status, 500 when the runtime apply failed (the record stays).
fn handle_create_plugin_record(w: &mut ResponseWriter, r: &mut Request, db: &Db, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource) {
    let Some(req) = decode_plugin_record_write_request(w, r) else { return };
    let mut record_key = go_trim_space(&req.key).to_string();
    if record_key.is_empty() {
        record_key = new_plugin_record_key();
    } else {
        match plugin_path_token(&record_key) {
            Ok(key) => record_key = key,
            Err(err) => return write_error(w, 400, &format!("{err:#}")),
        }
    }
    let data_json = match plugin_record_data_json(req.data.as_bytes(), resource) {
        Ok(data) => data,
        Err(err) => return write_error(w, 400, &format!("{err:#}")),
    };
    let stored_data_json = match encrypt_plugin_record_data_for_request(db, pm, plugin.id(), resource, &record_key, &data_json) {
        Ok(data) => data,
        Err(err) => return write_internal_error(w, &err),
    };
    let enabled = req.enabled.as_deref().copied().unwrap_or(true);
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = veer_store::ensure_plugin_resource_mutation_allowed(&tx, plugin.id(), &resource.id) {
        return write_plugin_resource_mutation_error(w, &err);
    }
    let count = match veer_store::count_plugin_records(&tx, plugin.id(), &resource.id) {
        Ok(count) => count,
        Err(err) => return write_internal_error(w, &err),
    };
    if count >= plugin_resource_max_records(resource) {
        return write_error(w, 409, "resource record limit reached");
    }
    let item = PluginRecord {
        plugin_id: plugin.id().to_string(),
        resource_id: resource.id.clone(),
        record_key: record_key.clone(),
        data_json: stored_data_json,
        enabled,
        ..Default::default()
    };
    if let Err(err) = ensure_plugin_record_storage_quota(Some(&tx), plugin.id(), None, &item, &plugin_resource_limits_for_process_manager(pm)) {
        return write_error(w, 507, &format!("{err:#}"));
    }
    if let Err(err) = veer_store::add_plugin_record(&tx, &item) {
        if veer_store::sqlite_unique_constraint_index_name(&err) == veer_store::CONSTRAINT_INDEX_PLUGIN_RECORD_KEY {
            return write_error(w, 409, "record key already exists");
        }
        return write_internal_error(w, &err);
    }
    if let Err(err) = mark_plugin_resource_mutation(&tx, plugin, resource) {
        return write_internal_error(w, &err);
    }
    let created = match veer_store::get_plugin_record(&tx, plugin.id(), &resource.id, &record_key) {
        Ok(created) => created,
        Err(err) => return write_internal_error(w, &err),
    };
    let created = match decrypt_plugin_record_for_request(db, pm, created, resource) {
        Ok(created) => created,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    publish_resource_changed(pm, plugin, resource, "create", &record_key, Some(created.revision));
    let resp = plugin_record_mutation_response(db, pm, plugin, resource, &created);
    let status = if resp.runtime_error.is_empty() { 201 } else { 500 };
    write_json(w, status, &resp);
}

/// Go `handleUpdatePluginRecord`: secret fields left out or `__redacted__`
/// keep their stored values; an unchanged record whose runtime status is
/// not an error is a no-op 200.
fn handle_update_plugin_record(
    w: &mut ResponseWriter,
    r: &mut Request,
    db: &Db,
    pm: Option<&ProcessManager>,
    plugin: &LoadedPlugin,
    resource: &PluginResource,
    record_key: &str,
) {
    let Some(req) = decode_plugin_record_write_request(w, r) else { return };
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = veer_store::ensure_plugin_resource_mutation_allowed(&tx, plugin.id(), &resource.id) {
        return write_plugin_resource_mutation_error(w, &err);
    }
    let stored_existing = match veer_store::get_plugin_record(&tx, plugin.id(), &resource.id, record_key) {
        Ok(existing) => existing,
        Err(err) if is_no_rows(&err) => return write_error(w, 404, "record not found"),
        Err(err) => return write_internal_error(w, &err),
    };
    let existing = match decrypt_plugin_record_for_request(db, pm, stored_existing.clone(), resource) {
        Ok(existing) => existing,
        Err(err) => return write_internal_error(w, &err),
    };
    let data_json = match plugin_record_data_json_for_update(req.data.as_bytes(), resource, &existing.data_json) {
        Ok(data) => data,
        Err(err) => return write_error(w, 400, &format!("{err:#}")),
    };
    let enabled = req.enabled.as_deref().copied().unwrap_or(existing.enabled);
    if existing.data_json == data_json && existing.enabled == enabled {
        let status = match runtime_status(&tx, plugin.id(), "resource", &resource.id) {
            Ok(status) => status,
            Err(err) => return write_internal_error(w, &err),
        };
        if let Some(status) = status.as_ref().filter(|status| status.status != "error") {
            let mut resp = plugin_record_response_from_store(&existing, resource);
            resp.runtime_status = plugin_runtime_status_response_from_store(Some(status));
            return write_json(w, 200, &resp);
        }
    }
    let mut item = PluginRecord {
        plugin_id: plugin.id().to_string(),
        resource_id: resource.id.clone(),
        record_key: record_key.to_string(),
        data_json,
        enabled,
        ..Default::default()
    };
    item.data_json = match encrypt_plugin_record_data_for_request(db, pm, plugin.id(), resource, record_key, &item.data_json) {
        Ok(data) => data,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = ensure_plugin_record_storage_quota(Some(&tx), plugin.id(), Some(&stored_existing), &item, &plugin_resource_limits_for_process_manager(pm)) {
        return write_error(w, 507, &format!("{err:#}"));
    }
    if let Err(err) = veer_store::update_plugin_record(&tx, &item) {
        if is_no_rows(&err) {
            return write_error(w, 404, "record not found");
        }
        return write_internal_error(w, &err);
    }
    if let Err(err) = mark_plugin_resource_mutation(&tx, plugin, resource) {
        return write_internal_error(w, &err);
    }
    let updated = match veer_store::get_plugin_record(&tx, plugin.id(), &resource.id, record_key) {
        Ok(updated) => updated,
        Err(err) => return write_internal_error(w, &err),
    };
    let updated = match decrypt_plugin_record_for_request(db, pm, updated, resource) {
        Ok(updated) => updated,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    publish_resource_changed(pm, plugin, resource, "update", record_key, Some(updated.revision));
    let resp = plugin_record_mutation_response(db, pm, plugin, resource, &updated);
    let status = if resp.runtime_error.is_empty() { 200 } else { 500 };
    write_json(w, status, &resp);
}

/// Go `handleDeletePluginRecord`: `{"status":"deleted","runtime_status":...}`
/// (a map: keys sorted), plus the errors when the runtime apply failed.
fn handle_delete_plugin_record(w: &mut ResponseWriter, db: &Db, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource, record_key: &str) {
    let tx = match db.begin() {
        Ok(tx) => tx,
        Err(err) => return write_internal_error(w, &err),
    };
    if let Err(err) = veer_store::ensure_plugin_resource_mutation_allowed(&tx, plugin.id(), &resource.id) {
        return write_plugin_resource_mutation_error(w, &err);
    }
    if let Err(err) = veer_store::delete_plugin_record(&tx, plugin.id(), &resource.id, record_key) {
        if is_no_rows(&err) {
            return write_error(w, 404, "record not found");
        }
        return write_internal_error(w, &err);
    }
    if let Err(err) = mark_plugin_resource_mutation(&tx, plugin, resource) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = tx.commit() {
        return write_internal_error(w, &err);
    }
    publish_resource_changed(pm, plugin, resource, "delete", record_key, None);
    let (status, runtime_err) = apply_plugin_resource_runtime_update_status(db, pm, plugin, resource);
    let status_value = match status {
        Some(status) => GoValue::dynamic(*status),
        None => GoValue::Nil,
    };
    let mut body: BTreeMap<String, GoValue> =
        [("status".to_string(), GoValue::from("deleted")), ("runtime_status".to_string(), status_value)].into_iter().collect();
    match runtime_err {
        Some(err) => {
            let message = format!("{err:#}");
            body.insert("error".to_string(), GoValue::from(message.as_str()));
            body.insert("runtime_error".to_string(), GoValue::from(message.as_str()));
            write_json(w, 500, &body);
        }
        None => write_json(w, 200, &body),
    }
}

/// Go `writePluginResourceMutationError`: 409 while a migration is
/// pending, else 500.
fn write_plugin_resource_mutation_error(w: &mut ResponseWriter, err: &anyhow::Error) {
    let status = if plugin_resource_migration_error_is_pending(err) { 409 } else { 500 };
    write_error(w, status, &format!("{err:#}"));
}

/// Go `pluginRecordMutationResponse`: the record with the runtime apply's
/// status and error.
fn plugin_record_mutation_response(db: &Db, pm: Option<&ProcessManager>, plugin: &LoadedPlugin, resource: &PluginResource, item: &PluginRecord) -> PluginRecordResponse {
    let mut resp = plugin_record_response_from_store(item, resource);
    let (status, err) = apply_plugin_resource_runtime_update_status(db, pm, plugin, resource);
    resp.runtime_status = status;
    if let Some(err) = err {
        resp.runtime_error = format!("{err:#}");
        resp.error = resp.runtime_error.clone();
    }
    resp
}

/// Go `applyPluginResourceRuntimeUpdateStatus`: the runtime apply and the
/// resource's status row afterwards.
fn apply_plugin_resource_runtime_update_status(
    db: &Db,
    pm: Option<&ProcessManager>,
    plugin: &LoadedPlugin,
    resource: &PluginResource,
) -> (Option<Box<PluginRuntimeStatusResponse>>, Option<anyhow::Error>) {
    let runtime_err = apply_plugin_resource_runtime_update(db, pm, plugin, resource).err();
    match runtime_status(db, plugin.id(), "resource", &resource.id) {
        Ok(status) => (plugin_runtime_status_response_from_store(status.as_ref()), runtime_err),
        Err(status_err) => match runtime_err {
            Some(runtime_err) => (None, Some(anyhow!("{runtime_err:#}; load runtime status: {status_err:#}"))),
            None => (None, Some(status_err)),
        },
    }
}

// ---- actions ----

/// Go `handlePluginActionAPI`: POST `<id>/actions/<action>` with
/// `{"payload":...}` (default `{}`) checked against the action's schema; a
/// runtime query answers its result, other actions record a runtime
/// status and apply.
fn handle_plugin_action_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Config, db: Option<&Db>, pm: Option<&ProcessManager>, parts: &[String]) {
    let Some(db) = db else { return write_error(w, 503, "plugin data store is unavailable") };
    if parts.len() != 3 {
        return crate::gohttp::not_found(w, r);
    }
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some((plugin, action)) = plugin_action_for_request(w, cfg, db, pm, &parts[0], &parts[2]) else { return };
    // Read-only mode: a runtime query runs; an action the plugin decides
    // itself runs with the flag; anything else is refused before it is
    // recorded.
    let read_only = crate::api_read_only::api_request_read_only(r);
    if read_only && action.runtime_update != "runtime_query" && action.read_only != crate::plugin_manifest::PLUGIN_ACTION_READ_ONLY_PLUGIN {
        return crate::api_read_only::write_read_only_refusal(w);
    }
    let call = crate::plugin_control_runtime::PluginCallRequest {
        source: crate::api_read_only::api_call_source(r).map(|source| source.source.clone()).unwrap_or_else(|| "api".to_string()),
        read_only,
    };
    let mut req = PluginActionRequest::default();
    if decode_json_request_body(w, r, &mut req, API_JSON_BODY_MAX_BYTES).is_err() {
        return write_invalid_request_body(w);
    }
    let payload: Vec<u8> = if req.payload.is_empty() { b"{}".to_vec() } else { req.payload.as_bytes().to_vec() };
    if let Err(err) = validate_plugin_action_request(&action, &payload) {
        return write_error(w, 400, &format!("{err:#}"));
    }
    let response = |status: &str| PluginActionResponse {
        plugin_id: plugin.id().to_string(),
        action_id: action.id.clone(),
        status: status.to_string(),
        runtime_update: action.runtime_update.clone(),
        ..Default::default()
    };
    if action.runtime_update == "runtime_query" {
        return match crate::plugin_control_runtime::with_plugin_call_request(call, || query_plugin_action_runtime(pm, &plugin, &action, &payload)) {
            Ok(result) => write_json(w, 200, &PluginActionResponse { result, ..response("completed") }),
            Err(err) => {
                let message = format!("{err:#}");
                write_json(w, 500, &PluginActionResponse { runtime_error: message.clone(), error: message, ..response("error") })
            }
        };
    }
    let _change = enter_plugin_change(pm);
    let action_status = if action.runtime_update == "none" || action.runtime_update.is_empty() { "completed" } else { "pending" };
    if let Err(err) = veer_store::upsert_plugin_runtime_status(
        db,
        veer_store::PluginRuntimeStatus {
            plugin_id: plugin.id().to_string(),
            target_type: "action".into(),
            target_id: action.id.clone(),
            status: action_status.into(),
            last_error: String::new(),
            ..Default::default()
        },
    ) {
        return write_internal_error(w, &err);
    }
    if let Err(err) = crate::plugin_control_runtime::with_plugin_call_request(call, || apply_plugin_action_runtime_update(db, pm, &plugin, &action, &payload)) {
        let _ = mark_plugin_runtime_error(db, plugin.id(), "action", &action.id, &err);
        let status = match runtime_status(db, plugin.id(), "action", &action.id) {
            Ok(status) => status,
            Err(status_err) => return write_error(w, 500, &format!("{err:#}; load runtime status: {status_err:#}")),
        };
        let message = format!("{err:#}");
        return write_json(
            w,
            500,
            &PluginActionResponse {
                runtime_status: plugin_runtime_status_response_from_store(status.as_ref()),
                runtime_error: message.clone(),
                error: message,
                ..response("error")
            },
        );
    }
    let status = match runtime_status(db, plugin.id(), "action", &action.id) {
        Ok(status) => status,
        Err(err) => return write_internal_error(w, &err),
    };
    write_json(w, 200, &PluginActionResponse { runtime_status: plugin_runtime_status_response_from_store(status.as_ref()), ..response("completed") });
}

// ---- record helpers ----

/// Go `pluginRecordListPage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginRecordListPage {
    pub limit: i64,
    pub offset: i64,
}

/// Go `pluginRecordListPageFromQuery`.
pub fn plugin_record_list_page_from_query(values: &Values) -> Result<PluginRecordListPage> {
    let (limit, has_limit) = plugin_record_list_int_param(values, "limit")?;
    let (offset, has_offset) = plugin_record_list_int_param(values, "offset")?;
    normalize_plugin_record_list_page(limit, has_limit, offset, has_offset)
}

/// Go `pluginRecordListIntParam`: the last value of `name`; present but
/// empty or not an integer is an error.
pub fn plugin_record_list_int_param(values: &Values, name: &str) -> Result<(i64, bool)> {
    let Some(raw_values) = values.0.get(name) else { return Ok((0, false)) };
    let raw = raw_values.last().map(|value| go_trim_space(value).to_string()).unwrap_or_default();
    if raw.is_empty() {
        return Err(anyhow!("{name} must be an integer"));
    }
    match veer_gocompat::strconv::atoi(&raw) {
        Ok(value) => Ok((value, true)),
        Err(_) => Err(anyhow!("{name} must be an integer")),
    }
}

/// Go `normalizePluginRecordListPage`.
pub fn normalize_plugin_record_list_page(limit: i64, has_limit: bool, offset: i64, has_offset: bool) -> Result<PluginRecordListPage> {
    let limit = if has_limit { limit } else { PLUGIN_RESOURCE_LIST_DEFAULT_LIMIT };
    let offset = if has_offset { offset } else { 0 };
    if limit <= 0 || limit > PLUGIN_RESOURCE_LIST_HARD_LIMIT {
        return Err(anyhow!("limit must be between 1 and {PLUGIN_RESOURCE_LIST_HARD_LIMIT}"));
    }
    if offset < 0 {
        return Err(anyhow!("offset must be >= 0"));
    }
    Ok(PluginRecordListPage { limit, offset })
}

/// Go `pluginPathToken`: a path-unescaped, lower-cased token.
pub fn plugin_path_token(value: &str) -> Result<String> {
    let decoded = crate::gohttp::url::path_unescape(go_trim_space(value)).map_err(|_| anyhow!("invalid path token"))?;
    let decoded = lower_trim(&decoded);
    if !plugin_token_matches(&decoded) {
        return Err(anyhow!("token must match {PLUGIN_TOKEN_PATTERN}"));
    }
    Ok(decoded)
}

/// Go `newPluginRecordKey`: `rec_` and 16 random hex digits.
pub fn new_plugin_record_key() -> String {
    let mut b = [0u8; 8];
    if getrandom::fill(&mut b).is_ok() {
        return format!("rec_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    }
    format!("rec_{}", format_base36(veer_gocompat::time::GoTime::now().unix_nano()))
}

/// Go `strconv.FormatInt(n, 36)`.
fn format_base36(n: i64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut value = n.unsigned_abs();
    let mut out = Vec::new();
    loop {
        out.push(DIGITS[(value % 36) as usize]);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    if n < 0 {
        out.push(b'-');
    }
    out.reverse();
    String::from_utf8(out).expect("ascii")
}

/// Go `canonicalPluginRecordJSON`: `json.Marshal` of the `UseNumber`
/// decode (sorted keys, HTML-escaped, numbers as written).
pub fn canonical_plugin_record_json(raw: &[u8]) -> Result<String> {
    if raw.is_empty() {
        return Err(anyhow!("data is required"));
    }
    if !json::valid(raw) {
        return Err(anyhow!("data must be valid json"));
    }
    let mut decoder = json::Decoder::new(raw);
    decoder.use_number();
    let mut value = GoValue::Nil;
    if decoder.decode(&mut value).is_err() {
        return Err(anyhow!("data must be valid json"));
    }
    let out = json::marshal(&value).map_err(|err| anyhow!("marshal json: {err}"))?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Go `pluginResourceMaxRecordBytes`.
pub fn plugin_resource_max_record_bytes(resource: &PluginResource) -> i64 {
    if resource.max_record_bytes <= 0 {
        PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES
    } else {
        resource.max_record_bytes
    }
}

/// Go `pluginResourceMaxRecords`.
pub fn plugin_resource_max_records(resource: &PluginResource) -> i64 {
    if resource.max_records <= 0 {
        PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS
    } else {
        resource.max_records
    }
}

/// Go `pluginRecordDataJSON`: canonical, within `max_record_bytes`,
/// matching the resource schema.
pub fn plugin_record_data_json(raw: &[u8], resource: &PluginResource) -> Result<String> {
    if raw.is_empty() {
        return Err(anyhow!("data is required"));
    }
    let out = canonical_plugin_record_json(raw)?;
    if out.len() as i64 > plugin_resource_max_record_bytes(resource) {
        return Err(anyhow!("data exceeds resource max_record_bytes"));
    }
    crate::plugin_resource_schema::validate_plugin_resource_data(resource, out.as_bytes())?;
    Ok(out)
}

/// Go `pluginRecordDataJSONForUpdate`: the update with the stored secrets
/// it omits or redacts kept.
pub fn plugin_record_data_json_for_update(raw: &[u8], resource: &PluginResource, existing_data_json: &str) -> Result<String> {
    let data_json = plugin_record_data_json(raw, resource)?;
    if resource.secret_fields.is_empty() {
        return Ok(data_json);
    }
    let (merged, changed) = crate::plugin_secret_fields::merge_plugin_secret_fields_for_update(data_json.as_bytes(), existing_data_json.as_bytes(), resource)?;
    if !changed {
        return Ok(data_json);
    }
    plugin_record_data_json(&merged, resource)
}

/// Go `redactPluginResourceData`.
pub use crate::plugin_secret_fields::redact_plugin_resource_data;

/// Go `validatePluginActionRequest` (plugin_action_schema.go).
pub use crate::plugin_action_schema::validate_plugin_action_request;

/// Go `pluginResourceAllows`.
pub fn plugin_resource_allows(resource: &PluginResource, method: &str) -> bool {
    let method = lower_trim(method);
    resource.methods.iter().any(|value| *value == method)
}

/// Go `pluginResourceControlAllows`: the control methods when declared,
/// else the HTTP methods.
pub fn plugin_resource_control_allows(resource: &PluginResource, method: &str) -> bool {
    if resource.control_methods.is_empty() {
        return plugin_resource_allows(resource, method);
    }
    let method = lower_trim(method);
    resource.control_methods.iter().any(|value| *value == method)
}

/// Go `pluginActionMaxPayloadBytes`.
pub fn plugin_action_max_payload_bytes(action: &PluginAction) -> i64 {
    if action.max_payload_bytes <= 0 {
        return crate::plugin_runtime::PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES;
    }
    action.max_payload_bytes
}
