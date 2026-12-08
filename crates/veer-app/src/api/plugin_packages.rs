//! Port of internal/app/api_plugin_packages.go: the package routes (stage a
//! signed package, apply, apply a batch, history, provenance, probations
//! and their groups, rollback, uninstall), the trust keys and
//! `lockPluginPackageOperations`. Every route holds the package operations
//! lock and opens the package manager (which recovers interrupted
//! operations first); failures are audited.

use std::sync::Arc;

use veer_gocompat::json::GoValue;
use veer_gocompat::strings::to_lower;
use veer_store::Db;

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::support::{write_error, write_internal_error, write_invalid_request_body, Pm};
use super::write_json;
use crate::api_request::{decode_json_request_body, API_JSON_BODY_MAX_BYTES};
use crate::config::go_trim_space;
use crate::gohttp::{Request, ResponseWriter};
use crate::gosync::{Mutex, MutexGuard};
use crate::model::{
    Config, PluginPackageApplyRequest, PluginPackageBatchApplyRequest, PluginPackageProbation, PluginPackageProbationGroup, PluginPackageProvenanceStatus,
    PluginPackageRollbackRequest, PluginPackageUninstallRequest, PluginTrustKeyRequest,
};
use crate::plugin_manifest::pending::{plugin_id_matches, reserved_builtin_plugin_id};
use crate::plugin_package_container::PLUGIN_PACKAGE_MAX_CONTAINER_BYTES;
use crate::plugin_package_stage::validate_plugin_package_id;
use crate::plugin_package_trust::{new_plugin_package_manager, PluginPackageManager};
use crate::procmgr::ProcessManager;

static PLUGIN_PACKAGE_FALLBACK_MU: Mutex<()> = Mutex::new(());

/// Go `lockPluginPackageOperations`: the ProcessManager's package mutex, or
/// a process-wide one without a manager. Blocking threads only.
pub fn lock_plugin_package_operations(pm: Option<&ProcessManager>) -> MutexGuard<'_, ()> {
    match pm {
        Some(pm) => pm.plugin_package_mu.lock(),
        None => PLUGIN_PACKAGE_FALLBACK_MU.lock(),
    }
}

veer_gocompat::go_json_struct! {
    /// Go's `struct{ ID string `json:"id"` }` of the trust and repository
    /// deletes.
    #[derive(Debug, Clone, Default)]
    pub struct PluginIdRequest ["struct { ID string \"json:\\\"id\\\"\" }"] {
        pub id: String => "id",
    }
}

fn lower_trim(value: &str) -> String {
    go_trim_space(&to_lower(value)).to_string()
}

/// Go `newPluginPackageManager(cfg, db, pm)` for a handler: the 500 is
/// written when it fails.
pub(super) fn package_manager<'a>(w: &mut ResponseWriter, cfg: &Arc<Config>, db: Option<&Db>, pm: Option<&'a ProcessManager>) -> Option<PluginPackageManager<'a>> {
    match new_plugin_package_manager(Some(Arc::clone(cfg)), db.cloned(), pm) {
        Ok(manager) => Some(manager),
        Err(err) => {
            write_internal_error(w, &err);
            None
        }
    }
}

/// Decodes a strict JSON body, or writes Go's 400.
pub(super) fn decode_body<T: veer_gocompat::json::Unmarshal + Default>(w: &mut ResponseWriter, r: &mut Request) -> Option<T> {
    let mut request = T::default();
    if decode_json_request_body(w, r, &mut request, API_JSON_BODY_MAX_BYTES).is_err() {
        write_invalid_request_body(w);
        return None;
    }
    Some(request)
}

/// Go `handlePluginPackageStageAPI`: the raw package body (at most
/// `pluginPackageMaxContainerBytes`), 201 with the stage.
pub fn handle_plugin_package_stage_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    if r.content_length > PLUGIN_PACKAGE_MAX_CONTAINER_BYTES {
        return write_error(w, 413, &format!("plugin package exceeds {PLUGIN_PACKAGE_MAX_CONTAINER_BYTES} bytes"));
    }
    for header in ["X-Veer-Plugin-Signer", "X-Veer-Plugin-Public-Key", "X-Veer-Plugin-Signature"] {
        if !go_trim_space(r.header.get(header)).is_empty() {
            return write_error(w, 400, "detached plugin signatures are not supported; upload a signed .veerpkg package");
        }
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    r.body.limit(PLUGIN_PACKAGE_MAX_CONTAINER_BYTES + 1);
    let mut deferred_relationships = false;
    let raw = go_trim_space(&r.query().get("defer_relationships")).to_string();
    if !raw.is_empty() {
        if raw != "true" && raw != "false" {
            return write_error(w, 400, "defer_relationships must be true or false");
        }
        deferred_relationships = raw == "true";
    }
    match manager.stage_with_deferred_relationships(&mut r.body, deferred_relationships) {
        Ok(stage) => write_json(w, 201, &stage),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(db, "", "package.stage", "api", "error", audit_details([("error", GoValue::from(message.as_str()))]));
            write_error(w, 400, &message);
        }
    }
}

/// Go `handlePluginPackageApplyAPI`: 409 with the error.
pub fn handle_plugin_package_apply_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginPackageApplyRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.apply_stage(&request) {
        Ok(result) => write_json(w, 200, &result),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                "",
                "package.apply",
                "api",
                "error",
                audit_details([("stage_id", GoValue::from(request.stage_id.as_str())), ("error", GoValue::from(message.as_str()))]),
            );
            write_error(w, 409, &message);
        }
    }
}

/// Go `handlePluginPackageBatchApplyAPI`: 409 with the error.
pub fn handle_plugin_package_batch_apply_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginPackageBatchApplyRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.apply_batch(&request) {
        Ok(result) => write_json(w, 200, &result),
        Err(err) => {
            let message = format!("{err:#}");
            let stage_ids: Vec<GoValue> = request.stages.iter().map(|stage| GoValue::from(stage.stage_id.as_str())).collect();
            record_plugin_audit(db, "", "package.batch_apply", "api", "error", audit_details([("stage_ids", GoValue::Array(stage_ids)), ("error", GoValue::from(message.as_str()))]));
            write_error(w, 409, &message);
        }
    }
}

/// Go `handlePluginPackageHistoryAPI`: 400 with the manager's error.
pub fn handle_plugin_package_history_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let plugin_id = lower_trim(&r.query().get("plugin_id"));
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.list_history(&plugin_id) {
        Ok(history) => write_json(w, 200, &history),
        Err(err) => write_error(w, 400, &format!("{err:#}")),
    }
}

fn valid_optional_plugin_id(plugin_id: &str) -> bool {
    plugin_id.is_empty() || plugin_id_matches(plugin_id) && !reserved_builtin_plugin_id(plugin_id)
}

/// Go `handlePluginPackageProvenanceAPI`: every installed package's
/// provenance, or the one of `plugin_id`.
pub fn handle_plugin_package_provenance_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let plugin_id = lower_trim(&r.query().get("plugin_id"));
    if !valid_optional_plugin_id(&plugin_id) {
        return write_error(w, 400, "invalid plugin id");
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    let mut statuses: Vec<PluginPackageProvenanceStatus> = match manager.list_plugin_package_provenance() {
        Ok(statuses) => statuses,
        Err(err) => return write_internal_error(w, &err),
    };
    if !plugin_id.is_empty() {
        statuses = statuses.into_iter().filter(|status| status.plugin_package_provenance__plugin_id == plugin_id).take(1).collect();
    }
    write_json(w, 200, &statuses);
}

/// Go `handlePluginPackageProbationsAPI`.
pub fn handle_plugin_package_probations_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let plugin_id = lower_trim(&r.query().get("plugin_id"));
    if !valid_optional_plugin_id(&plugin_id) {
        return write_error(w, 400, "invalid plugin id");
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    let mut probations: Vec<PluginPackageProbation> = match manager.list_probations() {
        Ok(probations) => probations,
        Err(err) => return write_internal_error(w, &err),
    };
    if !plugin_id.is_empty() {
        probations = probations.into_iter().filter(|probation| probation.plugin_id == plugin_id).take(1).collect();
    }
    write_json(w, 200, &probations);
}

/// Go `handlePluginPackageProbationGroupsAPI`: the groups, optionally the
/// one of `group_id` and those with a member `plugin_id`.
pub fn handle_plugin_package_probation_groups_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let query = r.query();
    let group_id = lower_trim(&query.get("group_id"));
    let plugin_id = lower_trim(&query.get("plugin_id"));
    if !group_id.is_empty() && validate_plugin_package_id(&group_id).is_err() {
        return write_error(w, 400, "invalid probation group id");
    }
    if !valid_optional_plugin_id(&plugin_id) {
        return write_error(w, 400, "invalid plugin id");
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    let groups: Vec<PluginPackageProbationGroup> = match manager.list_probation_groups() {
        Ok(groups) => groups,
        Err(err) => return write_internal_error(w, &err),
    };
    let filtered: Vec<PluginPackageProbationGroup> = groups
        .into_iter()
        .filter(|group| group_id.is_empty() || group.id == group_id)
        .filter(|group| plugin_id.is_empty() || group.members.iter().any(|member| member.plugin_id == plugin_id))
        .collect();
    write_json(w, 200, &filtered);
}

/// Go `handlePluginPackageRollbackAPI`: 201 with the rollback stage, 409
/// with the error.
pub fn handle_plugin_package_rollback_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginPackageRollbackRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.prepare_rollback(&request) {
        Ok(stage) => write_json(w, 201, &stage),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "package.rollback_stage",
                "api",
                "error",
                audit_details([("history_id", GoValue::from(request.history_id.as_str())), ("error", GoValue::from(message.as_str()))]),
            );
            write_error(w, 409, &message);
        }
    }
}

/// Go `handlePluginPackageUninstallAPI`: 409 with the error.
pub fn handle_plugin_package_uninstall_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginPackageUninstallRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.uninstall(&request) {
        Ok(result) => write_json(w, 200, &result),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "package.uninstall",
                "api",
                "error",
                audit_details([("purge_data", GoValue::Bool(request.purge_data)), ("error", GoValue::from(message.as_str()))]),
            );
            write_error(w, 409, &message);
        }
    }
}

/// Go `handlePluginTrustAPI`: GET the keys; POST adds one (201, plugin
/// admin), DELETE revokes one (plugin admin).
pub fn handle_plugin_trust_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" && !super::require_plugin_admin_request(w, r, Some(cfg)) {
        return;
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match r.method.as_str() {
        "GET" => match manager.list_trust_keys() {
            Ok(keys) => write_json(w, 200, &keys),
            Err(err) => write_internal_error(w, &err),
        },
        "POST" => {
            let Some(request) = decode_body::<PluginTrustKeyRequest>(w, r) else { return };
            match manager.add_trust_key(&request) {
                Ok(key) => write_json(w, 201, &key),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(db, "", "trust.add", "api", "error", audit_details([("name", GoValue::from(request.name.as_str())), ("error", GoValue::from(message.as_str()))]));
                    write_error(w, 400, &message);
                }
            }
        }
        "DELETE" => {
            let Some(request) = decode_body::<PluginIdRequest>(w, r) else { return };
            match manager.delete_trust_key(&request.id) {
                Ok(()) => write_json(w, 200, &super::string_map(&[("status", "revoked")])),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(db, "", "trust.delete", "api", "error", audit_details([("key_id", GoValue::from(request.id.as_str())), ("error", GoValue::from(message.as_str()))]));
                    write_error(w, 400, &message);
                }
            }
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}
