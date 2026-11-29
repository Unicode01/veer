//! Port of internal/app/api_plugin_repositories.go: the pinned plugin
//! repositories (list, add, delete), their catalogs (read, refresh), stage
//! and install plan from a repository, the per-plugin repository policies
//! and the available updates.
//!
//! The repository downloads block on a current-thread runtime of their
//! own (plugin_repository/http.rs). Handlers run on tokio's blocking pool,
//! where blocking on another runtime is allowed (only a thread driving
//! async tasks may not), so they call the manager directly; a test serves
//! a refresh through the API server to show it.

use std::sync::Arc;

use veer_gocompat::json::GoValue;
use veer_gocompat::strings::to_lower;
use veer_store::Db;

use super::plugin_audit::{audit_details, record_plugin_audit};
use super::plugin_packages::{decode_body, lock_plugin_package_operations, package_manager, PluginIdRequest};
use super::support::{write_error, write_internal_error, Pm};
use super::write_json;
use crate::config::go_trim_space;
use crate::gohttp::{Request, ResponseWriter};
use crate::model::{Config, PluginRepositoryInstallPlanRequest, PluginRepositoryPolicyRequest, PluginRepositoryRequest, PluginRepositoryStageRequest};

veer_gocompat::go_json_struct! {
    /// Go's `struct{ RepositoryID string `json:"repository_id"` }` of the
    /// refresh.
    #[derive(Debug, Clone, Default)]
    pub struct PluginRepositoryIdRequest ["struct { RepositoryID string \"json:\\\"repository_id\\\"\" }"] {
        pub repository_id: String => "repository_id",
    }
}

veer_gocompat::go_json_struct! {
    /// Go's `struct{ PluginID string `json:"plugin_id"` }` of the policy
    /// delete.
    #[derive(Debug, Clone, Default)]
    pub struct PluginRepositoryPolicyDeleteRequest ["struct { PluginID string \"json:\\\"plugin_id\\\"\" }"] {
        pub plugin_id: String => "plugin_id",
    }
}

/// Go `handlePluginRepositoriesAPI`: GET the repositories; POST adds one
/// (201, plugin admin), DELETE removes one (409 on error, plugin admin).
pub fn handle_plugin_repositories_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" && !super::require_plugin_admin_request(w, r, Some(cfg)) {
        return;
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match r.method.as_str() {
        "GET" => match manager.list_repositories() {
            Ok(repositories) => write_json(w, 200, &repositories),
            Err(err) => write_internal_error(w, &err),
        },
        "POST" => {
            let Some(request) = decode_body::<PluginRepositoryRequest>(w, r) else { return };
            match manager.add_repository(&request) {
                Ok(repository) => write_json(w, 201, &repository),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(
                        db,
                        "",
                        "repository.add",
                        "api",
                        "error",
                        audit_details([("repository_id", GoValue::from(request.id.as_str())), ("error", GoValue::from(message.as_str()))]),
                    );
                    write_error(w, 400, &message);
                }
            }
        }
        "DELETE" => {
            let Some(request) = decode_body::<PluginIdRequest>(w, r) else { return };
            match manager.delete_repository(&request.id) {
                Ok(()) => write_json(w, 200, &super::string_map(&[("status", "deleted")])),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(
                        db,
                        "",
                        "repository.delete",
                        "api",
                        "error",
                        audit_details([("repository_id", GoValue::from(request.id.as_str())), ("error", GoValue::from(message.as_str()))]),
                    );
                    write_error(w, 409, &message);
                }
            }
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}

/// Go `handlePluginRepositoryCatalogAPI`: the stored catalog of
/// `repository_id`; any error is 404.
pub fn handle_plugin_repository_catalog_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let id = go_trim_space(&to_lower(&r.query().get("repository_id"))).to_string();
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.load_repository_catalog(&id) {
        Ok(catalog) => write_json(w, 200, &catalog),
        Err(err) => write_error(w, 404, &format!("{err:#}")),
    }
}

/// Go `handlePluginRepositoryRefreshAPI` (blocks: the TUF download): 502
/// with the error.
pub fn handle_plugin_repository_refresh_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginRepositoryIdRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.refresh_repository(&request.repository_id) {
        Ok(catalog) => write_json(w, 200, &catalog),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                "",
                "repository.refresh",
                "api",
                "error",
                audit_details([("repository_id", GoValue::from(request.repository_id.as_str())), ("error", GoValue::from(message.as_str()))]),
            );
            write_error(w, 502, &message);
        }
    }
}

/// Go `handlePluginRepositoryStageAPI` (blocks: the download): 201 with
/// the stage, 502 with the error.
pub fn handle_plugin_repository_stage_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginRepositoryStageRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.stage_from_repository(&request) {
        Ok(stage) => write_json(w, 201, &stage),
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "repository.stage",
                "api",
                "error",
                audit_details([
                    ("repository_id", GoValue::from(request.repository_id.as_str())),
                    ("version", GoValue::from(request.version.as_str())),
                    ("error", GoValue::from(message.as_str())),
                ]),
            );
            write_error(w, 502, &message);
        }
    }
}

/// Go `handlePluginRepositoryPlanAPI`: 201 with the install plan, 409 with
/// the error; both audited.
pub fn handle_plugin_repository_plan_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "POST" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let Some(request) = decode_body::<PluginRepositoryInstallPlanRequest>(w, r) else { return };
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.prepare_repository_install_plan(&request) {
        Ok(plan) => {
            record_plugin_audit(
                db,
                &request.plugin_id,
                "repository.plan",
                "api",
                "success",
                audit_details([
                    ("repository_id", GoValue::from(request.repository_id.as_str())),
                    ("version", GoValue::from(request.version.as_str())),
                    ("stage_count", GoValue::Int(plan.stages.len() as i64)),
                ]),
            );
            write_json(w, 201, &plan);
        }
        Err(err) => {
            let message = format!("{err:#}");
            record_plugin_audit(
                db,
                &request.plugin_id,
                "repository.plan",
                "api",
                "error",
                audit_details([
                    ("repository_id", GoValue::from(request.repository_id.as_str())),
                    ("version", GoValue::from(request.version.as_str())),
                    ("error", GoValue::from(message.as_str())),
                ]),
            );
            write_error(w, 409, &message);
        }
    }
}

/// Go `handlePluginRepositoryPoliciesAPI`: GET the policies; PUT sets one
/// (409 on error), DELETE removes one (404 on error), both plugin admin.
pub fn handle_plugin_repository_policies_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" && !super::require_plugin_admin_request(w, r, Some(cfg)) {
        return;
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match r.method.as_str() {
        "GET" => match manager.list_repository_policies() {
            Ok(policies) => write_json(w, 200, &policies),
            Err(err) => write_internal_error(w, &err),
        },
        "PUT" => {
            let Some(request) = decode_body::<PluginRepositoryPolicyRequest>(w, r) else { return };
            match manager.set_repository_policy(&request) {
                Ok(policy) => write_json(w, 200, &policy),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(db, &request.plugin_id, "repository.policy.set", "api", "error", audit_details([("error", GoValue::from(message.as_str()))]));
                    write_error(w, 409, &message);
                }
            }
        }
        "DELETE" => {
            let Some(request) = decode_body::<PluginRepositoryPolicyDeleteRequest>(w, r) else { return };
            match manager.delete_repository_policy(&request.plugin_id) {
                Ok(()) => write_json(w, 200, &super::string_map(&[("status", "deleted")])),
                Err(err) => {
                    let message = format!("{err:#}");
                    record_plugin_audit(db, &request.plugin_id, "repository.policy.delete", "api", "error", audit_details([("error", GoValue::from(message.as_str()))]));
                    write_error(w, 404, &message);
                }
            }
        }
        _ => crate::gohttp::error(w, "method not allowed", 405),
    }
}

/// Go `handlePluginRepositoryUpdatesAPI`.
pub fn handle_plugin_repository_updates_api(w: &mut ResponseWriter, r: &mut Request, cfg: &Arc<Config>, db: Option<&Db>, pm: Pm<'_>) {
    if r.method != "GET" {
        return crate::gohttp::error(w, "method not allowed", 405);
    }
    let pm = pm.map(|pm| &**pm);
    let _unlock = lock_plugin_package_operations(pm);
    let Some(manager) = package_manager(w, cfg, db, pm) else { return };
    match manager.list_repository_updates() {
        Ok(updates) => write_json(w, 200, &updates),
        Err(err) => write_internal_error(w, &err),
    }
}
