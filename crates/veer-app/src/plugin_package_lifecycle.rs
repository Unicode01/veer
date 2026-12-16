//! Port of internal/app/plugin_package_lifecycle.go: a rollback stage
//! prepared from a plugin's history, and uninstall (refused while another
//! plugin requires it, unless forced) through a journaled transaction
//! that restores the plugin's owned network resources and can purge its
//! data.

use anyhow::{anyhow, Result};
use veer_gocompat::json::{GoSlice, GoValue};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_apply::{plugin_package_history_id, plugin_package_transaction_history_reason, valid_plugin_package_history_id};
use crate::plugin_package_archive::{copy_plugin_directory_strict, remove_plugin_package_managed_path};
use crate::plugin_package_provenance::{clone_plugin_package_provenance, validate_plugin_package_provenance_for_package};
use crate::plugin_package_stage::{
    clone_plugin_compatibility, load_plugin_catalog_for_validation, plugin_directory_fingerprint, plugin_directory_fingerprint_lossy,
    plugin_package_execution_tier, plugin_package_validation_config, plugin_privilege_additions, plugin_privilege_summary,
    plugin_runtime_surface_digest, plugin_runtime_surface_from_loaded, PluginPackageStageRecord,
};
use crate::plugin_package_trust::{audit_details, mkdir_all_private, mkdir_private, new_plugin_package_id, rename, write_plugin_package_json_atomic, PluginPackageManager};
use crate::plugin_package_types::{
    PluginPackageOperationResult, PluginPackageRollbackRequest, PluginPackageStage, PluginPackageTransaction, PluginPackageUninstallRequest,
    PLUGIN_PACKAGE_PUBLISHER_NONE, PLUGIN_PACKAGE_STAGE_LIFETIME, PLUGIN_PACKAGE_STAGE_METADATA_FILE,
};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id, PLUGIN_STATUS_ERROR};

impl PluginPackageManager<'_> {
    /// Go `PrepareRollback`: a trusted stage (trust source `history`) of
    /// the history entry's source, validated against the current catalog.
    pub fn prepare_rollback(&self, request: &PluginPackageRollbackRequest) -> Result<PluginPackageStage> {
        self.enforce_plugin_package_stage_quota()?;
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(&request.plugin_id)).to_string();
        let history_id = go_trim_space(&request.history_id).to_string();
        if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) || !valid_plugin_package_history_id(&history_id) {
            return Err(anyhow!("invalid plugin rollback request"));
        }
        self.ensure_plugin_package_mutation_allowed(&[plugin_id.clone()])?;
        let history = self.list_history(&plugin_id)?;
        let Some(selected) = history.iter().find(|entry| entry.id == history_id) else {
            return Err(anyhow!("plugin history {history_id} not found"));
        };
        let stage_id = new_plugin_package_id()?;
        let stage_dir = self.state_path(&["staging", &stage_id]);
        let candidate_dir = crate::plugin_package_apply::join_paths(&stage_dir, &["extracted", &plugin_id]);
        mkdir_all_private(&crate::plugin_package_apply::path_dir(&candidate_dir))?;
        let result = (|| -> Result<PluginPackageStage> {
            copy_plugin_directory_strict(&selected.plugin_dir, &candidate_dir)?;
            let (candidate, previous, affected) = self.validate_candidate_directory(&candidate_dir)?;
            if candidate.id() != plugin_id || candidate.version() != selected.version {
                return Err(anyhow!("plugin history content does not match history metadata"));
            }
            let fingerprint = plugin_directory_fingerprint(&candidate_dir)?;
            let (privileges, privilege_digest) = plugin_privilege_summary(&candidate);
            let runtime_surface = plugin_runtime_surface_from_loaded(&candidate);
            let mut previous_privileges = GoSlice::nil();
            let mut existing_version = String::new();
            let mut existing_fingerprint = String::new();
            if let Some(previous) = previous.as_ref() {
                existing_version = previous.version().to_string();
                previous_privileges = plugin_privilege_summary(previous).0;
                existing_fingerprint = plugin_directory_fingerprint_lossy(&filepath_join(&self.plugins_root, previous.id()));
            }
            let now = GoTime::now().utc();
            let runtime_surface_digest = plugin_runtime_surface_digest(&runtime_surface);
            let mut stage = PluginPackageStage {
                id: stage_id.clone(),
                plugin_id: candidate.id().to_string(),
                name: candidate.plugin_manifest__name.clone(),
                version: candidate.version().to_string(),
                existing_version,
                existing_fingerprint,
                archive_sha256: fingerprint.clone(),
                candidate_fingerprint: fingerprint,
                trusted: true,
                publisher_status: PLUGIN_PACKAGE_PUBLISHER_NONE.to_string(),
                execution_tier: plugin_package_execution_tier(&candidate).to_string(),
                stability: candidate.plugin_manifest__stability.clone(),
                privilege_digest,
                privilege_additions: plugin_privilege_additions(&previous_privileges, &privileges),
                affected_plugins: affected,
                history_id: history_id.clone(),
                trust_source: "history".to_string(),
                provenance: clone_plugin_package_provenance(selected.provenance.as_deref()),
                created_at: now.format(RFC3339_NANO),
                expires_at: now.add(PLUGIN_PACKAGE_STAGE_LIFETIME).format(RFC3339_NANO),
                compatibility: clone_plugin_compatibility(candidate.plugin_manifest__compatibility.as_deref()),
                dependencies: GoSlice::appended(candidate.plugin_manifest__dependencies.to_vec()),
                conflicts: GoSlice::appended(candidate.plugin_manifest__conflicts.to_vec()),
                runtime_surface,
                runtime_surface_digest,
                candidate_dir: candidate_dir.clone(),
                stage_dir: stage_dir.clone(),
                ..Default::default()
            };
            if let Some(control) = candidate.control() {
                stage.permissions = GoSlice::appended(control.permissions.to_vec());
            }
            let record = PluginPackageStageRecord { stage: stage.clone(), signature: String::new() };
            write_plugin_package_json_atomic(&filepath_join(&stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE), &record, false)?;
            Ok(stage)
        })();
        let stage = match result {
            Ok(stage) => stage,
            Err(err) => {
                let _ = remove_plugin_package_managed_path(&self.state_root, &stage_dir);
                return Err(err);
            }
        };
        record_plugin_audit(
            self.db(),
            &stage.plugin_id,
            "package.rollback_stage",
            "system",
            "success",
            audit_details([
                ("stage_id", GoValue::String(stage.id.clone())),
                ("history_id", GoValue::String(stage.history_id.clone())),
                ("version", GoValue::String(stage.version.clone())),
            ]),
        );
        Ok(stage)
    }

    /// Go `Uninstall`: the plugin moved into a transaction, the runtime
    /// changed, its owned resources restored, its history written and (with
    /// `purge_data`) its blobs and records deleted.
    pub fn uninstall(&self, request: &PluginPackageUninstallRequest) -> Result<PluginPackageOperationResult> {
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(&request.plugin_id)).to_string();
        if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
            return Err(anyhow!("invalid plugin id"));
        }
        self.ensure_plugin_package_mutation_allowed(&[plugin_id.clone()])?;
        let Some(current) = self.load_current_plugin(&plugin_id)? else {
            return Err(anyhow!("plugin {plugin_id} is not installed"));
        };
        let previous_provenance = self.load_plugin_package_provenance(&plugin_id).map_err(|err| anyhow!("load current plugin provenance: {err:#}"))?;
        validate_plugin_package_provenance_for_package(previous_provenance.as_deref(), &plugin_id, current.version())
            .map_err(|err| anyhow!("validate current plugin provenance: {err:#}"))?;
        let dependents = self.uninstall_dependents(&plugin_id)?;
        if !dependents.is_empty() && !request.force {
            return Err(anyhow!("plugin {plugin_id} is required by: {}", dependents.join(", ")));
        }
        let tx_id = new_plugin_package_id()?;
        let tx_dir = self.state_path(&["transactions", &tx_id]);
        mkdir_private(&tx_dir)?;
        let (_, privilege_digest) = plugin_privilege_summary(&current);
        let previous_fingerprint = plugin_directory_fingerprint_lossy(&filepath_join(&self.plugins_root, &plugin_id));
        let created_at = GoTime::now().utc();
        let mut tx = PluginPackageTransaction {
            id: tx_id.clone(),
            history_id: plugin_package_history_id(&created_at, &tx_id),
            operation: "uninstall".to_string(),
            plugin_id: plugin_id.clone(),
            previous_version: current.version().to_string(),
            previous_privilege_digest: privilege_digest,
            previous_fingerprint,
            phase: "prepared".to_string(),
            target_dir: filepath_join(&self.plugins_root, &plugin_id),
            backup_dir: filepath_join(&tx_dir, "backup"),
            purge_data: request.purge_data,
            created_at: created_at.format(RFC3339_NANO),
            previous_provenance: clone_plugin_package_provenance(previous_provenance.as_deref()),
            ..Default::default()
        };
        if let Err(err) = self.write_transaction(&tx) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(err);
        }
        if let Err(err) = rename(&tx.target_dir, &tx.backup_dir) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(err);
        }
        tx.phase = "old_moved".to_string();
        if let Err(err) = self.write_transaction(&tx) {
            let _ = rename(&tx.backup_dir, &tx.target_dir);
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(err);
        }
        let runtime_applied = match self.apply_runtime_change(&plugin_id) {
            Ok(applied) => applied,
            Err(err) => {
                if let Err(restore_err) = rename(&tx.backup_dir, &tx.target_dir) {
                    return Err(anyhow!("{err:#}; restore uninstalled plugin source: {restore_err:#}"));
                }
                let runtime_restore = self.apply_runtime_change(&plugin_id);
                let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
                if let Err(restore_err) = runtime_restore {
                    return Err(anyhow!("{err:#}; restore plugin runtime: {restore_err:#}"));
                }
                return Err(err);
            }
        };
        let admin = crate::plugin_control_net::new_plugin_control_net_admin();
        if let Err(err) = crate::plugin_resource_ownership::cleanup_plugin_owned_resources(self.db(), Some(&admin), &plugin_id) {
            if let Err(restore_err) = rename(&tx.backup_dir, &tx.target_dir) {
                return Err(anyhow!("cleanup plugin-owned resources: {err:#}; restore uninstalled plugin source: {restore_err:#}"));
            }
            let runtime_restore = self.apply_runtime_change(&plugin_id);
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            if let Err(restore_err) = runtime_restore {
                return Err(anyhow!("cleanup plugin-owned resources: {err:#}; restore plugin runtime: {restore_err:#}"));
            }
            return Err(anyhow!("cleanup plugin-owned resources: {err:#}"));
        }
        tx.phase = "runtime_prepared".to_string();
        if let Err(err) = self.write_transaction(&tx) {
            if let Err(restore_err) = rename(&tx.backup_dir, &tx.target_dir) {
                return Err(anyhow!("write uninstall commit state: {err:#}; restore plugin source: {restore_err:#}"));
            }
            let runtime_restore = self.apply_runtime_change(&plugin_id);
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            if let Err(restore_err) = runtime_restore {
                return Err(anyhow!("write uninstall commit state: {err:#}; restore plugin runtime: {restore_err:#}"));
            }
            return Err(err);
        }
        self.apply_plugin_package_transaction_provenance(&tx)
            .map_err(|err| anyhow!("plugin runtime prepared but provenance commit failed; recovery will retry: {err:#}"))?;
        tx.phase = "runtime_applied".to_string();
        self.write_transaction(&tx)?;
        let history_id = self.finalize_transaction_history(&tx, &plugin_package_transaction_history_reason(&tx))?;
        if request.purge_data {
            crate::plugin_blob_store::purge_plugin_blob_data_for_runtime(self.pm, &self.state_root, &plugin_id)
                .map_err(|err| anyhow!("plugin uninstalled but blob purge failed: {err:#}"))?;
            crate::plugin_control_process::purge_plugin_process_work_dirs(&self.state_root, &plugin_id)
                .map_err(|err| anyhow!("plugin uninstalled but process work directory purge failed: {err:#}"))?;
            crate::plugin_file_store::purge_plugin_file_data(&self.state_root, &plugin_id)
                .map_err(|err| anyhow!("plugin uninstalled but file area purge failed: {err:#}"))?;
            veer_store::delete_plugin_data(self.db(), &plugin_id).map_err(|err| anyhow!("plugin uninstalled but data purge failed: {err:#}"))?;
        }
        remove_plugin_package_managed_path(&self.state_root, &tx_dir)?;
        let mut result = PluginPackageOperationResult {
            plugin_id: plugin_id.clone(),
            version: current.version().to_string(),
            operation: "uninstall".to_string(),
            history_id: history_id.clone(),
            runtime_applied,
            ..Default::default()
        };
        if let Err(err) = self.remove_plugin_package_probation(&plugin_id) {
            result.warnings.push(format!("plugin uninstalled but probation cleanup failed: {err:#}"));
        }
        if let Some(pm) = self.pm {
            result.catalog = Some(Box::new(pm.plugin_catalog_with_config(self.cfg.as_deref())));
        }
        record_plugin_audit(
            self.db(),
            &plugin_id,
            "package.uninstall",
            "system",
            "success",
            audit_details([
                ("version", GoValue::String(current.version().to_string())),
                ("history_id", GoValue::String(history_id)),
                ("purge_data", GoValue::Bool(request.purge_data)),
                ("runtime_applied", GoValue::Bool(runtime_applied)),
            ]),
        );
        Ok(result)
    }

    /// Go `uninstallDependents`: the plugins that become unavailable for
    /// lack of `plugin_id` (a required dependency) when it is removed.
    pub fn uninstall_dependents(&self, plugin_id: &str) -> Result<Vec<String>> {
        let validation_cfg = plugin_package_validation_config(self.cfg.as_deref(), &self.plugins_root);
        let mut catalog = load_plugin_catalog_for_validation(&validation_cfg, self.db());
        let before: std::collections::BTreeMap<String, String> = catalog.plugins.iter().map(|plugin| (plugin.id().to_string(), plugin.status.clone())).collect();
        if !catalog.plugins.iter().any(|plugin| plugin.id() == plugin_id) {
            return Err(anyhow!("plugin {plugin_id} is not present in the catalog"));
        }
        catalog.plugins.retain(|plugin| plugin.id() != plugin_id);
        let catalog = crate::plugin_compatibility::resolve_plugin_catalog_relationships(catalog, &crate::plugin_compatibility::current_plugin_host_environment());
        let needle = format!("required dependency {plugin_id}");
        let mut dependents: Vec<String> = catalog
            .plugins
            .iter()
            .filter(|plugin| {
                before.get(plugin.id()).map(String::as_str).unwrap_or("") != PLUGIN_STATUS_ERROR && plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains(&needle)
            })
            .map(|plugin| plugin.id().to_string())
            .collect();
        dependents.sort();
        Ok(dependents)
    }
}
