//! Port of internal/app/plugin_package_batch.go: up to sixteen stages
//! applied as one transaction (`batches/<id>/batch.json`, phases
//! `prepared` → `sources_applying` → `sources_applied` →
//! `runtime_preparing` → `runtime_prepared` → `runtime_applied`) with one
//! resource migration and one runtime change, a probation group for the
//! members, rollback of every plugin on failure, and recovery of an
//! interrupted batch at startup. A probation group recovery
//! (`batch_recover`) runs through the same transaction.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{GoSlice, GoValue};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::model::LoadedPlugin;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_apply::{
    clean_path, plugin_package_history_id, plugin_package_transaction_history_reason, regular_plugin_directory_exists,
};
use crate::plugin_package_archive::{copy_plugin_directory_strict, remove_plugin_package_managed_path};
use crate::plugin_package_provenance::{clone_plugin_package_provenance, validate_plugin_package_provenance_for_package};
use crate::plugin_package_publisher::PluginPackagePublisherApproval;
use crate::plugin_package_stage::{
    load_plugin_catalog_for_validation, mark_plugin_package_candidate_active, plugin_directory_fingerprint, plugin_package_validation_config,
    plugin_privilege_additions, plugin_privilege_summary, plugin_runtime_surface_digest, plugin_runtime_surface_from_loaded,
    relationship_plugin_by_id_value, replace_or_append_plugin, validate_plugin_package_id,
};
use crate::plugin_package_trust::{
    audit_details, audit_strings, mkdir_all_private, mkdir_private, new_plugin_package_id, plugin_package_error_is_not_exist, read_dir_sorted,
    read_plugin_package_json, rename, write_plugin_package_json_atomic, PluginPackageManager,
};
use crate::plugin_package_types::{
    PluginPackageApplyRequest, PluginPackageBatchApplyRequest, PluginPackageBatchOperationResult, PluginPackageBatchTransaction,
    PluginPackageBatchTransactionItem, PluginPackageOperationResult, PluginPackageProbation, PluginPackageProbationGroup,
    PluginPackageProbationGroupMember, PluginPackageStage, PluginPackageTransaction, PLUGIN_PACKAGE_BATCH_MAX_STAGES,
    PLUGIN_PACKAGE_BATCH_METADATA_FILE,
};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR};

pub const PLUGIN_PACKAGE_BATCH_PHASE_PREPARED: &str = "prepared";
pub const PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING: &str = "sources_applying";
pub const PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLIED: &str = "sources_applied";
pub const PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING: &str = "runtime_preparing";
pub const PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED: &str = "runtime_prepared";
pub const PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED: &str = "runtime_applied";

/// Go `pluginPackageBatchCandidate`.
#[derive(Debug, Clone, Default)]
pub struct PluginPackageBatchCandidate {
    pub request: PluginPackageApplyRequest,
    pub stage: PluginPackageStage,
    pub current: Option<LoadedPlugin>,
    pub candidate: LoadedPlugin,
}

impl PluginPackageManager<'_> {
    /// Go `ApplyBatch`.
    pub fn apply_batch(&self, request: &PluginPackageBatchApplyRequest) -> Result<PluginPackageBatchOperationResult> {
        let candidates = self.validate_plugin_package_batch_request(request)?;
        let plugin_ids: Vec<String> = candidates.iter().map(|candidate| candidate.stage.plugin_id.clone()).collect();
        self.ensure_plugin_package_mutation_allowed(&plugin_ids)?;
        self.validate_plugin_package_batch_catalog(&candidates)?;
        let approvals: Vec<PluginPackagePublisherApproval> = candidates
            .iter()
            .map(|candidate| PluginPackagePublisherApproval { stage: candidate.stage.clone(), request: candidate.request.clone() })
            .collect();
        let remembered = self.remember_plugin_package_publishers(&approvals)?;
        let applied = self.prepare_plugin_package_batch_transaction(&candidates).and_then(|mut tx| self.execute_plugin_package_batch_transaction(&mut tx));
        if applied.is_err() {
            self.rollback_remembered_plugin_publishers(&remembered, "plugin package batch apply failed");
        }
        applied
    }

    /// Go `validatePluginPackageBatchRequest`: every stage loaded once per
    /// stage and plugin, approved, unchanged since staging; sorted by
    /// plugin id.
    pub fn validate_plugin_package_batch_request(&self, request: &PluginPackageBatchApplyRequest) -> Result<Vec<PluginPackageBatchCandidate>> {
        if request.stages.is_empty() || request.stages.len() > PLUGIN_PACKAGE_BATCH_MAX_STAGES {
            return Err(anyhow!("plugin package batch must contain between 1 and {PLUGIN_PACKAGE_BATCH_MAX_STAGES} stages"));
        }
        let mut seen_stages = BTreeSet::new();
        let mut seen_plugins = BTreeSet::new();
        let mut candidates = Vec::with_capacity(request.stages.len());
        for apply_request in request.stages.iter() {
            let mut apply_request = apply_request.clone();
            apply_request.stage_id = go_trim_space(&veer_gocompat::strings::to_lower(&apply_request.stage_id)).to_string();
            if !seen_stages.insert(apply_request.stage_id.clone()) {
                return Err(anyhow!("plugin package batch contains duplicate stage {}", apply_request.stage_id));
            }
            let stage = self.load_stage(&apply_request.stage_id)?;
            if !seen_plugins.insert(stage.plugin_id.clone()) {
                return Err(anyhow!("plugin package batch contains more than one candidate for {}", stage.plugin_id));
            }
            self.validate_plugin_package_source_approval(&stage, &apply_request).map_err(|err| anyhow!("plugin package {}: {err:#}", stage.plugin_id))?;
            if !stage.privilege_additions.is_empty() && go_trim_space(&apply_request.approved_privilege_digest) != stage.privilege_digest {
                return Err(anyhow!("plugin {} privilege expansion requires approval digest {}", stage.plugin_id, stage.privilege_digest));
            }
            let current = self.load_current_plugin(&stage.plugin_id)?;
            let mut current_version = String::new();
            let mut current_fingerprint = String::new();
            let mut current_privileges = GoSlice::nil();
            if let Some(current) = current.as_ref() {
                current_version = current.version().to_string();
                current_privileges = plugin_privilege_summary(current).0;
                current_fingerprint = plugin_directory_fingerprint(&filepath_join(&self.plugins_root, current.id()))
                    .map_err(|err| anyhow!("fingerprint current plugin {}: {err:#}", current.id()))?;
            }
            if current_version != stage.existing_version || current_fingerprint != stage.existing_fingerprint {
                return Err(anyhow!(
                    "plugin {} source changed after staging: expected version {}, found {}",
                    stage.plugin_id,
                    veer_gocompat::fmt::quote(&stage.existing_version),
                    veer_gocompat::fmt::quote(&current_version)
                ));
            }
            let (candidate, _, _) = self.validate_candidate_directory_with_options(&stage.candidate_dir, true)?;
            let (candidate_privileges, candidate_digest) = plugin_privilege_summary(&candidate);
            if candidate_digest != stage.privilege_digest
                || plugin_privilege_additions(&current_privileges, &candidate_privileges)[..] != stage.privilege_additions[..]
            {
                return Err(anyhow!("plugin {} privilege set changed after staging", stage.plugin_id));
            }
            if plugin_runtime_surface_digest(&plugin_runtime_surface_from_loaded(&candidate)) != stage.runtime_surface_digest {
                return Err(anyhow!("plugin {} runtime surface changed after staging", stage.plugin_id));
            }
            candidates.push(PluginPackageBatchCandidate { request: apply_request, stage, current, candidate });
        }
        candidates.sort_by(|a, b| a.stage.plugin_id.cmp(&b.stage.plugin_id));
        Ok(candidates)
    }

    /// Go `validatePluginPackageBatchCatalog`: the catalog with every
    /// candidate in place must keep the candidates active, make no other
    /// plugin unavailable, and fit the installed and storage quotas.
    pub fn validate_plugin_package_batch_catalog(&self, candidates: &[PluginPackageBatchCandidate]) -> Result<()> {
        let validation_cfg = plugin_package_validation_config(self.cfg.as_deref(), &self.plugins_root);
        let mut baseline = load_plugin_catalog_for_validation(&validation_cfg, self.db());
        let baseline_status: BTreeMap<String, String> = baseline.plugins.iter().map(|plugin| (plugin.id().to_string(), plugin.status.clone())).collect();
        for item in candidates {
            let mut candidate = item.candidate.clone();
            mark_plugin_package_candidate_active(&mut candidate);
            replace_or_append_plugin(&mut baseline, candidate);
        }
        let resolved = crate::plugin_compatibility::resolve_plugin_catalog_relationships(baseline, &crate::plugin_compatibility::current_plugin_host_environment());
        self.validate_plugin_package_catalog_quota(&resolved)?;
        let mut candidate_ids = BTreeSet::new();
        for item in candidates {
            candidate_ids.insert(item.stage.plugin_id.clone());
            match relationship_plugin_by_id_value(&resolved, &item.stage.plugin_id) {
                None => return Err(anyhow!("plugin candidate {} disappeared during batch validation", item.stage.plugin_id)),
                Some(plugin) if plugin.status != PLUGIN_STATUS_ACTIVE => {
                    return Err(anyhow!("plugin candidate {} is incompatible: {}", item.stage.plugin_id, plugin.error));
                }
                Some(_) => {}
            }
        }
        for plugin in resolved.plugins.iter() {
            if plugin.builtin || plugin.status != PLUGIN_STATUS_ERROR {
                continue;
            }
            if candidate_ids.contains(plugin.id()) || baseline_status.get(plugin.id()).map(String::as_str).unwrap_or("") != PLUGIN_STATUS_ERROR {
                return Err(anyhow!("plugin package batch would make {} unavailable: {}", plugin.id(), plugin.error));
            }
        }
        let mut reserve: i64 = 0;
        for item in candidates {
            let usage = crate::plugin_package_quota::measure_plugin_package_managed_usage(&[item.stage.candidate_dir.as_str()])?;
            if reserve > self.plugin_package_storage_limit() - usage.bytes {
                return Err(anyhow!("plugin package batch storage reserve overflow"));
            }
            reserve += usage.bytes;
        }
        self.enforce_plugin_package_storage_quota(reserve)
    }

    /// Go `preparePluginPackageBatchTransaction`: every candidate copied
    /// into `batches/<id>/candidates/` and the `prepared` journal written.
    pub fn prepare_plugin_package_batch_transaction(&self, candidates: &[PluginPackageBatchCandidate]) -> Result<PluginPackageBatchTransaction> {
        let batch_id = new_plugin_package_id()?;
        let batch_dir = self.plugin_package_batch_dir(&batch_id);
        mkdir_private(&batch_dir)?;
        let result = self.prepare_plugin_package_batch_items(&batch_id, &batch_dir, candidates);
        if result.is_err() {
            let _ = remove_plugin_package_managed_path(&self.state_root, &batch_dir);
        }
        result
    }

    fn prepare_plugin_package_batch_items(&self, batch_id: &str, batch_dir: &str, candidates: &[PluginPackageBatchCandidate]) -> Result<PluginPackageBatchTransaction> {
        mkdir_all_private(&filepath_join(batch_dir, "candidates"))?;
        mkdir_all_private(&filepath_join(batch_dir, "backups"))?;
        let created_at = GoTime::now().utc();
        let mut tx = PluginPackageBatchTransaction {
            id: batch_id.to_string(),
            operation: "batch_apply".to_string(),
            resource_migration_id: batch_id.to_string(),
            phase: PLUGIN_PACKAGE_BATCH_PHASE_PREPARED.to_string(),
            created_at: created_at.format(RFC3339_NANO),
            items: GoSlice::new(),
            ..Default::default()
        };
        for candidate in candidates {
            let plugin_id = &candidate.stage.plugin_id;
            let previous_provenance =
                self.load_plugin_package_provenance(plugin_id).map_err(|err| anyhow!("load current plugin {plugin_id} provenance: {err:#}"))?;
            if candidate.current.is_none() && previous_provenance.is_some() {
                return Err(anyhow!("plugin {plugin_id} has provenance but is not installed"));
            }
            if let Some(current) = candidate.current.as_ref() {
                validate_plugin_package_provenance_for_package(previous_provenance.as_deref(), plugin_id, current.version())
                    .map_err(|err| anyhow!("validate current plugin {plugin_id} provenance: {err:#}"))?;
            }
            let candidate_provenance = clone_plugin_package_provenance(candidate.stage.provenance.as_deref());
            validate_plugin_package_provenance_for_package(candidate_provenance.as_deref(), plugin_id, &candidate.stage.version)
                .map_err(|err| anyhow!("validate candidate plugin {plugin_id} provenance: {err:#}"))?;
            let transaction_id = new_plugin_package_id()?;
            let candidate_dir = crate::plugin_package_apply::join_paths(batch_dir, &["candidates", plugin_id]);
            self.inject_plugin_package_batch_fault(&format!("copy.{plugin_id}"))?;
            copy_plugin_directory_strict(&candidate.stage.candidate_dir, &candidate_dir)
                .map_err(|err| anyhow!("copy staged plugin candidate {plugin_id}: {err:#}"))?;
            let mut operation = if candidate.current.is_some() { "update" } else { "install" };
            if !candidate.stage.history_id.is_empty() {
                operation = "rollback";
            }
            let mut item = PluginPackageBatchTransactionItem {
                transaction_id: transaction_id.clone(),
                history_id: plugin_package_history_id(&created_at, &transaction_id),
                stage_id: candidate.stage.id.clone(),
                operation: operation.to_string(),
                plugin_id: plugin_id.clone(),
                version: candidate.stage.version.clone(),
                archive_sha256: candidate.stage.archive_sha256.clone(),
                candidate_fingerprint: candidate.stage.candidate_fingerprint.clone(),
                target_dir: filepath_join(&self.plugins_root, plugin_id),
                candidate_dir,
                backup_dir: crate::plugin_package_apply::join_paths(batch_dir, &["backups", plugin_id]),
                stage_dir: candidate.stage.stage_dir.clone(),
                previous_provenance: clone_plugin_package_provenance(previous_provenance.as_deref()),
                candidate_provenance,
                ..Default::default()
            };
            if let Some(current) = candidate.current.as_ref() {
                item.previous_version = current.version().to_string();
                item.previous_privilege_digest = plugin_privilege_summary(current).1;
                item.previous_fingerprint = candidate.stage.existing_fingerprint.clone();
            }
            tx.items.push(item);
        }
        self.write_plugin_package_batch_transaction(&tx)?;
        Ok(tx)
    }

    /// Go `executePluginPackageBatchTransaction`.
    pub fn execute_plugin_package_batch_transaction(&self, tx: &mut PluginPackageBatchTransaction) -> Result<PluginPackageBatchOperationResult> {
        if let Err(err) = self.verify_plugin_package_batch_sources(tx) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &self.plugin_package_batch_dir(&tx.id));
            return Err(err);
        }
        tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING.to_string();
        if let Err(err) = self.write_plugin_package_batch_transaction(tx) {
            return Err(self.rollback_plugin_package_batch_transaction(tx, err, false));
        }
        for item in tx.items.iter() {
            if !item.previous_version.is_empty() {
                if let Err(err) = rename(&item.target_dir, &item.backup_dir) {
                    return Err(self.rollback_plugin_package_batch_transaction(
                        tx,
                        anyhow!("move current plugin {} to batch backup: {err:#}", item.plugin_id),
                        false,
                    ));
                }
            }
            if !item.candidate_dir.is_empty() {
                if let Err(err) = rename(&item.candidate_dir, &item.target_dir) {
                    return Err(self.rollback_plugin_package_batch_transaction(tx, anyhow!("activate plugin candidate {}: {err:#}", item.plugin_id), false));
                }
            }
        }
        tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLIED.to_string();
        if let Err(err) = self.write_plugin_package_batch_transaction(tx) {
            return Err(self.rollback_plugin_package_batch_transaction(tx, err, false));
        }
        tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING.to_string();
        if let Err(err) = self.write_plugin_package_batch_transaction(tx) {
            return Err(self.rollback_plugin_package_batch_transaction(tx, err, false));
        }
        if let Err(err) = self.begin_resource_migration_on_runtime(&tx.resource_migration_id) {
            return Err(self.rollback_plugin_package_batch_transaction(tx, err, false));
        }
        let runtime_applied = match self.apply_runtime_changes(&plugin_package_batch_ids(tx)) {
            Ok(applied) => applied,
            Err(err) => return Err(self.rollback_plugin_package_batch_transaction(tx, err, true)),
        };
        tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED.to_string();
        if let Err(err) = self.write_plugin_package_batch_transaction(tx) {
            return Err(self.rollback_plugin_package_batch_transaction(tx, err, true));
        }
        self.commit_resource_migration(&tx.resource_migration_id)
            .map_err(|err| anyhow!("plugin batch runtime prepared but resource migration commit failed; recovery will retry: {err:#}"))?;
        self.apply_plugin_package_batch_provenance(tx, true)
            .map_err(|err| anyhow!("plugin batch runtime prepared but provenance commit failed; recovery will retry: {err:#}"))?;
        tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED.to_string();
        self.write_plugin_package_batch_transaction(tx).map_err(|err| anyhow!("plugin batch runtime applied but journal update failed: {err:#}"))?;
        self.finalize_plugin_package_batch_transaction(tx, runtime_applied)
    }

    /// Go `verifyPluginPackageBatchSources`: every installed source is
    /// still the one staged, and no new plugin appeared.
    pub fn verify_plugin_package_batch_sources(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        for item in tx.items.iter() {
            let exists = regular_plugin_directory_exists(&item.target_dir)?;
            if item.previous_version.is_empty() {
                if exists {
                    return Err(anyhow!("plugin {} was installed after batch staging", item.plugin_id));
                }
                continue;
            }
            if !exists {
                return Err(anyhow!("plugin {} was removed after batch staging", item.plugin_id));
            }
            if plugin_directory_fingerprint(&item.target_dir)? != item.previous_fingerprint {
                return Err(anyhow!("plugin {} source changed after batch staging", item.plugin_id));
            }
        }
        Ok(())
    }

    /// Go `beginPluginPackageBatchResourceMigration`.
    pub fn begin_plugin_package_batch_resource_migration(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        let Some(pm) = self.pm else { return Ok(()) };
        let Some(runtime) = pm.plugin_control_runtime() else { return Ok(()) };
        let Some(migrations) = runtime.as_resource_migration_transaction_runtime() else { return Ok(()) };
        pm.begin_plugin_resource_migration_after_pass(migrations, &tx.resource_migration_id)
    }

    /// Go `rollbackPluginPackageBatchTransaction`: migration, sources and
    /// provenance restored, the runtime changed back when it was
    /// attempted, the batch directory removed; the error to report.
    pub fn rollback_plugin_package_batch_transaction(&self, tx: &PluginPackageBatchTransaction, cause: anyhow::Error, runtime_attempted: bool) -> anyhow::Error {
        let mut cause = cause;
        if let Err(err) = self.rollback_resource_migration(&tx.resource_migration_id) {
            cause = anyhow!("{cause:#}; rollback resource migration: {err:#}");
        }
        if let Err(err) = self.restore_plugin_package_batch_sources(tx) {
            return anyhow!("{cause:#}; restore plugin sources: {err:#}");
        }
        if let Err(err) = self.apply_plugin_package_batch_provenance(tx, false) {
            return anyhow!("{cause:#}; restore plugin provenance: {err:#}");
        }
        if runtime_attempted {
            if let Err(err) = self.apply_runtime_changes(&plugin_package_batch_ids(tx)) {
                return anyhow!("{cause:#}; restore previous plugin runtime: {err:#}");
            }
        }
        if let Err(err) = remove_plugin_package_managed_path(&self.state_root, &self.plugin_package_batch_dir(&tx.id)) {
            return anyhow!("{cause:#}; clean plugin batch transaction: {err:#}");
        }
        cause
    }

    /// Go `restorePluginPackageBatchSources`: each plugin back to its
    /// backup (or its unchanged previous source); a new plugin's candidate
    /// moved aside.
    pub fn restore_plugin_package_batch_sources(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        mkdir_all_private(&filepath_join(&self.plugin_package_batch_dir(&tx.id), "failed"))?;
        for item in tx.items.iter() {
            let target_exists = regular_plugin_directory_exists(&item.target_dir);
            let backup_exists = regular_plugin_directory_exists(&item.backup_dir);
            let candidate_exists = if item.candidate_dir.is_empty() { Ok(false) } else { regular_plugin_directory_exists(&item.candidate_dir) };
            let target_exists = target_exists?;
            let backup_exists = backup_exists?;
            let candidate_exists = candidate_exists?;
            if backup_exists {
                if target_exists {
                    self.move_plugin_package_batch_target_aside(tx, item)?;
                }
                rename(&item.backup_dir, &item.target_dir).map_err(|err| anyhow!("restore previous plugin {}: {err:#}", item.plugin_id))?;
                continue;
            }
            if !item.previous_version.is_empty() {
                if !target_exists {
                    return Err(anyhow!("previous plugin source {} is missing", item.plugin_id));
                }
                if plugin_directory_fingerprint(&item.target_dir)? != item.previous_fingerprint {
                    return Err(anyhow!("plugin {} has neither its expected backup nor previous source", item.plugin_id));
                }
                continue;
            }
            if !target_exists {
                continue;
            }
            if candidate_exists {
                return Err(anyhow!("new plugin path {} appeared before its batch candidate was activated", item.plugin_id));
            }
            if plugin_directory_fingerprint(&item.target_dir)? != item.candidate_fingerprint {
                return Err(anyhow!("new plugin path {} does not match the batch candidate", item.plugin_id));
            }
            self.move_plugin_package_batch_target_aside(tx, item)?;
        }
        Ok(())
    }

    /// Go `movePluginPackageBatchTargetAside`.
    fn move_plugin_package_batch_target_aside(&self, tx: &PluginPackageBatchTransaction, item: &PluginPackageBatchTransactionItem) -> Result<()> {
        let failed_dir = crate::plugin_package_apply::join_paths(&self.plugin_package_batch_dir(&tx.id), &["failed", &item.plugin_id]);
        remove_plugin_package_managed_path(&self.state_root, &failed_dir)?;
        rename(&item.target_dir, &failed_dir).map_err(|err| anyhow!("move failed plugin candidate {} aside: {err:#}", item.plugin_id))
    }

    /// Go `finalizePluginPackageBatchTransaction`: each member's history
    /// written, the probation group and member probations started (apply)
    /// or the recovered group removed (recover), the stages and the batch
    /// directory removed.
    pub fn finalize_plugin_package_batch_transaction(&self, tx: &PluginPackageBatchTransaction, runtime_applied: bool) -> Result<PluginPackageBatchOperationResult> {
        let mut result = PluginPackageBatchOperationResult {
            id: tx.id.clone(),
            operation: tx.operation.clone(),
            runtime_applied,
            ..Default::default()
        };
        for item in tx.items.iter() {
            let single = plugin_package_batch_item_transaction(item, tx);
            self.inject_plugin_package_batch_fault(&format!("history.{}", item.plugin_id))?;
            let history_id = self
                .finalize_transaction_history(&single, &plugin_package_transaction_history_reason(&single))
                .map_err(|err| anyhow!("finalize plugin {} history: {err:#}", item.plugin_id))?;
            result.plugins.push(PluginPackageOperationResult {
                plugin_id: item.plugin_id.clone(),
                version: item.version.clone(),
                operation: item.operation.clone(),
                history_id,
                runtime_applied,
                ..Default::default()
            });
        }
        if tx.operation == "batch_apply" && !self.suppress_probation() {
            let mut group = PluginPackageProbationGroup {
                id: tx.id.clone(),
                created_at: tx.created_at.clone(),
                members: GoSlice::new(),
                ..Default::default()
            };
            for (i, item) in tx.items.iter().enumerate() {
                group.members.push(PluginPackageProbationGroupMember {
                    plugin_id: item.plugin_id.clone(),
                    version: item.version.clone(),
                    operation: item.operation.clone(),
                    previous_history_id: result.plugins[i].history_id.clone(),
                });
            }
            self.ensure_plugin_package_probation_group(&group).map_err(|err| anyhow!("create plugin probation group: {err:#}"))?;
            for (i, item) in tx.items.iter().enumerate() {
                self.inject_plugin_package_batch_fault(&format!("probation.{}", item.plugin_id))?;
                let member = &group.members[i];
                let probation = self
                    .ensure_plugin_package_batch_probation(&item.plugin_id, &item.version, &member.previous_history_id, &group.id, runtime_applied)
                    .map_err(|err| anyhow!("start plugin {} probation: {err:#}", item.plugin_id))?;
                result.plugins[i].probation = Some(Box::new(probation));
            }
        }
        if tx.operation == "batch_recover" {
            match self.load_plugin_package_probation_group(&tx.probation_group_id) {
                Ok(group) => self.remove_plugin_package_probation_group_state(&group).map_err(|err| anyhow!("clean recovered probation group: {err:#}"))?,
                Err(err) if plugin_package_error_is_not_exist(&err) => {}
                Err(err) => return Err(anyhow!("load recovered probation group: {err:#}")),
            }
        }
        for item in tx.items.iter() {
            if !item.stage_dir.is_empty() {
                remove_plugin_package_managed_path(&self.state_root, &item.stage_dir).map_err(|err| anyhow!("clean plugin {} stage: {err:#}", item.plugin_id))?;
            }
        }
        if let Some(pm) = self.pm {
            result.catalog = Some(Box::new(pm.plugin_catalog_with_config(self.cfg.as_deref())));
        }
        for plugin in result.plugins.iter() {
            record_plugin_audit(
                self.db(),
                &plugin.plugin_id,
                &format!("package.{}", plugin.operation),
                "system",
                "success",
                audit_details([
                    ("batch_id", GoValue::String(tx.id.clone())),
                    ("version", GoValue::String(plugin.version.clone())),
                    ("history_id", GoValue::String(plugin.history_id.clone())),
                    ("runtime_applied", GoValue::Bool(runtime_applied)),
                ]),
            );
        }
        record_plugin_audit(
            self.db(),
            "",
            &format!("package.{}", tx.operation),
            "system",
            "success",
            audit_details([
                ("batch_id", GoValue::String(tx.id.clone())),
                ("plugin_ids", audit_strings(&GoSlice::from(plugin_package_batch_ids(tx)))),
                ("runtime_applied", GoValue::Bool(runtime_applied)),
            ]),
        );
        remove_plugin_package_managed_path(&self.state_root, &self.plugin_package_batch_dir(&tx.id))
            .map_err(|err| anyhow!("plugin batch applied but transaction cleanup failed: {err:#}"))?;
        Ok(result)
    }

    /// Go `ensurePluginPackageBatchProbation`: the member's probation, kept
    /// when a recovered batch already started it.
    pub fn ensure_plugin_package_batch_probation(
        &self,
        plugin_id: &str,
        version: &str,
        history_id: &str,
        group_id: &str,
        runtime_applied: bool,
    ) -> Result<PluginPackageProbation> {
        match self.load_plugin_package_probation(plugin_id) {
            Ok(existing) if existing.version == version && existing.previous_history_id == history_id && existing.group_id == group_id => return Ok(existing),
            Ok(_) => {}
            Err(err) if plugin_package_error_is_not_exist(&err) => {}
            Err(err) => return Err(err),
        }
        self.start_plugin_package_probation_with_group(plugin_id, version, history_id, group_id, runtime_applied)
    }

    /// Go `writePluginPackageBatchTransaction`.
    pub fn write_plugin_package_batch_transaction(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        self.validate_plugin_package_batch_transaction(tx)?;
        self.inject_plugin_package_batch_fault(&format!("journal.{}", tx.phase))?;
        write_plugin_package_json_atomic(&filepath_join(&self.plugin_package_batch_dir(&tx.id), PLUGIN_PACKAGE_BATCH_METADATA_FILE), tx, true)
    }

    /// Go `injectPluginPackageBatchFault`.
    pub fn inject_plugin_package_batch_fault(&self, point: &str) -> Result<()> {
        match self.batch_fault.as_ref() {
            Some(fault) => fault(point),
            None => Ok(()),
        }
    }

    /// Go `validatePluginPackageBatchTransaction`.
    pub fn validate_plugin_package_batch_transaction(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        if validate_plugin_package_id(&tx.id).is_err() || tx.resource_migration_id != tx.id {
            return Err(anyhow!("invalid plugin package batch identity"));
        }
        match tx.operation.as_str() {
            "batch_apply" => {
                if !tx.probation_group_id.is_empty() {
                    return Err(anyhow!("plugin apply batch cannot reference a probation group"));
                }
            }
            "batch_recover" => {
                if validate_plugin_package_id(&tx.probation_group_id).is_err() {
                    return Err(anyhow!("plugin recovery batch requires a probation group"));
                }
            }
            other => return Err(anyhow!("invalid plugin package batch operation {}", veer_gocompat::fmt::quote(other))),
        }
        let created_at = match GoTime::parse(RFC3339_NANO, &tx.created_at) {
            Ok(created_at) if !created_at.is_zero() => created_at,
            _ => return Err(anyhow!("invalid plugin package batch creation time")),
        };
        if !matches!(
            tx.phase.as_str(),
            PLUGIN_PACKAGE_BATCH_PHASE_PREPARED
                | PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING
                | PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLIED
                | PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING
                | PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED
                | PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED
        ) {
            return Err(anyhow!("invalid plugin package batch phase {}", veer_gocompat::fmt::quote(&tx.phase)));
        }
        if tx.items.is_empty() || tx.items.len() > PLUGIN_PACKAGE_BATCH_MAX_STAGES {
            return Err(anyhow!("invalid plugin package batch item count"));
        }
        let batch_root = self.plugin_package_batch_dir(&tx.id);
        let mut seen_plugins = BTreeSet::new();
        let mut seen_transactions = BTreeSet::new();
        for item in tx.items.iter() {
            if !plugin_id_matches(&item.plugin_id) || reserved_builtin_plugin_id(&item.plugin_id) || validate_plugin_package_id(&item.transaction_id).is_err() {
                return Err(anyhow!("invalid plugin package batch item identity"));
            }
            if tx.operation == "batch_apply" {
                if validate_plugin_package_id(&item.stage_id).is_err() {
                    return Err(anyhow!("invalid plugin package batch stage identity"));
                }
            } else if !item.stage_id.is_empty() || !item.stage_dir.is_empty() {
                return Err(anyhow!("plugin recovery batch cannot reference a package stage"));
            }
            if !seen_plugins.insert(item.plugin_id.clone()) {
                return Err(anyhow!("duplicate plugin {} in package batch", item.plugin_id));
            }
            if !seen_transactions.insert(item.transaction_id.clone()) {
                return Err(anyhow!("duplicate package transaction in batch"));
            }
            if item.history_id != plugin_package_history_id(&created_at, &item.transaction_id) {
                return Err(anyhow!("invalid plugin package batch history identity"));
            }
            if !crate::plugin_compatibility::normalize_plugin_semantic_version(&item.version).is_ok_and(|normalized| normalized == item.version) {
                return Err(anyhow!("invalid plugin package batch version for {}", item.plugin_id));
            }
            if tx.operation == "batch_apply" {
                match item.operation.as_str() {
                    "install" => {
                        if !item.previous_version.is_empty() {
                            return Err(anyhow!("install batch item {} has a previous version", item.plugin_id));
                        }
                    }
                    "update" | "rollback" => {
                        if item.previous_version.is_empty() || item.previous_fingerprint.is_empty() {
                            return Err(anyhow!("replacement batch item {} is missing previous source metadata", item.plugin_id));
                        }
                    }
                    other => return Err(anyhow!("invalid plugin package batch operation {}", veer_gocompat::fmt::quote(other))),
                }
            } else {
                if item.previous_version.is_empty() || item.previous_fingerprint.is_empty() {
                    return Err(anyhow!("recovery batch item {} is missing current source metadata", item.plugin_id));
                }
                if item.operation != "rollback" && item.operation != "uninstall" {
                    return Err(anyhow!("invalid plugin recovery operation {}", veer_gocompat::fmt::quote(&item.operation)));
                }
            }
            if clean_path(&item.target_dir) != filepath_join(&self.plugins_root, &item.plugin_id) {
                return Err(anyhow!("invalid plugin package batch target for {}", item.plugin_id));
            }
            let expected_candidate = crate::plugin_package_apply::join_paths(&batch_root, &["candidates", &item.plugin_id]);
            if item.operation == "uninstall" {
                if !item.candidate_dir.is_empty() || !item.candidate_fingerprint.is_empty() {
                    return Err(anyhow!("uninstall recovery item {} cannot have a candidate", item.plugin_id));
                }
            } else if item.candidate_fingerprint.is_empty() || clean_path(&item.candidate_dir) != expected_candidate {
                return Err(anyhow!("invalid plugin package batch candidate for {}", item.plugin_id));
            }
            if clean_path(&item.backup_dir) != crate::plugin_package_apply::join_paths(&batch_root, &["backups", &item.plugin_id]) {
                return Err(anyhow!("invalid plugin package batch managed path for {}", item.plugin_id));
            }
            if tx.operation == "batch_apply" && clean_path(&item.stage_dir) != self.state_path(&["staging", &item.stage_id]) {
                return Err(anyhow!("invalid plugin package batch stage path for {}", item.plugin_id));
            }
            if item.previous_version.is_empty() && item.previous_provenance.is_some() {
                return Err(anyhow!("new plugin batch item {} cannot have previous provenance", item.plugin_id));
            }
            if !item.previous_version.is_empty() {
                validate_plugin_package_provenance_for_package(item.previous_provenance.as_deref(), &item.plugin_id, &item.previous_version)
                    .map_err(|err| anyhow!("invalid previous plugin provenance for {}: {err:#}", item.plugin_id))?;
            }
            if item.operation == "uninstall" {
                if item.candidate_provenance.is_some() {
                    return Err(anyhow!("uninstall batch item {} cannot have candidate provenance", item.plugin_id));
                }
            } else {
                validate_plugin_package_provenance_for_package(item.candidate_provenance.as_deref(), &item.plugin_id, &item.version)
                    .map_err(|err| anyhow!("invalid candidate plugin provenance for {}: {err:#}", item.plugin_id))?;
            }
        }
        Ok(())
    }

    /// Go `recoverBatchTransactions`: a batch whose runtime was prepared is
    /// completed; any earlier phase is rolled back (the runtime changed back
    /// when it may have been changed).
    pub fn recover_batch_transactions(&self) -> Result<()> {
        let root = self.state_path(&["batches"]);
        let entries = read_dir_sorted(&root).map_err(|err| anyhow!("read plugin package batch transactions: {err:#}"))?;
        for entry in entries {
            if !entry.is_dir || validate_plugin_package_id(&entry.name).is_err() {
                continue;
            }
            let mut tx: PluginPackageBatchTransaction =
                read_plugin_package_json(&crate::plugin_package_apply::join_paths(&root, &[&entry.name, PLUGIN_PACKAGE_BATCH_METADATA_FILE]))
                    .map_err(|err| anyhow!("read plugin package batch transaction {}: {err:#}", entry.name))?;
            if tx.id != entry.name {
                return Err(anyhow!("plugin package batch directory identity mismatch"));
            }
            self.validate_plugin_package_batch_transaction(&tx)?;
            if tx.phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED || tx.phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED {
                self.commit_resource_migration(&tx.resource_migration_id).map_err(|err| anyhow!("recover plugin batch resource migration {}: {err:#}", tx.id))?;
                self.apply_plugin_package_batch_provenance(&tx, true).map_err(|err| anyhow!("recover plugin batch provenance {}: {err:#}", tx.id))?;
                if tx.phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARED {
                    tx.phase = PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_APPLIED.to_string();
                    self.write_plugin_package_batch_transaction(&tx)?;
                }
                self.finalize_plugin_package_batch_transaction(&tx, false)?;
                continue;
            }
            self.rollback_resource_migration(&tx.resource_migration_id)
                .map_err(|err| anyhow!("rollback recovered plugin batch resource migration {}: {err:#}", tx.id))?;
            self.restore_plugin_package_batch_sources(&tx).map_err(|err| anyhow!("restore recovered plugin batch sources {}: {err:#}", tx.id))?;
            self.apply_plugin_package_batch_provenance(&tx, false).map_err(|err| anyhow!("restore recovered plugin batch provenance {}: {err:#}", tx.id))?;
            if tx.phase == PLUGIN_PACKAGE_BATCH_PHASE_RUNTIME_PREPARING {
                self.apply_runtime_changes(&plugin_package_batch_ids(&tx)).map_err(|err| anyhow!("restore recovered plugin batch runtime {}: {err:#}", tx.id))?;
            }
            remove_plugin_package_managed_path(&self.state_root, &self.plugin_package_batch_dir(&tx.id))?;
        }
        Ok(())
    }

    /// Go `pluginPackageBatchDir`.
    pub fn plugin_package_batch_dir(&self, id: &str) -> String {
        self.state_path(&["batches", id])
    }
}

/// Go `pluginPackageBatchTransactionItem.pluginPackageTransaction`: the
/// single transaction an item finalizes its history as.
pub fn plugin_package_batch_item_transaction(item: &PluginPackageBatchTransactionItem, batch: &PluginPackageBatchTransaction) -> PluginPackageTransaction {
    PluginPackageTransaction {
        id: item.transaction_id.clone(),
        history_id: item.history_id.clone(),
        operation: item.operation.clone(),
        plugin_id: item.plugin_id.clone(),
        version: item.version.clone(),
        previous_version: item.previous_version.clone(),
        previous_privilege_digest: item.previous_privilege_digest.clone(),
        previous_fingerprint: item.previous_fingerprint.clone(),
        archive_sha256: item.archive_sha256.clone(),
        resource_migration_id: batch.resource_migration_id.clone(),
        phase: "runtime_applied".to_string(),
        target_dir: item.target_dir.clone(),
        candidate_dir: item.candidate_dir.clone(),
        backup_dir: item.backup_dir.clone(),
        stage_dir: item.stage_dir.clone(),
        created_at: batch.created_at.clone(),
        previous_provenance: clone_plugin_package_provenance(item.previous_provenance.as_deref()),
        candidate_provenance: clone_plugin_package_provenance(item.candidate_provenance.as_deref()),
        ..Default::default()
    }
}

/// Go `pluginPackageBatchIDs`.
pub fn plugin_package_batch_ids(tx: &PluginPackageBatchTransaction) -> Vec<String> {
    let ids: Vec<String> = tx.items.iter().map(|item| item.plugin_id.clone()).collect();
    normalize_plugin_package_batch_plugin_ids(&ids)
}

/// Go `normalizePluginPackageBatchPluginIDs`: trimmed, lower-cased,
/// deduplicated and sorted.
pub fn normalize_plugin_package_batch_plugin_ids(plugin_ids: &[String]) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for plugin_id in plugin_ids {
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
        if !plugin_id.is_empty() {
            out.insert(plugin_id);
        }
    }
    out.into_iter().collect()
}
