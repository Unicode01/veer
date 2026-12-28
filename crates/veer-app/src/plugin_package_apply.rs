//! Port of internal/app/plugin_package_apply.go: applying a stage through
//! a journaled install transaction (`transactions/<id>/transaction.json`,
//! phases `prepared` → `old_moved` → `new_moved` → `runtime_prepared` →
//! `runtime_applied`) with its resource migration, rollback on failure,
//! recovery of an interrupted transaction at startup, and the per-plugin
//! history (`history/<plugin>/<history id>/`, at most ten).

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::model::LoadedPlugin;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_archive::{copy_plugin_directory_strict, remove_plugin_package_managed_path};
use crate::plugin_package_publisher::PluginPackagePublisherApproval;
use crate::plugin_package_stage::{
    plugin_directory_fingerprint_lossy, plugin_package_validation_config, plugin_privilege_additions, plugin_privilege_summary,
    plugin_runtime_surface_digest, plugin_runtime_surface_from_loaded, register_plugin_package_candidate, validate_plugin_package_id,
};
use crate::plugin_package_trust::{
    audit_details, mkdir_private, new_plugin_package_id, plugin_package_error_is_not_exist, read_dir_sorted, read_plugin_package_json, rename,
    write_plugin_package_json_atomic, PluginPackageManager,
};
use crate::plugin_package_types::{
    PluginPackageApplyRequest, PluginPackageHistoryEntry, PluginPackageOperationResult, PluginPackageStage, PluginPackageTransaction,
    PLUGIN_PACKAGE_HISTORY_LIMIT, PLUGIN_PACKAGE_HISTORY_METADATA_FILE, PLUGIN_PACKAGE_TRANSACTION_FILE,
};
use crate::plugin_package_provenance::{clone_plugin_package_provenance, equal_plugin_package_provenance, validate_plugin_package_provenance_for_package};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

impl PluginPackageManager<'_> {
    /// Go `ApplyStage`: a single stage (not one that defers its
    /// relationships to a batch) installed once its source approval and
    /// privilege digest are given and nothing changed since staging; then
    /// probation starts.
    pub fn apply_stage(&self, request: &PluginPackageApplyRequest) -> Result<PluginPackageOperationResult> {
        let stage = self.load_stage(go_trim_space(&veer_gocompat::strings::to_lower(&request.stage_id)))?;
        if stage.deferred_relationships {
            return Err(anyhow!("plugin stage defers relationship validation and must be applied as part of a batch"));
        }
        self.ensure_plugin_package_mutation_allowed(&[stage.plugin_id.clone()])?;
        self.validate_plugin_package_source_approval(&stage, request)?;
        if !stage.privilege_additions.is_empty() && go_trim_space(&request.approved_privilege_digest) != stage.privilege_digest {
            return Err(anyhow!("plugin privilege expansion requires approval digest {}", stage.privilege_digest));
        }
        let current = self.load_current_plugin(&stage.plugin_id)?;
        if current.is_none() {
            self.enforce_plugin_package_installed_quota(1)?;
        }
        let usage = crate::plugin_package_quota::measure_plugin_package_managed_usage(&[stage.candidate_dir.as_str()])?;
        self.enforce_plugin_package_storage_quota(usage.bytes)?;
        let mut current_version = String::new();
        let mut current_fingerprint = String::new();
        let mut current_privileges = Default::default();
        if let Some(current) = current.as_ref() {
            current_version = current.version().to_string();
            current_privileges = plugin_privilege_summary(current).0;
            current_fingerprint = plugin_directory_fingerprint_lossy(&filepath_join(&self.plugins_root, current.id()));
        }
        if current_version != stage.existing_version || current_fingerprint != stage.existing_fingerprint {
            return Err(anyhow!(
                "plugin source changed after staging: expected version {}, found {}",
                veer_gocompat::fmt::quote(&stage.existing_version),
                veer_gocompat::fmt::quote(&current_version)
            ));
        }
        let (candidate, _, _) = self.validate_candidate_directory(&stage.candidate_dir)?;
        let (candidate_privileges, candidate_digest) = plugin_privilege_summary(&candidate);
        if candidate_digest != stage.privilege_digest || plugin_privilege_additions(&current_privileges, &candidate_privileges)[..] != stage.privilege_additions[..] {
            return Err(anyhow!("plugin privilege set changed after staging"));
        }
        if plugin_runtime_surface_digest(&plugin_runtime_surface_from_loaded(&candidate)) != stage.runtime_surface_digest {
            return Err(anyhow!("plugin runtime surface changed after staging"));
        }
        let remembered = self.remember_plugin_package_publishers(&[PluginPackagePublisherApproval { stage: stage.clone(), request: request.clone() }])?;
        let installed = self.prepare_install_transaction(&stage, current.as_ref()).and_then(|mut tx| {
            let (history_id, runtime_applied) = self.execute_install_transaction(&mut tx)?;
            Ok((tx, history_id, runtime_applied))
        });
        let (tx, history_id, runtime_applied) = match installed {
            Ok(installed) => installed,
            Err(err) => {
                self.rollback_remembered_plugin_publishers(&remembered, "plugin package apply failed");
                return Err(err);
            }
        };
        let _ = remove_plugin_package_managed_path(&self.state_root, &stage.stage_dir);
        let mut result = PluginPackageOperationResult {
            plugin_id: stage.plugin_id.clone(),
            version: stage.version.clone(),
            operation: tx.operation.clone(),
            history_id,
            runtime_applied,
            ..Default::default()
        };
        if !self.suppress_probation() {
            let fallback_history_id = if result.operation == "rollback" { String::new() } else { result.history_id.clone() };
            match self.start_plugin_package_probation(&result.plugin_id, &result.version, &fallback_history_id, result.runtime_applied) {
                Err(err) => {
                    result.warnings.push(format!("plugin installed but probation could not be started: {err:#}"));
                    record_plugin_audit(
                        self.db(),
                        &result.plugin_id,
                        "package.probation_started",
                        "system",
                        "error",
                        audit_details([("version", GoValue::String(result.version.clone())), ("error", GoValue::String(format!("{err:#}")))]),
                    );
                }
                Ok(probation) => {
                    record_plugin_audit(
                        self.db(),
                        &result.plugin_id,
                        "package.probation_started",
                        "system",
                        "success",
                        audit_details([
                            ("version", GoValue::String(result.version.clone())),
                            ("pending", GoValue::Bool(probation.pending)),
                            ("expires_at", GoValue::String(probation.expires_at.clone())),
                        ]),
                    );
                    result.probation = Some(Box::new(probation));
                }
            }
        }
        if let Some(pm) = self.pm {
            result.catalog = Some(Box::new(pm.plugin_catalog_with_config(self.cfg.as_deref())));
        }
        record_plugin_audit(
            self.db(),
            &result.plugin_id,
            &format!("package.{}", result.operation),
            "system",
            "success",
            audit_details([
                ("version", GoValue::String(result.version.clone())),
                ("history_id", GoValue::String(result.history_id.clone())),
                ("runtime_applied", GoValue::Bool(result.runtime_applied)),
            ]),
        );
        Ok(result)
    }

    /// Go `prepareInstallTransaction`: the candidate copied into a new
    /// transaction directory and the `prepared` journal written.
    pub fn prepare_install_transaction(&self, stage: &PluginPackageStage, current: Option<&LoadedPlugin>) -> Result<PluginPackageTransaction> {
        let previous_provenance =
            self.load_plugin_package_provenance(&stage.plugin_id).map_err(|err| anyhow!("load current plugin provenance: {err:#}"))?;
        if current.is_none() && previous_provenance.is_some() {
            return Err(anyhow!("plugin {} has provenance but is not installed", stage.plugin_id));
        }
        if let Some(current) = current {
            validate_plugin_package_provenance_for_package(previous_provenance.as_deref(), current.id(), current.version())
                .map_err(|err| anyhow!("validate current plugin provenance: {err:#}"))?;
        }
        let candidate_provenance = clone_plugin_package_provenance(stage.provenance.as_deref());
        validate_plugin_package_provenance_for_package(candidate_provenance.as_deref(), &stage.plugin_id, &stage.version)
            .map_err(|err| anyhow!("validate candidate plugin provenance: {err:#}"))?;
        let tx_id = new_plugin_package_id()?;
        let tx_dir = self.state_path(&["transactions", &tx_id]);
        mkdir_private(&tx_dir)?;
        let candidate_dir = filepath_join(&tx_dir, "candidate");
        if let Err(err) = copy_plugin_directory_strict(&stage.candidate_dir, &candidate_dir) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(anyhow!("copy staged plugin candidate: {err:#}"));
        }
        let target_dir = filepath_join(&self.plugins_root, &stage.plugin_id);
        let mut operation = if current.is_some() { "update" } else { "install" };
        if !stage.history_id.is_empty() {
            operation = "rollback";
        }
        let created_at = GoTime::now().utc();
        let mut tx = PluginPackageTransaction {
            id: tx_id.clone(),
            history_id: plugin_package_history_id(&created_at, &tx_id),
            operation: operation.to_string(),
            plugin_id: stage.plugin_id.clone(),
            version: stage.version.clone(),
            archive_sha256: stage.archive_sha256.clone(),
            resource_migration_id: tx_id.clone(),
            phase: "prepared".to_string(),
            target_dir,
            candidate_dir,
            backup_dir: filepath_join(&tx_dir, "backup"),
            stage_dir: stage.stage_dir.clone(),
            created_at: created_at.format(RFC3339_NANO),
            previous_provenance: clone_plugin_package_provenance(previous_provenance.as_deref()),
            candidate_provenance,
            ..Default::default()
        };
        if let Some(current) = current {
            tx.previous_version = current.version().to_string();
            tx.previous_privilege_digest = plugin_privilege_summary(current).1;
            tx.previous_fingerprint = plugin_directory_fingerprint_lossy(&tx.target_dir);
        }
        if let Err(err) = self.write_transaction(&tx) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(err);
        }
        Ok(tx)
    }

    /// Go `executeInstallTransaction`: the old directory moved into the
    /// transaction, the candidate into place, the resource migration
    /// opened, the runtime changed, then the migration and provenance
    /// committed and the history finalized; a failure before the runtime is
    /// prepared rolls everything back. The history id and whether the
    /// runtime was applied.
    pub fn execute_install_transaction(&self, tx: &mut PluginPackageTransaction) -> Result<(String, bool)> {
        let tx_dir = path_dir(&tx.candidate_dir);
        let target_exists = match regular_plugin_directory_exists(&tx.target_dir) {
            Ok(exists) => exists,
            Err(err) => {
                let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
                return Err(err);
            }
        };
        if target_exists {
            if let Err(err) = rename(&tx.target_dir, &tx.backup_dir) {
                let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
                return Err(anyhow!("move current plugin to transaction backup: {err:#}"));
            }
            tx.phase = "old_moved".to_string();
            if let Err(err) = self.write_transaction(tx) {
                let rollback = rename(&tx.backup_dir, &tx.target_dir);
                let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
                if let Err(rollback_err) = rollback {
                    return Err(anyhow!("write transaction state: {err:#}; restore backup: {rollback_err:#}"));
                }
                return Err(err);
            }
        }
        if let Err(err) = rename(&tx.candidate_dir, &tx.target_dir) {
            if target_exists {
                let _ = rename(&tx.backup_dir, &tx.target_dir);
            }
            let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
            return Err(anyhow!("activate plugin candidate: {err:#}"));
        }
        tx.phase = "new_moved".to_string();
        if let Err(err) = self.write_transaction(tx) {
            return Err(self.rollback_install_transaction(tx, err, false));
        }
        if let Err(err) = self.begin_package_resource_migration(tx) {
            return Err(self.rollback_install_transaction(tx, err, false));
        }
        let runtime_applied = match self.apply_runtime_change(&tx.plugin_id) {
            Ok(applied) => applied,
            Err(err) => return Err(self.rollback_install_transaction(tx, err, true)),
        };
        tx.phase = "runtime_prepared".to_string();
        if let Err(err) = self.write_transaction(tx) {
            return Err(self.rollback_install_transaction(tx, err, true));
        }
        self.commit_package_resource_migration(tx)
            .map_err(|err| anyhow!("plugin runtime prepared but resource migration commit failed; recovery will retry: {err:#}"))?;
        self.apply_plugin_package_transaction_provenance(tx)
            .map_err(|err| anyhow!("plugin runtime prepared but provenance commit failed; recovery will retry: {err:#}"))?;
        tx.phase = "runtime_applied".to_string();
        self.write_transaction(tx).map_err(|err| anyhow!("plugin runtime applied but transaction journal update failed: {err:#}"))?;
        let history_id = self
            .finalize_transaction_history(tx, &plugin_package_transaction_history_reason(tx))
            .map_err(|err| anyhow!("plugin runtime applied but history finalization failed: {err:#}"))?;
        remove_plugin_package_managed_path(&self.state_root, &tx_dir).map_err(|err| anyhow!("plugin installed but transaction cleanup failed: {err:#}"))?;
        Ok((history_id, runtime_applied))
    }

    /// Go `rollbackInstallTransaction`: the migration rolled back, the
    /// candidate moved aside, the backup and provenance restored, the
    /// runtime changed back when it was attempted; the error to report.
    pub fn rollback_install_transaction(&self, tx: &PluginPackageTransaction, cause: anyhow::Error, runtime_attempted: bool) -> anyhow::Error {
        let mut cause = cause;
        if let Err(err) = self.rollback_package_resource_migration(tx) {
            cause = anyhow!("{cause:#}; rollback resource migration: {err:#}");
        }
        let tx_dir = path_dir(&tx.backup_dir);
        let failed_dir = filepath_join(&tx_dir, "failed-candidate");
        if regular_plugin_directory_exists(&tx.target_dir).unwrap_or(false) {
            if let Err(err) = rename(&tx.target_dir, &failed_dir) {
                return anyhow!("{cause:#}; move failed candidate for rollback: {err:#}");
            }
        }
        if regular_plugin_directory_exists(&tx.backup_dir).unwrap_or(false) {
            if let Err(err) = rename(&tx.backup_dir, &tx.target_dir) {
                return anyhow!("{cause:#}; restore previous plugin source: {err:#}");
            }
        }
        if let Err(err) = self.restore_plugin_package_transaction_provenance(tx) {
            return anyhow!("{cause:#}; restore previous plugin provenance: {err:#}");
        }
        let restore = if runtime_attempted { self.apply_runtime_change(&tx.plugin_id).err() } else { None };
        let _ = remove_plugin_package_managed_path(&self.state_root, &tx_dir);
        if let Some(restore_err) = restore {
            return anyhow!("{cause:#}; restore previous plugin runtime: {restore_err:#}");
        }
        cause
    }

    /// Go `beginPackageResourceMigration`: the package's resource
    /// migration transaction opened on the control runtime once no
    /// reconcile pass runs.
    pub fn begin_package_resource_migration(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.begin_resource_migration_on_runtime(&tx.resource_migration_id)
    }

    pub(crate) fn begin_resource_migration_on_runtime(&self, id: &str) -> Result<()> {
        let Some(pm) = self.pm else { return Ok(()) };
        let Some(runtime) = pm.plugin_control_runtime() else { return Ok(()) };
        if id.is_empty() {
            return Ok(());
        }
        let Some(migrations) = runtime.as_resource_migration_transaction_runtime() else { return Ok(()) };
        pm.begin_plugin_resource_migration_after_pass(migrations, id)
    }

    /// Go `commitPackageResourceMigration`: through the runtime that holds
    /// the transaction open, else in the database.
    pub fn commit_package_resource_migration(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.commit_resource_migration(&tx.resource_migration_id)
    }

    pub(crate) fn commit_resource_migration(&self, id: &str) -> Result<()> {
        if let Some(runtime) = self.pm.and_then(|pm| pm.plugin_control_runtime()) {
            if let Some(migrations) = runtime.as_resource_migration_transaction_runtime() {
                if migrations.plugin_resource_migration_transaction_id() == id {
                    return migrations.commit_plugin_resource_migration_transaction();
                }
            }
        }
        match self.db() {
            Some(db) => crate::plugin_resource_migration::commit_plugin_resource_migration_transaction(db, id),
            None => Ok(()),
        }
    }

    /// Go `rollbackPackageResourceMigration`.
    pub fn rollback_package_resource_migration(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.rollback_resource_migration(&tx.resource_migration_id)
    }

    pub(crate) fn rollback_resource_migration(&self, id: &str) -> Result<()> {
        if let Some(runtime) = self.pm.and_then(|pm| pm.plugin_control_runtime()) {
            if let Some(migrations) = runtime.as_resource_migration_transaction_runtime() {
                if migrations.plugin_resource_migration_transaction_id() == id {
                    return migrations.rollback_plugin_resource_migration_transaction();
                }
            }
        }
        match self.db() {
            Some(db) => crate::plugin_resource_migration::rollback_plugin_resource_migration_transaction(db, id),
            None => Ok(()),
        }
    }

    /// Go `applyRuntimeChange`: the plugin's catalog update applied and the
    /// workers redistributed (nothing without a running manager); whether
    /// the runtime was changed.
    pub fn apply_runtime_change(&self, plugin_id: &str) -> Result<bool> {
        if let Some(hook) = self.runtime_apply.as_ref() {
            return hook(plugin_id);
        }
        let Some(pm) = self.pm else { return Ok(false) };
        if self.cfg.is_none() || !self.cfg().plugins_enabled() {
            return Ok(false);
        }
        pm.apply_plugin_catalog_update_selection(Some(&[plugin_id.to_string()]))?;
        pm.redistribute_workers();
        Ok(true)
    }

    /// [`Self::apply_runtime_change`] for a plugin that was only disabled. Go
    /// looked for an update of its files here too, found none and gave up
    /// before the reconcile that stops the plugin.
    pub fn apply_runtime_disable(&self, plugin_id: &str) -> Result<bool> {
        if let Some(hook) = self.runtime_apply.as_ref() {
            return hook(plugin_id);
        }
        let Some(pm) = self.pm else { return Ok(false) };
        if self.cfg.is_none() || !self.cfg().plugins_enabled() {
            return Ok(false);
        }
        // An error is another plugin's, or the reconcile did not run; the
        // monitor repeats it either way.
        let result = pm.reconcile_plugins_for_runtime_with_error().1;
        if let Err(err) = &result {
            veer_gocompat::log::printf!("plugin {plugin_id}: reconcile after it was disabled: {err:#}");
        }
        pm.redistribute_workers();
        Ok(result.is_ok())
    }

    /// Go `applyRuntimeChanges`: one catalog update for several plugins.
    pub fn apply_runtime_changes(&self, plugin_ids: &[String]) -> Result<bool> {
        let plugin_ids = crate::plugin_package_batch::normalize_plugin_package_batch_plugin_ids(plugin_ids);
        if plugin_ids.is_empty() {
            return Ok(false);
        }
        if let Some(hook) = self.runtime_apply_batch.as_ref() {
            return hook(&plugin_ids);
        }
        if let Some(hook) = self.runtime_apply.as_ref() {
            if plugin_ids.len() != 1 {
                return Err(anyhow!("batch runtime test hook is unavailable"));
            }
            return hook(&plugin_ids[0]);
        }
        let Some(pm) = self.pm else { return Ok(false) };
        if self.cfg.is_none() || !self.cfg().plugins_enabled() {
            return Ok(false);
        }
        pm.apply_plugin_catalog_update_selection(Some(&plugin_ids))?;
        pm.redistribute_workers();
        Ok(true)
    }

    /// Go `loadCurrentPlugin`: the installed plugin (with its registered
    /// surface when registration works), or none.
    pub fn load_current_plugin(&self, plugin_id: &str) -> Result<Option<LoadedPlugin>> {
        if !plugin_id_matches(plugin_id) || reserved_builtin_plugin_id(plugin_id) {
            return Err(anyhow!("invalid plugin id"));
        }
        let root = filepath_join(&self.plugins_root, plugin_id);
        if !regular_plugin_directory_exists(&root)? {
            return Ok(None);
        }
        let mut plugin = crate::plugin_runtime::load_plugin_from_dir(&root, plugin_id)?;
        let validation_cfg = plugin_package_validation_config(self.cfg.as_deref(), &self.plugins_root);
        if let Ok(registered) = register_plugin_package_candidate(plugin.clone(), Some(&validation_cfg)) {
            plugin = registered;
        }
        if plugin.id() != plugin_id {
            return Err(anyhow!("plugin directory {plugin_id} contains manifest id {}", plugin.id()));
        }
        Ok(Some(plugin))
    }

    /// Go `writeTransaction`.
    pub fn write_transaction(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.validate_transaction_paths(tx)?;
        write_plugin_package_json_atomic(&self.state_path(&["transactions", &tx.id, PLUGIN_PACKAGE_TRANSACTION_FILE]), tx, true)
    }

    /// Go `validateTransactionPaths`: identity, history id, operation and
    /// phase, and every path inside the roots the manager owns.
    pub fn validate_transaction_paths(&self, tx: &PluginPackageTransaction) -> Result<()> {
        if validate_plugin_package_id(&tx.id).is_err() || !plugin_id_matches(&tx.plugin_id) || reserved_builtin_plugin_id(&tx.plugin_id) {
            return Err(anyhow!("invalid plugin package transaction identity"));
        }
        match GoTime::parse(RFC3339_NANO, &tx.created_at) {
            Ok(created_at) if tx.history_id == plugin_package_history_id(&created_at, &tx.id) => {}
            _ => return Err(anyhow!("invalid plugin package transaction history identity")),
        }
        if !matches!(tx.operation.as_str(), "install" | "update" | "rollback" | "uninstall") {
            return Err(anyhow!("invalid plugin package transaction operation {}", veer_gocompat::fmt::quote(&tx.operation)));
        }
        if tx.purge_data && tx.operation != "uninstall" {
            return Err(anyhow!("plugin data purge is only valid for uninstall transactions"));
        }
        if !tx.resource_migration_id.is_empty() && validate_plugin_package_id(&tx.resource_migration_id).is_err() {
            return Err(anyhow!("invalid plugin package resource migration identity"));
        }
        if !matches!(tx.phase.as_str(), "prepared" | "old_moved" | "new_moved" | "runtime_prepared" | "runtime_applied") {
            return Err(anyhow!("invalid plugin package transaction phase {}", veer_gocompat::fmt::quote(&tx.phase)));
        }
        let expected_target = filepath_join(&self.plugins_root, &tx.plugin_id);
        if clean_path(&tx.target_dir) != clean_path(&expected_target) {
            return Err(anyhow!("plugin package transaction target is invalid"));
        }
        let tx_root = self.state_path(&["transactions", &tx.id]);
        for path in [&tx.candidate_dir, &tx.backup_dir] {
            if !path.is_empty() && (clean_path(path) == clean_path(&tx_root) || !crate::plugin_paths::path_within_root(&tx_root, path)) {
                return Err(anyhow!("plugin package transaction path escapes transaction root"));
            }
        }
        if !tx.stage_dir.is_empty() && !crate::plugin_paths::path_within_root(&self.state_path(&["staging"]), &tx.stage_dir) {
            return Err(anyhow!("plugin package transaction stage path is invalid"));
        }
        if tx.previous_version.is_empty() && tx.previous_provenance.is_some() {
            return Err(anyhow!("new plugin transaction cannot have previous provenance"));
        }
        if !tx.previous_version.is_empty() {
            validate_plugin_package_provenance_for_package(tx.previous_provenance.as_deref(), &tx.plugin_id, &tx.previous_version)
                .map_err(|err| anyhow!("invalid previous plugin provenance: {err:#}"))?;
        }
        if tx.operation == "uninstall" {
            if tx.candidate_provenance.is_some() {
                return Err(anyhow!("uninstall transaction cannot have candidate provenance"));
            }
        } else {
            validate_plugin_package_provenance_for_package(tx.candidate_provenance.as_deref(), &tx.plugin_id, &tx.version)
                .map_err(|err| anyhow!("invalid candidate plugin provenance: {err:#}"))?;
        }
        Ok(())
    }

    /// Go `recoverTransactions`: a transaction whose runtime was prepared
    /// is completed (migration and provenance committed, history written,
    /// an uninstall's resources cleaned and data purged); any earlier phase
    /// is rolled back to the previous source and runtime.
    pub fn recover_transactions(&self) -> Result<()> {
        let root = self.state_path(&["transactions"]);
        let entries = read_dir_sorted(&root).map_err(|err| anyhow!("read plugin package transactions: {err:#}"))?;
        for entry in entries {
            if !entry.is_dir || validate_plugin_package_id(&entry.name).is_err() {
                continue;
            }
            let tx_dir = filepath_join(&root, &entry.name);
            let mut tx: PluginPackageTransaction = read_plugin_package_json(&filepath_join(&tx_dir, PLUGIN_PACKAGE_TRANSACTION_FILE))
                .map_err(|err| anyhow!("read plugin package transaction {}: {err:#}", entry.name))?;
            self.validate_transaction_paths(&tx)?;
            if tx.phase == "runtime_prepared" || tx.phase == "runtime_applied" {
                if let Some(db) = self.db() {
                    crate::plugin_resource_migration::commit_plugin_resource_migration_transaction(db, &tx.resource_migration_id)
                        .map_err(|err| anyhow!("recover plugin resource migration {}: {err:#}", tx.plugin_id))?;
                }
                self.apply_plugin_package_transaction_provenance(&tx).map_err(|err| anyhow!("recover plugin provenance {}: {err:#}", tx.plugin_id))?;
                if tx.phase == "runtime_prepared" {
                    tx.phase = "runtime_applied".to_string();
                    self.write_transaction(&tx)?;
                }
                if tx.operation == "uninstall" {
                    let admin = crate::plugin_control_net::new_plugin_control_net_admin();
                    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(self.db(), Some(&admin), &tx.plugin_id)
                        .map_err(|err| anyhow!("recover plugin-owned resource cleanup {}: {err:#}", tx.plugin_id))?;
                }
                self.finalize_transaction_history(&tx, &plugin_package_transaction_history_reason(&tx))?;
                if tx.purge_data {
                    crate::plugin_blob_store::purge_plugin_blob_data_for_runtime(self.pm, &self.state_root, &tx.plugin_id)
                        .map_err(|err| anyhow!("recover plugin blob purge {}: {err:#}", tx.plugin_id))?;
                    crate::plugin_control_process::purge_plugin_process_work_dirs(&self.state_root, &tx.plugin_id)
                        .map_err(|err| anyhow!("recover plugin process work directory purge {}: {err:#}", tx.plugin_id))?;
                    crate::plugin_file_store::purge_plugin_file_data(&self.state_root, &tx.plugin_id)
                        .map_err(|err| anyhow!("recover plugin file area purge {}: {err:#}", tx.plugin_id))?;
                    veer_store::delete_plugin_data(self.db(), &tx.plugin_id).map_err(|err| anyhow!("recover plugin data purge {}: {err:#}", tx.plugin_id))?;
                }
                remove_plugin_package_managed_path(&self.state_root, &tx_dir)?;
                continue;
            }
            if let Some(db) = self.db() {
                crate::plugin_resource_migration::rollback_plugin_resource_migration_transaction(db, &tx.resource_migration_id)
                    .map_err(|err| anyhow!("rollback recovered plugin resource migration {}: {err:#}", tx.plugin_id))?;
            }
            let target_exists = regular_plugin_directory_exists(&tx.target_dir);
            let backup_exists = regular_plugin_directory_exists(&tx.backup_dir);
            let target_exists = target_exists?;
            let backup_exists = backup_exists?;
            if backup_exists {
                if target_exists {
                    rename(&tx.target_dir, &filepath_join(&tx_dir, "recovered-candidate"))?;
                }
                rename(&tx.backup_dir, &tx.target_dir)?;
            } else if target_exists && tx.phase == "new_moved" && tx.previous_version.is_empty() {
                rename(&tx.target_dir, &filepath_join(&tx_dir, "recovered-candidate"))?;
            }
            self.restore_plugin_package_transaction_provenance(&tx)
                .map_err(|err| anyhow!("restore recovered plugin provenance {}: {err:#}", tx.plugin_id))?;
            self.apply_runtime_change(&tx.plugin_id).map_err(|err| anyhow!("restore recovered plugin runtime {}: {err:#}", tx.plugin_id))?;
            remove_plugin_package_managed_path(&self.state_root, &tx_dir)?;
        }
        Ok(())
    }

    /// Go `finalizeTransactionHistory`: the transaction's backup becomes
    /// the history entry `history/<plugin>/<history id>/` (metadata first,
    /// so a crash at any point finishes the same way), then old history is
    /// pruned. "" when there was no previous version.
    pub fn finalize_transaction_history(&self, tx: &PluginPackageTransaction, reason: &str) -> Result<String> {
        let backup_exists = regular_plugin_directory_exists(&tx.backup_dir)?;
        let created_at = GoTime::parse(RFC3339_NANO, &tx.created_at).map_err(|err| anyhow!("parse plugin transaction creation time: {err}"))?;
        let history_id = plugin_package_history_id(&created_at, &tx.id);
        if tx.history_id != history_id {
            return Err(anyhow!("plugin transaction history identity changed"));
        }
        let history_dir = self.state_path(&["history", &tx.plugin_id, &history_id]);
        let plugin_dir = filepath_join(&history_dir, "plugin");
        let history_plugin_exists = regular_plugin_directory_exists(&plugin_dir)?;
        if !backup_exists && !history_plugin_exists {
            if tx.previous_version.is_empty() {
                return Ok(String::new());
            }
            return Err(anyhow!("plugin history source is missing for transaction {}", tx.id));
        }
        if backup_exists && history_plugin_exists {
            return Err(anyhow!("plugin history contains both transaction backup and finalized source"));
        }
        let entry = PluginPackageHistoryEntry {
            id: history_id.clone(),
            plugin_id: tx.plugin_id.clone(),
            version: tx.previous_version.clone(),
            source_fingerprint: tx.previous_fingerprint.clone(),
            privilege_digest: tx.previous_privilege_digest.clone(),
            created_at: created_at.utc().format(RFC3339_NANO),
            reason: reason.to_string(),
            provenance: clone_plugin_package_provenance(tx.previous_provenance.as_deref()),
            ..Default::default()
        };
        let metadata_path = filepath_join(&history_dir, PLUGIN_PACKAGE_HISTORY_METADATA_FILE);
        if history_plugin_exists {
            validate_plugin_package_history_metadata(&metadata_path, &entry)?;
            self.prune_history(&tx.plugin_id)?;
            return Ok(history_id);
        }
        crate::plugin_package_trust::ensure_plugin_package_directory(&history_dir, 0o700)?;
        match std::fs::symlink_metadata(&metadata_path) {
            Ok(_) => validate_plugin_package_history_metadata(&metadata_path, &entry)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => write_plugin_package_json_atomic(&metadata_path, &entry, false)?,
            Err(err) => return Err(crate::plugin_package_trust::path_error("lstat", &metadata_path, err)),
        }
        rename(&tx.backup_dir, &plugin_dir)?;
        self.prune_history(&tx.plugin_id)?;
        Ok(history_id)
    }

    /// Go `ListHistory`: the plugin's history entries, newest first, each
    /// checked against its directory and with its source present.
    pub fn list_history(&self, plugin_id: &str) -> Result<Vec<PluginPackageHistoryEntry>> {
        if !plugin_id_matches(plugin_id) || reserved_builtin_plugin_id(plugin_id) {
            return Err(anyhow!("invalid plugin id"));
        }
        let root = self.state_path(&["history", plugin_id]);
        let entries = match read_dir_sorted(&root) {
            Ok(entries) => entries,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut history = Vec::with_capacity(entries.len());
        for dir_entry in entries {
            if !dir_entry.is_dir || !valid_plugin_package_history_id(&dir_entry.name) {
                continue;
            }
            let history_dir = filepath_join(&root, &dir_entry.name);
            let mut entry: PluginPackageHistoryEntry = read_plugin_package_json(&filepath_join(&history_dir, PLUGIN_PACKAGE_HISTORY_METADATA_FILE))?;
            if entry.id != dir_entry.name || entry.plugin_id != plugin_id {
                return Err(anyhow!("plugin history {} failed identity validation", dir_entry.name));
            }
            validate_plugin_package_provenance_for_package(entry.provenance.as_deref(), &entry.plugin_id, &entry.version)
                .map_err(|err| anyhow!("plugin history {} provenance: {err:#}", dir_entry.name))?;
            let plugin_dir = filepath_join(&history_dir, "plugin");
            if !regular_plugin_directory_exists(&plugin_dir)? {
                return Err(anyhow!("plugin history content is missing"));
            }
            entry.plugin_dir = plugin_dir;
            history.push(entry);
        }
        history.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(history)
    }

    /// Go `pruneHistory`: entries beyond the newest ten are removed.
    pub fn prune_history(&self, plugin_id: &str) -> Result<()> {
        let history = self.list_history(plugin_id)?;
        if history.len() <= PLUGIN_PACKAGE_HISTORY_LIMIT {
            return Ok(());
        }
        for entry in &history[PLUGIN_PACKAGE_HISTORY_LIMIT..] {
            remove_plugin_package_managed_path(&self.state_root, &path_dir(&entry.plugin_dir))?;
        }
        Ok(())
    }
}

/// Go `regularPluginDirectoryExists`: whether `path` is a real directory
/// (a symlink or a file there is an error).
pub fn regular_plugin_directory_exists(path: &str) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(crate::plugin_package_trust::path_error("lstat", path, err)),
        Ok(info) if info.file_type().is_symlink() || !info.is_dir() => Err(anyhow!("managed plugin path {path} is not a regular directory")),
        Ok(_) => Ok(true),
    }
}

/// Go `validatePluginPackageHistoryMetadata`: the metadata already written
/// for a history entry must be the one the transaction would write.
pub fn validate_plugin_package_history_metadata(path: &str, expected: &PluginPackageHistoryEntry) -> Result<()> {
    let actual: PluginPackageHistoryEntry = read_plugin_package_json(path).map_err(|err| anyhow!("read plugin history metadata: {err:#}"))?;
    if actual.id != expected.id
        || actual.plugin_id != expected.plugin_id
        || actual.version != expected.version
        || actual.archive_sha256 != expected.archive_sha256
        || actual.source_fingerprint != expected.source_fingerprint
        || actual.privilege_digest != expected.privilege_digest
        || actual.created_at != expected.created_at
        || actual.reason != expected.reason
        || !equal_plugin_package_provenance(actual.provenance.as_deref(), expected.provenance.as_deref())
    {
        return Err(anyhow!("plugin history metadata failed transaction validation"));
    }
    validate_plugin_package_provenance_for_package(actual.provenance.as_deref(), &actual.plugin_id, &actual.version)
        .map_err(|err| anyhow!("plugin history provenance validation failed: {err:#}"))
}

/// Go `pluginPackageHistoryID`: the transaction time
/// (`20060102T150405.000000000Z`) and the first 8 digits of its id.
pub fn plugin_package_history_id(created_at: &GoTime, transaction_id: &str) -> String {
    format!("{}-{}", created_at.utc().format("20060102T150405.000000000Z"), &transaction_id[..transaction_id.len().min(8)])
}

/// Go `pluginPackageTransactionHistoryReason`.
pub fn plugin_package_transaction_history_reason(tx: &PluginPackageTransaction) -> String {
    if tx.operation == "uninstall" {
        return "uninstalled".to_string();
    }
    format!("replaced by {}", tx.version)
}

/// Go `validPluginPackageHistoryID`.
pub fn valid_plugin_package_history_id(value: &str) -> bool {
    if value.len() < 20 || value.len() > 64 || value.contains(['/', '\\', '\0']) {
        return false;
    }
    value.chars().all(|r| r.is_ascii_digit() || ('a'..='f').contains(&r) || matches!(r, 'T' | 'Z' | '.' | '-'))
}

/// Go `filepath.Clean` with the platform's rules.
pub fn clean_path(path: &str) -> String {
    if cfg!(unix) {
        veer_gocompat::filepath::clean(path)
    } else {
        filepath_join(path, ".")
    }
}

/// Go `filepath.Dir` with the platform's rules.
pub fn path_dir(path: &str) -> String {
    if cfg!(unix) {
        return veer_gocompat::filepath::dir(path);
    }
    std::path::Path::new(path).parent().map(|dir| dir.to_string_lossy().into_owned()).filter(|dir| !dir.is_empty()).unwrap_or_else(|| ".".to_string())
}

/// `filepath.Join(parts...)` with the platform's rules.
pub fn join_paths(root: &str, parts: &[&str]) -> String {
    parts.iter().fold(root.to_string(), |path, part| filepath_join(&path, part))
}

#[cfg(test)]
mod tests;
