//! Port of internal/app/plugin_package_probation_recovery.go: a failed
//! probation group recovered as one `batch_recover` transaction: members
//! with history roll back to it, first installs are uninstalled, and the
//! catalog after the recovery must leave no other plugin unavailable.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoSlice;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_apply::{join_paths, plugin_package_history_id};
use crate::plugin_package_archive::{copy_plugin_directory_strict, remove_plugin_package_managed_path};
use crate::plugin_package_batch::PLUGIN_PACKAGE_BATCH_PHASE_PREPARED;
use crate::plugin_package_probation_group::validate_plugin_package_probation_group;
use crate::plugin_package_provenance::{clone_plugin_package_provenance, validate_plugin_package_provenance_for_package};
use crate::plugin_package_stage::{
    load_plugin_catalog_for_validation, mark_plugin_package_candidate_active, plugin_directory_fingerprint, plugin_package_validation_config,
    plugin_privilege_summary, register_plugin_package_candidate,
};
use crate::plugin_package_trust::{mkdir_all_private, mkdir_private, new_plugin_package_id, PluginPackageManager};
use crate::plugin_package_types::{PluginPackageBatchOperationResult, PluginPackageBatchTransaction, PluginPackageBatchTransactionItem, PluginPackageProbationGroup};
use crate::plugin_runtime::PLUGIN_STATUS_ERROR;

impl PluginPackageManager<'_> {
    /// Go `recoverPluginPackageProbationGroup`: every member must still be
    /// the version on probation; the recovery batch is prepared, checked
    /// against the catalog and executed.
    pub fn recover_plugin_package_probation_group(&self, group: &PluginPackageProbationGroup) -> Result<PluginPackageBatchOperationResult> {
        validate_plugin_package_probation_group(group)?;
        for member in group.members.iter() {
            let current = self.load_current_plugin(&member.plugin_id)?;
            if current.as_ref().is_none_or(|current| current.version() != member.version) {
                return Err(anyhow!("plugin {} changed during probation: expected {}", member.plugin_id, member.version));
            }
        }
        let mut tx = self.prepare_plugin_package_probation_group_recovery(group)?;
        if let Err(err) = self.validate_plugin_package_probation_recovery_catalog(&tx) {
            let _ = remove_plugin_package_managed_path(&self.state_root, &self.plugin_package_batch_dir(&tx.id));
            return Err(err);
        }
        let previous_recovery = self.set_probation_recovery(true);
        let result = self.execute_plugin_package_batch_transaction(&mut tx);
        self.set_probation_recovery(previous_recovery);
        result
    }

    /// Go `preparePluginPackageProbationGroupRecovery`.
    pub fn prepare_plugin_package_probation_group_recovery(&self, group: &PluginPackageProbationGroup) -> Result<PluginPackageBatchTransaction> {
        let batch_id = new_plugin_package_id()?;
        let batch_dir = self.plugin_package_batch_dir(&batch_id);
        mkdir_private(&batch_dir)?;
        let result = self.prepare_plugin_package_probation_group_recovery_items(&batch_id, &batch_dir, group);
        if result.is_err() {
            let _ = remove_plugin_package_managed_path(&self.state_root, &batch_dir);
        }
        result
    }

    fn prepare_plugin_package_probation_group_recovery_items(
        &self,
        batch_id: &str,
        batch_dir: &str,
        group: &PluginPackageProbationGroup,
    ) -> Result<PluginPackageBatchTransaction> {
        mkdir_all_private(&filepath_join(batch_dir, "candidates"))?;
        mkdir_all_private(&filepath_join(batch_dir, "backups"))?;
        let created_at = GoTime::now().utc();
        let mut tx = PluginPackageBatchTransaction {
            id: batch_id.to_string(),
            operation: "batch_recover".to_string(),
            resource_migration_id: batch_id.to_string(),
            probation_group_id: group.id.clone(),
            phase: PLUGIN_PACKAGE_BATCH_PHASE_PREPARED.to_string(),
            created_at: created_at.format(RFC3339_NANO),
            items: GoSlice::new(),
        };
        for member in group.members.iter() {
            let current = match self.load_current_plugin(&member.plugin_id) {
                Ok(Some(current)) => current,
                Ok(None) => return Err(anyhow!("load probation candidate {}: plugin is not installed", member.plugin_id)),
                Err(err) => return Err(anyhow!("load probation candidate {}: {err:#}", member.plugin_id)),
            };
            let current_provenance = self
                .load_plugin_package_provenance(&member.plugin_id)
                .map_err(|err| anyhow!("load probation candidate {} provenance: {err:#}", member.plugin_id))?;
            validate_plugin_package_provenance_for_package(current_provenance.as_deref(), &member.plugin_id, current.version())
                .map_err(|err| anyhow!("validate probation candidate {} provenance: {err:#}", member.plugin_id))?;
            let transaction_id = new_plugin_package_id()?;
            let current_fingerprint = plugin_directory_fingerprint(&filepath_join(&self.plugins_root, &member.plugin_id))?;
            let (_, current_privilege_digest) = plugin_privilege_summary(&current);
            let mut item = PluginPackageBatchTransactionItem {
                transaction_id: transaction_id.clone(),
                history_id: plugin_package_history_id(&created_at, &transaction_id),
                plugin_id: member.plugin_id.clone(),
                version: current.version().to_string(),
                previous_version: current.version().to_string(),
                previous_privilege_digest: current_privilege_digest,
                previous_fingerprint: current_fingerprint,
                target_dir: filepath_join(&self.plugins_root, &member.plugin_id),
                backup_dir: join_paths(batch_dir, &["backups", &member.plugin_id]),
                previous_provenance: clone_plugin_package_provenance(current_provenance.as_deref()),
                ..Default::default()
            };
            if member.previous_history_id.is_empty() {
                item.operation = "uninstall".to_string();
                tx.items.push(item);
                continue;
            }
            let history = self.list_history(&member.plugin_id)?;
            let Some(selected) = history.iter().find(|entry| entry.id == member.previous_history_id) else {
                return Err(anyhow!("probation rollback history {} for {} is unavailable", member.previous_history_id, member.plugin_id));
            };
            let candidate_dir = join_paths(batch_dir, &["candidates", &member.plugin_id]);
            copy_plugin_directory_strict(&selected.plugin_dir, &candidate_dir)
                .map_err(|err| anyhow!("copy probation rollback candidate {}: {err:#}", member.plugin_id))?;
            let (candidate, _, _) = self
                .validate_candidate_directory_with_options(&candidate_dir, true)
                .map_err(|err| anyhow!("validate probation rollback candidate {}: {err:#}", member.plugin_id))?;
            if candidate.id() != member.plugin_id || candidate.version() != selected.version {
                return Err(anyhow!("probation rollback history identity mismatch for {}", member.plugin_id));
            }
            let candidate_fingerprint = plugin_directory_fingerprint(&candidate_dir)?;
            item.operation = "rollback".to_string();
            item.version = candidate.version().to_string();
            item.candidate_dir = candidate_dir;
            item.candidate_fingerprint = candidate_fingerprint;
            item.candidate_provenance = clone_plugin_package_provenance(selected.provenance.as_deref());
            tx.items.push(item);
        }
        self.write_plugin_package_batch_transaction(&tx)?;
        Ok(tx)
    }

    /// Go `validatePluginPackageProbationRecoveryCatalog`: the catalog with
    /// the uninstalled members removed and the rollback candidates in
    /// place makes no other plugin unavailable.
    pub fn validate_plugin_package_probation_recovery_catalog(&self, tx: &PluginPackageBatchTransaction) -> Result<()> {
        if tx.operation != "batch_recover" {
            return Err(anyhow!("invalid probation recovery transaction"));
        }
        let validation_cfg = plugin_package_validation_config(self.cfg.as_deref(), &self.plugins_root);
        let mut baseline = load_plugin_catalog_for_validation(&validation_cfg, self.db());
        let baseline_status: BTreeMap<String, String> = baseline.plugins.iter().map(|plugin| (plugin.id().to_string(), plugin.status.clone())).collect();
        for item in tx.items.iter() {
            if item.operation == "uninstall" {
                baseline.plugins.retain(|plugin| plugin.id() != item.plugin_id);
                continue;
            }
            let candidate = crate::plugin_runtime::load_plugin_from_dir(&item.candidate_dir, &item.plugin_id)?;
            let mut candidate = register_plugin_package_candidate(candidate, Some(&validation_cfg))?;
            mark_plugin_package_candidate_active(&mut candidate);
            match baseline.plugins.iter_mut().find(|plugin| plugin.id() == item.plugin_id) {
                Some(slot) => *slot = candidate,
                None => return Err(anyhow!("probation recovery candidate {} is missing from the current catalog", item.plugin_id)),
            }
        }
        let resolved = crate::plugin_compatibility::resolve_plugin_catalog_relationships(baseline, &crate::plugin_compatibility::current_plugin_host_environment());
        let mut issues: Vec<String> = resolved
            .plugins
            .iter()
            .filter(|plugin| {
                !plugin.builtin && plugin.status == PLUGIN_STATUS_ERROR && baseline_status.get(plugin.id()).map(String::as_str).unwrap_or("") != PLUGIN_STATUS_ERROR
            })
            .map(|plugin| format!("{}: {}", plugin.id(), plugin.error))
            .collect();
        if !issues.is_empty() {
            issues.sort();
            return Err(anyhow!("probation group recovery would leave plugins unavailable: {}", issues.join("; ")));
        }
        Ok(())
    }
}
