//! Port of internal/app/plugin_package_probation_group.go: the probation
//! group of a batch (`probation-groups/<batch id>.json`) whose members
//! pass together and are recovered together; no member may be changed
//! while the group lasts.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::json::{GoSlice, GoValue};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_health::bounded_plugin_control_health_error;
use crate::plugin_control_runtime::PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES;
use crate::plugin_package_apply::valid_plugin_package_history_id;
use crate::plugin_package_probation::plugin_package_recovery_delay;
use crate::plugin_package_stage::validate_plugin_package_id;
use crate::plugin_package_trust::{
    audit_details, audit_strings, plugin_package_error_is_not_exist, read_dir_sorted, read_plugin_package_json, write_plugin_package_json_atomic,
    PluginPackageManager,
};
use crate::plugin_package_types::{PluginPackageProbationGroup, PLUGIN_PACKAGE_BATCH_MAX_STAGES, PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

impl PluginPackageManager<'_> {
    /// Go `ListProbationGroups`.
    pub fn list_probation_groups(&self) -> Result<Vec<PluginPackageProbationGroup>> {
        let root = self.state_path(&["probation-groups"]);
        let entries = match read_dir_sorted(&root) {
            Ok(entries) => entries,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut groups = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX {
                continue;
            }
            let group_id = entry.name.strip_suffix(PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX).unwrap_or(&entry.name).to_string();
            if validate_plugin_package_id(&group_id).is_err() {
                return Err(anyhow!("invalid plugin probation group file {}", veer_gocompat::fmt::quote(&entry.name)));
            }
            let group: PluginPackageProbationGroup = read_plugin_package_json(&crate::plugin_control_runtime::pending::filepath_join(&root, &entry.name))
                .map_err(|err| anyhow!("read plugin probation group {group_id}: {err:#}"))?;
            validate_plugin_package_probation_group(&group).map_err(|err| anyhow!("validate plugin probation group {group_id}: {err:#}"))?;
            if group.id != group_id {
                return Err(anyhow!("plugin probation group file identity mismatch for {group_id}"));
            }
            groups.push(group);
        }
        groups.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(groups)
    }

    /// Go `loadPluginPackageProbationGroup` (a missing group is reported as
    /// such).
    pub fn load_plugin_package_probation_group(&self, group_id: &str) -> Result<PluginPackageProbationGroup> {
        let group_id = go_trim_space(&veer_gocompat::strings::to_lower(group_id)).to_string();
        if validate_plugin_package_id(&group_id).is_err() {
            return Err(anyhow!("invalid plugin probation group id"));
        }
        let group: PluginPackageProbationGroup = read_plugin_package_json(&self.plugin_package_probation_group_path(&group_id))?;
        validate_plugin_package_probation_group(&group)?;
        if group.id != group_id {
            return Err(anyhow!("plugin probation group identity mismatch"));
        }
        Ok(group)
    }

    /// Go `ensurePluginPackageProbationGroup`: the group written, or the
    /// existing one when it is the same.
    pub fn ensure_plugin_package_probation_group(&self, group: &PluginPackageProbationGroup) -> Result<PluginPackageProbationGroup> {
        validate_plugin_package_probation_group(group)?;
        match self.load_plugin_package_probation_group(&group.id) {
            Ok(existing) => {
                if !equal_plugin_package_probation_groups(&existing, group) {
                    return Err(anyhow!("plugin probation group {} no longer matches its batch", group.id));
                }
                Ok(existing)
            }
            Err(err) if !plugin_package_error_is_not_exist(&err) => Err(err),
            Err(_) => {
                self.write_plugin_package_probation_group(group)?;
                Ok(group.clone())
            }
        }
    }

    /// Go `writePluginPackageProbationGroup`.
    pub fn write_plugin_package_probation_group(&self, group: &PluginPackageProbationGroup) -> Result<()> {
        validate_plugin_package_probation_group(group)?;
        write_plugin_package_json_atomic(&self.plugin_package_probation_group_path(&group.id), group, true)
    }

    /// Go `removePluginPackageProbationGroup`.
    pub fn remove_plugin_package_probation_group(&self, group_id: &str) -> Result<()> {
        if validate_plugin_package_id(group_id).is_err() {
            return Err(anyhow!("invalid plugin probation group id"));
        }
        let path = self.plugin_package_probation_group_path(group_id);
        match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(crate::plugin_package_trust::path_error("remove", &path, err)),
            _ => Ok(()),
        }
    }

    /// Go `pluginPackageProbationGroupPath`.
    pub fn plugin_package_probation_group_path(&self, group_id: &str) -> String {
        self.state_path(&["probation-groups", &format!("{group_id}{PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX}")])
    }

    /// Go `ensurePluginPackageMutationAllowed`: a plugin of a live
    /// probation group may not be changed (except by its recovery).
    pub fn ensure_plugin_package_mutation_allowed(&self, plugin_ids: &[String]) -> Result<()> {
        if self.probation_recovery() {
            return Ok(());
        }
        let requested: std::collections::BTreeSet<String> = plugin_ids
            .iter()
            .map(|plugin_id| go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string())
            .filter(|plugin_id| !plugin_id.is_empty())
            .collect();
        for group in self.list_probation_groups()? {
            for member in group.members.iter() {
                if requested.contains(&member.plugin_id) {
                    return Err(anyhow!(
                        "plugin {} is still in package probation group {}; wait for the group to pass or recover",
                        member.plugin_id,
                        group.id
                    ));
                }
            }
        }
        Ok(())
    }

    /// Go `recoverPluginPackageProbationGroups`: every member probation
    /// must match its group; groups left without members passed.
    pub fn recover_plugin_package_probation_groups(&self) -> Result<()> {
        let groups = self.list_probation_groups()?;
        let records = self.list_probations()?;
        let groups_by_id: BTreeMap<&str, &PluginPackageProbationGroup> = groups.iter().map(|group| (group.id.as_str(), group)).collect();
        let mut record_count: BTreeMap<String, usize> = BTreeMap::new();
        for record in records.iter() {
            if record.group_id.is_empty() {
                continue;
            }
            let Some(group) = groups_by_id.get(record.group_id.as_str()) else {
                return Err(anyhow!("plugin probation {} references missing group {}", record.plugin_id, record.group_id));
            };
            let matched = group.members.iter().any(|member| {
                member.plugin_id == record.plugin_id && member.version == record.version && member.previous_history_id == record.previous_history_id
            });
            if !matched {
                return Err(anyhow!("plugin probation {} does not match group {}", record.plugin_id, record.group_id));
            }
            *record_count.entry(record.group_id.clone()).or_default() += 1;
        }
        for group in groups.iter() {
            if record_count.get(&group.id).copied().unwrap_or(0) != 0 {
                continue;
            }
            self.remove_plugin_package_probation_group(&group.id)?;
            record_plugin_audit(
                self.db(),
                "",
                "package.probation_group_passed",
                "system",
                "success",
                audit_details([
                    ("group_id", GoValue::String(group.id.clone())),
                    ("plugin_ids", audit_strings(&plugin_package_probation_group_ids(group))),
                    ("reason", GoValue::String("completed before group cleanup".to_string())),
                ]),
            );
        }
        Ok(())
    }

    /// Go `removePluginPackageProbationGroupState`: the members' records,
    /// then the group.
    pub fn remove_plugin_package_probation_group_state(&self, group: &PluginPackageProbationGroup) -> Result<()> {
        for member in group.members.iter() {
            self.remove_plugin_package_probation(&member.plugin_id)?;
        }
        self.remove_plugin_package_probation_group(&group.id)
    }

    /// Go `completePluginPackageProbationGroupIfFinished`.
    pub fn complete_plugin_package_probation_group_if_finished(&self, group_id: &str, reason: &str) -> Result<()> {
        if group_id.is_empty() {
            return Ok(());
        }
        let group = match self.load_plugin_package_probation_group(group_id) {
            Ok(group) => group,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(()),
            Err(err) => return Err(err),
        };
        if self.list_probations()?.iter().any(|record| record.group_id == group_id) {
            return Ok(());
        }
        self.remove_plugin_package_probation_group(group_id)?;
        record_plugin_audit(
            self.db(),
            "",
            "package.probation_group_passed",
            "system",
            "success",
            audit_details([
                ("group_id", GoValue::String(group.id.clone())),
                ("plugin_ids", audit_strings(&plugin_package_probation_group_ids(&group))),
                ("reason", GoValue::String(reason.to_string())),
            ]),
        );
        Ok(())
    }

    /// Go `notePluginPackageProbationGroupRecoveryFailure`: the attempt
    /// counted on the group and copied to each member's record.
    pub fn note_plugin_package_probation_group_recovery_failure(
        &self,
        group: &mut PluginPackageProbationGroup,
        reason: &str,
        recovery_err: &anyhow::Error,
    ) -> Result<()> {
        group.recovery_attempts += 1;
        group.last_failure = bounded_plugin_control_health_error(&format!("{reason}; recovery: {recovery_err:#}"));
        let now = GoTime::now().utc();
        group.last_failure_at = now.format(RFC3339_NANO);
        group.next_recovery_at = now.add(plugin_package_recovery_delay(group.recovery_attempts)).format(RFC3339_NANO);
        self.write_plugin_package_probation_group(group)?;
        for member in group.members.iter() {
            let mut record = match self.load_plugin_package_probation(&member.plugin_id) {
                Ok(record) => record,
                Err(err) if plugin_package_error_is_not_exist(&err) => continue,
                Err(err) => return Err(err),
            };
            if record.group_id != group.id {
                return Err(anyhow!("plugin probation {} no longer belongs to group {}", member.plugin_id, group.id));
            }
            record.recovery_attempts = group.recovery_attempts;
            record.next_recovery_at = group.next_recovery_at.clone();
            record.last_failure = group.last_failure.clone();
            record.last_failure_at = group.last_failure_at.clone();
            self.write_plugin_package_probation(&record)?;
        }
        Ok(())
    }
}

/// Go `validatePluginPackageProbationGroup`.
pub fn validate_plugin_package_probation_group(group: &PluginPackageProbationGroup) -> Result<()> {
    if validate_plugin_package_id(&group.id).is_err() {
        return Err(anyhow!("invalid group id"));
    }
    if !GoTime::parse(RFC3339_NANO, &group.created_at).is_ok_and(|created_at| !created_at.is_zero()) {
        return Err(anyhow!("invalid group creation time"));
    }
    if group.members.is_empty() || group.members.len() > PLUGIN_PACKAGE_BATCH_MAX_STAGES {
        return Err(anyhow!("invalid group member count"));
    }
    let mut previous_id = String::new();
    for member in group.members.iter() {
        if !plugin_id_matches(&member.plugin_id) || reserved_builtin_plugin_id(&member.plugin_id) || member.plugin_id <= previous_id {
            return Err(anyhow!("group members must have unique sorted plugin ids"));
        }
        previous_id = member.plugin_id.clone();
        if !crate::plugin_compatibility::normalize_plugin_semantic_version(&member.version).is_ok_and(|normalized| normalized == member.version) {
            return Err(anyhow!("invalid member version for {}", member.plugin_id));
        }
        match member.operation.as_str() {
            "install" => {
                if !member.previous_history_id.is_empty() {
                    return Err(anyhow!("installed member {} cannot have rollback history", member.plugin_id));
                }
            }
            "update" | "rollback" => {
                if !valid_plugin_package_history_id(&member.previous_history_id) {
                    return Err(anyhow!("replaced member {} is missing rollback history", member.plugin_id));
                }
            }
            other => return Err(anyhow!("invalid member operation {}", veer_gocompat::fmt::quote(other))),
        }
    }
    if group.recovery_attempts < 0 {
        return Err(anyhow!("invalid group recovery attempts"));
    }
    if !group.next_recovery_at.is_empty() && GoTime::parse(RFC3339_NANO, &group.next_recovery_at).is_err() {
        return Err(anyhow!("invalid group recovery time"));
    }
    if !group.last_failure_at.is_empty() && GoTime::parse(RFC3339_NANO, &group.last_failure_at).is_err() {
        return Err(anyhow!("invalid group failure time"));
    }
    if group.last_failure.len() > PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES {
        return Err(anyhow!("group failure message is too large"));
    }
    Ok(())
}

/// Go `equalPluginPackageProbationGroups`: same id, time and members.
pub fn equal_plugin_package_probation_groups(left: &PluginPackageProbationGroup, right: &PluginPackageProbationGroup) -> bool {
    left.id == right.id
        && left.created_at == right.created_at
        && left.members.len() == right.members.len()
        && left.members.iter().zip(right.members.iter()).all(|(a, b)| {
            a.plugin_id == b.plugin_id && a.version == b.version && a.operation == b.operation && a.previous_history_id == b.previous_history_id
        })
}

/// Go `pluginPackageProbationGroupIDs`.
pub fn plugin_package_probation_group_ids(group: &PluginPackageProbationGroup) -> GoSlice<String> {
    GoSlice::from(group.members.iter().map(|member| member.plugin_id.clone()).collect::<Vec<_>>())
}
