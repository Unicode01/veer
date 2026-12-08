//! Port of internal/app/plugin_repository_policy.go: the per-plugin
//! repository install policy (`repository-policies/<plugin>.json`: the
//! repository, its channel, an exact pinned version, a hold on the
//! installed version) and how staging and planning apply it.

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::plugin_compatibility::normalize_plugin_semantic_version;
use crate::plugin_compatibility::semver::Version;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_package_trust::{audit_details, plugin_package_error_is_not_exist, read_dir_sorted, read_plugin_package_json, write_plugin_package_json_atomic, PluginPackageManager};
use crate::plugin_repository::{normalize_plugin_repository_channel, select_plugin_repository_target};
use crate::plugin_repository_plan::plugin_repository_installed_plugins;
use crate::plugin_repository_types::PluginRepository;
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

pub use crate::model::{PluginRepositoryPolicy, PluginRepositoryPolicyRequest};

pub const PLUGIN_REPOSITORY_POLICY_FORMAT_VERSION: i64 = 1;

fn trim_lower(value: &str) -> String {
    go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string()
}

fn valid_plugin_id(id: &str) -> bool {
    plugin_id_matches(id) && !reserved_builtin_plugin_id(id)
}

impl PluginPackageManager<'_> {
    /// Go `SetRepositoryPolicy`.
    pub fn set_repository_policy(&self, request: &PluginRepositoryPolicyRequest) -> Result<PluginRepositoryPolicy> {
        let plugin_id = trim_lower(&request.plugin_id);
        if !valid_plugin_id(&plugin_id) {
            return Err(anyhow!("plugin id is invalid"));
        }
        let repository = self.load_plugin_repository(&trim_lower(&request.repository_id))?;
        let mut channel = trim_lower(&request.channel);
        if channel.is_empty() {
            channel = repository.channel.clone();
        }
        let channel = normalize_plugin_repository_channel(&channel)?;
        let pinned_version = go_trim_space(&request.pinned_version).to_string();
        if !pinned_version.is_empty() {
            match normalize_plugin_semantic_version(&pinned_version) {
                Ok(normalized) if normalized == pinned_version => {}
                _ => return Err(anyhow!("pinned_version must be strict SemVer")),
            }
            if let Ok(catalog) = self.load_repository_catalog(&repository.id) {
                if let Err(err) = select_plugin_repository_target(&catalog, &channel, &plugin_id, &pinned_version) {
                    return Err(anyhow!("pinned version is unavailable: {err:#}"));
                }
            }
        }
        if let Some(installed) = plugin_repository_installed_plugins(self).get(&plugin_id) {
            if !pinned_version.is_empty() {
                let (Ok(installed_version), Ok(pinned)) = (Version::strict_new(installed.version()), Version::strict_new(&pinned_version)) else {
                    return Err(anyhow!("installed or pinned version is not strict SemVer"));
                };
                if pinned.compare(&installed_version) == std::cmp::Ordering::Less {
                    return Err(anyhow!("pinned_version {pinned_version} is older than installed version {}", installed.version()));
                }
                if request.hold && pinned_version != installed.version() {
                    return Err(anyhow!("hold requires pinned_version to match installed version {}", installed.version()));
                }
            }
        }
        let now = crate::plugin_repository_tuf::now_utc().format(RFC3339_NANO);
        let mut policy = PluginRepositoryPolicy {
            format_version: PLUGIN_REPOSITORY_POLICY_FORMAT_VERSION,
            plugin_id: plugin_id.clone(),
            repository_id: repository.id.clone(),
            channel,
            pinned_version,
            hold: request.hold,
            created_at: now.clone(),
            updated_at: now,
        };
        if let Some(previous) = self.load_repository_policy(&plugin_id)? {
            policy.created_at = previous.created_at;
        }
        write_plugin_package_json_atomic(&self.repository_policy_path(&plugin_id), &policy, true)?;
        record_plugin_audit(
            self.db(),
            &plugin_id,
            "repository.policy.set",
            "system",
            "success",
            audit_details([
                ("repository_id", GoValue::String(policy.repository_id.clone())),
                ("channel", GoValue::String(policy.channel.clone())),
                ("pinned_version", GoValue::String(policy.pinned_version.clone())),
                ("hold", GoValue::Bool(policy.hold)),
            ]),
        );
        Ok(policy)
    }

    /// Go `DeleteRepositoryPolicy`.
    pub fn delete_repository_policy(&self, plugin_id: &str) -> Result<()> {
        let plugin_id = trim_lower(plugin_id);
        if !valid_plugin_id(&plugin_id) {
            return Err(anyhow!("plugin id is invalid"));
        }
        self.load_repository_policy(&plugin_id)?;
        let path = self.repository_policy_path(&plugin_id);
        std::fs::remove_file(&path).map_err(|err| crate::plugin_package_trust::path_error("remove", &path, err))?;
        record_plugin_audit(self.db(), &plugin_id, "repository.policy.delete", "system", "success", Default::default());
        Ok(())
    }

    /// Go `ListRepositoryPolicies`: every policy, sorted by plugin id.
    pub fn list_repository_policies(&self) -> Result<Vec<PluginRepositoryPolicy>> {
        let entries = read_dir_sorted(&self.state_path(&["repository-policies"]))?;
        let mut policies = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != ".json" {
                return Err(anyhow!("repository policy directory contains unexpected entry {}", entry.name));
            }
            let plugin_id = entry.name.strip_suffix(".json").unwrap_or(&entry.name);
            if let Some(policy) = self.load_repository_policy(plugin_id)? {
                policies.push(policy);
            }
        }
        policies.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
        Ok(policies)
    }

    /// Go `repositoryPoliciesByPlugin`.
    pub fn repository_policies_by_plugin(&self) -> Result<std::collections::BTreeMap<String, PluginRepositoryPolicy>> {
        Ok(self.list_repository_policies()?.into_iter().map(|policy| (policy.plugin_id.clone(), policy)).collect())
    }

    /// Go `loadRepositoryPolicy`: the policy, or none.
    pub fn load_repository_policy(&self, plugin_id: &str) -> Result<Option<PluginRepositoryPolicy>> {
        let plugin_id = trim_lower(plugin_id);
        if !valid_plugin_id(&plugin_id) {
            return Err(anyhow!("plugin id is invalid"));
        }
        let policy: PluginRepositoryPolicy = match read_plugin_package_json(&self.repository_policy_path(&plugin_id)) {
            Ok(policy) => policy,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        validate_plugin_repository_policy(&policy)?;
        if policy.plugin_id != plugin_id {
            return Err(anyhow!("repository policy identity mismatch"));
        }
        Ok(Some(policy))
    }

    /// Go `repositoryPolicyPath`.
    pub fn repository_policy_path(&self, plugin_id: &str) -> String {
        self.state_path(&["repository-policies", &format!("{plugin_id}.json")])
    }

    /// Go `effectiveRepositorySelection`: the channel and version a policy
    /// of this repository imposes.
    pub fn effective_repository_selection(&self, repository: &PluginRepository, plugin_id: &str, requested_version: &str) -> Result<(String, String, Option<PluginRepositoryPolicy>)> {
        let policy = self.load_repository_policy(plugin_id)?;
        let Some(own) = policy.as_ref().filter(|policy| policy.repository_id == repository.id) else {
            return Ok((repository.channel.clone(), requested_version.to_string(), policy));
        };
        let channel = own.channel.clone();
        let mut requested_version = requested_version.to_string();
        if !own.pinned_version.is_empty() {
            if !requested_version.is_empty() && requested_version != own.pinned_version {
                return Err(anyhow!("plugin {plugin_id} is pinned to version {}", own.pinned_version));
            }
            requested_version = own.pinned_version.clone();
        }
        Ok((channel, requested_version, policy))
    }

    /// Go `enforceRepositoryHold`: a held plugin stays at its installed
    /// version.
    pub fn enforce_repository_hold(&self, policy: Option<&PluginRepositoryPolicy>, plugin_id: &str, candidate_version: &str) -> Result<()> {
        if !policy.is_some_and(|policy| policy.hold) {
            return Ok(());
        }
        if let Some(installed) = plugin_repository_installed_plugins(self).get(plugin_id) {
            if installed.version() != candidate_version {
                return Err(anyhow!("plugin {plugin_id} is on hold at version {}", installed.version()));
            }
        }
        Ok(())
    }
}

/// Go `validatePluginRepositoryPolicy`.
pub fn validate_plugin_repository_policy(policy: &PluginRepositoryPolicy) -> Result<()> {
    if policy.format_version != PLUGIN_REPOSITORY_POLICY_FORMAT_VERSION || !valid_plugin_id(&policy.plugin_id) || !valid_plugin_id(&policy.repository_id) {
        return Err(anyhow!("repository policy identity is invalid"));
    }
    if normalize_plugin_repository_channel(&policy.channel).is_err() {
        return Err(anyhow!("repository policy channel is invalid"));
    }
    if !policy.pinned_version.is_empty() {
        match normalize_plugin_semantic_version(&policy.pinned_version) {
            Ok(normalized) if normalized == policy.pinned_version => {}
            _ => return Err(anyhow!("repository policy pinned version is invalid")),
        }
    }
    if GoTime::parse(RFC3339_NANO, &policy.created_at).is_err() {
        return Err(anyhow!("repository policy created_at is invalid"));
    }
    if GoTime::parse(RFC3339_NANO, &policy.updated_at).is_err() {
        return Err(anyhow!("repository policy updated_at is invalid"));
    }
    Ok(())
}
