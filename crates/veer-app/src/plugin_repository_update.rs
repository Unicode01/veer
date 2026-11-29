//! Port of internal/app/plugin_repository_update.go: the update status of
//! every installed plugin against its repository (from its provenance or
//! policy and the last refreshed catalog) and the refresh of every
//! repository.

use anyhow::{anyhow, Result};

use crate::model::{PluginRepositoryRefreshResult, PluginRepositoryUpdateStatus};
use crate::plugin_compatibility::semver::Version;
use crate::plugin_package_stage::plugin_package_execution_tier;
use crate::plugin_package_trust::PluginPackageManager;
use crate::plugin_repository::select_plugin_repository_target;
use crate::plugin_repository_plan::plugin_repository_installed_plugins;

pub const PLUGIN_REPOSITORY_UPDATE_CURRENT: &str = "current";
pub const PLUGIN_REPOSITORY_UPDATE_AVAILABLE: &str = "update_available";
pub const PLUGIN_REPOSITORY_UPDATE_HELD: &str = "held";
pub const PLUGIN_REPOSITORY_UPDATE_PINNED: &str = "pinned";
pub const PLUGIN_REPOSITORY_UPDATE_REVOKED: &str = "revoked";
pub const PLUGIN_REPOSITORY_UPDATE_UNAVAILABLE: &str = "unavailable";
pub const PLUGIN_REPOSITORY_UPDATE_METADATA_ERROR: &str = "metadata_unavailable";

impl PluginPackageManager<'_> {
    /// Go `ListRepositoryUpdates`: one status per installed plugin, sorted
    /// by id (no refresh: the last catalog of each repository).
    pub fn list_repository_updates(&self) -> Result<Vec<PluginRepositoryUpdateStatus>> {
        let installed = plugin_repository_installed_plugins(self);
        let policies = self.repository_policies_by_plugin()?;
        let provenance: std::collections::BTreeMap<String, _> =
            self.list_plugin_package_provenance()?.into_iter().map(|item| (item.plugin_package_provenance__plugin_id.clone(), item)).collect();
        let mut statuses = Vec::with_capacity(installed.len());
        for (plugin_id, plugin) in &installed {
            let policy = policies.get(plugin_id);
            let origin = provenance.get(plugin_id);
            let mut status = PluginRepositoryUpdateStatus {
                plugin_id: plugin_id.clone(),
                current_version: plugin.version().to_string(),
                status: PLUGIN_REPOSITORY_UPDATE_UNAVAILABLE.to_string(),
                execution_tier: plugin_package_execution_tier(plugin).to_string(),
                ..Default::default()
            };
            if let Some(origin) = origin {
                status.repository_id = origin.plugin_package_provenance__repository_id.clone();
                status.channel = origin.plugin_package_provenance__repository_channel.clone();
                status.provenance_status = origin.status.clone();
            }
            if let Some(policy) = policy {
                status.repository_id = policy.repository_id.clone();
                status.channel = policy.channel.clone();
                status.pinned_version = policy.pinned_version.clone();
                status.hold = policy.hold;
            }
            if status.repository_id.is_empty() {
                status.reason = "plugin has no repository provenance or policy".to_string();
                statuses.push(status);
                continue;
            }
            let repository = match self.load_plugin_repository(&status.repository_id) {
                Ok(repository) => repository,
                Err(err) => {
                    status.reason = format!("{err:#}");
                    statuses.push(status);
                    continue;
                }
            };
            if status.channel.is_empty() {
                status.channel = repository.channel.clone();
            }
            let catalog = match self.load_repository_catalog(&repository.id) {
                Ok(catalog) => catalog,
                Err(err) => {
                    status.status = PLUGIN_REPOSITORY_UPDATE_METADATA_ERROR.to_string();
                    status.reason = format!("{err:#}");
                    statuses.push(status);
                    continue;
                }
            };
            if let Some(origin) = origin.filter(|origin| origin.status == "revoked") {
                status.status = PLUGIN_REPOSITORY_UPDATE_REVOKED.to_string();
                status.reason = origin.revocation_reason.clone();
                statuses.push(status);
                continue;
            }
            let target = match select_plugin_repository_target(&catalog, &status.channel, plugin_id, &status.pinned_version) {
                Ok(target) => target,
                Err(err) => {
                    status.reason = format!("{err:#}");
                    statuses.push(status);
                    continue;
                }
            };
            status.available_version = target.version.clone();
            status.target = Some(Box::new(target.clone()));
            let (Ok(current), Ok(available)) = (Version::strict_new(plugin.version()), Version::strict_new(&target.version)) else {
                status.reason = "installed or available version is not strict SemVer".to_string();
                statuses.push(status);
                continue;
            };
            let newer = available.compare(&current) == std::cmp::Ordering::Greater;
            status.status = if newer && status.hold {
                PLUGIN_REPOSITORY_UPDATE_HELD
            } else if newer {
                PLUGIN_REPOSITORY_UPDATE_AVAILABLE
            } else if !status.pinned_version.is_empty() {
                PLUGIN_REPOSITORY_UPDATE_PINNED
            } else {
                PLUGIN_REPOSITORY_UPDATE_CURRENT
            }
            .to_string();
            statuses.push(status);
        }
        Ok(statuses)
    }

    /// Go `RefreshAllRepositories`: one result per repository.
    pub fn refresh_all_repositories(&self) -> Vec<PluginRepositoryRefreshResult> {
        let repositories = match self.list_repositories() {
            Ok(repositories) => repositories,
            Err(err) => return vec![PluginRepositoryRefreshResult { error: format!("{err:#}"), ..Default::default() }],
        };
        let mut results = Vec::with_capacity(repositories.len());
        for repository in repositories {
            let mut result = PluginRepositoryRefreshResult { repository_id: repository.id.clone(), ..Default::default() };
            match self.refresh_repository(&repository.id) {
                Ok(catalog) => {
                    result.refreshed = true;
                    result.target_count = catalog.targets.len() as i64;
                }
                Err(err) => result.error = format!("{err:#}"),
            }
            results.push(result);
        }
        results
    }
}

/// Go `pluginRepositoryRefreshResultsError`: the failed repositories, one
/// `<id>: <error>` each, joined by "; ".
pub fn plugin_repository_refresh_results_error(results: &[PluginRepositoryRefreshResult]) -> Result<()> {
    let errors: Vec<String> = results
        .iter()
        .filter(|result| !result.error.is_empty())
        .map(|result| {
            let name = if result.repository_id.is_empty() { "repository" } else { result.repository_id.as_str() };
            format!("{name}: {}", result.error)
        })
        .collect();
    if errors.is_empty() {
        return Ok(());
    }
    Err(anyhow!("{}", errors.join("; ")))
}
