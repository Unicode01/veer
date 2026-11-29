//! Port of internal/app/plugin_repository_plan.go: a repository install
//! plan, the dependency closure of one plugin solved against the
//! repository catalog, the installed plugins and the policies (a
//! backtracking search over each plugin's candidate versions, newest
//! first, at most 4096 attempts), then staged as one batch and validated
//! like `ApplyBatch` would.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoSlice;

use crate::config::go_trim_space;
use crate::model::{LoadedPlugin, PluginManifest, PluginPackageApplyRequest, PluginPackageBatchApplyRequest};
use crate::plugin_compatibility::semver::Version;
use crate::plugin_compatibility::{check_plugin_compatibility, current_plugin_host_environment, normalize_plugin_semantic_version, plugin_available_for_relationship, plugin_version_satisfies};
use crate::plugin_package_archive::remove_plugin_package_managed_path;
use crate::plugin_package_stage::{clone_plugin_compatibility, plugin_package_validation_config};
use crate::plugin_package_trust::PluginPackageManager;
use crate::plugin_package_types::{PluginPackageStage, PLUGIN_PACKAGE_BATCH_MAX_STAGES};
use crate::plugin_repository_policy::PluginRepositoryPolicy;
use crate::plugin_repository_types::*;
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

pub const PLUGIN_REPOSITORY_PLAN_MAX_ATTEMPTS: usize = 4096;

/// Go `pluginRepositoryPlanChoice`.
#[derive(Debug, Clone, Default)]
pub struct PluginRepositoryPlanChoice {
    pub target: Option<PluginRepositoryTarget>,
    pub version: String,
    pub installed: bool,
}

/// Go `pluginRepositoryPlanSolver`.
pub struct PluginRepositoryPlanSolver<'m, 'a> {
    pub manager: &'m PluginPackageManager<'a>,
    pub repository: PluginRepository,
    pub channel: String,
    pub catalog: PluginRepositoryCatalog,
    pub installed: BTreeMap<String, LoadedPlugin>,
    pub policies: BTreeMap<String, PluginRepositoryPolicy>,
    pub root_id: String,
    pub root_version: String,
    pub attempts: usize,
    pub last_failure: String,
}

fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let zero = || Version::strict_new("0.0.0").expect("valid version");
    Version::strict_new(left).unwrap_or_else(|_| zero()).compare(&Version::strict_new(right).unwrap_or_else(|_| zero()))
}

impl PluginPackageManager<'_> {
    /// Go `PrepareRepositoryInstallPlan`: the solved closure staged (one
    /// stage per plugin to install or update, relationships deferred when
    /// there are several), validated as a batch; installed plugins that
    /// already satisfy it are reported as reused.
    pub fn prepare_repository_install_plan(&self, request: &PluginRepositoryInstallPlanRequest) -> Result<PluginRepositoryInstallPlan> {
        let repository = self.load_plugin_repository(&request.repository_id)?;
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(&request.plugin_id)).to_string();
        if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
            return Err(anyhow!("plugin id is invalid"));
        }
        let requested_version = go_trim_space(&request.version).to_string();
        if !requested_version.is_empty() {
            match normalize_plugin_semantic_version(&requested_version) {
                Ok(normalized) if normalized == requested_version => {}
                _ => return Err(anyhow!("plugin version must be strict SemVer")),
            }
        }
        let (channel, requested_version, policy) = self.effective_repository_selection(&repository, &plugin_id, &requested_version)?;
        if let Some(policy) = policy.as_ref().filter(|policy| policy.repository_id == repository.id && policy.hold) {
            let _ = policy;
            if let Some(installed) = plugin_repository_installed_plugins(self).get(&plugin_id) {
                if !requested_version.is_empty() && requested_version != installed.version() {
                    return Err(anyhow!("plugin {plugin_id} is on hold at version {}", installed.version()));
                }
            }
        }
        let policies = self.repository_policies_by_plugin()?;
        let (catalog, mut client) = self.refresh_plugin_repository(&repository)?;
        let mut solver = PluginRepositoryPlanSolver {
            manager: self,
            repository: repository.clone(),
            channel: channel.clone(),
            catalog: catalog.clone(),
            installed: plugin_repository_installed_plugins(self),
            policies,
            root_id: plugin_id.clone(),
            root_version: requested_version.clone(),
            attempts: 0,
            last_failure: String::new(),
        };
        let choices = solver.solve()?;
        let mut targets: Vec<PluginRepositoryTarget> = Vec::new();
        let mut reused: Vec<PluginRepositoryInstallPlanReuse> = Vec::new();
        for (id, choice) in &choices {
            if choice.installed {
                reused.push(PluginRepositoryInstallPlanReuse { plugin_id: id.clone(), version: choice.version.clone() });
                continue;
            }
            if let Some(target) = &choice.target {
                targets.push(target.clone());
            }
        }
        if targets.len() > PLUGIN_PACKAGE_BATCH_MAX_STAGES {
            return Err(anyhow!(
                "repository dependency plan requires {} package changes; maximum is {PLUGIN_PACKAGE_BATCH_MAX_STAGES}",
                targets.len()
            ));
        }
        targets.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
        reused.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));

        let mut stages: Vec<PluginPackageStage> = Vec::with_capacity(targets.len());
        let outcome = (|| -> Result<()> {
            let deferred_relationships = targets.len() > 1;
            for target in &targets {
                let stage = self
                    .stage_plugin_repository_target(&repository, &catalog, &mut client, target, deferred_relationships)
                    .map_err(|err| anyhow!("stage repository dependency {}: {err:#}", target.plugin_id))?;
                stages.push(stage);
            }
            if !stages.is_empty() {
                let requests: Vec<PluginPackageApplyRequest> = stages
                    .iter()
                    .map(|stage| PluginPackageApplyRequest { stage_id: stage.id.clone(), approved_privilege_digest: stage.privilege_digest.clone(), ..Default::default() })
                    .collect();
                let plugin_ids: Vec<String> = stages.iter().map(|stage| stage.plugin_id.clone()).collect();
                self.ensure_plugin_package_mutation_allowed(&plugin_ids)?;
                let candidates = self
                    .validate_plugin_package_batch_request(&PluginPackageBatchApplyRequest { stages: GoSlice::from(requests) })
                    .map_err(|err| anyhow!("validate repository dependency stages: {err:#}"))?;
                self.validate_plugin_package_batch_catalog(&candidates).map_err(|err| anyhow!("validate repository dependency plan: {err:#}"))?;
            }
            Ok(())
        })();
        if let Err(err) = outcome {
            for stage in &stages {
                let _ = remove_plugin_package_managed_path(&self.state_root, &stage.stage_dir);
            }
            return Err(err);
        }
        Ok(PluginRepositoryInstallPlan {
            repository_id: repository.id.clone(),
            channel,
            requested_plugin: plugin_id,
            requested_version,
            created_at: crate::plugin_repository_tuf::now_utc().format(veer_gocompat::time::RFC3339_NANO),
            stages: GoSlice::from(stages),
            reused: GoSlice::from(reused),
        })
    }
}

/// Go `pluginRepositoryInstalledPlugins`: the installed (not built-in)
/// plugins of the catalog, by id.
pub fn plugin_repository_installed_plugins(manager: &PluginPackageManager<'_>) -> BTreeMap<String, LoadedPlugin> {
    let cfg = plugin_package_validation_config(manager.cfg.as_deref(), &manager.plugins_root);
    let catalog = crate::plugin_control_runtime::pending::load_plugin_catalog_with_control_registration_and_state(Some(&cfg), manager.db());
    catalog.plugins.into_iter().filter(|plugin| !plugin.builtin).map(|plugin| (plugin.id().to_string(), plugin)).collect()
}

impl PluginRepositoryPlanSolver<'_, '_> {
    /// Go `solve`.
    pub fn solve(&mut self) -> Result<BTreeMap<String, PluginRepositoryPlanChoice>> {
        if let Some(choices) = self.search(BTreeMap::new()) {
            return Ok(choices);
        }
        if self.last_failure.is_empty() {
            self.last_failure = "no compatible dependency graph is available".to_string();
        }
        Err(anyhow!("resolve repository install plan for {}: {}", self.root_id, self.last_failure))
    }

    /// Go `search`: the first plugin (by id) whose choice does not satisfy
    /// every constraint on it gets each candidate in turn.
    fn search(&mut self, mut choices: BTreeMap<String, PluginRepositoryPlanChoice>) -> Option<BTreeMap<String, PluginRepositoryPlanChoice>> {
        self.attempts += 1;
        if self.attempts > PLUGIN_REPOSITORY_PLAN_MAX_ATTEMPTS {
            self.last_failure = format!("dependency solver exceeded {PLUGIN_REPOSITORY_PLAN_MAX_ATTEMPTS} attempts");
            return None;
        }
        let requirements = self.reachable_requirements(&choices);
        if requirements.len() > PLUGIN_PACKAGE_BATCH_MAX_STAGES + self.installed.len() {
            self.last_failure = "dependency graph exceeds the supported plugin count".to_string();
            return None;
        }
        choices.retain(|plugin_id, _| requirements.contains_key(plugin_id));
        for (plugin_id, constraints) in &requirements {
            if let Some(choice) = choices.get(plugin_id) {
                if plugin_repository_version_satisfies_all(&choice.version, constraints) {
                    continue;
                }
            }
            let domains = self.domains(plugin_id, constraints);
            if domains.is_empty() {
                self.last_failure = format!("plugin {plugin_id} has no trusted version satisfying {}", constraints.join(" and "));
                return None;
            }
            for domain in domains {
                let mut next = choices.clone();
                next.insert(plugin_id.clone(), domain);
                if let Some(solved) = self.search(next) {
                    return Some(solved);
                }
            }
            return None;
        }
        Some(choices)
    }

    /// Go `reachableRequirements`: the constraints on every plugin the
    /// current choices reach from the root (required dependencies only).
    fn reachable_requirements(&self, choices: &BTreeMap<String, PluginRepositoryPlanChoice>) -> BTreeMap<String, Vec<String>> {
        let constraint = if self.root_version.is_empty() { "*".to_string() } else { format!("={}", self.root_version) };
        let mut requirements: BTreeMap<String, Vec<String>> = BTreeMap::new();
        requirements.insert(self.root_id.clone(), vec![constraint]);
        let mut queue = std::collections::VecDeque::from([self.root_id.clone()]);
        let mut queued: BTreeSet<String> = BTreeSet::from([self.root_id.clone()]);
        while let Some(plugin_id) = queue.pop_front() {
            queued.remove(&plugin_id);
            let Some(target) = choices.get(&plugin_id).and_then(|choice| choice.target.as_ref()) else {
                continue;
            };
            for dependency in target.dependencies.iter() {
                if dependency.optional {
                    continue;
                }
                let constraint = if dependency.version.is_empty() { "*".to_string() } else { dependency.version.clone() };
                if plugin_repository_append_constraint(&mut requirements, &dependency.id, &constraint) && !queued.contains(&dependency.id) {
                    queue.push_back(dependency.id.clone());
                    queued.insert(dependency.id.clone());
                }
            }
        }
        requirements
    }

    /// Go `domains`: the candidate choices for one plugin, best first (the
    /// installed version first for a dependency, last for the root).
    fn domains(&self, plugin_id: &str, constraints: &[String]) -> Vec<PluginRepositoryPlanChoice> {
        let installed = self.installed.get(plugin_id);
        let mut channel = self.channel.clone();
        let policy = self.policies.get(plugin_id).filter(|policy| policy.repository_id == self.repository.id);
        let mut constraints = constraints.to_vec();
        if let Some(policy) = policy {
            channel = policy.channel.clone();
            if !policy.pinned_version.is_empty() {
                constraints.push(format!("={}", policy.pinned_version));
            }
        }
        let can_keep = installed.is_some_and(|plugin| plugin_available_for_relationship(plugin) && plugin_repository_version_satisfies_all(plugin.version(), &constraints));
        let keep = || PluginRepositoryPlanChoice { target: None, version: installed.map(|plugin| plugin.version().to_string()).unwrap_or_default(), installed: true };
        if policy.is_some_and(|policy| policy.hold) && installed.is_some() {
            return if can_keep { vec![keep()] } else { Vec::new() };
        }
        let environment = current_plugin_host_environment();
        let mut targets: Vec<PluginRepositoryTarget> = Vec::new();
        for target in self.catalog.targets.iter() {
            if target.plugin_id != plugin_id || target.channel != channel || target.revoked || !plugin_repository_version_satisfies_all(&target.version, &constraints) {
                continue;
            }
            let mut probe = LoadedPlugin::default();
            probe.set_manifest(PluginManifest { compatibility: clone_plugin_compatibility(target.compatibility.as_deref()), ..Default::default() });
            if check_plugin_compatibility(&probe, &environment).is_err() {
                continue;
            }
            if installed.is_some_and(|plugin| target.version == plugin.version()) {
                continue;
            }
            if self.manager.check_plugin_repository_anti_downgrade(&self.repository, target).is_err() {
                continue;
            }
            targets.push(target.clone());
        }
        // Go's sort.Slice is not stable; versions in a channel are unique,
        // so the order is the same.
        targets.sort_by(|a, b| compare_versions(&b.version, &a.version));
        let mut domains = Vec::with_capacity(targets.len() + 1);
        if plugin_id != self.root_id && can_keep {
            domains.push(keep());
        }
        for target in targets {
            let version = target.version.clone();
            domains.push(PluginRepositoryPlanChoice { target: Some(target), version, installed: false });
        }
        if plugin_id == self.root_id && can_keep {
            domains.push(keep());
        }
        domains
    }
}

/// Go `pluginRepositoryAppendConstraint`: a new constraint, kept sorted.
fn plugin_repository_append_constraint(requirements: &mut BTreeMap<String, Vec<String>>, plugin_id: &str, constraint: &str) -> bool {
    let entry = requirements.entry(plugin_id.to_string()).or_default();
    if entry.iter().any(|existing| existing == constraint) {
        return false;
    }
    entry.push(constraint.to_string());
    entry.sort();
    true
}

/// Go `pluginRepositoryVersionSatisfiesAll`.
pub fn plugin_repository_version_satisfies_all(version: &str, constraints: &[String]) -> bool {
    constraints.iter().all(|constraint| plugin_version_satisfies(version, constraint))
}
