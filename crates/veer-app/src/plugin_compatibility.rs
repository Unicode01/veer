//! Port of internal/app/plugin_compatibility.go: the runtime feature list,
//! SemVer versions and constraints of manifests, host compatibility,
//! dependencies, conflicts, required-dependency cycles and the execution
//! order of a catalog.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;

use crate::config::go_trim_space;
use crate::host_summary::{GOARCH, GOOS};
use crate::model::{LoadedPlugin, PluginCatalog, PluginCompatibility, PluginConflict, PluginDependency};
use crate::plugin_manifest::pending::*;
use crate::plugin_manifest::{normalize_plugin_tokens, trim_lower};

pub mod semver;

pub use semver::{Constraints, Version};

pub const PLUGIN_MANIFEST_RELATIONSHIP_LIMIT: usize = 64;

/// Go `pluginRuntimeFeatures`.
pub const PLUGIN_RUNTIME_FEATURES: &[&str] = &[
    "control.native.v1",
    "control.action_schema.v1",
    "control.attachment_status.v1",
    "control.blobs.v1",
    "control.cross_plugin_events.v1",
    "control.durable_events.v1",
    "control.event_schema.v1",
    "control.events.v1",
    "control.files.v1",
    "control.hot_reload",
    "control.http_client.v1",
    "control.http_large_response.v1",
    "control.metrics.v1",
    "control.net_admin",
    "control.net_offloads.v1",
    "control.dns_client.v1",
    "control.dns_resolvers.v1",
    "control.http_proxy.v1",
    "control.http_keep_alive.v1",
    "control.net_events.v1",
    "control.net_icmp.v1",
    "control.net_policy_events.v1",
    "control.net_leases.v1",
    "control.net_multipath.v1",
    "control.netns_provider.v1",
    "control.netns_scoped.v1",
    "control.net_policy.v1",
    "control.net_qdisc.veer_nat.v1",
    "control.net_qdisc.fq.v1",
    "control.net_transactions.v1",
    "control.durable_operations.v1",
    "control.tuntap_provider.v1",
    "control.plugin_interop",
    "control.typed_services.v1",
    "control.process_isolation.v1",
    "control.exec.v1",
    "control.exec.work_dir.v1",
    "control.process.v1",
    "control.process.config_json.v1",
    "control.process.work_dir.v1",
    "control.process.logs_cursor.v1",
    "control.process_events.v1",
    "control.process_binaries.v1",
    "control.process_binaries.zip.v1",
    "control.process_binaries.interface.v1",
    "control.process_binaries.proxy.v1",
    "control.raw_l2",
    "control.read_only.v1",
    "control.read_only_events.v1",
    "control.resource_schema.v1",
    "control.resource_limits.v1",
    "control.resource_transactions.v1",
    "control.secrets.aead.v1",
    "control.socket_events.v1",
    "control.sockets",
    "control.workers",
    "control.worker_timers.v1",
    "dataplane.packet_metadata.v1",
    "dataplane.policy.v1",
    "dataplane.egress_targets.v1",
    "dataplane.egress_targets.ipv6_route.v1",
    "dataplane.egress_targets.ipv6_nptv6.v1",
    "dataplane.egress_targets.tcp_listener.v1",
    "dataplane.flow_evict.v1",
    "dataplane.flow_evict.interfaces.v1",
    "dataplane.accounting.v1",
    "dataplane.tcp_latency.v1",
    "dataplane.kfuncs.handoff.v1",
    "dataplane.kfuncs.handoff_ingress.v1",
    "dataplane.kfuncs.wan.v1",
    "dataplane.tc_pipeline.v2",
    "dataplane.hook_order.v1",
    "dataplane.hook_bindings.v1",
    "dataplane.idle_maps.v1",
    "dataplane.hook_output.v1",
    "dataplane.xdp_pipeline.v1",
    "dataplane.xdp_tc_fallback.v1",
    "dataplane.xdp_tc_egress.v1",
    "dataplane.netfilter_pipeline.v1",
    "dataplane.netfilter_skb_dynptr.v1",
    "ebpf.bounded_reads.v1",
    "ebpf.map_transactions.v1",
    "ebpf.map_share.v1",
    "ebpf.monotonic_clock.v1",
    "ebpf.ring_push.v1",
    "ebpf.private_maps",
    "ebpf.map_state.v1",
    "ebpf.map_migration.v1",
    "ebpf.object_variants.v1",
    "plans.core.v1",
    "ui.assets.v1",
    "ui.bridge.v1",
    "ui.capabilities.v1",
    "ui.navigate.v1",
    "ui.dashboard_widgets.v1",
];

/// Go `pluginHostEnvironment`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHostEnvironment {
    pub runtime_version: String,
    pub control_api_abi: i64,
    pub tc_pipeline_abi: i64,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub features: BTreeSet<String>,
}

pub use crate::plugin_host_environment::current_plugin_kernel_release;

/// Go `currentPluginHostEnvironment`.
pub fn current_plugin_host_environment() -> PluginHostEnvironment {
    let features = PLUGIN_RUNTIME_FEATURES
        .iter()
        .filter(|feature| {
            GOOS == "linux"
                || !matches!(
                    **feature,
                    "control.process_binaries.v1"
                        | "control.process_binaries.zip.v1"
                        | "control.process_binaries.interface.v1"
                        | "control.process_binaries.proxy.v1"
                        | "control.process.v1"
                        | "control.process.config_json.v1"
                        | "control.process.work_dir.v1"
                        | "control.process.logs_cursor.v1"
                        | "control.read_only_events.v1"
                        | "control.process_events.v1"
                        | "control.netns_provider.v1"
                        | "control.netns_scoped.v1"
                        | "control.tuntap_provider.v1"
                )
        })
        .map(|feature| feature.to_string())
        .collect();
    PluginHostEnvironment {
        runtime_version: PLUGIN_RUNTIME_VERSION.to_string(),
        control_api_abi: PLUGIN_CONTROL_API_ABI,
        tc_pipeline_abi: PLUGIN_TC_PIPELINE_ABI,
        os: GOOS.to_string(),
        arch: GOARCH.to_string(),
        kernel_release: current_plugin_kernel_release(),
        features,
    }
}

/// Go `normalizePluginSemanticVersion`.
pub fn normalize_plugin_semantic_version(value: &str) -> Result<String> {
    let value = go_trim_space(value);
    match Version::strict_new(value) {
        Ok(version) => Ok(version.to_string()),
        Err(err) => Err(anyhow!("must be a semantic version such as 1.2.3: {err}")),
    }
}

/// Go `normalizePluginVersionConstraint`.
pub fn normalize_plugin_version_constraint(value: &str) -> Result<String> {
    let mut value = go_trim_space(value).to_string();
    if value.is_empty() {
        value = "*".to_string();
    }
    if let Err(err) = Constraints::new(&value) {
        return Err(anyhow!("invalid semantic version constraint {}: {err}", quote(&value)));
    }
    Ok(value)
}

fn wrap(prefix: impl std::fmt::Display, err: anyhow::Error) -> anyhow::Error {
    anyhow!("{prefix}: {err:#}")
}

/// Go `normalizePluginCompatibility`.
pub fn normalize_plugin_compatibility(compatibility: Option<&mut PluginCompatibility>) -> Result<()> {
    let Some(compatibility) = compatibility else {
        return Ok(());
    };
    if !go_trim_space(&compatibility.runtime).is_empty() {
        compatibility.runtime = normalize_plugin_version_constraint(&compatibility.runtime).map_err(|err| wrap("runtime", err))?;
    }
    if compatibility.tc_pipeline_abi < 0 {
        return Err(anyhow!("tc_pipeline_abi cannot be negative"));
    }
    if compatibility.control_apiabi < 0 {
        return Err(anyhow!("control_api_abi cannot be negative"));
    }
    compatibility.os = normalize_plugin_tokens(&compatibility.os, "operating system").map_err(|err| wrap("os", err))?;
    compatibility.architectures = normalize_plugin_tokens(&compatibility.architectures, "architecture").map_err(|err| wrap("architectures", err))?;
    if !go_trim_space(&compatibility.kernel).is_empty() {
        compatibility.kernel = normalize_plugin_version_constraint(&compatibility.kernel).map_err(|err| wrap("kernel", err))?;
    }
    compatibility.features = normalize_plugin_tokens(&compatibility.features, "feature").map_err(|err| wrap("features", err))?;
    Ok(())
}

/// Go `normalizePluginDependencies`.
pub fn normalize_plugin_dependencies(plugin_id: &str, dependencies: &mut GoSlice<PluginDependency>) -> Result<()> {
    if dependencies.len() > PLUGIN_MANIFEST_RELATIONSHIP_LIMIT {
        return Err(anyhow!("cannot contain more than {PLUGIN_MANIFEST_RELATIONSHIP_LIMIT} entries"));
    }
    let mut seen = HashSet::new();
    for (i, dependency) in dependencies.iter_mut().enumerate() {
        dependency.id = trim_lower(&dependency.id);
        if !plugin_id_matches(&dependency.id) {
            return Err(anyhow!("[{i}].id must match {PLUGIN_ID_PATTERN}"));
        }
        if reserved_builtin_plugin_id(&dependency.id) {
            return Err(anyhow!("[{i}].id {} is reserved; use compatibility.features for host capabilities", quote(&dependency.id)));
        }
        if dependency.id == plugin_id {
            return Err(anyhow!("[{i}].id cannot reference the plugin itself"));
        }
        if !seen.insert(dependency.id.clone()) {
            return Err(anyhow!("[{i}]: duplicate dependency {}", quote(&dependency.id)));
        }
        dependency.version = normalize_plugin_version_constraint(&dependency.version).map_err(|err| wrap(format!("[{i}].version"), err))?;
    }
    dependencies.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(())
}

/// Go `normalizePluginConflicts`.
pub fn normalize_plugin_conflicts(plugin_id: &str, conflicts: &mut GoSlice<PluginConflict>) -> Result<()> {
    if conflicts.len() > PLUGIN_MANIFEST_RELATIONSHIP_LIMIT {
        return Err(anyhow!("cannot contain more than {PLUGIN_MANIFEST_RELATIONSHIP_LIMIT} entries"));
    }
    let mut seen = HashSet::new();
    for (i, conflict) in conflicts.iter_mut().enumerate() {
        conflict.id = trim_lower(&conflict.id);
        if !plugin_id_matches(&conflict.id) {
            return Err(anyhow!("[{i}].id must match {PLUGIN_ID_PATTERN}"));
        }
        if reserved_builtin_plugin_id(&conflict.id) {
            return Err(anyhow!("[{i}].id {} is reserved", quote(&conflict.id)));
        }
        if conflict.id == plugin_id {
            return Err(anyhow!("[{i}].id cannot reference the plugin itself"));
        }
        if !seen.insert(conflict.id.clone()) {
            return Err(anyhow!("[{i}]: duplicate conflict {}", quote(&conflict.id)));
        }
        conflict.version = normalize_plugin_version_constraint(&conflict.version).map_err(|err| wrap(format!("[{i}].version"), err))?;
    }
    conflicts.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(())
}

/// Go `validatePluginRelationshipOverlap`.
pub fn validate_plugin_relationship_overlap(dependencies: &[PluginDependency], conflicts: &[PluginConflict]) -> Result<()> {
    let ids: HashSet<&str> = dependencies.iter().map(|d| d.id.as_str()).collect();
    if let Some(conflict) = conflicts.iter().find(|c| ids.contains(c.id.as_str())) {
        return Err(anyhow!("plugin {} cannot be both a dependency and a conflict", quote(&conflict.id)));
    }
    Ok(())
}

pub use crate::plugin_runtime::{external_plugin_runtime_state, invalid_plugin_runtime_state};

/// Go `resolvePluginCatalogRelationships`: compatibility, conflicts,
/// required dependencies and their cycles, applied to the catalog's
/// enabled active external plugins.
pub fn resolve_plugin_catalog_relationships(mut catalog: PluginCatalog, env: &PluginHostEnvironment) -> PluginCatalog {
    clear_plugin_resolution_errors(&mut catalog);
    let plugins: &mut [LoadedPlugin] = &mut catalog.plugins;

    // Go's byID map: the last plugin with an ID wins.
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    for i in 0..plugins.len() {
        by_id.insert(plugins[i].plugin_manifest_id.clone(), i);
        let plugin = &plugins[i];
        if plugin.builtin || !plugin.enabled || plugin.status != PLUGIN_STATUS_ACTIVE {
            continue;
        }
        if let Err(err) = check_plugin_compatibility(plugin, env) {
            let message = format!("{err:#}");
            mark_plugin_resolution_error(&mut plugins[i], &message);
        }
    }

    let mut conflict_errors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for i in 0..plugins.len() {
        let plugin = &plugins[i];
        if !plugin_available_for_relationship(plugin) {
            continue;
        }
        for conflict in plugin.plugin_manifest__conflicts.iter() {
            let Some(&target) = by_id.get(&conflict.id) else {
                continue;
            };
            let target = &plugins[target];
            if !plugin_available_for_relationship(target) || !plugin_version_satisfies(&target.plugin_manifest__version, &conflict.version) {
                continue;
            }
            conflict_errors
                .entry(plugin.plugin_manifest_id.clone())
                .or_default()
                .push(format!("conflicts with {} {}", target.plugin_manifest_id, target.plugin_manifest__version));
            conflict_errors
                .entry(target.plugin_manifest_id.clone())
                .or_default()
                .push(format!("conflicts with {} {}", plugin.plugin_manifest_id, plugin.plugin_manifest__version));
        }
    }
    for (plugin_id, mut issues) in conflict_errors {
        issues.sort();
        if let Some(&index) = by_id.get(&plugin_id) {
            mark_plugin_resolution_error(&mut plugins[index], &issues.join("; "));
        }
    }

    resolve_required_plugin_dependencies(plugins, &by_id);
    for cycle in required_plugin_dependency_cycles(plugins, &by_id) {
        let message = format!("required dependency cycle: {}", cycle.join(" -> "));
        for plugin_id in &cycle[..cycle.len() - 1] {
            if let Some(&index) = by_id.get(plugin_id) {
                mark_plugin_resolution_error(&mut plugins[index], &message);
            }
        }
    }
    resolve_required_plugin_dependencies(plugins, &by_id);
    catalog
}

/// Go `clearPluginResolutionErrors`.
pub fn clear_plugin_resolution_errors(catalog: &mut PluginCatalog) {
    for plugin in catalog.plugins.iter_mut() {
        if !plugin.resolution_error || plugin.builtin || !plugin.enabled {
            continue;
        }
        plugin.status = PLUGIN_STATUS_ACTIVE.to_string();
        plugin.runtime = external_plugin_runtime_state();
        plugin.error = String::new();
        plugin.resolution_error = false;
    }
}

/// Go `checkPluginCompatibility`.
pub fn check_plugin_compatibility(plugin: &LoadedPlugin, env: &PluginHostEnvironment) -> Result<()> {
    let Some(compatibility) = plugin.plugin_manifest__compatibility.as_deref() else {
        return Ok(());
    };
    if !compatibility.runtime.is_empty() && !plugin_version_satisfies(&env.runtime_version, &compatibility.runtime) {
        return Err(anyhow!("requires Veer plugin runtime {}, host is {}", compatibility.runtime, env.runtime_version));
    }
    if compatibility.control_apiabi != 0 && compatibility.control_apiabi != env.control_api_abi {
        return Err(anyhow!("requires control API ABI {}, host provides {}", compatibility.control_apiabi, env.control_api_abi));
    }
    if compatibility.tc_pipeline_abi != 0 && compatibility.tc_pipeline_abi != env.tc_pipeline_abi {
        return Err(anyhow!("requires TC pipeline ABI {}, host provides {}", compatibility.tc_pipeline_abi, env.tc_pipeline_abi));
    }
    if !compatibility.os.is_empty() && !compatibility.os.iter().any(|os| *os == env.os) {
        return Err(anyhow!("requires operating system {}, host is {}", compatibility.os.join(","), env.os));
    }
    if !compatibility.architectures.is_empty() && !compatibility.architectures.iter().any(|arch| *arch == env.arch) {
        return Err(anyhow!("requires architecture {}, host is {}", compatibility.architectures.join(","), env.arch));
    }
    if !compatibility.kernel.is_empty() {
        if go_trim_space(&env.kernel_release).is_empty() {
            return Err(anyhow!("requires kernel {}, host kernel release is unavailable", compatibility.kernel));
        }
        if !plugin_version_satisfies(&plugin_kernel_version(&env.kernel_release), &compatibility.kernel) {
            return Err(anyhow!("requires kernel {}, host is {}", compatibility.kernel, env.kernel_release));
        }
    }
    let missing: Vec<&str> = compatibility.features.iter().filter(|feature| !env.features.contains(*feature)).map(String::as_str).collect();
    if !missing.is_empty() {
        return Err(anyhow!("host is missing required features: {}", missing.join(", ")));
    }
    Ok(())
}

/// Go `pluginKernelVersion`: a kernel release reduced to `X.Y.Z`
/// (`^(\d+)\.(\d+)(?:\.(\d+))?` on the trimmed release); distribution
/// suffixes such as 6.8.0-1070-azure would otherwise read as SemVer
/// pre-releases.
pub fn plugin_kernel_version(release: &str) -> String {
    let trimmed = go_trim_space(release).as_bytes();
    let digits = |from: usize| trimmed[from..].iter().take_while(|b| b.is_ascii_digit()).count();
    let major_len = digits(0);
    if major_len == 0 || trimmed.get(major_len) != Some(&b'.') {
        return release.to_string();
    }
    let minor_start = major_len + 1;
    let minor_len = digits(minor_start);
    if minor_len == 0 {
        return release.to_string();
    }
    let text = |from: usize, len: usize| String::from_utf8_lossy(&trimmed[from..from + len]).into_owned();
    let major = text(0, major_len);
    let minor = text(minor_start, minor_len);
    let mut patch = "0".to_string();
    let after_minor = minor_start + minor_len;
    if trimmed.get(after_minor) == Some(&b'.') {
        let patch_len = digits(after_minor + 1);
        if patch_len > 0 {
            patch = text(after_minor + 1, patch_len);
        }
    }
    format!("{major}.{minor}.{patch}")
}

/// Go `pluginVersionSatisfies`.
pub fn plugin_version_satisfies(version: &str, constraint: &str) -> bool {
    let Ok(version) = Version::new(go_trim_space(version)) else {
        return false;
    };
    let Ok(constraint) = Constraints::new(go_trim_space(constraint)) else {
        return false;
    };
    constraint.check(&version)
}

/// Go `pluginStringSliceContains`.
pub fn plugin_string_slice_contains(values: &[String], target: &str) -> bool {
    values.iter().any(|value| value == target)
}

/// Go `pluginAvailableForRelationship`.
pub fn plugin_available_for_relationship(plugin: &LoadedPlugin) -> bool {
    !plugin.builtin && plugin.enabled && plugin.status == PLUGIN_STATUS_ACTIVE
}

/// Go `pluginExecutable`.
pub fn plugin_executable(plugin: &LoadedPlugin) -> bool {
    !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE
}

/// Go `markPluginResolutionError`.
pub fn mark_plugin_resolution_error(plugin: &mut LoadedPlugin, message: &str) {
    if plugin.builtin || !plugin.enabled || plugin.status == PLUGIN_STATUS_DISABLED {
        return;
    }
    plugin.status = PLUGIN_STATUS_ERROR.to_string();
    plugin.runtime = invalid_plugin_runtime_state();
    plugin.runtime.reason = "plugin compatibility or dependency resolution failed".to_string();
    plugin.error = go_trim_space(message).to_string();
    plugin.static_dir = String::new();
    plugin.asset_base_path = String::new();
    plugin.resolution_error = true;
}

/// Go `resolveRequiredPluginDependencies`: marks plugins whose required
/// dependencies are missing, disabled, unavailable or of the wrong version,
/// until nothing changes. `by_id` maps each ID to the index Go's map points
/// at (the last plugin with that ID).
fn resolve_required_plugin_dependencies(plugins: &mut [LoadedPlugin], by_id: &BTreeMap<String, usize>) {
    loop {
        let mut changed = false;
        for i in 0..plugins.len() {
            // Go looks the plugin up by ID (a duplicate ID reaches the
            // plugin the map holds).
            let Some(&index) = by_id.get(&plugins[i].plugin_manifest_id) else {
                continue;
            };
            if !plugin_available_for_relationship(&plugins[index]) {
                continue;
            }
            let dependencies = plugins[index].plugin_manifest__dependencies.clone();
            for dependency in dependencies.iter() {
                if dependency.optional {
                    continue;
                }
                let message = match by_id.get(&dependency.id) {
                    None => format!("required dependency {} {} is not installed", dependency.id, dependency.version),
                    Some(&target) => {
                        let target = &plugins[target];
                        if !target.enabled || target.status == PLUGIN_STATUS_DISABLED {
                            format!("required dependency {} is disabled", dependency.id)
                        } else if target.status != PLUGIN_STATUS_ACTIVE {
                            format!("required dependency {} is unavailable: {}", dependency.id, go_trim_space(&target.error))
                        } else if !plugin_version_satisfies(&target.plugin_manifest__version, &dependency.version) {
                            format!(
                                "required dependency {} version {} does not satisfy {}",
                                dependency.id, target.plugin_manifest__version, dependency.version
                            )
                        } else {
                            continue;
                        }
                    }
                };
                mark_plugin_resolution_error(&mut plugins[index], &message);
                changed = true;
                break;
            }
        }
        if !changed {
            return;
        }
    }
}

/// Go `requiredPluginDependencyCycles`: each cycle among satisfied required
/// dependencies once, as `a -> b -> a`, found by a DFS in sorted ID order.
fn required_plugin_dependency_cycles(plugins: &[LoadedPlugin], by_id: &BTreeMap<String, usize>) -> Vec<Vec<String>> {
    struct Walk<'a> {
        plugins: &'a [LoadedPlugin],
        by_id: &'a BTreeMap<String, usize>,
        state: BTreeMap<String, u8>,
        stack: Vec<String>,
        stack_index: BTreeMap<String, usize>,
        cycles: Vec<Vec<String>>,
        seen_cycles: HashSet<String>,
    }
    impl Walk<'_> {
        fn visit(&mut self, plugin_id: &str) {
            self.state.insert(plugin_id.to_string(), 1);
            self.stack_index.insert(plugin_id.to_string(), self.stack.len());
            self.stack.push(plugin_id.to_string());
            let plugin = &self.plugins[self.by_id[plugin_id]];
            for dependency in plugin.plugin_manifest__dependencies.iter() {
                if dependency.optional {
                    continue;
                }
                let Some(&target) = self.by_id.get(&dependency.id) else {
                    continue;
                };
                let target = &self.plugins[target];
                if !plugin_available_for_relationship(target) || !plugin_version_satisfies(&target.plugin_manifest__version, &dependency.version) {
                    continue;
                }
                let target_id = target.plugin_manifest_id.clone();
                match self.state.get(&target_id).copied().unwrap_or(0) {
                    0 => self.visit(&target_id),
                    1 => {
                        let start = self.stack_index[&target_id];
                        let mut cycle: Vec<String> = self.stack[start..].to_vec();
                        cycle.push(target_id.clone());
                        let mut members = cycle[..cycle.len() - 1].to_vec();
                        members.sort();
                        if self.seen_cycles.insert(members.join("\0")) {
                            self.cycles.push(cycle);
                        }
                    }
                    _ => {}
                }
            }
            self.stack.pop();
            self.stack_index.remove(plugin_id);
            self.state.insert(plugin_id.to_string(), 2);
        }
    }
    let mut walk = Walk {
        plugins,
        by_id,
        state: BTreeMap::new(),
        stack: Vec::new(),
        stack_index: BTreeMap::new(),
        cycles: Vec::new(),
        seen_cycles: HashSet::new(),
    };
    let mut ids: Vec<String> =
        plugins.iter().filter(|plugin| plugin_available_for_relationship(plugin)).map(|plugin| plugin.plugin_manifest_id.clone()).collect();
    ids.sort();
    for plugin_id in ids {
        if walk.state.get(&plugin_id).copied().unwrap_or(0) == 0 {
            walk.visit(&plugin_id);
        }
    }
    walk.cycles
}

/// Go `pluginCatalogExecutionIndexes`: the indexes of the executable
/// plugins, dependencies (optional ones too) before their dependents, by a
/// DFS post-order over sorted IDs.
pub fn plugin_catalog_execution_indexes(catalog: &PluginCatalog) -> Vec<usize> {
    let mut by_id: BTreeMap<String, usize> = BTreeMap::new();
    let mut ids = Vec::new();
    for (i, plugin) in catalog.plugins.iter().enumerate() {
        if !plugin_executable(plugin) {
            continue;
        }
        by_id.insert(plugin.plugin_manifest_id.clone(), i);
        ids.push(plugin.plugin_manifest_id.clone());
    }
    ids.sort();
    fn visit(catalog: &PluginCatalog, by_id: &BTreeMap<String, usize>, state: &mut BTreeMap<String, u8>, ordered: &mut Vec<usize>, plugin_id: &str) {
        if state.get(plugin_id).copied().unwrap_or(0) != 0 {
            return;
        }
        state.insert(plugin_id.to_string(), 1);
        let plugin = &catalog.plugins[by_id[plugin_id]];
        let mut dependencies: Vec<&PluginDependency> = plugin.plugin_manifest__dependencies.iter().collect();
        dependencies.sort_by(|a, b| a.id.cmp(&b.id));
        for dependency in dependencies {
            let Some(&index) = by_id.get(&dependency.id) else {
                continue;
            };
            if state.get(&dependency.id).copied().unwrap_or(0) == 1
                || !plugin_version_satisfies(&catalog.plugins[index].plugin_manifest__version, &dependency.version)
            {
                continue;
            }
            visit(catalog, by_id, state, ordered, &dependency.id);
        }
        state.insert(plugin_id.to_string(), 2);
        ordered.push(by_id[plugin_id]);
    }
    let mut state = BTreeMap::new();
    let mut ordered = Vec::with_capacity(ids.len());
    for plugin_id in &ids {
        visit(catalog, &by_id, &mut state, &mut ordered, plugin_id);
    }
    ordered
}

/// Go `pluginMapExecutionOrder`.
pub fn plugin_map_execution_order(plugins: &BTreeMap<String, LoadedPlugin>, reverse: bool) -> Vec<LoadedPlugin> {
    let catalog = PluginCatalog { plugins: plugins.values().cloned().collect(), ..Default::default() };
    let mut ordered: Vec<LoadedPlugin> =
        plugin_catalog_execution_indexes(&catalog).into_iter().map(|index| catalog.plugins[index].clone()).collect();
    if reverse {
        ordered.reverse();
    }
    ordered
}

/// Go `pluginRequiredDependencyFailure`.
pub fn plugin_required_dependency_failure(plugin: &LoadedPlugin, failures: &BTreeMap<String, String>) -> String {
    for dependency in plugin.plugin_manifest__dependencies.iter() {
        if dependency.optional {
            continue;
        }
        if let Some(reason) = failures.get(&dependency.id) {
            let reason = go_trim_space(reason);
            if !reason.is_empty() {
                return format!("required dependency {} failed: {reason}", dependency.id);
            }
        }
    }
    String::new()
}

#[cfg(test)]
mod tests;
