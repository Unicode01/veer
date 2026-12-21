//! Port of internal/app/plugin_resource_limits.go: the plugin resource
//! budgets (config normalization, the registered surface, the objects'
//! programs and map memory, the global map budget, database usage) and the
//! map memory estimate.

use anyhow::{anyhow, Result};
use veer_ebpf::{CollectionSpec, MapSpec, MapType, PinType};
use veer_gocompat::json::GoSlice;
use veer_store::RuleStore;

use crate::config::normalize_bounded_config_value;
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginObjectResourceUsage, PluginResourceLimitConfig, PluginResourceLimits, PluginResourceUsage};
use crate::plugin_runtime::{invalid_plugin_runtime_state, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR};

pub const PLUGIN_DEFAULT_MAX_OBJECTS_PER_PLUGIN: i64 = 16;
pub const PLUGIN_DEFAULT_MAX_CAPABILITIES_PER_PLUGIN: i64 = 128;
pub const PLUGIN_DEFAULT_MAX_PROGRAMS_PER_PLUGIN: i64 = 128;
pub const PLUGIN_DEFAULT_MAX_MAPS_PER_PLUGIN: i64 = 128;
pub const PLUGIN_DEFAULT_MAX_HOOKS_PER_PLUGIN: i64 = 128;
pub const PLUGIN_DEFAULT_MAX_RESOURCES_PER_PLUGIN: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_ACTIONS_PER_PLUGIN: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_SERVICES_PER_PLUGIN: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_VIRTUAL_IFACES_PER_PLUGIN: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PROGRAM: i64 = 262144;
pub const PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PLUGIN: i64 = 1048576;
pub const PLUGIN_DEFAULT_MAX_MAP_MEMORY_MB: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_PLUGIN_MAP_MEMORY_MB: i64 = 256;
pub const PLUGIN_DEFAULT_MAX_GLOBAL_MAP_MEMORY_MB: i64 = 1024;
pub const PLUGIN_DEFAULT_MAX_PLUGIN_DATABASE_MB: i64 = 256;
pub const PLUGIN_DEFAULT_MAX_GLOBAL_DATABASE_MB: i64 = 2048;
pub const PLUGIN_DEFAULT_MAX_BLOB_OBJECTS_PER_PLUGIN: i64 = 1024;
pub const PLUGIN_DEFAULT_MAX_BLOB_OBJECT_MB: i64 = 64;
pub const PLUGIN_DEFAULT_MAX_PLUGIN_BLOB_MB: i64 = 256;
pub const PLUGIN_DEFAULT_MAX_GLOBAL_BLOB_MB: i64 = 2048;
/// The backstop of a plugin's file areas (control.files.v1): plugins set
/// their own per-file limits in the manifest.
pub const PLUGIN_DEFAULT_MAX_PLUGIN_FILE_MB: i64 = 4096;
pub const PLUGIN_DEFAULT_MAX_GLOBAL_FILE_MB: i64 = 16384;
pub const PLUGIN_DEFAULT_CONTROL_MEMORY_MB: i64 = 512;
pub const PLUGIN_DEFAULT_GLOBAL_CONTROL_MEMORY_MB: i64 = 2048;
pub const PLUGIN_DEFAULT_CONTROL_PROCESS_MEMORY_MB: i64 = 224;
pub const PLUGIN_DEFAULT_CONTROL_PIDS: i64 = 64;
pub const PLUGIN_DEFAULT_GLOBAL_CONTROL_PIDS: i64 = 512;
pub const PLUGIN_DEFAULT_CONTROL_CPU_PERCENT: i64 = 200;

/// Each limit of `plugins_resource_limits` as (name, default, lowest,
/// highest): what [`normalize_plugin_resource_limit_config`] keeps a value
/// in, for the Settings page (host_config.rs tests that they agree).
pub const PLUGIN_RESOURCE_LIMIT_BOUNDS: &[(&str, i64, i64, i64)] = &[
    ("objects_per_plugin", PLUGIN_DEFAULT_MAX_OBJECTS_PER_PLUGIN, 1, 128),
    ("capabilities_per_plugin", PLUGIN_DEFAULT_MAX_CAPABILITIES_PER_PLUGIN, 1, 1024),
    ("programs_per_plugin", PLUGIN_DEFAULT_MAX_PROGRAMS_PER_PLUGIN, 1, 2048),
    ("maps_per_plugin", PLUGIN_DEFAULT_MAX_MAPS_PER_PLUGIN, 1, 2048),
    ("hooks_per_plugin", PLUGIN_DEFAULT_MAX_HOOKS_PER_PLUGIN, 1, 1024),
    ("resources_per_plugin", PLUGIN_DEFAULT_MAX_RESOURCES_PER_PLUGIN, 1, 1024),
    ("actions_per_plugin", PLUGIN_DEFAULT_MAX_ACTIONS_PER_PLUGIN, 1, 1024),
    ("services_per_plugin", PLUGIN_DEFAULT_MAX_SERVICES_PER_PLUGIN, 1, 1024),
    ("virtual_interfaces_per_plugin", PLUGIN_DEFAULT_MAX_VIRTUAL_IFACES_PER_PLUGIN, 1, 1024),
    ("instructions_per_program", PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PROGRAM, 4096, 1_000_000),
    ("instructions_per_plugin", PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PLUGIN, 4096, 16_000_000),
    ("map_memory_mb", PLUGIN_DEFAULT_MAX_MAP_MEMORY_MB, 1, 16384),
    ("plugin_map_memory_mb", PLUGIN_DEFAULT_MAX_PLUGIN_MAP_MEMORY_MB, 1, 32768),
    ("global_map_memory_mb", PLUGIN_DEFAULT_MAX_GLOBAL_MAP_MEMORY_MB, 1, 65536),
    ("plugin_database_mb", PLUGIN_DEFAULT_MAX_PLUGIN_DATABASE_MB, 1, 16384),
    ("global_database_mb", PLUGIN_DEFAULT_MAX_GLOBAL_DATABASE_MB, 1, 65536),
    ("blob_objects_per_plugin", PLUGIN_DEFAULT_MAX_BLOB_OBJECTS_PER_PLUGIN, 1, 65536),
    ("blob_object_mb", PLUGIN_DEFAULT_MAX_BLOB_OBJECT_MB, 1, 4096),
    ("plugin_blob_mb", PLUGIN_DEFAULT_MAX_PLUGIN_BLOB_MB, 1, 65536),
    ("global_blob_mb", PLUGIN_DEFAULT_MAX_GLOBAL_BLOB_MB, 1, 262144),
    ("plugin_file_mb", PLUGIN_DEFAULT_MAX_PLUGIN_FILE_MB, 1, 1 << 20),
    ("global_file_mb", PLUGIN_DEFAULT_MAX_GLOBAL_FILE_MB, 1, 1 << 22),
    ("control_memory_mb", PLUGIN_DEFAULT_CONTROL_MEMORY_MB, 32, 16384),
    ("global_control_memory_mb", PLUGIN_DEFAULT_GLOBAL_CONTROL_MEMORY_MB, 32, 65536),
    ("control_process_memory_mb", PLUGIN_DEFAULT_CONTROL_PROCESS_MEMORY_MB, 16, 16384),
    ("control_pids", PLUGIN_DEFAULT_CONTROL_PIDS, 1, 4096),
    ("global_control_pids", PLUGIN_DEFAULT_GLOBAL_CONTROL_PIDS, 1, 65536),
    ("control_cpu_percent", PLUGIN_DEFAULT_CONTROL_CPU_PERCENT, 10, 6400),
];

/// Go `normalizePluginResourceLimitConfig`. On error Go returns a zero
/// config with the error; callers only use the error then.
pub fn normalize_plugin_resource_limit_config(mut cfg: PluginResourceLimitConfig) -> Result<PluginResourceLimitConfig> {
    let n = normalize_bounded_config_value;
    cfg.objects_per_plugin = n(cfg.objects_per_plugin, PLUGIN_DEFAULT_MAX_OBJECTS_PER_PLUGIN, 1, 128);
    cfg.capabilities_per_plugin = n(cfg.capabilities_per_plugin, PLUGIN_DEFAULT_MAX_CAPABILITIES_PER_PLUGIN, 1, 1024);
    cfg.programs_per_plugin = n(cfg.programs_per_plugin, PLUGIN_DEFAULT_MAX_PROGRAMS_PER_PLUGIN, 1, 2048);
    cfg.maps_per_plugin = n(cfg.maps_per_plugin, PLUGIN_DEFAULT_MAX_MAPS_PER_PLUGIN, 1, 2048);
    cfg.hooks_per_plugin = n(cfg.hooks_per_plugin, PLUGIN_DEFAULT_MAX_HOOKS_PER_PLUGIN, 1, 1024);
    cfg.resources_per_plugin = n(cfg.resources_per_plugin, PLUGIN_DEFAULT_MAX_RESOURCES_PER_PLUGIN, 1, 1024);
    cfg.actions_per_plugin = n(cfg.actions_per_plugin, PLUGIN_DEFAULT_MAX_ACTIONS_PER_PLUGIN, 1, 1024);
    cfg.services_per_plugin = n(cfg.services_per_plugin, PLUGIN_DEFAULT_MAX_SERVICES_PER_PLUGIN, 1, 1024);
    cfg.virtual_ifaces_per_plugin = n(cfg.virtual_ifaces_per_plugin, PLUGIN_DEFAULT_MAX_VIRTUAL_IFACES_PER_PLUGIN, 1, 1024);
    cfg.instructions_per_program = n(cfg.instructions_per_program, PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PROGRAM, 4096, 1_000_000);
    cfg.instructions_per_plugin = n(cfg.instructions_per_plugin, PLUGIN_DEFAULT_MAX_INSTRUCTIONS_PER_PLUGIN, 4096, 16_000_000);
    cfg.map_memory_mb = n(cfg.map_memory_mb, PLUGIN_DEFAULT_MAX_MAP_MEMORY_MB, 1, 16384);
    cfg.plugin_map_memory_mb = n(cfg.plugin_map_memory_mb, PLUGIN_DEFAULT_MAX_PLUGIN_MAP_MEMORY_MB, 1, 32768);
    cfg.global_map_memory_mb = n(cfg.global_map_memory_mb, PLUGIN_DEFAULT_MAX_GLOBAL_MAP_MEMORY_MB, 1, 65536);
    cfg.plugin_database_mb = n(cfg.plugin_database_mb, PLUGIN_DEFAULT_MAX_PLUGIN_DATABASE_MB, 1, 16384);
    cfg.global_database_mb = n(cfg.global_database_mb, PLUGIN_DEFAULT_MAX_GLOBAL_DATABASE_MB, 1, 65536);
    cfg.blob_objects_per_plugin = n(cfg.blob_objects_per_plugin, PLUGIN_DEFAULT_MAX_BLOB_OBJECTS_PER_PLUGIN, 1, 65536);
    cfg.blob_object_mb = n(cfg.blob_object_mb, PLUGIN_DEFAULT_MAX_BLOB_OBJECT_MB, 1, 4096);
    cfg.plugin_blob_mb = n(cfg.plugin_blob_mb, PLUGIN_DEFAULT_MAX_PLUGIN_BLOB_MB, 1, 65536);
    cfg.global_blob_mb = n(cfg.global_blob_mb, PLUGIN_DEFAULT_MAX_GLOBAL_BLOB_MB, 1, 262144);
    cfg.plugin_file_mb = n(cfg.plugin_file_mb, PLUGIN_DEFAULT_MAX_PLUGIN_FILE_MB, 1, 1 << 20);
    cfg.global_file_mb = n(cfg.global_file_mb, PLUGIN_DEFAULT_MAX_GLOBAL_FILE_MB, 1, 1 << 22);
    cfg.control_memory_mb = n(cfg.control_memory_mb, PLUGIN_DEFAULT_CONTROL_MEMORY_MB, 32, 16384);
    cfg.global_control_memory_mb = n(cfg.global_control_memory_mb, PLUGIN_DEFAULT_GLOBAL_CONTROL_MEMORY_MB, 32, 65536);
    cfg.control_process_memory_mb = n(cfg.control_process_memory_mb, PLUGIN_DEFAULT_CONTROL_PROCESS_MEMORY_MB, 16, 16384);
    cfg.control_pids = n(cfg.control_pids, PLUGIN_DEFAULT_CONTROL_PIDS, 1, 4096);
    cfg.global_control_pids = n(cfg.global_control_pids, PLUGIN_DEFAULT_GLOBAL_CONTROL_PIDS, 1, 65536);
    cfg.control_cpu_percent = n(cfg.control_cpu_percent, PLUGIN_DEFAULT_CONTROL_CPU_PERCENT, 10, 6400);
    let checks = [
        (cfg.instructions_per_program > cfg.instructions_per_plugin, "instructions_per_program cannot exceed instructions_per_plugin"),
        (cfg.map_memory_mb > cfg.plugin_map_memory_mb, "map_memory_mb cannot exceed plugin_map_memory_mb"),
        (cfg.plugin_map_memory_mb > cfg.global_map_memory_mb, "plugin_map_memory_mb cannot exceed global_map_memory_mb"),
        (cfg.plugin_database_mb > cfg.global_database_mb, "plugin_database_mb cannot exceed global_database_mb"),
        (cfg.blob_object_mb > cfg.plugin_blob_mb, "blob_object_mb cannot exceed plugin_blob_mb"),
        (cfg.plugin_blob_mb > cfg.global_blob_mb, "plugin_blob_mb cannot exceed global_blob_mb"),
        (cfg.plugin_file_mb > cfg.global_file_mb, "plugin_file_mb cannot exceed global_file_mb"),
        (cfg.control_memory_mb > cfg.global_control_memory_mb, "control_memory_mb cannot exceed global_control_memory_mb"),
        (cfg.control_process_memory_mb > cfg.control_memory_mb, "control_process_memory_mb cannot exceed control_memory_mb"),
        (cfg.control_pids > cfg.global_control_pids, "control_pids cannot exceed global_control_pids"),
    ];
    for (failed, message) in checks {
        if failed {
            return Err(anyhow!("plugins_resource_limits.{message}"));
        }
    }
    Ok(cfg)
}

/// Go `pluginResourceLimitsFromConfig`: the normalized limits of `cfg` (the
/// defaults when cfg is absent or its limits do not validate), in bytes
/// where the config has megabytes.
pub fn plugin_resource_limits_from_config(cfg: Option<&Config>) -> PluginResourceLimits {
    let values = cfg.map(|cfg| cfg.plugins_resource_limits.clone()).unwrap_or_default();
    let values = normalize_plugin_resource_limit_config(values).unwrap_or_else(|_| {
        normalize_plugin_resource_limit_config(PluginResourceLimitConfig::default()).expect("the default limits validate")
    });
    PluginResourceLimits {
        objects_per_plugin: values.objects_per_plugin,
        capabilities_per_plugin: values.capabilities_per_plugin,
        programs_per_plugin: values.programs_per_plugin,
        maps_per_plugin: values.maps_per_plugin,
        hooks_per_plugin: values.hooks_per_plugin,
        resources_per_plugin: values.resources_per_plugin,
        actions_per_plugin: values.actions_per_plugin,
        services_per_plugin: values.services_per_plugin,
        virtual_ifaces_per_plugin: values.virtual_ifaces_per_plugin,
        instructions_per_program: values.instructions_per_program,
        instructions_per_plugin: values.instructions_per_plugin,
        map_memory_bytes: (values.map_memory_mb as u64) << 20,
        plugin_map_memory_bytes: (values.plugin_map_memory_mb as u64) << 20,
        global_map_memory_bytes: (values.global_map_memory_mb as u64) << 20,
        plugin_database_bytes: values.plugin_database_mb << 20,
        global_database_bytes: values.global_database_mb << 20,
        blob_objects_per_plugin: values.blob_objects_per_plugin,
        blob_object_bytes: values.blob_object_mb << 20,
        plugin_blob_bytes: values.plugin_blob_mb << 20,
        global_blob_bytes: values.global_blob_mb << 20,
        plugin_file_bytes: values.plugin_file_mb << 20,
        global_file_bytes: values.global_file_mb << 20,
        control_memory_bytes: values.control_memory_mb << 20,
        global_control_memory_bytes: values.global_control_memory_mb << 20,
        control_process_memory_bytes: (values.control_process_memory_mb as u64) << 20,
        control_pids: values.control_pids,
        global_control_pids: values.global_control_pids,
        control_cpu_percent: values.control_cpu_percent,
    }
}

/// Go `pluginHostResourceLimits`: the cgroup limits of one plugin process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHostResourceLimits {
    pub memory_bytes: i64,
    pub global_memory_bytes: i64,
    pub process_rss_bytes: u64,
    pub pids: i64,
    pub global_pids: i64,
    pub cpu_percent: i64,
}

/// Go `pluginHostResourceLimitsFromConfig`.
pub fn plugin_host_resource_limits_from_config(cfg: Option<&Config>) -> PluginHostResourceLimits {
    let limits = plugin_resource_limits_from_config(cfg);
    PluginHostResourceLimits {
        memory_bytes: limits.control_memory_bytes,
        global_memory_bytes: limits.global_control_memory_bytes,
        process_rss_bytes: limits.control_process_memory_bytes,
        pids: limits.control_pids,
        global_pids: limits.global_control_pids,
        cpu_percent: limits.control_cpu_percent,
    }
}

/// Go `validatePluginSurfaceDefinitionLimits`: the registered surface
/// against the per-plugin counts.
pub fn validate_plugin_surface_definition_limits(plugin: &mut LoadedPlugin) -> Result<()> {
    let limits = &plugin.resource_limits;
    let checks = [
        ("objects", plugin.objects.len() as i64, limits.objects_per_plugin),
        ("capabilities", plugin.capabilities.len() as i64, limits.capabilities_per_plugin),
        ("hooks", plugin.hooks.len() as i64, limits.hooks_per_plugin),
        ("resources", plugin.resources.len() as i64, limits.resources_per_plugin),
        ("actions", plugin.actions.len() as i64, limits.actions_per_plugin),
        ("services", plugin.services.len() as i64, limits.services_per_plugin),
        ("virtual interfaces", plugin.virtual_interfaces.len() as i64, limits.virtual_ifaces_per_plugin),
    ];
    for (name, value, limit) in checks {
        if value > limit {
            return Err(anyhow!("plugin resource budget: {name} = {value} exceeds limit {limit}"));
        }
    }
    Ok(())
}

/// Go `validatePluginAggregateObjectLimits`: the objects' programs, maps,
/// instructions and map memory added up against the per-plugin limits;
/// the plugin's `resource_usage` on success.
pub fn validate_plugin_aggregate_object_limits(plugin: &mut LoadedPlugin) -> Result<()> {
    let mut usage = PluginResourceUsage {
        objects: plugin.objects.len() as i64,
        capabilities: plugin.capabilities.len() as i64,
        hooks: plugin.hooks.len() as i64,
        resources: plugin.resources.len() as i64,
        actions: plugin.actions.len() as i64,
        services: plugin.services.len() as i64,
        virtual_interfaces: plugin.virtual_interfaces.len() as i64,
        ..Default::default()
    };
    if let Some(existing) = plugin.resource_usage.as_deref() {
        usage.database_records = existing.database_records;
        usage.database_bytes = existing.database_bytes;
        usage.limit_warnings = GoSlice::appended(existing.limit_warnings.to_vec());
    }
    for object in plugin.objects.iter() {
        let Some(object_usage) = object.resource_usage.as_deref() else { continue };
        usage.programs += object_usage.programs;
        usage.maps += object_usage.maps;
        if !safe_add_uint64(&mut usage.instructions, object_usage.instructions)
            || !safe_add_uint64(&mut usage.estimated_map_memory_bytes, object_usage.estimated_map_memory_bytes)
        {
            return Err(anyhow!("plugin resource budget overflow"));
        }
    }
    let limits = &plugin.resource_limits;
    if usage.programs > limits.programs_per_plugin {
        return Err(anyhow!("plugin resource budget: programs = {} exceeds limit {}", usage.programs, limits.programs_per_plugin));
    }
    if usage.maps > limits.maps_per_plugin {
        return Err(anyhow!("plugin resource budget: maps = {} exceeds limit {}", usage.maps, limits.maps_per_plugin));
    }
    if usage.instructions > limits.instructions_per_plugin as u64 {
        return Err(anyhow!("plugin resource budget: instructions = {} exceeds limit {}", usage.instructions, limits.instructions_per_plugin));
    }
    if usage.estimated_map_memory_bytes > limits.plugin_map_memory_bytes {
        return Err(anyhow!(
            "plugin resource budget: estimated map memory = {} bytes exceeds per-plugin limit {}",
            usage.estimated_map_memory_bytes,
            limits.plugin_map_memory_bytes
        ));
    }
    plugin.resource_usage = Some(Box::new(usage));
    Ok(())
}

/// Go `enforcePluginCatalogGlobalResourceLimits`: admits plugins in catalog
/// order while their estimated map memory fits the global budget; the
/// others become errors.
pub fn enforce_plugin_catalog_global_resource_limits(catalog: &mut PluginCatalog) {
    let limit = catalog.runtime.resource_limits.global_map_memory_bytes;
    let mut used: u64 = 0;
    for plugin in catalog.plugins.iter_mut() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE {
            continue;
        }
        let Some(candidate) = plugin.resource_usage.as_deref().map(|usage| usage.estimated_map_memory_bytes) else { continue };
        // Go: candidate > limit-used in uint64 (used never exceeds limit).
        if candidate > limit.wrapping_sub(used) {
            plugin.status = PLUGIN_STATUS_ERROR.to_string();
            plugin.runtime = invalid_plugin_runtime_state();
            plugin.error = format!("global plugin eBPF map budget exceeded: used={used} candidate={candidate} limit={limit} bytes");
            plugin.static_dir.clear();
            plugin.asset_base_path.clear();
            continue;
        }
        used += candidate;
    }
    catalog.runtime.resource_usage.estimated_map_memory_bytes = used;
}

/// Go `applyPluginDatabaseResourceUsage`: the stored record counts and
/// bytes per plugin and in total, with the limit warnings.
pub fn apply_plugin_database_resource_usage(catalog: &mut PluginCatalog, db: &dyn RuleStore) {
    let limits = catalog.runtime.resource_limits.clone();
    let Ok((usage_by_plugin, global)) = veer_store::get_plugin_record_storage_usages(db) else { return };
    catalog.runtime.resource_usage.database_records = global.records;
    catalog.runtime.resource_usage.database_bytes = global.bytes;
    for plugin in catalog.plugins.iter_mut() {
        if plugin.builtin || plugin.id().is_empty() {
            continue;
        }
        let (records, bytes) = usage_by_plugin.get(plugin.id()).map(|usage| (usage.records, usage.bytes)).unwrap_or((0, 0));
        let resource_usage = plugin.resource_usage.get_or_insert_with(Default::default);
        resource_usage.database_records = records;
        resource_usage.database_bytes = bytes;
        resource_usage.limit_warnings = GoSlice::default();
        if bytes > limits.plugin_database_bytes {
            resource_usage.limit_warnings.push(format!("plugin database usage {bytes} exceeds limit {} bytes", limits.plugin_database_bytes));
        }
    }
    if catalog.runtime.resource_usage.database_bytes > limits.global_database_bytes {
        catalog.runtime.resource_usage.limit_warnings = vec![format!(
            "global plugin database usage {} exceeds limit {} bytes",
            catalog.runtime.resource_usage.database_bytes, limits.global_database_bytes
        )]
        .into();
    } else {
        catalog.runtime.resource_usage.limit_warnings = GoSlice::default();
    }
}

/// Go `pluginObjectResourceUsageFromSpec`.
pub fn plugin_object_resource_usage_from_spec(spec: Option<&CollectionSpec>, limits: &PluginResourceLimits) -> Result<PluginObjectResourceUsage> {
    let Some(spec) = spec else { return Ok(PluginObjectResourceUsage::default()) };
    crate::plugin_object_summary::summarize_plugin_object_spec(spec).resource_usage(limits)
}

/// Go `pluginObjectCPUs`: the CPU count per-CPU maps are estimated for (Go's
/// runtime.NumCPU is the process's CPU affinity count, here std's available
/// parallelism), at least the possible CPUs.
pub fn plugin_object_cpus() -> i64 {
    #[allow(unused_mut)]
    let mut cpus = std::thread::available_parallelism().map_or(1, |n| n.get()) as i64;
    #[cfg(target_os = "linux")]
    if let Ok(possible) = veer_ebpf::features::possible_cpu() {
        cpus = cpus.max(possible as i64);
    }
    cpus.max(1)
}

/// Go `estimatePluginMapMemory`: an upper estimate of a map's kernel memory
/// with 4 KiB of slack. RIIR-NEEDS(veer-ebpf): veer-ebpf's MapSpec has no
/// InnerMap, so the inner map of a map-of-maps is not added (Go adds its
/// estimate once per initial entry, at least once).
pub fn estimate_plugin_map_memory(spec: Option<&MapSpec>, cpus: i64, depth: i64) -> Result<u64> {
    let Some(spec) = spec else {
        return Err(anyhow!("map spec is nil"));
    };
    if depth > 1 {
        return Err(anyhow!("nested map depth exceeds one"));
    }
    if spec.max_entries == 0 {
        return Err(anyhow!("max_entries must be positive"));
    }
    if spec.pinning != PinType::NONE {
        return Err(anyhow!("map pinning is not managed by the plugin runtime"));
    }
    let entries = spec.max_entries as u64;
    let key = align_plugin_map_bytes(spec.key_size as u64);
    let value = align_plugin_map_bytes(spec.value_size as u64);
    let cpus = cpus as u64;
    let mut entry_bytes = match spec.map_type {
        MapType::RING_BUF | MapType::USER_RINGBUF => return Ok(entries),
        MapType::ARENA | MapType::STRUCT_OPS_MAP => {
            return Err(anyhow!("map type {} is not supported for external plugins", spec.map_type));
        }
        MapType::ARRAY
        | MapType::PROGRAM_ARRAY
        | MapType::PERF_EVENT_ARRAY
        | MapType::CGROUP_ARRAY
        | MapType::ARRAY_OF_MAPS
        | MapType::DEV_MAP
        | MapType::CPU_MAP
        | MapType::XSK_MAP
        | MapType::REUSEPORT_SOCK_ARRAY => value,
        MapType::HASH | MapType::LRU_HASH | MapType::LRU_CPU_HASH | MapType::LPM_TRIE | MapType::HASH_OF_MAPS | MapType::DEV_MAP_HASH | MapType::SOCK_HASH => {
            key.wrapping_add(value).wrapping_add(32)
        }
        MapType::PER_CPU_HASH => key.wrapping_add(value.wrapping_mul(cpus)).wrapping_add(32),
        MapType::PER_CPU_ARRAY => value.wrapping_mul(cpus),
        MapType::QUEUE
        | MapType::STACK
        | MapType::BLOOM_FILTER
        | MapType::STACK_TRACE
        | MapType::SOCK_MAP
        | MapType::CGROUP_STORAGE
        | MapType::PER_CPU_CGROUP_STORAGE
        | MapType::SK_STORAGE
        | MapType::INODE_STORAGE
        | MapType::TASK_STORAGE
        | MapType::CGRP_STORAGE => key.wrapping_add(value).wrapping_add(32),
        other => return Err(anyhow!("map type {other} is not supported for external plugins")),
    };
    if entry_bytes == 0 {
        entry_bytes = 8;
    }
    let Some(bytes) = safe_mul_uint64(entries, entry_bytes) else {
        return Err(anyhow!("memory estimate overflow"));
    };
    // Include map metadata and allocator slack without pretending the
    // estimate is an exact kernel accounting value.
    let overhead = 4096u64;
    if bytes > u64::MAX - overhead {
        return Err(anyhow!("memory estimate overflow"));
    }
    Ok(bytes + overhead)
}

/// Go `alignPluginMapBytes`.
pub fn align_plugin_map_bytes(value: u64) -> u64 {
    if value == 0 {
        return 0;
    }
    (value + 7) & !7
}

/// Go `safeMulUint64`.
pub fn safe_mul_uint64(a: u64, b: u64) -> Option<u64> {
    if a == 0 || b == 0 {
        return Some(0);
    }
    a.checked_mul(b)
}

/// Go `safeAddUint64`.
pub fn safe_add_uint64(target: &mut u64, value: u64) -> bool {
    match target.checked_add(value) {
        Some(sum) => {
            *target = sum;
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests;
