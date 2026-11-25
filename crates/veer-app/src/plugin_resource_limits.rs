//! Port of internal/app/plugin_resource_limits.go.
//!
//! RIIR (3a): the defaults, the config normalization config loading needs
//! and `pluginResourceLimitsFromConfig` (plugin_storage_limits.rs needs it)
//! are ported so far; group 3c-8 ports the rest.

use anyhow::{anyhow, Result};

use crate::config::normalize_bounded_config_value;
use crate::model::{Config, PluginResourceLimitConfig, PluginResourceLimits};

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
pub const PLUGIN_DEFAULT_CONTROL_MEMORY_MB: i64 = 512;
pub const PLUGIN_DEFAULT_GLOBAL_CONTROL_MEMORY_MB: i64 = 2048;
pub const PLUGIN_DEFAULT_CONTROL_PROCESS_MEMORY_MB: i64 = 224;
pub const PLUGIN_DEFAULT_CONTROL_PIDS: i64 = 64;
pub const PLUGIN_DEFAULT_GLOBAL_CONTROL_PIDS: i64 = 512;
pub const PLUGIN_DEFAULT_CONTROL_CPU_PERCENT: i64 = 200;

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
        control_memory_bytes: values.control_memory_mb << 20,
        global_control_memory_bytes: values.global_control_memory_mb << 20,
        control_process_memory_bytes: (values.control_process_memory_mb as u64) << 20,
        control_pids: values.control_pids,
        global_control_pids: values.global_control_pids,
        control_cpu_percent: values.control_cpu_percent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_from_config_fall_back_to_the_defaults() {
        let defaults = plugin_resource_limits_from_config(None);
        assert_eq!(defaults.plugin_database_bytes, PLUGIN_DEFAULT_MAX_PLUGIN_DATABASE_MB << 20);
        assert_eq!(defaults.map_memory_bytes, (PLUGIN_DEFAULT_MAX_MAP_MEMORY_MB as u64) << 20);
        assert_eq!(defaults.control_pids, PLUGIN_DEFAULT_CONTROL_PIDS);

        let mut cfg = Config::default();
        cfg.plugins_resource_limits.plugin_database_mb = 8;
        assert_eq!(plugin_resource_limits_from_config(Some(&cfg)).plugin_database_bytes, 8 << 20);
        // Invalid limits (plugin above global) fall back to every default.
        cfg.plugins_resource_limits.global_database_mb = 4;
        assert_eq!(plugin_resource_limits_from_config(Some(&cfg)).plugin_database_bytes, PLUGIN_DEFAULT_MAX_PLUGIN_DATABASE_MB << 20);
    }
}
