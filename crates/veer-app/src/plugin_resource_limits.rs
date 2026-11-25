//! Port of internal/app/plugin_resource_limits.go.
//!
//! RIIR (3a): the defaults and the config normalization config loading
//! needs are ported so far; group 3c-8 ports the rest.

use anyhow::{anyhow, Result};

use crate::config::normalize_bounded_config_value;
use crate::model::PluginResourceLimitConfig;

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
