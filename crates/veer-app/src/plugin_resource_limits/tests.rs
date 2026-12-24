//! Port of plugin_resource_limits_test.go.
//!
//! veer-ebpf's CollectionSpec cannot be built field by field outside the
//! crate (Go's tests build `ebpf.CollectionSpec{Maps: ...}` literals), so the
//! two object cases run `summarize_plugin_object_spec`'s per-map step
//! (`estimate_plugin_map_memory`) into a summary and check its
//! `resource_usage`, which is what `plugin_object_resource_usage_from_spec`
//! does with a parsed object.

use veer_ebpf::spec::MapSection;
use veer_ebpf::{MapSpec, MapType, PinType};

use super::*;
use crate::model::PluginObjectResourceUsage;
use crate::plugin_control_runtime::test_support::{load_plugin_catalog_with_control_registration_for_test, plugin_by_id_for_test, plugins_enabled_test_config, write_test_plugin, TempDir};
use crate::plugin_object_summary::{PluginObjectMapSummary, PluginObjectSpecSummary};

fn map_spec(map_type: MapType, key_size: u32, value_size: u32, max_entries: u32, pinning: PinType) -> MapSpec {
    MapSpec { name: String::new(), map_type, key_size, value_size, max_entries, flags: 0, pinning, contents: None, section: MapSection::Maps }
}

/// The summary `summarize_plugin_object_spec` makes of an object with these
/// maps (sorted by name, as the spec keeps them).
fn summary_of(maps: &[(&str, MapSpec)]) -> PluginObjectSpecSummary {
    let cpus = plugin_object_cpus();
    PluginObjectSpecSummary {
        map_count: maps.len() as i64,
        maps: maps
            .iter()
            .map(|(name, spec)| {
                let (bytes, err) = match estimate_plugin_map_memory(Some(spec), cpus, 0) {
                    Ok(bytes) => (bytes, None),
                    Err(err) => (0, Some(format!("{err:#}"))),
                };
                PluginObjectMapSummary { name: name.to_string(), present: true, map_type: spec.map_type, bytes, err }
            })
            .collect(),
        ..Default::default()
    }
}

/// Go TestPluginMapResourceEstimateAccountsForPerCPUValues.
#[test]
fn map_resource_estimate_accounts_for_per_cpu_values() {
    let spec = map_spec(MapType::PER_CPU_ARRAY, 4, 64, 1024, PinType::NONE);
    let got = estimate_plugin_map_memory(Some(&spec), 8, 0).unwrap();
    let want_minimum = 1024u64 * 64 * 8;
    assert!(got >= want_minimum, "estimated bytes = {got}, want at least {want_minimum}");
}

/// Go TestPluginObjectResourceUsageRejectsOversizedMap.
#[test]
fn object_resource_usage_rejects_oversized_map() {
    let mut limits = plugin_resource_limits_from_config(None);
    limits.map_memory_bytes = 1 << 20;
    let err = summary_of(&[("sessions", map_spec(MapType::HASH, 16, 64, 65536, PinType::NONE))]).resource_usage(&limits).unwrap_err();
    assert!(format!("{err:#}").contains("per-map limit"), "oversized map error = {err:#}");
}

/// Go TestPluginObjectResourceUsageRejectsUnmanagedPinning.
#[test]
fn object_resource_usage_rejects_unmanaged_pinning() {
    let err = summary_of(&[("pinned", map_spec(MapType::HASH, 4, 8, 1, PinType::BY_NAME))]).resource_usage(&plugin_resource_limits_from_config(None)).unwrap_err();
    assert!(format!("{err:#}").contains("pinning"), "pinned map error = {err:#}");
}

/// Go TestPluginSurfaceDefinitionBudgetRejectsExcessResources.
#[test]
fn surface_definition_budget_rejects_excess_resources() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "resource_budget",
        r#"{
  "api_version":"v1",
  "id":"resource_budget",
  "name":"Resource Budget",
  "version":"1.0.0",
  "kind":"control",
  "resources":[
    {"id":"first","methods":["list"]},
    {"id":"second","methods":["list"]}
  ]
}"#,
    );
    let cfg = std::sync::Arc::new(plugins_enabled_test_config(Config {
        plugins_dir: dir.0.to_string_lossy().into_owned(),
        plugins_resource_limits: PluginResourceLimitConfig { resources_per_plugin: 1, ..Default::default() },
        ..Default::default()
    }));
    let plugin = plugin_by_id_for_test(&load_plugin_catalog_with_control_registration_for_test(&cfg), "resource_budget");
    assert!(
        plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("resources = 2 exceeds limit 1"),
        "plugin status={:?} error={:?}",
        plugin.status,
        plugin.error
    );
}

/// Go TestPluginCatalogGlobalMapBudgetRejectsOverflowingPlugin.
#[test]
fn catalog_global_map_budget_rejects_overflowing_plugin() {
    let mut catalog = PluginCatalog::default();
    catalog.runtime.resource_limits.global_map_memory_bytes = 100;
    for (id, bytes) in [("first", 60u64), ("second", 50)] {
        let mut plugin = LoadedPlugin { status: PLUGIN_STATUS_ACTIVE.to_string(), ..Default::default() };
        plugin.plugin_manifest_id = id.to_string();
        plugin.resource_usage = Some(Box::new(PluginResourceUsage { estimated_map_memory_bytes: bytes, ..Default::default() }));
        catalog.plugins.push(plugin);
    }
    enforce_plugin_catalog_global_resource_limits(&mut catalog);
    assert_eq!(catalog.plugins[0].status, PLUGIN_STATUS_ACTIVE, "first plugin status");
    assert!(
        catalog.plugins[1].status == PLUGIN_STATUS_ERROR && catalog.plugins[1].error.contains("global plugin eBPF map budget exceeded"),
        "second plugin status={:?} error={:?}",
        catalog.plugins[1].status,
        catalog.plugins[1].error
    );
    assert_eq!(catalog.runtime.resource_usage.estimated_map_memory_bytes, 60, "global admitted map memory");
}

/// Go TestNormalizePluginResourceLimitConfigRejectsInconsistentMemoryLimits.
#[test]
fn normalize_limit_config_rejects_inconsistent_memory_limits() {
    let err = normalize_plugin_resource_limit_config(PluginResourceLimitConfig { map_memory_mb: 128, plugin_map_memory_mb: 64, ..Default::default() }).unwrap_err();
    assert!(format!("{err:#}").contains("map_memory_mb"), "inconsistent memory limit error = {err:#}");
}

/// Go TestPluginHostResourceLimitsUseNormalizedConfig.
#[test]
fn host_resource_limits_use_normalized_config() {
    let cfg = Config {
        plugins_resource_limits: PluginResourceLimitConfig {
            control_memory_mb: 384,
            global_control_memory_mb: 1536,
            control_process_memory_mb: 192,
            control_pids: 32,
            global_control_pids: 256,
            control_cpu_percent: 150,
            ..Default::default()
        },
        ..Default::default()
    };
    let limits = plugin_host_resource_limits_from_config(Some(&cfg));
    assert!(
        limits.memory_bytes == 384 << 20 && limits.global_memory_bytes == 1536 << 20 && limits.process_rss_bytes == 192 << 20,
        "memory limits = {limits:?}"
    );
    assert!(limits.pids == 32 && limits.global_pids == 256 && limits.cpu_percent == 150, "process limits = {limits:?}");
}

/// Go TestNormalizePluginResourceLimitConfigRejectsProcessLimitAboveCgroup.
#[test]
fn normalize_limit_config_rejects_process_limit_above_cgroup() {
    let err = normalize_plugin_resource_limit_config(PluginResourceLimitConfig {
        control_memory_mb: 128,
        global_control_memory_mb: 512,
        control_process_memory_mb: 256,
        ..Default::default()
    })
    .unwrap_err();
    assert!(format!("{err:#}").contains("control_process_memory_mb"), "inconsistent control memory error = {err:#}");
}

/// The defaults when the config is absent or its limits do not validate
/// (3a's case, kept).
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

/// The aggregate object budget adds the objects up and records the usage.
#[test]
fn aggregate_object_limits_sum_objects() {
    let mut plugin = LoadedPlugin { resource_limits: plugin_resource_limits_from_config(None), ..Default::default() };
    for (programs, maps, instructions, bytes) in [(2, 3, 100u64, 4096u64), (1, 1, 50, 8192)] {
        plugin.objects.push(crate::model::PluginObject {
            resource_usage: Some(Box::new(PluginObjectResourceUsage { programs, maps, instructions, estimated_map_memory_bytes: bytes })),
            ..Default::default()
        });
    }
    validate_plugin_aggregate_object_limits(&mut plugin).unwrap();
    let usage = plugin.resource_usage.as_deref().unwrap();
    assert_eq!((usage.objects, usage.programs, usage.maps, usage.instructions, usage.estimated_map_memory_bytes), (2, 3, 4, 150, 12288));
    plugin.resource_limits.maps_per_plugin = 3;
    let err = validate_plugin_aggregate_object_limits(&mut plugin).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin resource budget: maps = 4 exceeds limit 3");
}
