//! Port of internal/app/plugin_runtime.go: the plugin constants, the
//! catalog loader (the built-in `veer_core` entry, the scan of the plugins
//! directory, the stored enabled states), the runtime capabilities report
//! and the runtime states a catalog entry starts with.
//!
//! The JSON types (`PluginCatalog`, `LoadedPlugin`, the capability and
//! state types) are generated in `model.rs`.

use std::collections::BTreeSet;

use veer_gocompat::json::{GoMap, GoSlice};
use veer_gocompat::log;
use veer_gocompat::strings::to_lower;
use veer_store::RuleStore;

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::model::{
    Config, LoadedPlugin, PluginCatalog, PluginHook, PluginManifest, PluginNetfilterPipelineCapabilities, PluginObject,
    PluginPacketMetadataCapabilities, PluginRuntimeCapabilities, PluginRuntimeState, PluginTCPipelineCapabilities, PluginVirtualInterface,
    PluginXDPPipelineCapabilities,
};
use crate::plugin_compatibility::{clear_plugin_resolution_errors, current_plugin_host_environment, resolve_plugin_catalog_relationships, PLUGIN_RUNTIME_FEATURES};
use crate::plugin_control::resolve_plugin_control;
use crate::plugin_hot_reload::build_plugin_directory_fingerprint;
use crate::plugin_paths::{plugin_path_escapes_root, read_plugin_rooted_regular_file};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;

#[cfg(test)]
mod tests;

pub const DEFAULT_PLUGINS_DIR: &str = "plugins";

pub const PLUGIN_SANDBOX_LEVEL_NONE: &str = "none";
pub const PLUGIN_SANDBOX_LEVEL_MINIMAL: &str = "minimal";
pub const PLUGIN_SANDBOX_LEVEL_PARTIAL: &str = "partial";
pub const PLUGIN_SANDBOX_LEVEL_FULL: &str = "full";

pub const PLUGIN_RESOURCE_LIST_DEFAULT_LIMIT: i64 = 1000;
pub const PLUGIN_RESOURCE_LIST_HARD_LIMIT: i64 = 5000;


pub const PLUGIN_MANIFEST_FILE: &str = "plugin.json";
pub const PLUGIN_MANIFEST_MAX_SIZE: i64 = 1 << 20;
pub const PLUGIN_OBJECT_MAX_SIZE: i64 = 16 << 20;
pub const PLUGIN_CONTROL_MAX_SIZE: i64 = 1 << 20;

pub const PLUGIN_STATUS_ACTIVE: &str = "active";
pub const PLUGIN_STATUS_BUILTIN: &str = "builtin";
pub const PLUGIN_STATUS_DISABLED: &str = "disabled";
pub const PLUGIN_STATUS_ERROR: &str = "error";

pub const PLUGIN_RUNTIME_MODE_BUILTIN: &str = "builtin";
pub const PLUGIN_RUNTIME_MODE_DATAPLANE: &str = "dataplane";
pub const PLUGIN_RUNTIME_MODE_CONTROL: &str = "control";
pub const PLUGIN_RUNTIME_MODE_DISABLED: &str = "disabled";
pub const PLUGIN_RUNTIME_MODE_ERROR: &str = "error";
pub const PLUGIN_RUNTIME_MODE_REGISTERED: &str = "registered";
pub const PLUGIN_RUNTIME_MODE_INVALID: &str = "invalid";

pub const PLUGIN_OBJECT_STATUS_BUILTIN: &str = "builtin";
pub const PLUGIN_OBJECT_STATUS_VERIFIED: &str = "verified";
pub const PLUGIN_OBJECT_STATUS_ERROR: &str = "error";
pub const PLUGIN_OBJECT_MAP_PRESERVE: &str = "preserve";
pub const PLUGIN_OBJECT_MAP_RESET: &str = "reset";
pub const PLUGIN_OBJECT_MAP_MIGRATE: &str = "migrate";

pub const PLUGIN_API_VERSION_V1: &str = "v1";
pub const PLUGIN_RUNTIME_VERSION: &str = "1.0.0";
pub const PLUGIN_CONTROL_API_ABI: i64 = 1;
pub const PLUGIN_TC_PIPELINE_ABI: i64 = 2;

pub const PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES: i64 = 111;
pub const PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT: i64 = 8;
pub const PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT: i64 = 14;
pub const PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY: i64 = 32;
pub const PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE: &str = "interface";
pub const PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES: i64 = 24;
pub const PLUGIN_XDP_PIPELINE_HOOK_LIMIT: i64 = 14;
pub const PLUGIN_XDP_PIPELINE_HOOK_CAPACITY: i64 = 32;
pub const PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT: i64 = 8;
pub const PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT: i64 = 64;

pub const PLUGIN_ENGINE_NETFILTER: &str = "netfilter";

pub const PLUGIN_PIPELINE_DIRECTION_FORWARD: &str = "forward";
pub const PLUGIN_PIPELINE_DIRECTION_REPLY: &str = "reply";
pub const PLUGIN_PIPELINE_PHASE_AROUND_CORE: &str = "around_core";
pub const PLUGIN_PIPELINE_PHASE_AFTER_APPLY: &str = "after_apply";
pub const PLUGIN_PIPELINE_STAGE_PRE_FORWARD: &str = "pre_forward";
pub const PLUGIN_PIPELINE_STAGE_POST_LOOKUP: &str = "post_lookup";
pub const PLUGIN_PIPELINE_STAGE_POST_APPLY: &str = "post_apply";
pub const PLUGIN_PIPELINE_STAGE_PRE_REPLY: &str = "pre_reply";
pub const PLUGIN_PIPELINE_STAGE_POST_REPLY: &str = "post_reply";
pub const PLUGIN_PIPELINE_STAGE_REPLY_APPLY: &str = "post_reply_apply";

pub const BUILTIN_PLUGIN_ID: &str = "veer_core";
pub const BUILTIN_PLUGIN_PIPELINE_ID: &str = "veer";

pub const PLUGIN_PIPELINE_CORE_PRIORITY: i64 = 1000;

pub const PLUGIN_STABILITY_LAB: &str = "lab";
pub const PLUGIN_STABILITY_PREVIEW: &str = "preview";
pub const PLUGIN_STABILITY_STABLE: &str = "stable";
pub const PLUGIN_STABILITY_DEPRECATED: &str = "deprecated";

pub const PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS: i64 = 1000;
pub const PLUGIN_RESOURCE_HARD_MAX_RECORDS: i64 = 100000;
pub const PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES: i64 = 64 << 10;
pub const PLUGIN_RESOURCE_HARD_MAX_RECORD_BYTES: i64 = 1 << 20;
pub const PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES: i64 = 64 << 10;
pub const PLUGIN_ACTION_HARD_MAX_PAYLOAD_BYTES: i64 = 1 << 20;
pub const PLUGIN_OBJECT_STATE_MAP_LIMIT: usize = 128;
pub const PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX: i64 = 1_000_000;
pub const PLUGIN_PACKET_METADATA_BINDING_LIMIT: i64 = 16;
pub const PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT: i64 = 32;
pub const PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES: i64 = 64;

pub const PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4: &str = "tc_plugin_ctx_v4";
pub const PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6: &str = "tc_plugin_ctx_v6";
pub const PLUGIN_PACKET_METADATA_ACCESS_READ: &str = "read";
pub const PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE: &str = "read_write";

/// Go `reservedBuiltinPluginID`.
pub fn reserved_builtin_plugin_id(id: &str) -> bool {
    id == BUILTIN_PLUGIN_ID || id == BUILTIN_PLUGIN_PIPELINE_ID
}

/// The text of Go `pluginIDPattern.String()`.
pub const PLUGIN_ID_PATTERN: &str = "^[a-z0-9][a-z0-9_-]{0,63}$";
/// The text of Go `pluginTokenPattern.String()`.
pub const PLUGIN_TOKEN_PATTERN: &str = "^[a-z0-9][a-z0-9_.-]{0,63}$";
/// The text of Go `pluginHashPattern.String()`.
pub const PLUGIN_HASH_PATTERN: &str = "^[a-f0-9]{64}$";
/// The text of Go `pluginBPFMapPattern.String()`.
pub const PLUGIN_BPF_MAP_PATTERN: &str = "^[A-Za-z_][A-Za-z0-9_]{0,63}$";

fn match_class(value: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool, max_rest: usize) -> bool {
    // The patterns are ASCII classes anchored at both ends, so a byte-wise
    // check is exactly what Go's regexp matches (a non-ASCII rune never
    // matches a class, and `$` only matches at the end of the text).
    let b = value.as_bytes();
    !b.is_empty() && b.len() <= max_rest + 1 && first(b[0]) && b[1..].iter().all(|&c| rest(c))
}

/// Go `pluginIDPattern.MatchString`.
pub fn plugin_id_matches(value: &str) -> bool {
    match_class(
        value,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit(),
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-',
        63,
    )
}

/// Go `pluginTokenPattern.MatchString`.
pub fn plugin_token_matches(value: &str) -> bool {
    match_class(
        value,
        |c| c.is_ascii_lowercase() || c.is_ascii_digit(),
        |c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.' || c == b'-',
        63,
    )
}

/// Go `pluginHashPattern.MatchString`.
pub fn plugin_hash_matches(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Go `pluginBPFMapPattern.MatchString`.
pub fn plugin_bpf_map_matches(value: &str) -> bool {
    match_class(
        value,
        |c| c.is_ascii_alphabetic() || c == b'_',
        |c| c.is_ascii_alphanumeric() || c == b'_',
        63,
    )
}

// ---- the catalog ----

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Go `loadPluginCatalog`: the built-in entry, then (with external plugins
/// enabled) the scanned plugins sorted by id and source, with their
/// relationships resolved.
pub fn load_plugin_catalog(cfg: Option<&Config>) -> PluginCatalog {
    let mut plugins_dir = DEFAULT_PLUGINS_DIR.to_string();
    let mut external_enabled = false;
    if let Some(cfg) = cfg {
        plugins_dir = normalize_plugins_dir(&cfg.plugins_dir);
        external_enabled = cfg.plugins_enabled();
    }
    let mut catalog = PluginCatalog {
        external_plugins_enabled: external_enabled,
        directory: plugins_dir.clone(),
        runtime: plugin_runtime_capabilities(cfg),
        plugins: vec![builtin_veer_plugin()].into(),
        ..Default::default()
    };
    if !external_enabled {
        return catalog;
    }
    let mut seen: BTreeSet<String> = [BUILTIN_PLUGIN_ID.to_string(), BUILTIN_PLUGIN_PIPELINE_ID.to_string()].into_iter().collect();
    let limits = plugin_resource_limits_from_config(cfg);
    let mut external = scan_external_plugins(&plugins_dir, &mut seen);
    for plugin in external.iter_mut() {
        plugin.resource_limits = limits.clone();
    }
    // Go's sort.SliceStable over the external part.
    external.sort_by(|a, b| a.id().cmp(b.id()).then_with(|| a.source.cmp(&b.source)));
    catalog.plugins.extend(external);
    resolve_plugin_catalog_relationships(catalog, &current_plugin_host_environment())
}

/// Go `loadPluginCatalogWithState`.
pub fn load_plugin_catalog_with_state(cfg: Option<&Config>, db: Option<&dyn RuleStore>) -> PluginCatalog {
    apply_plugin_states_from_db(load_plugin_catalog(cfg), db)
}

/// Go `applyPluginStatesFromDB`: the enabled states and the database usage.
pub fn apply_plugin_states_from_db(catalog: PluginCatalog, db: Option<&dyn RuleStore>) -> PluginCatalog {
    let mut catalog = apply_plugin_enabled_states_from_db(catalog, db);
    if let Some(db) = db {
        pending::apply_plugin_database_resource_usage(&mut catalog, db);
    }
    catalog
}

/// Go `applyPluginEnabledStatesFromDB`: disables the plugins whose stored
/// state says so. Unlike [`apply_plugin_states_from_db`] it leaves out the
/// database usage, which only the API views show and which costs a scan of
/// every record.
pub fn apply_plugin_enabled_states_from_db(mut catalog: PluginCatalog, db: Option<&dyn RuleStore>) -> PluginCatalog {
    clear_plugin_resolution_errors(&mut catalog);
    for plugin in catalog.plugins.iter_mut() {
        plugin.enabled = true;
    }
    let Some(db) = db else {
        return resolve_plugin_catalog_relationships(catalog, &current_plugin_host_environment());
    };
    let states = match veer_store::get_plugin_states(db) {
        Ok(states) => states,
        Err(err) => {
            log_plugin_state_load_error(&err);
            return resolve_plugin_catalog_relationships(catalog, &current_plugin_host_environment());
        }
    };
    let mut enabled_by_plugin: std::collections::HashMap<String, bool> = std::collections::HashMap::with_capacity(states.len());
    for state in states {
        let plugin_id = go_trim_space(&to_lower(&state.plugin_id)).to_string();
        if plugin_id.is_empty() {
            continue;
        }
        enabled_by_plugin.insert(plugin_id, state.enabled);
    }
    for plugin in catalog.plugins.iter_mut() {
        if plugin.builtin {
            plugin.enabled = true;
            continue;
        }
        match enabled_by_plugin.get(plugin.id()) {
            Some(false) => disable_loaded_plugin(plugin),
            _ => plugin.enabled = true,
        }
    }
    resolve_plugin_catalog_relationships(catalog, &current_plugin_host_environment())
}

/// Go `logPluginStateLoadError`.
pub fn log_plugin_state_load_error(err: &anyhow::Error) {
    log::printf!("plugin state: load failed: {err:#}");
}

/// Go `disableLoadedPlugin`: the plugin disabled, its registered surface
/// (but not its services and subscriptions, as in Go) cleared.
pub fn disable_loaded_plugin(plugin: &mut LoadedPlugin) {
    if plugin.builtin {
        return;
    }
    plugin.enabled = false;
    plugin.status = PLUGIN_STATUS_DISABLED.to_string();
    plugin.runtime = disabled_plugin_runtime_state();
    plugin.error.clear();
    plugin.capabilities = GoSlice::default();
    plugin.virtual_interfaces = GoSlice::default();
    plugin.objects = GoSlice::default();
    plugin.hooks = GoSlice::default();
    plugin.resources = GoSlice::default();
    plugin.actions = GoSlice::default();
    plugin.ui = None;
    plugin.resource_usage = None;
    plugin.static_dir.clear();
    plugin.asset_base_path.clear();
    plugin.resolution_error = false;
}

/// Go `pluginRuntimeCapabilities` (`cfg` is Go's possibly nil pointer).
pub fn plugin_runtime_capabilities(cfg: Option<&Config>) -> PluginRuntimeCapabilities {
    let external_dataplane_attach = cfg.is_some_and(|cfg| cfg.plugins_enabled() && cfg.plugins_dataplane_enabled());
    let env = current_plugin_host_environment();
    let availability = crate::plugin_control_runtime::pending::current_plugin_host_feature_availability();
    PluginRuntimeCapabilities {
        builtin_pipeline_id: BUILTIN_PLUGIN_PIPELINE_ID.to_string(),
        runtime_version: env.runtime_version,
        control_apiabi: env.control_api_abi,
        tc_pipeline_abi: env.tc_pipeline_abi,
        host_os: env.os,
        host_arch: env.arch,
        kernel_release: env.kernel_release,
        features: strings(PLUGIN_RUNTIME_FEATURES),
        available_features: GoSlice::appended(availability.available),
        feature_status: GoMap::from(availability.status),
        core_priority: PLUGIN_PIPELINE_CORE_PRIORITY,
        manifest_discovery: true,
        object_validation: true,
        protected_assets: true,
        minimum_sandbox_level: cfg.map(|cfg| cfg.plugin_minimum_sandbox_level()).unwrap_or_else(|| PLUGIN_SANDBOX_LEVEL_FULL.to_string()),
        require_signed_packages: cfg.map(|cfg| cfg.plugins_require_signed_packages()).unwrap_or(true),
        remote_install_enabled: cfg.is_some_and(|cfg| cfg.plugin_remote_install_enabled()),
        exec_enabled: cfg.is_some_and(|cfg| cfg.plugin_exec_enabled()),
        stability_levels: strings(&[PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_DEPRECATED]),
        external_dataplane_attach,
        external_dataplane_engines: strings(&[KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP, PLUGIN_ENGINE_NETFILTER]),
        registration_only_engines: GoSlice::default(),
        supported_engines: strings(&[KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP, PLUGIN_ENGINE_NETFILTER, "control"]),
        supported_hook_modes: strings(&["observe", "rewrite", "redirect", "drop", "control"]),
        tc_pipeline: plugin_tc_pipeline_capabilities(),
        packet_metadata: plugin_packet_metadata_capabilities(),
        xdp_pipeline: plugin_xdp_pipeline_capabilities(),
        netfilter_pipeline: plugin_netfilter_pipeline_capabilities(),
        resource_limits: plugin_resource_limits_from_config(cfg),
        resource_usage: Default::default(),
        limitations: strings(PLUGIN_RUNTIME_LIMITATIONS),
    }
}

/// The `TCPipeline` part of [`plugin_runtime_capabilities`] (the SDK
/// contract reports it too).
pub fn plugin_tc_pipeline_capabilities() -> PluginTCPipelineCapabilities {
    PluginTCPipelineCapabilities {
        program_array_entries: PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES,
        stage_hook_limit: PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT,
        direction_hook_limit: PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT,
        stage_hook_capacity: PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY,
        hook_limit_scope: PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE.to_string(),
        directions: strings(&[PLUGIN_PIPELINE_DIRECTION_FORWARD, PLUGIN_PIPELINE_DIRECTION_REPLY]),
        phases: strings(&[PLUGIN_PIPELINE_PHASE_AROUND_CORE, PLUGIN_PIPELINE_PHASE_AFTER_APPLY]),
        hook_stages: strings(&[
            PLUGIN_PIPELINE_DIRECTION_FORWARD,
            PLUGIN_PIPELINE_DIRECTION_REPLY,
            PLUGIN_PIPELINE_STAGE_PRE_FORWARD,
            PLUGIN_PIPELINE_STAGE_POST_LOOKUP,
            PLUGIN_PIPELINE_STAGE_POST_APPLY,
            PLUGIN_PIPELINE_STAGE_PRE_REPLY,
            PLUGIN_PIPELINE_STAGE_POST_REPLY,
            PLUGIN_PIPELINE_STAGE_REPLY_APPLY,
        ]),
        attaches: strings(&["ingress", "egress", "both"]),
    }
}

/// The `PacketMetadata` part of [`plugin_runtime_capabilities`].
pub fn plugin_packet_metadata_capabilities() -> PluginPacketMetadataCapabilities {
    PluginPacketMetadataCapabilities {
        abi: 1,
        binding_limit: PLUGIN_PACKET_METADATA_BINDING_LIMIT,
        namespace_limit: PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT,
        payload_max_bytes: PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES,
        supported_access: strings(&[PLUGIN_PACKET_METADATA_ACCESS_READ, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE]),
        requires_tc: true,
        generation_isolated: true,
    }
}

/// The `XDPPipeline` part of [`plugin_runtime_capabilities`].
pub fn plugin_xdp_pipeline_capabilities() -> PluginXDPPipelineCapabilities {
    PluginXDPPipelineCapabilities {
        program_array_entries: PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES,
        hook_limit: PLUGIN_XDP_PIPELINE_HOOK_LIMIT,
        hook_capacity: PLUGIN_XDP_PIPELINE_HOOK_CAPACITY,
        hook_limit_scope: PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE.to_string(),
        hook_stages: strings(&[PLUGIN_PIPELINE_STAGE_PRE_FORWARD, PLUGIN_PIPELINE_DIRECTION_FORWARD]),
        attaches: strings(&["ingress"]),
        requires_interfaces: true,
    }
}

/// The `NetfilterPipeline` part of [`plugin_runtime_capabilities`].
pub fn plugin_netfilter_pipeline_capabilities() -> PluginNetfilterPipelineCapabilities {
    PluginNetfilterPipelineCapabilities {
        hook_limit: PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT,
        group_limit: PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT,
        families: strings(&["inet", "ipv4", "ipv6"]),
        hooks: strings(&["prerouting", "input", "forward", "output", "postrouting"]),
        phases: strings(&["early", "raw", "mangle", "dstnat", "filter", "security", "srcnat", "late"]),
        namespace_scoped: true,
        interface_match_scope: false,
    }
}

/// The `Limitations` of [`plugin_runtime_capabilities`] (shown in the WebUI).
pub const PLUGIN_RUNTIME_LIMITATIONS: &[&str] = &[
    "veer is a logical tc tail-call pipeline, not a Linux netdev; real interfaces are only attach targets or optional handoff adapters",
    "external dataplane loading is opt-in via plugins_dataplane_enabled and supports tc pipeline.attach direction=forward/reply hooks around Veer Core or after core apply",
    "tc pipeline plugin priority is compared with Veer Core priority 1000; lower priority runs before core lookup and higher priority runs after core lookup on the selected packet direction; phase=after_apply runs after core rewrite/checksum and before the final redirect",
    "tc pipeline plugins are callable stages in the shared prog-array chain and must tail-call the shared continue slot after processing unless they intentionally return a final tc action",
    "post-core tc plugins may read the family-scoped tc_plugin_ctx_v4 or tc_plugin_ctx_v6 context after Veer Core has parsed L3/L4 and matched a rule or flow",
    "control code is a native library (control.library) run by plugin worker processes, never in packet hot paths; a crashing or hanging plugin is moved to a dedicated worker",
    "control permissions gate kv/resource/secret/crypto/timer/worker/net.l2/net.tcp/net.udp/plugin.resource/ebpf map updates; registration comes from control.register in the manifest",
    "plugin.resource is a two-step grant: the permission enables the API namespace and control.resource_access must explicitly allow each target plugin/resource/method",
    "typed service discovery exposes only action/resource endpoints already authorized by the caller manifest; ambiguous providers require an explicit provider selection",
    "control timer and worker state is capped at 64 named timers and 16 named workers per plugin to avoid control-plane resource exhaustion",
    "outstanding worker requests are capped per plugin at 256 requests and 16 MiB of payload across all worker queues and executions",
    "persistent TCP/UDP sockets are host-owned and capped at 32 handles per plugin; transactional upgrades transfer compatible handles to the new instance, while cold replacement, plugin deactivation, and runtime shutdown close them",
    "plugin dataplane mode is a trust contract for installed eBPF objects; keep external dataplane loading disabled unless the object source is trusted",
    "plugin stability is declared by manifest.stability: lab is for examples/tests only, preview is suitable for controlled deployments, stable is expected to be production-ready, and deprecated should not be used for new deployments",
    "lab, preview, and stable plugins can run their control libraries and join external tc dataplane when the corresponding global plugin switches are enabled; deprecated plugins are always blocked",
    "xdp plugins run only on explicit ingress interfaces before the tc pipeline; Veer refuses to replace an existing XDP program on the same interface",
    "netfilter plugins use host-owned native hook links scoped by network namespace, protocol family, hook, and semantic phase; interface matching is implemented by the plugin program",
    "plugin UI assets require the same API bearer token; prefer single-file UI assets or authenticated fetches",
    "veer is the built-in forward pipeline and cannot be replaced by an external plugin manifest",
];

// ---- runtime states ----

/// Go `builtinPluginRuntimeState`.
pub fn builtin_plugin_runtime_state() -> PluginRuntimeState {
    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_BUILTIN.to_string(), attachable: true, attached: true, ..Default::default() }
}

/// Go `externalPluginRuntimeState`.
pub fn external_plugin_runtime_state() -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_REGISTERED.to_string(),
        reason: "external dataplane loading is disabled or no supported tc pipeline hook was registered; the plugin is limited to discovery, plugin control, object validation, and static UI assets".to_string(),
        ..Default::default()
    }
}

/// Go `disabledPluginRuntimeState`.
pub fn disabled_plugin_runtime_state() -> PluginRuntimeState {
    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DISABLED.to_string(), reason: "plugin is disabled".to_string(), ..Default::default() }
}

/// Go `invalidPluginRuntimeState`.
pub fn invalid_plugin_runtime_state() -> PluginRuntimeState {
    PluginRuntimeState {
        mode: PLUGIN_RUNTIME_MODE_INVALID.to_string(),
        reason: "plugin manifest, object, hook, or UI asset validation failed".to_string(),
        ..Default::default()
    }
}

/// Go `builtinVeerPlugin`: the catalog's first entry.
pub fn builtin_veer_plugin() -> LoadedPlugin {
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
        api_version: PLUGIN_API_VERSION_V1.to_string(),
        id: BUILTIN_PLUGIN_ID.to_string(),
        name: "Veer Core".to_string(),
        version: "builtin".to_string(),
        kind: "pipeline".to_string(),
        stability: PLUGIN_STABILITY_STABLE.to_string(),
        description: "Built-in logical pipeline for the Veer TC/XDP dataplane.".to_string(),
        ..Default::default()
    });
    plugin.builtin = true;
    plugin.capabilities = strings(&[
        "port_forward",
        "range_forward",
        "shared_site_proxy",
        "egress_nat",
        "managed_network",
        "ipv6_assignment",
        "kernel_tc",
        "kernel_xdp",
        "runtime_stats",
    ]);
    plugin.virtual_interfaces = vec![PluginVirtualInterface {
        id: BUILTIN_PLUGIN_PIPELINE_ID.to_string(),
        r#type: "pipeline".to_string(),
        description: "Logical node representing the built-in NAT/forward dataplane.".to_string(),
    }]
    .into();
    let object = |id: &str, description: &str| PluginObject {
        id: id.to_string(),
        path: format!("builtin:{id}"),
        description: description.to_string(),
        status: PLUGIN_OBJECT_STATUS_BUILTIN.to_string(),
        ..Default::default()
    };
    plugin.objects =
        vec![object("veer-tc", "Built-in TC object compiled into Veer."), object("veer-xdp", "Built-in XDP object compiled into Veer.")].into();
    let hook = |id: &str, engine: &str, stage: &str, priority: i64, program: &str| PluginHook {
        id: id.to_string(),
        engine: engine.to_string(),
        attach: "ingress".to_string(),
        stage: stage.to_string(),
        priority,
        program: program.to_string(),
        mode: "rewrite".to_string(),
        ..Default::default()
    };
    plugin.hooks = vec![
        hook("tc-ingress", KERNEL_ENGINE_TC, "forward", PLUGIN_PIPELINE_CORE_PRIORITY, "builtin:veer-tc"),
        hook("tc-reply", KERNEL_ENGINE_TC, "reply", PLUGIN_PIPELINE_CORE_PRIORITY, "builtin:veer-tc"),
        hook("xdp-ingress", KERNEL_ENGINE_XDP, "forward", 0, "builtin:veer-xdp"),
    ]
    .into();
    plugin.enabled = true;
    plugin.status = PLUGIN_STATUS_BUILTIN.to_string();
    plugin.runtime = builtin_plugin_runtime_state();
    plugin
}

// ---- the directory scan ----

/// Go `filepath.Join(a, b)` with the platform's separators.
fn join_path(a: &str, b: &str) -> String {
    crate::plugin_control_runtime::pending::filepath_join(a, b)
}

/// Go `scanExternalPlugins`: one entry per direct child directory holding a
/// `plugin.json` (an entry with an error for one that does not load), in
/// directory order; a second plugin with an id already `seen` is an error.
pub fn scan_external_plugins(plugins_dir: &str, seen: &mut BTreeSet<String>) -> Vec<LoadedPlugin> {
    let mut entries: Vec<(String, bool)> = match std::fs::read_dir(plugins_dir) {
        Ok(entries) => {
            let mut out = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else { continue };
                // Go's DirEntry.IsDir: the entry itself, a symlink is not a
                // directory.
                let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
                out.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
            }
            out
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(err) => {
            return vec![plugin_load_error(
                "plugins",
                "",
                &format!("read plugin directory: {}", veer_gocompat::os::path_error("open", plugins_dir, &err)),
            )]
        }
    };
    // Go's os.ReadDir sorts by file name.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut out = Vec::new();
    let mut error_index = 0;
    for (source, is_dir) in entries {
        if !is_dir {
            continue;
        }
        let root_dir = join_path(plugins_dir, &source);
        let manifest_path = join_path(&root_dir, PLUGIN_MANIFEST_FILE);
        if let Err(err) = std::fs::symlink_metadata(&manifest_path) {
            if err.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            error_index += 1;
            out.push(plugin_load_error(
                &format!("invalid-{error_index}"),
                &source,
                &format!("stat manifest: {}", veer_gocompat::os::path_error("lstat", &manifest_path, &err)),
            ));
            continue;
        }
        let mut plugin = match load_plugin_from_dir(&root_dir, &source) {
            Ok(plugin) => plugin,
            Err(err) => {
                error_index += 1;
                out.push(plugin_load_error(&format!("invalid-{error_index}"), &source, &format!("{err:#}")));
                continue;
            }
        };
        if seen.contains(plugin.id()) {
            plugin.status = PLUGIN_STATUS_ERROR.to_string();
            plugin.runtime = invalid_plugin_runtime_state();
            plugin.error = format!("duplicate plugin id {}", veer_gocompat::fmt::quote(plugin.id()));
            plugin.static_dir.clear();
            plugin.asset_base_path.clear();
            out.push(plugin);
            continue;
        }
        seen.insert(plugin.id().to_string());
        out.push(plugin);
    }
    out
}

/// Go `loadPluginFromDir`: the manifest of one plugin directory, read
/// beneath its resolved root and normalised, with its control resolved.
pub fn load_plugin_from_dir(root_dir: &str, source: &str) -> anyhow::Result<LoadedPlugin> {
    use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks};
    let clean_root = filepath_abs(root_dir).map_err(|err| anyhow::anyhow!("resolve plugin root: {err:#}"))?;
    let real_root = filepath_eval_symlinks(&clean_root).map_err(|err| anyhow::anyhow!("resolve plugin root: {err:#}"))?;
    let (source_fingerprint, _) = build_plugin_directory_fingerprint(&real_root);
    let data = match read_plugin_rooted_regular_file(&real_root, PLUGIN_MANIFEST_FILE, PLUGIN_MANIFEST_MAX_SIZE) {
        Ok((data, _)) => data,
        Err(err) if plugin_path_escapes_root(&err) => return Err(anyhow::anyhow!("{PLUGIN_MANIFEST_FILE} escapes plugin root")),
        Err(err) => return Err(anyhow::anyhow!("read manifest: {err:#}")),
    };
    let mut manifest = crate::plugin_manifest::unmarshal_plugin_manifest(&data).map_err(|err| anyhow::anyhow!("decode manifest: {err:#}"))?;
    crate::plugin_manifest::normalize_plugin_manifest(&mut manifest)?;

    let mut plugin = LoadedPlugin::from_manifest(manifest);
    plugin.enabled = true;
    plugin.status = PLUGIN_STATUS_ACTIVE.to_string();
    plugin.runtime = external_plugin_runtime_state();
    plugin.source = source.to_string();
    plugin.root_dir = real_root;
    plugin.source_fingerprint = source_fingerprint;
    if plugin.status == PLUGIN_STATUS_ACTIVE {
        if let Err(err) = resolve_plugin_control(&mut plugin) {
            plugin.status = PLUGIN_STATUS_ERROR.to_string();
            plugin.error = format!("{err:#}");
            plugin.control_main_path.clear();
        }
    }
    if plugin.status != PLUGIN_STATUS_ACTIVE {
        plugin.runtime = invalid_plugin_runtime_state();
        plugin.static_dir.clear();
        plugin.asset_base_path.clear();
    }
    Ok(plugin)
}

/// Go `pluginLoadError`: the catalog entry of a directory that did not
/// load.
pub fn plugin_load_error(id: &str, source: &str, message: &str) -> LoadedPlugin {
    let mut id = go_trim_space(&to_lower(id)).to_string();
    if !plugin_id_matches(&id) {
        id = "invalid".to_string();
    }
    let name = if source.is_empty() { id.clone() } else { source.to_string() };
    let mut plugin = LoadedPlugin::from_manifest(PluginManifest {
        api_version: PLUGIN_API_VERSION_V1.to_string(),
        id,
        name,
        kind: "pipeline".to_string(),
        stability: PLUGIN_STABILITY_LAB.to_string(),
        ..Default::default()
    });
    plugin.status = PLUGIN_STATUS_ERROR.to_string();
    plugin.enabled = true;
    plugin.runtime = invalid_plugin_runtime_state();
    plugin.error = go_trim_space(message).to_string();
    plugin.source = source.to_string();
    plugin
}

/// Items of other groups' Go files the catalog loader calls.
pub mod pending {
    use super::*;

    /// Go `applyPluginDatabaseResourceUsage` (plugin_resource_limits.go,
    /// RIIR-NEEDS(3c-8), faithful): the stored record counts and bytes per
    /// plugin and in total, with the limit warnings.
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
}
