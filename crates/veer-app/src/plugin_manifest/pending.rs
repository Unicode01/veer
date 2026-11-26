//! Items of later groups the manifest and catalog modules (3c-1) call.
//! Each is a faithful copy of its Go original, so manifest decoding and
//! its differential tests work before the owning group lands; the owner
//! replaces it with a `pub use` of its real item.

use veer_gocompat::strings::to_lower;

use crate::config::go_trim_space;

// ---- plugin_runtime.go (RIIR-NEEDS(3c-3), faithful) ----

pub const DEFAULT_PLUGINS_DIR: &str = crate::plugin_runtime::DEFAULT_PLUGINS_DIR;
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

// ---- plugin_control_events.go (RIIR-NEEDS(3c-5), faithful) ----

pub const PLUGIN_EVENT_DEFAULT_QUEUE_SIZE: i64 = 64;
pub const PLUGIN_EVENT_MAX_QUEUE_SIZE: i64 = 256;
pub const PLUGIN_EVENT_MAX_SUBSCRIPTIONS: i64 = 64;
pub const PLUGIN_EVENT_MAX_ACCESS_ENTRIES: usize = 64;
pub const PLUGIN_EVENT_MAX_ACCESS_TOPICS: usize = 256;
pub const PLUGIN_EVENT_MAX_PAYLOAD_BYTES: i64 = 64 << 10;
pub const PLUGIN_EVENT_DURABLE_MAX_ATTEMPTS: i64 = 16;
pub const PLUGIN_EVENT_DURABLE_PER_PLUGIN_MAX: i64 = 2048;
pub const PLUGIN_EVENT_DURABLE_GLOBAL_MAX: i64 = 16_384;
pub const PLUGIN_EVENT_TOPIC_NET_LINK: &str = "net.link";
pub const PLUGIN_EVENT_TOPIC_NET_ADDR: &str = "net.addr";
pub const PLUGIN_EVENT_TOPIC_NET_NEIGH: &str = "net.neigh";
pub const PLUGIN_EVENT_TOPIC_NET_ROUTE: &str = "net.route";
pub const PLUGIN_EVENT_TOPIC_NET_RULE: &str = "net.rule";
pub const PLUGIN_EVENT_TOPIC_NET_OFFLOAD: &str = "net.offload";
pub const PLUGIN_EVENT_TOPIC_PROCESS_STATE: &str = "process.state";
pub const PLUGIN_EVENT_TOPIC_RESOURCE_CHANGED: &str = "resource.changed";
pub const PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE: &str = "plugin.lifecycle";

/// Go `normalizePluginEventTopic`.
pub fn normalize_plugin_event_topic(value: &str) -> String {
    to_lower(go_trim_space(value)).trim_matches('.').to_string()
}

/// Go `pluginCustomEventSource`.
pub fn plugin_custom_event_source(topic: &str) -> Option<String> {
    if topic == PLUGIN_EVENT_TOPIC_PLUGIN_LIFECYCLE || !valid_plugin_event_topic(topic) {
        return None;
    }
    let parts: Vec<&str> = topic.split('.').collect();
    if parts.len() < 2 || parts[0] != "plugin" || !plugin_id_matches(parts[1]) || reserved_builtin_plugin_id(parts[1]) {
        return None;
    }
    Some(parts[1].to_string())
}

/// Go `validPluginEventTopic`.
pub fn valid_plugin_event_topic(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || value.contains("..") {
        return false;
    }
    for part in value.split('.') {
        if part.is_empty() || part.len() > 64 {
            return false;
        }
        for (i, r) in part.char_indices() {
            if r.is_ascii_lowercase() || r.is_ascii_digit() {
                continue;
            }
            if i > 0 && (r == '_' || r == '-') {
                continue;
            }
            return false;
        }
    }
    true
}

// ---- plugin_control_ring.go (RIIR-NEEDS(3c-5), faithful) ----

pub const PLUGIN_RING_MAX_SUBSCRIPTIONS: i64 = 16;
pub const PLUGIN_RING_DEFAULT_QUEUE_SIZE: i64 = 16;
pub const PLUGIN_RING_MAX_QUEUE_SIZE: i64 = 64;
pub const PLUGIN_RING_DEFAULT_BATCH_RECORDS: i64 = 64;
pub const PLUGIN_RING_MAX_BATCH_RECORDS: i64 = 128;
pub const PLUGIN_RING_DEFAULT_BATCH_BYTES: i64 = 64 << 10;
pub const PLUGIN_RING_MAX_BATCH_BYTES: i64 = 256 << 10;
pub const PLUGIN_RING_DEFAULT_POLL_TIMEOUT_MS: i64 = 500;
pub const PLUGIN_RING_MAX_POLL_TIMEOUT_MS: i64 = 1000;
pub const PLUGIN_RING_PLUGIN_PENDING_BYTE_LIMIT: i64 = 16 << 20;

// ---- plugin_control_operations.go (RIIR-NEEDS(3c-5), faithful) ----

pub const PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN: i64 = 1024;
pub const PLUGIN_OPERATION_MAX_FIELD_BYTES: i64 = 256 << 10;
pub const PLUGIN_OPERATION_MAX_PLUGIN_BYTES: i64 = 64 << 20;
pub const PLUGIN_OPERATION_DEFAULT_LIST_LIMIT: i64 = 100;
pub const PLUGIN_OPERATION_MAX_LIST_LIMIT: i64 = 500;
pub const PLUGIN_OPERATION_MAX_RETRY_DELAY_MS: i64 = 7 * 24 * 60 * 60 * 1000;

// ---- plugin_host_protocol.go (RIIR-NEEDS(3c-4), faithful) ----

pub const PLUGIN_HOST_PROTOCOL_VERSION: i64 = 1;
pub const PLUGIN_HOST_MAX_PARENT_FRAME_BYTES: i64 = 72 << 20;
pub const PLUGIN_HOST_MAX_CHILD_FRAME_BYTES: i64 = 20 << 20;
pub const PLUGIN_HOST_MAX_CALLS_PER_EVENT: i64 = 4096;
pub const PLUGIN_HOST_MAX_JSON_DEPTH: i64 = crate::plugin_json::PLUGIN_JSON_MAX_DEPTH;

// ---- plugin_package_types.go (RIIR-NEEDS(3c-12), faithful) ----

pub const PLUGIN_PACKAGE_MAX_ENTRY_BYTES: i64 = 16 << 20;

// ---- plugin_control_client.go (RIIR-NEEDS(3c-4), faithful) ----

/// Go `normalizePluginControlDNSName`.
pub fn normalize_plugin_control_dns_name(value: &str, address: bool) -> anyhow::Result<String> {
    let value = go_trim_space(value);
    if address {
        if veer_sys::goip::parse_ip(value).is_none() {
            return Err(anyhow::anyhow!("DNS PTR name must be an IP address"));
        }
        return Ok(value.to_string());
    }
    let lower = to_lower(value);
    let value = lower.strip_suffix('.').unwrap_or(&lower);
    if value.is_empty() || value.len() > 253 || value.contains("..") {
        return Err(anyhow::anyhow!("DNS name is invalid"));
    }
    for label in value.split('.') {
        if !valid_plugin_control_dns_label(label) {
            return Err(anyhow::anyhow!("DNS name is invalid"));
        }
    }
    Ok(value.to_string())
}

fn valid_plugin_control_dns_label(value: &str) -> bool {
    let b = value.as_bytes();
    if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
        return false;
    }
    value.chars().all(|r| r.is_ascii_lowercase() || r.is_ascii_digit() || r == '-' || r == '_')
}

// ---- plugin_control.go (RIIR-NEEDS(3c-3), faithful) ----

/// Go `normalizePluginControlNamespace`.
pub fn normalize_plugin_control_namespace(namespace: &str) -> String {
    let namespace = go_trim_space(&to_lower(namespace)).to_string();
    if namespace.is_empty() {
        return "host".to_string();
    }
    namespace
}

pub const PLUGIN_CONTROL_KV_RESOURCE_ID: &str = "__kv";
pub const PLUGIN_CONTROL_SECRET_RESOURCE_ID: &str = "__secret";

/// Go `pluginControlReservedResourceID`.
pub fn plugin_control_reserved_resource_id(resource_id: &str) -> bool {
    resource_id == PLUGIN_CONTROL_KV_RESOURCE_ID || resource_id == PLUGIN_CONTROL_SECRET_RESOURCE_ID
}

/// Go `pluginControlHasPermission`.
pub fn plugin_control_has_permission(plugin: &crate::model::LoadedPlugin, permission: &str) -> bool {
    plugin.plugin_manifest__control.as_ref().is_some_and(|control| control.permissions.iter().any(|value| value == permission))
}

// ---- plugin_control_netns.go (RIIR-NEEDS(3c-7), faithful) ----

/// Go `validatePluginControlNamespaceName`.
pub fn validate_plugin_control_namespace_name(value: &str, allow_host: bool) -> anyhow::Result<String> {
    let value = normalize_plugin_control_namespace(value);
    if value == "host" {
        if allow_host {
            return Ok(value);
        }
        return Err(anyhow::anyhow!("host is reserved for the initial network namespace"));
    }
    const INVALID: &str = "namespace must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens";
    if value.is_empty() || value.len() > 63 || value == "." || value == ".." || value.contains(['/', '\\', ' ', '\t', '\r', '\n', '*']) {
        return Err(anyhow::anyhow!(INVALID));
    }
    if !value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-') {
        return Err(anyhow::anyhow!(INVALID));
    }
    Ok(value)
}

// ---- plugin_control_runtime.go (RIIR-NEEDS(3c-2), faithful) ----

/// Go `pluginControlReservedMapNames` (name -> what Veer uses it for).
pub const PLUGIN_CONTROL_RESERVED_MAP_NAMES: &[(&str, &str)] = &[
    ("tc_prog_chain_v4", "shared Veer TC tail-call chain"),
    ("tc_plugin_hooks_v4", "host-managed Veer TC plugin hook slots"),
    ("tc_plugin_config_v4", "shared Veer TC pipeline configuration"),
    ("tc_plugin_interfaces_v4", "shared Veer TC interface masks"),
    ("tc_dispatch_scratch_v4", "shared Veer TC dispatch scratch"),
    ("tc_dispatch_scratch_v6", "shared Veer TC IPv6 dispatch scratch"),
    ("tc_plugin_ctx_v4", "shared Veer TC packet context"),
    ("tc_plugin_ctx_v6", "shared Veer TC IPv6 packet context"),
    ("tc_plugin_metrics", "shared Veer TC plugin metrics"),
    ("tc_packet_meta_bindings_v1", "host-managed Veer packet metadata bindings"),
    ("tc_packet_meta_generation_v4", "shared Veer IPv4 packet metadata generation"),
    ("tc_packet_meta_generation_v6", "shared Veer IPv6 packet metadata generation"),
    ("tc_packet_meta_v4", "shared Veer IPv4 packet metadata"),
    ("tc_packet_meta_v6", "shared Veer IPv6 packet metadata"),
    ("xdp_prog_chain", "shared XDP tail-call chain"),
    ("xdp_plugin_hooks", "host-managed XDP plugin hook slots"),
];

/// Whether `name` is in Go `pluginControlReservedMapNames`.
pub fn plugin_control_reserved_map_name(name: &str) -> bool {
    PLUGIN_CONTROL_RESERVED_MAP_NAMES.iter().any(|(reserved, _)| *reserved == name)
}

// ---- plugin_control_net.go (RIIR-NEEDS(3c-6), faithful) ----

pub const LINUX_INTERFACE_NAME_MAX_BYTES: usize = 15;

// ---- plugin_resource_schema.go (RIIR-NEEDS(3c-8), faithful) ----

/// Go `normalizePluginResourceSchema`.
pub fn normalize_plugin_resource_schema(resource: &mut crate::model::PluginResource) -> anyhow::Result<()> {
    crate::plugin_schema::normalize_plugin_schema(&mut resource.schema_version, &mut resource.schema, &mut resource.schema_digest)
}

// ---- api_plugin_data.go (RIIR-NEEDS(3d-3), faithful) ----

/// Go `pluginActionMaxPayloadBytes`.
pub fn plugin_action_max_payload_bytes(action: &crate::model::PluginAction) -> i64 {
    if action.max_payload_bytes <= 0 {
        return PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES;
    }
    action.max_payload_bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_like_go() {
        assert!(plugin_id_matches("a"));
        assert!(plugin_id_matches(&format!("a{}", "b".repeat(63))));
        assert!(!plugin_id_matches(&format!("a{}", "b".repeat(64))));
        assert!(!plugin_id_matches("_a"));
        assert!(!plugin_id_matches("a.b"));
        assert!(!plugin_id_matches("a\n"));
        assert!(!plugin_id_matches("aé"));
        assert!(plugin_token_matches("a.b-c_d"));
        assert!(plugin_hash_matches(&"0f".repeat(32)));
        assert!(!plugin_hash_matches(&"0F".repeat(32)));
        assert!(plugin_bpf_map_matches("_Map1"));
        assert!(!plugin_bpf_map_matches("1map"));
    }
}
