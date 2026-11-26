//! Items of later groups the manifest and catalog modules (3c-1) call.
//! Each is a faithful copy of its Go original, so manifest decoding and
//! its differential tests work before the owning group lands; the owner
//! replaces it with a `pub use` of its real item.

use veer_gocompat::strings::to_lower;

use crate::config::go_trim_space;

// ---- plugin_runtime.go (3c-3) ----

pub use crate::plugin_runtime::{
    DEFAULT_PLUGINS_DIR, PLUGIN_MANIFEST_FILE, PLUGIN_MANIFEST_MAX_SIZE, PLUGIN_OBJECT_MAX_SIZE, PLUGIN_CONTROL_MAX_SIZE,
    PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_BUILTIN, PLUGIN_STATUS_DISABLED, PLUGIN_STATUS_ERROR, PLUGIN_RUNTIME_MODE_BUILTIN,
    PLUGIN_RUNTIME_MODE_DATAPLANE, PLUGIN_RUNTIME_MODE_CONTROL, PLUGIN_RUNTIME_MODE_DISABLED, PLUGIN_RUNTIME_MODE_ERROR,
    PLUGIN_RUNTIME_MODE_REGISTERED, PLUGIN_RUNTIME_MODE_INVALID, PLUGIN_OBJECT_STATUS_BUILTIN, PLUGIN_OBJECT_STATUS_VERIFIED,
    PLUGIN_OBJECT_STATUS_ERROR, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_MAP_RESET, PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_API_VERSION_V1,
    PLUGIN_RUNTIME_VERSION, PLUGIN_CONTROL_API_ABI, PLUGIN_TC_PIPELINE_ABI, PLUGIN_TC_PIPELINE_PROGRAM_ARRAY_ENTRIES,
    PLUGIN_TC_PIPELINE_STAGE_HOOK_LIMIT, PLUGIN_TC_PIPELINE_DIRECTION_HOOK_LIMIT, PLUGIN_TC_PIPELINE_STAGE_HOOK_CAPACITY,
    PLUGIN_HOOK_LIMIT_SCOPE_INTERFACE, PLUGIN_XDP_PIPELINE_PROGRAM_ARRAY_ENTRIES, PLUGIN_XDP_PIPELINE_HOOK_LIMIT,
    PLUGIN_XDP_PIPELINE_HOOK_CAPACITY, PLUGIN_NETFILTER_PIPELINE_HOOK_LIMIT, PLUGIN_NETFILTER_PIPELINE_GROUP_LIMIT, PLUGIN_ENGINE_NETFILTER,
    PLUGIN_PIPELINE_DIRECTION_FORWARD, PLUGIN_PIPELINE_DIRECTION_REPLY, PLUGIN_PIPELINE_PHASE_AROUND_CORE,
    PLUGIN_PIPELINE_PHASE_AFTER_APPLY, PLUGIN_PIPELINE_STAGE_PRE_FORWARD, PLUGIN_PIPELINE_STAGE_POST_LOOKUP,
    PLUGIN_PIPELINE_STAGE_POST_APPLY, PLUGIN_PIPELINE_STAGE_PRE_REPLY, PLUGIN_PIPELINE_STAGE_POST_REPLY, PLUGIN_PIPELINE_STAGE_REPLY_APPLY,
    BUILTIN_PLUGIN_ID, BUILTIN_PLUGIN_PIPELINE_ID, PLUGIN_PIPELINE_CORE_PRIORITY, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW,
    PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_DEPRECATED, PLUGIN_RESOURCE_DEFAULT_MAX_RECORDS, PLUGIN_RESOURCE_HARD_MAX_RECORDS,
    PLUGIN_RESOURCE_DEFAULT_MAX_RECORD_BYTES, PLUGIN_RESOURCE_HARD_MAX_RECORD_BYTES, PLUGIN_ACTION_DEFAULT_MAX_PAYLOAD_BYTES,
    PLUGIN_ACTION_HARD_MAX_PAYLOAD_BYTES, PLUGIN_OBJECT_STATE_MAP_LIMIT, PLUGIN_OBJECT_MAP_SCHEMA_VERSION_MAX,
    PLUGIN_PACKET_METADATA_BINDING_LIMIT, PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT, PLUGIN_PACKET_METADATA_PAYLOAD_MAX_BYTES,
    PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V4, PLUGIN_HOOK_CONTEXT_TC_PLUGIN_CTX_V6, PLUGIN_PACKET_METADATA_ACCESS_READ,
    PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE, reserved_builtin_plugin_id, PLUGIN_ID_PATTERN, PLUGIN_TOKEN_PATTERN, PLUGIN_HASH_PATTERN,
    PLUGIN_BPF_MAP_PATTERN, plugin_id_matches, plugin_token_matches, plugin_hash_matches, plugin_bpf_map_matches,
};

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

// ---- plugin_host_protocol.go (3c-2) ----

pub use crate::plugin_host_protocol::{
    PLUGIN_HOST_MAX_CALLS_PER_EVENT, PLUGIN_HOST_MAX_CHILD_FRAME_BYTES, PLUGIN_HOST_MAX_JSON_DEPTH, PLUGIN_HOST_MAX_PARENT_FRAME_BYTES,
    PLUGIN_HOST_PROTOCOL_VERSION,
};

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

// ---- plugin_control.go (3c-3) ----

pub use crate::plugin_control::{normalize_plugin_control_namespace, plugin_control_has_permission, plugin_control_reserved_resource_id};
pub use crate::plugin_control_runtime::{PLUGIN_CONTROL_KV_RESOURCE_ID, PLUGIN_CONTROL_SECRET_RESOURCE_ID};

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

// ---- plugin_control_runtime.go (3c-2) ----

pub use crate::plugin_control_runtime::{plugin_control_reserved_map_name, PLUGIN_CONTROL_RESERVED_MAP_NAMES};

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
