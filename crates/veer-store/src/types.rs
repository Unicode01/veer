//! Port of internal/store/types.go.
//!
//! Go `int` and `int64` fields are `i64`, `uint64` is `u64`. The Go structs
//! have no JSON tags; where the app stores them as JSON
//! (`plugin_resource_migrations.records_json` / `runtime_status_json`) Go
//! uses the field names as keys (`ID`, `PluginID`, `DataJSON`, ...).

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    pub id: i64,
    pub in_interface: String,
    pub in_ip: String,
    pub in_port: i64,
    pub out_interface: String,
    pub out_ip: String,
    pub out_source_ip: String,
    pub out_port: i64,
    pub protocol: String,
    pub remark: String,
    pub tag: String,
    pub enabled: bool,
    pub transparent: bool,
    pub engine_preference: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Site {
    pub id: i64,
    pub domain: String,
    pub listen_ip: String,
    pub listen_iface: String,
    pub backend_ip: String,
    pub backend_source_ip: String,
    pub backend_http: i64,
    pub backend_https: i64,
    pub quic: bool,
    pub tag: String,
    pub enabled: bool,
    pub transparent: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortRange {
    pub id: i64,
    pub in_interface: String,
    pub in_ip: String,
    pub start_port: i64,
    pub end_port: i64,
    pub out_interface: String,
    pub out_ip: String,
    pub out_source_ip: String,
    pub out_start_port: i64,
    pub protocol: String,
    pub remark: String,
    pub tag: String,
    pub enabled: bool,
    pub transparent: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressNAT {
    pub id: i64,
    pub parent_interface: String,
    pub child_interface: String,
    pub out_interface: String,
    pub out_source_ip: String,
    pub protocol: String,
    pub nat_type: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IPv6Assignment {
    pub id: i64,
    pub parent_interface: String,
    pub target_interface: String,
    pub parent_prefix: String,
    pub assigned_prefix: String,
    pub address: String,
    pub prefix_len: i64,
    pub remark: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedNetwork {
    pub id: i64,
    pub name: String,
    pub bridge_mode: String,
    pub bridge: String,
    pub bridge_mtu: i64,
    pub bridge_vlan_aware: bool,
    pub uplink_interface: String,
    pub ipv4_enabled: bool,
    pub ipv4_cidr: String,
    pub ipv4_gateway: String,
    pub ipv4_pool_start: String,
    pub ipv4_pool_end: String,
    pub ipv4_dns_servers: String,
    pub ipv6_enabled: bool,
    pub ipv6_parent_interface: String,
    pub ipv6_parent_prefix: String,
    pub ipv6_assignment_mode: String,
    pub auto_egress_nat: bool,
    pub remark: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedNetworkReservation {
    pub id: i64,
    pub managed_network_id: i64,
    pub mac_address: String,
    pub ipv4_address: String,
    pub remark: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginRecord {
    pub id: i64,
    pub plugin_id: String,
    pub resource_id: String,
    pub record_key: String,
    pub data_json: String,
    pub enabled: bool,
    pub revision: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginState {
    pub id: i64,
    pub plugin_id: String,
    pub enabled: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginLog {
    pub id: i64,
    pub plugin_id: String,
    pub level: String,
    pub message: String,
    pub fields_json: String,
    pub event: String,
    pub worker: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginRuntimeStatus {
    pub id: i64,
    pub plugin_id: String,
    pub target_type: String,
    pub target_id: String,
    pub status: String,
    pub revision: i64,
    pub applied_revision: i64,
    pub last_error: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginResourceSchemaState {
    pub id: i64,
    pub plugin_id: String,
    pub resource_id: String,
    pub schema_version: i64,
    pub schema_digest: String,
    pub status: String,
    pub transaction_id: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginResourceMigration {
    pub id: i64,
    pub transaction_id: String,
    pub plugin_id: String,
    pub resource_id: String,
    pub previous_schema_exists: bool,
    pub previous_schema_version: i64,
    pub previous_schema_digest: String,
    pub records_json: String,
    pub runtime_status_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginOwnedResource {
    pub id: i64,
    pub plugin_id: String,
    pub resource_type: String,
    pub resource_key: String,
    pub metadata_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginNetTransaction {
    pub id: i64,
    pub transaction_id: String,
    pub plugin_id: String,
    pub kind: String,
    pub state_json: String,
    pub started_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginOperation {
    pub id: i64,
    pub operation_id: String,
    pub plugin_id: String,
    pub operation_key: String,
    pub kind: String,
    pub status: String,
    pub phase: String,
    pub input_json: String,
    pub state_json: String,
    pub result_json: String,
    pub error_json: String,
    pub attempts: i64,
    pub revision: i64,
    pub next_attempt_unix_ms: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginOperationSummary {
    pub total: i64,
    pub resumable: i64,
    pub bytes: i64,
    pub by_status: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginAuditLog {
    pub id: i64,
    pub plugin_id: String,
    pub operation: String,
    pub actor: String,
    pub outcome: String,
    pub details_json: String,
    pub created_at: String,
}

/// Go `RuleFilter`. The Go sets are `map[T]struct{}`; `statuses` is not
/// used by any query (Go ignores it too).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleFilter {
    pub ids: BTreeSet<i64>,
    pub tags: BTreeSet<String>,
    pub protocols: BTreeSet<String>,
    pub statuses: BTreeSet<String>,
    pub enabled: Option<bool>,
    pub transparent: Option<bool>,
    pub in_interface: String,
    pub out_interface: String,
    pub in_ip: String,
    pub out_ip: String,
    pub out_source_ip: String,
    pub in_port: i64,
    pub out_port: i64,
    pub query: String,
}
