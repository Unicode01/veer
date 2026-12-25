//! Port of internal/store/db.go: the schema, `InitDB` and its schema
//! reconciliation, unique-constraint error parsing and the shared query
//! helpers.

use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "store-sqlite")]
use anyhow::Context;
use anyhow::Result;
use crate::sql::{ToSql, Value};

use crate::goshim;
use crate::sql::{
    is_no_rows, query_row, sqlite_error_code, Db, RuleStore, SQLITE_CONSTRAINT_UNIQUE,
};

pub(crate) const DB_BUSY_TIMEOUT_MILLIS: i64 = 5000;
#[cfg(feature = "store-sqlite")]
pub(crate) const DB_TX_LOCK_MODE: &str = "immediate";
pub(crate) const DB_BY_ID_QUERY_CHUNK_SIZE: usize = 500;

/// Go `IndexDefinition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexDefinition {
    pub name: &'static str,
    pub table: &'static str,
    pub columns: &'static str,
}

/// Go `ConstraintIndexDefinition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstraintIndexDefinition {
    pub name: &'static str,
    pub create_sql: &'static str,
    pub duplicate_probe: &'static str,
}

/// A table's expected columns: `(column, type_and_default)`.
pub type TableColumns = &'static [(&'static str, &'static str)];

/// Go `Schema` (a map: Go walks it in random order; this order is one of
/// those).
pub static SCHEMA: &[(&str, TableColumns)] = &[
    (
        "rules",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("in_interface", "TEXT NOT NULL DEFAULT ''"),
            ("in_ip", "TEXT NOT NULL DEFAULT ''"),
            ("in_port", "INTEGER NOT NULL DEFAULT 0"),
            ("out_interface", "TEXT NOT NULL DEFAULT ''"),
            ("out_ip", "TEXT NOT NULL DEFAULT ''"),
            ("out_source_ip", "TEXT NOT NULL DEFAULT ''"),
            ("out_port", "INTEGER NOT NULL DEFAULT 0"),
            ("protocol", "TEXT NOT NULL DEFAULT 'tcp'"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("tag", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("transparent", "INTEGER NOT NULL DEFAULT 0"),
            ("engine_preference", "TEXT NOT NULL DEFAULT 'auto'"),
        ],
    ),
    (
        "sites",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("domain", "TEXT NOT NULL DEFAULT ''"),
            ("listen_ip", "TEXT NOT NULL DEFAULT '0.0.0.0'"),
            ("listen_iface", "TEXT NOT NULL DEFAULT ''"),
            ("backend_ip", "TEXT NOT NULL DEFAULT ''"),
            ("backend_source_ip", "TEXT NOT NULL DEFAULT ''"),
            ("backend_http", "INTEGER NOT NULL DEFAULT 0"),
            ("backend_https", "INTEGER NOT NULL DEFAULT 0"),
            ("quic", "INTEGER NOT NULL DEFAULT 0"),
            ("tag", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("transparent", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    (
        "ranges",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("in_interface", "TEXT NOT NULL DEFAULT ''"),
            ("in_ip", "TEXT NOT NULL DEFAULT ''"),
            ("start_port", "INTEGER NOT NULL DEFAULT 0"),
            ("end_port", "INTEGER NOT NULL DEFAULT 0"),
            ("out_interface", "TEXT NOT NULL DEFAULT ''"),
            ("out_ip", "TEXT NOT NULL DEFAULT ''"),
            ("out_source_ip", "TEXT NOT NULL DEFAULT ''"),
            ("out_start_port", "INTEGER NOT NULL DEFAULT 0"),
            ("protocol", "TEXT NOT NULL DEFAULT 'tcp'"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("tag", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("transparent", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    (
        "egress_nats",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("parent_interface", "TEXT NOT NULL DEFAULT ''"),
            ("child_interface", "TEXT NOT NULL DEFAULT ''"),
            ("out_interface", "TEXT NOT NULL DEFAULT ''"),
            ("out_source_ip", "TEXT NOT NULL DEFAULT ''"),
            ("protocol", "TEXT NOT NULL DEFAULT 'tcp+udp'"),
            ("nat_type", "TEXT NOT NULL DEFAULT 'symmetric'"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ],
    ),
    (
        "ipv6_assignments",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("parent_interface", "TEXT NOT NULL DEFAULT ''"),
            ("target_interface", "TEXT NOT NULL DEFAULT ''"),
            ("parent_prefix", "TEXT NOT NULL DEFAULT ''"),
            ("assigned_prefix", "TEXT NOT NULL DEFAULT ''"),
            ("address", "TEXT NOT NULL DEFAULT ''"),
            ("prefix_len", "INTEGER NOT NULL DEFAULT 128"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ],
    ),
    (
        "managed_networks",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("name", "TEXT NOT NULL DEFAULT ''"),
            ("bridge_mode", "TEXT NOT NULL DEFAULT 'create'"),
            ("bridge", "TEXT NOT NULL DEFAULT ''"),
            ("bridge_mtu", "INTEGER NOT NULL DEFAULT 0"),
            ("bridge_vlan_aware", "INTEGER NOT NULL DEFAULT 0"),
            ("uplink_interface", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("ipv4_cidr", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_gateway", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_pool_start", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_pool_end", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_dns_servers", "TEXT NOT NULL DEFAULT ''"),
            ("ipv6_enabled", "INTEGER NOT NULL DEFAULT 0"),
            ("ipv6_parent_interface", "TEXT NOT NULL DEFAULT ''"),
            ("ipv6_parent_prefix", "TEXT NOT NULL DEFAULT ''"),
            ("ipv6_assignment_mode", "TEXT NOT NULL DEFAULT 'single_128'"),
            ("auto_egress_nat", "INTEGER NOT NULL DEFAULT 0"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
        ],
    ),
    (
        "managed_network_reservations",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("managed_network_id", "INTEGER NOT NULL DEFAULT 0"),
            ("mac_address", "TEXT NOT NULL DEFAULT ''"),
            ("ipv4_address", "TEXT NOT NULL DEFAULT ''"),
            ("remark", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_records",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("resource_id", "TEXT NOT NULL DEFAULT ''"),
            ("record_key", "TEXT NOT NULL DEFAULT ''"),
            ("data_json", "TEXT NOT NULL DEFAULT 'null'"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("revision", "INTEGER NOT NULL DEFAULT 1"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_states",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_runtime_status",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("target_type", "TEXT NOT NULL DEFAULT ''"),
            ("target_id", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'idle'"),
            ("revision", "INTEGER NOT NULL DEFAULT 0"),
            ("applied_revision", "INTEGER NOT NULL DEFAULT 0"),
            ("last_error", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_resource_schemas",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("resource_id", "TEXT NOT NULL DEFAULT ''"),
            ("schema_version", "INTEGER NOT NULL DEFAULT 1"),
            ("schema_digest", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'active'"),
            ("transaction_id", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_resource_migrations",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("transaction_id", "TEXT NOT NULL DEFAULT ''"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("resource_id", "TEXT NOT NULL DEFAULT ''"),
            ("previous_schema_exists", "INTEGER NOT NULL DEFAULT 0"),
            ("previous_schema_version", "INTEGER NOT NULL DEFAULT 0"),
            ("previous_schema_digest", "TEXT NOT NULL DEFAULT ''"),
            ("records_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("runtime_status_json", "TEXT NOT NULL DEFAULT ''"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_owned_resources",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("resource_type", "TEXT NOT NULL DEFAULT ''"),
            ("resource_key", "TEXT NOT NULL DEFAULT ''"),
            ("metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_net_transactions",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("transaction_id", "TEXT NOT NULL DEFAULT ''"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("kind", "TEXT NOT NULL DEFAULT ''"),
            ("state_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("started_count", "INTEGER NOT NULL DEFAULT 0"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_audit_logs",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("operation", "TEXT NOT NULL DEFAULT ''"),
            ("actor", "TEXT NOT NULL DEFAULT 'system'"),
            ("outcome", "TEXT NOT NULL DEFAULT ''"),
            ("details_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_logs",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("level", "TEXT NOT NULL DEFAULT 'info'"),
            ("message", "TEXT NOT NULL DEFAULT ''"),
            ("fields_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("event", "TEXT NOT NULL DEFAULT ''"),
            ("worker", "TEXT NOT NULL DEFAULT ''"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_event_deliveries",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("delivery_id", "TEXT NOT NULL DEFAULT ''"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("subscription_id", "TEXT NOT NULL DEFAULT ''"),
            ("topic", "TEXT NOT NULL DEFAULT ''"),
            ("sequence", "INTEGER NOT NULL DEFAULT 0"),
            ("published_at", "TEXT NOT NULL DEFAULT ''"),
            ("source_plugin", "TEXT NOT NULL DEFAULT ''"),
            ("target_plugin", "TEXT NOT NULL DEFAULT ''"),
            ("resource_id", "TEXT NOT NULL DEFAULT ''"),
            ("schema_version", "INTEGER NOT NULL DEFAULT 1"),
            ("payload_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("max_attempts", "INTEGER NOT NULL DEFAULT 1"),
            ("next_attempt_unix_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("status", "TEXT NOT NULL DEFAULT 'pending'"),
            ("last_error", "TEXT NOT NULL DEFAULT ''"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    (
        "plugin_operations",
        &[
            ("id", "INTEGER PRIMARY KEY AUTOINCREMENT"),
            ("operation_id", "TEXT NOT NULL DEFAULT ''"),
            ("plugin_id", "TEXT NOT NULL DEFAULT ''"),
            ("operation_key", "TEXT NOT NULL DEFAULT ''"),
            ("kind", "TEXT NOT NULL DEFAULT ''"),
            ("status", "TEXT NOT NULL DEFAULT 'pending'"),
            ("phase", "TEXT NOT NULL DEFAULT ''"),
            ("input_json", "TEXT NOT NULL DEFAULT 'null'"),
            ("state_json", "TEXT NOT NULL DEFAULT 'null'"),
            ("result_json", "TEXT NOT NULL DEFAULT 'null'"),
            ("error_json", "TEXT NOT NULL DEFAULT 'null'"),
            ("attempts", "INTEGER NOT NULL DEFAULT 0"),
            ("revision", "INTEGER NOT NULL DEFAULT 1"),
            ("next_attempt_unix_ms", "INTEGER NOT NULL DEFAULT 0"),
            ("created_at", "TEXT NOT NULL DEFAULT ''"),
            ("updated_at", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    // Panel sessions are signed cookies; a logout records the session here
    // for as long as any session can last, so it stays revoked across
    // restarts and hot restarts.
    (
        "web_session_revocations",
        &[
            ("session_id", "TEXT PRIMARY KEY"),
            ("expires_unix", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    // The terminal table (docs/DEVICES.md 3.3): written when a policy
    // changes and when the daemon stops, never periodically.
    (
        "devices",
        &[
            ("mac", "TEXT PRIMARY KEY"),
            ("device_index", "INTEGER NOT NULL DEFAULT 0"),
            ("upload_kbps", "INTEGER NOT NULL DEFAULT 0"),
            ("download_kbps", "INTEGER NOT NULL DEFAULT 0"),
            ("blocked", "INTEGER NOT NULL DEFAULT 0"),
            ("upload_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("download_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("upload_packets", "INTEGER NOT NULL DEFAULT 0"),
            ("download_packets", "INTEGER NOT NULL DEFAULT 0"),
            ("upload_dropped", "INTEGER NOT NULL DEFAULT 0"),
            ("download_dropped", "INTEGER NOT NULL DEFAULT 0"),
            ("first_seen", "TEXT NOT NULL DEFAULT ''"),
            ("last_seen", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    // Settings of the device list (docs/DEVICES.md 9.4): one row per
    // name, written when the panel changes one.
    (
        "device_settings",
        &[
            ("name", "TEXT PRIMARY KEY"),
            ("value", "INTEGER NOT NULL DEFAULT 0"),
        ],
    ),
    // The names given to devices (docs/DEVICES.md 10), apart from `devices`:
    // a device needs no record to have one, and keeps it when its record goes.
    (
        "device_names",
        &[
            ("mac", "TEXT PRIMARY KEY"),
            ("name", "TEXT NOT NULL DEFAULT ''"),
        ],
    ),
    // The DHCPv4 leases (docs/DEVICES.md 6.6): written when the daemon
    // stops, read when it starts. The key (bridge, client_key) is a table
    // constraint, which the column list can only carry after the last
    // column; the table is new, so no ALTER ever adds that column.
    (
        "dhcpv4_leases",
        &[
            ("bridge", "TEXT NOT NULL DEFAULT ''"),
            ("client_key", "TEXT NOT NULL DEFAULT ''"),
            ("mac", "TEXT NOT NULL DEFAULT ''"),
            ("ip", "TEXT NOT NULL DEFAULT ''"),
            ("hostname", "TEXT NOT NULL DEFAULT ''"),
            ("expires_at", "INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (bridge, client_key)"),
        ],
    ),
];

/// Go `SchemaIndexes`.
pub static SCHEMA_INDEXES: &[IndexDefinition] = &[
    IndexDefinition { name: "idx_rules_enabled", table: "rules", columns: "enabled" },
    IndexDefinition { name: "idx_rules_tag", table: "rules", columns: "tag" },
    IndexDefinition { name: "idx_rules_protocol", table: "rules", columns: "protocol" },
    IndexDefinition { name: "idx_rules_listener", table: "rules", columns: "in_interface, in_ip, in_port, protocol, enabled" },
    IndexDefinition { name: "idx_rules_target", table: "rules", columns: "out_interface, out_ip, out_port, enabled" },
    IndexDefinition { name: "idx_sites_enabled", table: "sites", columns: "enabled" },
    IndexDefinition { name: "idx_sites_domain", table: "sites", columns: "domain" },
    IndexDefinition { name: "idx_sites_listener", table: "sites", columns: "listen_iface, listen_ip, enabled" },
    IndexDefinition { name: "idx_ranges_enabled", table: "ranges", columns: "enabled" },
    IndexDefinition { name: "idx_ranges_tag", table: "ranges", columns: "tag" },
    IndexDefinition { name: "idx_ranges_protocol", table: "ranges", columns: "protocol" },
    IndexDefinition { name: "idx_ranges_listener", table: "ranges", columns: "in_interface, in_ip, start_port, end_port, enabled" },
    IndexDefinition { name: "idx_egress_nats_enabled", table: "egress_nats", columns: "enabled" },
    IndexDefinition { name: "idx_egress_nats_scope", table: "egress_nats", columns: "parent_interface, child_interface, out_interface, enabled" },
    IndexDefinition { name: "idx_managed_networks_enabled", table: "managed_networks", columns: "enabled" },
    IndexDefinition { name: "idx_managed_network_reservations_network_id", table: "managed_network_reservations", columns: "managed_network_id" },
    IndexDefinition { name: "idx_ipv6_assignments_enabled", table: "ipv6_assignments", columns: "enabled" },
    IndexDefinition { name: "idx_plugin_records_scope", table: "plugin_records", columns: "plugin_id, resource_id" },
    IndexDefinition { name: "idx_plugin_states_enabled", table: "plugin_states", columns: "enabled" },
    IndexDefinition { name: "idx_plugin_runtime_status_scope", table: "plugin_runtime_status", columns: "plugin_id, target_type" },
    IndexDefinition { name: "idx_plugin_resource_schemas_scope", table: "plugin_resource_schemas", columns: "plugin_id, resource_id" },
    IndexDefinition { name: "idx_plugin_resource_migrations_transaction", table: "plugin_resource_migrations", columns: "transaction_id" },
    IndexDefinition { name: "idx_plugin_owned_resources_plugin", table: "plugin_owned_resources", columns: "plugin_id, resource_type" },
    IndexDefinition { name: "idx_plugin_net_transactions_plugin", table: "plugin_net_transactions", columns: "plugin_id, id" },
    IndexDefinition { name: "idx_plugin_audit_logs_scope", table: "plugin_audit_logs", columns: "plugin_id, id" },
    IndexDefinition { name: "idx_plugin_logs_scope", table: "plugin_logs", columns: "plugin_id, id" },
    IndexDefinition { name: "idx_plugin_logs_level", table: "plugin_logs", columns: "plugin_id, level, id" },
    IndexDefinition { name: "idx_plugin_event_deliveries_due", table: "plugin_event_deliveries", columns: "plugin_id, subscription_id, status, next_attempt_unix_ms, id" },
    IndexDefinition { name: "idx_plugin_event_deliveries_source", table: "plugin_event_deliveries", columns: "source_plugin, id" },
    IndexDefinition { name: "idx_plugin_operations_state", table: "plugin_operations", columns: "plugin_id, status, next_attempt_unix_ms, id" },
    IndexDefinition { name: "idx_plugin_operations_kind", table: "plugin_operations", columns: "plugin_id, kind, id" },
];

pub const CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED: &str = "ux_sites_http_domain_enabled";
pub const CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED: &str = "ux_sites_https_domain_enabled";
pub const CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC: &str = "ux_managed_network_reservations_network_mac";
pub const CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4: &str = "ux_managed_network_reservations_network_ipv4";
pub const CONSTRAINT_INDEX_PLUGIN_RECORD_KEY: &str = "ux_plugin_records_key";
pub const CONSTRAINT_INDEX_PLUGIN_STATE_PLUGIN: &str = "ux_plugin_states_plugin";
pub const CONSTRAINT_INDEX_PLUGIN_RUNTIME_STATUS_TARGET: &str = "ux_plugin_runtime_status_target";
pub const CONSTRAINT_INDEX_PLUGIN_RESOURCE_SCHEMA_SCOPE: &str = "ux_plugin_resource_schemas_scope";
pub const CONSTRAINT_INDEX_PLUGIN_RESOURCE_MIGRATION_SCOPE: &str = "ux_plugin_resource_migrations_scope";
pub const CONSTRAINT_INDEX_PLUGIN_OWNED_RESOURCE_KEY: &str = "ux_plugin_owned_resources_key";
pub const CONSTRAINT_INDEX_PLUGIN_NET_TRANSACTION_ID: &str = "ux_plugin_net_transactions_id";
pub const CONSTRAINT_INDEX_PLUGIN_EVENT_DELIVERY_ID: &str = "ux_plugin_event_deliveries_id";
pub const CONSTRAINT_INDEX_PLUGIN_OPERATION_ID: &str = "ux_plugin_operations_id";
pub const CONSTRAINT_INDEX_PLUGIN_OPERATION_KEY: &str = "ux_plugin_operations_key";

/// Go `SchemaConstraintIndexes`. The `create_sql` texts end up in
/// `sqlite_master` and must stay byte-identical to Go's.
pub static SCHEMA_CONSTRAINT_INDEXES: &[ConstraintIndexDefinition] = &[
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_sites_http_domain_enabled ON sites((CASE WHEN enabled = 1 AND backend_http > 0 AND trim(domain) <> '' THEN lower(trim(domain)) END))",
        duplicate_probe: "SELECT lower(trim(domain))
			FROM sites
			WHERE enabled = 1 AND backend_http > 0 AND trim(domain) <> ''
			GROUP BY lower(trim(domain))
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_sites_https_domain_enabled ON sites((CASE WHEN enabled = 1 AND backend_https > 0 AND trim(domain) <> '' THEN lower(trim(domain)) END))",
        duplicate_probe: "SELECT lower(trim(domain))
			FROM sites
			WHERE enabled = 1 AND backend_https > 0 AND trim(domain) <> ''
			GROUP BY lower(trim(domain))
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_managed_network_reservations_network_mac ON managed_network_reservations(managed_network_id, (CASE WHEN trim(mac_address) <> '' THEN lower(trim(mac_address)) END)) WHERE managed_network_id > 0 AND trim(mac_address) <> ''",
        duplicate_probe: "SELECT printf('%d:%s', managed_network_id, lower(trim(mac_address)))
			FROM managed_network_reservations
			WHERE managed_network_id > 0 AND trim(mac_address) <> ''
			GROUP BY managed_network_id, lower(trim(mac_address))
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_managed_network_reservations_network_ipv4 ON managed_network_reservations(managed_network_id, (CASE WHEN trim(ipv4_address) <> '' THEN trim(ipv4_address) END)) WHERE managed_network_id > 0 AND trim(ipv4_address) <> ''",
        duplicate_probe: "SELECT printf('%d:%s', managed_network_id, trim(ipv4_address))
			FROM managed_network_reservations
			WHERE managed_network_id > 0 AND trim(ipv4_address) <> ''
			GROUP BY managed_network_id, trim(ipv4_address)
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_RECORD_KEY,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_records_key ON plugin_records(plugin_id, resource_id, record_key)",
        duplicate_probe: "SELECT printf('%s:%s:%s', plugin_id, resource_id, record_key)
			FROM plugin_records
			WHERE trim(plugin_id) <> '' AND trim(resource_id) <> '' AND trim(record_key) <> ''
			GROUP BY plugin_id, resource_id, record_key
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_STATE_PLUGIN,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_states_plugin ON plugin_states(plugin_id)",
        duplicate_probe: "SELECT plugin_id
			FROM plugin_states
			WHERE trim(plugin_id) <> ''
			GROUP BY plugin_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_RUNTIME_STATUS_TARGET,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_runtime_status_target ON plugin_runtime_status(plugin_id, target_type, target_id)",
        duplicate_probe: "SELECT printf('%s:%s:%s', plugin_id, target_type, target_id)
			FROM plugin_runtime_status
			WHERE trim(plugin_id) <> '' AND trim(target_type) <> '' AND trim(target_id) <> ''
			GROUP BY plugin_id, target_type, target_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_RESOURCE_SCHEMA_SCOPE,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_resource_schemas_scope ON plugin_resource_schemas(plugin_id, resource_id)",
        duplicate_probe: "SELECT printf('%s:%s', plugin_id, resource_id)
			FROM plugin_resource_schemas
			WHERE trim(plugin_id) <> '' AND trim(resource_id) <> ''
			GROUP BY plugin_id, resource_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_RESOURCE_MIGRATION_SCOPE,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_resource_migrations_scope ON plugin_resource_migrations(plugin_id, resource_id)",
        duplicate_probe: "SELECT printf('%s:%s', plugin_id, resource_id)
			FROM plugin_resource_migrations
			WHERE trim(plugin_id) <> '' AND trim(resource_id) <> ''
			GROUP BY plugin_id, resource_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_OWNED_RESOURCE_KEY,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_owned_resources_key ON plugin_owned_resources(resource_type, resource_key)",
        duplicate_probe: "SELECT printf('%s:%s', resource_type, resource_key)
			FROM plugin_owned_resources
			WHERE trim(resource_type) <> '' AND trim(resource_key) <> ''
			GROUP BY resource_type, resource_key
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_NET_TRANSACTION_ID,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_net_transactions_id ON plugin_net_transactions(transaction_id)",
        duplicate_probe: "SELECT transaction_id
			FROM plugin_net_transactions
			WHERE trim(transaction_id) <> ''
			GROUP BY transaction_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_EVENT_DELIVERY_ID,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_event_deliveries_id ON plugin_event_deliveries(delivery_id)",
        duplicate_probe: "SELECT delivery_id
			FROM plugin_event_deliveries
			WHERE trim(delivery_id) <> ''
			GROUP BY delivery_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_OPERATION_ID,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_operations_id ON plugin_operations(operation_id)",
        duplicate_probe: "SELECT operation_id
			FROM plugin_operations
			WHERE trim(operation_id) <> ''
			GROUP BY operation_id
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
    ConstraintIndexDefinition {
        name: CONSTRAINT_INDEX_PLUGIN_OPERATION_KEY,
        create_sql: "CREATE UNIQUE INDEX IF NOT EXISTS ux_plugin_operations_key ON plugin_operations(plugin_id, operation_key)",
        duplicate_probe: "SELECT printf('%s:%s', plugin_id, operation_key)
			FROM plugin_operations
			WHERE trim(plugin_id) <> '' AND trim(operation_key) <> ''
			GROUP BY plugin_id, operation_key
			HAVING COUNT(*) > 1
			LIMIT 1",
    },
];

/// Opens the store at `path`, which is made when it is not there. The
/// tables are the ones this build declares; the file has only their rows.
#[cfg(not(feature = "store-sqlite"))]
pub fn init_db(path: &str) -> Result<Db> {
    crate::fs::init(path)
}

/// Go `InitDB`: secures the files, opens the pool with
/// `?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate`
/// and reconciles the schema (tables/columns, plain indexes, unique
/// indexes), then secures the files again (the WAL/SHM now exist).
#[cfg(feature = "store-sqlite")]
pub fn init_db(path: &str) -> Result<Db> {
    secure_sqlite_database_files(path, true)?;
    let db = Db::open(&format!(
        "{path}?_pragma=journal_mode(WAL)&_pragma=busy_timeout({DB_BUSY_TIMEOUT_MILLIS})&_txlock={DB_TX_LOCK_MODE}"
    ));
    let fail = |err: anyhow::Error| -> Result<Db> {
        let _ = db.close();
        Err(err)
    };

    for (table, cols) in SCHEMA {
        if let Err(err) = ensure_table(&db, table, cols) {
            return fail(err.context(format!("migrate table {table}")));
        }
    }
    if let Err(err) = ensure_indexes(&db, SCHEMA_INDEXES) {
        return fail(err.context("migrate indexes"));
    }
    if let Err(err) = ensure_constraint_indexes(&db, SCHEMA_CONSTRAINT_INDEXES) {
        return fail(err.context("migrate constraint indexes"));
    }
    if let Err(err) = secure_sqlite_database_files(path, false) {
        return fail(err);
    }
    Ok(db)
}

/// Go `secureSQLiteDatabaseFiles`.
#[cfg(feature = "store-sqlite")]
pub(crate) fn secure_sqlite_database_files(path: &str, create_main: bool) -> Result<()> {
    secure_database_files(path, &["-wal", "-shm"], create_main)
}

/// Keeps a database's files to their owner: the main one (made with
/// `create_main`) and those with `suffixes` next to it.
pub(crate) fn secure_database_files(path: &str, suffixes: &[&str], create_main: bool) -> Result<()> {
    let path = path.trim();
    if path.is_empty() {
        anyhow::bail!("database path must not be empty");
    }
    if path == ":memory:" || path.starts_with("file::memory:") {
        return Ok(());
    }
    if path.starts_with("file:") || path.contains('?') {
        anyhow::bail!("database URI paths are not supported");
    }

    let beside = suffixes.iter().map(|suffix| format!("{path}{suffix}"));
    for (index, current) in std::iter::once(path.to_string()).chain(beside).enumerate() {
        let current = &current;
        let info = match std::fs::symlink_metadata(current) {
            Ok(info) => info,
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    anyhow::bail!(
                        "inspect database file {current}: {}",
                        goshim::path_error("lstat", current, &err)
                    );
                }
                if index != 0 || !create_main {
                    continue;
                }
                create_private_file(current).map_err(|err| {
                    anyhow::anyhow!(
                        "create private database file {current}: {}",
                        goshim::path_error("open", current, &err)
                    )
                })?;
                continue;
            }
        };
        if info.file_type().is_symlink() {
            anyhow::bail!("database file must not be a symbolic link: {current}");
        }
        if !info.is_file() {
            anyhow::bail!("database path is not a regular file: {current}");
        }
        chmod_private(current, &info).map_err(|err| {
            anyhow::anyhow!(
                "secure database permissions for {current}: {}",
                goshim::path_error("chmod", current, &err)
            )
        })?;
    }
    Ok(())
}

/// `os.OpenFile(path, O_CREATE|O_EXCL|O_RDWR, 0o600)` + `Close`.
fn create_private_file(path: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map(drop)
}

/// `os.Chmod(path, 0o600)`; on Windows Go only clears the read-only bit.
fn chmod_private(path: &str, info: &std::fs::Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = info;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let mut perms = info.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(path, perms)
    }
}

/// Go `EnsureTable`: `CREATE TABLE IF NOT EXISTS` with every column, then
/// `ALTER TABLE ADD COLUMN` for each column missing by name.
#[cfg(feature = "store-sqlite")]
pub fn ensure_table(db: &Db, table: &str, columns: &[(&str, &str)]) -> Result<()> {
    let col_defs: Vec<String> = columns.iter().map(|(name, def)| format!("{name} {def}")).collect();
    let create_sql = format!("CREATE TABLE IF NOT EXISTS {table} ({})", col_defs.join(", "));
    db.exec(&create_sql, &[])?;

    let existing = get_table_columns(db, table)?;

    for (name, def) in columns {
        if existing.contains(*name) {
            continue;
        }
        let alter_sql = format!("ALTER TABLE {table} ADD COLUMN {name} {def}");
        db.exec(&alter_sql, &[])
            .with_context(|| format!("add column {table}.{name}"))?;
        goshim::log_printf(&format!("db migrate: added column {table}.{name}"));
    }
    Ok(())
}

/// Go `getTableColumns` (`PRAGMA table_info`).
#[cfg(feature = "store-sqlite")]
fn get_table_columns(db: &Db, table: &str) -> Result<BTreeSet<String>> {
    let mut cols = BTreeSet::new();
    db.query(&format!("PRAGMA table_info({table})"), &[], &mut |row| {
        let _cid = row.int(0)?;
        let name = row.string(1)?;
        let _ctype = row.string(2)?;
        let _notnull = row.int(3)?;
        let _dflt = row.null_string(4)?;
        let _pk = row.int(5)?;
        cols.insert(name);
        Ok(true)
    })?;
    Ok(cols)
}

/// Go `EnsureIndexes`.
#[cfg(feature = "store-sqlite")]
pub fn ensure_indexes(db: &Db, indexes: &[IndexDefinition]) -> Result<()> {
    for index in indexes {
        ensure_index(db, index)?;
    }
    Ok(())
}

/// Go `EnsureIndex`: creates the index unless one with that name exists.
#[cfg(feature = "store-sqlite")]
pub fn ensure_index(db: &Db, index: &IndexDefinition) -> Result<()> {
    match query_row(
        db,
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
        &[&index.name],
        |row| row.string(0),
    ) {
        Ok(_) => return Ok(()),
        Err(err) if !is_no_rows(&err) => return Err(err),
        Err(_) => {}
    }

    let create_sql = format!(
        "CREATE INDEX IF NOT EXISTS {} ON {} ({})",
        index.name, index.table, index.columns
    );
    db.exec(&create_sql, &[])
        .with_context(|| format!("create index {}", index.name))?;
    goshim::log_printf(&format!("db migrate: added index {} on {}", index.name, index.table));
    Ok(())
}

/// Go `EnsureConstraintIndexes`.
#[cfg(feature = "store-sqlite")]
pub fn ensure_constraint_indexes(db: &Db, indexes: &[ConstraintIndexDefinition]) -> Result<()> {
    for index in indexes {
        ensure_constraint_index(db, index)?;
    }
    Ok(())
}

/// Go `EnsureConstraintIndex`: skips (with a log line) when existing rows
/// already violate the index.
#[cfg(feature = "store-sqlite")]
pub fn ensure_constraint_index(db: &Db, index: &ConstraintIndexDefinition) -> Result<()> {
    if db_index_exists(db, index.name)? {
        return Ok(());
    }

    if !index.duplicate_probe.is_empty() {
        match query_row(db, index.duplicate_probe, &[], |row| row.string(0)) {
            Ok(sample) => {
                goshim::log_printf(&format!(
                    "db migrate: skipped unique index {} due to existing duplicate value {}",
                    index.name,
                    goshim::quote(&sample)
                ));
                return Ok(());
            }
            Err(err) if !is_no_rows(&err) => return Err(err),
            Err(_) => {}
        }
    }

    db.exec(index.create_sql, &[])
        .with_context(|| format!("create unique index {}", index.name))?;
    goshim::log_printf(&format!("db migrate: added unique index {}", index.name));
    Ok(())
}

/// Go `DBIndexExists`.
pub fn db_index_exists(db: &Db, name: &str) -> Result<bool> {
    match query_row(
        db,
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?",
        &[&name],
        |row| row.string(0),
    ) {
        Ok(_) => Ok(true),
        Err(err) if is_no_rows(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Go `SQLiteUniqueConstraintIndexName`: for a `SQLITE_CONSTRAINT_UNIQUE`
/// error, the name in `index '<name>'` of the error text (SQLite names the
/// index only for indexes with expression columns), else `""`.
pub fn sqlite_unique_constraint_index_name(err: &anyhow::Error) -> String {
    if sqlite_error_code(err) != Some(SQLITE_CONSTRAINT_UNIQUE) {
        return String::new();
    }
    let msg = format!("{err:#}");
    const MARKER: &str = "index '";
    let Some(start) = msg.find(MARKER) else {
        return String::new();
    };
    let start = start + MARKER.len();
    match msg[start..].find('\'') {
        Some(end) => msg[start..start + end].to_string(),
        None => String::new(),
    }
}

pub(crate) fn append_int64_set_condition(
    where_: &mut Vec<String>,
    args: &mut Vec<Value>,
    column: &str,
    values: &BTreeSet<i64>,
) {
    if values.is_empty() {
        return;
    }
    let mut holders = Vec::with_capacity(values.len());
    for value in values {
        holders.push("?");
        args.push(Value::Integer(*value));
    }
    where_.push(format!("{column} IN ({})", holders.join(",")));
}

pub(crate) fn append_string_set_condition(
    where_: &mut Vec<String>,
    args: &mut Vec<Value>,
    column: &str,
    values: &BTreeSet<String>,
) {
    append_normalized_string_set_condition(where_, args, column, values, false);
}

pub(crate) fn append_lower_string_set_condition(
    where_: &mut Vec<String>,
    args: &mut Vec<Value>,
    column: &str,
    values: &BTreeSet<String>,
) {
    append_normalized_string_set_condition(where_, args, column, values, true);
}

fn append_normalized_string_set_condition(
    where_: &mut Vec<String>,
    args: &mut Vec<Value>,
    column: &str,
    values: &BTreeSet<String>,
    lower_column: bool,
) {
    if values.is_empty() {
        return;
    }
    // BTreeSet iterates in byte order, Go's sort.Strings order.
    let mut holders = Vec::with_capacity(values.len());
    for value in values {
        holders.push("?");
        args.push(Value::Text(value.clone()));
    }
    let column_expr = if lower_column {
        format!("LOWER({column})")
    } else {
        column.to_string()
    };
    where_.push(format!("{column_expr} IN ({})", holders.join(",")));
}

pub(crate) fn append_exact_string_condition(
    where_: &mut Vec<String>,
    args: &mut Vec<Value>,
    column: &str,
    value: &str,
) {
    if value.is_empty() {
        return;
    }
    where_.push(format!("{column} = ?"));
    args.push(Value::Text(value.to_string()));
}

/// Go `normalizePositiveInt64Values`: positive, deduplicated, sorted.
pub(crate) fn normalize_positive_int64_values(values: &[i64]) -> Vec<i64> {
    let set: BTreeSet<i64> = values.iter().copied().filter(|v| *v > 0).collect();
    set.into_iter().collect()
}

/// Go `normalizeNonEmptyStringValues`: trimmed, non-empty, deduplicated,
/// sorted.
pub(crate) fn normalize_non_empty_string_values(values: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = values
        .iter()
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .collect();
    set.into_iter().collect()
}

pub(crate) fn bool_to_int(b: bool) -> i64 {
    if b {
        1
    } else {
        0
    }
}

/// Go `QueryProtocolMapByIDs`: `query_fmt` has one `%s` for the
/// placeholders; ids are queried in chunks of 500.
pub fn query_protocol_map_by_ids(
    db: &dyn RuleStore,
    query_fmt: &str,
    ids: &[i64],
    normalize: impl Fn(&str) -> String,
) -> Result<BTreeMap<i64, String>> {
    let normalized = normalize_positive_int64_values(ids);
    let mut result = BTreeMap::new();
    for chunk in normalized.chunks(DB_BY_ID_QUERY_CHUNK_SIZE) {
        let query = query_fmt.replacen("%s", &db_sql_placeholders(chunk.len()), 1);
        let args = db_int64_args(chunk);
        db.query(&query, &arg_refs(&args), &mut |row| {
            let id = row.int64(0)?;
            let protocol = row.string(1)?;
            result.insert(id, normalize(&protocol));
            Ok(true)
        })?;
    }
    Ok(result)
}

pub(crate) fn db_int64_args(values: &[i64]) -> Vec<Value> {
    values.iter().map(|v| Value::Integer(*v)).collect()
}

pub(crate) fn db_string_args(values: &[String]) -> Vec<Value> {
    values.iter().map(|v| Value::Text(v.clone())).collect()
}

pub(crate) fn db_sql_placeholders(count: usize) -> String {
    vec!["?"; count].join(",")
}

/// `[]interface{}` -> the slice the query functions take.
pub(crate) fn arg_refs(args: &[Value]) -> Vec<&dyn ToSql> {
    args.iter().map(|v| v as &dyn ToSql).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_index_sql_names_match() {
        for index in SCHEMA_CONSTRAINT_INDEXES {
            assert!(
                index
                    .create_sql
                    .starts_with(&format!("CREATE UNIQUE INDEX IF NOT EXISTS {} ON ", index.name)),
                "{}",
                index.name
            );
        }
        assert_eq!(SCHEMA.len(), 23);
        assert_eq!(SCHEMA_INDEXES.len(), 31);
        assert_eq!(SCHEMA_CONSTRAINT_INDEXES.len(), 14);
    }

    #[test]
    fn normalizers_match_go() {
        assert_eq!(normalize_positive_int64_values(&[3, -1, 0, 2, 3, 1]), vec![1, 2, 3]);
        assert_eq!(
            normalize_non_empty_string_values(&[" b ".into(), "a".into(), "".into(), "a".into()]),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(db_sql_placeholders(3), "?,?,?");
        assert_eq!(db_sql_placeholders(0), "");
    }
}
