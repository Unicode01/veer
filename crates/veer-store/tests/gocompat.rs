//! Cross-compatibility with the Go store (modernc.org/sqlite) at
//! `riir-go-baseline`. The Go side is tests/gocompat/main.go.txt; build it
//! as described there and point `VEER_STORE_GOCOMPAT_BIN` at the binary:
//!
//! ```sh
//! VEER_STORE_GOCOMPAT_BIN=/path/to/storecompat cargo test -p veer-store --test gocompat -- --ignored
//! ```
//!
//! Checked:
//! 1. A database created and filled by Go opens in Rust without any schema
//!    change, and Rust's store reads equal Go's (schema, pragmas, raw rows
//!    byte for byte, every store read and aggregate).
//! 2. After Rust writes through every write function, Go opens the file
//!    without any schema change and reads exactly what Rust reads.
//! 3. Fresh databases created by Go and by Rust have the same `sqlite_master`
//!    text and the same migration log; each side opens the other's without
//!    changes.
//! 4. A legacy database (missing columns, a same-named index with another
//!    definition, duplicates blocking two unique indexes) is reconciled by
//!    Go and by Rust into the same schema with the same log lines.

// Go has SQLite only.
#![cfg(feature = "store-sqlite")]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use rusqlite::types::ValueRef;
use serde_json::{json, Map, Value as J};

use common::TempDir;
use veer_store::*;

const DUMP_NOW_UNIX_MS: i64 = 2_000_000_000_000;

fn go_bin() -> PathBuf {
    let bin = std::env::var_os("VEER_STORE_GOCOMPAT_BIN").expect(
        "set VEER_STORE_GOCOMPAT_BIN to the storecompat binary built from tests/gocompat/main.go.txt",
    );
    PathBuf::from(bin)
}

fn run_go(mode: &str, path: &str) -> J {
    let out = Command::new(go_bin()).args([mode, path]).output().expect("run storecompat");
    assert!(
        out.status.success(),
        "storecompat {mode} {path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("storecompat JSON")
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `init_db` with the log captured; lines lose the `YYYY/MM/DD HH:MM:SS `
/// prefix (the Go side runs with `log.SetFlags(0)`).
fn rust_init(path: &str) -> (Db, Vec<String>) {
    let buf = LogBuf::default();
    set_log_output(Some(Box::new(buf.clone())));
    let db = init_db(path);
    set_log_output(None);
    let db = db.unwrap_or_else(|e| panic!("init_db({path}): {e:#}"));
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines = text
        .lines()
        .map(|l| {
            assert_eq!(&l[4..5], "/", "log prefix in {l:?}");
            l[20..].to_string()
        })
        .collect();
    (db, lines)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn strings(db: &Db, query: &str) -> Vec<Vec<String>> {
    query_rows(db, query, &[], |row| (0..row.column_count()).map(|i| row.string(i)).collect()).unwrap()
}

fn rust_schema(db: &Db) -> J {
    let rows = strings(db, "SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name");
    J::Array(
        rows.into_iter()
            .map(|r| json!({"type": r[0], "name": r[1], "tbl_name": r[2], "sql": r[3]}))
            .collect(),
    )
}

fn raw_value(v: ValueRef<'_>) -> J {
    match v {
        ValueRef::Null => J::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(b) | ValueRef::Blob(b) => J::String(hex(b)),
    }
}

fn rust_raw_table(db: &Db, table: &str, cols: &[&str]) -> J {
    let selects: Vec<String> = cols.iter().flat_map(|c| [format!("typeof({c})"), c.to_string()]).collect();
    let rows = query_rows(
        db,
        &format!("SELECT {} FROM {table} ORDER BY rowid", selects.join(", ")),
        &[],
        |row| {
            let mut obj = Map::new();
            for (i, c) in cols.iter().enumerate() {
                let typ = row.string(2 * i)?;
                obj.insert(c.to_string(), json!([typ, raw_value(row.value(2 * i + 1)?)]));
            }
            Ok(J::Object(obj))
        },
    )
    .unwrap();
    J::Array(rows)
}

fn rust_dump(db: &Db) -> J {
    let mut pragmas = Map::new();
    for name in ["journal_mode", "user_version", "application_id", "page_size", "auto_vacuum", "encoding", "schema_version"] {
        let v = query_row(db, &format!("PRAGMA {name}"), &[], |row| Ok(raw_value(row.value(0)?))).unwrap();
        let v = match (name, v) {
            ("journal_mode" | "encoding", J::String(h)) => {
                let bytes: Vec<u8> = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect();
                J::String(String::from_utf8(bytes).unwrap())
            }
            (_, v) => v,
        };
        pragmas.insert(name.to_string(), v);
    }
    let mut raw = Map::new();
    for (table, cols) in SCHEMA {
        let names: Vec<&str> = cols.iter().map(|c| c.0).collect();
        raw.insert(table.to_string(), rust_raw_table(db, table, &names));
    }
    raw.insert("sqlite_sequence".into(), rust_raw_table(db, "sqlite_sequence", &["name", "seq"]));
    json!({
        "schema": rust_schema(db),
        "pragmas": pragmas,
        "raw": raw,
        "store": rust_store_reads(db),
    })
}

fn rule_j(r: &Rule) -> J {
    json!({"ID": r.id, "InInterface": r.in_interface, "InIP": r.in_ip, "InPort": r.in_port,
        "OutInterface": r.out_interface, "OutIP": r.out_ip, "OutSourceIP": r.out_source_ip,
        "OutPort": r.out_port, "Protocol": r.protocol, "Remark": r.remark, "Tag": r.tag,
        "Enabled": r.enabled, "Transparent": r.transparent, "EnginePreference": r.engine_preference})
}

fn site_j(s: &Site) -> J {
    json!({"ID": s.id, "Domain": s.domain, "ListenIP": s.listen_ip, "ListenIface": s.listen_iface,
        "BackendIP": s.backend_ip, "BackendSourceIP": s.backend_source_ip, "BackendHTTP": s.backend_http,
        "BackendHTTPS": s.backend_https, "QUIC": s.quic, "Tag": s.tag, "Enabled": s.enabled,
        "Transparent": s.transparent})
}

fn range_j(r: &PortRange) -> J {
    json!({"ID": r.id, "InInterface": r.in_interface, "InIP": r.in_ip, "StartPort": r.start_port,
        "EndPort": r.end_port, "OutInterface": r.out_interface, "OutIP": r.out_ip,
        "OutSourceIP": r.out_source_ip, "OutStartPort": r.out_start_port, "Protocol": r.protocol,
        "Remark": r.remark, "Tag": r.tag, "Enabled": r.enabled, "Transparent": r.transparent})
}

fn nat_j(n: &EgressNAT) -> J {
    json!({"ID": n.id, "ParentInterface": n.parent_interface, "ChildInterface": n.child_interface,
        "OutInterface": n.out_interface, "OutSourceIP": n.out_source_ip, "Protocol": n.protocol,
        "NATType": n.nat_type, "Enabled": n.enabled})
}

fn v6_j(a: &IPv6Assignment) -> J {
    json!({"ID": a.id, "ParentInterface": a.parent_interface, "TargetInterface": a.target_interface,
        "ParentPrefix": a.parent_prefix, "AssignedPrefix": a.assigned_prefix, "Address": a.address,
        "PrefixLen": a.prefix_len, "Remark": a.remark, "Enabled": a.enabled})
}

fn net_j(n: &ManagedNetwork) -> J {
    json!({"ID": n.id, "Name": n.name, "BridgeMode": n.bridge_mode, "Bridge": n.bridge,
        "BridgeMTU": n.bridge_mtu, "BridgeVLANAware": n.bridge_vlan_aware,
        "UplinkInterface": n.uplink_interface, "IPv4Enabled": n.ipv4_enabled, "IPv4CIDR": n.ipv4_cidr,
        "IPv4Gateway": n.ipv4_gateway, "IPv4PoolStart": n.ipv4_pool_start, "IPv4PoolEnd": n.ipv4_pool_end,
        "IPv4DNSServers": n.ipv4_dns_servers, "IPv6Enabled": n.ipv6_enabled,
        "IPv6ParentInterface": n.ipv6_parent_interface, "IPv6ParentPrefix": n.ipv6_parent_prefix,
        "IPv6AssignmentMode": n.ipv6_assignment_mode, "AutoEgressNAT": n.auto_egress_nat,
        "Remark": n.remark, "Enabled": n.enabled})
}

fn resv_j(r: &ManagedNetworkReservation) -> J {
    json!({"ID": r.id, "ManagedNetworkID": r.managed_network_id, "MACAddress": r.mac_address,
        "IPv4Address": r.ipv4_address, "Remark": r.remark})
}

fn record_j(r: &PluginRecord) -> J {
    json!({"ID": r.id, "PluginID": r.plugin_id, "ResourceID": r.resource_id, "RecordKey": r.record_key,
        "DataJSON": r.data_json, "Enabled": r.enabled, "Revision": r.revision, "CreatedAt": r.created_at,
        "UpdatedAt": r.updated_at})
}

fn state_j(s: &PluginState) -> J {
    json!({"ID": s.id, "PluginID": s.plugin_id, "Enabled": s.enabled, "UpdatedAt": s.updated_at})
}

fn status_j(s: &PluginRuntimeStatus) -> J {
    json!({"ID": s.id, "PluginID": s.plugin_id, "TargetType": s.target_type, "TargetID": s.target_id,
        "Status": s.status, "Revision": s.revision, "AppliedRevision": s.applied_revision,
        "LastError": s.last_error, "UpdatedAt": s.updated_at})
}

fn schema_j(s: &PluginResourceSchemaState) -> J {
    json!({"ID": s.id, "PluginID": s.plugin_id, "ResourceID": s.resource_id,
        "SchemaVersion": s.schema_version, "SchemaDigest": s.schema_digest, "Status": s.status,
        "TransactionID": s.transaction_id, "UpdatedAt": s.updated_at})
}

fn migration_j(m: &PluginResourceMigration) -> J {
    json!({"ID": m.id, "TransactionID": m.transaction_id, "PluginID": m.plugin_id,
        "ResourceID": m.resource_id, "PreviousSchemaExists": m.previous_schema_exists,
        "PreviousSchemaVersion": m.previous_schema_version,
        "PreviousSchemaDigest": m.previous_schema_digest, "RecordsJSON": m.records_json,
        "RuntimeStatusJSON": m.runtime_status_json, "CreatedAt": m.created_at})
}

fn owned_j(o: &PluginOwnedResource) -> J {
    json!({"ID": o.id, "PluginID": o.plugin_id, "ResourceType": o.resource_type,
        "ResourceKey": o.resource_key, "MetadataJSON": o.metadata_json, "CreatedAt": o.created_at,
        "UpdatedAt": o.updated_at})
}

fn nettx_j(t: &PluginNetTransaction) -> J {
    json!({"ID": t.id, "TransactionID": t.transaction_id, "PluginID": t.plugin_id, "Kind": t.kind,
        "StateJSON": t.state_json, "StartedCount": t.started_count, "CreatedAt": t.created_at,
        "UpdatedAt": t.updated_at})
}

fn audit_j(a: &PluginAuditLog) -> J {
    json!({"ID": a.id, "PluginID": a.plugin_id, "Operation": a.operation, "Actor": a.actor,
        "Outcome": a.outcome, "DetailsJSON": a.details_json, "CreatedAt": a.created_at})
}

fn log_j(l: &PluginLog) -> J {
    json!({"ID": l.id, "PluginID": l.plugin_id, "Level": l.level, "Message": l.message,
        "FieldsJSON": l.fields_json, "Event": l.event, "Worker": l.worker, "CreatedAt": l.created_at})
}

fn delivery_j(d: &PluginEventDelivery) -> J {
    json!({"ID": d.id, "DeliveryID": d.delivery_id, "PluginID": d.plugin_id,
        "SubscriptionID": d.subscription_id, "Topic": d.topic, "Sequence": d.sequence,
        "PublishedAt": d.published_at, "SourcePlugin": d.source_plugin, "TargetPlugin": d.target_plugin,
        "ResourceID": d.resource_id, "SchemaVersion": d.schema_version, "PayloadJSON": d.payload_json,
        "Attempts": d.attempts, "MaxAttempts": d.max_attempts, "NextAttemptUnixMS": d.next_attempt_unix_ms,
        "Status": d.status, "LastError": d.last_error, "CreatedAt": d.created_at, "UpdatedAt": d.updated_at})
}

fn op_j(o: &PluginOperation) -> J {
    json!({"ID": o.id, "OperationID": o.operation_id, "PluginID": o.plugin_id,
        "OperationKey": o.operation_key, "Kind": o.kind, "Status": o.status, "Phase": o.phase,
        "InputJSON": o.input_json, "StateJSON": o.state_json, "ResultJSON": o.result_json,
        "ErrorJSON": o.error_json, "Attempts": o.attempts, "Revision": o.revision,
        "NextAttemptUnixMS": o.next_attempt_unix_ms, "CreatedAt": o.created_at, "UpdatedAt": o.updated_at})
}

fn usage_j(u: &PluginRecordStorageUsage) -> J {
    json!({"Records": u.records, "Bytes": u.bytes})
}

fn list<T>(items: Vec<T>, f: fn(&T) -> J) -> J {
    J::Array(items.iter().map(f).collect())
}

fn sorted<T>(mut items: Vec<T>, id: fn(&T) -> i64) -> Vec<T> {
    items.sort_by_key(id);
    items
}

fn rust_store_reads(db: &Db) -> J {
    let mut out = Map::new();
    out.insert("rules".into(), list(sorted(get_rules(db).unwrap(), |r| r.id), rule_j));
    out.insert("sites".into(), list(sorted(get_sites(db).unwrap(), |r| r.id), site_j));
    out.insert("ranges".into(), list(sorted(get_ranges(db).unwrap(), |r| r.id), range_j));
    out.insert("egress_nats".into(), list(sorted(get_egress_nats(db).unwrap(), |r| r.id), nat_j));
    out.insert("ipv6_assignments".into(), list(sorted(get_ipv6_assignments(db).unwrap(), |r| r.id), v6_j));
    out.insert("managed_networks".into(), list(sorted(get_managed_networks(db).unwrap(), |r| r.id), net_j));
    out.insert(
        "managed_network_reservations".into(),
        list(sorted(get_managed_network_reservations(db).unwrap(), |r| r.id), resv_j),
    );
    out.insert("plugin_records".into(), list(get_all_plugin_records(db).unwrap(), record_j));
    out.insert("plugin_states".into(), list(get_plugin_states(db).unwrap(), state_j));
    let mut statuses = Vec::new();
    for id in strings(db, "SELECT DISTINCT plugin_id FROM plugin_runtime_status ORDER BY plugin_id") {
        statuses.extend(get_plugin_runtime_statuses(db, &id[0]).unwrap());
    }
    out.insert("plugin_runtime_status".into(), list(statuses, status_j));
    let mut schemas = Vec::new();
    for p in strings(db, "SELECT plugin_id, resource_id FROM plugin_resource_schemas ORDER BY id") {
        schemas.push(plugin_resource_schema_state_or_nil(db, &p[0], &p[1]).unwrap().unwrap());
    }
    out.insert("plugin_resource_schemas".into(), list(schemas, schema_j));
    out.insert("plugin_resource_migrations".into(), list(get_plugin_resource_migrations(db, "").unwrap(), migration_j));
    out.insert("plugin_owned_resources".into(), list(get_plugin_owned_resources(db, "").unwrap(), owned_j));
    out.insert("plugin_net_transactions".into(), list(get_plugin_net_transactions(db).unwrap(), nettx_j));
    out.insert("plugin_audit_logs".into(), list(get_plugin_audit_logs(db, "", 500, 0).unwrap(), audit_j));
    let mut logs = Vec::new();
    for id in strings(db, "SELECT DISTINCT plugin_id FROM plugin_logs ORDER BY plugin_id") {
        logs.extend(get_plugin_logs(Some(db), &id[0], "", 500, 0).unwrap());
    }
    out.insert("plugin_logs".into(), list(logs, log_j));
    let mut deliveries = Vec::new();
    for p in strings(db, "SELECT plugin_id, delivery_id FROM plugin_event_deliveries ORDER BY id") {
        deliveries.push(get_plugin_event_delivery(Some(db), &p[0], &p[1]).unwrap());
    }
    out.insert("plugin_event_deliveries".into(), list(deliveries, delivery_j));
    out.insert("plugin_operations".into(), list(get_all_plugin_operations(db).unwrap(), op_j));
    out.insert(
        "web_session_revocations".into(),
        json!(strings(db, "SELECT session_id, CAST(expires_unix AS TEXT) FROM web_session_revocations ORDER BY session_id")),
    );

    let mut agg = Map::new();
    let (by_plugin, global) = get_plugin_record_storage_usages(db).unwrap();
    agg.insert(
        "storage_by_plugin".into(),
        J::Object(by_plugin.iter().map(|(k, v)| (k.clone(), usage_j(v))).collect()),
    );
    agg.insert("storage_global".into(), usage_j(&global));
    let mut names = vec!["missing".to_string()];
    names.extend(strings(db, "SELECT DISTINCT plugin_id FROM plugin_operations ORDER BY plugin_id").into_iter().map(|r| r[0].clone()));
    let summaries = plugin_operation_summaries(db, &names, DUMP_NOW_UNIX_MS).unwrap();
    agg.insert(
        "operation_summaries".into(),
        J::Object(
            summaries
                .iter()
                .map(|(k, s)| {
                    (k.clone(), json!({"Total": s.total, "Resumable": s.resumable, "Bytes": s.bytes, "ByStatus": s.by_status}))
                })
                .collect(),
        ),
    );
    let counts = get_managed_network_reservation_counts(db).unwrap();
    // Go returns a nil map (JSON null) when nothing was counted.
    agg.insert(
        "reservation_counts".into(),
        if counts.is_empty() {
            J::Null
        } else {
            J::Object(counts.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
        },
    );
    agg.insert("enabled_sites".into(), json!(count_enabled_sites(db).unwrap()));
    let filter = RuleFilter {
        protocols: ["udp".to_string(), "tcp".to_string()].into_iter().collect(),
        enabled: Some(true),
        ..RuleFilter::default()
    };
    agg.insert("rules_filtered".into(), list(sorted(get_rules_filtered(db, &filter).unwrap(), |r| r.id), rule_j));
    agg.insert(
        "rule_protocols".into(),
        J::Object(
            get_rule_protocol_map_by_ids(db, &[3, 2, 1, 1, -4])
                .unwrap()
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect(),
        ),
    );
    agg.insert(
        "range_meta".into(),
        J::Object(
            get_range_meta_by_ids(db, &[1, 2, 3])
                .unwrap()
                .iter()
                .map(|(k, v)| (k.to_string(), range_j(v)))
                .collect(),
        ),
    );
    let ids: Vec<String> = ["wan_core", "lan_core", "rs_core", "none"].iter().map(|s| s.to_string()).collect();
    agg.insert(
        "records_by_plugins".into(),
        J::Object(
            get_plugin_records_by_plugin_ids(db, &ids, "links")
                .unwrap()
                .into_iter()
                .map(|(k, v)| (k, list(v, record_j)))
                .collect(),
        ),
    );
    let ids: Vec<String> = ["wan_core", "rs_core", "none"].iter().map(|s| s.to_string()).collect();
    agg.insert(
        "owned_by_plugins".into(),
        J::Object(
            get_plugin_owned_resources_by_plugin_ids(db, &ids)
                .unwrap()
                .into_iter()
                .map(|(k, v)| (k, list(v, owned_j)))
                .collect(),
        ),
    );
    let next = next_plugin_event_delivery_time(db, "lan_core", "links").unwrap();
    agg.insert("next_delivery".into(), json!([next.unwrap_or(0), next.is_some()]));
    agg.insert("dead_letters".into(), list(list_dead_plugin_event_deliveries(Some(db), "", 0, 100).unwrap(), delivery_j));
    agg.insert(
        "due_deliveries".into(),
        list(get_due_plugin_event_deliveries(Some(db), "lan_core", "links", DUMP_NOW_UNIX_MS, 100).unwrap(), delivery_j),
    );
    agg.insert("resumable_ops".into(), json!(count_resumable_plugin_operations(db, "wan_core", DUMP_NOW_UNIX_MS).unwrap()));
    agg.insert("log_count".into(), json!(count_plugin_logs(Some(db), "wan_core").unwrap()));
    out.insert("aggregates".into(), J::Object(agg));
    J::Object(out)
}

/// Compares two JSON values and names the first differing path.
fn assert_same(context: &str, go: &J, rust: &J) {
    fn walk(path: &str, a: &J, b: &J) -> Option<String> {
        match (a, b) {
            (J::Object(x), J::Object(y)) => {
                for k in x.keys().chain(y.keys()) {
                    match (x.get(k), y.get(k)) {
                        (Some(p), Some(q)) => {
                            if let Some(d) = walk(&format!("{path}.{k}"), p, q) {
                                return Some(d);
                            }
                        }
                        (p, q) => return Some(format!("{path}.{k}: go={p:?} rust={q:?}")),
                    }
                }
                None
            }
            (J::Array(x), J::Array(y)) => {
                if x.len() != y.len() {
                    return Some(format!("{path}: go has {} items, rust {}", x.len(), y.len()));
                }
                x.iter().zip(y).enumerate().find_map(|(i, (p, q))| walk(&format!("{path}[{i}]"), p, q))
            }
            _ if a == b => None,
            _ => Some(format!("{path}: go={a} rust={b}")),
        }
    }
    if let Some(diff) = walk(context, go, rust) {
        panic!("Go and Rust differ at {diff}");
    }
}

fn without_log(mut dump: J) -> (J, J) {
    let log = dump.as_object_mut().and_then(|o| o.remove("migrate_log")).unwrap_or(J::Null);
    (dump, log)
}

fn log_json(lines: &[String]) -> J {
    json!(lines)
}

fn sorted_log(log: &J) -> Vec<String> {
    let mut lines: Vec<String> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    lines.sort();
    lines
}

/// Every Rust write function, on top of the Go fixture.
fn rust_writes(db: &Db) {
    // Forwarding configuration.
    let r = add_rule(db, &Rule {
        in_interface: "eth2".into(), in_ip: "0.0.0.0".into(), in_port: 2222, out_ip: "192.0.2.40".into(),
        out_port: 22, protocol: "tcp".into(), remark: "ssh «rust» <&>".into(), tag: "rs".into(),
        enabled: true, engine_preference: "auto".into(), ..Rule::default()
    }).unwrap();
    let mut rule = get_rule(db, r).unwrap();
    rule.remark.push_str(" ✓");
    rule.transparent = true;
    update_rule(db, &rule).unwrap();
    set_rule_enabled(db, 2, true).unwrap();
    let doomed = add_rule(db, &Rule { protocol: "udp".into(), ..Rule::default() }).unwrap();
    delete_rule(db, doomed).unwrap();

    let s = add_site(db, &Site {
        domain: "rust.example.com".into(), listen_ip: "0.0.0.0".into(), backend_ip: "192.0.2.41".into(),
        backend_http: 8081, backend_https: 8444, quic: true, tag: "rs".into(), enabled: true, ..Site::default()
    }).unwrap();
    let mut site = get_site(db, s).unwrap();
    site.listen_iface = "eth2".into();
    update_site(db, &site).unwrap();
    set_site_enabled(db, 2, false).unwrap();
    // The unique HTTP domain index rejects a second enabled Example.com.
    let err = add_site(db, &Site { domain: "example.COM".into(), backend_http: 1, enabled: true, ..Site::default() }).unwrap_err();
    assert_eq!(sqlite_unique_constraint_index_name(&err), CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED);
    assert_eq!(
        format!("{err:#}"),
        "constraint failed: UNIQUE constraint failed: index 'ux_sites_http_domain_enabled' (2067)"
    );

    let g = add_range(db, &PortRange {
        in_ip: "0.0.0.0".into(), start_port: 30000, end_port: 30010, out_ip: "192.0.2.42".into(),
        out_start_port: 40000, protocol: "udp".into(), enabled: true, ..PortRange::default()
    }).unwrap();
    let mut range = get_range(db, g).unwrap();
    range.remark = "rust range".into();
    update_range(db, &range).unwrap();
    set_range_enabled(db, 1, true).unwrap();

    let n = add_egress_nat(db, &EgressNAT {
        parent_interface: "vmbr1".into(), out_interface: "eth0".into(), protocol: "tcp".into(),
        nat_type: "symmetric".into(), enabled: true, ..EgressNAT::default()
    }).unwrap();
    let mut nat = get_egress_nat(db, n).unwrap();
    nat.child_interface = "tap200i0".into();
    update_egress_nat(db, &nat).unwrap();
    set_egress_nat_enabled(db, 1, false).unwrap();
    let doomed = add_egress_nat(db, &EgressNAT::default()).unwrap();
    delete_egress_nat(db, doomed).unwrap();

    let a = add_ipv6_assignment(db, &IPv6Assignment {
        parent_interface: "eth0".into(), target_interface: "tap103i0".into(), assigned_prefix: "2001:db8:3::/64".into(),
        prefix_len: 64, enabled: true, ..IPv6Assignment::default()
    }).unwrap();
    let mut v6 = get_ipv6_assignment(db, a).unwrap();
    v6.remark = "rust".into();
    update_ipv6_assignment(db, &v6).unwrap();
    delete_ipv6_assignment(db, 2).unwrap();

    let net = add_managed_network(db, &ManagedNetwork {
        name: "rs-net".into(), bridge_mode: "existing".into(), bridge: "vmbr2".into(), ipv4_enabled: true,
        ipv4_cidr: "198.51.100.1/24".into(), ipv6_assignment_mode: "prefix_64".into(), enabled: true,
        ..ManagedNetwork::default()
    }).unwrap();
    let mut mn = get_managed_network(db, net).unwrap();
    mn.remark = "rust network".into();
    update_managed_network(db, &mn).unwrap();
    set_managed_network_enabled(db, net, false).unwrap();
    let resv = add_managed_network_reservation(db, &ManagedNetworkReservation {
        managed_network_id: net, mac_address: "02:00:00:00:00:01".into(), ipv4_address: "198.51.100.10".into(),
        ..ManagedNetworkReservation::default()
    }).unwrap();
    let mut rv = get_managed_network_reservation(db, resv).unwrap();
    rv.remark = "rust vm".into();
    update_managed_network_reservation(db, &rv).unwrap();
    let err = add_managed_network_reservation(db, &ManagedNetworkReservation {
        managed_network_id: 1, mac_address: " aa:bb:cc:dd:ee:01 ".into(), ..ManagedNetworkReservation::default()
    }).unwrap_err();
    assert_eq!(
        sqlite_unique_constraint_index_name(&err),
        CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC
    );
    delete_managed_network_reservation(db, 2).unwrap();
    let doomed = add_managed_network(db, &ManagedNetwork::default()).unwrap();
    add_managed_network_reservation(db, &ManagedNetworkReservation { managed_network_id: doomed, ..Default::default() }).unwrap();
    delete_managed_network(db, doomed).unwrap();
    assert_eq!(get_managed_networks_by_ids(db, &[net, 1]).unwrap().len(), 2);
    assert_eq!(get_managed_network_reservations_by_managed_network_ids(db, &[1, net]).unwrap().len(), 2);
    assert_eq!(get_managed_network_reservations_by_managed_network_id(db, net).unwrap().len(), 1);

    // Plugin data, in one IMMEDIATE transaction like the app does.
    let tx = db.begin().unwrap();
    let id = add_plugin_record(&tx, &PluginRecord {
        plugin_id: "rs_core".into(), resource_id: "links".into(), record_key: "wan2".into(),
        data_json: r#"{"name":"wan2","note":"é"}"#.into(), enabled: true, ..PluginRecord::default()
    }).unwrap();
    update_plugin_record(&tx, &PluginRecord {
        plugin_id: "rs_core".into(), resource_id: "links".into(), record_key: "wan2".into(),
        data_json: r#"{"name":"wan2","mtu":1400}"#.into(), enabled: false, ..PluginRecord::default()
    }).unwrap();
    rewrite_plugin_record_data(&tx, id, r#"{"name":"wan2","mtu":1400,"rewritten":true}"#).unwrap();
    tx.commit().unwrap();
    delete_plugin_record(db, "lan_core", "__kv", "state").unwrap();
    assert!(is_no_rows(&delete_plugin_record(db, "lan_core", "__kv", "state").unwrap_err()));
    let wan1 = get_plugin_record(db, "wan_core", "links", "wan1").unwrap();
    delete_plugin_records_for_resource(db, "wan_core", "links").unwrap();
    add_plugin_record_exact(db, &wan1).unwrap();
    add_plugin_record_exact(db, &PluginRecord {
        id: 0, plugin_id: "rs_core".into(), resource_id: "links".into(), record_key: "wan3".into(),
        data_json: "{}".into(), enabled: true, ..PluginRecord::default()
    }).unwrap();

    set_plugin_enabled(db, "lan_core", true).unwrap();
    set_plugin_enabled(db, "rs_core", false).unwrap();
    upsert_plugin_runtime_status(db, PluginRuntimeStatus {
        plugin_id: "wan_core".into(), target_type: "resource".into(), target_id: "links".into(),
        status: "pending".into(), applied_revision: 0, ..PluginRuntimeStatus::default()
    }).unwrap();
    upsert_plugin_runtime_status(db, PluginRuntimeStatus {
        plugin_id: "rs_core".into(), target_type: "timer".into(), target_id: "tick".into(),
        applied_revision: 5, ..PluginRuntimeStatus::default()
    }).unwrap();
    mark_plugin_runtime_error(db, "rs_core", "timer", "tick", "boom").unwrap();
    mark_plugin_runtime_applied(db, "lan_core", "resource", "dhcp", 3).unwrap();
    let worker = get_plugin_runtime_status(db, "wan_core", "worker", "main").unwrap();
    delete_plugin_runtime_status(db, "wan_core", "worker", "main").unwrap();
    restore_plugin_runtime_status(db, Some(&worker)).unwrap();
    bump_plugin_resource_pending(db, "rs_core", "links").unwrap();
    delete_plugin_runtime_status_if_exists(db, "rs_core", "hook", "absent").unwrap();
    assert!(plugin_runtime_status_or_nil(db, "rs_core", "hook", "absent").unwrap().is_none());

    upsert_plugin_resource_schema_state(db, PluginResourceSchemaState {
        plugin_id: "rs_core".into(), resource_id: "links".into(), schema_version: 3,
        schema_digest: "sha256:rs".into(), ..PluginResourceSchemaState::default()
    }).unwrap();
    upsert_plugin_resource_schema_state(db, PluginResourceSchemaState {
        plugin_id: "wan_core".into(), resource_id: "links".into(), schema_version: 3,
        schema_digest: "sha256:abc3".into(), status: "active".into(), ..PluginResourceSchemaState::default()
    }).unwrap();
    let err = ensure_plugin_resource_mutation_allowed(db, "lan_core", "dhcp").unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin resource migration is pending: lan_core/dhcp");
    assert!(is_plugin_resource_migration_pending(&err));
    ensure_plugin_resource_mutation_allowed_for_transaction(db, "lan_core", "dhcp", "0123456789abcdef0123456789abcdef").unwrap();
    ensure_plugin_resource_mutation_allowed(db, "rs_core", "links").unwrap();
    delete_plugin_resource_migrations(db, "0123456789abcdef0123456789abcdef").unwrap();
    add_plugin_resource_migration(db, &PluginResourceMigration {
        transaction_id: "abababababababababababababababab".into(), plugin_id: "rs_core".into(),
        resource_id: "links".into(), previous_schema_exists: true, previous_schema_version: 2,
        previous_schema_digest: "sha256:prev".into(),
        records_json: r#"[{"ID":4,"PluginID":"rs_core","ResourceID":"links","RecordKey":"wan2","DataJSON":"{}","Enabled":true,"Revision":2,"CreatedAt":"","UpdatedAt":""}]"#.into(),
        runtime_status_json: String::new(), ..PluginResourceMigration::default()
    }).unwrap();
    delete_plugin_resource_schema_state(db, "lan_core", "dhcp").unwrap();

    add_plugin_owned_resource(db, &PluginOwnedResource {
        plugin_id: "rs_core".into(), resource_type: "net.addr".into(), resource_key: "veerwan2/198.51.100.2/24".into(),
        metadata_json: r#"{"boot_id":"b2"}"#.into(), ..PluginOwnedResource::default()
    }).unwrap();
    update_plugin_owned_resource(db, "rs_core", "net.addr", "veerwan2/198.51.100.2/24", r#"{"boot_id":"b3"}"#).unwrap();
    delete_plugin_owned_resource(db, "wan_core", "net.link", "ns0/veerwan1").unwrap();
    assert!(plugin_owned_resource_or_nil(db, "net.link", "ns0/veerwan1").unwrap().is_none());

    add_plugin_net_transaction(db, &PluginNetTransaction {
        transaction_id: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd".into(), plugin_id: "rs_core".into(), kind: "neighbor".into(),
        state_json: r#"{"version":1,"entries":[]}"#.into(), ..PluginNetTransaction::default()
    }).unwrap();
    update_plugin_net_transaction_state(db, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", r#"{"version":2,"boot_id":"b3","entries":[]}"#).unwrap();
    update_plugin_net_transaction_started(db, "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd", 2).unwrap();
    delete_plugin_net_transaction(db, "fedcba9876543210fedcba9876543210").unwrap();

    add_plugin_audit_log(Some(db), PluginAuditLog {
        plugin_id: "rs_core".into(), operation: "plugin.install".into(), outcome: "ok".into(), ..PluginAuditLog::default()
    }).unwrap();
    add_plugin_logs(Some(db), &[
        PluginLog { plugin_id: "rs_core".into(), level: "info".into(), message: "hello «rs»".into(), ..PluginLog::default() },
        PluginLog {
            plugin_id: "wan_core".into(), level: "debug".into(), message: "probe".into(),
            fields_json: r#"{"n":1}"#.into(), event: "probe".into(), worker: "w2".into(),
            created_at: "2026-11-25T11:00:00.5Z".into(), ..PluginLog::default()
        },
    ]).unwrap();

    create_plugin_event_deliveries(Some(db), &[PluginEventDelivery {
        delivery_id: "cccccccccccccccccccccccccccccccc".into(), plugin_id: "lan_core".into(),
        subscription_id: "links".into(), topic: "rs_core.changed".into(), sequence: u64::MAX >> 1,
        published_at: "2026-11-25T11:00:00Z".into(), source_plugin: "rs_core".into(), target_plugin: "lan_core".into(),
        schema_version: 1, payload_json: r#"{"x":"<&>"}"#.into(), max_attempts: 4, next_attempt_unix_ms: 1764068400000,
        ..PluginEventDelivery::default()
    }], 16, 64).unwrap();
    // 4095 ASCII bytes then "ü": the cut keeps only its first byte.
    let long_error = format!(" {}ü tail ", "y".repeat(4095));
    mark_plugin_event_delivery_failure(Some(db), "lan_core", "cccccccccccccccccccccccccccccccc", 1, 1764068401000, true, &long_error).unwrap();
    let retried = retry_dead_plugin_event_delivery(Some(db), "lan_core", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", 1764068402000).unwrap();
    assert_eq!(retried.status, "pending");
    assert!(!delete_dead_plugin_event_delivery(Some(db), "lan_core", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap());
    assert_eq!(get_dead_plugin_event_deliveries(Some(db), "lan_core", 10).unwrap().len(), 1);
    create_plugin_event_deliveries(Some(db), &[PluginEventDelivery {
        delivery_id: "dddddddddddddddddddddddddddddddd".into(), plugin_id: "rs_core".into(),
        subscription_id: "s".into(), topic: "t".into(), published_at: "2026-11-25T11:00:00Z".into(),
        schema_version: 1, payload_json: "true".into(), max_attempts: 1, ..PluginEventDelivery::default()
    }], 16, 64).unwrap();
    assert!(delete_plugin_event_delivery(Some(db), "rs_core", "dddddddddddddddddddddddddddddddd").unwrap());
    // Leave the dead letter with the cut error for Go to read.
    mark_plugin_event_delivery_failure(Some(db), "lan_core", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 2, 1764068403000, false, "again").unwrap();

    add_plugin_operation(db, &PluginOperation {
        operation_id: "0000000000000000000000000000000a".into(), plugin_id: "rs_core".into(), operation_key: "sync".into(),
        kind: "rs.sync".into(), status: "pending".into(), input_json: "null".into(), state_json: "null".into(),
        result_json: "null".into(), error_json: "null".into(), ..PluginOperation::default()
    }).unwrap();
    claim_plugin_operation(db, "rs_core", "0000000000000000000000000000000a", "null", 1, 1764068400000).unwrap();
    let mut op = plugin_operation_by_key(db, "rs_core", "sync").unwrap().unwrap();
    op.phase = "apply".into();
    op.state_json = r#"{"step":2}"#.into();
    checkpoint_plugin_operation(db, &op, 2).unwrap();
    op.status = "completed".into();
    op.result_json = r#"{"ok":true}"#.into();
    transition_plugin_operation(db, &op, 3).unwrap();
    op.kind = "rs.sync2".into();
    op.input_json = r#"{"again":true}"#.into();
    restart_plugin_operation(db, &op, 4).unwrap();
    let mut first = plugin_operation_by_id(db, "wan_core", "00000000000000000000000000000001").unwrap().unwrap();
    first.status = "failed".into();
    first.error_json = r#"{"code":"X"}"#.into();
    transition_plugin_operation(db, &first, 3).unwrap();
    delete_plugin_operation(db, "wan_core", "00000000000000000000000000000001").unwrap();
    let mut second = plugin_operation_by_key(db, "lan_core", "renew").unwrap().unwrap();
    second.input_json = r#"{"$veer_secret":{"v":1}}"#.into();
    rewrite_plugin_operation_payloads(db, &second).unwrap();
    assert!(is_no_rows(&claim_plugin_operation(db, "rs_core", "0000000000000000000000000000000a", "null", 1, 0).unwrap_err()));

    db.exec(
        "INSERT OR REPLACE INTO web_session_revocations (session_id, expires_unix) VALUES (?, ?)",
        &[&"c2Vzc2lvbi1ydXN0", &1764200000i64],
    )
    .unwrap();
}

/// A legacy layout: missing tables/columns, a same-named index with another
/// definition, and duplicates that block two unique indexes.
fn make_legacy(path: &Path) {
    let db = Db::open(&path.to_string_lossy());
    for sql in [
        "CREATE TABLE sites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		domain TEXT NOT NULL DEFAULT '',
		listen_ip TEXT NOT NULL DEFAULT '0.0.0.0',
		listen_iface TEXT NOT NULL DEFAULT '',
		backend_ip TEXT NOT NULL DEFAULT '',
		backend_source_ip TEXT NOT NULL DEFAULT '',
		backend_http INTEGER NOT NULL DEFAULT 0,
		backend_https INTEGER NOT NULL DEFAULT 0,
		tag TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		transparent INTEGER NOT NULL DEFAULT 0
	)",
        "INSERT INTO sites (domain, backend_ip, backend_http) VALUES ('Dup.example', '192.0.2.10', 80), ('dup.example ', '192.0.2.11', 81)",
        "CREATE TABLE rules (id INTEGER PRIMARY KEY AUTOINCREMENT, in_interface TEXT NOT NULL DEFAULT '', in_port INTEGER NOT NULL DEFAULT 0, protocol TEXT NOT NULL DEFAULT 'tcp', enabled INTEGER NOT NULL DEFAULT 1)",
        "INSERT INTO rules (in_interface, in_port) VALUES ('eth0', 80)",
        "CREATE INDEX idx_rules_tag ON rules (in_port)",
        "CREATE TABLE plugin_states (id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT '')",
        "INSERT INTO plugin_states (plugin_id, enabled) VALUES ('p1', 1), ('p1', 0), ('', 1)",
    ] {
        db.exec(sql, &[]).unwrap();
    }
    db.close().unwrap();
}

#[test]
#[ignore = "needs the Go storecompat binary: set VEER_STORE_GOCOMPAT_BIN (see tests/gocompat/main.go.txt)"]
fn go_rust_cross_compatibility() {
    let dir = TempDir::new();

    // 1. Go creates and fills; Rust opens it without changes and reads the same.
    let a = dir.join("a.db");
    run_go("fill", &a);
    let (go_before, go_log) = without_log(run_go("dump", &a));
    assert_eq!(go_log, json!([]), "Go reconciled its own database");
    {
        let (db, log) = rust_init(&a);
        assert!(log.is_empty(), "Rust changed the Go schema: {log:?}");
        assert_same("go-filled", &go_before, &rust_dump(&db));

        // 2. Rust writes through every write function; Go reads the result.
        rust_writes(&db);
        let rust_after = rust_dump(&db);
        db.close().unwrap();
        drop(db);
        let (go_after, go_log) = without_log(run_go("dump", &a));
        assert_eq!(go_log, json!([]), "Go changed the schema of the Rust-written file");
        assert_same("rust-written", &go_after, &rust_after);
        assert_eq!(go_after["schema"], go_before["schema"]);
    }

    // 3. Fresh databases: same sqlite_master text and the same log.
    let f_go = dir.join("fresh-go.db");
    let f_rs = dir.join("fresh-rs.db");
    let (go_fresh, go_fresh_log) = without_log(run_go("dump", &f_go));
    let (db, rs_fresh_log) = rust_init(&f_rs);
    let rs_fresh = rust_dump(&db);
    db.close().unwrap();
    drop(db);
    assert_same("fresh", &go_fresh, &rs_fresh);
    assert_eq!(go_fresh_log, log_json(&rs_fresh_log), "fresh migration logs differ");
    let (go_on_rs, log) = without_log(run_go("dump", &f_rs));
    assert_eq!(log, json!([]), "Go changed a Rust-created database");
    assert_same("go-on-rust-fresh", &go_on_rs, &rs_fresh);
    let (db, log) = rust_init(&f_go);
    assert!(log.is_empty(), "Rust changed a Go-created database: {log:?}");
    db.close().unwrap();

    // 4. Legacy reconciliation gives the same schema, rows and log lines.
    let legacy = dir.path().join("legacy.db");
    make_legacy(&legacy);
    let l_go = dir.join("legacy-go.db");
    let l_rs = dir.join("legacy-rs.db");
    std::fs::copy(&legacy, &l_go).unwrap();
    std::fs::copy(&legacy, &l_rs).unwrap();
    let (go_legacy, go_legacy_log) = without_log(run_go("dump", &l_go));
    let (db, rs_legacy_log) = rust_init(&l_rs);
    let rs_legacy = rust_dump(&db);
    db.close().unwrap();
    assert_same("legacy", &go_legacy, &rs_legacy);
    let mut rs_sorted = rs_legacy_log.clone();
    rs_sorted.sort();
    assert_eq!(sorted_log(&go_legacy_log), rs_sorted, "legacy migration logs differ");
    for line in [
        "db migrate: added column sites.quic",
        "db migrate: added column rules.engine_preference",
        "db migrate: skipped unique index ux_sites_http_domain_enabled due to existing duplicate value \"dup.example\"",
        "db migrate: skipped unique index ux_plugin_states_plugin due to existing duplicate value \"p1\"",
    ] {
        assert!(rs_legacy_log.iter().any(|l| l == line), "missing log line {line:?} in {rs_legacy_log:?}");
    }
    assert!(
        !rs_legacy_log.iter().any(|l| l.contains("idx_rules_tag")),
        "a same-named index must be left alone"
    );
}
