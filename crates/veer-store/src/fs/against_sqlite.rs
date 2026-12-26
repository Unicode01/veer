//! The file store against SQLite: every statement runs on both, and both
//! must say the same: rows, their order, counts, numbers, errors.

use std::cell::Cell as Count;

use anyhow::Result;

use crate::sql::{query_rows, ExecResult, GoRow, RuleStore, ToSql, Value};
use crate::*;

/// A store that is two.
struct Both<S: RuleStore, F: RuleStore> {
    sqlite: S,
    fs: F,
    statements: Count<usize>,
}

type Dbs = Both<crate::sqlite::Db, super::Db>;

fn both() -> Dbs {
    let dir = std::env::temp_dir().join(format!("veer-both-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    Both { sqlite: init_db(&path("sqlite.db")).unwrap(), fs: super::init(&path("store.db")).unwrap(), statements: Count::new(0) }
}

impl Dbs {
    fn begin(&self) -> Both<crate::sqlite::Tx, super::Tx> {
        Both { sqlite: self.sqlite.begin().unwrap(), fs: self.fs.begin().unwrap(), statements: Count::new(0) }
    }

    /// The whole of both stores, values with their types.
    fn compare(&self, when: &str) {
        for (table, columns) in SCHEMA {
            let columns = columns.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ");
            let query = format!("SELECT {columns} FROM {table} ORDER BY rowid");
            self.query(&query, &[], &mut |_| Ok(true)).unwrap_or_else(|err| panic!("{when}: {table}: {err:#}"));
        }
    }
}

impl Both<crate::sqlite::Tx, super::Tx> {
    fn commit(self) {
        self.sqlite.commit().unwrap();
        self.fs.commit().unwrap();
    }

    fn rollback(self) {
        self.sqlite.rollback().unwrap();
        self.fs.rollback().unwrap();
    }
}

fn rows(db: &dyn RuleStore, query: &str, args: &[&dyn ToSql]) -> Result<(Vec<String>, Vec<Vec<Value>>), String> {
    let mut names = Vec::new();
    let mut rows = Vec::new();
    db.query(query, args, &mut |row| {
        names = (0..row.column_count()).map(|i| row.column_name(i)).collect();
        rows.push((0..row.column_count()).map(|i| Ok(Value::try_from(row.value(i)?)?)).collect::<Result<Vec<_>>>()?);
        Ok(true)
    })
    .map_err(|err| format!("{err:#}"))?;
    Ok((names, rows))
}

/// Two values that are the same, or two moments both made by `now`.
fn same(a: &Value, b: &Value) -> bool {
    let moment = |v: &Value| match v {
        Value::Text(s) if s.len() >= 19 && s.as_bytes()[4] == b'-' && s.as_bytes()[13] == b':' => Some(s[..10].to_string()),
        _ => None,
    };
    a == b || moment(a).is_some() && moment(a) == moment(b)
}

fn assert_rows(query: &str, sqlite: Vec<Vec<Value>>, mut fs: Vec<Vec<Value>>) {
    let equal = |a: &Vec<Value>, b: &Vec<Value>| a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b));
    assert_eq!(sqlite.len(), fs.len(), "rows of {query}\nsqlite {sqlite:?}\nfs {fs:?}");
    let ordered = query.to_ascii_uppercase().contains("ORDER BY");
    for row in &sqlite {
        // Without ORDER BY the order is SQLite's own affair.
        let at = if ordered { 0 } else { fs.iter().position(|other| equal(row, other)).unwrap_or(0) };
        assert!(equal(row, &fs[at]), "{query}\nsqlite {row:?}\nfs     {:?}", fs[at]);
        fs.remove(at);
    }
}

impl<S: RuleStore, F: RuleStore> RuleStore for Both<S, F> {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        self.statements.set(self.statements.get() + 1);
        let sqlite = self.sqlite.exec(query, args);
        let fs = self.fs.exec(query, args);
        match (&sqlite, &fs) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.rows_affected, b.rows_affected, "rows affected by {query}");
                // After an update SQLite still has the last insert's.
                if a.rows_affected > 0 && query.starts_with("INSERT") && !query.contains("DO UPDATE") {
                    assert_eq!(a.last_insert_id, b.last_insert_id, "last id of {query}");
                }
            }
            (Err(a), Err(b)) => {
                assert_eq!(format!("{a:#}"), format!("{b:#}"), "error of {query}");
                assert_eq!(sqlite_error_code(a), sqlite_error_code(b), "code of {query}");
            }
            _ => panic!("{query}\nsqlite {sqlite:?}\nfs     {fs:?}"),
        }
        fs
    }

    fn query(&self, query: &str, args: &[&dyn ToSql], each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>) -> Result<()> {
        self.statements.set(self.statements.get() + 1);
        match (rows(&self.sqlite, query, args), rows(&self.fs, query, args)) {
            (Ok((names, sqlite)), Ok((fs_names, fs))) => {
                assert_eq!(names, fs_names, "column names of {query}");
                assert_rows(query, sqlite, fs);
            }
            (Err(a), Err(b)) => assert_eq!(a, b, "error of {query}"),
            (a, b) => panic!("{query}\nsqlite {a:?}\nfs     {b:?}"),
        }
        self.fs.query(query, args, each)
    }
}

/// A small xorshift: the tests need variety, not quality.
struct Random(u64);

impl Random {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % below
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.next(from.len())]
    }

    fn chance(&mut self) -> bool {
        self.next(2) == 1
    }
}

/// Both results, as text: the functions' own logic sees the same.
fn told<T: std::fmt::Debug>(result: Result<T>) -> String {
    match result {
        Ok(value) => format!("{value:?}"),
        Err(err) => format!("error {err:#}"),
    }
}

const TEXTS: &[&str] = &["", "a", "A", " a ", "eth0", "vmbr0", "web", "规则", "0.0.0.0", "192.0.2.1", "Tcp", "tcp+udp", "x<&>'\"\\"];
const PLUGINS: &[&str] = &["wan_core", "lan_core", "dns_core"];
const RESOURCES: &[&str] = &["links", "__kv", "__secret"];
const KEYS: &[&str] = &["k1", "k2", "k3", "K1", "é"];
const DOMAINS: &[&str] = &["a.example", "A.Example", " a.example ", "b.example", ""];
const MACS: &[&str] = &["aa:bb:cc:dd:ee:01", "AA:BB:CC:DD:EE:01", "aa:bb:cc:dd:ee:02", ""];

/// Configuration rows: numbered tables, partial unique indexes over
/// expressions.
fn configuration(db: &dyn RuleStore, r: &mut Random) {
    let id = r.next(12) as i64 + 1;
    let text = |r: &mut Random| r.pick(TEXTS).to_string();
    match r.next(22) {
        0 | 1 => {
            let rule = Rule { id, in_interface: text(r), in_ip: text(r), in_port: r.next(70_000) as i64, out_ip: text(r), out_port: r.next(9) as i64, protocol: text(r), remark: text(r), tag: text(r), enabled: r.chance(), transparent: r.chance(), engine_preference: text(r), ..Rule::default() };
            told(if r.chance() { add_rule(db, &rule).map(|_| ()) } else { update_rule(db, &rule) });
        }
        2 => drop(told(delete_rule(db, id))),
        3 => drop(told(set_rule_enabled(db, id, r.chance()))),
        4..=6 => {
            let site = Site { id, domain: r.pick(DOMAINS).into(), listen_ip: text(r), backend_ip: text(r), backend_http: r.next(2) as i64 * 80, backend_https: r.next(2) as i64 * 443, quic: r.chance(), enabled: r.chance(), ..Site::default() };
            told(if r.chance() { add_site(db, &site).map(|_| ()) } else { update_site(db, &site) });
        }
        7 => drop(told(set_site_enabled(db, id, r.chance()))),
        8 => drop(told(delete_site(db, id))),
        9 => {
            let range = PortRange { id, in_ip: text(r), start_port: r.next(100) as i64, end_port: r.next(200) as i64, protocol: text(r), enabled: r.chance(), ..PortRange::default() };
            told(if r.chance() { add_range(db, &range).map(|_| ()) } else { update_range(db, &range) });
        }
        10 => drop(told(if r.chance() { delete_range(db, id) } else { set_range_enabled(db, id, r.chance()) })),
        11 => {
            let nat = EgressNAT { id, parent_interface: text(r), out_interface: text(r), protocol: text(r), nat_type: text(r), enabled: r.chance(), ..EgressNAT::default() };
            told(if r.chance() { add_egress_nat(db, &nat).map(|_| ()) } else { update_egress_nat(db, &nat) });
        }
        12 => drop(told(if r.chance() { delete_egress_nat(db, id) } else { set_egress_nat_enabled(db, id, r.chance()) })),
        13 => {
            let v6 = IPv6Assignment { id, parent_interface: text(r), target_interface: text(r), assigned_prefix: text(r), prefix_len: r.next(128) as i64, enabled: r.chance(), ..IPv6Assignment::default() };
            told(if r.chance() { add_ipv6_assignment(db, &v6).map(|_| ()) } else { update_ipv6_assignment(db, &v6) });
        }
        14 => drop(told(delete_ipv6_assignment(db, id))),
        15 => {
            let net = ManagedNetwork { id, name: text(r), bridge: text(r), ipv4_enabled: r.chance(), ipv4_cidr: text(r), enabled: r.chance(), ..ManagedNetwork::default() };
            told(if r.chance() { add_managed_network(db, &net).map(|_| ()) } else { update_managed_network(db, &net) });
        }
        16 => drop(told(if r.chance() { delete_managed_network(db, id) } else { set_managed_network_enabled(db, id, r.chance()) })),
        17..=19 => {
            let item = ManagedNetworkReservation { id, managed_network_id: r.next(3) as i64, mac_address: r.pick(MACS).into(), ipv4_address: r.pick(&["", "192.0.2.10", " 192.0.2.10", "192.0.2.11"]).into(), remark: text(r) };
            told(if r.chance() { add_managed_network_reservation(db, &item).map(|_| ()) } else { update_managed_network_reservation(db, &item) });
        }
        20 => drop(told(delete_managed_network_reservation(db, id))),
        _ => drop(told(delete_managed_network_reservations_by_managed_network_id(db, r.next(3) as i64))),
    }
}

/// Plugin rows: upserts, unique keys over several columns, revisions.
fn plugins(db: &dyn RuleStore, r: &mut Random, now: i64) {
    let plugin = r.pick(PLUGINS);
    let resource = r.pick(RESOURCES);
    let key = r.pick(KEYS);
    let json = r.pick(&["{}", "null", r#"{"name":"é"}"#, r#"{"$veer_secret":{"v":1}}"#]);
    let operation = r.pick(&["00000000000000000000000000000001", "00000000000000000000000000000002", "00000000000000000000000000000003"]);
    let delivery = r.pick(&["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"]);
    match r.next(34) {
        0..=3 => drop(told(add_plugin_record(db, &PluginRecord { plugin_id: plugin.into(), resource_id: resource.into(), record_key: key.into(), data_json: json.into(), enabled: r.chance(), ..PluginRecord::default() }))),
        4 | 5 => drop(told(update_plugin_record(db, &PluginRecord { plugin_id: plugin.into(), resource_id: resource.into(), record_key: key.into(), data_json: json.into(), enabled: r.chance(), ..PluginRecord::default() }))),
        6 => drop(told(rewrite_plugin_record_data(db, r.next(20) as i64, json))),
        7 => drop(told(delete_plugin_record(db, plugin, resource, key))),
        8 => drop(told(delete_plugin_records_for_resource(db, plugin, resource))),
        9 => drop(told(add_plugin_record_exact(db, &PluginRecord { id: r.next(40) as i64, plugin_id: plugin.into(), resource_id: resource.into(), record_key: key.into(), data_json: json.into(), enabled: true, revision: 7, created_at: "2026-01-02T03:04:05.678Z".into(), updated_at: "2026-01-02T03:04:06.789Z".into() }))),
        10 => drop(told(set_plugin_enabled(db, plugin, r.chance()))),
        11 | 12 => drop(told(upsert_plugin_runtime_status(db, PluginRuntimeStatus { plugin_id: plugin.into(), target_type: "resource".into(), target_id: resource.into(), status: r.pick(&["", "pending", "applied"]).into(), applied_revision: r.next(4) as i64, ..PluginRuntimeStatus::default() }))),
        13 => drop(told(mark_plugin_runtime_error(db, plugin, "resource", resource, "boom"))),
        14 => drop(told(mark_plugin_runtime_applied(db, plugin, "resource", resource, r.next(5) as i64))),
        15 => drop(told(bump_plugin_resource_pending(db, plugin, resource))),
        16 => drop(told(delete_plugin_runtime_status_if_exists(db, plugin, "resource", resource))),
        17 => drop(told(upsert_plugin_resource_schema_state(db, PluginResourceSchemaState { plugin_id: plugin.into(), resource_id: resource.into(), schema_version: r.next(4) as i64 + 1, schema_digest: "d".into(), status: r.pick(&["", "active", "pending"]).into(), transaction_id: r.pick(&["", operation]).into(), ..PluginResourceSchemaState::default() }))),
        18 => drop(told(delete_plugin_resource_schema_state(db, plugin, resource))),
        19 => drop(told(add_plugin_resource_migration(db, &PluginResourceMigration { transaction_id: operation.into(), plugin_id: plugin.into(), resource_id: resource.into(), records_json: "[]".into(), runtime_status_json: "null".into(), ..PluginResourceMigration::default() }))),
        20 => drop(told(delete_plugin_resource_migrations(db, operation))),
        21 => drop(told(add_plugin_owned_resource(db, &PluginOwnedResource { plugin_id: plugin.into(), resource_type: "net.link".into(), resource_key: key.into(), metadata_json: json.into(), ..PluginOwnedResource::default() }))),
        22 => drop(told(update_plugin_owned_resource(db, plugin, "net.link", key, json))),
        23 => drop(told(delete_plugin_owned_resource(db, plugin, "net.link", key))),
        24 => {
            drop(told(add_plugin_net_transaction(db, &PluginNetTransaction { transaction_id: operation.into(), plugin_id: plugin.into(), kind: "route".into(), state_json: json.into(), ..PluginNetTransaction::default() })));
            drop(told(update_plugin_net_transaction_started(db, operation, r.next(3) as i64)));
            drop(told(update_plugin_net_transaction_state(db, operation, json)));
            if r.chance() {
                drop(told(delete_plugin_net_transaction(db, operation)));
            }
        }
        25 => {
            drop(told(add_plugin_audit_log(Some(db), PluginAuditLog { plugin_id: plugin.into(), operation: "op".into(), outcome: "ok".into(), ..PluginAuditLog::default() })));
            let log = |message: &str| PluginLog { plugin_id: plugin.into(), level: "info".into(), message: message.into(), ..PluginLog::default() };
            drop(told(add_plugin_logs(Some(db), &[log("one"), log("two\nlines")])));
            drop(told(set_device_name(db, plugin, r.pick(&["", "one", "two"]))));
        }
        26 | 27 => {
            let item = PluginOperation { operation_id: operation.into(), plugin_id: plugin.into(), operation_key: key.into(), kind: "k".into(), status: r.pick(&["pending", "retry_wait"]).into(), input_json: json.into(), state_json: "null".into(), result_json: "null".into(), error_json: "null".into(), next_attempt_unix_ms: now - 1000 + r.next(2000) as i64, ..PluginOperation::default() };
            drop(told(add_plugin_operation(db, &item)));
            drop(told(claim_plugin_operation(db, plugin, operation, "null", r.next(3) as i64, now)));
        }
        28 => {
            let item = PluginOperation { operation_id: operation.into(), plugin_id: plugin.into(), operation_key: key.into(), kind: "k2".into(), status: r.pick(&["completed", "failed", "pending"]).into(), phase: "p".into(), input_json: json.into(), state_json: json.into(), result_json: json.into(), error_json: "null".into(), ..PluginOperation::default() };
            let revision = r.next(5) as i64;
            drop(told(match r.next(4) {
                0 => checkpoint_plugin_operation(db, &item, revision),
                1 => transition_plugin_operation(db, &item, revision),
                2 => restart_plugin_operation(db, &item, revision),
                _ => rewrite_plugin_operation_payloads(db, &item),
            }));
        }
        29 => drop(told(delete_plugin_operation(db, plugin, operation))),
        30 => {
            drop(told(mark_plugin_event_delivery_failure(Some(db), plugin, delivery, r.next(4) as i64, now, r.chance(), "failed")));
            drop(told(retry_dead_plugin_event_delivery(Some(db), plugin, delivery, now)));
        }
        31 | 32 => deliver(db, plugin, delivery, now),
        _ => {
            drop(told(delete_plugin_event_delivery(Some(db), plugin, delivery)));
            drop(told(delete_dead_plugin_event_delivery(Some(db), plugin, delivery)));
        }
    }
}

/// The insert of `create_plugin_event_deliveries`, which takes the build's
/// `Db`: SQLite's here.
fn deliver(db: &dyn RuleStore, plugin: &str, delivery: &str, now: i64) {
    let query = format!(
        "INSERT INTO plugin_event_deliveries
			 (delivery_id, plugin_id, subscription_id, topic, sequence, published_at, source_plugin,
			  target_plugin, resource_id, schema_version, payload_json, attempts, max_attempts,
			  next_attempt_unix_ms, status, last_error, created_at, updated_at)
			 VALUES (?, ?, 'links', 't', 1, '2026-11-25T10:20:30.5Z', '', '', '', 1, '{{}}', 0, 3, ?, 'pending', '', {PLUGIN_NOW_SQL}, {PLUGIN_NOW_SQL})"
    );
    told(db.exec(&query, &[&delivery, &plugin, &(now - 5)]));
}

/// Every reading function.
fn reads(db: &dyn RuleStore, now: i64) {
    let ids = [3, 1, 1, 7, -4, 12];
    let names: Vec<String> = PLUGINS.iter().map(|name| name.to_string()).chain(["none".to_string()]).collect();
    told(get_rules(db));
    told(get_enabled_rules(db));
    told(get_rules_by_ids(db, &ids));
    told(get_enabled_rules_by_ids(db, &ids));
    told(get_rule_meta_by_ids(db, &ids));
    told(get_rule_protocol_map_by_ids(db, &ids));
    told(get_rule(db, 3));
    for filter in [
        RuleFilter::default(),
        RuleFilter { protocols: ["tcp+udp".to_string(), "Tcp".to_string()].into_iter().collect(), enabled: Some(true), ..RuleFilter::default() },
    ] {
        told(get_rules_filtered(db, &filter));
    }
    told(get_sites(db));
    told(get_enabled_sites(db));
    told(count_enabled_sites(db));
    told(get_site(db, 2));
    told(get_ranges(db));
    told(get_enabled_ranges(db));
    told(get_enabled_ranges_by_ids(db, &ids));
    told(get_range_meta_by_ids(db, &ids));
    told(get_range_protocol_map_by_ids(db, &ids));
    told(get_egress_nats(db));
    told(get_enabled_egress_nats(db));
    told(get_egress_nats_by_ids(db, &ids));
    told(get_egress_nat_protocol_map_by_ids(db, &ids));
    told(get_ipv6_assignments(db));
    told(get_enabled_ipv6_assignments(db));
    told(get_managed_networks(db));
    told(get_enabled_managed_networks(db));
    told(get_managed_networks_by_ids(db, &ids));
    told(get_managed_network_reservations(db));
    told(get_managed_network_reservations_by_managed_network_ids(db, &ids));
    told(get_managed_network_reservations_by_managed_network_id(db, 1));
    told(get_managed_network_reservation_counts(db));
    told(get_all_plugin_records(db));
    told(get_plugin_records_by_plugin_ids(db, &names, "links"));
    told(get_plugin_records_by_resource(db, "__kv"));
    told(get_plugin_record_storage_usages(db));
    told(get_global_plugin_record_storage_usage(db));
    told(get_plugin_states(db));
    told(get_plugin_owned_resources(db, ""));
    told(get_plugin_owned_resources_by_plugin_ids(db, &names));
    told(get_plugin_net_transactions(db));
    told(get_plugin_resource_migrations(db, ""));
    told(get_plugin_audit_logs(db, "", 3, 2));
    told(get_all_plugin_operations(db));
    told(plugin_operation_summaries(db, &names, now));
    told(list_dead_plugin_event_deliveries(Some(db), "", 0, 100));
    told(get_devices(db));
    told(get_dhcpv4_leases(db));
    told(get_device_setting(db, "retention"));
    told(get_device_names(db));
    for plugin in PLUGINS {
        for resource in RESOURCES {
            told(get_plugin_records(db, plugin, resource));
            told(get_plugin_records_page(db, plugin, resource, 2, 1));
            told(count_plugin_records(db, plugin, resource));
            told(plugin_resource_schema_state_or_nil(db, plugin, resource));
            told(ensure_plugin_resource_mutation_allowed(db, plugin, resource));
            told(plugin_runtime_status_or_nil(db, plugin, "resource", resource));
        }
        told(get_plugin_record(db, plugin, "links", "k1"));
        told(get_plugin_record_storage_usage(db, plugin));
        told(get_plugin_runtime_statuses(db, plugin));
        told(plugin_state_or_nil(db, plugin));
        told(get_plugin_owned_resources(db, plugin));
        told(get_plugin_audit_logs(db, plugin, 500, 0));
        told(get_plugin_logs(Some(db), plugin, "", 5, 1));
        told(get_plugin_logs(Some(db), plugin, "info", 5, 0));
        told(count_plugin_logs(Some(db), plugin));
        told(count_plugin_operations(db, plugin));
        told(plugin_operation_status_counts(db, plugin));
        told(count_resumable_plugin_operations(db, plugin, now));
        told(plugin_operation_storage_bytes(db, plugin));
        told(plugin_operation_by_key(db, plugin, "k1"));
        told(get_due_plugin_event_deliveries(Some(db), plugin, "links", now, 100));
        told(next_plugin_event_delivery_time(db, plugin, "links"));
        told(get_dead_plugin_event_deliveries(Some(db), plugin, 10));
        told(count_plugin_event_deliveries(Some(db), plugin, "links", "pending"));
    }
}

#[test]
fn both_engines_say_the_same() {
    let db = both();
    let now = 1_797_600_000_000;
    // More of them when something in the engine changes.
    let seeds = std::env::var("VEER_STORE_SEEDS").ok().and_then(|seeds| seeds.parse().ok()).unwrap_or(5);
    for seed in 1..=seeds {
        let mut r = Random(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
        for round in 0..6 {
            // Half of the rounds in a transaction, some taken back.
            match r.next(4) {
                0 => {
                    let tx = db.begin();
                    for _ in 0..12 {
                        configuration(&tx, &mut r);
                        plugins(&tx, &mut r, now);
                    }
                    reads(&tx, now);
                    tx.rollback();
                }
                1 => {
                    let tx = db.begin();
                    for _ in 0..12 {
                        configuration(&tx, &mut r);
                        plugins(&tx, &mut r, now);
                    }
                    tx.commit();
                }
                _ => {
                    for _ in 0..12 {
                        configuration(&db, &mut r);
                        plugins(&db, &mut r, now);
                    }
                }
            }
            reads(&db, now);
            db.compare(&format!("seed {seed} round {round}"));
        }
        // What is on disk is what is in memory.
        let again = Both { sqlite: crate::sqlite::Db::open(&path_of(&db.sqlite)), fs: super::Db::open(&path_of(&db.fs)), statements: Count::new(0) };
        again.compare(&format!("seed {seed} read again"));
    }
    assert!(db.statements.get() > 3_000, "{} statements", db.statements.get());
}

fn path_of(db: &dyn RuleStore) -> String {
    query_rows(db, "PRAGMA database_list", &[], |row| row.string(2)).unwrap().remove(0)
}

/// Statements the rest of the code has of its own, and ones that go wrong.
#[test]
fn other_statements_say_the_same() {
    let db = both();
    let exec = |query: &str, args: &[&dyn ToSql]| drop(told(db.exec(query, args)));
    let query = |text: &str, args: &[&dyn ToSql]| drop(told(db.query(text, args, &mut |_| Ok(true))));
    for (id, expires) in [("s1", 100i64), ("s2", 200), ("s3", 300), ("s1", 150)] {
        exec("INSERT OR REPLACE INTO web_session_revocations (session_id, expires_unix) VALUES (?, ?)", &[&id, &expires]);
    }
    query("SELECT session_id FROM web_session_revocations WHERE expires_unix > ? ORDER BY session_id", &[&150i64]);
    exec("DELETE FROM web_session_revocations WHERE expires_unix <= ?", &[&150i64]);
    exec("INSERT INTO rules (in_port, protocol) VALUES (?, ?)", &[&"80", &7i64]);
    exec("INSERT INTO rules (in_port, protocol) VALUES (?, ?)", &[&"eighty", &Option::<String>::None]);
    exec("INSERT INTO rules (in_port) VALUES (?)", &[&8.5f64]);
    exec("INSERT INTO rules (in_port) VALUES (?)", &[&9.0f64]);
    exec("INSERT INTO rules (id, in_port) VALUES (?, ?)", &[&9i64, &1i64]);
    exec("INSERT INTO rules (id, in_port) VALUES (?, ?)", &[&9i64, &1i64]);
    exec("INSERT INTO plugin_states (plugin_id) VALUES (?)", &[&"p"]);
    exec("INSERT INTO plugin_states (plugin_id) VALUES (?)", &[&"p"]);
    query("SELECT id FROM rules ORDER BY id LIMIT 1", &[]);
    query("SELECT COUNT(*) FROM rules WHERE in_port = ?", &[&"80"]);
    query("SELECT COUNT(*), COALESCE(SUM(id), 0) FROM sites", &[]);
    query("SELECT name FROM sqlite_master WHERE type = 'table' AND instr(name, 'sqlite_') <> 1 ORDER BY name", &[]);
    query("PRAGMA quick_check(1)", &[]);
    for wrong in [
        "SELECT nope FROM rules",
        "SELECT id FROM nope",
        "INSERT INTO nope (a) VALUES (1)",
        "INSERT INTO rules (nope) VALUES (1)",
        "UPDATE rules SET nope = 1",
    ] {
        assert!(db.sqlite.exec(wrong, &[]).is_err(), "{wrong}");
        assert!(db.fs.exec(wrong, &[]).is_err(), "{wrong}");
    }
    db.compare("other statements");
}
