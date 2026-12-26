//! Schema reconciliation, connection setup, SQL error texts and the Go
//! `database/sql` conversions. Ported from the store-level tests in
//! internal/app/db_constraints_test.go and rule_source_ip_test.go, plus
//! Go behaviour measured against the baseline (modernc.org/sqlite).

// The schema of an SQLite file; the file store has none.
#![cfg(feature = "store-sqlite")]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard};

use common::{open_db, TempDir};
use veer_store::*;

/// The log output is process-wide and every `init_db` logs, so the tests in
/// this file run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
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

/// Captures log lines (without the `YYYY/MM/DD HH:MM:SS ` prefix) while
/// `f` runs (the caller holds `serial()`).
fn capture_log<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let buf = LogBuf::default();
    set_log_output(Some(Box::new(buf.clone())));
    let out = f();
    set_log_output(None);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    (out, text.lines().map(|l| l[20..].to_string()).collect())
}

fn index_names(db: &Db) -> Vec<String> {
    query_rows(db, "SELECT name FROM sqlite_master WHERE type = 'index'", &[], |row| row.string(0)).unwrap()
}

fn err_text<T: std::fmt::Debug>(result: anyhow::Result<T>) -> String {
    format!("{:#}", result.unwrap_err())
}

#[test]
fn init_db_creates_constraint_indexes_on_clean_database() {
    let _serial = serial();
    let dir = TempDir::new();
    let (db, log) = capture_log(|| init_db(&dir.join("forward.db")).unwrap());
    let got = index_names(&db);
    for index in SCHEMA_CONSTRAINT_INDEXES {
        assert!(got.iter().any(|n| n == index.name), "missing constraint index {}", index.name);
    }
    for index in SCHEMA_INDEXES {
        assert!(got.iter().any(|n| n == index.name), "missing index {}", index.name);
    }
    // A fresh database logs every index (in list order) and no column.
    let want: Vec<String> = SCHEMA_INDEXES
        .iter()
        .map(|i| format!("db migrate: added index {} on {}", i.name, i.table))
        .chain(SCHEMA_CONSTRAINT_INDEXES.iter().map(|i| format!("db migrate: added unique index {}", i.name)))
        .collect();
    assert_eq!(log, want);
    db.close().unwrap();

    // Opening it again changes and logs nothing.
    let (db, log) = capture_log(|| init_db(&dir.join("forward.db")).unwrap());
    assert!(log.is_empty(), "{log:?}");
    let schema_version = query_row(&db, "PRAGMA schema_version", &[], |row| row.int64(0)).unwrap();
    assert_eq!(schema_version, (SCHEMA.len() + SCHEMA_INDEXES.len() + SCHEMA_CONSTRAINT_INDEXES.len()) as i64);
}

#[test]
fn ensure_constraint_indexes_skips_dirty_duplicate_data() {
    let _serial = serial();
    let dir = TempDir::new();
    let db = Db::open(&format!("{}?_pragma=journal_mode(WAL)", dir.join("forward-schema-only.db")));
    for (table, cols) in SCHEMA {
        ensure_table(&db, table, cols).unwrap();
    }
    db.exec(
        "INSERT INTO sites(domain, enabled, backend_http) VALUES ('Example.com', 1, 8080), ('example.com', 1, 8081)",
        &[],
    )
    .unwrap();
    db.exec(
        "INSERT INTO managed_network_reservations(managed_network_id, mac_address, ipv4_address) VALUES (1, 'AA:BB:CC:DD:EE:FF', '192.0.2.10'), (1, 'aa:bb:cc:dd:ee:ff', '192.0.2.11')",
        &[],
    )
    .unwrap();

    let ((), log) = capture_log(|| ensure_constraint_indexes(&db, SCHEMA_CONSTRAINT_INDEXES).unwrap());
    assert!(!db_index_exists(&db, CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED).unwrap());
    assert!(!db_index_exists(&db, CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC).unwrap());
    assert!(db_index_exists(&db, CONSTRAINT_INDEX_SITES_HTTPS_DOMAIN_ENABLED).unwrap());
    assert!(db_index_exists(&db, CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_IPV4).unwrap());
    for line in [
        r#"db migrate: skipped unique index ux_sites_http_domain_enabled due to existing duplicate value "example.com""#,
        r#"db migrate: skipped unique index ux_managed_network_reservations_network_mac due to existing duplicate value "1:aa:bb:cc:dd:ee:ff""#,
        "db migrate: added unique index ux_sites_https_domain_enabled",
    ] {
        assert!(log.iter().any(|l| l == line), "missing {line:?} in {log:?}");
    }
}

#[test]
fn init_db_migrates_site_quic_default() {
    let _serial = serial();
    let dir = TempDir::new();
    let path = dir.join("legacy-forward.db");
    let legacy = Db::open(&path);
    legacy
        .exec(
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
            &[],
        )
        .unwrap();
    legacy
        .exec(
            "INSERT INTO sites (domain, backend_ip, backend_https) VALUES ('legacy.example.test', '192.0.2.10', 443)",
            &[],
        )
        .unwrap();
    legacy.close().unwrap();

    let (db, log) = capture_log(|| init_db(&path).unwrap());
    let site = get_site(&db, 1).unwrap();
    assert!(!site.quic, "migrated site QUIC = true, want default false");
    assert_eq!(site.backend_https, 443);
    assert!(log.iter().any(|l| l == "db migrate: added column sites.quic"), "{log:?}");
    let sql = query_row(&db, "SELECT sql FROM sqlite_master WHERE name = 'sites'", &[], |row| row.string(0)).unwrap();
    assert!(sql.ends_with(", quic INTEGER NOT NULL DEFAULT 0)"), "{sql}");
}

#[test]
fn unique_constraint_errors_name_expression_indexes() {
    let _serial = serial();
    let (_dir, db) = open_db("constraints.db");
    add_site(
        &db,
        &Site {
            domain: "Example.com".into(),
            listen_ip: "0.0.0.0".into(),
            backend_ip: "192.0.2.10".into(),
            backend_http: 8080,
            enabled: true,
            ..Site::default()
        },
    )
    .unwrap();
    let tx = db.begin().unwrap();
    let err = add_site(
        &tx,
        &Site {
            domain: "example.com".into(),
            listen_ip: "0.0.0.0".into(),
            backend_ip: "192.0.2.11".into(),
            backend_http: 8081,
            enabled: true,
            ..Site::default()
        },
    )
    .unwrap_err();
    assert_eq!(sqlite_unique_constraint_index_name(&err), CONSTRAINT_INDEX_SITES_HTTP_DOMAIN_ENABLED);
    assert_eq!(
        format!("{err:#}"),
        "constraint failed: UNIQUE constraint failed: index 'ux_sites_http_domain_enabled' (2067)"
    );
    assert_eq!(sqlite_error_code(&err), Some(SQLITE_CONSTRAINT_UNIQUE));
    drop(tx);

    let net = add_managed_network(&db, &ManagedNetwork { name: "lab".into(), enabled: true, ..ManagedNetwork::default() }).unwrap();
    add_managed_network_reservation(
        &db,
        &ManagedNetworkReservation {
            managed_network_id: net,
            mac_address: "aa:bb:cc:dd:ee:ff".into(),
            ipv4_address: "192.0.2.10".into(),
            ..ManagedNetworkReservation::default()
        },
    )
    .unwrap();
    let err = add_managed_network_reservation(
        &db,
        &ManagedNetworkReservation {
            managed_network_id: net,
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            ipv4_address: "192.0.2.11".into(),
            ..ManagedNetworkReservation::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        sqlite_unique_constraint_index_name(&err),
        CONSTRAINT_INDEX_MANAGED_NETWORK_RESERVATION_NETWORK_MAC
    );

    // Column-only unique indexes name the columns, not the index.
    let tx_row = PluginNetTransaction { transaction_id: "a".into(), ..PluginNetTransaction::default() };
    add_plugin_net_transaction(&db, &tx_row).unwrap();
    let err = add_plugin_net_transaction(&db, &tx_row).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "constraint failed: UNIQUE constraint failed: plugin_net_transactions.transaction_id (2067)"
    );
    assert_eq!(sqlite_unique_constraint_index_name(&err), "");
    // A wrapped error still maps; a non-SQLite error does not.
    let wrapped = err.context("create");
    assert_eq!(sqlite_error_code(&wrapped), Some(SQLITE_CONSTRAINT_UNIQUE));
    assert_eq!(sqlite_unique_constraint_index_name(&anyhow::anyhow!("index 'x'")), "");
}

#[test]
fn connections_use_the_go_dsn_pragmas() {
    let _serial = serial();
    let dir = TempDir::new();
    let path = dir.join("pragmas.db");
    let db = init_db(&path).unwrap();
    db.set_max_open_conns(1);
    let pragma = |db: &Db, name: &str| {
        query_row(db, &format!("PRAGMA {name}"), &[], |row| row.string(0)).unwrap()
    };
    assert_eq!(pragma(&db, "journal_mode"), "wal");
    assert_eq!(pragma(&db, "busy_timeout"), "5000");
    assert_eq!(pragma(&db, "foreign_keys"), "0");
    assert_eq!(pragma(&db, "synchronous"), "2");
    assert_eq!(pragma(&db, "user_version"), "0");
    db.close().unwrap();

    // A plain sql.Open DSN: no busy handler, foreign keys off, WAL kept.
    let plain = Db::open(&path);
    assert_eq!(pragma(&plain, "busy_timeout"), "0");
    assert_eq!(pragma(&plain, "foreign_keys"), "0");
    assert_eq!(pragma(&plain, "journal_mode"), "wal");
    plain.close().unwrap();
    assert_eq!(err_text(plain.exec("SELECT 1", &[])), "sql: database is closed");
}

#[test]
fn begin_uses_the_dsn_txlock_and_busy_timeout() {
    let _serial = serial();
    let dir = TempDir::new();
    let path = dir.join("locks.db");
    init_db(&path).unwrap().close().unwrap();
    let db = Db::open(&format!("{path}?_pragma=busy_timeout(100)&_txlock=immediate"));
    let tx = db.begin().unwrap();
    add_rule(&tx, &Rule { protocol: "tcp".into(), ..Rule::default() }).unwrap();
    // BEGIN IMMEDIATE takes the write lock, so a second one times out.
    let other = Db::open(&format!("{path}?_pragma=busy_timeout(100)&_txlock=immediate"));
    assert_eq!(err_text(other.begin()), "database is locked (5) (SQLITE_BUSY)");
    drop(tx); // rolls back like Go's deferred tx.Rollback()
    assert!(get_rules(&db).unwrap().is_empty());
    let tx = other.begin().unwrap();
    add_rule(&tx, &Rule { protocol: "udp".into(), ..Rule::default() }).unwrap();
    tx.commit().unwrap();
    assert_eq!(get_rules(&db).unwrap().len(), 1);
    assert_eq!(err_text(Db::open(&format!("{path}?_txlock=bogus")).exec("SELECT 1", &[])), r#"unknown _txlock "bogus""#);
}

#[test]
fn sql_errors_and_scan_conversions_match_go() {
    let _serial = serial();
    let (_dir, db) = open_db("scan.db");
    assert_eq!(err_text(db.exec("SELECT * FROM nope", &[])), "SQL logic error: no such table: nope (1)");
    let int = |q: &str| query_row(&db, q, &[], |row| row.int(0));
    let int64 = |q: &str| query_row(&db, q, &[], |row| row.int64(0));
    let string = |q: &str| query_row(&db, q, &[], |row| row.string(0));
    // Texts measured with database/sql + modernc.org/sqlite v1.46.1.
    assert_eq!(
        err_text(int("SELECT 'abc'")),
        r#"sql: Scan error on column index 0, name "'abc'": converting driver.Value type string ("abc") to a int: invalid syntax"#
    );
    assert_eq!(
        err_text(string("SELECT NULL")),
        r#"sql: Scan error on column index 0, name "NULL": converting NULL to string is unsupported"#
    );
    assert_eq!(
        err_text(query_row(&db, "SELECT -1", &[], |row| row.uint64(0))),
        r#"sql: Scan error on column index 0, name "-1": converting driver.Value type int64 ("-1") to a uint64: invalid syntax"#
    );
    assert_eq!(
        err_text(int("SELECT 1.5")),
        r#"sql: Scan error on column index 0, name "1.5": converting driver.Value type float64 ("1.5") to a int: invalid syntax"#
    );
    assert_eq!(int("SELECT 2.0").unwrap(), 2);
    assert_eq!(string("SELECT 2.0").unwrap(), "2");
    assert_eq!(string("SELECT 1e300").unwrap(), "1e+300");
    assert_eq!(string("SELECT 42").unwrap(), "42");
    assert!(err_text(int("SELECT ' 7'")).ends_with("invalid syntax"));
    assert_eq!(
        err_text(int("SELECT x'414243'")),
        r#"sql: Scan error on column index 0, name "x'414243'": converting driver.Value type []uint8 ("ABC") to a int: invalid syntax"#
    );
    assert_eq!(
        err_text(int64("SELECT 'zz'")),
        r#"sql: Scan error on column index 0, name "'zz'": converting driver.Value type string ("zz") to a int64: invalid syntax"#
    );
    assert_eq!(
        err_text(int64("SELECT 99999999999999999999")),
        r#"sql: Scan error on column index 0, name "99999999999999999999": converting driver.Value type float64 ("1e+20") to a int64: invalid syntax"#
    );
    assert_eq!(err_text(get_rule(&db, 42)), "sql: no rows in result set");
    assert!(is_no_rows(&get_rule(&db, 42).unwrap_err()));
}

#[test]
fn init_db_checks_the_path() {
    let _serial = serial();
    assert_eq!(err_text(init_db("  ")), "database path must not be empty");
    assert_eq!(err_text(init_db("file:forward.db")), "database URI paths are not supported");
    assert_eq!(err_text(init_db("forward.db?mode=ro")), "database URI paths are not supported");
    let dir = TempDir::new();
    let sub = dir.join("sub");
    std::fs::create_dir(&sub).unwrap();
    assert_eq!(err_text(init_db(&sub)), format!("database path is not a regular file: {sub}"));

    // In-memory databases skip the file checks.
    let db = init_db(":memory:").unwrap();
    db.set_max_open_conns(1);
    let id = add_rule(&db, &Rule { protocol: "tcp".into(), ..Rule::default() }).unwrap();
    assert_eq!(get_rule(&db, id).unwrap().protocol, "tcp");
}

#[cfg(unix)]
#[test]
fn init_db_secures_the_files() {
    let _serial = serial();
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = TempDir::new();
    let path = dir.join("forward.db");
    let db = init_db(&path).unwrap();
    add_rule(&db, &Rule::default()).unwrap();
    for name in [path.clone(), format!("{path}-wal"), format!("{path}-shm")] {
        let mode = std::fs::metadata(&name).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name}");
    }
    db.close().unwrap();
    let link = dir.join("link.db");
    symlink(&path, &link).unwrap();
    assert_eq!(err_text(init_db(&link)), format!("database file must not be a symbolic link: {link}"));
}

#[test]
fn rules_filter_and_lookup_by_ids() {
    let _serial = serial();
    let (_dir, db) = open_db("rules.db");
    let mk = |port: i64, protocol: &str, tag: &str, enabled: bool| Rule {
        in_interface: "eth0".into(),
        in_port: port,
        protocol: protocol.into(),
        tag: tag.into(),
        enabled,
        engine_preference: "auto".into(),
        ..Rule::default()
    };
    let a = add_rule(&db, &mk(80, "TCP", "web", true)).unwrap();
    let b = add_rule(&db, &mk(53, "udp", "dns", true)).unwrap();
    let c = add_rule(&db, &mk(443, "tcp", "web", false)).unwrap();
    let filter = RuleFilter {
        protocols: ["tcp".to_string()].into_iter().collect(),
        tags: ["web".to_string()].into_iter().collect(),
        enabled: Some(true),
        ..RuleFilter::default()
    };
    let got: Vec<i64> = get_rules_filtered(&db, &filter).unwrap().iter().map(|r| r.id).collect();
    assert_eq!(got, vec![a]);
    let filter = RuleFilter { in_port: 53, in_interface: "eth0".into(), ..RuleFilter::default() };
    assert_eq!(get_rules_filtered(&db, &filter).unwrap()[0].id, b);
    let mut ids: Vec<i64> = get_enabled_rules_by_ids(&db, &[c, b, a, a, -1]).unwrap().iter().map(|r| r.id).collect();
    ids.sort();
    assert_eq!(ids, vec![a, b]);
    assert!(get_rules_by_ids(&db, &[0, -3]).unwrap().is_empty());
    let meta = get_rule_meta_by_ids(&db, &[c]).unwrap();
    assert_eq!(meta[&c].protocol, "tcp");
    assert_eq!(meta[&c].in_port, 0, "meta reads id, protocol and remark only");
    set_rule_enabled(&db, c, true).unwrap();
    assert_eq!(get_enabled_rules(&db).unwrap().len(), 3);
    // AUTOINCREMENT: ids are never reused.
    delete_rule(&db, c).unwrap();
    assert_eq!(add_rule(&db, &mk(1, "tcp", "", true)).unwrap(), c + 1);
}

#[test]
fn plugin_logs_and_audit_keep_their_retention() {
    let _serial = serial();
    let (_dir, db) = open_db("retention.db");
    let tx = db.begin().unwrap();
    for _ in 0..10_001 {
        add_plugin_audit_log(Some(&tx), PluginAuditLog { operation: "op".into(), ..PluginAuditLog::default() }).unwrap();
    }
    tx.commit().unwrap();
    let count = query_row(&db, "SELECT COUNT(*), MIN(id) FROM plugin_audit_logs", &[], |row| Ok((row.int(0)?, row.int(1)?))).unwrap();
    assert_eq!(count, (10_000, 2));
    let first = &get_plugin_audit_logs(&db, "", 1, 0).unwrap()[0];
    assert_eq!((first.actor.as_str(), first.details_json.as_str()), ("system", "{}"));
    assert_eq!(err_text(get_plugin_audit_logs(&db, "", 501, 0)), "plugin audit limit must be between 1 and 500");

    let batch: Vec<PluginLog> = (0..1_001)
        .map(|i| PluginLog { plugin_id: "p".into(), level: "info".into(), message: format!("m{i}"), ..PluginLog::default() })
        .collect();
    for _ in 0..5 {
        add_plugin_logs(Some(&db), &batch).unwrap();
    }
    assert_eq!(count_plugin_logs(Some(&db), "p").unwrap(), 5_000);
    let newest = &get_plugin_logs(Some(&db), "p", "", 1, 0).unwrap()[0];
    assert_eq!((newest.message.as_str(), newest.fields_json.as_str()), ("m1000", "{}"));
    assert!(newest.created_at.ends_with('Z'));
    assert_eq!(get_plugin_logs(None, "p", "", 1, 0).unwrap(), vec![]);
    assert_eq!(count_plugin_logs(None, "p").unwrap(), 0);
    add_plugin_logs(None, &batch).unwrap();
    add_plugin_audit_log(None, PluginAuditLog::default()).unwrap();
}

#[test]
fn event_delivery_validation_and_error_cut() {
    let _serial = serial();
    let (_dir, db) = open_db("deliveries.db");
    let valid = PluginEventDelivery {
        delivery_id: "0123456789ABCDEF0123456789abcdef".into(),
        plugin_id: "p".into(),
        subscription_id: "s".into(),
        topic: "t".into(),
        published_at: "2026-11-25T10:20:30Z".into(),
        schema_version: 1,
        payload_json: r#"{"a":1}"#.into(),
        max_attempts: 1,
        ..PluginEventDelivery::default()
    };
    for (bad, want) in [
        (PluginEventDelivery { delivery_id: "xyz".into(), ..valid.clone() }, "delivery id is invalid"),
        (PluginEventDelivery { subscription_id: " ".into(), ..valid.clone() }, "identity is invalid"),
        (PluginEventDelivery { published_at: "".into(), ..valid.clone() }, "event metadata is incomplete"),
        (PluginEventDelivery { sequence: 1 << 63, ..valid.clone() }, "delivery policy is invalid"),
        (PluginEventDelivery { payload_json: "{".into(), ..valid.clone() }, "payload is invalid JSON"),
    ] {
        assert_eq!(
            err_text(create_plugin_event_deliveries(Some(&db), &[valid.clone(), bad], 4, 8)),
            format!("plugin event delivery 1: {want}")
        );
    }
    assert_eq!(
        err_text(create_plugin_event_deliveries(Some(&db), &[valid.clone()], 4, 3)),
        "plugin event delivery limits are invalid"
    );
    assert_eq!(
        err_text(create_plugin_event_deliveries(None, &[valid.clone()], 4, 8)),
        "plugin event delivery store is unavailable"
    );
    create_plugin_event_deliveries(Some(&db), &[PluginEventDelivery { sequence: i64::MAX as u64, ..valid.clone() }], 4, 8).unwrap();
    assert_eq!(get_plugin_event_delivery(Some(&db), "p", &valid.delivery_id).unwrap().sequence, i64::MAX as u64);
    assert_eq!(next_plugin_event_delivery_time(&db, "p", "s").unwrap(), Some(0));
    assert_eq!(next_plugin_event_delivery_time(&db, "p", "other").unwrap(), None);

    // The last error is trimmed and cut at 4096 bytes, even inside a rune.
    let long = format!("  {}é tail", "x".repeat(4095));
    mark_plugin_event_delivery_failure(Some(&db), "p", &valid.delivery_id, 1, 5, true, &long).unwrap();
    let raw = query_row(&db, "SELECT hex(last_error), typeof(last_error) FROM plugin_event_deliveries", &[], |row| {
        Ok((row.string(0)?, row.string(1)?))
    })
    .unwrap();
    assert_eq!(raw.1, "text");
    assert_eq!(raw.0, format!("{}C3", "78".repeat(4095)));
    assert_eq!(
        err_text(mark_plugin_event_delivery_failure(Some(&db), "p", &valid.delivery_id, 2, 5, true, "x")),
        "plugin event delivery 0123456789ABCDEF0123456789abcdef is no longer pending"
    );
    assert_eq!(
        err_text(retry_dead_plugin_event_delivery(Some(&db), "p", "00000000000000000000000000000000", 1)),
        "sql: no rows in result set"
    );
    let retried = retry_dead_plugin_event_delivery(Some(&db), "p", &valid.delivery_id, 9).unwrap();
    assert_eq!((retried.attempts, retried.next_attempt_unix_ms, retried.status.as_str()), (0, 9, "pending"));
    assert_eq!(
        err_text(retry_dead_plugin_event_delivery(Some(&db), "p", &valid.delivery_id, 9)),
        "plugin event delivery 0123456789ABCDEF0123456789abcdef is not dead-lettered"
    );
}

#[test]
fn plugin_state_generation_counts_writes() {
    let _serial = serial();
    let (_dir, db) = open_db("states.db");
    let before = plugin_state_generation();
    set_plugin_enabled(&db, "p", false).unwrap();
    set_plugin_enabled(&db, "p", true).unwrap();
    assert!(plugin_state_generation() >= before + 2);
    assert!(get_plugin_state(&db, "p").unwrap().enabled);
    assert_eq!(plugin_state_or_nil(&db, "q").unwrap(), None);
    let before = plugin_state_generation();
    delete_plugin_data(Some(&db), "p").unwrap();
    assert!(plugin_state_generation() > before);
    assert_eq!(plugin_state_or_nil(&db, "p").unwrap(), None);
    add_plugin_net_transaction(&db, &PluginNetTransaction { transaction_id: "t".into(), plugin_id: "p".into(), ..Default::default() }).unwrap();
    assert_eq!(
        err_text(delete_plugin_data(Some(&db), "p")),
        "plugin network recovery is pending; recover owned resources before purging plugin data"
    );
    assert_eq!(err_text(delete_plugin_data(None, "p")), "plugin data store is unavailable");
}
