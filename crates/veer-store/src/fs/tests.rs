//! The file store by itself: what is on disk after a write, a crash, damage
//! and another process's work.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use super::file::Image;
use super::table::{unknown_column, Catalog, TableDef};
use super::*;
use crate::sql::{query_row, query_rows};
use crate::{add_rule, add_site, delete_rule, get_rules, is_no_rows, Rule, Site};

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("veer-fs-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rule(port: i64) -> Rule {
    Rule { in_port: port, protocol: "tcp".into(), ..Rule::default() }
}

fn ports(db: &dyn RuleStore) -> Vec<i64> {
    query_rows(db, "SELECT in_port FROM rules ORDER BY id", &[], |row| row.int64(0)).unwrap()
}

#[test]
fn rows_and_numbers_are_there_after_a_restart() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let db = init(&path).unwrap();
    for port in 1..=3 {
        assert_eq!(add_rule(&db, &rule(port)).unwrap(), port);
    }
    delete_rule(&db, 3).unwrap();
    let before = get_rules(&db).unwrap();
    db.close().unwrap();
    assert_eq!(format!("{:#}", add_rule(&db, &rule(9)).unwrap_err()), "sql: database is closed");

    let db = init(&path).unwrap();
    assert_eq!(get_rules(&db).unwrap(), before);
    // A number is never given twice, also when its row went with the last
    // process.
    assert_eq!(add_rule(&db, &rule(4)).unwrap(), 4);
}

#[test]
fn a_transaction_is_whole_or_not_there() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let db = init(&path).unwrap();
    add_rule(&db, &rule(1)).unwrap();
    let tx = db.begin().unwrap();
    add_rule(&tx, &rule(2)).unwrap();
    add_rule(&tx, &rule(3)).unwrap();
    assert_eq!(ports(&db), [1], "another reader sees what is committed");
    assert_eq!(ports(&tx), [1, 2, 3], "the transaction sees itself");
    drop(tx);
    assert_eq!(ports(&db), [1]);

    let tx = db.begin().unwrap();
    add_rule(&tx, &rule(5)).unwrap();
    // A statement that fails takes only itself back.
    assert!(tx.exec("INSERT INTO rules (id, in_port) VALUES (7, 7), (1, 8)", &[]).is_err());
    tx.commit().unwrap();
    assert_eq!(ports(&db), [1, 5]);
    assert_eq!(ports(&init(&path).unwrap()), [1, 5]);
}

/// Power lost at any byte of the last record: the store is what it was
/// before it, and goes on.
#[test]
fn a_record_cut_off_anywhere_is_not_there() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let db = init(&path).unwrap();
    add_rule(&db, &rule(1)).unwrap();
    let before = std::fs::read(&path).unwrap();
    add_rule(&db, &rule(2)).unwrap();
    let after = std::fs::read(&path).unwrap();
    assert!(after.starts_with(&before));
    for length in before.len()..=after.len() {
        // Cut off, or as long as it should be with what was not written
        // empty.
        for padded in [false, true] {
            let mut bytes = after[..length].to_vec();
            if padded {
                bytes.resize(after.len(), 0);
            }
            std::fs::write(&path, &bytes).unwrap();
            let db = init(&path).unwrap();
            let whole = length == after.len();
            assert_eq!(ports(&db), if whole { vec![1, 2] } else { vec![1] }, "at {length}");
            let last = if whole { 3 } else { 2 };
            assert_eq!(add_rule(&db, &rule(3)).unwrap(), last, "at {length}");
            assert_eq!(ports(&init(&path).unwrap()).last(), Some(&3), "at {length}");
        }
    }
}

/// So does a file that was only just begun.
#[test]
fn a_header_cut_off_is_a_new_store() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    add_rule(&init(&path).unwrap(), &rule(1)).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    for length in 0..20 {
        std::fs::write(&path, &bytes[..length]).unwrap();
        let db = init(&path).unwrap();
        assert_eq!(ports(&db), Vec::<i64>::new(), "at {length}");
        add_rule(&db, &rule(6)).unwrap();
        assert_eq!(ports(&init(&path).unwrap()), [6], "at {length}");
    }
}

#[test]
fn damage_in_the_snapshot_is_an_error() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let copy = dir.path("copy.db");
    let db = init(&path).unwrap();
    for port in 1..=20 {
        add_rule(&db, &rule(port)).unwrap();
    }
    db.exec("VACUUM INTO ?", &[&copy]).unwrap();
    let bytes = std::fs::read(&copy).unwrap();
    assert_eq!(ports(&init(&copy).unwrap()), (1..=20).collect::<Vec<_>>());
    for at in [3, 9, 17, 24, bytes.len() / 2, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0x20;
        std::fs::write(&copy, damaged).unwrap();
        let err = init(&copy).unwrap_err();
        assert_eq!(sqlite_code(&err), Some(NOT_A_DATABASE), "at {at}: {err:#}");
    }
    let quick_check = query_row(&db, "PRAGMA quick_check(1)", &[], |row| row.string(0)).unwrap();
    assert_eq!(quick_check, "ok");
}

fn sqlite_code(err: &anyhow::Error) -> Option<i32> {
    crate::sql::sqlite_error_code(err)
}

#[test]
fn an_sqlite_file_is_named_as_one() {
    let dir = Dir::new();
    let path = dir.path("forward.db");
    let mut bytes = b"SQLite format 3\0".to_vec();
    bytes.resize(4096, 0);
    std::fs::write(&path, &bytes).unwrap();
    let err = format!("{:#}", init(&path).unwrap_err());
    assert!(err.contains("the file is an SQLite database"), "{err}");
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "it is left alone");
    std::fs::write(&path, b"something else entirely").unwrap();
    let err = format!("{:#}", init(&path).unwrap_err());
    assert!(err.contains("the file is not a Veer store"), "{err}");
}

/// Two handles are what two processes are: each with its own idea of the
/// file and its own lock.
#[test]
fn processes_see_each_others_work() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let one = init(&path).unwrap();
    let two = init(&path).unwrap();
    assert_eq!(add_rule(&one, &rule(1)).unwrap(), 1);
    assert_eq!(ports(&two), [1]);
    assert_eq!(add_rule(&two, &rule(2)).unwrap(), 2);
    assert_eq!(ports(&one), [1, 2]);
    // One writes the store whole, time and again; the other follows.
    let long = "x".repeat(3000);
    for port in 3..300 {
        let (writer, reader) = if port % 3 == 0 { (&two, &one) } else { (&one, &two) };
        add_rule(writer, &Rule { remark: long.clone(), ..rule(port) }).unwrap();
        writer.exec("DELETE FROM rules WHERE id < ?", &[&(port - 5)]).unwrap();
        assert_eq!(ports(writer), ports(reader));
    }
    let size = std::fs::metadata(&path).unwrap().len();
    assert!(size < 600_000, "the store was never written whole: {size} bytes");
    assert_eq!(ports(&init(&path).unwrap()), ports(&one));
}

#[test]
fn writers_wait_for_each_other_and_readers_for_nobody() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    init(&path).unwrap().exec("INSERT INTO device_settings (name, value) VALUES ('n', 0)", &[]).unwrap();
    let add = |db: &Db| {
        let tx = db.begin().unwrap();
        let n = query_row(&tx, "SELECT value FROM device_settings WHERE name = 'n'", &[], |row| row.int64(0)).unwrap();
        tx.exec("UPDATE device_settings SET value = ? WHERE name = 'n'", &[&(n + 1)]).unwrap();
        tx.commit().unwrap();
    };
    std::thread::scope(|scope| {
        for _ in 0..3 {
            let db = init(&path).unwrap();
            for _ in 0..2 {
                let db = db.clone();
                scope.spawn(move || (0..25).for_each(|_| add(&db)));
            }
            scope.spawn(move || {
                let mut last = 0;
                for _ in 0..200 {
                    let n = query_row(&db, "SELECT value FROM device_settings WHERE name = 'n'", &[], |row| row.int64(0)).unwrap();
                    assert!(n >= last, "{n} after {last}");
                    last = n;
                }
            });
        }
    });
    let n = query_row(&init(&path).unwrap(), "SELECT value FROM device_settings", &[], |row| row.int64(0)).unwrap();
    assert_eq!(n, 150);
}

#[test]
fn a_writer_gives_up_when_the_other_one_does_not_finish() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let open = || Db::open(&format!("{path}?_pragma=busy_timeout(100)&_txlock=immediate"));
    let (one, two) = (open(), open());
    add_rule(&one, &rule(1)).unwrap();
    let tx = one.begin().unwrap();
    for db in [&one, &two] {
        let err = db.begin().unwrap_err();
        assert_eq!(format!("{err:#}"), "database is locked (5) (SQLITE_BUSY)");
        assert_eq!(ports(db), [1], "reading goes on");
    }
    tx.commit().unwrap();
    two.begin().unwrap().commit().unwrap();
}

/// A file written by a build with more tables and columns keeps them when
/// this one writes it, and its own columns come by name.
#[test]
fn what_a_newer_build_wrote_is_kept() {
    let dir = Dir::new();
    let path = dir.path("store.db");
    let mut newer = Catalog::declared().unwrap();
    let rules = newer.tables.iter().position(|table| table.name == "rules").unwrap();
    let mut def = (*newer.tables[rules]).clone();
    def.columns.insert(3, unknown_column("colour"));
    newer.tables[rules] = Arc::new(TableDef { row_id: None, keys: Vec::new(), ..def });
    newer.tables.push(Arc::new(TableDef::unknown("planets", &["name".to_string()])));
    let mut image = Image::empty(&newer);
    let mut cells = vec![Cell::Null; image.tables[rules].def.columns.len()];
    let column = |name: &str| newer.tables[rules].columns.iter().position(|column| column.name == name).unwrap();
    (cells[column("in_port")], cells[column("colour")], cells[column("protocol")]) = (Cell::Int(80), Cell::text("red"), Cell::text("udp"));
    Arc::make_mut(&mut image.tables[rules]).set(4, Some(cells.into())).unwrap();
    let planets = newer.tables.len() - 1;
    Arc::make_mut(&mut image.tables[planets]).set(1, Some(vec![Cell::text("Mars")].into())).unwrap();
    image.write_snapshot(&mut File::create(&path).unwrap()).unwrap();

    let db = init(&path).unwrap();
    let found = get_rules(&db).unwrap();
    assert_eq!((found[0].id, found[0].in_port, found[0].protocol.as_str()), (4, 80, "udp"));
    // Written again, by the row and whole.
    crate::update_rule(&db, &Rule { id: 4, in_port: 81, protocol: "tcp".into(), ..Rule::default() }).unwrap();
    let copy = dir.path("copy.db");
    db.exec("VACUUM INTO ?", &[&copy]).unwrap();
    for path in [path, copy] {
        let image = Image::load(&File::open(path).unwrap(), &newer).unwrap();
        let row = image.tables[rules].rows.get(&4).unwrap();
        assert_eq!((&row[column("in_port")], &row[column("colour")]), (&Cell::Int(81), &Cell::text("red")));
        assert_eq!(image.tables[planets].rows.get(&1).unwrap()[0], Cell::text("Mars"));
    }
}

#[test]
fn in_memory_there_is_no_file() {
    let db = Db::open(":memory:");
    add_site(&db, &Site { domain: "a.example".into(), ..Site::default() }).unwrap();
    let file = query_row(&db, "PRAGMA database_list", &[], |row| row.string(2)).unwrap();
    assert_eq!(file, "");
    db.exec("PRAGMA query_only = ON", &[]).unwrap();
    let err = add_rule(&db, &rule(1)).unwrap_err();
    assert_eq!(format!("{err:#}"), "attempt to write a readonly database (8)");
    assert!(is_no_rows(&crate::get_rule(&db, 1).unwrap_err()));
}

#[cfg(unix)]
#[test]
fn the_files_are_their_owners() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = Dir::new();
    let path = dir.path("store.db");
    let db = init(&path).unwrap();
    let long = "x".repeat(3000);
    for port in 0..200 {
        add_rule(&db, &Rule { remark: long.clone(), ..rule(port) }).unwrap();
    }
    for name in ["store.db", "store.db-lock"] {
        let mode = std::fs::metadata(dir.path(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    let link = dir.path("link.db");
    symlink(&path, &link).unwrap();
    assert!(init(&link).is_err(), "a link in the store's place is not followed");
}

/// What statements cost: `cargo test --release -- --ignored --nocapture cost`.
#[test]
#[ignore = "prints timings"]
fn cost() {
    let dir = Dir::new();
    println!("file store, in memory");
    cost_of(&Db::open(":memory:"));
    println!("file store");
    cost_of(&init(&dir.path("store.db")).unwrap());
    #[cfg(feature = "store-sqlite")]
    {
        println!("SQLite");
        cost_of(&crate::init_db(&dir.path("sqlite.db")).unwrap());
    }
}

fn cost_of(db: &dyn RuleStore) {
    use crate::{add_plugin_logs, add_plugin_record, get_plugin_records, update_plugin_record, PluginLog, PluginRecord};
    let time = |what: &str, times: usize, f: &mut dyn FnMut(usize)| {
        let from = Instant::now();
        (0..times).for_each(&mut *f);
        println!("{what}: {:.1} us", from.elapsed().as_secs_f64() * 1e6 / times as f64);
    };
    let record = |i: usize| PluginRecord { plugin_id: "p".into(), resource_id: format!("r{}", i % 5), record_key: format!("key-{i}"), data_json: r#"{"a":1,"b":"two"}"#.into(), ..PluginRecord::default() };
    for size in [1_000, 5_000] {
        let from = size / 5;
        for i in from..size {
            add_plugin_record(db, &record(i + size * 10)).unwrap();
            add_rule(db, &rule(i as i64)).unwrap();
        }
        println!("{size} rows");
        time("update a record", 200, &mut |i| update_plugin_record(db, &record(i + from + size * 10)).unwrap());
        time("add a rule", 200, &mut |i| assert!(add_rule(db, &rule(i as i64)).is_ok()));
        time("set a rule", 200, &mut |i| crate::set_rule_enabled(db, i as i64 + 1, true).unwrap());
        time("read a rule", 2000, &mut |i| drop(crate::get_rule(db, i as i64 % 100 + 1)));
        time("read all rules", 20, &mut |_| drop(get_rules(db).unwrap()));
        time("read a fifth of the records", 20, &mut |_| drop(get_plugin_records(db, "p", "r1").unwrap()));
        let logs: Vec<PluginLog> = (0..10).map(|i| PluginLog { plugin_id: "p".into(), level: "info".into(), message: format!("message {i}"), ..PluginLog::default() }).collect();
        time("ten log lines", size / 5, &mut |_| add_plugin_logs(Some(db), &logs).unwrap());
    }
}
