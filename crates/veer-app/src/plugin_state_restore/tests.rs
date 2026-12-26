//! Restore cases (journal validation); the end-to-end restore tests are in
//! plugin_state_backup/tests.rs with Go's plugin_state_backup_test.go.

use super::*;

#[test]
fn journal_validation_rejects_foreign_targets() {
    let journal = new_plugin_state_restore_journal(&"a".repeat(32), &"b".repeat(64), "/srv/veer/forward.db", "/srv/veer/plugins", "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/payload");
    assert_eq!(journal.items.len(), 4);
    assert_eq!(journal.items[0].candidate, "/srv/veer/.veer-restore-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-plugins-candidate");
    assert_eq!(journal.items[3].target, "/srv/veer/forward.db");
    validate_plugin_state_restore_journal(&journal, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap();
    let err = validate_plugin_state_restore_journal(&journal, "/srv/other/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "restore journal does not match the requested targets");
    let mut bad = journal.clone();
    bad.items.as_vec_mut()[1].phase = "unknown".into();
    let err = validate_plugin_state_restore_journal(&bad, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "restore journal item state has invalid phase");
    let mut bad = journal;
    bad.created_at = "yesterday".into();
    let err = validate_plugin_state_restore_journal(&bad, "/srv/veer/forward.db", "/srv/veer/plugins").unwrap_err();
    assert_eq!(format!("{err:#}"), "invalid restore creation time");
}

#[test]
fn manifest_validation_follows_go() {
    let file = |path: &str| crate::model::PluginStateBackupFile { path: path.into(), sha256: "0".repeat(64), bytes: 1 };
    let manifest = |files: Vec<crate::model::PluginStateBackupFile>| PluginStateBackupManifest { format_version: 1, created_at: "2026-01-01T00:00:00Z".into(), runtime_version: "1.0.0".into(), files: files.into(), host: None };
    assert_eq!(validate_plugin_state_backup_manifest(&manifest(vec![file("database/forward.db"), file("plugins/a/b")])).unwrap().len(), 2);
    let cases = [
        (vec![file("plugins/a")], "backup manifest does not contain database/forward.db"),
        (vec![file("database/forward.db"), file("other/x")], "backup manifest path \"other/x\" is invalid"),
        (vec![file("database/forward.db"), file("plugins/../x")], "backup manifest path \"plugins/../x\" is invalid"),
        (vec![file("database/forward.db"), file("database/forward.db")], "backup manifest path \"database/forward.db\" is duplicated"),
        (vec![], "backup manifest file count is invalid"),
    ];
    for (files, want) in cases {
        let err = validate_plugin_state_backup_manifest(&manifest(files)).unwrap_err();
        assert_eq!(format!("{err:#}"), want);
    }
}

use crate::plugin_package_archive::test_support::{damaged_tar, files_below, gunzip, gzip, header};
use crate::plugin_state_backup::{add_plugin_state_backup_file, valid_backup_entry_name, write_plugin_state_backup_archive};

/// A backup of files of these names, each with its own name as content.
fn backup_of(dir: &crate::db::test_support::TempDir, names: &[&str]) -> Vec<u8> {
    let mut sources = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let file = dir.join(&format!("source-{index}"));
        std::fs::write(&file, name).unwrap();
        add_plugin_state_backup_file(&mut sources, &file, name).unwrap();
    }
    let output = dir.join("made.tar.gz");
    write_plugin_state_backup_archive(&output, &sources, &GoTime::unix(1_780_000_000, 0)).unwrap();
    let data = std::fs::read(&output).unwrap();
    std::fs::remove_file(output).unwrap();
    data
}

fn extract(dir: &crate::db::test_support::TempDir, archive: &[u8]) -> Result<PluginStateBackupManifest> {
    let path = dir.join("backup.tar.gz");
    std::fs::write(&path, archive).unwrap();
    let _ = std::fs::remove_dir_all(dir.0.join("payload"));
    Ok(extract_plugin_state_backup_archive(&path, &dir.join("payload"))?.0)
}

/// A plugin may name a blob or a file like this, and Linux takes it. A
/// package may not have it (plugin_package_archive.rs).
#[test]
fn a_backup_holds_every_name_a_plugin_may_give() {
    for name in ["state/blobs/x/con.blob", "state/files/x/con/aux.srs", "state/files/x/rules/nul", "state/files/x/a/LPT1.", "plugins/x/éé", "state/a b/c:d*"] {
        assert!(valid_backup_entry_name(name), "{name}");
    }
    for name in ["", "/etc/passwd", "state/../x", "state/./x", "state//x", "state/x/", "./state/x", "..", "state\\x", "state/\0", &format!("state/{}", "x".repeat(256))] {
        assert!(!valid_backup_entry_name(name), "{name:?}");
    }
    let dir = crate::db::test_support::TempDir::new();
    // Over 100 bytes, as many of Veer's own are: tar writes these apart.
    let long = format!("state/blobs/{}/{}/{}.blob", "p".repeat(60), "o".repeat(120), "k".repeat(200));
    let names = ["database/forward.db", "plugins/demo/main.txt", long.as_str(), "state/files/demo/lists/aux.srs", "state/files/demo/lists/trailing."];
    let archive = backup_of(&dir, &names);
    // Windows keeps such names only in part.
    if cfg!(unix) {
        let manifest = extract(&dir, &archive).unwrap();
        assert_eq!(manifest.files.iter().map(|file| file.path.as_str()).collect::<Vec<_>>(), names);
        for (name, data) in files_below(&dir.0.join("payload")) {
            assert_eq!(name.as_bytes(), data);
        }
    } else {
        extract(&dir, &backup_of(&dir, &names[..3])).unwrap();
    }
    let file = dir.join("source-0");
    let err = add_plugin_state_backup_file(&mut Vec::new(), &file, "state/x\\y").unwrap_err();
    assert_eq!(format!("{err:#}"), "invalid backup path \"state/x\\\\y\"");
}

/// The tar reader takes a long name into memory: one of 4 GiB, a few MB of
/// upload, is refused for its size before that.
#[test]
fn a_backup_cannot_fill_the_memory_with_a_name() {
    let dir = crate::db::test_support::TempDir::new();
    let valid = gunzip(&backup_of(&dir, &["database/forward.db", "plugins/x/y"]));
    let huge = |kind: u8| [&header("././@LongLink", kind, 4 << 30)[..], &vec![b'a'; 1 << 20]].concat();
    for kind in *b"LKx" {
        let err = extract(&dir, &gzip(&huge(kind))).unwrap_err();
        assert_eq!(format!("{err:#}"), "read backup manifest: tar headers are larger than 65536 bytes");
        // After the entries of a whole backup.
        let end = valid.len() - 1024;
        let err = extract(&dir, &gzip(&[&valid[..end], &huge(kind)].concat())).unwrap_err();
        assert!(format!("{err:#}").contains("tar headers are larger than"), "{err:#}");
    }
}

#[test]
fn a_damaged_backup_is_refused_or_holds_what_its_manifest_says() {
    let dir = crate::db::test_support::TempDir::new();
    let long = format!("state/blobs/{}/{}.blob", "p".repeat(60), "k".repeat(60));
    let names = ["database/forward.db", "plugins/demo/main.txt", long.as_str()];
    let valid = gunzip(&backup_of(&dir, &names));
    let mut taken = 0;
    veer_plugin::testing::fuzz::run("backup archives", 200, |fuzz| {
        let tar = match fuzz.below(6) {
            // The manifest's own text, its size right again.
            0 => {
                let size = usize::from_str_radix(std::str::from_utf8(&valid[124..135]).unwrap(), 8).unwrap();
                let text = fuzz.damaged(&valid[512..512 + size]);
                let rest = &valid[512 + size.next_multiple_of(512)..];
                let padding = vec![0; text.len().next_multiple_of(512) - text.len()];
                [&header(PLUGIN_STATE_BACKUP_MANIFEST_PATH, b'0', text.len() as u64)[..], &text, &padding, rest].concat()
            }
            1 => valid.clone(),
            _ => damaged_tar(fuzz, &valid, &names),
        };
        let archive = if fuzz.one_in(8) { fuzz.damaged(&gzip(&tar)) } else { gzip(&tar) };
        let result = extract(&dir, &archive);
        let files = files_below(&dir.0.join("payload"));
        assert!(files.iter().map(|(_, data)| data.len()).sum::<usize>() <= tar.len());
        if let Ok(manifest) = result {
            taken += 1;
            let mut want: Vec<_> = manifest.files.iter().map(|file| (file.path.clone(), file.bytes, file.sha256.clone())).collect();
            want.sort();
            assert_eq!(files.iter().map(|(name, data)| (name.clone(), data.len() as i64, hex(&Sha256::digest(data)))).collect::<Vec<_>>(), want);
        }
        let beside = std::fs::read_dir(&dir.0).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned());
        assert_eq!(beside.filter(|name| !name.starts_with("source-") && name != "payload").collect::<Vec<_>>(), ["backup.tar.gz"]);
    });
    assert!(taken > 10 || std::env::var("VEER_FUZZ_SEED").is_ok(), "{taken} backups were taken");
}

#[test]
fn a_database_that_would_run_something_is_refused() {
    if veer_store::ENGINE_NAME != "sqlite" {
        return;
    }
    let dir = crate::db::test_support::TempDir::new();
    let path = dir.join("forward.db");
    let changed = |statements: &[&str]| {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{suffix}"));
        }
        let db = crate::db::init_db(&path).unwrap();
        for statement in statements {
            veer_store::RuleStore::exec(&db, statement, &[]).unwrap_or_else(|err| panic!("{statement}: {err:#}"));
        }
        db.close().unwrap();
        validate_plugin_state_sqlite(&path).map_err(|err| format!("{err:#}"))
    };
    assert_eq!(changed(&[]), Ok(()));
    let plain = [
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, a TEXT UNIQUE)",
        "create unique index if not exists notes_a on notes (id, a)",
        "ALTER TABLE rules ADD COLUMN later TEXT DEFAULT '{}'",
        "CREATE TABLE pairs (a TEXT, b TEXT, PRIMARY KEY (a, b), UNIQUE(b))",
        "INSERT INTO pairs VALUES ('x', 'y')",
        "ANALYZE",
    ];
    assert_eq!(changed(&plain), Ok(()));
    let statements = [
        "CREATE VIEW odd AS WITH RECURSIVE c(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM c) SELECT id FROM c",
        "CREATE TRIGGER odd AFTER DELETE ON rules BEGIN INSERT INTO rules (id) VALUES (old.id); END",
        "CREATE VIRTUAL TABLE odd USING fts5(a)",
        "CREATE TABLE odd (a INTEGER, CHECK (length(hex(zeroblob(a))) >= 0))",
        "CREATE TABLE odd (a TEXT, CHECK (a GLOB '*a*a*b'))",
        "CREATE TABLE odd (a TEXT CHECK --KEY\n(a GLOB '*a*a*b'))",
        "CREATE TABLE odd (a INTEGER, b TEXT AS (hex(zeroblob(a))))",
        "CREATE TABLE odd (a INTEGER, b TEXT DEFAULT (hex(randomblob(9))))",
        "CREATE INDEX odd ON rules (id, hex(zeroblob(id)))",
        "CREATE INDEX odd ON rules (protocol GLOB '*a*a*b')",
        "CREATE INDEX odd ON rules (id) WHERE protocol GLOB '*a*a*b'",
        "CREATE UNIQUE INDEX odd ON rules (id, protocol || tag)",
    ];
    for statement in statements {
        // Also with a statement SQLite did not write like this.
        let hidden = [statement, "PRAGMA writable_schema = ON", "UPDATE sqlite_master SET sql = lower(sql) WHERE name = 'odd'"];
        for statements in [&hidden[..1], &hidden] {
            assert_eq!(changed(statements), Err("the database has \"odd\", a view, a trigger, a virtual table or an expression in a table or an index, which Veer never creates".to_string()), "{statements:?}");
        }
    }
}
