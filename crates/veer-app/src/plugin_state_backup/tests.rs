//! Port of plugin_state_backup_test.go (backup and restore end to end; the
//! CLI cases call the backup/restore commands as Go's
//! `runPluginPackageCLIForTest` did through the plugin CLI, 3c-13's).

use std::collections::BTreeMap;
use std::path::Path;

use sha2::Digest;
use veer_gocompat::json::{self, GoValue};

use super::*;
use crate::model::{PluginStateBackupResult, PluginStateRestoreJournal, PluginStateRestoreStageResult};
use crate::plugin_control_operations::pending::{new_plugin_secret_store, PluginSecretEnvelopeObject};
use crate::plugin_control_operations::{decrypt_plugin_operation_payload, PLUGIN_OPERATION_SECRET_RESOURCE_ID};
use crate::plugin_control_runtime::test_support::{write_test_plugin, TempDir};
use crate::plugin_state_restore::{
    install_plugin_state_restore_item, manage_plugin_state_restore, prepare_plugin_state_restore_item, recover_pending_plugin_state_restore,
    refresh_plugin_state_restore_payload, validate_plugin_state_secret_envelopes, PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX, PLUGIN_STATE_RESTORE_PHASE_APPLYING,
    PLUGIN_STATE_RESTORE_PHASE_FAILED, PLUGIN_STATE_RESTORE_PHASE_STAGED,
};
use crate::plugin_state_restore::pending::{read_plugin_package_json, write_plugin_package_json_atomic};

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// Go `runPluginPackageCLIWithError("restore", args...)`.
fn run_restore_cli(args: &[&str]) -> Result<Vec<u8>> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    crate::plugin_state_restore::run_plugin_state_restore_cli(&args, &mut stdout, &mut stderr)?;
    Ok(stdout)
}

/// Go `runPluginPackageCLIForTest`.
fn run_cli_for_test(command: &str, args: &[&str]) -> Vec<u8> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    let result = match command {
        "backup" => run_plugin_state_backup_cli(&args, &mut stdout, &mut stderr),
        "restore" => crate::plugin_state_restore::run_plugin_state_restore_cli(&args, &mut stdout, &mut stderr),
        other => panic!("unknown plugin command {other}"),
    };
    result.unwrap_or_else(|err| panic!("plugin CLI {command} {args:?}: {err:#} (stderr {})", String::from_utf8_lossy(&stderr)));
    stdout
}

fn json_string(value: &str) -> String {
    String::from_utf8(json::marshal(&value.to_string()).unwrap()).unwrap()
}

/// Go `preparePluginStateBackupFixture`.
fn prepare_plugin_state_backup_fixture(database: &str, plugins_root: &str, marker: &str) {
    std::fs::create_dir_all(paths::dir(database)).unwrap();
    let db = crate::db::init_db(database).unwrap();
    veer_store::RuleStore::exec(&db, "INSERT INTO rules (in_port, out_ip, out_port, remark) VALUES (41000, '192.0.2.10', 41000, ?)", &[&marker]).unwrap();
    veer_store::add_plugin_record(
        &db,
        &veer_store::PluginRecord {
            plugin_id: "state_plugin".into(),
            resource_id: "settings".into(),
            record_key: "default".into(),
            data_json: format!(r#"{{"marker":{}}}"#, json_string(marker)),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    new_plugin_secret_store(Some(&db)).unwrap();
    db.close().unwrap();
    std::fs::create_dir_all(plugins_root).unwrap();
    write_test_plugin(
        Path::new(plugins_root),
        "state_plugin",
        r#"{
  "api_version": "v1",
  "id": "state_plugin",
  "name": "State Plugin",
  "version": "1.0.0",
  "kind": "ui",
  "stability": "stable"
}"#,
    );
    std::fs::write(Path::new(plugins_root).join("state_plugin").join("marker.txt"), marker).unwrap();
    let state_root = format!("{plugins_root}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX);
    std::fs::create_dir_all(Path::new(&state_root).join("trust")).unwrap();
    std::fs::write(Path::new(&state_root).join("fixture.txt"), marker).unwrap();
}

/// Go `addPluginStateBackupOperationFixture`.
fn add_plugin_state_backup_operation_fixture(database: &str, password: &str) {
    let db = crate::db::init_db(database).unwrap();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    const OPERATION_ID: &str = "00000000000000000000000000000001";
    let encrypt = |field: &str, value: &str| -> String {
        String::from_utf8(secrets.encrypt_json("state_plugin", PLUGIN_OPERATION_SECRET_RESOURCE_ID, OPERATION_ID, field, value.as_bytes()).unwrap()).unwrap()
    };
    let operation = veer_store::PluginOperation {
        operation_id: OPERATION_ID.into(),
        plugin_id: "state_plugin".into(),
        operation_key: "backup".into(),
        kind: "router.apply".into(),
        status: "pending".into(),
        input_json: encrypt("input", &format!(r#"{{"password":{}}}"#, json_string(password))),
        state_json: encrypt("state", r#"{"step":1}"#),
        result_json: encrypt("result", "null"),
        error_json: encrypt("error", "null"),
        ..Default::default()
    };
    veer_store::add_plugin_operation(&db, &operation).unwrap();
    db.close().unwrap();
}

/// Go `assertPluginStateBackupFixture`.
fn assert_plugin_state_backup_fixture(database: &str, plugins_root: &str, marker: &str) {
    let db = crate::db::init_db(database).unwrap();
    let remark = veer_store::query_row(&db, "SELECT remark FROM rules ORDER BY id LIMIT 1", &[], |row| row.string(0)).unwrap();
    assert_eq!(remark, marker, "database marker");
    assert!(new_plugin_secret_store(Some(&db)).unwrap().is_some(), "keyring loads");
    db.close().unwrap();
    let plugin_marker = std::fs::read_to_string(Path::new(plugins_root).join("state_plugin").join("marker.txt")).unwrap();
    let state_marker = std::fs::read_to_string(Path::new(&format!("{plugins_root}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX)).join("fixture.txt")).unwrap();
    assert!(plugin_marker == marker && state_marker == marker, "restored markers plugin={plugin_marker:?} state={state_marker:?} want={marker:?}");
}

/// Go `readPluginStateRestoreJournalForTest`.
fn read_journal(path: &str) -> PluginStateRestoreJournal {
    read_plugin_package_json(path).unwrap()
}

fn not_exist(path: &str) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
}

/// Go `preparePluginStateRestoreTest`: a backup of a "restored" fixture
/// staged over an "original" one; (dirs, archive, target db, target
/// plugins, journal).
fn prepare_plugin_state_restore_test() -> (TempDir, TempDir, String, String, String, String) {
    let source_root = TempDir::new();
    let source_db = path(&source_root.0, "forward.db");
    let source_plugins = path(&source_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&source_db, &source_plugins, "restored");
    let archive = path(&source_root.0, "plugin-state.tar.gz");
    run_cli_for_test("backup", &["--database", &source_db, "--plugins-dir", &source_plugins, "--output", &archive]);

    let target_root = TempDir::new();
    let target_db = path(&target_root.0, "forward.db");
    let target_plugins = path(&target_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&target_db, &target_plugins, "original");
    let output = run_cli_for_test("restore", &["--archive", &archive, "--database", &target_db, "--plugins-dir", &target_plugins]);
    let staged: PluginStateRestoreStageResult = json::from_slice(&output).unwrap();
    (source_root, target_root, archive, target_db, target_plugins, staged.journal_path)
}

/// Go TestPluginStateBackupRestoreEndToEnd.
#[test]
fn backup_restore_end_to_end() {
    let source_root = TempDir::new();
    let source_db = path(&source_root.0, "forward.db");
    let source_plugins = path(&source_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&source_db, &source_plugins, "restored");

    let archive = path(&source_root.0, "plugin-state.tar.gz");
    let output = run_cli_for_test("backup", &["--database", &source_db, "--plugins-dir", &source_plugins, "--output", &archive]);
    let backup: PluginStateBackupResult = json::from_slice(&output).unwrap();
    assert!(!backup.archive_sha256.is_empty() && backup.files >= 4 && backup.bytes != 0, "backup result = {backup:?}");

    let target_root = TempDir::new();
    let target_db = path(&target_root.0, "forward.db");
    let target_plugins = path(&target_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&target_db, &target_plugins, "original");
    let stage_output = run_cli_for_test("restore", &["--archive", &archive, "--database", &target_db, "--plugins-dir", &target_plugins]);
    let staged: PluginStateRestoreStageResult = json::from_slice(&stage_output).unwrap();
    assert!(staged.restart_required && staged.archive_sha256 == backup.archive_sha256, "restore stage result = {staged:?}");

    let result = recover_pending_plugin_state_restore(&target_db, &target_plugins).unwrap();
    assert!(result.applied && !result.failed, "restore result = {result:?}");
    assert_plugin_state_backup_fixture(&target_db, &target_plugins, "restored");
    for path in [staged.journal_path.clone(), format!("{target_db}{PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX}")] {
        assert!(not_exist(&path), "restore metadata {path} remains");
    }
}

/// Go TestPluginStateBackupRestorePreservesEncryptedOperation.
#[test]
fn backup_restore_preserves_encrypted_operation() {
    let source_root = TempDir::new();
    let source_db = path(&source_root.0, "forward.db");
    let source_plugins = path(&source_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&source_db, &source_plugins, "restored");
    add_plugin_state_backup_operation_fixture(&source_db, "operation-backup-secret");

    let archive = path(&source_root.0, "plugin-state.tar.gz");
    run_cli_for_test("backup", &["--database", &source_db, "--plugins-dir", &source_plugins, "--output", &archive]);

    let target_root = TempDir::new();
    let target_db = path(&target_root.0, "forward.db");
    let target_plugins = path(&target_root.0, "plugins");
    prepare_plugin_state_backup_fixture(&target_db, &target_plugins, "original");
    run_cli_for_test("restore", &["--archive", &archive, "--database", &target_db, "--plugins-dir", &target_plugins]);
    let result = recover_pending_plugin_state_restore(&target_db, &target_plugins).unwrap();
    assert!(result.applied && !result.failed, "restore encrypted operation result = {result:?}");

    let db = crate::db::init_db(&target_db).unwrap();
    let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
    let operation = veer_store::plugin_operation_by_key(&db, "state_plugin", "backup").unwrap().expect("restored operation");
    let plaintext = decrypt_plugin_operation_payload(&secrets, &operation, "input", &operation.input_json).unwrap();
    assert_eq!(String::from_utf8(plaintext).unwrap(), r#"{"password":"operation-backup-secret"}"#, "restored operation input");
    db.close().unwrap();
}

/// Go `corruptPluginOperationCiphertextForTest`.
fn corrupt_plugin_operation_ciphertext_for_test(value: &str) -> String {
    let mut envelope = PluginSecretEnvelopeObject::default();
    json::unmarshal(value.as_bytes(), &mut envelope).unwrap();
    let secret = envelope.secret.as_mut().expect("operation envelope");
    let mut ciphertext = veer_gocompat::base64::decode_string(&secret.ciphertext).unwrap();
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x01;
    secret.ciphertext = veer_gocompat::base64::encode_to_string(&ciphertext);
    String::from_utf8(json::marshal(&envelope).unwrap()).unwrap()
}

/// Go TestPluginStateRestoreRejectsCorruptOperationCiphertext.
#[test]
fn restore_rejects_corrupt_operation_ciphertext() {
    let root = TempDir::new();
    let database = path(&root.0, "forward.db");
    let plugins_root = path(&root.0, "plugins");
    prepare_plugin_state_backup_fixture(&database, &plugins_root, "corrupt");
    add_plugin_state_backup_operation_fixture(&database, "private");
    let db = crate::db::init_db(&database).unwrap();
    let mut operation = veer_store::plugin_operation_by_key(&db, "state_plugin", "backup").unwrap().expect("stored operation");
    operation.input_json = corrupt_plugin_operation_ciphertext_for_test(&operation.input_json);
    veer_store::rewrite_plugin_operation_payloads(&db, &operation).unwrap();
    db.close().unwrap();
    let err = validate_plugin_state_secret_envelopes(&database, true).unwrap_err();
    assert!(format!("{err:#}").contains("authenticate plugin secret"), "corrupt operation restore validation error = {err:#}");
}

/// Go TestPluginStateRestoreContinuesPartialJournal.
#[test]
fn restore_continues_partial_journal() {
    let (_source, _target, _archive, target_db, target_plugins, journal_path) = prepare_plugin_state_restore_test();
    let mut journal = read_journal(&journal_path);
    refresh_plugin_state_restore_payload(&journal).unwrap();
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLYING.to_string();
    for item in journal.items.as_vec_mut().iter_mut() {
        prepare_plugin_state_restore_item(item).unwrap();
    }
    write_plugin_package_json_atomic(&journal_path, &journal, true).unwrap();
    install_plugin_state_restore_item(&journal_path, &mut journal, 0).unwrap();
    install_plugin_state_restore_item(&journal_path, &mut journal, 1).unwrap();

    let result = recover_pending_plugin_state_restore(&target_db, &target_plugins).unwrap();
    assert!(result.applied && !result.failed, "restore result = {result:?}");
    assert_plugin_state_backup_fixture(&target_db, &target_plugins, "restored");
}

/// Go TestPluginStateRestoreRollsBackPartialApplyWhenStageIsCorrupt.
#[test]
fn restore_rolls_back_partial_apply_when_stage_is_corrupt() {
    let (_source, _target, _archive, target_db, target_plugins, journal_path) = prepare_plugin_state_restore_test();
    let mut journal = read_journal(&journal_path);
    refresh_plugin_state_restore_payload(&journal).unwrap();
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLYING.to_string();
    for item in journal.items.as_vec_mut().iter_mut() {
        prepare_plugin_state_restore_item(item).unwrap();
    }
    write_plugin_package_json_atomic(&journal_path, &journal, true).unwrap();
    install_plugin_state_restore_item(&journal_path, &mut journal, 0).unwrap();
    let staged_archive = paths::join(&journal.stage_root, "backup.tar.gz");
    {
        use std::io::{Seek, SeekFrom};
        let mut file = std::fs::OpenOptions::new().write(true).open(&staged_archive).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"corrupt").unwrap();
    }

    let result = recover_pending_plugin_state_restore(&target_db, &target_plugins).unwrap();
    assert!(result.failed && !result.applied && result.error.contains("SHA256"), "restore result = {result:?}");
    assert_plugin_state_backup_fixture(&target_db, &target_plugins, "original");
    let failed = read_journal(&journal_path);
    assert_eq!(failed.phase, PLUGIN_STATE_RESTORE_PHASE_FAILED, "journal phase");
}

/// Go TestPluginStateBackupRejectsSymlinkSource.
#[test]
fn backup_rejects_symlink_source() {
    let root = TempDir::new();
    let database = path(&root.0, "forward.db");
    let plugins_root = path(&root.0, "plugins");
    prepare_plugin_state_backup_fixture(&database, &plugins_root, "source");
    let plugin_dir = Path::new(&plugins_root).join("state_plugin");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(plugin_dir.join("plugin.json"), plugin_dir.join("linked.json"));
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(plugin_dir.join("plugin.json"), plugin_dir.join("linked.json"));
    if let Err(err) = linked {
        eprintln!("symbolic links unavailable: {err}");
        return;
    }
    let output = path(&root.0, "backup.tar.gz");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let args: Vec<String> = ["--database", &database, "--plugins-dir", &plugins_root, "--output", &output].iter().map(|arg| arg.to_string()).collect();
    let err = run_plugin_state_backup_cli(&args, &mut stdout, &mut stderr).unwrap_err();
    assert!(format!("{err:#}").contains("symbolic link"), "backup symlink error = {err:#}");
}

/// Go TestPluginStateRestoreManagementRetryAndCancel.
#[test]
fn restore_management_retry_and_cancel() {
    let (_source, _target, _archive, target_db, target_plugins, journal_path) = prepare_plugin_state_restore_test();
    let status = manage_plugin_state_restore(&target_db, &target_plugins, true, false, false).unwrap();
    assert!(status.pending && status.phase == PLUGIN_STATE_RESTORE_PHASE_STAGED, "restore status = {status:?}");

    let mut journal = read_journal(&journal_path);
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_FAILED.to_string();
    journal.last_error = "synthetic failure".to_string();
    write_plugin_package_json_atomic(&journal_path, &journal, true).unwrap();
    let retry = manage_plugin_state_restore(&target_db, &target_plugins, false, true, false).unwrap();
    assert!(retry.retry_staged && retry.phase == PLUGIN_STATE_RESTORE_PHASE_STAGED, "restore retry = {retry:?}");
    let result = recover_pending_plugin_state_restore(&target_db, &target_plugins).unwrap();
    assert!(result.applied, "retried restore result = {result:?}");

    let (_source2, _target2, _archive2, cancel_db, cancel_plugins, cancel_journal) = prepare_plugin_state_restore_test();
    let cancelled = manage_plugin_state_restore(&cancel_db, &cancel_plugins, false, false, true).unwrap();
    assert!(cancelled.cancelled && !cancelled.pending, "restore cancel = {cancelled:?}");
    assert!(not_exist(&cancel_journal), "cancelled restore journal remains");
}

/// The CLI's argument rules.
#[test]
fn cli_argument_errors() {
    let root = TempDir::new();
    let err = run_restore_cli(&["--database", "x.db"]).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin restore requires --archive, --status, --retry, or --cancel");
    let err = run_restore_cli(&["--status", "--cancel"]).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin restore accepts exactly one of --archive, --status, --retry, or --cancel");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let err = run_plugin_state_backup_cli(&["--database".to_string(), path(&root.0, "x.db")], &mut stdout, &mut stderr).unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin backup requires --output and no positional arguments");
    // No database: Go's Lstat error.
    let err = run_plugin_state_backup_cli(&["--database".to_string(), path(&root.0, "missing.db"), "--output".to_string(), path(&root.0, "b.tar.gz")], &mut stdout, &mut stderr)
        .unwrap_err();
    assert!(format!("{err:#}").starts_with("lstat "), "{err:#}");
}

// ---- cross-version interop with Go (tests/gocompat/plugin_state_interop_test.go.txt) ----

const INTEROP_PASSWORD: &str = "operation-interop-secret";

/// Every directory ("rel/" = "dir") and file (its SHA256) under root, as
/// the Go side lists them.
fn interop_tree(root: &str) -> BTreeMap<String, GoValue> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, GoValue>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let rel = entry.path().strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
            if entry.file_type().unwrap().is_dir() {
                out.insert(format!("{rel}/"), GoValue::String("dir".into()));
                walk(base, &entry.path(), out);
            } else {
                let data = std::fs::read(entry.path()).unwrap();
                out.insert(rel, GoValue::String(hex(&sha2::Sha256::digest(&data))));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(Path::new(root), Path::new(root), &mut out);
    out
}

/// The Rust half of Go's TestRIIRPluginStateInterop (same environment):
/// RIIR_STATE_MODE=backup writes $RIIR_STATE_DIR/rust-backup.tar.gz;
/// RIIR_STATE_MODE=restore restores $RIIR_STATE_ARCHIVE over an "original"
/// fixture and writes $RIIR_STATE_DIR/$RIIR_STATE_OUT.json, which must
/// equal what Go writes for the same archive.
#[test]
#[ignore = "interop: run with RIIR_STATE_DIR and RIIR_STATE_MODE against the Go side"]
fn state_backup_interop_with_go() {
    let Ok(dir) = std::env::var("RIIR_STATE_DIR") else { return };
    let dir = Path::new(&dir);
    match std::env::var("RIIR_STATE_MODE").unwrap_or_default().as_str() {
        "backup" => {
            let source = dir.join("rust-source");
            let (database, plugins) = (path(&source, "forward.db"), path(&source, "plugins"));
            prepare_plugin_state_backup_fixture(&database, &plugins, "restored");
            add_plugin_state_backup_operation_fixture(&database, INTEROP_PASSWORD);
            create_plugin_state_backup(&database, &plugins, &path(dir, "rust-backup.tar.gz"), true).unwrap();
        }
        "restore" => {
            let name = std::env::var("RIIR_STATE_OUT").unwrap();
            let target = dir.join(&name);
            let (database, plugins) = (path(&target, "forward.db"), path(&target, "plugins"));
            prepare_plugin_state_backup_fixture(&database, &plugins, "original");
            crate::plugin_state_restore::stage_plugin_state_restore(&std::env::var("RIIR_STATE_ARCHIVE").unwrap(), &database, &plugins).unwrap();
            let result = recover_pending_plugin_state_restore(&database, &plugins).unwrap();
            assert!(result.applied && !result.failed, "restore = {result:?}");
            assert_plugin_state_backup_fixture(&database, &plugins, "restored");
            let db = crate::db::init_db(&database).unwrap();
            let remarks = veer_store::query_rows(&db, "SELECT remark FROM rules ORDER BY id", &[], |row| Ok(GoValue::String(row.string(0)?))).unwrap();
            let records: Vec<GoValue> = veer_store::get_all_plugin_records(&db)
                .unwrap()
                .into_iter()
                .map(|record| {
                    GoValue::Object(BTreeMap::from([
                        ("plugin_id".to_string(), GoValue::String(record.plugin_id)),
                        ("resource_id".to_string(), GoValue::String(record.resource_id)),
                        ("record_key".to_string(), GoValue::String(record.record_key)),
                        ("data_json".to_string(), GoValue::String(record.data_json)),
                        ("enabled".to_string(), GoValue::Bool(record.enabled)),
                        ("revision".to_string(), GoValue::Int(record.revision)),
                    ]))
                })
                .collect();
            let secrets = new_plugin_secret_store(Some(&db)).unwrap().unwrap();
            let operation = veer_store::plugin_operation_by_key(&db, "state_plugin", "backup").unwrap().expect("restored operation");
            let plaintext = String::from_utf8(decrypt_plugin_operation_payload(&secrets, &operation, "input", &operation.input_json).unwrap()).unwrap();
            assert!(plaintext.contains(INTEROP_PASSWORD), "operation input = {plaintext}");
            db.close().unwrap();
            let key = std::fs::read(format!("{database}{}", crate::plugin_control_operations::pending::PLUGIN_SECRET_KEY_FILE_SUFFIX)).unwrap();
            let mut names: Vec<GoValue> = std::fs::read_dir(&target).unwrap().map(|entry| GoValue::String(entry.unwrap().file_name().to_string_lossy().into_owned())).collect();
            names.sort_by_key(|name| match name {
                GoValue::String(name) => name.clone(),
                _ => String::new(),
            });
            let out = GoValue::Object(BTreeMap::from([
                ("rules".to_string(), GoValue::Array(remarks)),
                ("records".to_string(), GoValue::Array(records)),
                (
                    "operation".to_string(),
                    GoValue::Object(BTreeMap::from([
                        ("id".to_string(), GoValue::String(operation.operation_id.clone())),
                        ("kind".to_string(), GoValue::String(operation.kind.clone())),
                        ("status".to_string(), GoValue::String(operation.status.clone())),
                        ("input".to_string(), GoValue::String(plaintext)),
                        ("input_json".to_string(), GoValue::String(operation.input_json.clone())),
                    ])),
                ),
                ("plugins".to_string(), GoValue::Object(interop_tree(&plugins))),
                ("state".to_string(), GoValue::Object(interop_tree(&format!("{plugins}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX)))),
                ("key_sha256".to_string(), GoValue::String(hex(&sha2::Sha256::digest(&key)))),
                ("entries".to_string(), GoValue::Array(names)),
            ]));
            let mut data = json::marshal_indent(&out, "", " ").unwrap();
            data.push(b'\n');
            std::fs::write(dir.join(format!("{name}.json")), data).unwrap();
        }
        other => panic!("RIIR_STATE_MODE must be backup or restore, not {other:?}"),
    }
}
