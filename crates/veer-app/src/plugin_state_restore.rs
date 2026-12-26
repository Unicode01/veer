//! Port of internal/app/plugin_state_restore.go: `veer plugin restore`.
//! A backup archive is staged next to the database (extracted and
//! validated: manifest, SHA-256 of every entry, SQLite integrity, keyring,
//! secret envelopes) with a journal `<db>.veer-restore.json`; the next
//! daemon start applies it before the database is opened, item by item
//! (plugins directory, package state, keyring, database), each through
//! journaled candidate/backup renames, and rolls everything back when a
//! step fails. `--status`, `--retry` and `--cancel` manage the request.
//!
//! The journal, its paths and phases are a contract with the Go daemon: a
//! restore Go staged applies under Rust and the other way round.

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::json::{self, GoValue};
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::model::{
    PluginStateBackupFile, PluginStateBackupManifest, PluginStateRestoreCommandResult, PluginStateRestoreItem, PluginStateRestoreJournal,
    PluginStateRestoreStageResult,
};
use crate::plugin_secrets::{PLUGIN_SECRET_ENVELOPE_FIELD, PLUGIN_SECRET_KEYRING_MAX_BYTES, PLUGIN_SECRET_KEY_FILE_SUFFIX};
use crate::plugin_paths::path_within_root;
use crate::plugin_runtime::DEFAULT_PLUGINS_DIR;
use crate::plugin_state_backup::pending::{write_plugin_package_cli_json, PLUGIN_PACKAGE_STATE_SUFFIX};
use crate::plugin_state_backup::{
    bounded_regular_file_exists, copy_plugin_state_backup_file, fsx, hex, paths, valid_backup_entry_name, PLUGIN_STATE_BACKUP_FORMAT_VERSION,
    PLUGIN_STATE_BACKUP_MANIFEST_PATH, PLUGIN_STATE_BACKUP_MAX_ENTRIES, PLUGIN_STATE_BACKUP_MAX_FILE_BYTES, PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES,
};

pub const PLUGIN_STATE_RESTORE_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX: &str = ".veer-restore.json";
pub const PLUGIN_STATE_RESTORE_STAGE_PREFIX: &str = ".veer-restore-";
pub const PLUGIN_STATE_RESTORE_MANIFEST_MAX: i64 = 8 << 20;
pub const PLUGIN_STATE_RESTORE_ARCHIVE_MAX_OVER: i64 = 64 << 20;

pub const PLUGIN_STATE_RESTORE_PHASE_STAGED: &str = "staged";
pub const PLUGIN_STATE_RESTORE_PHASE_APPLYING: &str = "applying";
pub const PLUGIN_STATE_RESTORE_PHASE_APPLIED: &str = "applied";
pub const PLUGIN_STATE_RESTORE_PHASE_FAILED: &str = "failed";

pub const PLUGIN_STATE_RESTORE_ITEM_PENDING: &str = "pending";
pub const PLUGIN_STATE_RESTORE_ITEM_PREPARED: &str = "prepared";
pub const PLUGIN_STATE_RESTORE_ITEM_BACKING_UP: &str = "backing_up";
pub const PLUGIN_STATE_RESTORE_ITEM_BACKED_UP: &str = "backed_up";
pub const PLUGIN_STATE_RESTORE_ITEM_INSTALLING: &str = "installing";
pub const PLUGIN_STATE_RESTORE_ITEM_INSTALLED: &str = "installed";

const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";

/// Go `pluginStateRestoreStartupResult`: what the start-up step reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginStateRestoreStartupResult {
    pub id: String,
    pub applied: bool,
    pub failed: bool,
    pub error: String,
}

fn journal_path_of(database: &str) -> String {
    format!("{database}{PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX}")
}

fn lstat_missing(path: &str) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", path, &err))),
        Ok(_) => Ok(false),
    }
}

/// Go `runPluginStateRestoreCLI`: `veer plugin restore --archive <file>`
/// or one of `--status`, `--retry`, `--cancel`.
pub fn run_plugin_state_restore_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin restore");
    flags.string("archive", "", "Veer plugin state backup .tar.gz");
    flags.string("database", "forward.db", "Veer SQLite database path");
    flags.string("plugins-dir", DEFAULT_PLUGINS_DIR, "managed plugins directory");
    flags.bool("status", false, "show the pending restore request");
    flags.bool("retry", false, "retry a failed restore request on next startup");
    flags.bool("cancel", false, "cancel a staged or failed restore request");
    if let Err(err) = flags.parse(args, stderr) {
        return match err {
            veer_gocompat::flag::ParseError::Help => Ok(()),
            veer_gocompat::flag::ParseError::Invalid(message) => Err(anyhow!("{message}")),
        };
    }
    if flags.narg() != 0 {
        return Err(anyhow!("plugin restore does not accept positional arguments"));
    }
    let mut database = flags.get_string("database");
    let mut plugins_dir = flags.get_string("plugins-dir");
    crate::plugin_state_backup::pending::apply_install_state_defaults(&flags, &mut database, &mut plugins_dir, stderr);
    let (status, retry, cancel) = (flags.get_bool("status"), flags.get_bool("retry"), flags.get_bool("cancel"));
    let archive = flags.get_string("archive");
    let mode_count = [status, retry, cancel].iter().filter(|enabled| **enabled).count();
    if mode_count > 1 || (mode_count > 0 && !go_trim_space(&archive).is_empty()) {
        return Err(anyhow!("plugin restore accepts exactly one of --archive, --status, --retry, or --cancel"));
    }
    if mode_count > 0 {
        let result = manage_plugin_state_restore(&database, &plugins_dir, status, retry, cancel)?;
        return write_plugin_package_cli_json(stdout, &result);
    }
    if go_trim_space(&archive).is_empty() {
        return Err(anyhow!("plugin restore requires --archive, --status, --retry, or --cancel"));
    }
    let result = stage_plugin_state_restore(&archive, &database, &plugins_dir)?;
    write_plugin_package_cli_json(stdout, &result)
}

/// Go `managePluginStateRestore`.
pub fn manage_plugin_state_restore(database_path: &str, plugins_dir: &str, status: bool, retry: bool, cancel: bool) -> Result<PluginStateRestoreCommandResult> {
    let database = paths::abs(go_trim_space(database_path))?;
    let plugins_root = paths::abs(&normalize_plugins_dir(plugins_dir))?;
    let journal_path = journal_path_of(&database);
    if lstat_missing(&journal_path)? {
        return Ok(PluginStateRestoreCommandResult { pending: false, ..Default::default() });
    }
    let mut journal: PluginStateRestoreJournal = pending::read_plugin_package_json(&journal_path)?;
    validate_plugin_state_restore_journal(&journal, &database, &plugins_root)?;
    let mut result = PluginStateRestoreCommandResult {
        id: journal.id.clone(),
        phase: journal.phase.clone(),
        last_error: journal.last_error.clone(),
        pending: true,
        ..Default::default()
    };
    if status {
        return Ok(result);
    }
    if journal.phase != PLUGIN_STATE_RESTORE_PHASE_STAGED && journal.phase != PLUGIN_STATE_RESTORE_PHASE_FAILED {
        return Err(anyhow!("restore request {} is {} and cannot be changed", journal.id, journal.phase));
    }
    ensure_plugin_state_restore_has_no_backups(&journal)?;
    if cancel {
        for item in journal.items.iter() {
            remove_plugin_state_restore_typed_path(&item.candidate, &item.kind)?;
        }
        fsx::remove_all(&journal.stage_root)?;
        std::fs::remove_file(&journal_path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("remove", &journal_path, &err)))?;
        result.pending = false;
        result.cancelled = true;
        return Ok(result);
    }
    if retry {
        if journal.phase != PLUGIN_STATE_RESTORE_PHASE_FAILED {
            return Err(anyhow!("only a failed restore request can be retried"));
        }
        refresh_plugin_state_restore_payload(&journal).map_err(|err| anyhow!("verify retry payload: {err:#}"))?;
        for item in journal.items.iter_mut() {
            remove_plugin_state_restore_typed_path(&item.candidate, &item.kind)?;
            item.phase = PLUGIN_STATE_RESTORE_ITEM_PENDING.to_string();
            item.original_known = false;
            item.had_original = false;
        }
        journal.phase = PLUGIN_STATE_RESTORE_PHASE_STAGED.to_string();
        journal.last_error.clear();
        pending::write_plugin_package_json_atomic(&journal_path, &journal, true)?;
        result.phase = journal.phase.clone();
        result.last_error.clear();
        result.retry_staged = true;
        return Ok(result);
    }
    Err(anyhow!("restore management mode is required"))
}

/// Go `ensurePluginStateRestoreHasNoBackups`.
pub fn ensure_plugin_state_restore_has_no_backups(journal: &PluginStateRestoreJournal) -> Result<()> {
    for item in journal.items.iter() {
        if plugin_state_restore_path_exists(&item.backup, &item.kind)? || companion_exists(item, &item.backup)? {
            return Err(anyhow!("restore request {} still has an active rollback backup for {}", journal.id, item.name));
        }
    }
    Ok(())
}

/// Go `stagePluginStateRestore`.
pub fn stage_plugin_state_restore(archive_path: &str, database_path: &str, plugins_dir: &str) -> Result<PluginStateRestoreStageResult> {
    let archive = paths::abs(go_trim_space(archive_path))?;
    let archive_info = fsx::lstat(&archive)?;
    let max_archive = PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES + PLUGIN_STATE_RESTORE_ARCHIVE_MAX_OVER;
    if archive_info.file_type().is_symlink() || !archive_info.is_file() || archive_info.len() == 0 || archive_info.len() as i64 > max_archive {
        return Err(anyhow!("restore archive must be a bounded regular file"));
    }
    let database = paths::abs(go_trim_space(database_path))?;
    let plugins_root = paths::abs(&normalize_plugins_dir(plugins_dir))?;
    validate_plugin_state_restore_targets(&database, &plugins_root)?;
    let journal_path = journal_path_of(&database);
    if !lstat_missing(&journal_path)? {
        return Err(anyhow!("a plugin state restore request is already pending"));
    }
    let id = crate::plugin_control_runtime::pending::new_plugin_package_id()?;
    let stage_root = paths::join(&paths::dir(&database), &format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{id}"));
    fsx::mkdir(&stage_root)?;
    struct Cleanup {
        path: String,
        armed: bool,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }
    let mut cleanup = Cleanup { path: stage_root.clone(), armed: true };
    let staged_archive = paths::join(&stage_root, "backup.tar.gz");
    copy_plugin_state_restore_file(&archive, &staged_archive, max_archive).map_err(|err| anyhow!("stage restore archive: {err:#}"))?;
    let payload_root = paths::join(&stage_root, "payload");
    let (_, archive_digest) = extract_plugin_state_backup_archive(&staged_archive, &payload_root)?;
    validate_plugin_state_restore_payload(&payload_root).map_err(|err| anyhow!("validate plugin state backup: {err:#}"))?;
    let journal = new_plugin_state_restore_journal(&id, &archive_digest, &database, &plugins_root, &stage_root, &payload_root);
    validate_plugin_state_restore_journal(&journal, &database, &plugins_root)?;
    pending::write_plugin_package_json_atomic(&journal_path, &journal, false).map_err(|err| anyhow!("write restore journal: {err:#}"))?;
    cleanup.armed = false;
    Ok(PluginStateRestoreStageResult {
        id,
        archive_sha256: archive_digest,
        database_path: database,
        plugins_root,
        journal_path,
        restart_required: true,
    })
}

/// Go `newPluginStateRestoreJournal`.
pub fn new_plugin_state_restore_journal(
    id: &str,
    archive_digest: &str,
    database: &str,
    plugins_root: &str,
    stage_root: &str,
    payload_root: &str,
) -> PluginStateRestoreJournal {
    let db_parent = paths::dir(database);
    let plugin_parent = paths::dir(plugins_root);
    let key_source = paths::join(&paths::join(payload_root, "database"), &format!("forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"));
    let key_desired = bounded_regular_file_exists(&key_source, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64).unwrap_or(false);
    let items = vec![
        new_plugin_state_restore_item(id, "plugins", "directory", &paths::join(payload_root, "plugins"), plugins_root, &plugin_parent, true),
        new_plugin_state_restore_item(
            id,
            "state",
            "directory",
            &paths::join(payload_root, "state"),
            &format!("{plugins_root}{PLUGIN_PACKAGE_STATE_SUFFIX}"),
            &plugin_parent,
            true,
        ),
        new_plugin_state_restore_item(id, "secret_key", "file", &key_source, &format!("{database}{PLUGIN_SECRET_KEY_FILE_SUFFIX}"), &db_parent, key_desired),
        new_plugin_state_restore_item(id, "database", "file", &paths::join(&paths::join(payload_root, "database"), "forward.db"), database, &db_parent, true),
    ];
    PluginStateRestoreJournal {
        format_version: PLUGIN_STATE_RESTORE_FORMAT_VERSION,
        id: id.to_string(),
        created_at: GoTime::now().utc().format_rfc3339_nano(),
        archive_sha256: archive_digest.to_string(),
        database_path: database.to_string(),
        plugins_root: plugins_root.to_string(),
        stage_root: stage_root.to_string(),
        phase: PLUGIN_STATE_RESTORE_PHASE_STAGED.to_string(),
        last_error: String::new(),
        items: items.into(),
        host: None,
    }
}

/// Go `newPluginStateRestoreItem`.
pub fn new_plugin_state_restore_item(id: &str, name: &str, kind: &str, source: &str, target: &str, parent: &str, desired: bool) -> PluginStateRestoreItem {
    let base = format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{id}-{name}");
    PluginStateRestoreItem {
        name: name.to_string(),
        kind: kind.to_string(),
        source: source.to_string(),
        target: target.to_string(),
        candidate: paths::join(parent, &format!("{base}-candidate")),
        backup: paths::join(parent, &format!("{base}-backup")),
        desired,
        original_known: false,
        had_original: false,
        phase: PLUGIN_STATE_RESTORE_ITEM_PENDING.to_string(),
    }
}

/// Go `recoverPendingPluginStateRestore`: the start-up step, before the
/// database is opened.
pub fn recover_pending_plugin_state_restore(database_path: &str, plugins_dir: &str) -> Result<PluginStateRestoreStartupResult> {
    let database = paths::abs(go_trim_space(database_path))?;
    let plugins_root = paths::abs(&normalize_plugins_dir(plugins_dir))?;
    let journal_path = journal_path_of(&database);
    if lstat_missing(&journal_path)? {
        return Ok(PluginStateRestoreStartupResult::default());
    }
    let journal: PluginStateRestoreJournal = pending::read_plugin_package_json(&journal_path).map_err(|err| anyhow!("read plugin restore journal: {err:#}"))?;
    if journal.host.is_some() {
        // Of a full restore: host_restore.rs has applied it and keeps the
        // journal until the daemon serves.
        return Ok(PluginStateRestoreStartupResult::default());
    }
    validate_plugin_state_restore_journal(&journal, &database, &plugins_root).map_err(|err| anyhow!("validate plugin restore journal: {err:#}"))?;
    let mut result = PluginStateRestoreStartupResult { id: journal.id.clone(), ..Default::default() };
    if journal.phase == PLUGIN_STATE_RESTORE_PHASE_FAILED {
        result.failed = true;
        result.error = journal.last_error.clone();
        return Ok(result);
    }
    if journal.phase == PLUGIN_STATE_RESTORE_PHASE_APPLIED {
        validate_plugin_state_restore_targets_installed(&journal).map_err(|err| anyhow!("validate applied plugin restore {}: {err:#}", journal.id))?;
        cleanup_plugin_state_restore(&journal_path, &journal)?;
        result.applied = true;
        return Ok(result);
    }
    apply_plugin_state_restore(&journal_path, journal)
}

/// Go `applyPluginStateRestore`.
pub fn apply_plugin_state_restore(journal_path: &str, mut journal: PluginStateRestoreJournal) -> Result<PluginStateRestoreStartupResult> {
    let mut result = PluginStateRestoreStartupResult { id: journal.id.clone(), ..Default::default() };
    if let Err(err) = refresh_plugin_state_restore_payload(&journal) {
        return fail_plugin_state_restore(journal_path, &mut journal, anyhow!("verify staged restore: {err:#}"));
    }
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLYING.to_string();
    journal.last_error.clear();
    pending::write_plugin_package_json_atomic(journal_path, &journal, true)?;
    for index in 0..journal.items.len() {
        if let Err(err) = prepare_plugin_state_restore_item(&mut journal.items.as_vec_mut()[index]) {
            let name = journal.items[index].name.clone();
            return fail_plugin_state_restore(journal_path, &mut journal, anyhow!("prepare {name}: {err:#}"));
        }
        pending::write_plugin_package_json_atomic(journal_path, &journal, true)?;
    }
    for index in 0..journal.items.len() {
        if let Err(err) = install_plugin_state_restore_item(journal_path, &mut journal, index) {
            let name = journal.items[index].name.clone();
            return fail_plugin_state_restore(journal_path, &mut journal, anyhow!("install {name}: {err:#}"));
        }
    }
    if let Err(err) = validate_plugin_state_restore_targets_installed(&journal) {
        return fail_plugin_state_restore(journal_path, &mut journal, anyhow!("validate restored state: {err:#}"));
    }
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLIED.to_string();
    pending::write_plugin_package_json_atomic(journal_path, &journal, true)?;
    cleanup_plugin_state_restore(journal_path, &journal)?;
    result.applied = true;
    Ok(result)
}

/// Go `refreshPluginStateRestorePayload`: the staged archive checked
/// against the journal's digest and extracted again (to `payload.verify`,
/// then over `payload`).
pub fn refresh_plugin_state_restore_payload(journal: &PluginStateRestoreJournal) -> Result<()> {
    let staged_archive = paths::join(&journal.stage_root, "backup.tar.gz");
    let digest = crate::plugin_object::sha256_file(&staged_archive)?;
    if digest != journal.archive_sha256 {
        return Err(anyhow!("staged restore archive failed SHA256 validation"));
    }
    let payload_root = paths::join(&journal.stage_root, "payload");
    let temp_payload = paths::join(&journal.stage_root, "payload.verify");
    fsx::remove_all(&temp_payload)?;
    let (_, extracted_digest) = extract_plugin_state_backup_archive(&staged_archive, &temp_payload)?;
    if extracted_digest != journal.archive_sha256 {
        let _ = fsx::remove_all(&temp_payload);
        return Err(anyhow!("staged restore archive digest changed while reading"));
    }
    if let Err(err) = validate_plugin_state_restore_payload(&temp_payload) {
        let _ = fsx::remove_all(&temp_payload);
        return Err(err);
    }
    if let Err(err) = fsx::remove_all(&payload_root) {
        let _ = fsx::remove_all(&temp_payload);
        return Err(err);
    }
    fsx::rename(&temp_payload, &payload_root)?;
    let key_path = paths::join(&paths::join(&payload_root, "database"), &format!("forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"));
    let key_exists = bounded_regular_file_exists(&key_path, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
    if journal.items.iter().any(|item| item.name == "secret_key" && item.desired != key_exists) {
        return Err(anyhow!("restore journal keyring presence does not match the staged archive"));
    }
    Ok(())
}

/// Go `preparePluginStateRestoreItem`: a pending item's candidate copied
/// from the payload.
pub fn prepare_plugin_state_restore_item(item: &mut PluginStateRestoreItem) -> Result<()> {
    if item.phase != PLUGIN_STATE_RESTORE_ITEM_PENDING {
        return Ok(());
    }
    remove_plugin_state_restore_candidate(item)?;
    if item.desired {
        if item.kind == "file" {
            copy_plugin_state_restore_file(&item.source, &item.candidate, PLUGIN_STATE_BACKUP_MAX_FILE_BYTES)?;
        } else {
            copy_plugin_state_restore_directory(&item.source, &item.candidate)?;
        }
    }
    item.phase = PLUGIN_STATE_RESTORE_ITEM_PREPARED.to_string();
    Ok(())
}

/// Go `installPluginStateRestoreItem`: prepared -> backing_up (the
/// original's presence recorded) -> backed_up (target moved to backup) ->
/// installing -> installed (candidate moved to target), the journal
/// written after every step so a crash resumes where it stopped.
pub fn install_plugin_state_restore_item(journal_path: &str, journal: &mut PluginStateRestoreJournal, index: usize) -> Result<()> {
    let item = journal.items.as_vec_mut()[index].clone();
    if item.phase == PLUGIN_STATE_RESTORE_ITEM_INSTALLED {
        return Ok(());
    }
    let set_item = |journal: &mut PluginStateRestoreJournal, item: &PluginStateRestoreItem| journal.items.as_vec_mut()[index] = item.clone();
    let mut item = item;
    if item.phase == PLUGIN_STATE_RESTORE_ITEM_PREPARED {
        let target_exists = plugin_state_restore_path_exists(&item.target, &item.kind)?;
        let backup_exists = plugin_state_restore_path_exists(&item.backup, &item.kind)?;
        if backup_exists {
            return Err(anyhow!("unexpected restore backup already exists"));
        }
        item.original_known = true;
        item.had_original = target_exists;
        item.phase = PLUGIN_STATE_RESTORE_ITEM_BACKING_UP.to_string();
        set_item(journal, &item);
        pending::write_plugin_package_json_atomic(journal_path, journal, true)?;
    }
    if item.phase == PLUGIN_STATE_RESTORE_ITEM_BACKING_UP {
        if item.had_original {
            let target_exists = plugin_state_restore_path_exists(&item.target, &item.kind)?;
            let backup_exists = plugin_state_restore_path_exists(&item.backup, &item.kind)?;
            match (target_exists, backup_exists) {
                (true, false) => fsx::rename(&item.target, &item.backup)?,
                (false, true) => {}
                (true, true) => return Err(anyhow!("both target and backup exist while backing up")),
                (false, false) => return Err(anyhow!("both target and backup are missing while backing up")),
            }
            back_up_database_companions(&item)?;
        } else if plugin_state_restore_path_exists(&item.target, &item.kind)? {
            return Err(anyhow!("target appeared after restore preparation"));
        }
        item.phase = PLUGIN_STATE_RESTORE_ITEM_BACKED_UP.to_string();
        set_item(journal, &item);
        pending::write_plugin_package_json_atomic(journal_path, journal, true)?;
    }
    if item.phase == PLUGIN_STATE_RESTORE_ITEM_BACKED_UP {
        item.phase = PLUGIN_STATE_RESTORE_ITEM_INSTALLING.to_string();
        set_item(journal, &item);
        pending::write_plugin_package_json_atomic(journal_path, journal, true)?;
    }
    if item.phase == PLUGIN_STATE_RESTORE_ITEM_INSTALLING {
        if item.desired {
            let candidate_exists = plugin_state_restore_path_exists(&item.candidate, &item.kind)?;
            if candidate_exists {
                // Of a database that was not there (no original): they
                // would be replayed into the restored one.
                remove_database_companions(&item, &item.target)?;
            }
            let target_exists = plugin_state_restore_path_exists(&item.target, &item.kind)?;
            match (candidate_exists, target_exists) {
                (true, false) => fsx::rename(&item.candidate, &item.target)?,
                (false, true) => {}
                (true, true) => return Err(anyhow!("both candidate and target exist while installing")),
                (false, false) => return Err(anyhow!("both candidate and target are missing while installing")),
            }
        } else if plugin_state_restore_path_exists(&item.target, &item.kind)? {
            return Err(anyhow!("target exists for absent restored item"));
        }
        item.phase = PLUGIN_STATE_RESTORE_ITEM_INSTALLED.to_string();
        set_item(journal, &item);
        pending::write_plugin_package_json_atomic(journal_path, journal, true)?;
    }
    Ok(())
}

/// Go `failPluginStateRestore`: rolls back and records the failure.
pub fn fail_plugin_state_restore(journal_path: &str, journal: &mut PluginStateRestoreJournal, cause: anyhow::Error) -> Result<PluginStateRestoreStartupResult> {
    let cause_text = format!("{cause:#}");
    let result = PluginStateRestoreStartupResult { id: journal.id.clone(), failed: true, error: cause_text.clone(), ..Default::default() };
    if let Err(rollback_err) = rollback_plugin_state_restore(journal) {
        return Err(anyhow!("plugin state restore failed: {cause_text}; rollback failed: {rollback_err:#}"));
    }
    journal.phase = PLUGIN_STATE_RESTORE_PHASE_FAILED.to_string();
    journal.last_error = cause_text.clone();
    if let Err(err) = pending::write_plugin_package_json_atomic(journal_path, journal, true) {
        return Err(anyhow!("plugin state restore failed: {cause_text}; persist failure: {err:#}"));
    }
    Ok(result)
}

/// Go `rollbackPluginStateRestore`: last item first, a backup moved back
/// over the target; a target that did not exist before removed again.
pub fn rollback_plugin_state_restore(journal: &PluginStateRestoreJournal) -> Result<()> {
    let mut rollback_errors: Vec<String> = Vec::new();
    for item in journal.items.iter().rev() {
        let backup_exists = match plugin_state_restore_path_exists(&item.backup, &item.kind) {
            Ok(exists) => exists,
            Err(err) => {
                rollback_errors.push(format!("{}: {err:#}", item.name));
                continue;
            }
        };
        let target_exists = match plugin_state_restore_path_exists(&item.target, &item.kind) {
            Ok(exists) => exists,
            Err(err) => {
                rollback_errors.push(format!("{}: {err:#}", item.name));
                continue;
            }
        };
        if backup_exists {
            if let Err(err) = put_back_plugin_state_restore_item(item, target_exists) {
                rollback_errors.push(format!("{}: {err:#}", item.name));
            }
            continue;
        }
        if item.original_known
            && !item.had_original
            && target_exists
            && (item.phase == PLUGIN_STATE_RESTORE_ITEM_INSTALLING || item.phase == PLUGIN_STATE_RESTORE_ITEM_INSTALLED)
        {
            if let Err(err) = remove_database_companions(item, &item.target).and_then(|()| remove_plugin_state_restore_typed_path(&item.target, &item.kind)) {
                rollback_errors.push(format!("{}: {err:#}", item.name));
            }
        }
    }
    if !rollback_errors.is_empty() {
        return Err(anyhow!("{}", rollback_errors.join("; ")));
    }
    Ok(())
}

/// The backup of an item back in its place. What a crash leaves half done
/// is finished by the next run: the new target's companions go first, so
/// those beside a missing target are the original's.
fn put_back_plugin_state_restore_item(item: &PluginStateRestoreItem, target_exists: bool) -> Result<()> {
    if target_exists {
        remove_database_companions(item, &item.target)?;
        remove_plugin_state_restore_typed_path(&item.target, &item.kind)?;
    }
    if item.name == "database" {
        let (backup, target) = (format!("{}-wal", item.backup), format!("{}-wal", item.target));
        if plugin_state_restore_path_exists(&backup, "file")? {
            fsx::rename(&backup, &target)?;
        }
    }
    fsx::rename(&item.backup, &item.target)
}

/// A database that was not closed has committed changes in its `-wal` (and
/// an index of it in `-shm`). It moves with the file: the engine would
/// replay it into whatever database it finds beside it.
fn back_up_database_companions(item: &PluginStateRestoreItem) -> Result<()> {
    if item.name != "database" {
        return Ok(());
    }
    let wal = format!("{}-wal", item.target);
    if plugin_state_restore_path_exists(&wal, "file")? {
        fsx::rename(&wal, &format!("{}-wal", item.backup))?;
    }
    fsx::remove_if_exists(&format!("{}-shm", item.target))
}

fn remove_database_companions(item: &PluginStateRestoreItem, path: &str) -> Result<()> {
    if item.name != "database" {
        return Ok(());
    }
    fsx::remove_if_exists(&format!("{path}-wal"))?;
    fsx::remove_if_exists(&format!("{path}-shm"))
}

fn companion_exists(item: &PluginStateRestoreItem, path: &str) -> Result<bool> {
    Ok(item.name == "database" && plugin_state_restore_path_exists(&format!("{path}-wal"), "file")?)
}

/// Go `cleanupPluginStateRestore`.
pub fn cleanup_plugin_state_restore(journal_path: &str, journal: &PluginStateRestoreJournal) -> Result<()> {
    for item in journal.items.iter() {
        for path in [&item.candidate, &item.backup] {
            remove_plugin_state_restore_typed_path(path, &item.kind)?;
        }
        remove_database_companions(item, &item.backup)?;
    }
    fsx::remove_all(&journal.stage_root)?;
    std::fs::remove_file(journal_path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("remove", journal_path, &err)))
}

/// Go `validatePluginStateRestoreTargets`.
pub fn validate_plugin_state_restore_targets(database: &str, plugins_root: &str) -> Result<()> {
    if go_trim_space(database).is_empty() || go_trim_space(plugins_root).is_empty() {
        return Err(anyhow!("database and plugins paths are required"));
    }
    if same_file_path(database, plugins_root) || path_within_root(plugins_root, database) || path_within_root(database, plugins_root) {
        return Err(anyhow!("database and plugins paths must not overlap"));
    }
    for parent in [paths::dir(database), paths::dir(plugins_root)] {
        let info = fsx::lstat(&parent)?;
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(anyhow!("restore target parent {parent} must be a regular directory"));
        }
    }
    for target in [
        database.to_string(),
        format!("{database}{PLUGIN_SECRET_KEY_FILE_SUFFIX}"),
        plugins_root.to_string(),
        format!("{plugins_root}{PLUGIN_PACKAGE_STATE_SUFFIX}"),
    ] {
        match std::fs::symlink_metadata(&target) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", &target, &err))),
            Ok(info) if info.file_type().is_symlink() => return Err(anyhow!("restore target {target} must not be a symbolic link")),
            Ok(_) => {}
        }
    }
    Ok(())
}

/// Go `validatePluginStateRestoreJournal`: the journal must describe
/// exactly the restore of these targets (format, id, digest, paths, items,
/// phases).
pub fn validate_plugin_state_restore_journal(journal: &PluginStateRestoreJournal, database: &str, plugins_root: &str) -> Result<()> {
    if journal.host.is_some() {
        return Err(anyhow!("a full Veer restore is pending, not a plugin state restore: see `veer backup status`"));
    }
    if journal.format_version != PLUGIN_STATE_RESTORE_FORMAT_VERSION || !valid_plugin_package_id(&journal.id) {
        return Err(anyhow!("unsupported or invalid restore journal"));
    }
    let expected = |stage_root: &str, payload_root: &str| new_plugin_state_restore_journal(&journal.id, &journal.archive_sha256, database, plugins_root, stage_root, payload_root);
    check_restore_journal(journal, database, plugins_root, &expected)
}

/// The journal's id, digest, paths, items and phases against the one
/// `expected` makes for its stage and payload directories.
pub(crate) fn check_restore_journal(
    journal: &PluginStateRestoreJournal,
    database: &str,
    plugins_root: &str,
    expected: &dyn Fn(&str, &str) -> PluginStateRestoreJournal,
) -> Result<()> {
    if GoTime::parse(RFC3339_NANO, &journal.created_at).is_err() {
        return Err(anyhow!("invalid restore creation time"));
    }
    if !valid_sha256_hex(&journal.archive_sha256) || !same_file_path(&journal.database_path, database) || !same_file_path(&journal.plugins_root, plugins_root) {
        return Err(anyhow!("restore journal does not match the requested targets"));
    }
    let expected_stage = paths::join(&paths::dir(database), &format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{}", journal.id));
    if !same_file_path(&journal.stage_root, &expected_stage) {
        return Err(anyhow!("restore staging path is invalid"));
    }
    let payload_root = paths::join(&expected_stage, "payload");
    let expected = expected(&expected_stage, &payload_root);
    if journal.items.len() != expected.items.len() {
        return Err(anyhow!("restore journal item count is invalid"));
    }
    for (index, (actual, want)) in journal.items.iter().zip(expected.items.iter()).enumerate() {
        if actual.name != want.name
            || actual.kind != want.kind
            || !same_file_path(&actual.source, &want.source)
            || !same_file_path(&actual.target, &want.target)
            || !same_file_path(&actual.candidate, &want.candidate)
            || !same_file_path(&actual.backup, &want.backup)
        {
            return Err(anyhow!("restore journal item {index} is invalid"));
        }
        if actual.name != "secret_key" && !actual.desired {
            return Err(anyhow!("restore journal item {} must be present", actual.name));
        }
        match actual.phase.as_str() {
            PLUGIN_STATE_RESTORE_ITEM_PENDING
            | PLUGIN_STATE_RESTORE_ITEM_PREPARED
            | PLUGIN_STATE_RESTORE_ITEM_BACKING_UP
            | PLUGIN_STATE_RESTORE_ITEM_BACKED_UP
            | PLUGIN_STATE_RESTORE_ITEM_INSTALLING
            | PLUGIN_STATE_RESTORE_ITEM_INSTALLED => {}
            _ => return Err(anyhow!("restore journal item {} has invalid phase", actual.name)),
        }
    }
    match journal.phase.as_str() {
        PLUGIN_STATE_RESTORE_PHASE_STAGED | PLUGIN_STATE_RESTORE_PHASE_APPLYING | PLUGIN_STATE_RESTORE_PHASE_APPLIED | PLUGIN_STATE_RESTORE_PHASE_FAILED => Ok(()),
        _ => Err(anyhow!("restore journal phase is invalid")),
    }
}

fn is_hex(value: &str) -> bool {
    value.len() % 2 == 0 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Go `validPluginPackageID`: 32 hex digits.
pub fn valid_plugin_package_id(value: &str) -> bool {
    value.len() == 32 && is_hex(value)
}

/// Go `validSHA256Hex`: 64 hex digits.
pub fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && is_hex(value)
}

/// Go `sameFilePath`.
pub fn same_file_path(a: &str, b: &str) -> bool {
    paths::same_file_path(a, b)
}

/// Go `extractPluginStateBackupArchive`: the manifest (first entry) and
/// every listed regular entry, each of its listed size and SHA-256, below
/// a new private `destination`; the archive's digest.
pub fn extract_plugin_state_backup_archive(archive_path: &str, destination: &str) -> Result<(PluginStateBackupManifest, String)> {
    let extracted = extract_backup_archive(archive_path, destination, &validate_plugin_state_backup_manifest)?;
    for dir in ["plugins", "state"] {
        veer_gocompat::os::mkdir_all(&paths::join(destination, dir), 0o700)?;
    }
    Ok(extracted)
}

/// The files a manifest lists, by path, when it is one this restore takes.
pub(crate) type CheckBackupManifest<'a> = dyn Fn(&PluginStateBackupManifest) -> Result<BTreeMap<String, PluginStateBackupFile>> + 'a;

pub(crate) fn extract_backup_archive(archive_path: &str, destination: &str, check: &CheckBackupManifest<'_>) -> Result<(PluginStateBackupManifest, String)> {
    let abs_archive = paths::abs(archive_path)?;
    let info = fsx::lstat(&abs_archive)?;
    let max_archive = PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES + PLUGIN_STATE_RESTORE_ARCHIVE_MAX_OVER;
    if info.file_type().is_symlink() || !info.is_file() || info.len() == 0 || info.len() as i64 > max_archive {
        return Err(anyhow!("backup archive must be a bounded regular file"));
    }
    let digest = crate::plugin_object::sha256_file(&abs_archive)?;
    fsx::mkdir(destination)?;
    let archive = std::fs::File::open(&abs_archive).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &abs_archive, &err)))?;
    let (mut tar, allowance) = crate::plugin_package_archive::bounded_tar(flate2::read::MultiGzDecoder::new(archive));
    let mut entries = tar.entries().map_err(|err| anyhow!("{}", io_text(&err)))?;
    let mut first = match entries.next() {
        None => return Err(anyhow!("read backup manifest: EOF")),
        Some(Err(err)) => return Err(anyhow!("read backup manifest: {}", io_text(&err))),
        Some(Ok(entry)) => entry,
    };
    let first_name = String::from_utf8_lossy(&first.path_bytes()).into_owned();
    let first_size = i64::try_from(first.size()).unwrap_or(i64::MAX);
    if first_name != PLUGIN_STATE_BACKUP_MANIFEST_PATH
        || first.header().entry_type() != tar::EntryType::Regular
        || first_size <= 0
        || first_size > PLUGIN_STATE_RESTORE_MANIFEST_MAX
    {
        return Err(anyhow!("backup manifest must be the first bounded regular entry"));
    }
    allowance.entry(first_size as u64);
    let mut manifest_data = Vec::new();
    let read = (&mut first).take(first_size as u64 + 1).read_to_end(&mut manifest_data);
    if read.is_err() || manifest_data.len() as i64 != first_size {
        let err = read.err().map(|err| io_text(&err)).unwrap_or_else(|| "unexpected EOF".to_string());
        return Err(anyhow!("read backup manifest: {err}"));
    }
    drop(first);
    let mut decoder = json::Decoder::new(manifest_data.as_slice());
    decoder.disallow_unknown_fields();
    let mut manifest = PluginStateBackupManifest::default();
    decoder.decode(&mut manifest).map_err(|err| {
        // A later format may have members this build does not know: what it
        // says about itself comes first.
        let mut known = PluginStateBackupManifest::default();
        let refused = json::unmarshal(&manifest_data, &mut known).ok().and_then(|()| check(&known).err());
        refused.unwrap_or_else(|| anyhow!("decode backup manifest: {err}"))
    })?;
    let mut trailing = GoValue::Nil;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        _ => return Err(anyhow!("backup manifest contains trailing JSON")),
    }
    let files = check(&manifest)?;
    let mut seen: HashSet<String> = HashSet::with_capacity(files.len());
    for entry in entries {
        let mut entry = entry.map_err(|err| anyhow!("{}", io_text(&err)))?;
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        if !valid_backup_entry_name(&name) || entry.header().entry_type() != tar::EntryType::Regular {
            return Err(anyhow!("backup contains invalid entry {}", veer_gocompat::fmt::quote(&name)));
        }
        let Some(expected) = files.get(&name) else {
            return Err(anyhow!("backup contains unlisted entry {}", veer_gocompat::fmt::quote(&name)));
        };
        if seen.contains(&name) {
            return Err(anyhow!("backup contains duplicate entry {}", veer_gocompat::fmt::quote(&name)));
        }
        let size = expected.bytes;
        if entry.size() != size as u64 {
            return Err(anyhow!("backup entry {} has unexpected size", veer_gocompat::fmt::quote(&name)));
        }
        allowance.entry(entry.size());
        let target = paths::join(destination, &name);
        if !path_within_root(destination, &target) {
            return Err(anyhow!("backup entry escapes extraction root"));
        }
        veer_gocompat::os::mkdir_all(&paths::dir(&target), 0o700)?;
        let mut file = fsx::create_new(&target)?;
        let mut hash = Sha256::new();
        let mut written: u64 = 0;
        let mut buffer = vec![0u8; 64 << 10];
        let mut copy_err: Option<String> = None;
        while written < size as u64 {
            let want = buffer.len().min((size as u64 - written) as usize);
            match entry.read(&mut buffer[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(err) = file.write_all(&buffer[..n]) {
                        copy_err = Some(io_text(&err));
                        break;
                    }
                    hash.update(&buffer[..n]);
                    written += n as u64;
                }
                Err(err) => {
                    copy_err = Some(io_text(&err));
                    break;
                }
            }
        }
        let sync_err = file.sync_all().err().map(|err| io_text(&err));
        drop(file);
        if let Some(err) = copy_err.or(sync_err) {
            return Err(anyhow!("{err}"));
        }
        if written != size as u64 {
            return Err(anyhow!("unexpected EOF"));
        }
        if hex(&hash.finalize()) != expected.sha256 {
            return Err(anyhow!("backup entry {} failed SHA256 validation", veer_gocompat::fmt::quote(&name)));
        }
        seen.insert(name);
    }
    if seen.len() != files.len() {
        return Err(anyhow!("backup is missing {} manifest entries", files.len() - seen.len()));
    }
    Ok((manifest, digest))
}

fn io_text(err: &std::io::Error) -> String {
    veer_gocompat::os::io_text(err)
}

/// Go `validatePluginStateBackupManifest`: the listed files by path.
pub fn validate_plugin_state_backup_manifest(manifest: &PluginStateBackupManifest) -> Result<BTreeMap<String, PluginStateBackupFile>> {
    if manifest.host.is_some() {
        return Err(anyhow!("this is a full Veer backup, not a plugin state backup: restore it on the Settings page of the panel or with `veer backup restore`"));
    }
    if manifest.format_version != PLUGIN_STATE_BACKUP_FORMAT_VERSION {
        return Err(anyhow!("unsupported or invalid plugin state backup manifest"));
    }
    backup_manifest_files(manifest, &valid_plugin_state_backup_path)
}

/// The files of `manifest` by path, each of a path `valid` takes.
pub(crate) fn backup_manifest_files(manifest: &PluginStateBackupManifest, valid: &dyn Fn(&str) -> bool) -> Result<BTreeMap<String, PluginStateBackupFile>> {
    if go_trim_space(&manifest.runtime_version).is_empty() {
        return Err(anyhow!("unsupported or invalid plugin state backup manifest"));
    }
    if GoTime::parse(RFC3339_NANO, &manifest.created_at).is_err() {
        return Err(anyhow!("backup creation time is invalid"));
    }
    if manifest.files.is_empty() || manifest.files.len() > PLUGIN_STATE_BACKUP_MAX_ENTRIES {
        return Err(anyhow!("backup manifest file count is invalid"));
    }
    let mut files: BTreeMap<String, PluginStateBackupFile> = BTreeMap::new();
    let mut total: i64 = 0;
    for file in manifest.files.iter() {
        let name = &file.path;
        if !valid_backup_entry_name(name) || !valid(name) {
            return Err(anyhow!("backup manifest path {} is invalid", veer_gocompat::fmt::quote(name)));
        }
        if files.contains_key(name) {
            return Err(anyhow!("backup manifest path {} is duplicated", veer_gocompat::fmt::quote(name)));
        }
        if file.bytes < 0 || file.bytes > PLUGIN_STATE_BACKUP_MAX_FILE_BYTES || !valid_sha256_hex(&file.sha256) {
            return Err(anyhow!("backup manifest metadata for {} is invalid", veer_gocompat::fmt::quote(name)));
        }
        if total > PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES - file.bytes {
            return Err(anyhow!("backup manifest exceeds {PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES} bytes"));
        }
        total += file.bytes;
        files.insert(name.clone(), file.clone());
    }
    if !files.contains_key("database/forward.db") {
        return Err(anyhow!("backup manifest does not contain database/forward.db"));
    }
    Ok(files)
}

/// Go `validPluginStateBackupPath`.
pub fn valid_plugin_state_backup_path(name: &str) -> bool {
    if name == "database/forward.db" || name == format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}") {
        return true;
    }
    name.starts_with("plugins/") || name.starts_with("state/")
}

/// Go `validatePluginStateRestorePayload`: the staged database, keyring
/// and secret envelopes.
pub fn validate_plugin_state_restore_payload(payload_root: &str) -> Result<()> {
    let database_path = paths::join(&paths::join(payload_root, "database"), "forward.db");
    validate_plugin_state_sqlite(&database_path)?;
    let key_path = format!("{database_path}{PLUGIN_SECRET_KEY_FILE_SUFFIX}");
    let key_exists = bounded_regular_file_exists(&key_path, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
    if key_exists {
        crate::plugin_secrets::load_or_create_plugin_secret_keyring(&key_path)?;
    }
    validate_plugin_state_secret_envelopes(&database_path, key_exists)
}

/// A database opened as Go's `sql.Open("sqlite", path)`, closed on drop.
struct OpenDb(Db);

impl OpenDb {
    fn open(path: &str) -> OpenDb {
        OpenDb(Db::open(path))
    }
}

impl Drop for OpenDb {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

/// Go `validatePluginStateSQLite`: read-only `quick_check` and the tables a
/// Veer database has; nothing in it that would run by itself.
pub fn validate_plugin_state_sqlite(database_path: &str) -> Result<()> {
    let abs_path = paths::abs(database_path)?;
    let db = OpenDb::open(&abs_path);
    db.0.set_max_open_conns(1);
    veer_store::RuleStore::exec(&db.0, "PRAGMA query_only = ON", &[]).map_err(|err| anyhow!("enable SQLite query-only validation: {err:#}"))?;
    if veer_store::ENGINE_NAME == "sqlite" {
        refuse_what_would_run(&db.0)?;
    }
    let result = veer_store::query_row(&db.0, "PRAGMA quick_check(1)", &[], |row| row.string(0)).map_err(|err| anyhow!("SQLite quick_check: {err:#}"))?;
    if result != "ok" {
        return Err(anyhow!("SQLite quick_check: {result}"));
    }
    for table in ["rules", "plugin_records", "plugin_states"] {
        let count = veer_store::query_row(&db.0, "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?", &[&table], |row| row.int64(0))?;
        if count != 1 {
            return Err(anyhow!("SQLite backup is missing required table {table}"));
        }
    }
    Ok(())
}

/// Veer creates plain tables and indexes only. In a database from elsewhere
/// a view in a table's place can keep whoever reads it busy for ever, a
/// trigger writes what nobody asked for as long as the host runs, and an
/// expression in a table or an index is worked out for every row that is
/// checked or written. One call of a function in it can take days, and
/// nothing interrupts that.
fn refuse_what_would_run(db: &Db) -> Result<()> {
    // The index of a key has no statement.
    let statements = veer_store::query_rows(db, "SELECT COALESCE(name, ''), sql FROM sqlite_master WHERE sql IS NOT NULL", &[], |row| Ok((row.string(0)?, row.string(1)?)))?;
    match statements.iter().find(|(_, sql)| !runs_nothing(sql)) {
        Some((name, _)) => Err(anyhow!("the database has {name:?}, a view, a trigger, a virtual table or an expression in a table or an index, which Veer never creates")),
        None => Ok(()),
    }
}

/// Whether `sql`, a statement in the words SQLite keeps it in, makes a
/// table whose only inner lists are those of keys, or an index on columns
/// or one of Veer's own.
fn runs_nothing(sql: &str) -> bool {
    if sql.contains("--") || sql.contains("/*") {
        return false;
    }
    if let Some(table) = sql.strip_prefix("CREATE TABLE ") {
        // What an expression needs, a list does not have: CHECK, AS,
        // DEFAULT or the name of a function in front of it.
        let before: Vec<&str> = table.split('(').collect();
        let inner = before.get(1..before.len() - 1).unwrap_or_default();
        return inner.iter().all(|before| {
            let before = before.trim_ascii_end().to_ascii_uppercase();
            before.ends_with("KEY") || before.ends_with("UNIQUE")
        });
    }
    if veer_store::SCHEMA_CONSTRAINT_INDEXES.iter().any(|index| index.create_sql.replacen("IF NOT EXISTS ", "", 1) == sql) {
        return true;
    }
    let is_name = |column: &str| !column.is_empty() && column.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    let index = sql.strip_prefix("CREATE INDEX ").or_else(|| sql.strip_prefix("CREATE UNIQUE INDEX "));
    let columns = index.and_then(|index| index.split_once('(')).and_then(|(_, columns)| columns.strip_suffix(')'));
    columns.is_some_and(|columns| columns.split(',').all(|column| is_name(column.trim_ascii())))
}

/// Go `validatePluginStateSecretEnvelopes`: encrypted records and
/// operations need the keyring; with it every envelope must be readable.
pub fn validate_plugin_state_secret_envelopes(database_path: &str, key_exists: bool) -> Result<()> {
    let db = OpenDb::open(database_path);
    let encrypted_records = veer_store::query_row(
        &db.0,
        "SELECT COUNT(*) FROM plugin_records WHERE instr(data_json, ?) > 0",
        &[&PLUGIN_SECRET_ENVELOPE_FIELD],
        |row| row.int64(0),
    )?;
    let operations = veer_store::get_all_plugin_operations(&db.0)?;
    if !key_exists && (encrypted_records > 0 || !operations.is_empty()) {
        return Err(anyhow!("plugin state contains encrypted secrets or operations but the keyring is missing"));
    }
    if !key_exists {
        return Ok(());
    }
    let Some(secret_store) = crate::plugin_secrets::new_plugin_secret_store(Some(&db.0))? else {
        return Err(anyhow!("plugin secret store is unavailable"));
    };
    let records = veer_store::get_all_plugin_records(&db.0)?;
    for record in &records {
        if !record.data_json.contains(PLUGIN_SECRET_ENVELOPE_FIELD) {
            continue;
        }
        secret_store
            .reencrypt_discovered_envelopes(record)
            .map_err(|err| anyhow!("validate encrypted plugin record {}/{}/{}: {err:#}", record.plugin_id, record.resource_id, record.record_key))?;
    }
    for operation in &operations {
        // Go walks a map of the four fields (any order).
        for (field, value) in [
            ("input", &operation.input_json),
            ("state", &operation.state_json),
            ("result", &operation.result_json),
            ("error", &operation.error_json),
        ] {
            crate::plugin_control_operations::decrypt_plugin_operation_payload(&secret_store, operation, field, value).map_err(|err| {
                anyhow!("validate encrypted plugin operation {}/{} field {field}: {err:#}", operation.plugin_id, operation.operation_id)
            })?;
        }
    }
    Ok(())
}

/// Go `validatePluginStateRestoreTargetsInstalled`: the targets equal the
/// staged payload (while it is there) and the installed database, keyring
/// and envelopes validate.
pub fn validate_plugin_state_restore_targets_installed(journal: &PluginStateRestoreJournal) -> Result<()> {
    let payload_available = match validate_plugin_state_restore_payload(&paths::join(&journal.stage_root, "payload")) {
        // The staged payload remains the immutable reference until cleanup.
        Ok(()) => true,
        Err(err) if journal.phase != PLUGIN_STATE_RESTORE_PHASE_APPLIED => return Err(err),
        Err(_) => false,
    };
    if payload_available {
        for item in journal.items.iter() {
            validate_plugin_state_restore_installed_item(item).map_err(|err| anyhow!("restored {} differs from staged backup: {err:#}", item.name))?;
        }
    }
    validate_plugin_state_sqlite(&journal.database_path)?;
    let key_path = format!("{}{PLUGIN_SECRET_KEY_FILE_SUFFIX}", journal.database_path);
    let key_exists = bounded_regular_file_exists(&key_path, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
    if key_exists {
        crate::plugin_secrets::load_or_create_plugin_secret_keyring(&key_path)?;
    }
    validate_plugin_state_secret_envelopes(&journal.database_path, key_exists)
}

/// Go `validatePluginStateRestoreInstalledItem`.
pub fn validate_plugin_state_restore_installed_item(item: &PluginStateRestoreItem) -> Result<()> {
    if !item.desired {
        if plugin_state_restore_path_exists(&item.target, &item.kind)? {
            return Err(anyhow!("target should be absent"));
        }
        return Ok(());
    }
    if item.kind == "file" {
        for path in [&item.source, &item.target] {
            if !plugin_state_restore_path_exists(path, "file")? {
                return Err(anyhow!("file is missing"));
            }
        }
        let source_digest = crate::plugin_object::sha256_file(&item.source)?;
        let target_digest = crate::plugin_object::sha256_file(&item.target)?;
        if source_digest != target_digest {
            return Err(anyhow!("file SHA256 mismatch"));
        }
        return Ok(());
    }
    let source_digest = plugin_state_restore_directory_digest(&item.source)?;
    let target_digest = plugin_state_restore_directory_digest(&item.target)?;
    if source_digest != target_digest {
        return Err(anyhow!("directory content digest mismatch"));
    }
    Ok(())
}

/// Go `pluginStateRestoreDirectoryDigest`: every entry's relative path,
/// size and SHA-256 (directories with a trailing slash), sorted.
pub fn plugin_state_restore_directory_digest(root: &str) -> Result<String> {
    let info = fsx::lstat(root)?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("path must be a regular directory"));
    }
    let mut entries: Vec<(String, i64, String)> = Vec::new();
    let mut total: i64 = 0;
    let mut failure: Option<anyhow::Error> = None;
    fsx::walk_dir(root, &mut |rel, entry| {
        let entry = match entry {
            Err(err) => {
                failure = Some(err);
                return fsx::Walk::Stop;
            }
            Ok(entry) => entry,
        };
        if entry.metadata.file_type().is_symlink() {
            failure = Some(anyhow!("directory contains a symbolic link"));
            return fsx::Walk::Stop;
        }
        if entry.is_dir {
            entries.push((format!("{rel}/"), -1, String::new()));
            return fsx::Walk::Continue;
        }
        let size = entry.metadata.len() as i64;
        if !entry.metadata.is_file() || size > PLUGIN_STATE_BACKUP_MAX_FILE_BYTES || total > PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES - size {
            failure = Some(anyhow!("directory contains an invalid file"));
            return fsx::Walk::Stop;
        }
        total += size;
        match crate::plugin_object::sha256_file(&entry.path) {
            Ok(digest) => entries.push((rel.to_string(), size, digest)),
            Err(err) => {
                failure = Some(err);
                return fsx::Walk::Stop;
            }
        }
        if entries.len() > PLUGIN_STATE_BACKUP_MAX_ENTRIES * 2 {
            failure = Some(anyhow!("directory contains too many entries"));
            return fsx::Walk::Stop;
        }
        fsx::Walk::Continue
    });
    if let Some(err) = failure {
        return Err(err);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hash = Sha256::new();
    for (path, size, digest) in &entries {
        hash.update(format!("{path}\x00{size}\x00{digest}\n").as_bytes());
    }
    Ok(hex(&hash.finalize()))
}

/// Go `copyPluginStateRestoreFile`.
pub fn copy_plugin_state_restore_file(source: &str, destination: &str, max_bytes: i64) -> Result<()> {
    veer_gocompat::os::mkdir_all(&paths::dir(destination), 0o700)?;
    copy_plugin_state_backup_file(source, destination, max_bytes)
}

/// Go `copyPluginStateRestoreDirectory`: a private copy of a payload
/// directory (no symlinks, within the entry and size limits).
pub fn copy_plugin_state_restore_directory(source: &str, destination: &str) -> Result<()> {
    let info = fsx::lstat(source)?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("restore source must be a regular directory"));
    }
    fsx::mkdir(destination)?;
    let mut entries = 0usize;
    let mut total: i64 = 0;
    let mut failure: Option<anyhow::Error> = None;
    fsx::walk_dir(source, &mut |rel, entry| {
        let entry = match entry {
            Err(err) => {
                failure = Some(err);
                return fsx::Walk::Stop;
            }
            Ok(entry) => entry,
        };
        entries += 1;
        if entries > PLUGIN_STATE_BACKUP_MAX_ENTRIES {
            failure = Some(anyhow!("restore directory contains too many entries"));
            return fsx::Walk::Stop;
        }
        if entry.metadata.file_type().is_symlink() {
            failure = Some(anyhow!("restore directory contains a symbolic link"));
            return fsx::Walk::Stop;
        }
        let target = paths::join(destination, rel);
        if !path_within_root(destination, &target) {
            failure = Some(anyhow!("restore path escapes destination"));
            return fsx::Walk::Stop;
        }
        let result = if entry.is_dir {
            fsx::mkdir(&target)
        } else {
            let size = entry.metadata.len() as i64;
            if !entry.metadata.is_file() || size > PLUGIN_STATE_BACKUP_MAX_FILE_BYTES || total > PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES - size {
                Err(anyhow!("restore source contains an invalid file"))
            } else {
                total += size;
                copy_plugin_state_restore_file(&entry.path, &target, PLUGIN_STATE_BACKUP_MAX_FILE_BYTES)
            }
        };
        match result {
            Ok(()) => fsx::Walk::Continue,
            Err(err) => {
                failure = Some(err);
                fsx::Walk::Stop
            }
        }
    });
    match failure {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Go `pluginStateRestorePathExists`: false when missing; an error when it
/// is a symlink or not of `kind`.
pub fn plugin_state_restore_path_exists(path: &str, kind: &str) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", path, &err))),
        Ok(info) => {
            if info.file_type().is_symlink() || (kind == "file" && !info.is_file()) || (kind == "directory" && !info.is_dir()) {
                return Err(anyhow!("restore path {path} has an unexpected type"));
            }
            Ok(true)
        }
    }
}

/// Go `removePluginStateRestoreCandidate`.
pub fn remove_plugin_state_restore_candidate(item: &PluginStateRestoreItem) -> Result<()> {
    if !plugin_state_restore_path_exists(&item.candidate, &item.kind)? {
        return Ok(());
    }
    remove_plugin_state_restore_typed_path(&item.candidate, &item.kind)
}

/// Go `removePluginStateRestoreTypedPath`.
pub fn remove_plugin_state_restore_typed_path(path: &str, kind: &str) -> Result<()> {
    if !plugin_state_restore_path_exists(path, kind)? {
        return Ok(());
    }
    if kind == "directory" {
        return fsx::remove_all(path);
    }
    std::fs::remove_file(path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("remove", path, &err)))
}

/// Items of other groups' Go files the restore needs.
pub mod pending {
    /// Go `readPluginPackageJSON` and `writePluginPackageJSONAtomic`
    /// (plugin_package_trust.go, 3c-12).
    pub use crate::plugin_package_trust::{read_plugin_package_json, write_plugin_package_json_atomic};
}

#[cfg(test)]
mod tests;
