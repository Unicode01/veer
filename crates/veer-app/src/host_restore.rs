//! Restoring a full backup (host_backup.rs; not in Go). The daemon never
//! swaps its state while it runs: a restore is staged beside the database,
//! with the journal of plugin_state_restore.rs in format 2, and the next
//! start applies it before config.json is read or the database opened.
//! Each item (plugin data, keyring, database, config.json, the panel's
//! certificates) is moved aside and replaced through journaled renames, so
//! a crash at any point either goes on or goes back.
//!
//! What was moved aside stays until the daemon serves with the restored
//! state. Two starts that do not get that far put it back.

use anyhow::{anyhow, Result};
use veer_gocompat::json;
use veer_gocompat::time::GoTime;
use veer_store::{query_rows, Db, RuleStore, ToSql};

use crate::api_tls::load_x509_key_pair;
use crate::config::{go_trim_space, load_config_data};
use crate::config_document::{ConfigDocument, Member};
use crate::host_backup::{
    ensure_free_space, manifest_files, validate_host_backup_manifest, HostPaths, OpenDb, OpenedHostBackup, WorkDir, CARRIED_TABLES, HOST_BACKUP_CONFIG_PATH,
    HOST_BACKUP_DIR_NAME,
};
use crate::model::{Config, HostBackupInfo, HostRestoreJournal, PluginStateBackupManifest, PluginStateRestoreItem, PluginStateRestoreJournal};
use crate::plugin_secrets::{PLUGIN_SECRET_KEYRING_MAX_BYTES, PLUGIN_SECRET_KEY_FILE_SUFFIX};
use crate::plugin_state_backup::{
    add_backup_directory, add_plugin_state_backup_file, bounded_regular_file_exists, finish_backup_sources, fsx, paths, write_backup_archive,
};
use crate::plugin_state_restore::pending::{read_plugin_package_json, write_plugin_package_json_atomic};
use crate::plugin_state_restore::{
    check_restore_journal, cleanup_plugin_state_restore, extract_backup_archive, install_plugin_state_restore_item, new_plugin_state_restore_item,
    prepare_plugin_state_restore_item, rollback_plugin_state_restore, valid_plugin_package_id, validate_plugin_state_restore_installed_item,
    validate_plugin_state_restore_targets, validate_plugin_state_sqlite, PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX, PLUGIN_STATE_RESTORE_PHASE_APPLIED,
    PLUGIN_STATE_RESTORE_PHASE_APPLYING, PLUGIN_STATE_RESTORE_PHASE_FAILED, PLUGIN_STATE_RESTORE_PHASE_STAGED, PLUGIN_STATE_RESTORE_STAGE_PREFIX,
};

pub const HOST_RESTORE_FORMAT_VERSION: i64 = 2;
/// The daemon serves with the restored state; only the leftovers remain.
const PHASE_CONFIRMED: &str = "confirmed";
/// Starts with the restored state that may fail before it is put back.
pub const HOST_RESTORE_MAX_ATTEMPTS: i64 = 2;
/// How long a work directory a command may be using is left alone.
const ABANDONED_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);
/// The config a restore installs, in its stage once a start has made it.
const INSTALLED_CONFIG_NAME: &str = "config.installed.json";
/// The outcome of the last restore, in the backup directory.
pub const HOST_RESTORE_RECORD_NAME: &str = "last-restore.json";

pub const HOST_RESTORE_APPLIED: &str = "applied";
/// A step failed; everything is as it was before.
pub const HOST_RESTORE_FAILED: &str = "failed";
/// The daemon did not come up with the restored state; everything is as it
/// was before.
pub const HOST_RESTORE_ROLLED_BACK: &str = "rolled_back";

veer_gocompat::go_json_struct! {
    /// The outcome of a restore.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct HostRestoreRecord ["app.hostRestoreRecord"] {
        pub id: String => "id",
        pub outcome: String => "outcome",
        pub error: String => "error" [omitempty],
        pub finished_at: String => "finished_at",
        pub backup_created_at: String => "backup_created_at" [omitempty],
        pub backup_hostname: String => "backup_hostname" [omitempty],
        pub backup_version: String => "backup_version" [omitempty],
        pub safety_backup: String => "safety_backup" [omitempty],
    }
}

/// Config members that stay as they are on this host whatever a backup
/// says: where the plugins are, and what may be installed how.
const HOST_CONFIG_KEYS: &[&str] = &["plugins_dir", "plugins_remote_install_enabled", "plugins_require_signed_packages", "plugins_min_sandbox_level"];

/// Config members that decide how the panel is reached and who gets in (the
/// API key under either name).
fn panel_config_key(key: &str) -> bool {
    key.starts_with("web_") || key.starts_with("api_key") || key.starts_with("plugin_admin_token")
}

/// A member's key as [`HOST_CONFIG_KEYS`] writes it, whatever spelling of it
/// the daemon would take for that member: it knows a member without case, and
/// for that a long s and the Kelvin sign are an s and a k too.
fn plain_config_key(key: &str) -> String {
    String::from_utf8_lossy(&veer_gocompat::unicode::fold_name(key.as_bytes())).to_ascii_lowercase()
}

/// The config a restore installs.
#[derive(Debug, Clone, Default)]
pub struct RestoredConfig {
    pub data: Vec<u8>,
    /// `data` as the daemon loads it.
    pub cfg: Config,
    /// The certificate files the backup's config names are not here or do
    /// not load, so the panel goes on with a self-signed certificate.
    pub certificate_missing: bool,
    pub warnings: Vec<String>,
}

/// `doc` with the values `current`, this host's config, has for
/// [`HOST_CONFIG_KEYS`] and, unless `panel_access`, for what decides access
/// to the panel.
fn with_host_members(doc: ConfigDocument, current: &ConfigDocument, panel_access: bool) -> Result<ConfigDocument> {
    let kept = |key: &str| HOST_CONFIG_KEYS.contains(&key) || (!panel_access && panel_config_key(key));
    let own: Vec<(String, &Member)> = current.members.iter().map(|member| (plain_config_key(&member.key), member)).filter(|(key, _)| kept(key)).collect();
    // Where the backup has a member of this host, its first one stays for now:
    // the host's takes its place.
    let mut places = std::collections::BTreeSet::new();
    let mut doc = doc.without_any(|key| {
        let key = plain_config_key(key);
        kept(&key) && !(own.iter().any(|(own, _)| *own == key) && places.insert(key))
    })?;
    for (key, member) in &own {
        // Refuses a config that has it twice.
        current.member(key)?;
        doc = doc.with(&member.key, &member.raw)?;
    }
    Ok(doc)
}

/// The backup's config with what stays this host's ([`with_host_members`]).
pub fn restored_config(opened: &OpenedHostBackup, host: &HostPaths, panel_access: bool) -> Result<RestoredConfig> {
    if panel_access && !opened.info().includes_secrets {
        return Err(anyhow!("the backup holds no API key, so the panel's access settings cannot come from it"));
    }
    let current = ConfigDocument::read(&host.config_path)?;
    let mut doc = with_host_members(ConfigDocument::read(&opened.config())?, &current, panel_access)?;
    let load = |doc: &ConfigDocument| load_config_data(&doc.data).map_err(|err| anyhow!("the backup's config does not load: {err:#}"));
    let mut cfg = load(&doc)?;
    let mut certificate_missing = false;
    if panel_access && !cfg.web_tls_cert_file.is_empty() {
        let restored = |file: &str| {
            let path = paths::clean(&crate::api_tls::resolve_panel_tls_path(&host.base_dir, file));
            match path.strip_prefix(&format!("{}/", host.tls_dir())) {
                Some(name) => paths::join(&opened.payload, &format!("tls/{name}")),
                None => path,
            }
        };
        // With a pair that does not load no start gets as far as the panel.
        if load_x509_key_pair(&restored(&cfg.web_tls_cert_file), &restored(&cfg.web_tls_key_file)).is_err() {
            certificate_missing = true;
            doc = doc.without("web_tls_cert_file")?.without("web_tls_key_file")?;
            cfg = load(&doc)?;
        }
    }
    let warnings = crate::config_check::check_config(&doc.data, &cfg).warnings;
    Ok(RestoredConfig { data: doc.data, cfg, certificate_missing, warnings })
}

/// Whether the panel could listen on `bind` now: an address of this host, a
/// name of one, or all addresses (binding it to port 0 tells). An address
/// LAN Core makes is not here before its plugin has started. A name is
/// looked up, which blocks.
pub fn address_on_this_host(bind: &str) -> bool {
    std::net::UdpSocket::bind((bind, 0)).is_ok()
}

fn journal_path(database: &str) -> String {
    format!("{database}{PLUGIN_STATE_RESTORE_JOURNAL_SUFFIX}")
}

/// The journal a full restore has left, whatever its phase.
pub fn pending_host_restore(database: &str) -> Result<Option<PluginStateRestoreJournal>> {
    let path = journal_path(database);
    if std::fs::symlink_metadata(&path).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let journal: PluginStateRestoreJournal = read_plugin_package_json(&path).map_err(|err| anyhow!("read restore journal: {err:#}"))?;
    Ok(journal.host.is_some().then_some(journal))
}

struct JournalParts<'a> {
    id: &'a str,
    digest: &'a str,
    paths: &'a HostPaths,
    host: &'a HostRestoreJournal,
    stage: &'a str,
    payload: &'a str,
    keyring: bool,
}

fn host_restore_journal(parts: &JournalParts<'_>) -> PluginStateRestoreJournal {
    let JournalParts { id, digest, paths: host_paths, host, stage, payload, keyring } = *parts;
    let source = |name: &str| paths::join(payload, name);
    let item = |name: &str, kind: &str, from: &str, target: &str, beside: &str, desired: bool| {
        new_plugin_state_restore_item(id, name, kind, &source(from), target, &paths::dir(beside), desired)
    };
    let mut items: Vec<PluginStateRestoreItem> = Vec::new();
    for (name, dir) in host_paths.plugin_data() {
        items.push(item(name, "directory", &format!("state/{name}"), &dir, &host_paths.plugins_root, true));
    }
    let database = &host_paths.database;
    items.push(item("secret_key", "file", &format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"), &host_paths.keyring(), database, keyring));
    items.push(item("database", "file", "database/forward.db", database, database, true));
    items.push(item("config", "file", HOST_BACKUP_CONFIG_PATH, &host.config_path, &host.config_path, true));
    if !host.tls_dir.is_empty() {
        items.push(item("tls", "directory", "tls", &host.tls_dir, &host.tls_dir, true));
    }
    PluginStateRestoreJournal {
        format_version: HOST_RESTORE_FORMAT_VERSION,
        id: id.to_string(),
        created_at: GoTime::now().utc().format_rfc3339_nano(),
        archive_sha256: digest.to_string(),
        database_path: database.clone(),
        plugins_root: host_paths.plugins_root.clone(),
        stage_root: stage.to_string(),
        phase: PLUGIN_STATE_RESTORE_PHASE_STAGED.to_string(),
        last_error: String::new(),
        items: items.into(),
        host: Some(Box::new(host.clone())),
    }
}

/// What a restore takes from the backup besides the state itself.
#[derive(Debug, Clone, Default)]
pub struct HostRestoreChoice {
    /// The config.json to install ([`restored_config`]).
    pub config: Vec<u8>,
    /// Restore the panel's certificates too.
    pub panel_access: bool,
    /// The file name of the backup made just before, for the record.
    pub safety_backup: String,
}

/// Stages `opened` for the next start. The restore's id.
pub fn stage_host_restore(opened: &OpenedHostBackup, host: &HostPaths, choice: &HostRestoreChoice) -> Result<String> {
    let path = journal_path(&host.database);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(anyhow!("a restore is already waiting for the next start of Veer"));
    }
    load_config_data(&choice.config)?;
    validate_plugin_state_restore_targets(&host.database, &host.plugins_root)?;
    let target = fsx::lstat(&host.config_path)?;
    if target.file_type().is_symlink() || !target.is_file() {
        return Err(anyhow!("{} must be a regular file", host.config_path));
    }
    let id = crate::plugin_package_trust::new_plugin_package_id()?;
    let stage = paths::join(&paths::dir(&host.database), &format!("{PLUGIN_STATE_RESTORE_STAGE_PREFIX}{id}"));
    fsx::mkdir(&stage)?;
    let cleanup = WorkDir(stage.clone());

    let config_file = paths::join(&stage, "config.json");
    write_new_file(&config_file, &choice.config)?;
    let mut sources = Vec::new();
    add_plugin_state_backup_file(&mut sources, &opened.database(), "database/forward.db")?;
    add_plugin_state_backup_file(&mut sources, &config_file, HOST_BACKUP_CONFIG_PATH)?;
    let key = format!("{}{PLUGIN_SECRET_KEY_FILE_SUFFIX}", opened.database());
    let keyring = bounded_regular_file_exists(&key, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
    if keyring {
        add_plugin_state_backup_file(&mut sources, &key, &format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"))?;
    }
    for (name, _) in host.plugin_data() {
        let name = format!("state/{name}");
        add_backup_directory(&mut sources, &paths::join(&opened.payload, &name), &name, None)?;
    }
    let tls = paths::join(&opened.payload, "tls");
    let with_tls = choice.panel_access && std::path::Path::new(&tls).is_dir();
    if with_tls {
        add_backup_directory(&mut sources, &tls, "tls", None)?;
    }
    let sources = finish_backup_sources(sources)?;
    // The archive, its contents unpacked, and the copy that takes the
    // place of what is there now.
    ensure_free_space(&stage, sources.iter().map(|source| source.size.max(0) as u64).sum::<u64>().saturating_mul(3))?;

    // With this host's keyring in it, if the backup had none.
    let info = HostBackupInfo { includes_secrets: true, ..opened.info() };
    let manifest = PluginStateBackupManifest { files: manifest_files(&sources).into(), host: Some(Box::new(info.clone())), ..opened.manifest.clone() };
    let archive = paths::join(&stage, "backup.tar.gz");
    write_backup_archive(&archive, &sources, manifest)?;
    let digest = crate::plugin_object::sha256_file(&archive)?;
    fsx::remove_if_exists(&config_file)?;

    let restore = HostRestoreJournal {
        config_path: host.config_path.clone(),
        panel_access: choice.panel_access,
        tls_dir: if with_tls { host.tls_dir() } else { String::new() },
        backup_created_at: opened.manifest.created_at.clone(),
        backup_hostname: info.hostname,
        backup_version: info.veer_version,
        safety_backup: choice.safety_backup.clone(),
        ..Default::default()
    };
    let payload = paths::join(&stage, "payload");
    let journal = host_restore_journal(&JournalParts { id: &id, digest: &digest, paths: host, host: &restore, stage: &stage, payload: &payload, keyring });
    check_journal(&journal, &host.database, &host.config_path)?;
    write_plugin_package_json_atomic(&path, &journal, false).map_err(|err| anyhow!("write restore journal: {err:#}"))?;
    cleanup.keep();
    Ok(id)
}

fn write_new_file(path: &str, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = fsx::create_new(path)?;
    file.write_all(data)?;
    Ok(file.sync_all()?)
}

/// Drops a restore no start has begun; false without one.
pub fn cancel_host_restore(database: &str) -> Result<bool> {
    let Some(journal) = pending_host_restore(database)? else { return Ok(false) };
    if journal.phase != PLUGIN_STATE_RESTORE_PHASE_STAGED {
        return Err(anyhow!("the restore has begun and cannot be cancelled"));
    }
    std::fs::remove_file(journal_path(database))?;
    fsx::remove_all(&journal.stage_root)?;
    Ok(true)
}

/// Removes the stages no journal speaks of: a restore was cut off before
/// its journal was written, or after it was removed. One a command may
/// still be writing to stays.
pub fn remove_abandoned_stages(host: &HostPaths) {
    if std::fs::symlink_metadata(journal_path(&host.database)).is_ok() {
        return;
    }
    let dir = paths::dir(&host.database);
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.strip_prefix(PLUGIN_STATE_RESTORE_STAGE_PREFIX).is_some_and(valid_plugin_package_id) && abandoned(&entry) {
            let _ = fsx::remove_all(&paths::join(&dir, &name));
        }
    }
}

/// Whether nothing was added to or taken from a work directory for an hour.
pub(crate) fn abandoned(entry: &std::fs::DirEntry) -> bool {
    let changed = entry.metadata().and_then(|info| info.modified());
    changed.is_ok_and(|time| time.elapsed().is_ok_and(|age| age >= ABANDONED_AFTER))
}

/// The journal must be one [`stage_host_restore`] wrote for this daemon.
fn check_journal(journal: &PluginStateRestoreJournal, database: &str, config_path: &str) -> Result<()> {
    let ours = journal.format_version == HOST_RESTORE_FORMAT_VERSION && valid_plugin_package_id(&journal.id);
    let Some(host) = journal.host.as_deref().filter(|_| ours) else {
        return Err(anyhow!("unsupported or invalid restore journal"));
    };
    if !paths::same_file_path(&host.config_path, config_path) {
        return Err(anyhow!("the restore is for the config {}, this Veer runs with {config_path}", host.config_path));
    }
    if paths::abs(&journal.plugins_root)? != journal.plugins_root {
        return Err(anyhow!("the restore's plugins directory is invalid"));
    }
    let host_paths = HostPaths {
        base_dir: paths::dir(database),
        config_path: host.config_path.clone(),
        database: database.to_string(),
        plugins_root: journal.plugins_root.clone(),
    };
    if !host.tls_dir.is_empty() && !paths::same_file_path(&host.tls_dir, &host_paths.tls_dir()) {
        return Err(anyhow!("the restore's certificate directory is invalid"));
    }
    let phase = if journal.phase == PHASE_CONFIRMED { PLUGIN_STATE_RESTORE_PHASE_APPLIED } else { &journal.phase };
    let checked = PluginStateRestoreJournal { phase: phase.to_string(), ..journal.clone() };
    let expected = |stage: &str, payload: &str| {
        host_restore_journal(&JournalParts { id: &journal.id, digest: &journal.archive_sha256, paths: &host_paths, host, stage, payload, keyring: true })
    };
    check_restore_journal(&checked, database, &journal.plugins_root, &expected)
}

/// A start of the daemon with a restored state that has not proved itself.
#[derive(Debug)]
pub struct HostRestoreSession {
    journal_path: String,
    journal: PluginStateRestoreJournal,
}

/// The start-up step, before config.json is read: applies a staged restore
/// or goes on with one a crash interrupted, and puts everything back when
/// a step fails or the daemon did not come up with it. An error means the
/// state on disk is neither the old nor the new one: do not start.
pub fn recover_pending_host_restore(database: &str, config_path: &str) -> Result<Option<HostRestoreSession>> {
    let database = paths::abs(go_trim_space(database))?;
    let config_path = paths::abs(config_path)?;
    let Some(journal) = pending_host_restore(&database)? else { return Ok(None) };
    check_journal(&journal, &database, &config_path).map_err(|err| anyhow!("restore journal: {err:#}"))?;
    let mut session = HostRestoreSession { journal_path: journal_path(&database), journal };
    match session.journal.phase.as_str() {
        PHASE_CONFIRMED => {
            session.finish(HOST_RESTORE_APPLIED, "")?;
            Ok(None)
        }
        PLUGIN_STATE_RESTORE_PHASE_FAILED => {
            let error = session.journal.last_error.clone();
            session.finish(HOST_RESTORE_FAILED, &error)?;
            Ok(None)
        }
        PLUGIN_STATE_RESTORE_PHASE_APPLIED if session.attempts() >= HOST_RESTORE_MAX_ATTEMPTS => {
            let mut error = "Veer did not start with the restored state".to_string();
            if !session.journal.last_error.is_empty() {
                error = format!("{error}: {}", session.journal.last_error);
            }
            session.put_back(HOST_RESTORE_ROLLED_BACK, &error)?;
            Ok(None)
        }
        PLUGIN_STATE_RESTORE_PHASE_APPLIED => {
            session.count_attempt()?;
            Ok(Some(session))
        }
        _ => match session.apply() {
            Ok(()) => Ok(Some(session)),
            Err(err) => {
                session.put_back(HOST_RESTORE_FAILED, &format!("{err:#}"))?;
                Ok(None)
            }
        },
    }
}

impl HostRestoreSession {
    pub fn id(&self) -> &str {
        &self.journal.id
    }

    fn attempts(&self) -> i64 {
        self.journal.host.as_ref().map_or(0, |host| host.attempts)
    }

    fn save(&self) -> Result<()> {
        write_plugin_package_json_atomic(&self.journal_path, &self.journal, true)
    }

    /// Keeps why this start ends before it serves: the record of a restore
    /// that is put back has the reason.
    pub fn note_failure(&mut self, reason: &str) {
        self.journal.last_error = reason.to_string();
        if let Err(err) = self.save() {
            veer_gocompat::log::printf!("restore {}: keep the reason: {err:#}", self.journal.id);
        }
    }

    fn count_attempt(&mut self) -> Result<()> {
        if let Some(host) = self.journal.host.as_deref_mut() {
            host.attempts += 1;
        }
        self.save()
    }

    fn apply(&mut self) -> Result<()> {
        self.unpack().map_err(|err| anyhow!("check the staged backup: {err:#}"))?;
        self.journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLYING.to_string();
        self.save()?;
        for index in 0..self.journal.items.len() {
            let item = &mut self.journal.items.as_vec_mut()[index];
            prepare_plugin_state_restore_item(item).map_err(|err| anyhow!("prepare {}: {err:#}", item.name))?;
            self.save()?;
        }
        for item in self.journal.items.iter() {
            // The plugins' state directory may not be there yet.
            veer_gocompat::os::mkdir_all(&paths::dir(&item.target), 0o700)?;
        }
        for index in 0..self.journal.items.len() {
            let name = self.journal.items[index].name.clone();
            install_plugin_state_restore_item(&self.journal_path, &mut self.journal, index).map_err(|err| anyhow!("install {name}: {err:#}"))?;
        }
        for item in self.journal.items.iter() {
            validate_plugin_state_restore_installed_item(item).map_err(|err| anyhow!("{} differs from the backup: {err:#}", item.name))?;
        }
        self.journal.phase = PLUGIN_STATE_RESTORE_PHASE_APPLIED.to_string();
        self.count_attempt()?;
        fsx::remove_all(&paths::join(&self.journal.stage_root, "payload"))
    }

    /// The staged archive against the journal's digest, unpacked again and
    /// checked.
    fn unpack(&self) -> Result<()> {
        let stage = &self.journal.stage_root;
        let archive = paths::join(stage, "backup.tar.gz");
        let (fresh, payload) = (paths::join(stage, "payload.verify"), paths::join(stage, "payload"));
        fsx::remove_all(&fresh)?;
        let (_, digest) = extract_backup_archive(&archive, &fresh, &validate_host_backup_manifest)?;
        if digest != self.journal.archive_sha256 {
            return Err(anyhow!("the staged archive has changed"));
        }
        for name in ["blobs", "files"] {
            veer_gocompat::os::mkdir_all(&paths::join(&fresh, &format!("state/{name}")), 0o700)?;
        }
        validate_plugin_state_sqlite(&paths::join(&fresh, "database/forward.db"))?;
        let key = paths::join(&fresh, &format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"));
        let keyring = bounded_regular_file_exists(&key, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
        if self.journal.items.iter().any(|item| item.name == "secret_key" && item.desired != keyring) {
            return Err(anyhow!("the keyring is not as the journal says"));
        }
        if keyring {
            crate::plugin_secrets::load_or_create_plugin_secret_keyring(&key)?;
        }
        let config = paths::join(&fresh, HOST_BACKUP_CONFIG_PATH);
        self.keep_host_members(&config)?;
        load_config_data(&std::fs::read(&config)?)?;
        fsx::remove_all(&payload)?;
        fsx::rename(&fresh, &payload)
    }

    /// Gives the unpacked `config` what this host's own has now for the
    /// members that stay as they are here: the API key, a port or a
    /// certificate may have changed while the restore waited. The outcome is
    /// kept in the stage before anything is moved, so a start that goes on
    /// after a crash installs the same file.
    fn keep_host_members(&self, config: &str) -> Result<()> {
        let Some(host) = self.journal.host.as_deref() else { return Ok(()) };
        let installed = paths::join(&self.journal.stage_root, INSTALLED_CONFIG_NAME);
        if std::fs::symlink_metadata(&installed).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
            let now = || {
                let doc = with_host_members(ConfigDocument::read(config)?, &ConfigDocument::read(&host.config_path)?, host.panel_access)?;
                load_config_data(&doc.data).map(|_| doc.data)
            };
            let data = match now() {
                Ok(data) => data,
                Err(err) => {
                    veer_gocompat::log::printf!("restore {}: the present config.json cannot be used, so what stays of it is as it was when the restore was asked for: {err:#}", self.journal.id);
                    std::fs::read(config)?
                }
            };
            crate::plugin_repository::write_plugin_package_file_atomic(&installed, &data, false, 0o600)?;
        }
        Ok(std::fs::write(config, std::fs::read(&installed)?)?)
    }

    fn put_back(&mut self, outcome: &str, error: &str) -> Result<()> {
        rollback_plugin_state_restore(&self.journal).map_err(|err| anyhow!("{error}; putting back the state before the restore failed: {err:#}"))?;
        self.journal.phase = PLUGIN_STATE_RESTORE_PHASE_FAILED.to_string();
        self.journal.last_error = error.to_string();
        self.save()?;
        self.finish(outcome, error)
    }

    /// Records the outcome and removes what the restore left.
    fn finish(&self, outcome: &str, error: &str) -> Result<()> {
        match outcome {
            HOST_RESTORE_APPLIED => veer_gocompat::log::printf!("restore {} applied", self.journal.id),
            _ => veer_gocompat::log::printf!("restore {} undone, the state before it is back: {error}", self.journal.id),
        }
        let host = self.journal.host.as_deref().cloned().unwrap_or_default();
        let record = HostRestoreRecord {
            id: self.journal.id.clone(),
            outcome: outcome.to_string(),
            error: error.to_string(),
            finished_at: GoTime::now().utc().format_rfc3339_nano(),
            backup_created_at: host.backup_created_at,
            backup_hostname: host.backup_hostname,
            backup_version: host.backup_version,
            safety_backup: host.safety_backup,
        };
        let dir = paths::join(&paths::dir(&self.journal.database_path), HOST_BACKUP_DIR_NAME);
        let written = veer_gocompat::os::mkdir_all(&dir, 0o700)
            .map_err(anyhow::Error::from)
            .and_then(|()| write_plugin_package_json_atomic(&paths::join(&dir, HOST_RESTORE_RECORD_NAME), &record, true));
        if let Err(err) = written {
            veer_gocompat::log::printf!("restore {}: record the outcome: {err:#}", self.journal.id);
        }
        cleanup_plugin_state_restore(&self.journal_path, &self.journal)
    }

    /// Takes over from the replaced database what describes this host now
    /// ([`CARRIED_TABLES`], and its DHCP leases if it has any): once, with
    /// the restored database open and nothing started. The replaced
    /// database may be the broken one a restore is to fix, so what cannot
    /// be read is left out.
    pub fn carry_host_tables(&mut self, db: &Db) -> Result<()> {
        if self.journal.host.as_ref().is_none_or(|host| host.carried) {
            return Ok(());
        }
        if let Some(item) = self.journal.items.iter().find(|item| item.name == "database" && item.had_original) {
            let old = OpenDb::plain(&item.backup);
            for table in CARRIED_TABLES.iter().copied().chain(["dhcpv4_leases"]) {
                if let Err(err) = carry_table(&old.0, db, table) {
                    veer_gocompat::log::printf!("restore {}: keep this host's {table}: {err:#}", self.journal.id);
                }
            }
        }
        if let Some(host) = self.journal.host.as_deref_mut() {
            host.carried = true;
        }
        self.save()
    }

    /// The daemon serves with the restored state: what it replaced goes.
    pub fn confirm(mut self) {
        self.journal.phase = PHASE_CONFIRMED.to_string();
        if let Err(err) = self.save().and_then(|()| self.finish(HOST_RESTORE_APPLIED, "")) {
            veer_gocompat::log::printf!("restore {}: {err:#}; the next start finishes it", self.journal.id);
        }
    }
}

/// A value of a carried row.
enum Cell {
    Int(i64),
    Text(String),
}

/// `table` of `new` as it is in `old`; DHCP leases only if `old` has some.
fn carry_table(old: &Db, new: &Db, table: &str) -> Result<()> {
    let Some((_, columns)) = veer_store::SCHEMA.iter().find(|(name, _)| *name == table) else {
        return Err(anyhow!("no such table"));
    };
    let names = columns.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(", ");
    let rows = query_rows(old, &format!("SELECT {names} FROM {table}"), &[], |row| {
        let cell = |(index, (_, kind)): (usize, &(&str, &str))| {
            Ok(if kind.starts_with("INTEGER") { Cell::Int(row.int64(index)?) } else { Cell::Text(row.string(index)?) })
        };
        columns.iter().enumerate().map(cell).collect::<Result<Vec<Cell>>>()
    })?;
    if rows.is_empty() && table == "dhcpv4_leases" {
        return Ok(());
    }
    let insert = format!("INSERT INTO {table} ({names}) VALUES ({})", vec!["?"; columns.len()].join(", "));
    let tx = new.begin()?;
    tx.exec(&format!("DELETE FROM {table}"), &[])?;
    for row in &rows {
        let args: Vec<&dyn ToSql> = row
            .iter()
            .map(|cell| -> &dyn ToSql {
                match cell {
                    Cell::Int(value) => value,
                    Cell::Text(value) => value,
                }
            })
            .collect();
        tx.exec(&insert, &args)?;
    }
    tx.commit()
}

/// The outcome of the last restore on this host.
pub fn last_host_restore(host: &HostPaths) -> Option<HostRestoreRecord> {
    let data = std::fs::read(paths::join(&host.backup_dir(), HOST_RESTORE_RECORD_NAME)).ok()?;
    let mut record = HostRestoreRecord::default();
    json::unmarshal(&data, &mut record).ok()?;
    Some(record)
}

#[cfg(test)]
mod tests;
