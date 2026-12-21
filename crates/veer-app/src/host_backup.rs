//! Full backups of an installation (not in Go): the panel's Settings page
//! and `veer backup`. A backup is the archive of plugin_state_backup.rs
//! (a deterministic `.tar.gz`, `backup.json` with the SHA-256 of every
//! entry first) in format 2:
//!
//! - `config/config.json`;
//! - `database/forward.db`, a `VACUUM INTO` copy without the tables that
//!   describe this host right now ([`HOST_TABLES`]);
//! - `state/blobs/`, `state/files/`: the data plugins keep outside the
//!   database;
//! - with secrets, the keyring of the plugin secrets and `tls/`.
//!
//! Plugin packages, process binaries, trusted publishers and repositories
//! are not in it, so restoring an uploaded backup never installs code; the
//! manifest lists what was installed. Without secrets the API key
//! is cut out of config.json, and plugin secrets stay in the database
//! encrypted, without the key.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_gocompat::time::GoTime;
use veer_store::{query_row, query_rows, Db, RuleStore};

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::config_document::ConfigDocument;
use crate::edition;
use crate::model::{Config, HostBackupInfo, HostBackupPlugin, PluginCatalog, PluginStateBackupFile, PluginStateBackupManifest};
use crate::plugin_blob_store::PLUGIN_BLOB_DIRECTORY_NAME;
use crate::plugin_file_store::{PLUGIN_FILE_DIRECTORY_NAME, PLUGIN_FILE_STAGING_DIRECTORY_NAME};
use crate::plugin_package_types::PLUGIN_PACKAGE_STATE_SUFFIX;
use crate::plugin_runtime::PLUGIN_RUNTIME_VERSION;
use crate::plugin_secret_fields::{plugin_secret_value_path, walk_plugin_json};
use crate::plugin_secrets::{new_plugin_secret_store, plugin_secret_envelope_key_id, PLUGIN_SECRET_ENVELOPE_FIELD, PLUGIN_SECRET_KEYRING_MAX_BYTES, PLUGIN_SECRET_KEY_FILE_SUFFIX};
use crate::plugin_state_backup::{
    add_backup_directory, add_plugin_state_backup_file, bounded_regular_file_exists, copy_plugin_state_backup_file, finish_backup_sources, fsx,
    install_plugin_state_backup_output, paths, plugin_state_directory_fingerprint, vacuum_plugin_state_backup_database, write_backup_archive,
    PLUGIN_STATE_BACKUP_ATTEMPTS,
};
use crate::plugin_state_restore::{backup_manifest_files, extract_backup_archive, validate_plugin_state_sqlite};

pub const HOST_BACKUP_FORMAT_VERSION: i64 = 2;
/// Safety backups, uploads and downloads in the making, beside the database.
pub const HOST_BACKUP_DIR_NAME: &str = "backups";
pub const HOST_BACKUP_CONFIG_PATH: &str = "config/config.json";
const CONFIG_MAX_BYTES: i64 = 4 << 20;
const TLS_FILE_MAX_BYTES: i64 = 1 << 20;

/// What the tables say about this host now, not how it is set up: the
/// network state plugins have applied, sessions, logs and work under way.
/// A backup leaves them empty and a restore keeps the host's own
/// ([`CARRIED_TABLES`]).
pub const HOST_TABLES: &[&str] = &[
    "plugin_owned_resources",
    "plugin_net_transactions",
    "web_session_revocations",
    "plugin_audit_logs",
    "plugin_logs",
    "plugin_event_deliveries",
    "plugin_operations",
];

/// The tables of [`HOST_TABLES`] a restored database takes over from the
/// one it replaces. Event deliveries and operations under way end with the
/// state they belonged to.
pub const CARRIED_TABLES: &[&str] =
    &["plugin_owned_resources", "plugin_net_transactions", "web_session_revocations", "plugin_audit_logs", "plugin_logs"];

/// The config members only a backup with secrets has: the API key, under its
/// present and its former name, and the plugin administrator token configs
/// from before the API key may still hold.
pub const SECRET_CONFIG_KEYS: &[&str] = &["api_key", "api_key_sha256", "web_token", "web_token_sha256", "plugin_admin_token", "plugin_admin_token_sha256"];

/// Where an installation keeps its state, as absolute paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostPaths {
    pub base_dir: String,
    pub config_path: String,
    pub database: String,
    pub plugins_root: String,
}

impl HostPaths {
    /// Of the daemon or CLI whose state is in `base_dir`.
    pub fn new(base_dir: &str, config_path: &str, plugins_dir: &str) -> Result<HostPaths> {
        let base_dir = paths::abs(base_dir)?;
        let below = |path: &str| if paths::abs(path).is_ok_and(|abs| abs == paths::clean(path)) { paths::clean(path) } else { paths::join(&base_dir, path) };
        Ok(HostPaths {
            config_path: below(config_path),
            database: below(crate::cli_main::VEER_CLI_DATABASE_FILE),
            plugins_root: below(&normalize_plugins_dir(plugins_dir)),
            base_dir,
        })
    }

    pub fn backup_dir(&self) -> String {
        paths::join(&self.base_dir, HOST_BACKUP_DIR_NAME)
    }

    pub fn tls_dir(&self) -> String {
        paths::join(&self.base_dir, crate::api_tls::PANEL_TLS_DIR_NAME)
    }

    pub fn keyring(&self) -> String {
        format!("{}{PLUGIN_SECRET_KEY_FILE_SUFFIX}", self.database)
    }

    /// The data directories of the plugins: the name in the archive and the
    /// directory.
    pub fn plugin_data(&self) -> Vec<(&'static str, String)> {
        if !edition::PLUGIN_HOST {
            return Vec::new();
        }
        let state = format!("{}{PLUGIN_PACKAGE_STATE_SUFFIX}", self.plugins_root);
        vec![("blobs", paths::join(&state, PLUGIN_BLOB_DIRECTORY_NAME)), ("files", paths::join(&state, PLUGIN_FILE_DIRECTORY_NAME))]
    }

    /// The backup directory, made if need be (0700).
    pub fn ensure_backup_dir(&self) -> Result<String> {
        let dir = self.backup_dir();
        veer_gocompat::os::mkdir_all(&dir, 0o700)?;
        let info = fsx::lstat(&dir)?;
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(anyhow!("{dir} must be a regular directory"));
        }
        fsx::chmod(&dir, 0o700)?;
        Ok(dir)
    }
}

/// What a backup is made of besides the files.
#[derive(Debug, Clone, Default)]
pub struct HostBackupOptions {
    pub include_secrets: bool,
    pub info: HostBackupInfo,
}

/// The archive [`create_host_backup`] wrote.
#[derive(Debug, Clone, Default)]
pub struct HostBackupResult {
    pub manifest: PluginStateBackupManifest,
    pub bytes: u64,
    pub sha256: String,
}

/// The installed plugins as the manifest lists them.
pub fn host_backup_plugins(catalog: &PluginCatalog) -> Vec<HostBackupPlugin> {
    let listed = catalog.plugins.iter().filter(|plugin| !plugin.builtin && !plugin.plugin_manifest_id.is_empty());
    listed
        .map(|plugin| HostBackupPlugin {
            id: plugin.plugin_manifest_id.clone(),
            name: plugin.plugin_manifest__name.clone(),
            version: plugin.plugin_manifest__version.clone(),
            enabled: plugin.enabled,
        })
        .collect()
}

/// This Veer, for the manifest.
pub fn host_backup_info(stamp: &crate::cli_main::BuildStamp, plugins: Vec<HostBackupPlugin>) -> HostBackupInfo {
    let build = crate::cli_main::veer_build_info(stamp);
    HostBackupInfo {
        veer_version: crate::cli_main::veer_version_label(&build),
        revision: build.revision,
        hostname: crate::host_summary::current_host_summary().name,
        platform: build.platform,
        edition: build.edition,
        store: veer_store::ENGINE_NAME.to_string(),
        includes_secrets: false,
        plugins: plugins.into(),
    }
}

/// A directory removed with all it holds when this goes away.
pub(crate) struct WorkDir(pub String);

impl WorkDir {
    pub fn new(parent: &str, pattern: &str) -> Result<WorkDir> {
        Ok(WorkDir(paths::clean(&veer_gocompat::os::mkdir_temp(parent, pattern)?)))
    }

    /// Leaves the directory where it is.
    pub fn keep(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// A database closed when this goes away.
pub(crate) struct OpenDb(pub Db);

impl OpenDb {
    /// `path` as it is, over one connection, without Veer's schema work.
    pub fn plain(path: &str) -> OpenDb {
        let db = Db::open(path);
        db.set_max_open_conns(1);
        OpenDb(db)
    }

    /// `path` brought to this build's schema.
    pub fn current(path: &str) -> Result<OpenDb> {
        crate::db::init_db(path).map(OpenDb)
    }
}

impl Drop for OpenDb {
    fn drop(&mut self) {
        let _ = self.0.close();
    }
}

/// Writes a backup of the installation at `paths`, whose database is open
/// as `db`, to the new file `output`. A change of the plugin data while it
/// is copied starts over, three times at most.
pub fn create_host_backup(db: &Db, host: &HostPaths, options: &HostBackupOptions, output: &str) -> Result<HostBackupResult> {
    let work = WorkDir::new(&paths::dir(output), ".work-*")?;
    let mut last_err = anyhow!("plugin data changed while the backup was made");
    for attempt in 0..PLUGIN_STATE_BACKUP_ATTEMPTS {
        let before = live_fingerprint(host)?;
        let dir = paths::join(&work.0, &attempt.to_string());
        fsx::mkdir(&dir)?;
        let database = snapshot_database(db, &dir)?;
        let mut sources = Vec::new();
        add_plugin_state_backup_file(&mut sources, &database, "database/forward.db")?;
        let config = paths::join(&dir, "config.json");
        write_config_copy(&host.config_path, &config, options.include_secrets)?;
        add_plugin_state_backup_file(&mut sources, &config, HOST_BACKUP_CONFIG_PATH)?;
        if options.include_secrets {
            if edition::PLUGIN_HOST && bounded_regular_file_exists(&host.keyring(), PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)? {
                let key = paths::join(&dir, "secrets.key");
                copy_plugin_state_backup_file(&host.keyring(), &key, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
                add_plugin_state_backup_file(&mut sources, &key, &format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"))?;
            }
            for name in tls_file_names(&host.tls_dir())? {
                add_plugin_state_backup_file(&mut sources, &paths::join(&host.tls_dir(), &name), &format!("tls/{name}"))?;
            }
        }
        for (name, disk) in host.plugin_data() {
            add_backup_directory(&mut sources, &disk, &format!("state/{name}"), Some(skip_staging))?;
        }
        let sources = finish_backup_sources(sources)?;
        let manifest = PluginStateBackupManifest {
            format_version: HOST_BACKUP_FORMAT_VERSION,
            created_at: GoTime::now().utc().format_rfc3339_nano(),
            runtime_version: PLUGIN_RUNTIME_VERSION.to_string(),
            files: manifest_files(&sources).into(),
            host: Some(Box::new(HostBackupInfo { includes_secrets: options.include_secrets, ..options.info.clone() })),
        };
        let archive = paths::join(&dir, "backup.tar.gz");
        let written = write_backup_archive(&archive, &sources, manifest);
        if live_fingerprint(host)? != before {
            if let Err(err) = written {
                last_err = err;
            }
            fsx::remove_all(&dir)?;
            continue;
        }
        let manifest = written?;
        let sha256 = crate::plugin_object::sha256_file(&archive)?;
        let bytes = fsx::lstat(&archive)?.len();
        install_plugin_state_backup_output(&archive, output, false)?;
        return Ok(HostBackupResult { manifest, bytes, sha256 });
    }
    Err(last_err)
}

pub(crate) fn manifest_files(sources: &[crate::plugin_state_backup::PluginStateBackupSource]) -> Vec<PluginStateBackupFile> {
    sources.iter().map(|source| PluginStateBackupFile { path: source.archive_path.clone(), sha256: source.digest.clone(), bytes: source.size }).collect()
}

/// Uploads a plugin has not finished.
pub(crate) fn skip_staging(rel: &str, _is_dir: bool) -> bool {
    rel.split('/').next() == Some(PLUGIN_FILE_STAGING_DIRECTORY_NAME)
}

fn live_fingerprint(host: &HostPaths) -> Result<String> {
    let mut parts = Vec::new();
    for (_, dir) in host.plugin_data() {
        parts.push(plugin_state_directory_fingerprint(&dir, Some(skip_staging))?);
    }
    if edition::PLUGIN_HOST && bounded_regular_file_exists(&host.keyring(), PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)? {
        parts.push(crate::plugin_object::sha256_file(&host.keyring())?);
    }
    Ok(parts.join("\n"))
}

/// A copy of `db` in `dir` with the tables of [`HOST_TABLES`] empty. The
/// second copy leaves no trace of their rows in unused pages.
fn snapshot_database(db: &Db, dir: &str) -> Result<String> {
    let (full, clean) = (paths::join(dir, "full.db"), paths::join(dir, "forward.db"));
    vacuum_plugin_state_backup_database(Some(db), &full)?;
    {
        let copy = OpenDb::plain(&full);
        for table in HOST_TABLES {
            copy.0.exec(&format!("DELETE FROM {table}"), &[]).map_err(|err| anyhow!("clear {table} in the backup: {err:#}"))?;
        }
        vacuum_plugin_state_backup_database(Some(&copy.0), &clean)?;
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        fsx::remove_if_exists(&format!("{full}{suffix}"))?;
    }
    Ok(clean)
}

fn write_config_copy(config_path: &str, destination: &str, include_secrets: bool) -> Result<()> {
    use std::io::Write;
    let mut doc = ConfigDocument::read(config_path)?;
    crate::config::load_config_data(&doc.data).map_err(|err| anyhow!("{config_path}: {err:#}"))?;
    if !include_secrets {
        for key in SECRET_CONFIG_KEYS {
            doc = doc.without(key)?;
        }
    }
    let mut file = fsx::create_new(destination)?;
    file.write_all(&doc.data)?;
    file.sync_all()?;
    Ok(())
}

/// The certificates and keys in the panel's certificate directory.
fn tls_file_names(dir: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let mut failure = None;
    fsx::walk_dir(dir, &mut |rel, entry| {
        match entry {
            Ok(entry) if valid_tls_file_name(rel) && entry.metadata.is_file() && entry.metadata.len() as i64 <= TLS_FILE_MAX_BYTES => names.push(rel.to_string()),
            Ok(_) => {}
            // No certificate was ever made here.
            Err(_) if rel == "." && std::fs::symlink_metadata(dir).is_err() => {}
            Err(err) => failure = Some(err),
        }
        fsx::Walk::Skip
    });
    failure.map_or(Ok(names), Err)
}

fn valid_tls_file_name(name: &str) -> bool {
    let base = name.strip_suffix(".crt").or_else(|| name.strip_suffix(".key")).unwrap_or_default();
    !base.is_empty() && base.len() <= 100 && base.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_host_backup_path(name: &str) -> bool {
    name == HOST_BACKUP_CONFIG_PATH
        || name == "database/forward.db"
        || name == format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}")
        || name.starts_with("state/blobs/")
        || name.starts_with("state/files/")
        || name.strip_prefix("tls/").is_some_and(valid_tls_file_name)
}

/// The files of a full backup by path.
pub fn validate_host_backup_manifest(manifest: &PluginStateBackupManifest) -> Result<BTreeMap<String, PluginStateBackupFile>> {
    let Some(info) = &manifest.host else {
        return Err(if manifest.format_version == 1 {
            anyhow!("this is a plugin state backup made with `veer plugin backup`: restore it with `veer plugin restore`")
        } else {
            anyhow!("this archive is not a Veer backup")
        });
    };
    if manifest.format_version != HOST_BACKUP_FORMAT_VERSION {
        return Err(anyhow!("the backup has format {}, which this Veer does not read: update Veer first", manifest.format_version));
    }
    if info.store != veer_store::ENGINE_NAME {
        return Err(anyhow!("the backup's database is of the {} store, this Veer uses the {} store", info.store, veer_store::ENGINE_NAME));
    }
    let files = backup_manifest_files(manifest, &valid_host_backup_path)?;
    if !files.contains_key(HOST_BACKUP_CONFIG_PATH) {
        return Err(anyhow!("the backup holds no config.json"));
    }
    if !info.includes_secrets && files.keys().any(|name| name.starts_with("tls/") || name.ends_with(PLUGIN_SECRET_KEY_FILE_SUFFIX)) {
        return Err(anyhow!("the backup says it holds no secrets but has some"));
    }
    if files.get(HOST_BACKUP_CONFIG_PATH).is_some_and(|file| file.bytes > CONFIG_MAX_BYTES) {
        return Err(anyhow!("the backup's config.json is too large"));
    }
    Ok(files)
}

/// How many of the things people set up a database holds, in the order the
/// panel lists them.
pub fn configuration_counts(db: &Db) -> Result<Vec<(&'static str, i64)>> {
    const COUNTED: &[(&str, &str)] = &[
        ("rules", "rules"),
        ("ranges", "ranges"),
        ("sites", "sites"),
        ("egress_nats", "egress_nats"),
        ("managed_networks", "managed_networks"),
        ("reservations", "managed_network_reservations"),
        ("ipv6_assignments", "ipv6_assignments"),
        ("plugin_records", "plugin_records"),
    ];
    COUNTED.iter().map(|(name, table)| Ok((*name, query_row(db, &format!("SELECT COUNT(*) FROM {table}"), &[], |row| row.int64(0))?))).collect()
}

/// A backup unpacked and ready to be restored: what `payload` holds is what
/// the restore installs, apart from config.json.
#[derive(Debug, Clone, Default)]
pub struct OpenedHostBackup {
    pub manifest: PluginStateBackupManifest,
    pub sha256: String,
    pub bytes: u64,
    pub payload: String,
    pub counts: Vec<(&'static str, i64)>,
    /// Plugin secrets neither the backup's key nor this host's opens, by
    /// plugin. They have been cleared.
    pub lost_secrets: BTreeMap<String, i64>,
}

impl OpenedHostBackup {
    pub fn info(&self) -> HostBackupInfo {
        self.manifest.host.as_deref().cloned().unwrap_or_default()
    }

    pub fn database(&self) -> String {
        paths::join(&self.payload, "database/forward.db")
    }

    pub fn config(&self) -> String {
        paths::join(&self.payload, HOST_BACKUP_CONFIG_PATH)
    }
}

/// Unpacks `archive` into the new directory `payload` and checks it: the
/// digests, the database (brought to this build's schema), the plugin
/// secrets. Without a key in the backup this host's is taken.
pub fn open_host_backup(archive: &str, payload: &str, host: &HostPaths) -> Result<OpenedHostBackup> {
    let check = |manifest: &PluginStateBackupManifest| {
        let files = validate_host_backup_manifest(manifest)?;
        let needed = files.values().map(|file| file.bytes.max(0) as u64).sum();
        ensure_free_space(&paths::dir(payload), needed)?;
        Ok(files)
    };
    let (manifest, sha256) = extract_backup_archive(archive, payload, &check)?;
    let mut opened =
        OpenedHostBackup { manifest, sha256, bytes: fsx::lstat(archive)?.len(), payload: payload.to_string(), ..Default::default() };
    for name in ["blobs", "files"] {
        veer_gocompat::os::mkdir_all(&paths::join(payload, &format!("state/{name}")), 0o700)?;
    }
    ConfigDocument::read(&opened.config()).map_err(|_| anyhow!("the backup's config.json is not valid"))?;
    let database = opened.database();
    validate_plugin_state_sqlite(&database)?;
    let keyring = format!("{database}{PLUGIN_SECRET_KEY_FILE_SUFFIX}");
    let limit = PLUGIN_SECRET_KEYRING_MAX_BYTES as i64;
    if edition::PLUGIN_HOST && !bounded_regular_file_exists(&keyring, limit)? && bounded_regular_file_exists(&host.keyring(), limit)? {
        copy_plugin_state_backup_file(&host.keyring(), &keyring, limit)?;
    }
    let db = OpenDb::current(&database).map_err(|err| anyhow!("open the backup's database: {err:#}"))?;
    for table in HOST_TABLES {
        db.0.exec(&format!("DELETE FROM {table}"), &[])?;
    }
    if edition::PLUGIN_HOST {
        opened.lost_secrets = clear_unreadable_secrets(&db.0)?;
    }
    opened.counts = configuration_counts(&db.0)?;
    Ok(opened)
}

/// Replaces the plugin secrets no key here opens with "", which plugins
/// read as not set; how many, by plugin.
fn clear_unreadable_secrets(db: &Db) -> Result<BTreeMap<String, i64>> {
    let mut lost = BTreeMap::new();
    let encrypted = query_rows(db, "SELECT id FROM plugin_records WHERE instr(data_json, ?) > 0", &[&PLUGIN_SECRET_ENVELOPE_FIELD], |row| row.int64(0))?;
    if encrypted.is_empty() {
        return Ok(lost);
    }
    let Some(store) = new_plugin_secret_store(Some(db))? else { return Ok(lost) };
    for record in veer_store::get_all_plugin_records(db)?.iter().filter(|record| encrypted.contains(&record.id)) {
        let mut cleared = 0;
        let mut visit = |path: &[String], value: &[u8]| -> Result<(Vec<u8>, bool)> {
            if plugin_secret_envelope_key_id(value).is_none() {
                return Ok((value.to_vec(), false));
            }
            let field = if path.is_empty() { "$".to_string() } else { plugin_secret_value_path(path) };
            if store.decrypt_json(&record.plugin_id, &record.resource_id, &record.record_key, &field, value).is_ok() {
                return Ok((value.to_vec(), true));
            }
            cleared += 1;
            Ok((b"\"\"".to_vec(), true))
        };
        let data = walk_plugin_json(record.data_json.as_bytes(), &mut Vec::new(), &mut visit)?;
        if cleared > 0 {
            veer_store::rewrite_plugin_record_data(db, record.id, &String::from_utf8_lossy(&data))?;
            *lost.entry(record.plugin_id.clone()).or_default() += cleared;
        }
    }
    Ok(lost)
}

/// Bytes an unprivileged process could still write below `dir`; None where
/// the system does not say.
pub fn free_space(dir: &str) -> Option<u64> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(dir).ok()?;
        Some(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// How much is left free for everything else on the disk.
const FREE_SPACE_RESERVE: u64 = 64 << 20;

pub fn ensure_free_space(dir: &str, needed: u64) -> Result<()> {
    match free_space(dir) {
        Some(free) if free < needed.saturating_add(FREE_SPACE_RESERVE) => {
            Err(anyhow!("not enough disk space: {} MB needed, {} MB free", (needed + FREE_SPACE_RESERVE).div_ceil(1 << 20), free >> 20))
        }
        _ => Ok(()),
    }
}

/// The bytes of everything a backup of `host` copies, before compression.
pub fn host_backup_source_bytes(host: &HostPaths) -> u64 {
    let size = |path: &str| std::fs::metadata(path).map(|info| info.len()).unwrap_or_default();
    let mut total = size(&host.config_path) + size(&host.database);
    for (_, dir) in host.plugin_data() {
        fsx::walk_dir(&dir, &mut |rel, entry| {
            if skip_staging(rel, false) {
                return fsx::Walk::Skip;
            }
            if let Ok(entry) = entry.as_ref().map(|entry| &entry.metadata).map_err(|_| ()) {
                total += if entry.is_file() { entry.len() } else { 0 };
            }
            fsx::Walk::Continue
        });
    }
    total
}

/// `<prefix>-<host>-<local time>[-with-secrets].tar.gz`.
pub fn host_backup_file_name(prefix: &str, hostname: &str, include_secrets: bool) -> String {
    let host: String = hostname.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).take(40).collect();
    let host = host.trim_matches('-');
    let stamp = GoTime::now().format("20060102-150405");
    let parts = [prefix, host, &stamp, if include_secrets { "with-secrets" } else { "" }];
    format!("{}.tar.gz", parts.iter().filter(|part| !part.is_empty()).copied().collect::<Vec<_>>().join("-"))
}

/// The plugins a config's directory holds, read without starting anything.
pub fn installed_plugins(cfg: &Config, host: &HostPaths, db: Option<&Db>) -> Vec<HostBackupPlugin> {
    let mut cfg = cfg.clone();
    if go_trim_space(&cfg.plugins_dir).is_empty() || !cfg.plugins_dir.starts_with('/') {
        cfg.plugins_dir = host.plugins_root.clone();
    }
    host_backup_plugins(&crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), db.map(|db| db as &dyn RuleStore)))
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
