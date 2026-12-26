//! What the panel's Settings page works with (not in Go): the backups in
//! the making, the one looked at for a restore, and where this
//! installation is. The routes are in api/settings.rs; host_backup.rs and
//! host_restore.rs do the work.
//!
//! One backup operation runs at a time. Files in the making live under
//! `<install dir>/backups/` with a leading dot; what a daemon left there is
//! removed when the next one starts.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::api_tls::PanelTls;
use crate::cli_main::BuildStamp;
use crate::gosync::Mutex;
use crate::host_config::ChangeRefusal;
use crate::host_backup::{
    configuration_counts, create_host_backup, ensure_free_space, free_space, host_backup_file_name, host_backup_info, host_backup_source_bytes,
    installed_plugins, open_host_backup, HostBackupOptions, HostPaths, OpenedHostBackup, WorkDir,
};
use crate::host_restore::{
    abandoned, address_on_this_host, cancel_host_restore, last_host_restore, pending_host_restore, remove_abandoned_stages, restored_config,
    stage_host_restore, HostRestoreChoice, HostRestoreRecord, RestoredConfig,
};
use crate::model::{Config, HostBackupInfo, HostBackupPlugin};
use crate::plugin_state_backup::{fsx, paths};

/// How long a finished export can be downloaded.
pub const EXPORT_KEPT: Duration = Duration::from_secs(600);
/// How long an opened backup waits for the decision to restore it.
pub const CANDIDATE_KEPT: Duration = Duration::from_secs(1800);
/// The largest archive the panel takes (host_backup.rs bounds what it may
/// unpack to).
pub const UPLOAD_MAX_BYTES: i64 = 4 << 30;
/// Backups made before a restore that are kept.
const SAFETY_BACKUPS_KEPT: usize = 3;
const SAFETY_BACKUP_PREFIX: &str = "veer-before-restore";
/// How long the answer that announces a restart has to reach the client.
const RESTART_DELAY: Duration = Duration::from_millis(800);

/// Where the daemon whose API this is runs and what it was built from.
#[derive(Debug, Clone, Default)]
pub struct ApiHost {
    pub base_dir: String,
    pub config_path: String,
    pub stamp: BuildStamp,
}

/// Why a request about backups is refused: the HTTP status, a code for the
/// panel and the text.
#[derive(Debug)]
pub struct SettingsRefusal {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for SettingsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SettingsRefusal {}

pub fn refusal(status: u16, code: &'static str, message: impl Into<String>) -> anyhow::Error {
    SettingsRefusal { status, code, message: message.into() }.into()
}

/// An archive ready to be downloaded.
#[derive(Debug, Clone)]
pub struct Download {
    pub id: String,
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub includes_secrets: bool,
    /// Made for this download; a saved backup stays where it is.
    temporary: bool,
    until: Instant,
}

/// A backup opened for a restore.
struct Candidate {
    id: String,
    file_name: String,
    opened: OpenedHostBackup,
    until: Instant,
    /// Holds the unpacked backup; removed with the candidate.
    _dir: WorkDir,
}

#[derive(Default)]
struct Work {
    busy: Option<&'static str>,
    download: Option<Download>,
    candidate: Option<Candidate>,
    restarting: bool,
}

pub struct HostSettings {
    pub paths: HostPaths,
    pub stamp: BuildStamp,
    pub panel: Option<Arc<PanelTls>>,
    pub started_at: GoTime,
    cfg: Arc<Config>,
    db: Option<Db>,
    work: Mutex<Work>,
    /// One change of config.json at a time (the certificate's paths are in
    /// it too).
    pub config_file: Mutex<()>,
}

/// Ends the operation under way when it goes away.
struct Busy<'a>(&'a HostSettings);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.work.lock().busy = None;
    }
}

/// What [`HostSettings::restore`] has brought about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreStarted {
    pub id: String,
    pub safety_backup: String,
    /// The daemon restarts by itself; else someone has to restart it.
    pub restarting: bool,
}

/// A backup file kept on this host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SavedBackup {
    pub name: String,
    pub bytes: u64,
    pub created_at: String,
}

impl HostSettings {
    pub fn new(cfg: Arc<Config>, db: Option<Db>, host: ApiHost, panel: Option<Arc<PanelTls>>) -> Result<HostSettings> {
        let paths = HostPaths::new(&host.base_dir, &host.config_path, &cfg.plugins_dir)?;
        Ok(HostSettings {
            paths,
            stamp: host.stamp,
            panel,
            started_at: GoTime::now(),
            cfg,
            db,
            work: Mutex::new(Work::default()),
            config_file: Mutex::new(()),
        })
    }

    /// Removes what an earlier daemon left unfinished, and what a command
    /// that was cut off left (`.cli-`, a restore half staged).
    pub fn remove_leftovers(&self) {
        remove_abandoned_stages(&self.paths);
        let dir = self.paths.backup_dir();
        let Ok(entries) = std::fs::read_dir(&dir) else { return };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let ours = [".export-", ".upload-", ".work-"].iter().any(|prefix| name.starts_with(prefix));
            if ours || (name.starts_with(".cli-") && abandoned(&entry)) {
                let _ = fsx::remove_all(&paths::join(&dir, &name));
            }
        }
    }

    /// Whether a restore waits for the next start.
    pub fn restore_pending(&self) -> bool {
        pending_host_restore(&self.paths.database).is_ok_and(|pending| pending.is_some())
    }

    fn database(&self) -> Result<&Db> {
        self.db.as_ref().ok_or_else(|| refusal(503, "unavailable", "the database is not open"))
    }

    fn begin(&self, operation: &'static str) -> Result<Busy<'_>> {
        let mut work = self.work.lock();
        if work.restarting {
            return Err(refusal(409, "restarting", "Veer is restarting to apply a restore"));
        }
        if let Some(running) = work.busy {
            return Err(refusal(409, "busy", format!("a backup operation ({running}) is under way")));
        }
        work.busy = Some(operation);
        Ok(Busy(self))
    }

    /// Drops what waited too long.
    fn expire(&self) {
        let now = Instant::now();
        let mut work = self.work.lock();
        if work.download.as_ref().is_some_and(|download| download.until <= now) {
            discard(work.download.take());
        }
        // An operation may be reading the candidate.
        if work.busy.is_none() && work.candidate.as_ref().is_some_and(|candidate| candidate.until <= now) {
            work.candidate = None;
        }
    }

    /// Has [`HostSettings::expire`] run a little after `delay`.
    fn expire_after(self: &Arc<Self>, delay: Duration) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let settings = Arc::downgrade(self);
        runtime.spawn(async move {
            tokio::time::sleep(delay + Duration::from_secs(1)).await;
            if let Some(settings) = settings.upgrade() {
                let _ = tokio::task::spawn_blocking(move || settings.expire()).await;
            }
        });
    }

    fn info(&self) -> HostBackupInfo {
        host_backup_info(&self.stamp, self.plugins())
    }

    fn plugins(&self) -> Vec<HostBackupPlugin> {
        installed_plugins(&self.cfg, &self.paths, self.db.as_ref())
    }

    /// Makes a backup to download.
    pub fn export(self: &Arc<Self>, include_secrets: bool) -> Result<Download> {
        let _busy = self.begin("export")?;
        discard(self.work.lock().download.take());
        let dir = self.paths.ensure_backup_dir()?;
        // The archive, and at most as much again for the copies it is
        // made from.
        ensure_free_space(&dir, host_backup_source_bytes(&self.paths).saturating_mul(2))?;
        let info = self.info();
        let id = crate::plugin_package_trust::new_plugin_package_id()?;
        let path = paths::join(&dir, &format!(".export-{id}"));
        let name = host_backup_file_name("veer-backup", &info.hostname, include_secrets);
        let options = HostBackupOptions { include_secrets, info };
        let made = create_host_backup(self.database()?, &self.paths, &options, &path)?;
        let download = Download {
            id,
            name,
            path,
            bytes: made.bytes,
            sha256: made.sha256,
            includes_secrets: include_secrets,
            temporary: true,
            until: Instant::now() + EXPORT_KEPT,
        };
        self.work.lock().download = Some(download.clone());
        self.expire_after(EXPORT_KEPT);
        veer_gocompat::log::printf!("settings: made a backup {} management keys ({} bytes)", if include_secrets { "with" } else { "without" }, download.bytes);
        Ok(download)
    }

    /// The archive a download id stands for.
    pub fn download(&self, id: &str) -> Option<Download> {
        self.expire();
        self.work.lock().download.clone().filter(|download| download.id == id)
    }

    /// The backups kept on this host, the newest first.
    pub fn saved(&self) -> Vec<SavedBackup> {
        let Ok(entries) = std::fs::read_dir(self.paths.backup_dir()) else { return Vec::new() };
        let mut saved: Vec<(std::time::SystemTime, SavedBackup)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(info) = entry.metadata().ok().filter(|info| info.is_file() && valid_saved_name(&name)) else { continue };
            let modified = info.modified().unwrap_or(std::time::UNIX_EPOCH);
            let unix = modified.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
            saved.push((modified, SavedBackup { name, bytes: info.len(), created_at: GoTime::unix(unix, 0).utc().format_rfc3339() }));
        }
        saved.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.name.cmp(&a.1.name)));
        saved.into_iter().map(|(_, backup)| backup).collect()
    }

    fn saved_path(&self, name: &str) -> Result<String> {
        self.saved()
            .iter()
            .find(|backup| backup.name == name)
            .map(|backup| paths::join(&self.paths.backup_dir(), &backup.name))
            .ok_or_else(|| refusal(404, "not_found", "there is no such backup"))
    }

    /// Makes a saved backup ready to be downloaded.
    pub fn download_saved(self: &Arc<Self>, name: &str) -> Result<Download> {
        let path = self.saved_path(name)?;
        let _busy = self.begin("download")?;
        let download = Download {
            id: crate::plugin_package_trust::new_plugin_package_id()?,
            name: name.to_string(),
            bytes: std::fs::metadata(&path)?.len(),
            sha256: crate::plugin_object::sha256_file(&path)?,
            path,
            includes_secrets: true,
            temporary: false,
            until: Instant::now() + EXPORT_KEPT,
        };
        discard(self.work.lock().download.replace(download.clone()));
        self.expire_after(EXPORT_KEPT);
        Ok(download)
    }

    pub fn delete_saved(&self, name: &str) -> Result<()> {
        let path = self.saved_path(name)?;
        let _busy = self.begin("delete")?;
        std::fs::remove_file(&path)?;
        Ok(())
    }

    /// Opens a saved backup for a restore.
    pub fn open_saved(self: &Arc<Self>, name: &str) -> Result<()> {
        let path = self.saved_path(name)?;
        let _busy = self.begin("check")?;
        let dir = self.candidate_dir()?;
        self.open(&path, name, dir)
    }

    /// Takes an uploaded archive and opens it for a restore. `receive`
    /// writes it to the path it is given.
    pub fn upload(self: &Arc<Self>, file_name: &str, length: i64, receive: &mut dyn FnMut(&mut std::fs::File) -> Result<()>) -> Result<()> {
        let _busy = self.begin("upload")?;
        let dir = self.candidate_dir()?;
        if length > 0 {
            ensure_free_space(&dir.0, length as u64)?;
        }
        let archive = paths::join(&dir.0, "backup.tar.gz");
        let mut file = fsx::create_new(&archive)?;
        receive(&mut file)?;
        drop(file);
        self.open(&archive, file_name, dir)?;
        // Only what it holds is needed from here on.
        fsx::remove_if_exists(&archive)
    }

    fn candidate_dir(&self) -> Result<WorkDir> {
        self.work.lock().candidate = None;
        WorkDir::new(&self.paths.ensure_backup_dir()?, ".upload-*")
    }

    fn open(self: &Arc<Self>, archive: &str, file_name: &str, dir: WorkDir) -> Result<()> {
        let invalid = |err: anyhow::Error| if err.is::<SettingsRefusal>() { err } else { refusal(422, "invalid_backup", format!("{err:#}")) };
        let opened = open_host_backup(archive, &paths::join(&dir.0, "payload"), &self.paths).map_err(invalid)?;
        restored_config(&opened, &self.paths, false).map_err(invalid)?;
        let candidate = Candidate {
            id: crate::plugin_package_trust::new_plugin_package_id()?,
            file_name: file_name.to_string(),
            opened,
            until: Instant::now() + CANDIDATE_KEPT,
            _dir: dir,
        };
        self.work.lock().candidate = Some(candidate);
        self.expire_after(CANDIDATE_KEPT);
        Ok(())
    }

    pub fn discard_candidate(&self) -> Result<()> {
        let _busy = self.begin("discard")?;
        self.work.lock().candidate = None;
        Ok(())
    }

    /// Restores the opened backup `id`: saves the state as it is, stages
    /// the backup and restarts the daemon, which applies it. `usable`
    /// judges the panel settings of the backup when they are to come along.
    pub fn restore(self: &Arc<Self>, id: &str, panel_access: bool, usable: &PanelSettingsCheck<'_>) -> Result<RestoreStarted> {
        self.expire();
        let _busy = self.begin("restore")?;
        let Some(candidate) = self.work.lock().candidate.take() else {
            return Err(refusal(409, "no_candidate", "no backup is open for a restore: choose the file again"));
        };
        let restored = self.restore_candidate(&candidate, id, panel_access, usable);
        if restored.is_err() {
            self.work.lock().candidate = Some(candidate);
        }
        restored
    }

    fn restore_candidate(&self, candidate: &Candidate, id: &str, panel_access: bool, usable: &PanelSettingsCheck<'_>) -> Result<RestoreStarted> {
        if candidate.id != id {
            return Err(refusal(409, "other_candidate", "another backup was opened since: look at it again"));
        }
        if pending_host_restore(&self.paths.database)?.is_some() {
            return Err(refusal(409, "pending", "a restore already waits for the next start of Veer"));
        }
        let config = restored_config(&candidate.opened, &self.paths, panel_access).map_err(|err| refusal(422, "invalid_backup", format!("{err:#}")))?;
        if panel_access {
            usable(&config.cfg)?;
        }
        let safety_backup = make_safety_backup(self.database()?, &self.paths, self.info())?;
        let choice = HostRestoreChoice { config: config.data, panel_access, safety_backup: safety_backup.clone() };
        let id = stage_saved_restore(&candidate.opened, &self.paths, &choice)?;
        if let Err(err) = drop_old_safety_backups(&self.paths, &safety_backup, &candidate.file_name) {
            veer_gocompat::log::printf!("settings: remove the oldest saved state: {err:#}");
        }
        let restarting = crate::daemon_restart::request_restart(RESTART_DELAY);
        self.work.lock().restarting = restarting;
        veer_gocompat::log::printf!("settings: restore {id} staged ({})", if restarting { "restarting" } else { "restart Veer to apply it" });
        Ok(RestoreStarted { id, safety_backup, restarting })
    }

    /// Drops a restore that waits for a restart.
    pub fn cancel_restore(&self) -> Result<()> {
        let _busy = self.begin("cancel")?;
        match cancel_host_restore(&self.paths.database)? {
            true => Ok(()),
            false => Err(refusal(404, "not_found", "no restore is waiting")),
        }
    }

    /// The state of backups and restores, for the page; `usable` as for
    /// [`HostSettings::restore`].
    pub fn backup_status(&self, usable: &PanelSettingsCheck<'_>) -> Result<GoValue> {
        self.expire();
        let current = configuration_counts(self.database()?)?;
        let pending = pending_host_restore(&self.paths.database)?.is_some();
        let installed = self.plugins();
        let work = self.work.lock();
        let dir = self.paths.backup_dir();
        let free = free_space(&self.paths.base_dir);
        let mut status = vec![
            ("busy", work.busy.map_or(GoValue::Nil, GoValue::from)),
            ("restarting", GoValue::Bool(work.restarting)),
            ("pending", GoValue::Bool(pending)),
            ("restarts_itself", GoValue::Bool(crate::daemon_restart::service_manager().is_some())),
            ("directory", GoValue::from(dir.as_str())),
            ("upload_max_bytes", GoValue::Int(UPLOAD_MAX_BYTES)),
            ("counts", counts_value(&current, None)),
            ("plugins", GoValue::Int(installed.len() as i64)),
            ("saved", GoValue::Array(self.saved().iter().map(saved_value).collect())),
            ("last_restore", last_host_restore(&self.paths).as_ref().map_or(GoValue::Nil, record_value)),
        ];
        if let Some(free) = free {
            status.push(("free_bytes", GoValue::Int(free.min(i64::MAX as u64) as i64)));
        }
        if let Some(candidate) = &work.candidate {
            status.push(("candidate", self.candidate_value(candidate, &current, &installed, usable)));
        }
        Ok(object(status))
    }

    fn candidate_value(&self, candidate: &Candidate, current: &[(&'static str, i64)], installed: &[HostBackupPlugin], usable: &PanelSettingsCheck<'_>) -> GoValue {
        let (opened, info) = (&candidate.opened, candidate.opened.info());
        let here = host_backup_info(&self.stamp, Vec::new());
        let config = restored_config(opened, &self.paths, false).unwrap_or_default();
        let mut warnings: Vec<GoValue> = Vec::new();
        if is_newer_release(&info.veer_version, &here.veer_version) {
            warnings.push(object(vec![("code", GoValue::from("newer_version")), ("version", GoValue::from(info.veer_version.as_str()))]));
        }
        if info.hostname != here.hostname {
            warnings.push(object(vec![("code", GoValue::from("other_host")), ("hostname", GoValue::from(info.hostname.as_str()))]));
        }
        if !opened.lost_secrets.is_empty() {
            let name = |id: &String| info.plugins.iter().find(|plugin| plugin.id == *id).map(|plugin| plugin.name.clone()).filter(|name| !name.is_empty());
            let plugins = opened.lost_secrets.keys().map(|id| GoValue::from(name(id).unwrap_or_else(|| id.clone()).as_str())).collect();
            warnings.push(object(vec![("code", GoValue::from("lost_secrets")), ("plugins", GoValue::Array(plugins))]));
        }
        for text in &config.warnings {
            warnings.push(object(vec![("code", GoValue::from("config")), ("message", GoValue::from(text.as_str()))]));
        }
        // The panel's own settings can come along only from a backup that
        // has its tokens, and only if they load here and leave the way in
        // of whoever asks.
        let access = info.includes_secrets.then(|| {
            let config = restored_config(opened, &self.paths, true)?;
            usable(&config.cfg).map(|()| config)
        });
        let access = match access {
            None => object(vec![("available", GoValue::Bool(false))]),
            Some(Err(err)) => {
                let mut entries = vec![("available", GoValue::Bool(false)), ("error", GoValue::from(format!("{err:#}").as_str()))];
                if let Some(refused) = err.downcast_ref::<ChangeRefusal>() {
                    entries.extend([("code", GoValue::from(refused.code)), ("field", GoValue::from(refused.field.as_str()))]);
                }
                object(entries)
            }
            Some(Ok(config)) => panel_access_value(&config),
        };
        object(vec![
            ("id", GoValue::from(candidate.id.as_str())),
            ("file_name", GoValue::from(candidate.file_name.as_str())),
            ("bytes", GoValue::Int(opened.bytes as i64)),
            ("sha256", GoValue::from(opened.sha256.as_str())),
            ("created_at", GoValue::from(opened.manifest.created_at.as_str())),
            ("hostname", GoValue::from(info.hostname.as_str())),
            ("version", GoValue::from(info.veer_version.as_str())),
            ("platform", GoValue::from(info.platform.as_str())),
            ("edition", GoValue::from(info.edition.as_str())),
            ("includes_secrets", GoValue::Bool(info.includes_secrets)),
            ("counts", counts_value(current, Some(&opened.counts))),
            ("plugins", GoValue::Array(compare_plugins(&info.plugins, installed).iter().map(plugin_value).collect())),
            ("panel_access", access),
            ("warnings", GoValue::Array(warnings)),
        ])
    }
}

/// Whether the panel settings of a backup would do on this host, for the
/// one who asks.
pub type PanelSettingsCheck<'a> = dyn Fn(&Config) -> Result<()> + 'a;

/// Where the panel will be with the backup's own settings.
fn panel_access_value(config: &RestoredConfig) -> GoValue {
    object(vec![
        ("available", GoValue::Bool(true)),
        ("certificate_missing", GoValue::Bool(config.certificate_missing)),
        ("bind", GoValue::from(config.cfg.web_bind.as_str())),
        ("port", GoValue::Int(config.cfg.web_port)),
        ("https", GoValue::Bool(config.cfg.web_tls_enabled())),
        ("address_here", GoValue::Bool(address_on_this_host(&config.cfg.web_bind))),
    ])
}

/// Saves the state as it is, with its keys, before a restore replaces it;
/// the file name.
pub fn make_safety_backup(db: &Db, host: &HostPaths, info: HostBackupInfo) -> Result<String> {
    let dir = host.ensure_backup_dir()?;
    ensure_free_space(&dir, host_backup_source_bytes(host).saturating_mul(2))?;
    let base = host_backup_file_name(SAFETY_BACKUP_PREFIX, "", false);
    let stem = base.trim_end_matches(".tar.gz");
    let name = (1..100)
        .map(|n| if n == 1 { base.clone() } else { format!("{stem}-{n}.tar.gz") })
        .find(|name| std::fs::symlink_metadata(paths::join(&dir, name)).is_err())
        .ok_or_else(|| anyhow!("too many backups in {dir}"))?;
    create_host_backup(db, host, &HostBackupOptions { include_secrets: true, info }, &paths::join(&dir, &name))
        .map_err(|err| anyhow!("back up the state before the restore: {err:#}"))?;
    Ok(name)
}

/// Stages a restore whose safety backup was just made. That goes again when
/// nothing is staged: the state it holds is still there, and each try would
/// leave one more on a disk that may be too full for a restore already.
pub fn stage_saved_restore(opened: &OpenedHostBackup, host: &HostPaths, choice: &HostRestoreChoice) -> Result<String> {
    stage_host_restore(opened, host, choice).inspect_err(|_| {
        if valid_saved_name(&choice.safety_backup) {
            let _ = std::fs::remove_file(paths::join(&host.backup_dir(), &choice.safety_backup));
        }
    })
}

/// Once a restore is staged: of the saved states, the one `made` for it and
/// the one it restores (`restored`, the file name of any backup) stay, and
/// of the others the newest, [`SAFETY_BACKUPS_KEPT`] in all.
pub fn drop_old_safety_backups(host: &HostPaths, made: &str, restored: &str) -> Result<()> {
    let dir = host.backup_dir();
    let names = std::fs::read_dir(&dir)?.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned());
    let (kept, mut others): (Vec<String>, Vec<String>) = names.filter(|name| valid_saved_name(name)).partition(|name| name == made || name == restored);
    // The names sort by time, that of the clock then: the one just made may
    // be none of the last.
    others.sort();
    for old in others.iter().rev().skip(SAFETY_BACKUPS_KEPT.saturating_sub(kept.len())) {
        fsx::remove_if_exists(&paths::join(&dir, old))?;
    }
    Ok(())
}

fn valid_saved_name(name: &str) -> bool {
    name.starts_with(SAFETY_BACKUP_PREFIX) && name.ends_with(".tar.gz") && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
}

fn discard(download: Option<Download>) {
    if let Some(download) = download.filter(|download| download.temporary) {
        let _ = std::fs::remove_file(&download.path);
    }
}

/// Whether the release `a` is newer than the release `b`; false for builds
/// that are no release.
pub fn is_newer_release(a: &str, b: &str) -> bool {
    let parse = |version: &str| -> Option<Vec<u64>> {
        let version = version.strip_prefix('v')?;
        let core = version.split(['-', '+']).next()?;
        let parts: Vec<u64> = core.split('.').map(|part| part.parse().ok()).collect::<Option<_>>()?;
        (parts.len() == 3).then_some(parts)
    };
    matches!((parse(a), parse(b)), (Some(a), Some(b)) if a > b)
}

/// A plugin of a backup against the one installed here: `same`, `newer` or
/// `older` (the installed one), `missing` here, or `extra` here.
#[derive(Debug, Clone, Default)]
pub struct ComparedPlugin {
    /// As the backup has it, or the installed one of an `extra`.
    pub plugin: HostBackupPlugin,
    pub installed_version: String,
    pub state: &'static str,
}

fn plugin_value(compared: &ComparedPlugin) -> GoValue {
    let plugin = &compared.plugin;
    object(vec![
        ("id", GoValue::from(plugin.id.as_str())),
        ("name", GoValue::from(plugin.name.as_str())),
        ("version", GoValue::from(if compared.state == "extra" { "" } else { plugin.version.as_str() })),
        ("installed_version", GoValue::from(compared.installed_version.as_str())),
        ("enabled", GoValue::Bool(plugin.enabled)),
        ("state", GoValue::from(compared.state)),
    ])
}

/// The plugins of a backup against the installed ones.
pub fn compare_plugins(backup: &[HostBackupPlugin], installed: &[HostBackupPlugin]) -> Vec<ComparedPlugin> {
    let value = |plugin: &HostBackupPlugin, here: &str, state| ComparedPlugin { plugin: plugin.clone(), installed_version: here.to_string(), state };
    let mut out = Vec::new();
    for plugin in backup {
        let Some(here) = installed.iter().find(|here| here.id == plugin.id) else {
            out.push(value(plugin, "", "missing"));
            continue;
        };
        let state = match crate::plugin_repository::compare_versions(&here.version, &plugin.version) {
            std::cmp::Ordering::Less => "older",
            std::cmp::Ordering::Equal => "same",
            std::cmp::Ordering::Greater => "newer",
        };
        out.push(value(plugin, &here.version, state));
    }
    for here in installed.iter().filter(|here| !backup.iter().any(|plugin| plugin.id == here.id)) {
        out.push(value(here, &here.version, "extra"));
    }
    out
}

pub fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect::<BTreeMap<_, _>>())
}

fn counts_value(current: &[(&'static str, i64)], backup: Option<&[(&'static str, i64)]>) -> GoValue {
    let of = |name: &str| backup.and_then(|counts| counts.iter().find(|(other, _)| *other == name)).map(|(_, count)| *count);
    let item = |(name, count): &(&'static str, i64)| {
        let mut entries = vec![("name", GoValue::from(*name)), ("current", GoValue::Int(*count))];
        if let Some(count) = of(name) {
            entries.push(("backup", GoValue::Int(count)));
        }
        object(entries)
    };
    GoValue::Array(current.iter().map(item).collect())
}

fn saved_value(backup: &SavedBackup) -> GoValue {
    object(vec![
        ("name", GoValue::from(backup.name.as_str())),
        ("bytes", GoValue::Int(backup.bytes as i64)),
        ("created_at", GoValue::from(backup.created_at.as_str())),
    ])
}

pub fn record_value(record: &HostRestoreRecord) -> GoValue {
    object(vec![
        ("id", GoValue::from(record.id.as_str())),
        ("outcome", GoValue::from(record.outcome.as_str())),
        ("error", GoValue::from(record.error.as_str())),
        ("finished_at", GoValue::from(record.finished_at.as_str())),
        ("backup_created_at", GoValue::from(record.backup_created_at.as_str())),
        ("backup_hostname", GoValue::from(record.backup_hostname.as_str())),
        ("backup_version", GoValue::from(record.backup_version.as_str())),
        ("safety_backup", GoValue::from(record.safety_backup.as_str())),
    ])
}

#[cfg(test)]
mod tests;
