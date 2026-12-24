//! `veer backup`: full backups and restores from the command line (not in
//! Go), for scripts and for a host whose panel cannot be reached. It is
//! what the panel's Settings page does (host_backup.rs, host_restore.rs);
//! a restore waits for the next start of the service.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;

use crate::api::{api_listen_addr, panel_reaches_remote_clients};
use crate::cli_main::{cli_flag_error, BuildStamp};
use crate::config::load_config;
use crate::host_backup::{
    create_host_backup, host_backup_file_name, host_backup_info, installed_plugins, open_host_backup, HostBackupOptions, HostPaths, OpenDb, WorkDir,
};
use crate::host_restore::{
    address_on_this_host, cancel_host_restore, last_host_restore, pending_host_restore, restored_config, HostRestoreChoice,
};
use crate::host_settings::{compare_plugins, drop_old_safety_backups, is_newer_release, make_safety_backup, stage_saved_restore};
use crate::kernel_module_cli::kernel_helper_cli_install_dir;
use crate::model::Config;
use crate::plugin_state_backup::paths;

/// `veer backup ...`: whether the command was this one, and its result.
pub fn run_backup_cli(args: &[String], stamp: &BuildStamp, stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("backup") {
        return (false, Ok(()));
    }
    if args.len() < 2 {
        write_backup_cli_usage(stderr);
        return (true, Err(anyhow!("backup subcommand is required")));
    }
    let rest = &args[2..];
    let result = match args[1].as_str() {
        "create" => create(rest, stamp, stdout, stderr),
        "restore" => restore(rest, stamp, stdout, stderr),
        "status" => status(rest, stdout, stderr),
        "cancel" => cancel(rest, stdout, stderr),
        "help" | "-h" | "--help" => {
            write_backup_cli_usage(stdout);
            Ok(())
        }
        other => {
            write_backup_cli_usage(stderr);
            Err(anyhow!("unknown backup subcommand {}", quote(other)))
        }
    };
    (true, result)
}

pub fn write_backup_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage:
  veer backup create [--output FILE] [--include-secrets] [--install-dir DIR] [--config FILE]
  veer backup restore [--panel-access] [--install-dir DIR] [--config FILE] FILE
  veer backup status [--install-dir DIR] [--config FILE]
  veer backup cancel [--install-dir DIR] [--config FILE]

create writes a full backup: config.json, the database and the data of the
plugins. --include-secrets adds the API key, the key of the plugin
secrets and the panel's certificates; keep such a file like a password.
Without --output the file goes into the current directory.
restore checks FILE, saves the present state under <install-dir>/backups/ and
makes the restore wait for the next start of the service. This host's ports,
tokens and certificates stay, unless --panel-access takes the backup's.
When the database here is broken, stop the service and move forward.db aside
(with forward.db-wal and forward.db-shm) first.
status shows whether a restore waits and how the last one ended; cancel drops
a waiting one.
",
    );
}

struct Installation {
    host: HostPaths,
    cfg: Config,
}

fn flags(name: &str) -> FlagSet {
    let mut flags = FlagSet::new(name);
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    flags
}

/// Parses `args` and finds the installation; None after `-h`.
fn installation(flags: &mut FlagSet, args: &[String], positional: usize, stderr: &mut dyn Write) -> Result<Option<Installation>> {
    if let Err(err) = flags.parse(args, stderr) {
        cli_flag_error(err.into())?;
        return Ok(None);
    }
    if flags.narg() > positional {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(positional))));
    }
    let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let mut config = flags.get_string("config");
    if config.is_empty() {
        config = paths::join(&dir, "config.json");
    }
    let config = paths::abs(&config)?;
    let cfg = load_config(&config).map_err(|err| anyhow!("{config}: {err:#}"))?;
    let host = HostPaths::new(&dir, &config, &cfg.plugins_dir)?;
    Ok(Some(Installation { host, cfg }))
}

fn open_database(host: &HostPaths) -> Result<OpenDb> {
    if !std::path::Path::new(&host.database).is_file() {
        return Err(anyhow!("{} does not exist: give the install directory with --install-dir", host.database));
    }
    OpenDb::current(&host.database).map_err(|err| anyhow!("open {}: {err:#}", host.database))
}

fn create(args: &[String], stamp: &BuildStamp, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = flags("backup create");
    flags.string("output", "", "file to write (default: veer-backup-<host>-<time>.tar.gz in the current directory)");
    flags.bool("include-secrets", false, "add the API key, the plugin secrets' key and the panel's certificates");
    let Some(Installation { host, cfg }) = installation(&mut flags, args, 0, stderr)? else { return Ok(()) };
    let include_secrets = flags.get_bool("include-secrets");
    let db = open_database(&host)?;
    let info = host_backup_info(stamp, installed_plugins(&cfg, &host, Some(&db.0)));
    let mut output = flags.get_string("output");
    if output.is_empty() {
        output = host_backup_file_name("veer-backup", &info.hostname, include_secrets);
    }
    let output = paths::abs(&output)?;
    if std::fs::symlink_metadata(&output).is_ok() {
        return Err(anyhow!("{output} already exists"));
    }
    let made = create_host_backup(&db.0, &host, &HostBackupOptions { include_secrets, info }, &output)?;
    let _ = writeln!(stdout, "{output}");
    let _ = writeln!(stderr, "{} bytes, sha256 {}", made.bytes, made.sha256);
    if include_secrets {
        let _ = writeln!(stderr, "the file holds the API key and the keys of this host: keep it like a password");
    }
    Ok(())
}

fn restore(args: &[String], stamp: &BuildStamp, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = flags("backup restore");
    flags.bool("panel-access", false, "also restore the panel's address, sign-in settings, tokens and certificates");
    let Some(Installation { host, cfg }) = installation(&mut flags, args, 1, stderr)? else { return Ok(()) };
    if flags.narg() != 1 {
        return Err(anyhow!("backup restore requires the backup file"));
    }
    if pending_host_restore(&host.database)?.is_some() {
        return Err(anyhow!("a restore already waits for the next start; `veer backup cancel` drops it"));
    }
    let panel_access = flags.get_bool("panel-access");
    let archive = paths::abs(&flags.arg(0))?;
    let work = WorkDir::new(&host.ensure_backup_dir()?, ".cli-*")?;
    let opened = open_host_backup(&archive, &paths::join(&work.0, "payload"), &host)?;
    let config = restored_config(&opened, &host, panel_access)?;
    let info = opened.info();
    let secrets = if info.includes_secrets { "with keys" } else { "without keys" };
    let _ = writeln!(stdout, "backup of {} made {} by Veer {} ({secrets})", info.hostname, opened.manifest.created_at, info.veer_version);
    for (name, count) in &opened.counts {
        let _ = writeln!(stdout, "  {}: {count}", name.replace('_', " "));
    }
    for (plugin, count) in &opened.lost_secrets {
        let _ = writeln!(stderr, "warning: {count} secret(s) of the plugin {plugin} cannot be read without the backup's key and are left empty");
    }
    for warning in &config.warnings {
        let _ = writeln!(stderr, "warning: config.json: {warning}");
    }
    if config.certificate_missing {
        let _ = writeln!(stderr, "warning: the certificate files the backup names are missing here or do not load: the panel will use a self-signed certificate");
    }
    // None: a new installation, or one whose broken database was moved aside.
    let db = match std::fs::symlink_metadata(&host.database) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        _ => Some(open_database(&host).map_err(|err| cannot_save(&host, &err))?),
    };
    let here = host_backup_info(stamp, installed_plugins(&cfg, &host, db.as_ref().map(|db| &db.0)));
    if is_newer_release(&info.veer_version, &here.veer_version) {
        let _ = writeln!(stderr, "warning: the backup is of the newer Veer {}: update this host first, or Veer may not start with it", info.veer_version);
    }
    if info.hostname != here.hostname {
        let _ = writeln!(stderr, "warning: the backup is of another host: check the names of interfaces and the addresses afterwards");
    }
    for compared in compare_plugins(&info.plugins, &here.plugins) {
        let (id, version, installed) = (&compared.plugin.id, &compared.plugin.version, &compared.installed_version);
        let _ = match compared.state {
            "missing" => writeln!(stderr, "warning: the plugin {id} {version} is not installed here: its data waits until it is"),
            "older" => writeln!(stderr, "warning: the plugin {id} is {installed} here and {version} in the backup: update it first, or it may not take the data"),
            _ => Ok(()),
        };
    }
    let safety_backup = match &db {
        // The configuration, the plugins' data and the keys are replaced all
        // the same, and the keys may be all that reads the database moved
        // aside. What cannot be saved does not hold up mending it. No older
        // state goes for this one: they have the database it lacks.
        None => {
            let _ = writeln!(stdout, "there is no {} here to save", host.database);
            match OpenDb::current(&paths::join(&work.0, "empty.db")).and_then(|empty| make_safety_backup(&empty.0, &host, here)) {
                Ok(name) => {
                    let _ = writeln!(stdout, "the rest of the present state is saved in {}", paths::join(&host.backup_dir(), &name));
                    name
                }
                Err(err) => {
                    let _ = writeln!(stderr, "warning: the rest of the present state is not saved: {err:#}");
                    String::new()
                }
            }
        }
        Some(db) => {
            let name = make_safety_backup(&db.0, &host, here).map_err(|err| cannot_save(&host, &err))?;
            let _ = writeln!(stdout, "the present state is saved in {}", paths::join(&host.backup_dir(), &name));
            name
        }
    };
    let whole = db.is_some();
    drop(db);
    let choice = HostRestoreChoice { config: config.data, panel_access, safety_backup: safety_backup.clone() };
    let removed = if safety_backup.is_empty() { "" } else { ", and the state just saved is removed again" };
    stage_saved_restore(&opened, &host, &choice).map_err(|err| anyhow!("nothing was changed{removed}: {err:#}"))?;
    if whole {
        if let Err(err) = drop_old_safety_backups(&host, &safety_backup, &veer_gocompat::filepath::base(&archive)) {
            let _ = writeln!(stderr, "warning: the oldest saved state is not removed: {err:#}");
        }
    }
    if panel_access && !crate::edition::NET_API {
        let _ = writeln!(stderr, "warning: this build of Veer has no panel on the network: those settings of the backup change nothing here");
    } else if panel_access {
        let scheme = if config.cfg.web_tls_enabled() { "https" } else { "http" };
        let what = if config.cfg.web_ui_enabled() { "panel" } else { "API (the backup turns the panel off)" };
        let _ = writeln!(stdout, "the {what} will be at {scheme}://{}, with the API key of the backup", api_listen_addr(Some(&config.cfg)));
        if !panel_reaches_remote_clients(&config.cfg) {
            let _ = writeln!(stderr, "warning: that is only for this host: from another one it cannot be reached");
        } else if !address_on_this_host(&config.cfg.web_bind) {
            let _ = writeln!(stderr, "warning: this host does not have that address now: unless the restored settings bring it up, the restore is undone");
        }
    }
    let _ = writeln!(stdout, "the restore waits for the next start, and also replaces the rules, networks and plugin data changed until then: restart the veer service to apply it, or drop it with `veer backup cancel`");
    Ok(())
}

/// The state here cannot be saved before the restore, which may be to mend
/// just that: how to go on without it.
fn cannot_save(host: &HostPaths, err: &anyhow::Error) -> anyhow::Error {
    let database = &host.database;
    anyhow!(
        "the present state cannot be saved, so nothing was changed: {err:#}\nIf the database is broken, stop the veer service, move {database} aside together with {database}-wal and {database}-shm, and run this again"
    )
}

fn status(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = flags("backup status");
    let Some(Installation { host, .. }) = installation(&mut flags, args, 0, stderr)? else { return Ok(()) };
    match pending_host_restore(&host.database)? {
        None => {
            let _ = writeln!(stdout, "no restore waits");
        }
        Some(journal) => {
            let made = journal.host.as_deref().cloned().unwrap_or_default();
            let state = if journal.phase == crate::plugin_state_restore::PLUGIN_STATE_RESTORE_PHASE_STAGED { "waits for the next start" } else { "is under way" };
            let _ = writeln!(stdout, "a restore of the backup of {} made {} {state}", made.backup_hostname, made.backup_created_at);
        }
    }
    if let Some(record) = last_host_restore(&host) {
        let _ = writeln!(stdout, "last restore: {} ({}), backup of {} made {}", record.outcome, record.finished_at, record.backup_hostname, record.backup_created_at);
        if !record.error.is_empty() {
            let _ = writeln!(stdout, "  {}", record.error);
        }
    }
    let Ok(entries) = std::fs::read_dir(host.backup_dir()) else { return Ok(()) };
    let mut saved: Vec<String> = entries.flatten().map(|entry| entry.file_name().to_string_lossy().into_owned()).filter(|name| name.ends_with(".tar.gz")).collect();
    saved.sort();
    for name in saved {
        let _ = writeln!(stdout, "saved: {}", paths::join(&host.backup_dir(), &name));
    }
    Ok(())
}

fn cancel(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = flags("backup cancel");
    let Some(Installation { host, .. }) = installation(&mut flags, args, 0, stderr)? else { return Ok(()) };
    let dropped = cancel_host_restore(&host.database)?;
    let _ = writeln!(stdout, "{}", if dropped { "the waiting restore is dropped" } else { "no restore waits" });
    Ok(())
}

#[cfg(test)]
mod tests;
