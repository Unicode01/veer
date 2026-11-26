//! Port of internal/app/plugin_preflight.go: `veer plugin preflight` tells,
//! before an upgrade, which installed plugins the binary about to be
//! installed cannot run. deploy.sh runs it with the new binary (`--json`)
//! and acts on each plugin's `problem`; the report is a contract.

use std::io::Write;
use std::path::Path;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, Encoder, GoSlice};

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::hot_restart_cli::pending::{cli_flag_error, kernel_helper_cli_install_dir};
use crate::model::{Config, LoadedPlugin, PluginPreflightPlugin, PluginPreflightReport};
use crate::plugin_catalog_cache::pending::load_plugin_catalog;
use crate::plugin_manifest::pending::{PLUGIN_MANIFEST_FILE, PLUGIN_STATUS_ERROR};
use crate::plugin_native_manifest::{join_native, plugin_native_declarative_only, plugin_native_host_triple, plugin_uses_native_control};

pub const PLUGIN_PREFLIGHT_OK: &str = "ok";
pub const PLUGIN_PREFLIGHT_BLOCKED: &str = "blocked";
pub const PLUGIN_PREFLIGHT_WARNING: &str = "warning";

/// A JavaScript control script, which only goja-based versions ran.
pub const PLUGIN_PREFLIGHT_CONTROL_SCRIPT: &str = "control_script";
/// A native plugin without a library build for this host.
pub const PLUGIN_PREFLIGHT_NO_LIBRARY: &str = "no_library";
/// A native plugin, and this binary carries no plugin worker to run it.
pub const PLUGIN_PREFLIGHT_NO_WORKER: &str = "no_worker";
/// The catalog reports an error for the plugin (it may have had it before
/// the upgrade, so this only warns).
pub const PLUGIN_PREFLIGHT_CATALOG_ERROR: &str = "catalog_error";

/// Go `runPluginPreflightCLI`.
pub fn run_plugin_preflight_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin preflight");
    flags.bool("json", false, "print JSON");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if flags.narg() != 0 {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(0))));
    }
    let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let mut config = flags.get_string("config");
    if config.is_empty() {
        config = join_native(&dir, "config.json");
    }
    let report = inspect_plugin_preflight(&dir, &config)?;
    if flags.get_bool("json") {
        let mut encoder = Encoder::new(stdout);
        encoder.set_indent("", "  ");
        encoder.encode(&report)?;
        return Ok(());
    }
    write_plugin_preflight_report(stdout, &report);
    Ok(())
}

fn is_abs(path: &str) -> bool {
    if cfg!(unix) {
        veer_gocompat::filepath::is_abs(path)
    } else {
        Path::new(path).is_absolute()
    }
}

/// Go `inspectPluginPreflight`: checks every plugin directory under the
/// configured plugins_dir, enabled or not (the plugin state lives in the
/// database, which this check does not open). The config is read without
/// validating it, so one that predates this binary still names its plugins.
pub fn inspect_plugin_preflight(install_dir: &str, config_path: &str) -> Result<PluginPreflightReport> {
    let mut report = PluginPreflightReport {
        verdict: PLUGIN_PREFLIGHT_OK.to_string(),
        host_triple: plugin_native_host_triple().to_string(),
        plugins: GoSlice::new(),
        ..Default::default()
    };
    let data = match std::fs::read(config_path) {
        Ok(data) => data,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            report.notes.push(format!("no config at {config_path}; plugins are off by default"));
            return Ok(report);
        }
        Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("open", config_path, &err))),
    };
    let mut cfg = Config::default();
    json::unmarshal(&data, &mut cfg).map_err(|err| anyhow!("read config {config_path}: {err}"))?;
    report.config = config_path.to_string();
    report.plugins_enabled = cfg.plugins_enabled();
    let mut plugins_dir = normalize_plugins_dir(&cfg.plugins_dir);
    if !is_abs(&plugins_dir) {
        // The service runs in the install directory.
        plugins_dir = join_native(install_dir, &plugins_dir);
    }
    report.plugins_dir = plugins_dir.clone();
    if !report.plugins_enabled {
        report.notes.push("plugins_enabled is off; installed plugins do not run".to_string());
        return Ok(report);
    }
    cfg.plugins_dir = plugins_dir.clone();
    report.worker = plugin_native_worker_shipped(install_dir);
    let catalog = load_plugin_catalog(Some(&cfg));
    for plugin in catalog.plugins.iter() {
        if plugin.builtin {
            continue;
        }
        let entry = classify_plugin_preflight(plugin, &plugins_dir, &report.host_triple, report.worker);
        if entry.status == PLUGIN_PREFLIGHT_BLOCKED {
            report.verdict = PLUGIN_PREFLIGHT_BLOCKED.to_string();
        }
        report.plugins.push(entry);
    }
    Ok(report)
}

/// Go `classifyPluginPreflight`.
pub fn classify_plugin_preflight(plugin: &LoadedPlugin, plugins_dir: &str, triple: &str, worker: bool) -> PluginPreflightPlugin {
    let mut entry = PluginPreflightPlugin {
        id: plugin.plugin_manifest_id.clone(),
        version: plugin.plugin_manifest__version.clone(),
        dir: plugin.source.clone(),
        status: PLUGIN_PREFLIGHT_OK.to_string(),
        ..Default::default()
    };
    let blocked = |mut entry: PluginPreflightPlugin, problem: &str, reason: String| {
        entry.status = PLUGIN_PREFLIGHT_BLOCKED.to_string();
        entry.problem = problem.to_string();
        entry.reason = reason;
        entry
    };
    if let Some(main) = plugin.control().map(|control| control.main.as_str()).filter(|main| !go_trim_space(main).is_empty()) {
        return blocked(entry, PLUGIN_PREFLIGHT_CONTROL_SCRIPT, format!("control script {main}: this version runs native plugin libraries only"));
    }
    if plugin.root_dir.is_empty() && !plugin.source.is_empty() {
        // The manifest did not load at all; an old JavaScript plugin may
        // still be recognizable from its raw control section.
        if let Some((id, version, main)) = plugin_preflight_raw_control_script(&join_native(plugins_dir, &plugin.source)) {
            entry.id = id;
            entry.version = version;
            return blocked(entry, PLUGIN_PREFLIGHT_CONTROL_SCRIPT, format!("control script {main}: this version runs native plugin libraries only"));
        }
    }
    if plugin.status == PLUGIN_STATUS_ERROR {
        entry.status = PLUGIN_PREFLIGHT_WARNING.to_string();
        entry.problem = PLUGIN_PREFLIGHT_CATALOG_ERROR.to_string();
        entry.reason = plugin.error.clone();
        return entry;
    }
    if !plugin_uses_native_control(plugin) || plugin_native_declarative_only(plugin) {
        return entry;
    }
    if plugin.native_library_path.is_empty() {
        let builds: Vec<&str> = plugin.control().map(|control| control.library.keys().map(String::as_str).collect()).unwrap_or_default();
        let host = if triple.is_empty() { "this platform" } else { triple };
        return blocked(entry, PLUGIN_PREFLIGHT_NO_LIBRARY, format!("no library build for {host} (builds: {})", builds.join(", ")));
    }
    if !worker {
        return blocked(entry, PLUGIN_PREFLIGHT_NO_WORKER, format!("this veer binary carries no plugin worker for {triple}"));
    }
    entry
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RawControl ["struct { Main string \"json:\\\"main\\\"\" }"] {
        main: String => "main",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct RawManifest ["struct { ID string \"json:\\\"id\\\"\"; Version string \"json:\\\"version\\\"\"; Control *struct { Main string \"json:\\\"main\\\"\" } \"json:\\\"control\\\"\" }"] {
        id: String => "id",
        version: String => "version",
        control: Option<Box<RawControl>> => "control",
    }
}

/// Go `pluginPreflightRawControlScript`: the control script a manifest
/// names when the catalog could not load the manifest (id, version, main).
pub fn plugin_preflight_raw_control_script(dir: &str) -> Option<(String, String, String)> {
    let data = std::fs::read(join_native(dir, PLUGIN_MANIFEST_FILE)).ok()?;
    let mut raw = RawManifest::default();
    json::unmarshal(&data, &mut raw).ok()?;
    let main = raw.control.as_ref().map(|control| control.main.clone()).filter(|main| !go_trim_space(main).is_empty())?;
    let mut id = go_trim_space(&raw.id).to_string();
    if id.is_empty() {
        id = Path::new(dir).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    }
    Some((id, raw.version, main))
}

/// Go `pluginNativeWorkerShipped`: veer installed in `install_dir` finds a
/// plugin worker, built into this binary for the host or as a
/// veer-plugin-worker file next to it.
pub fn plugin_native_worker_shipped(install_dir: &str) -> bool {
    let triple = plugin_native_host_triple();
    if !triple.is_empty() && pending::plugin_native_embedded_worker_exists(triple) {
        return true;
    }
    std::fs::metadata(join_native(install_dir, "veer-plugin-worker")).is_ok_and(|info| info.is_file())
}

/// Go `writePluginPreflightReport`: the text report.
pub fn write_plugin_preflight_report(w: &mut dyn Write, report: &PluginPreflightReport) {
    let mut out = String::new();
    if !report.config.is_empty() {
        let state = if report.plugins_enabled { "on" } else { "off" };
        out.push_str(&format!("config:   {} (plugins_enabled {state}, plugins_dir {})\n", report.config, report.plugins_dir));
    }
    for note in report.notes.iter() {
        out.push_str(&format!("note:     {note}\n"));
    }
    if report.plugins_enabled {
        let worker = if report.worker { "yes" } else { "none" };
        let host = if report.host_triple.is_empty() { "unsupported platform" } else { &report.host_triple };
        out.push_str(&format!("worker:   {worker} (host {host})\n"));
    }
    for plugin in report.plugins.iter() {
        let status = if plugin.status == PLUGIN_PREFLIGHT_BLOCKED { "BLOCKED" } else { plugin.status.as_str() };
        let mut line = format!("  {status:<8}  {} {}", plugin.id, plugin.version);
        if !plugin.reason.is_empty() {
            line.push_str(": ");
            line.push_str(&plugin.reason);
        }
        out.push_str(line.trim_end_matches(' '));
        out.push('\n');
    }
    let blocked = report.plugins.iter().filter(|plugin| plugin.status == PLUGIN_PREFLIGHT_BLOCKED).count();
    if report.verdict == PLUGIN_PREFLIGHT_BLOCKED {
        out.push_str(&format!("verdict:  blocked - {blocked} installed plugin(s) cannot run on this version\n"));
    } else {
        out.push_str("verdict:  ok - every installed plugin can run on this version\n");
    }
    let _ = w.write_all(out.as_bytes());
}

/// Items of other groups this module uses.
pub mod pending {
    /// RIIR-NEEDS(3c-4): plugin_native_worker_embed.go
    /// `embeddedPluginNativeWorkers` holds `pluginworker/<triple>/veer-plugin-worker`.
    pub fn plugin_native_embedded_worker_exists(_triple: &str) -> bool {
        todo!("RIIR-NEEDS(3c-4): plugin_native_embedded_worker_exists")
    }
}

#[cfg(test)]
mod tests;
