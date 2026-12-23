//! Port of internal/app/cli_main.go: the top-level usage, the info CLI
//! (`veer help`, `veer version [--json]`), the build information, and the
//! helpers the subcommand CLIs share (`cliFlagError`, `exitOnVeerCLIError`,
//! the install state defaults of `veer plugin backup/restore`).
//!
//! The usage text, the version output, the error texts and the exit codes
//! are external contracts (docs/riir/config-cli.md §2.2, §2.4). Two
//! allowed differences (docs/RIIR.md §5.1): the text version prints a
//! `rust:` line where Go printed `go:`, and `--json` keeps `go_version`
//! holding the Rust toolchain version (`rust1.x.y`).
//!
//! Go read the build information from the binary at run time
//! (`debug.ReadBuildInfo`, `-ldflags -X main.buildNonce`); here the
//! binary's build script stamps it and passes it in as a [`BuildStamp`]
//! (crates/veer/build.rs, which computes the main module version, the VCS
//! revision, time and modified flag the way the Go toolchain does).

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::{FlagSet, ParseError};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, Encoder};

use crate::model::VeerBuildInformation;

/// Go `veerCLIDatabaseFile`.
pub const VEER_CLI_DATABASE_FILE: &str = "forward.db";

/// The text of Go `writeVeerUsage`.
pub const VEER_USAGE: &str = r#"Usage:
  veer [--config FILE]     run the Veer daemon (the installed service does this)
  veer plugin <command>    plugin development, packaging, state backup and repositories
  veer kfuncs <command>    optional kernel helper module status and rebuild
  veer hot-restart check   tell whether the next hot restart keeps kernel NAT state
  veer tls <command>       panel certificate fingerprint and renewal
  veer token <command>     the API key as SHA-256 only or renewed, and read-only keys
  veer config check        find misspelled and ineffective settings in config.json
  veer backup <command>    full backup and restore of this installation
  veer version [--json]    show build information
  veer help                show this help

With the daemon running (as root, through its local API socket):
  veer readonly [on|off]   keep the panel and the API from changing anything
  veer rule|site|range|egress-nat|network|reservation|ipv6 <command>
                           list, show, add, update, delete, enable, disable
  veer plugin list|show|enable|disable|action|logs|records <...>
  veer show <what>         interfaces, workers, runtime, stats, egress targets
  veer flows evict <...>   end matching active flows
  veer drops [--seconds N] list the packets the kernel drops, and why
  veer api [METHOD] PATH   call any API route

Run "veer <command> help" for command details.
"#;

/// Go `writeVeerUsage`.
pub fn write_veer_usage(w: &mut dyn Write) {
    let _ = w.write_all(VEER_USAGE.as_bytes());
}

/// What Go's toolchain recorded in the binary and `-ldflags -X
/// main.buildNonce` set: the inputs of Go `veerBuildInfo`. Empty fields
/// are what Go reported for a build without them (no VCS data, no nonce).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildStamp {
    /// Go `buildNonce` (release.sh: 32 random hex digits).
    pub nonce: String,
    /// Go `runtime.Version()`; here the Rust toolchain (`rust1.91.1`).
    pub toolchain: String,
    /// Go `debug.BuildInfo.Main.Version` ("" for Go's `(devel)`).
    pub module_version: String,
    /// The `vcs.revision` build setting.
    pub revision: String,
    /// The `vcs.modified` build setting (`"true"`).
    pub modified: bool,
    /// The `vcs.time` build setting (RFC 3339, UTC).
    pub commit_time: String,
}

/// Go `runtime.GOOS`.
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

/// Go `runtime.GOARCH`.
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "loongarch64" => "loong64",
        "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
        "powerpc64" => "ppc64",
        "mips64" if cfg!(target_endian = "little") => "mips64le",
        "mips" if cfg!(target_endian = "little") => "mipsle",
        other => other,
    }
}

/// Go `runVeerInfoCLI`: the commands that only print. Not handled unless
/// the first argument is `help` or `version`.
pub fn run_veer_info_cli(args: &[String], stamp: &BuildStamp, stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    let Some(first) = args.first() else { return (false, Ok(())) };
    match first.as_str() {
        "help" => {
            write_veer_usage(stdout);
            (true, Ok(()))
        }
        "version" => (true, run_veer_version_cli(&args[1..], stamp, stdout, stderr)),
        _ => (false, Ok(())),
    }
}

fn run_veer_version_cli(args: &[String], stamp: &BuildStamp, stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("version");
    flags.bool("json", false, "print JSON");
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if flags.narg() != 0 {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(0))));
    }
    let info = veer_build_info(stamp);
    if flags.get_bool("json") {
        let mut encoder = Encoder::new(&mut *stdout);
        encoder.set_indent("", "  ");
        return encoder.encode(&info).map_err(|err| anyhow!("{err}"));
    }
    write_veer_build_info(stdout, &info);
    Ok(())
}

/// Go `veerBuildInfo`.
pub fn veer_build_info(stamp: &BuildStamp) -> VeerBuildInformation {
    let mut info = VeerBuildInformation {
        build_id: stamp.nonce.clone(),
        go_version: stamp.toolchain.clone(),
        platform: format!("{}/{}", go_os(), go_arch()),
        kernel_helper: crate::kernel_module_status::OPTIONAL_KERNEL_MODULE_COMPILED,
        ..Default::default()
    };
    if !stamp.module_version.is_empty() && stamp.module_version != "(devel)" {
        info.module_version = stamp.module_version.clone();
    }
    info.revision = stamp.revision.clone();
    info.modified = stamp.modified;
    info.commit_time = stamp.commit_time.clone();
    info.edition = crate::edition::summary();
    info
}

/// Go `releaseVersionPattern`: `^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$` (RE2's
/// `\d` is ASCII).
pub fn release_version_pattern_matches(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('v') else { return false };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    match pre {
        None => true,
        Some(pre) => !pre.is_empty() && pre.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'),
    }
}

/// The commit in 12 digits, `-dirty` when the tree had changes.
pub fn short_revision(info: &VeerBuildInformation) -> String {
    let mut revision = info.revision.clone();
    if revision.len() > 12 {
        revision = String::from_utf8_lossy(&revision.as_bytes()[..12]).into_owned();
    }
    if !revision.is_empty() && info.modified {
        revision.push_str("-dirty");
    }
    revision
}

/// Whether a build is of a release (`v1.2.3`).
pub fn is_release_build(info: &VeerBuildInformation) -> bool {
    release_version_pattern_matches(&info.module_version)
}

/// What to call a build: its release, else its commit.
pub fn veer_version_label(info: &VeerBuildInformation) -> String {
    let revision = short_revision(info);
    if is_release_build(info) {
        info.module_version.clone()
    } else if !revision.is_empty() {
        revision
    } else if !info.module_version.is_empty() {
        info.module_version.clone()
    } else {
        "devel".to_string()
    }
}

/// Go `writeVeerBuildInfo`, with the `rust:` line of docs/RIIR.md §5.1
/// where Go printed `go:`.
pub fn write_veer_build_info(w: &mut dyn Write, info: &VeerBuildInformation) {
    let (revision, label) = (short_revision(info), veer_version_label(info));
    let mut out = format!("veer {label}\n");
    if !revision.is_empty() && label != revision {
        out.push_str(&format!("  revision:       {revision}\n"));
    }
    if !info.commit_time.is_empty() {
        out.push_str(&format!("  commit time:    {}\n", info.commit_time));
    }
    if !info.build_id.is_empty() {
        out.push_str(&format!("  build id:       {}\n", info.build_id));
    }
    out.push_str(&format!("  rust:           {} {}\n", info.go_version, info.platform));
    let helper = if info.kernel_helper { "yes (veer kfuncs status)" } else { "no" };
    out.push_str(&format!("  kernel helper:  {helper}\n"));
    if !info.edition.is_empty() {
        out.push_str(&format!("  edition:        {}\n", info.edition));
    }
    let _ = w.write_all(out.as_bytes());
}

/// Go `cliFlagError`: -h and --help are success, the FlagSet already
/// printed the usage.
pub fn cli_flag_error(err: anyhow::Error) -> Result<()> {
    if err.downcast_ref::<ParseError>().is_some_and(ParseError::is_help) {
        return Ok(());
    }
    Err(err)
}

/// Go `exitOnVeerCLIError`: prints a subcommand failure without log
/// timestamps and exits 1.
pub fn exit_on_veer_cli_error(command: &str, result: Result<()>) {
    let Err(err) = result else { return };
    let _ = std::io::stdout().flush();
    let _ = writeln!(std::io::stderr(), "veer {command}: {err:#}");
    std::process::exit(1);
}

/// Go `applyInstallStateDefaults`: points plugin state commands at the
/// deployed instance beside this binary when the current directory has no
/// database. Explicit flags always win.
pub fn apply_install_state_defaults(flags: &FlagSet, database: &mut String, plugins: &mut String, stderr: &mut dyn Write) {
    let Ok(executable) = std::env::current_exe() else { return };
    let install_dir = executable.parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
    apply_install_state_defaults_from(&install_dir, flags, database, plugins, stderr);
}

/// Go `applyInstallStateDefaultsFrom`.
pub fn apply_install_state_defaults_from(install_dir: &str, flags: &FlagSet, database: &mut String, plugins: &mut String, stderr: &mut dyn Write) {
    let set = flags.visit();
    if set.iter().any(|name| name == "database") {
        return;
    }
    if std::fs::metadata(database.as_str()).is_ok() {
        return;
    }
    let candidate = path_join(install_dir, VEER_CLI_DATABASE_FILE);
    match std::fs::metadata(&candidate) {
        Ok(info) if info.is_file() => {}
        _ => return,
    }
    *database = candidate;
    if !set.iter().any(|name| name == "plugins-dir") {
        *plugins = install_plugins_dir(install_dir);
    }
    let _ = writeln!(stderr, "using the Veer install in {install_dir} (pass --database and --plugins-dir to override)");
}

veer_gocompat::go_json_struct! {
    /// The anonymous struct of Go `installPluginsDir`.
    #[derive(Debug, Clone, Default)]
    struct InstallConfig ["struct { PluginsDir string \"json:\\\"plugins_dir\\\"\" }"] {
        plugins_dir: String => "plugins_dir",
    }
}

/// Go `installPluginsDir`: plugins_dir of the install's config.json the
/// way the service resolves it from its working directory.
pub fn install_plugins_dir(install_dir: &str) -> String {
    let mut value = crate::plugin_runtime::DEFAULT_PLUGINS_DIR.to_string();
    if let Ok(data) = std::fs::read(path_join(install_dir, "config.json")) {
        let mut cfg = InstallConfig::default();
        if json::unmarshal(&data, &mut cfg).is_ok() {
            value = crate::config::normalize_plugins_dir(&cfg.plugins_dir);
        }
    }
    if !path_is_abs(&value) {
        value = path_join(install_dir, &value);
    }
    value
}

/// Go `filepath.IsAbs` (also a Windows drive path off Linux).
fn path_is_abs(path: &str) -> bool {
    path.starts_with('/') || (cfg!(not(unix)) && path.as_bytes().get(1) == Some(&b':'))
}

/// Go `filepath.Join` (slashes on every platform, like the backup and
/// restore paths).
fn path_join(dir: &str, name: &str) -> String {
    crate::plugin_state_backup::paths::join(dir, name)
}

#[cfg(test)]
mod tests;
