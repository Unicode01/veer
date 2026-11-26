//! Port of internal/app/hot_restart_cli.go: `veer hot-restart check`, its
//! flags, the report (text and JSON) and the verdicts.
//!
//! The flags, the text output (bootstrap.sh reads the `verdict:` line), the
//! JSON and the exit codes are external contracts: every verdict exits 0,
//! only an error exits non-zero. The flags are Go's `flag.FlagSet`
//! (ContinueOnError, output to stderr), veer-gocompat's `flag::FlagSet`.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::json::Encoder;

use crate::hot_restart_check::{inspect_hot_restart, HotRestartCheckOptions};
use crate::model::{HotRestartCheckReport, HotRestartEngineReport, HotRestartMapLayout};

pub use pending::*;

/// Go `hotRestartVerdictHot`.
pub const HOT_RESTART_VERDICT_HOT: &str = "hot";
/// Go `hotRestartVerdictCold`.
pub const HOT_RESTART_VERDICT_COLD: &str = "cold";
/// Go `hotRestartVerdictNone`.
pub const HOT_RESTART_VERDICT_NONE: &str = "none";
/// Go `hotRestartVerdictUnknown`.
pub const HOT_RESTART_VERDICT_UNKNOWN: &str = "unknown";
/// Go `hotRestartSourceRunning`.
pub const HOT_RESTART_SOURCE_RUNNING: &str = "running";
/// Go `hotRestartSourcePinned`.
pub const HOT_RESTART_SOURCE_PINNED: &str = "pinned";
/// Go `hotRestartSourceNone`.
pub const HOT_RESTART_SOURCE_NONE: &str = "none";

/// Go `runHotRestartCLI`: (handled, error). Not handled unless the first
/// argument is `hot-restart`.
pub fn run_hot_restart_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("hot-restart") {
        return (false, Ok(()));
    }
    if args.len() < 2 {
        write_hot_restart_cli_usage(stderr);
        return (true, Err(anyhow!("hot-restart subcommand is required")));
    }
    match args[1].as_str() {
        "check" => (true, run_hot_restart_check_cli(&args[2..], stdout, stderr)),
        "help" | "-h" | "--help" => {
            write_hot_restart_cli_usage(stdout);
            (true, Ok(()))
        }
        other => {
            write_hot_restart_cli_usage(stderr);
            (true, Err(anyhow!("unknown hot-restart subcommand {}", quote(other))))
        }
    }
}

/// Go `writeHotRestartCLIUsage`.
pub fn write_hot_restart_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage:
  veer hot-restart check [--json] [--install-dir DIR] [--config FILE] [--no-inherit-stats]

check tells, before a restart, whether the next hot restart adopts the kernel
maps the running daemon preserves (flows, NAT ports, rule stats), copies those
whose values only grew by appended fields, or falls back to fresh maps, a cold
restart that drops kernel NAT connections and per-rule counters. It compares
those maps with the objects embedded in this binary, loaded with the settings
in the config, using the rules the new process applies. Run it as root with
the binary about to be installed. It changes nothing. --no-inherit-stats
matches deploy.sh --no-inherit-stats.
",
    );
}

/// Go `runHotRestartCheckCLI`.
pub fn run_hot_restart_check_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("hot-restart check");
    flags.bool("json", false, "print JSON");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    flags.bool("no-inherit-stats", false, "check a hot restart that does not keep the stats map");
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if let Some(arg) = flags.args().first() {
        return Err(anyhow!("unexpected argument {}", quote(arg)));
    }
    if !cfg!(target_os = "linux") {
        return Err(anyhow!("hot restart is Linux-only"));
    }
    let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let mut config = flags.get_string("config");
    if config.is_empty() {
        config = crate::plugin_paths::path_clean(&format!("{dir}/config.json"));
    }
    let report = inspect_hot_restart(&HotRestartCheckOptions { install_dir: dir, config_path: config, skip_stats: flags.get_bool("no-inherit-stats") })?;
    if flags.get_bool("json") {
        let data = hot_restart_check_report_json(&report)?;
        return stdout.write_all(&data).map_err(anyhow::Error::from);
    }
    write_hot_restart_check_report(stdout, &report);
    Ok(())
}

/// Go `hotRestartOverallVerdict`: cold when any engine goes cold, since
/// that engine loses its state whatever the others do.
pub fn hot_restart_overall_verdict(engines: &[HotRestartEngineReport]) -> String {
    let mut verdict = HOT_RESTART_VERDICT_NONE;
    for engine in engines {
        match engine.verdict.as_str() {
            HOT_RESTART_VERDICT_COLD => return HOT_RESTART_VERDICT_COLD.to_string(),
            HOT_RESTART_VERDICT_UNKNOWN => verdict = HOT_RESTART_VERDICT_UNKNOWN,
            HOT_RESTART_VERDICT_HOT if verdict == HOT_RESTART_VERDICT_NONE => verdict = HOT_RESTART_VERDICT_HOT,
            _ => {}
        }
    }
    verdict.to_string()
}

/// Go `hotRestartVerdictSummary`.
pub fn hot_restart_verdict_summary(verdict: &str) -> &'static str {
    match verdict {
        HOT_RESTART_VERDICT_HOT => "hot - the next hot restart adopts or copies every preserved map",
        HOT_RESTART_VERDICT_COLD => {
            "cold - the next hot restart falls back to fresh maps (cold restart); kernel NAT connections and per-rule counters are lost"
        }
        HOT_RESTART_VERDICT_NONE => "nothing pinned - no kernel dataplane state to preserve",
        _ => "unknown - not every engine could be checked",
    }
}

/// Go `hotRestartEngineVerdictLabel`.
pub fn hot_restart_engine_verdict_label(verdict: &str) -> &str {
    if verdict == HOT_RESTART_VERDICT_NONE {
        return "nothing pinned";
    }
    verdict
}

/// Go `(*hotRestartMapLayout).String`.
pub fn hot_restart_map_layout_string(layout: Option<&HotRestartMapLayout>) -> String {
    match layout {
        None => "-".to_string(),
        Some(layout) => format!(
            "{} key={} value={} max_entries={} flags={:#x}",
            layout.r#type, layout.key_size, layout.value_size, layout.max_entries, layout.flags
        ),
    }
}

/// Go's `%-Ns`: pads to `width` runes.
fn pad(text: &str, width: usize) -> String {
    let n = text.chars().count();
    if n >= width {
        return text.to_string();
    }
    format!("{text}{}", " ".repeat(width - n))
}

/// Go `writeHotRestartCheckReport`: the text report.
pub fn write_hot_restart_check_report(w: &mut dyn Write, report: &HotRestartCheckReport) {
    let mut out = String::new();
    if !report.config.is_empty() {
        let stats = if report.traffic_stats { "on" } else { "off" };
        out.push_str(&format!("config:   {} (kernel_traffic_stats {stats})\n", report.config));
    }
    for note in report.notes.iter() {
        out.push_str(&format!("note:     {note}\n"));
    }
    for engine in report.engines.iter() {
        let source = match engine.source.as_str() {
            HOT_RESTART_SOURCE_RUNNING => format!("running daemon, pid {}", engine.pid),
            HOT_RESTART_SOURCE_PINNED => format!("pinned handoff in {}", engine.path),
            _ => "nothing to preserve".to_string(),
        };
        out.push_str(&format!("{} {source}\n", pad(&format!("{}:", engine.engine), 9)));
        for m in engine.maps.iter() {
            let (mut status, mut detail) = ("ok", hot_restart_map_layout_string(m.preserved.as_deref()));
            if !m.compatible {
                (status, detail) = ("INCOMPATIBLE", m.reason.clone());
            } else if m.copied {
                if let Some(current) = &m.current {
                    status = "copy";
                    detail = format!(
                        "{}; values grow to {} bytes, appended fields zeroed",
                        hot_restart_map_layout_string(m.preserved.as_deref()),
                        current.value_size
                    );
                }
            }
            let mut name = m.name.clone();
            if !m.from.is_empty() && m.from != m.name {
                name = format!("{} -> {}", m.from, m.name);
            }
            out.push_str(&format!("  {}  {} {detail}\n", pad(status, 12), pad(&name, 34)));
        }
        for note in engine.notes.iter() {
            out.push_str(&format!("  note: {note}\n"));
        }
        let mut line = hot_restart_engine_verdict_label(&engine.verdict).to_string();
        if !engine.reason.is_empty() {
            line.push_str(": ");
            line.push_str(&engine.reason);
        }
        out.push_str(&format!("  => {}\n", crate::config::go_trim_space(&line)));
    }
    out.push_str(&format!("verdict:  {}\n", hot_restart_verdict_summary(&report.verdict)));
    let _ = w.write_all(out.as_bytes());
}

/// Items of other groups' files this module uses.
pub mod pending {
    use anyhow::Result;
    use veer_gocompat::flag::ParseError;

    use crate::plugin_paths::path_clean;

    /// RIIR-NEEDS(coordinator): cli_main.go `cliFlagError` (faithful): -h
    /// and --help are success, the FlagSet already printed the usage.
    pub fn cli_flag_error(err: anyhow::Error) -> Result<()> {
        if err.downcast_ref::<ParseError>().is_some_and(ParseError::is_help) {
            return Ok(());
        }
        Err(err)
    }

    /// RIIR-NEEDS(3b-6): kernel_module_cli.go `kernelHelperCLIInstallDir`
    /// (faithful, Unix paths): the executable and the install directory,
    /// the executable's directory unless given (made absolute).
    pub fn kernel_helper_cli_install_dir(value: &str) -> Result<(String, String)> {
        let executable = std::env::current_exe()?.to_string_lossy().into_owned();
        if value.is_empty() {
            let dir = match executable.rfind('/') {
                Some(i) => path_clean(&executable[..i + 1]),
                None => ".".to_string(),
            };
            return Ok((executable, dir));
        }
        if value.starts_with('/') {
            return Ok((executable, path_clean(value)));
        }
        let cwd = std::env::current_dir()?.to_string_lossy().into_owned();
        Ok((executable, path_clean(&format!("{cwd}/{value}"))))
    }
}

#[cfg(test)]
mod tests;

/// The JSON of a report as `json.NewEncoder(w)` with a two-space indent
/// writes it (with the trailing newline).
pub fn hot_restart_check_report_json(report: &HotRestartCheckReport) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = Encoder::new(&mut out);
    encoder.set_indent("", "  ");
    encoder.encode(report).map_err(|err| anyhow!("{err}"))?;
    Ok(out)
}
