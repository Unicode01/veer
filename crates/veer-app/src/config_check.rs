//! What a config says that the daemon does not do (not in Go): settings it
//! does not know, and values it replaces with its own. Decoding follows
//! encoding/json, which drops both without a word. The daemon logs them at
//! start, and `veer config check` prints them without starting anything.

use std::collections::BTreeMap;
use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, GoValue};

use crate::api_tls::check_named_certificate;
use crate::cli_main::cli_flag_error;
use crate::config::{
    load_config_data, normalize_experimental_feature_name, remote_management_token_warnings, EXPERIMENTAL_FEATURE_BRIDGE_XDP, EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG,
    EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE, EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH, EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST, EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE, EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC,
    EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK, LEGACY_EXPERIMENTAL_FEATURE_KERNEL_TC_FLOW_CACHE,
};
use crate::kernel_module_cli::kernel_helper_cli_install_dir;
use crate::model::{Config, PluginResourceLimitConfig};

const EXPERIMENTAL_FEATURES: &[&str] = &[
    EXPERIMENTAL_FEATURE_BRIDGE_XDP,
    EXPERIMENTAL_FEATURE_KERNEL_TRAFFIC,
    EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG,
    EXPERIMENTAL_FEATURE_KERNEL_TC_DIAG_VERBOSE,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REDIRECT_NEIGH_FAST,
    EXPERIMENTAL_FEATURE_KERNEL_TC_PREPARED_L2,
    EXPERIMENTAL_FEATURE_KERNEL_TC_REPLY_L2_CACHE,
    EXPERIMENTAL_FEATURE_KERNEL_TC_LEGACY_ATTACH,
    EXPERIMENTAL_FEATURE_XDP_PLUGIN_NO_TC_FALLBACK,
    LEGACY_EXPERIMENTAL_FEATURE_KERNEL_TC_FLOW_CACHE,
];

/// Settings earlier versions had. deploy.sh wrote them into every config,
/// so the daemon does not log them; `veer config check` lists them.
const RETIRED: &[(&str, &str)] = &[
    ("plugins_isolation", "plugins always run in their own processes"),
    ("plugin_admin_token", "the API key does what it did (veer token hash deletes it)"),
    ("plugin_admin_token_sha256", "the API key does what it did (veer token hash deletes it)"),
];
const RETIRED_EXPERIMENTAL: &[(&str, &str)] = &[("xdp_generic", "it is a setting of its own now, outside experimental_features")];

/// What [`check_config`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConfigFindings {
    /// Settings without the effect their writer expects.
    pub warnings: Vec<String>,
    /// Settings that can be deleted.
    pub retired: Vec<String>,
}

/// Compares the config `data` with `cfg`, what [`load_config_data`] made of
/// it.
pub fn check_config(data: &[u8], cfg: &Config) -> ConfigFindings {
    let mut found = ConfigFindings::default();
    let mut raw = GoValue::Nil;
    if json::unmarshal(data, &mut raw).is_err() {
        return found;
    }
    let Some(raw) = raw.as_object() else { return found };
    let loaded = as_object(cfg);
    check_members("", raw, Config::JSON_FIELDS, RETIRED, &mut found);
    for (key, value) in raw {
        match canonical(key, Config::JSON_FIELDS) {
            Some("plugins_resource_limits") => {
                let Some(limits) = value.as_object() else { continue };
                check_members("plugins_resource_limits.", limits, PluginResourceLimitConfig::JSON_FIELDS, &[], &mut found);
                let loaded = as_object(&cfg.plugins_resource_limits);
                for (key, value) in limits {
                    if let Some(name) = canonical(key, PluginResourceLimitConfig::JSON_FIELDS) {
                        check_value(&format!("plugins_resource_limits.{name}"), value, loaded.get(name), &mut found);
                    }
                }
            }
            Some("experimental_features") => {
                let Some(features) = value.as_object() else { continue };
                let named: BTreeMap<String, GoValue> = features.iter().map(|(key, value)| (normalize_experimental_feature_name(key), value.clone())).collect();
                check_members("experimental_features.", &named, EXPERIMENTAL_FEATURES, RETIRED_EXPERIMENTAL, &mut found);
            }
            Some("kernel_engine_order") => {
                for engine in value.as_array().into_iter().flatten().filter_map(GoValue::as_str) {
                    if cfg.kernel_engine_order.iter().any(|known| known.eq_ignore_ascii_case(engine.trim())) {
                        continue;
                    }
                    if engine.trim().eq_ignore_ascii_case(crate::kernel_runtime::KERNEL_ENGINE_XDP) {
                        found.warnings.push(format!("kernel_engine_order: {}; xdp is skipped", crate::edition::NO_XDP));
                    } else {
                        let known = if crate::edition::XDP { "tc, xdp" } else { "tc" };
                        found.warnings.push(format!("kernel_engine_order: there is no engine {}; it is skipped (known: {known})", quote(engine)));
                    }
                }
            }
            Some("default_engine") => {
                let wanted = value.as_str().unwrap_or_default().trim();
                if !wanted.is_empty() && !wanted.eq_ignore_ascii_case(&cfg.default_engine) {
                    found.warnings.push(format!(
                        "default_engine: there is no engine {}; {} is used (known: auto, kernel, userspace)",
                        quote(wanted),
                        quote(&cfg.default_engine)
                    ));
                }
            }
            // deploy.sh wrote it into every config; on, it once opened
            // installing over the network, which nothing does now.
            Some("plugins_remote_install_enabled") => match value.as_bool() {
                Some(true) => found.warnings.push(
                    "plugins_remote_install_enabled no longer lets the panel or the API install plugins: install them on the host with veer plugin install".to_string(),
                ),
                _ => found.retired.push("plugins_remote_install_enabled no longer does anything: plugins are installed on the host with veer plugin install".to_string()),
            },
            Some(name) => check_value(name, value, loaded.get(name), &mut found),
            None => {}
        }
    }
    if !(1..=65535).contains(&cfg.web_port) {
        found.warnings.push(format!("web_port: {} is no port, so the panel and the API cannot be reached", cfg.web_port));
    }
    found
}

/// `value` as the JSON object it is written as.
fn as_object<T: json::Marshal>(value: &T) -> BTreeMap<String, GoValue> {
    let mut out = GoValue::Nil;
    if let Ok(data) = json::marshal(value) {
        let _ = json::unmarshal(&data, &mut out);
    }
    out.as_object_mut().map(std::mem::take).unwrap_or_default()
}

/// The name of the setting `key` sets (encoding/json ignores case).
fn canonical(key: &str, known: &[&'static str]) -> Option<&'static str> {
    known.iter().copied().find(|name| name.eq_ignore_ascii_case(key))
}

fn check_members(parent: &str, members: &BTreeMap<String, GoValue>, known: &[&'static str], retired: &[(&str, &str)], found: &mut ConfigFindings) {
    for key in members.keys() {
        if canonical(key, known).is_some() {
            continue;
        }
        if let Some((name, why)) = retired.iter().find(|(name, _)| name.eq_ignore_ascii_case(key)) {
            found.retired.push(format!("{parent}{name} no longer does anything: {why}"));
            continue;
        }
        let hint = match nearest(key, known) {
            Some(name) => format!("; did you mean {parent}{name}?"),
            None => String::new(),
        };
        found.warnings.push(format!("there is no setting {}; it is ignored{hint}", quote(&format!("{parent}{key}"))));
    }
}

/// A number outside its range, which the loader moved into it. 0 asks for
/// the default.
fn check_value(name: &str, raw: &GoValue, loaded: Option<&GoValue>, found: &mut ConfigFindings) {
    let (Some(raw), loaded) = (raw.as_f64(), loaded.and_then(GoValue::as_f64).unwrap_or(0.0)) else { return };
    if raw != 0.0 && raw != loaded {
        found.warnings.push(format!("{name}: {raw} is out of range; {loaded} is used"));
    }
}

/// The known name `key` is most likely a misspelling of.
fn nearest(key: &str, known: &[&'static str]) -> Option<&'static str> {
    let key = key.to_ascii_lowercase();
    let typo = known.iter().map(|name| (edit_distance(&key, name), *name)).min().filter(|(distance, _)| *distance <= 2 + key.len() / 10);
    // "flow_cache" for kernel_tc_flow_cache: part of exactly one name.
    let part = || {
        let mut holding = known.iter().filter(|name| key.len() >= 5 && name.contains(key.as_str()));
        holding.next().filter(|_| holding.next().is_none()).copied()
    };
    typo.map(|(_, name)| name).or_else(part)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.bytes().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.bytes().enumerate() {
            let change = diagonal + usize::from(x != y);
            diagonal = row[j + 1];
            row[j + 1] = change.min(row[j] + 1).min(diagonal + 1);
        }
    }
    row[b.len()]
}

/// (handled, error). Not handled unless the first argument is `config`.
pub fn run_config_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("config") {
        return (false, Ok(()));
    }
    match args.get(1).map(String::as_str) {
        Some("check") => (true, run_config_check_cli(&args[2..], stdout, stderr)),
        Some("help" | "-h" | "--help") => {
            write_config_cli_usage(stdout);
            (true, Ok(()))
        }
        Some(other) => {
            write_config_cli_usage(stderr);
            (true, Err(anyhow!("unknown config subcommand {}", quote(other))))
        }
        None => {
            write_config_cli_usage(stderr);
            (true, Err(anyhow!("config subcommand is required")))
        }
    }
}

fn write_config_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage:
  veer config check [--install-dir DIR] [--config FILE]

check reads the config the way the daemon does and changes nothing. It fails
when the daemon would not start with it, and prints the settings that have no
effect: misspelled names, unknown engines and numbers out of range. The
daemon logs the same at start.
",
    );
}

fn run_config_check_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("config check");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    if let Err(err) = flags.parse(args, stderr) {
        return cli_flag_error(err.into());
    }
    if flags.narg() != 0 {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(0))));
    }
    let mut path = flags.get_string("config");
    if path.is_empty() {
        let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
        path = veer_gocompat::filepath::join(&[&dir, "config.json"]);
    }
    let data = std::fs::read(&path).map_err(|err| anyhow!("{}", crate::goerr::path_error("open", &path, &err)))?;
    let cfg = load_config_data(&data).map_err(|err| anyhow!("{path}: {err:#}"))?;
    if crate::edition::NET_API && cfg.web_tls_enabled() {
        // Relative names go by the daemon's working directory: the installation
        // of this binary, or the one the file lies in.
        let install_dir = flags.get_string("install-dir");
        let (_, dir) = kernel_helper_cli_install_dir(&install_dir)?;
        if let Err(err) = check_named_certificate(&cfg, &dir) {
            let beside = std::path::Path::new(&path).parent().and_then(|dir| dir.to_str()).unwrap_or_default();
            if !install_dir.is_empty() || check_named_certificate(&cfg, beside).is_err() {
                return Err(anyhow!("{path}: web TLS: {err:#}"));
            }
        }
    }
    let mut found = check_config(&data, &cfg);
    found.warnings.extend(remote_management_token_warnings(Some(&cfg)).iter().cloned());
    for warning in &found.warnings {
        let _ = writeln!(stdout, "warning: {warning}");
    }
    for retired in &found.retired {
        let _ = writeln!(stdout, "can be deleted: {retired}");
    }
    let _ = match found.warnings.len() {
        0 => writeln!(stdout, "{path}: ok"),
        1 => writeln!(stdout, "{path}: loads, 1 warning"),
        count => writeln!(stdout, "{path}: loads, {count} warnings"),
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn findings(members: &str) -> ConfigFindings {
        let data = format!("{{\"web_token\": \"{TOKEN}\"{}{members}}}", if members.is_empty() { "" } else { ", " });
        let cfg = load_config_data(data.as_bytes()).unwrap_or_else(|err| panic!("{members}: {err:#}"));
        check_config(data.as_bytes(), &cfg)
    }

    #[test]
    fn a_config_that_does_what_it_says_has_no_findings() {
        for members in [
            "",
            r#""Web_Port": 9090, "default_engine": " Kernel ", "kernel_engine_order": ["TC"], "max_workers": 4"#,
            r#""plugins_max_installed": 0, "kernel_flows_map_limit": 0, "plugins_min_sandbox_level": "PARTIAL", "tags": ["a"]"#,
            r#""experimental_features": {"kernel-tc-diag": true, "kernel_tc_flow_cache": true, "xdp_plugin_no_tc_fallback": false}"#,
            r#""plugins_resource_limits": {"control_pids": 32}, "device_table": true, "web_trusted_proxies": ["127.0.0.1"]"#,
        ] {
            assert_eq!(findings(members), ConfigFindings::default(), "{members}");
        }
        // xdp in the order: a build without XDP skips it and says so.
        let xdp = findings(r#""kernel_engine_order": ["TC", "xdp"]"#);
        let want = if crate::edition::XDP { Vec::new() } else { vec![format!("kernel_engine_order: {}; xdp is skipped", crate::edition::NO_XDP)] };
        assert_eq!(xdp, ConfigFindings { warnings: want, retired: Vec::new() });
        // The example, with a token of its own, and what deploy.sh makes of it.
        let example = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../config.example.json")).unwrap().replace("change-me-to-a-secure-api-key", TOKEN);
        let cfg = load_config_data(example.as_bytes()).unwrap();
        assert_eq!(check_config(example.as_bytes(), &cfg), ConfigFindings::default());
    }

    #[test]
    fn settings_without_effect_are_named() {
        for (members, want) in [
            (r#""kernel_flows_map_limt": 5000"#, r#"there is no setting "kernel_flows_map_limt"; it is ignored; did you mean kernel_flows_map_limit?"#),
            (r#""flow_cache": false"#, r#"there is no setting "flow_cache"; it is ignored; did you mean kernel_tc_flow_cache?"#),
            (r#""no_such_key": 1"#, r#"there is no setting "no_such_key"; it is ignored"#),
            (r#""experimental_features": {"bridge_xpd": true}"#, r#"there is no setting "experimental_features.bridge_xpd"; it is ignored; did you mean experimental_features.bridge_xdp?"#),
            (r#""plugins_resource_limits": {"control_pid": 9}"#, r#"there is no setting "plugins_resource_limits.control_pid"; it is ignored; did you mean plugins_resource_limits.control_pids?"#),
            (r#""default_engine": "kernal""#, r#"default_engine: there is no engine "kernal"; "auto" is used (known: auto, kernel, userspace)"#),
            (r#""kernel_engine_order": ["xpd", "tc"]"#, r#"kernel_engine_order: there is no engine "xpd"; it is skipped (known: {known})"#),
            (r#""plugins_max_installed": 100000"#, "plugins_max_installed: 100000 is out of range; 1024 is used"),
            (r#""plugins_resource_limits": {"control_pids": 100000, "global_control_pids": 60000}"#, "plugins_resource_limits.control_pids: 100000 is out of range; 4096 is used"),
            (r#""max_workers": -1"#, "max_workers: -1 is out of range; 0 is used"),
            (r#""web_port": 80800"#, "web_port: 80800 is no port, so the panel and the API cannot be reached"),
        ] {
            let want = want.replace("{known}", if crate::edition::XDP { "tc, xdp" } else { "tc" });
            assert_eq!(findings(members), ConfigFindings { warnings: vec![want], retired: Vec::new() }, "{members}");
        }
        let old = findings(r#""plugins_isolation": true, "experimental_features": {"xdp_generic": false}, "plugin_admin_token_sha256": "00""#);
        assert!(old.warnings.is_empty() && old.retired.len() == 3, "{old:?}");
        // Off, as deploy.sh wrote it: can go. On: a warning the daemon logs.
        let off = findings(r#""plugins_remote_install_enabled": false"#);
        assert!(off.warnings.is_empty() && off.retired.len() == 1, "{off:?}");
        let on = findings(r#""plugins_remote_install_enabled": true"#);
        assert!(on.retired.is_empty() && on.warnings.len() == 1 && on.warnings[0].contains("veer plugin install"), "{on:?}");
    }

    #[test]
    fn check_prints_what_it_found_and_fails_only_where_the_daemon_would() {
        let dir = crate::db::test_support::TempDir::new();
        let path = dir.0.join("config.json");
        let check = |text: &str| {
            std::fs::write(&path, text).unwrap();
            let args = ["config", "check", "--config", path.to_str().unwrap()].map(String::from);
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let (handled, result) = run_config_cli(&args, &mut stdout, &mut stderr);
            assert!(handled && stderr.is_empty());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "nothing is written");
            (String::from_utf8(stdout).unwrap().replace(path.to_str().unwrap(), "FILE"), result.map_err(|err| format!("{err:#}").replace(path.to_str().unwrap(), "FILE")))
        };
        assert_eq!(check(&format!(r#"{{"web_token": "{TOKEN}"}}"#)), ("FILE: ok\n".to_string(), Ok(())));
        let (stdout, result) = check(&format!(r#"{{"web_token": "{TOKEN}", "plugins_isolation": true, "device_tabel": true}}"#));
        assert!(result.is_ok());
        assert_eq!(
            stdout,
            "warning: there is no setting \"device_tabel\"; it is ignored; did you mean device_table?\ncan be deleted: plugins_isolation no longer does anything: plugins always run in their own processes\nFILE: loads, 1 warning\n"
        );
        assert_eq!(check("{}"), (String::new(), Err("FILE: api_key must not be empty".to_string())));
        // A config from before the API key loads; its plugin administrator
        // token can go.
        let (stdout, result) = check(&format!(r#"{{"web_token": "{TOKEN}", "plugin_admin_token": "{TOKEN}x"}}"#));
        assert!(result.is_ok() && stdout.contains("can be deleted: plugin_admin_token"), "{stdout}");
        // The daemon does not start without the certificate it is to use.
        let (cert, key) = (dir.0.join("own.pem"), dir.0.join("own.key"));
        let named = |members: &str| format!(r#"{{"web_token": "{TOKEN}", "web_tls_cert_file": {}, "web_tls_key_file": {}{members}}}"#, serde_json::json!(cert), serde_json::json!(key));
        assert_eq!(check(&named("")), ("FILE: ok\n".to_string(), Ok(())), "not used without web_tls");
        if crate::edition::NET_API {
            let (stdout, result) = check(&named(r#", "web_tls": true"#));
            let err = result.unwrap_err();
            assert!(stdout.is_empty() && err.starts_with("FILE: web TLS: ") && err.contains("own.pem"), "{err}");
            let names = crate::api_tls::PanelCertificateNameSet { dns: vec!["panel.example".into()], ips: Vec::new() };
            let (cert_pem, key_pem) = crate::api_tls::x509::generate_self_signed("panel.example", &names, 1_700_000_000, 4_000_000_000).unwrap();
            std::fs::write(&cert, cert_pem).unwrap();
            std::fs::write(&key, key_pem).unwrap();
            assert_eq!(check(&named(r#", "web_tls": true"#)), ("FILE: ok\n".to_string(), Ok(())));
            // A file of another installation: its certificate lies beside it.
            let beside = format!(r#"{{"web_token": "{TOKEN}", "web_tls": true, "web_tls_cert_file": "own.pem", "web_tls_key_file": "own.key"}}"#);
            assert_eq!(check(&beside), ("FILE: ok\n".to_string(), Ok(())));
        }
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        assert!(run_config_cli(&["config".to_string(), "lint".to_string()], &mut stdout, &mut stderr).1.is_err() && !stderr.is_empty());
        assert!(!run_config_cli(&["token".to_string()], &mut stdout, &mut stderr).0);
    }
}
