//! Port of internal/app/tls_cli.go: `veer tls fingerprint` and `veer tls
//! regenerate`. The subcommands, flags, the text and JSON output and the
//! exit codes are external contracts (docs/riir/config-cli.md §2.7;
//! deploy.sh reads `veer tls fingerprint --install-dir DIR`'s stdout). The
//! flags are Go's `flag.FlagSet` (ContinueOnError, output to stderr),
//! veer-gocompat's `flag::FlagSet`.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, Encoder, GoSlice};
use veer_gocompat::time::GoTime;

use crate::api_tls::{
    panel_certificate_file_fingerprint, panel_certificate_fingerprint, panel_certificate_names, panel_tls_paths, resolve_panel_tls_path,
    write_self_signed_panel_certificate,
};
use crate::cli_main::cli_flag_error;
use crate::kernel_module_cli::kernel_helper_cli_install_dir;
use crate::model::Config;

/// Go `runTLSCLI`: (handled, error). Not handled unless the first argument
/// is `tls`.
pub fn run_tls_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("tls") {
        return (false, Ok(()));
    }
    // The panel's certificate is the network API's.
    if !crate::edition::NET_API {
        return (true, Err(anyhow!("{}", crate::edition::NO_NET_API)));
    }
    if args.len() < 2 {
        write_tls_cli_usage(stderr);
        return (true, Err(anyhow!("tls subcommand is required")));
    }
    match args[1].as_str() {
        "fingerprint" => (true, run_tls_fingerprint_cli(&args[2..], stdout, stderr)),
        "regenerate" => (true, run_tls_regenerate_cli(&args[2..], stdout, stderr)),
        "help" | "-h" | "--help" => {
            write_tls_cli_usage(stdout);
            (true, Ok(()))
        }
        other => {
            write_tls_cli_usage(stderr);
            (true, Err(anyhow!("unknown tls subcommand {}", quote(other))))
        }
    }
}

/// Go `writeTLSCLIUsage`.
pub fn write_tls_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage:
  veer tls fingerprint [--json] [--install-dir DIR] [--config FILE]
  veer tls regenerate [--install-dir DIR] [--config FILE]

With web_tls on, the panel serves HTTPS with web_tls_cert_file, or with a
self-signed certificate it creates once under <install-dir>/tls/ and keeps.
fingerprint prints the SHA-256 fingerprint of the certificate the panel
serves, for checking the browser's warning or pinning it in a client.
regenerate replaces the self-signed certificate, for example after the host
got new addresses; restart the service to serve it. Clients that pinned the
old fingerprint need the new one.
",
    );
}

/// Go `tlsCLISettings`.
pub struct TlsCliSettings {
    pub install_dir: String,
    pub config_path: String,
    pub cfg: Config,
}

/// Go `loadTLSCLISettings`: parses the flags (`install-dir`, `config`) and
/// reads the TLS settings of the config, without the daemon's validation.
fn load_tls_cli_settings(flags: &mut FlagSet, args: &[String], stderr: &mut dyn Write) -> Result<Option<TlsCliSettings>> {
    if let Err(err) = flags.parse(args, stderr) {
        cli_flag_error(err.into())?;
        return Ok(None);
    }
    if flags.narg() != 0 {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(0))));
    }
    let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
    let mut path = flags.get_string("config");
    if path.is_empty() {
        path = veer_gocompat::filepath::join(&[&dir, "config.json"]);
    }
    let data = std::fs::read(&path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &path, &err)))?;
    let mut cfg = Config::default();
    json::unmarshal(&data, &mut cfg).map_err(|err| anyhow!("{path}: {err}"))?;
    Ok(Some(TlsCliSettings { install_dir: dir, config_path: path, cfg }))
}

veer_gocompat::go_json_struct! {
    /// The `map[string]any` of `veer tls fingerprint --json`, its keys in
    /// the sorted order Go's encoder writes them.
    #[derive(Debug, Clone, Default)]
    pub struct TlsFingerprintReport ["map[string]interface {}"] {
        pub certificate: String => "certificate",
        pub dns_names: GoSlice<String> => "dns_names",
        pub ip_addresses: GoSlice<String> => "ip_addresses",
        pub not_after: String => "not_after",
        pub self_signed: bool => "self_signed",
        pub sha256: String => "sha256",
        pub web_tls: bool => "web_tls",
    }
}

/// Go `runTLSFingerprintCLI`.
pub fn run_tls_fingerprint_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("tls fingerprint");
    flags.bool("json", false, "print JSON");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    let Some(settings) = load_tls_cli_settings(&mut flags, args, stderr)? else { return Ok(()) };
    let (mut cert_path, _) = panel_tls_paths(&settings.install_dir);
    let mut self_signed = true;
    if !settings.cfg.web_tls_cert_file.is_empty() {
        cert_path = resolve_panel_tls_path(&settings.install_dir, &settings.cfg.web_tls_cert_file);
        self_signed = false;
    }
    let (fingerprint, leaf) = match panel_certificate_file_fingerprint(&cert_path) {
        Ok(found) => found,
        // Go errors.Is(err, os.ErrNotExist): ENOENT from reading the file.
        Err(_) if self_signed && std::fs::metadata(&cert_path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {
            return Err(anyhow!("{cert_path} does not exist yet: the panel creates it when it starts with web_tls on"));
        }
        Err(err) => return Err(err),
    };
    if flags.get_bool("json") {
        let report = TlsFingerprintReport {
            certificate: cert_path,
            dns_names: if leaf.dns_names.is_empty() { GoSlice::nil() } else { GoSlice::from_vec(leaf.dns_names.clone()) },
            ip_addresses: GoSlice::from_vec(leaf.ip_addresses.iter().map(veer_sys::goip::ip_string).collect()),
            not_after: GoTime::unix(leaf.not_after, 0).utc().format_rfc3339(),
            self_signed,
            sha256: fingerprint,
            web_tls: settings.cfg.web_tls_enabled(),
        };
        let mut encoder = Encoder::new(&mut *stdout);
        encoder.set_indent("", "  ");
        return encoder.encode(&report).map_err(|err| anyhow!("{err}"));
    }
    let _ = writeln!(stdout, "{fingerprint}");
    if !settings.cfg.web_tls_enabled() {
        let _ = writeln!(stderr, "note: web_tls is off in {}, so the panel serves plain HTTP and not this certificate", settings.config_path);
    }
    Ok(())
}

/// Go `runTLSRegenerateCLI`.
pub fn run_tls_regenerate_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("tls regenerate");
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    let Some(settings) = load_tls_cli_settings(&mut flags, args, stderr)? else { return Ok(()) };
    if !settings.cfg.web_tls_cert_file.is_empty() {
        return Err(anyhow!("{} sets web_tls_cert_file; replace that certificate instead", settings.config_path));
    }
    let (cert_path, key_path) = panel_tls_paths(&settings.install_dir);
    let cert = write_self_signed_panel_certificate(&cert_path, &key_path, &panel_certificate_names(Some(&settings.cfg)), &GoTime::now())?;
    let _ = writeln!(stdout, "{}", panel_certificate_fingerprint(&cert.chain[0]));
    let _ = writeln!(stderr, "wrote {cert_path}; restart the service to serve it");
    Ok(())
}

#[cfg(test)]
mod tests;
