//! `/api/settings/...` (not in Go): the panel's Settings page. Version and
//! maintenance facts, config.json (settings/config.rs), the read-only API
//! keys (settings/read_only_keys.rs), the panel's certificate, and full backups (host_settings.rs). Whoever may use the API (a session or the API key)
//! may do all of it. Read-only mode refuses everything here but the GETs
//! and an export.

use std::io::{Read as _, Write as _};
use std::sync::Arc;

use anyhow::anyhow;
use veer_gocompat::json::{self, GoValue};
use veer_gocompat::time::GoTime;

use super::support::write_error;
use super::{method_not_allowed, write_json, ApiDeps};
use crate::api_request::decode_json_request_body;
use crate::api_tls::manage::{
    certificate_chain_pem, certificate_origin, certificate_warnings, check_certificate, CertificateRefusal, CertificateStore, PANEL_PEM_MAX_BYTES,
};
use crate::api_tls::{panel_certificate_fingerprint, KeyPair};
use crate::gohttp::{not_found, Request, ResponseWriter};
use crate::host_backup::ensure_free_space;
use crate::host_config::ChangeRefusal;
use crate::host_settings::{object, refusal, Download, HostSettings, SettingsRefusal, UPLOAD_MAX_BYTES};
use crate::plugin_state_backup::paths;

const COPY_BUFFER_BYTES: usize = 256 << 10;
/// The state of a `veer.rollback` deploy.sh keeps beside the binary.
const ROLLBACK_BINARY_NAME: &str = "veer.rollback";

pub const SETTINGS_PREFIX: &str = "/api/settings/";

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct CertificateRequest ["app.certificateRequest"] {
        pub certificate: String => "certificate",
        pub private_key: String => "private_key",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct SelfSignedRequest ["app.selfSignedRequest"] {
        pub renew: bool => "renew",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct BackupExportRequest ["app.backupExportRequest"] {
        pub include_secrets: bool => "include_secrets",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default)]
    pub struct BackupRestoreRequest ["app.backupRestoreRequest"] {
        pub id: String => "id",
        pub panel_access: bool => "panel_access",
    }
}

/// An error of the settings as its status, with a `code` the panel
/// explains (and the setting of config.json it is about).
fn write_failure(w: &mut ResponseWriter, err: &anyhow::Error) {
    if let Some(refused) = err.downcast_ref::<ChangeRefusal>() {
        let entries = vec![
            ("error", GoValue::from(refused.to_string().as_str())),
            ("code", GoValue::from(refused.code)),
            ("field", GoValue::from(refused.field.as_str())),
            ("reason", GoValue::from(refused.message.as_str())),
        ];
        return write_json(w, refused.status, &object(entries));
    }
    let (status, code) = match (err.downcast_ref::<SettingsRefusal>(), err.downcast_ref::<CertificateRefusal>()) {
        (Some(refusal), _) => (refusal.status, refusal.code),
        (_, Some(refusal)) => (422, refusal.code),
        _ => (500, "failed"),
    };
    write_json(w, status, &object(vec![("error", GoValue::from(format!("{err:#}").as_str())), ("code", GoValue::from(code))]));
}

fn read_body<T: json::Unmarshal + Default>(w: &mut ResponseWriter, r: &mut Request, max: i64) -> Option<T> {
    let mut request = T::default();
    if let Err(err) = decode_json_request_body(w, r, &mut request, max) {
        write_error(w, 400, &format!("{err:#}"));
        return None;
    }
    Some(request)
}

/// Everything below `/api/settings/`, behind the panel's sign-in.
pub fn handle_settings(w: &mut ResponseWriter, r: &mut Request, d: &ApiDeps) {
    w.header().set("Cache-Control", "no-store");
    let Some(settings) = d.settings.clone() else {
        return write_error(w, 503, "the settings of this installation are unavailable");
    };
    let path = r.url.path.clone();
    let parts: Vec<&str> = path.strip_prefix(SETTINGS_PREFIX).unwrap_or_default().split('/').collect();
    if config::route(w, r, d, &settings, &parts) || read_only_keys::route(w, r, d, &parts) {
        return;
    }
    // The panel's certificate is the network API's.
    if !crate::edition::NET_API && parts.first() == Some(&"certificate") {
        return write_json(w, 501, &crate::api::string_map(&[("error", crate::edition::NO_NET_API)]));
    }
    match (parts.as_slice(), r.method.as_str()) {
        (["system"], "GET") => write_json(w, 200, &system_value(&settings)),
        (["certificate"], "GET") => write_json(w, 200, &certificate_value(&settings, d)),
        (["certificate", "download"], "GET") => download_certificate(w, &settings),
        (["certificate", "check"], "POST") => check_uploaded_certificate(w, r, &settings),
        (["certificate", "upload"], "POST") => install_certificate(w, r, &settings, d),
        (["certificate", "self-signed"], "POST") => use_self_signed(w, r, &settings, d),
        (["backup"], "GET") => reply(w, backup_status(&settings, d, r)),
        (["backup", "export"], "POST") => export(w, r, &settings),
        (["backup", "download", id], "GET" | "HEAD") => send_download(w, &settings, id),
        (["backup", "upload"], "POST") => upload(w, r, &settings, d),
        (["backup", "upload"], "DELETE") => reply(w, settings.discard_candidate().and_then(|()| backup_status(&settings, d, r))),
        (["backup", "restore"], "POST") => restore(w, r, &settings, d),
        (["backup", "restore"], "DELETE") => reply(w, settings.cancel_restore().and_then(|()| backup_status(&settings, d, r))),
        (["backup", "saved", name, "download"], "POST") => reply(w, settings.download_saved(name).map(|download| download_value(&download))),
        (["backup", "saved", name, "open"], "POST") => {
            r.body.allow_slow();
            reply(w, settings.open_saved(name).and_then(|()| backup_status(&settings, d, r)))
        }
        (["backup", "saved", name], "DELETE") => reply(w, settings.delete_saved(name).and_then(|()| backup_status(&settings, d, r))),
        (parts, _) if known(parts) => method_not_allowed(w),
        _ => not_found(w, r),
    }
}

/// Whether a path exists, for 405 instead of 404.
fn known(parts: &[&str]) -> bool {
    config::known(parts)
        || read_only_keys::known(parts)
        || matches!(
        parts,
        ["system"]
            | ["certificate"]
            | ["certificate", "download" | "check" | "upload" | "self-signed"]
            | ["backup"]
            | ["backup", "export" | "upload" | "restore"]
            | ["backup", "download", _]
            | ["backup", "saved", _]
            | ["backup", "saved", _, "download" | "open"]
    )
}

fn reply(w: &mut ResponseWriter, result: anyhow::Result<GoValue>) {
    match result {
        Ok(value) => write_json(w, 200, &value),
        Err(err) => write_failure(w, &err),
    }
}

// ---- version and maintenance ----

fn system_value(settings: &HostSettings) -> GoValue {
    let build = crate::cli_main::veer_build_info(&settings.stamp);
    let host = crate::host_summary::current_host_summary();
    let mut helper = GoValue::Nil;
    if let Ok(data) = json::marshal(&crate::kernel_module_status::optional_kernel_module_runtime_status()) {
        let _ = json::unmarshal(&data, &mut helper);
    }
    let rollback = std::fs::symlink_metadata(paths::join(&settings.paths.base_dir, ROLLBACK_BINARY_NAME)).ok().filter(|info| info.is_file());
    let rollback = match rollback {
        None => object(vec![("present", GoValue::Bool(false))]),
        Some(info) => {
            let saved = info.modified().ok().and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |time| time.as_secs() as i64);
            object(vec![
                ("present", GoValue::Bool(true)),
                ("bytes", GoValue::Int(info.len() as i64)),
                ("saved_at", GoValue::from(GoTime::unix(saved, 0).utc().format_rfc3339().as_str())),
            ])
        }
    };
    object(vec![
        ("version", GoValue::from(crate::cli_main::veer_version_label(&build).as_str())),
        ("release", GoValue::Bool(crate::cli_main::is_release_build(&build))),
        ("revision", GoValue::from(build.revision.as_str())),
        ("modified", GoValue::Bool(build.modified)),
        ("commit_time", GoValue::from(build.commit_time.as_str())),
        ("build_id", GoValue::from(build.build_id.as_str())),
        ("toolchain", GoValue::from(build.go_version.as_str())),
        ("platform", GoValue::from(build.platform.as_str())),
        ("edition", GoValue::from(build.edition.as_str())),
        ("hostname", GoValue::from(host.name.as_str())),
        ("kernel_release", GoValue::from(host.kernel_release.as_str())),
        ("kernel_helper", helper),
        ("rollback", rollback),
        ("install_dir", GoValue::from(settings.paths.base_dir.as_str())),
        ("service_manager", GoValue::from(crate::daemon_restart::service_manager().unwrap_or_default())),
        ("started_at", GoValue::from(settings.started_at.utc().format_rfc3339().as_str())),
    ])
}

// ---- the panel's certificate ----

fn strings(values: impl Iterator<Item = String>) -> GoValue {
    GoValue::Array(values.map(|value| GoValue::from(value.as_str())).collect())
}

fn pair_entries(pair: &KeyPair) -> Vec<(&'static str, GoValue)> {
    let leaf = &pair.leaf;
    let time = |unix: i64| GoValue::from(GoTime::unix(unix, 0).utc().format_rfc3339().as_str());
    vec![
        ("sha256", GoValue::from(panel_certificate_fingerprint(&pair.chain[0]).as_str())),
        ("common_name", GoValue::from(leaf.common_name.as_str())),
        ("organization", GoValue::from(leaf.organization.as_str())),
        ("issuer_common_name", GoValue::from(leaf.issuer_common_name.as_str())),
        ("issuer_organization", GoValue::from(leaf.issuer_organization.as_str())),
        ("self_signed", GoValue::Bool(leaf.is_self_signed())),
        ("dns_names", strings(leaf.dns_names.iter().cloned())),
        ("ip_addresses", strings(leaf.ip_addresses.iter().map(veer_sys::goip::ip_string))),
        ("not_before", time(leaf.not_before)),
        ("not_after", time(leaf.not_after)),
        ("key_type", GoValue::from(leaf.public_key_name().as_str())),
        ("chain_length", GoValue::Int(pair.chain.len() as i64)),
        ("warnings", strings(certificate_warnings(pair, GoTime::now().unix_sec()).iter().map(|code| code.to_string()))),
    ]
}

fn certificate_value(settings: &HostSettings, d: &ApiDeps) -> GoValue {
    let mut entries = vec![("enabled", GoValue::Bool(d.cfg.web_tls_enabled()))];
    let Some(panel) = &settings.panel else { return object(entries) };
    entries.push(("origin", GoValue::from(certificate_origin(panel, &settings.paths.base_dir).name())));
    entries.push(("path", GoValue::from(panel.served().cert_path())));
    match panel.current_certificate() {
        Some(pair) => entries.push(("certificate", object(pair_entries(&pair)))),
        None => entries.push(("certificate", GoValue::Nil)),
    }
    object(entries)
}

fn panel_or_refuse(settings: &HostSettings) -> anyhow::Result<&Arc<crate::api_tls::PanelTls>> {
    settings.panel.as_ref().ok_or_else(|| refusal(409, "tls_off", "the panel serves plain HTTP: turn on web_tls and restart Veer first"))
}

fn download_certificate(w: &mut ResponseWriter, settings: &HostSettings) {
    let Some(pair) = settings.panel.as_ref().and_then(|panel| panel.current_certificate()) else {
        return write_error(w, 404, "the panel serves no certificate");
    };
    let host = crate::host_summary::current_host_summary().name;
    let host: String = host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).take(40).collect();
    w.header().set("Content-Type", "application/x-pem-file");
    w.header().set("Content-Disposition", &format!("attachment; filename=\"veer-panel-{}.crt\"", if host.is_empty() { "host" } else { &host }));
    w.write_header(200);
    let _ = w.write(&certificate_chain_pem(&pair));
}

fn read_certificate(w: &mut ResponseWriter, r: &mut Request) -> Option<CertificateRequest> {
    // Two files, escaped as JSON.
    read_body(w, r, 4 * PANEL_PEM_MAX_BYTES as i64)
}

fn check_uploaded_certificate(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings) {
    let Some(request) = read_certificate(w, r) else { return };
    let checked = check_certificate(request.certificate.as_bytes(), request.private_key.as_bytes(), GoTime::now().unix_sec());
    let checked = checked.map_err(anyhow::Error::from).map(|pair| {
        let mut entries = pair_entries(&pair);
        let host = crate::api_listener::api_host_name(&r.host);
        entries.push(("covers_host", GoValue::Bool(!host.is_empty() && pair.leaf.verify_hostname(&host))));
        entries.push(("host", GoValue::from(host.as_str())));
        entries.push(("current", GoValue::Bool(settings.panel.as_ref().is_some_and(|panel| panel.fingerprint() == panel_certificate_fingerprint(&pair.chain[0])))));
        object(entries)
    });
    reply(w, checked);
}

fn install_certificate(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings, d: &ApiDeps) {
    let Some(request) = read_certificate(w, r) else { return };
    let installed = panel_or_refuse(settings).and_then(|panel| {
        let _changing = settings.config_file.lock();
        let store = CertificateStore { base_dir: &settings.paths.base_dir, config_path: &settings.paths.config_path };
        store.install(panel, request.certificate.as_bytes(), request.private_key.as_bytes())
    });
    reply(w, installed.map(|_| certificate_value(settings, d)));
}

fn use_self_signed(w: &mut ResponseWriter, r: &mut Request, settings: &HostSettings, d: &ApiDeps) {
    let Some(request) = read_body::<SelfSignedRequest>(w, r, 1 << 10) else { return };
    let used = panel_or_refuse(settings).and_then(|panel| {
        let _changing = settings.config_file.lock();
        let store = CertificateStore { base_dir: &settings.paths.base_dir, config_path: &settings.paths.config_path };
        store.use_self_signed(panel, &d.cfg, request.renew)
    });
    reply(w, used.map(|_| certificate_value(settings, d)));
}

// ---- backups ----

fn backup_status(settings: &HostSettings, d: &ApiDeps, r: &Request) -> anyhow::Result<GoValue> {
    settings.backup_status(&|next| config::panel_settings_usable(d, r, next))
}

fn download_value(download: &Download) -> GoValue {
    object(vec![
        ("id", GoValue::from(download.id.as_str())),
        ("name", GoValue::from(download.name.as_str())),
        ("bytes", GoValue::Int(download.bytes as i64)),
        ("sha256", GoValue::from(download.sha256.as_str())),
        ("includes_secrets", GoValue::Bool(download.includes_secrets)),
        ("url", GoValue::from(format!("{SETTINGS_PREFIX}backup/download/{}", download.id).as_str())),
    ])
}

fn export(w: &mut ResponseWriter, r: &mut Request, settings: &Arc<HostSettings>) {
    let Some(request) = read_body::<BackupExportRequest>(w, r, 1 << 10) else { return };
    r.body.allow_slow();
    reply(w, settings.export(request.include_secrets).map(|download| download_value(&download)));
}

fn send_download(w: &mut ResponseWriter, settings: &HostSettings, id: &str) {
    let found = settings.download(id).and_then(|download| Some((std::fs::File::open(&download.path).ok()?, download)));
    let Some((file, download)) = found else {
        return write_error(w, 404, "this download is no longer there: make the backup again");
    };
    let header = w.header();
    header.set("Content-Type", "application/gzip");
    header.set("Content-Disposition", &format!("attachment; filename=\"{}\"", download.name));
    w.send_file(file, download.bytes);
}

fn upload(w: &mut ResponseWriter, r: &mut Request, settings: &Arc<HostSettings>, d: &ApiDeps) {
    if r.content_length > UPLOAD_MAX_BYTES {
        return write_failure(w, &refusal(413, "too_large", "the file is larger than a backup may be"));
    }
    let name = r.query().get("name").to_string();
    let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
    let length = r.content_length;
    r.body.allow_slow();
    r.body.limit(UPLOAD_MAX_BYTES);
    let dir = settings.paths.backup_dir();
    let body = &mut r.body;
    let mut receive = |file: &mut std::fs::File| -> anyhow::Result<()> {
        let mut buf = vec![0u8; COPY_BUFFER_BYTES];
        let mut unchecked = 0u64;
        loop {
            let n = body.read(&mut buf).map_err(|err| refusal(400, "upload_failed", format!("read the upload: {err}")))?;
            if n == 0 {
                return Ok(file.sync_all()?);
            }
            file.write_all(&buf[..n]).map_err(|err| anyhow!("store the upload: {err}"))?;
            unchecked += n as u64;
            // A chunked upload does not say how long it is.
            if length < 0 && unchecked >= 64 << 20 {
                unchecked = 0;
                ensure_free_space(&dir, 0)?;
            }
        }
    };
    let uploaded = settings.upload(&name, length, &mut receive);
    reply(w, uploaded.and_then(|()| backup_status(settings, d, r)));
}

fn restore(w: &mut ResponseWriter, r: &mut Request, settings: &Arc<HostSettings>, d: &ApiDeps) {
    let Some(request) = read_body::<BackupRestoreRequest>(w, r, 1 << 10) else { return };
    r.body.allow_slow();
    let usable = |next: &crate::model::Config| config::panel_settings_usable(d, r, next);
    let started = settings.restore(&request.id, request.panel_access, &usable).map(|started| {
        object(vec![
            ("id", GoValue::from(started.id.as_str())),
            ("safety_backup", GoValue::from(started.safety_backup.as_str())),
            ("restarting", GoValue::Bool(started.restarting)),
        ])
    });
    reply(w, started);
}

mod config;
mod read_only_keys;

#[cfg(test)]
mod tests;
