//! Read-only mode of the network management API (not in Go).
//!
//! When it is on, the panel and the API over TCP keep every read but
//! refuse every write with 423 `{"code": "read_only"}`; the local API
//! socket (`veer` commands run as root on the host) is not affected, and
//! neither is anything the daemon or its plugins do by themselves.
//!
//! The state lives in `read-only.json` next to the daemon's other state
//! (the install directory). Only `veer readonly` writes it, as root; the
//! daemon reads it at most once a second, so a change applies without a
//! restart and survives restarts. A file that exists but cannot be
//! trusted (unreadable, invalid, not owned by the daemon's user or
//! writable by others) keeps the API read-only.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use crate::gosync::Mutex;
use veer_gocompat::json;

use crate::gohttp::{BoxHandler, Request, ResponseWriter};

/// The file in the install directory.
pub const READ_ONLY_FILE_NAME: &str = "read-only.json";

/// On every API response while the feature is wired: "1" when writes are
/// refused, "0" otherwise. The panel follows it.
pub const READ_ONLY_HEADER: &str = "X-Veer-Read-Only";

/// The `code` of a refused write.
pub const READ_ONLY_ERROR_CODE: &str = "read_only";

/// The message of a refused write.
pub const READ_ONLY_ERROR: &str = "Veer is in read-only mode: the panel and the API cannot change anything; run `veer readonly off` on the host to allow changes";

/// How long a read of the file is reused.
const READ_ONLY_RECHECK: Duration = Duration::from_secs(1);

veer_gocompat::go_json_struct! {
    /// The contents of `read-only.json`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ReadOnlyRecord ["app.ReadOnlyRecord"] {
        /// Read-only mode is on.
        pub enabled: bool => "enabled",
        /// While on: writes are allowed until this Unix time (seconds),
        /// set by `veer readonly off --for`. 0: not paused.
        pub paused_until: i64 => "paused_until" [omitempty] as "int",
        /// When `veer readonly` last changed the file (Unix seconds).
        pub changed_at: i64 => "changed_at" [omitempty] as "int",
        /// Who changed it: user, process and terminal.
        pub changed_by: String => "changed_by" [omitempty],
    }
}

/// What the API does now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadOnlyStatus {
    /// Writes over TCP are refused.
    pub active: bool,
    /// The file as read; None without a file.
    pub record: Option<ReadOnlyRecord>,
    /// Why the file could not be used (the API is then read-only).
    pub error: String,
}

impl ReadOnlyStatus {
    fn from_read(read: &std::result::Result<Option<ReadOnlyRecord>, String>, now: i64) -> ReadOnlyStatus {
        match read {
            Ok(None) => ReadOnlyStatus::default(),
            Ok(Some(record)) => ReadOnlyStatus { active: record_active(record, now), record: Some(record.clone()), error: String::new() },
            Err(err) => ReadOnlyStatus { active: true, record: None, error: err.clone() },
        }
    }

    /// One line for logs and `veer readonly status`.
    pub fn describe(&self) -> String {
        if !self.error.is_empty() {
            return format!("on: {} cannot be used ({}), so the API stays read-only", READ_ONLY_FILE_NAME, self.error);
        }
        match &self.record {
            None => "off".to_string(),
            Some(record) if !record.enabled => "off".to_string(),
            Some(record) if !self.active => format!("paused until {}", unix_time_text(record.paused_until)),
            Some(_) => "on".to_string(),
        }
    }
}

/// Whether `record` refuses writes at `now` (Unix seconds).
pub fn record_active(record: &ReadOnlyRecord, now: i64) -> bool {
    record.enabled && now >= record.paused_until
}

/// The time as `2006-01-02 15:04:05 MST` in local time.
pub fn unix_time_text(unix: i64) -> String {
    // gocompat's format writes "MST" literally: the zone comes from zone().
    let t = veer_gocompat::time::GoTime::unix(unix, 0);
    let (name, _) = t.zone();
    let zone = if name.is_empty() { t.format("-07:00") } else { name };
    format!("{} {zone}", t.format("2006-01-02 15:04:05"))
}

fn now_unix() -> i64 {
    veer_gocompat::time::GoTime::now().unix_sec()
}

/// Reads `path`: None when there is no file, Err when it exists but cannot
/// be trusted.
pub fn read_read_only_file(path: &str) -> std::result::Result<Option<ReadOnlyRecord>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(veer_gocompat::os::path_error("stat", path, &err)),
    };
    if !meta.file_type().is_file() {
        return Err("not a regular file".to_string());
    }
    check_read_only_file_owner(&meta)?;
    let data = std::fs::read(path).map_err(|err| veer_gocompat::os::path_error("open", path, &err))?;
    let mut record = ReadOnlyRecord::default();
    let mut decoder = json::Decoder::new(data.as_slice());
    decoder.disallow_unknown_fields();
    decoder.decode(&mut record).map_err(|err| format!("invalid JSON: {err:#}"))?;
    Ok(Some(record))
}

#[cfg(target_os = "linux")]
pub(crate) fn check_read_only_file_owner(meta: &std::fs::Metadata) -> std::result::Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    if meta.uid() != euid {
        return Err(format!("owned by uid {}, not {}", meta.uid(), euid));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(format!("mode {:04o} lets other users write it", meta.mode() & 0o7777));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn check_read_only_file_owner(_meta: &std::fs::Metadata) -> std::result::Result<(), String> {
    Ok(())
}

/// Replaces `path` with `record` (mode 0600, written to a temporary file
/// first and renamed over it).
pub fn write_read_only_file(path: &str, record: &ReadOnlyRecord) -> Result<()> {
    let mut data = json::marshal_indent(record, "", "  ")?;
    data.push(b'\n');
    let tmp = format!("{path}.tmp-{}", std::process::id());
    let result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if let Err(err) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow!(veer_gocompat::os::path_error("write", path, &err)));
    }
    Ok(())
}

/// Who runs this process, for `changed_by`: `root (uid 0) pid 123 on
/// /dev/pts/0`.
pub fn read_only_changed_by() -> String {
    let pid = std::process::id();
    #[cfg(target_os = "linux")]
    {
        let uid = rustix::process::getuid().as_raw();
        let user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty()).map(|u| format!("{u} via sudo"));
        let name = user.or_else(|| std::env::var("USER").ok().filter(|u| !u.is_empty())).unwrap_or_else(|| "?".to_string());
        let tty = std::fs::read_link("/proc/self/fd/0").ok().map(|p| p.to_string_lossy().into_owned()).filter(|p| p.starts_with("/dev/"));
        match tty {
            Some(tty) => format!("{name} (uid {uid}) pid {pid} on {tty}"),
            None => format!("{name} (uid {uid}) pid {pid}"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        format!("pid {pid}")
    }
}

struct Cached {
    checked_at: Option<Instant>,
    read: std::result::Result<Option<ReadOnlyRecord>, String>,
    /// What was last logged, to log changes once.
    logged: Option<String>,
}

/// The daemon's view of `read-only.json`.
pub struct ReadOnlyMode {
    path: String,
    cache: Mutex<Cached>,
}

impl ReadOnlyMode {
    pub fn new(path: impl Into<String>) -> Arc<ReadOnlyMode> {
        Arc::new(ReadOnlyMode { path: path.into(), cache: Mutex::new(Cached { checked_at: None, read: Ok(None), logged: None }) })
    }

    /// The file in `base_dir`.
    pub fn in_dir(base_dir: &str) -> Arc<ReadOnlyMode> {
        ReadOnlyMode::new(veer_gocompat::filepath::join(&[base_dir, READ_ONLY_FILE_NAME]))
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// The current status, from a read at most a second old; logs a change.
    pub fn status(&self) -> ReadOnlyStatus {
        let mut cache = self.cache.lock();
        let fresh = cache.checked_at.is_some_and(|at| at.elapsed() < READ_ONLY_RECHECK);
        if !fresh {
            cache.read = read_read_only_file(&self.path);
            cache.checked_at = Some(Instant::now());
        }
        let status = ReadOnlyStatus::from_read(&cache.read, now_unix());
        let text = status.describe();
        if cache.logged.as_deref() != Some(text.as_str()) {
            // The first look logs only when the mode is on.
            if cache.logged.is_some() || status.active || !status.error.is_empty() {
                let by = status.record.as_ref().map(|r| r.changed_by.as_str()).filter(|by| !by.is_empty());
                match by {
                    Some(by) => veer_gocompat::log::printf!("api read-only mode: {text} (changed by {by})"),
                    None => veer_gocompat::log::printf!("api read-only mode: {text}"),
                }
            }
            cache.logged = Some(text);
        }
        status
    }

    pub fn active(&self) -> bool {
        self.status().active
    }

    /// Forgets the cached read (tests).
    pub fn invalidate(&self) {
        self.cache.lock().checked_at = None;
    }
}

/// Where a request came from, for handlers and plugins: attached to every
/// request by the TCP chain ([`read_only_gate_middleware`]) and the local
/// socket chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiCallSource {
    /// "api" (TCP: panel or API client) or "cli" (the local socket).
    pub source: String,
    /// Writes are refused for this request (read-only mode on a TCP
    /// request).
    pub read_only: bool,
    /// Read-only mode is wired for this server (the header is sent).
    pub wired: bool,
}

/// The source attached to `r`, if any.
pub fn api_call_source(r: &Request) -> Option<Arc<ApiCallSource>> {
    r.ctx_value::<ApiCallSource>()
}

/// Whether `r` must not write (read-only mode on a TCP request).
pub fn api_request_read_only(r: &Request) -> bool {
    api_call_source(r).is_some_and(|source| source.read_only)
}

/// How a request relates to read-only mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiRequestClass {
    /// Changes nothing.
    Read,
    /// Refused in read-only mode.
    Write,
    /// A plugin action: the plugin route decides from the action's
    /// manifest (a runtime query reads; a `read_only: "plugin"` action is
    /// passed to the plugin with the flag; anything else is refused).
    PluginAction,
}

/// POST routes that change nothing.
const READ_ONLY_POSTS: &[&str] = &[
    crate::web_auth_api::WEB_AUTH_LOGIN_PATH,
    crate::web_auth_api::WEB_AUTH_LOGOUT_PATH,
    "/api/rules/validate",
    // Makes a file for the one who asks, and changes nothing else.
    "/api/settings/backup/export",
    // Counts what the kernel drops for some seconds (DELETE ends it).
    "/api/diagnostics/drops",
];

/// GET routes that change something. Every GET route has been checked;
/// list one here if a GET ever writes (api_read_only tests list every
/// route).
const READ_ONLY_GET_WRITES: &[&str] = &[];

/// The class of `method` on `path`.
pub fn api_request_class(method: &str, path: &str) -> ApiRequestClass {
    if path != "/api" && !path.starts_with("/api/") {
        // Static files, health, metrics and profiles: no writes.
        return ApiRequestClass::Read;
    }
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return if READ_ONLY_GET_WRITES.contains(&path) { ApiRequestClass::Write } else { ApiRequestClass::Read };
    }
    if READ_ONLY_POSTS.contains(&path) {
        return ApiRequestClass::Read;
    }
    if is_plugin_action_path(path) {
        return ApiRequestClass::PluginAction;
    }
    ApiRequestClass::Write
}

/// `/api/plugins/<id>/actions/<action>`.
fn is_plugin_action_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/plugins/") else { return false };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 3 && !parts[0].is_empty() && parts[1] == "actions" && !parts[2].is_empty()
}

/// Answers a refused write.
pub fn write_read_only_refusal(w: &mut ResponseWriter) {
    w.header().set("Cache-Control", "no-store");
    crate::api::write_json(w, 423, &crate::api::string_map(&[("error", READ_ONLY_ERROR), ("code", READ_ONLY_ERROR_CODE)]));
}

/// The TCP chain's read-only step, after the web login (which attaches
/// the identity) and before the routes: sends [`READ_ONLY_HEADER`] on API
/// responses, attaches [`ApiCallSource`] and refuses writes of signed-in
/// clients while read-only mode is on. A client that is not signed in
/// goes on to its 401.
pub fn read_only_gate_middleware(mode: Arc<ReadOnlyMode>, next: BoxHandler) -> BoxHandler {
    Arc::new(move |w: &mut ResponseWriter, r: &mut Request| {
        let api_path = crate::api::api_credential_protected_path(&r.url.path);
        let active = api_path && mode.active();
        let signed_in = crate::web_auth::request_web_identity(r).is_some();
        // Only a signed-in client learns the mode.
        if api_path && signed_in {
            w.header().set(READ_ONLY_HEADER, if active { "1" } else { "0" });
        }
        r.ctx = r.ctx.with_value(Arc::new(ApiCallSource { source: "api".into(), read_only: active, wired: true }));
        if active && signed_in && api_request_class(&r.method, &r.url.path) == ApiRequestClass::Write {
            write_read_only_refusal(w);
            return;
        }
        next.serve_http(w, r);
    })
}

#[cfg(test)]
pub(crate) mod tests;
