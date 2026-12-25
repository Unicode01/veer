//! Port of internal/app/web_auth.go: panel sessions.
//!
//! A login (with a system account or the API key) yields a cookie holding a
//! signed ticket (session id, realm, user, issue time, last activity and a
//! fingerprint of the credential it was issued for). The signing key is
//! auth/session.key under the install directory, so Go and Rust accept
//! each other's tickets on the same key across restarts, hot restarts and
//! rollbacks. Every request is checked again: a logout revokes the session
//! id (kept in `web_session_revocations` for as long as any session can
//! last), a changed password or API key changes the fingerprint, and
//! a system account that is locked, expired or no longer an administrator
//! stops working at once.
//!
//! Requests that change something with a session cookie must carry the
//! session's CSRF token in X-Veer-CSRF and, when the browser sends one, an
//! Origin naming this host. A browser sends the cookie to every port of the
//! panel's host, so only the sign-in hands that token out: whoever serves
//! something else there and keeps the cookie can read with it, not write.
//! Bearer requests need neither. A Bearer token is
//! the API key or a read-only key (crate::read_only_keys), which never
//! becomes a session.
//!
//! The middleware runs on the handler thread (blocking pool): it may read
//! the account files, the revocation table and the panel relay.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Condvar};
use std::time::Duration;

use anyhow::{anyhow, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use veer_gocompat::json;
use veer_gocompat::time::{GoDuration, GoTime};
use veer_store::Db;
use veer_sys::goip::{self, IpNet};

use crate::api::{api_auth_client_key, write_api_auth_rate_limit, write_json, ApiAuthFailureLimiter};
use crate::api_listener::{api_addr_ip, api_plain_request_relayed};
use crate::config::go_trim_space;
use crate::config_web_auth::{parse_trusted_proxy, MAX_WEB_SESSION_MAX_HOURS, WEB_AUTH_REALM_SYSTEM, WEB_AUTH_REALM_TOKEN};
use crate::gohttp::cookie::{set_cookie, Cookie, SameSite};
use crate::gohttp::{self, BoxHandler, Request, ResponseWriter};
use crate::gosync::Mutex;
use crate::host_config::LiveConfig;
use crate::management_token::management_token_matches;
use crate::model::{Config, WebSessionTicket};
use crate::read_only_keys::{is_read_only_key, read_only_key_allows, ReadOnlyKeys, READ_ONLY_KEY_ERROR, READ_ONLY_KEY_ERROR_CODE, READ_ONLY_KEY_INVALID};
use crate::system_accounts::{default_system_account_files, new_system_account_store, SystemAccountFiles, SystemAccountStore, SystemLoginPolicy};
use crate::web_auth_api::WEB_AUTH_LOGIN_PATH;

pub const WEB_SESSION_COOKIE_NAME: &str = "veer_session";
pub const WEB_CSRF_HEADER: &str = "X-Veer-CSRF";
pub const WEB_BACKGROUND_HEADER: &str = "X-Veer-Background";
pub const WEB_AUTH_REASON_HEADER: &str = "X-Veer-Auth-Reason";
pub const WEB_SESSION_KEY_DIR: &str = "auth";
pub const WEB_SESSION_KEY_FILE: &str = "session.key";
pub const WEB_SESSION_KEY_BYTES: usize = 32;
pub const WEB_SESSION_REFRESH_INTERVAL: GoDuration = GoDuration::MINUTE;
pub const WEB_SESSION_CLOCK_SKEW: GoDuration = GoDuration(5 * 60_000_000_000);
pub const WEB_SESSION_COOKIE_MAX_BYTES: usize = 4096;
pub const WEB_SESSION_REVOCATIONS_TTL: GoDuration = GoDuration(15_000_000_000);
pub const WEB_SYSTEM_LOGIN_SLOTS: usize = 2;
pub const WEB_SYSTEM_LOGIN_SLOT_WAIT: Duration = Duration::from_secs(10);
pub const WEB_LOG_USER_MAX_RUNES: usize = 64;

// Reasons a session cookie is refused (X-Veer-Auth-Reason).
pub const WEB_SESSION_INVALID: &str = "session_invalid";
pub const WEB_SESSION_EXPIRED: &str = "session_expired";
pub const WEB_SESSION_IDLE: &str = "session_idle";
pub const WEB_SESSION_REVOKED: &str = "session_revoked";
pub const WEB_SESSION_CREDENTIALS_CHANGED: &str = "session_credentials_changed";
pub const WEB_SESSION_REALM_DISABLED: &str = "session_realm_disabled";
pub const WEB_SESSION_ACCOUNT_REFUSED: &str = "session_account_refused";
pub const WEB_SESSION_INSECURE: &str = "session_insecure_channel";

/// What an identity may do. The default is the lesser one, so an identity
/// made without saying which gets no more than that.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WebAccess {
    /// The reads of crate::read_only_keys.
    #[default]
    ReadOnlyKey,
    /// Everything: a session, the API key or root on the local socket.
    Full,
}

/// Go `webIdentity`: who a request acts as.
#[derive(Debug, Clone, Default)]
pub struct WebIdentity {
    pub realm: String,
    pub user: String,
    /// "session" or "bearer".
    pub via: String,
    pub ticket: Option<WebSessionTicket>,
    pub access: WebAccess,
}

impl WebIdentity {
    /// Go `Name`: root@system, alice@system, token; not in Go: root@local on
    /// the local socket, and a read-only key by its name.
    pub fn name(&self) -> String {
        if self.access != WebAccess::Full {
            return format!("read-only key {}", self.user);
        }
        if self.realm == WEB_AUTH_REALM_SYSTEM {
            return format!("{}@system", self.user);
        }
        if self.realm == crate::api_local::LOCAL_API_REALM {
            return format!("{}@local", self.user);
        }
        WEB_AUTH_REALM_TOKEN.to_string()
    }
}

pub type NowFn = Arc<dyn Fn() -> GoTime + Send + Sync>;
pub type LogFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Go `webAuthOptions`.
#[derive(Default, Clone)]
pub struct WebAuthOptions {
    pub key: Vec<u8>,
    pub accounts: SystemAccountFiles,
    pub now: Option<NowFn>,
    /// Receives the formatted auth log lines (Go `logf`).
    pub logf: Option<LogFn>,
    /// The read-only API keys; None accepts none.
    pub read_only_keys: Option<Arc<ReadOnlyKeys>>,
}

/// Go `hashSlots`: at most two system password checks at once.
pub(crate) struct HashSlots {
    used: std::sync::Mutex<usize>,
    cv: Condvar,
}

impl HashSlots {
    pub(crate) fn acquire(&self, wait: Duration, ctx: &gohttp::RequestContext) -> Result<(), bool> {
        let deadline = std::time::Instant::now() + wait;
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if *used < WEB_SYSTEM_LOGIN_SLOTS {
                *used += 1;
                return Ok(());
            }
            if ctx.is_done() {
                return Err(false);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return Err(true);
            }
            let step = (deadline - now).min(Duration::from_millis(50));
            used = self.cv.wait_timeout(used, step).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    pub(crate) fn release(&self) {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        *used = used.saturating_sub(1);
        self.cv.notify_one();
    }
}

/// Go `webAuth`.
pub struct WebAuth {
    pub cfg: Arc<Config>,
    /// The settings of `cfg` the Settings page changes while the daemon
    /// runs (session lifetimes among them).
    pub live: Arc<LiveConfig>,
    key: Vec<u8>,
    pub accounts: SystemAccountStore,
    pub revoked: WebSessionRevocations,
    pub limiter: ApiAuthFailureLimiter,
    pub read_only_keys: Option<Arc<ReadOnlyKeys>>,
    /// Unknown read-only keys, counted apart: a monitor left with a revoked
    /// key must not lock the administrator at the same address out.
    read_only_limiter: ApiAuthFailureLimiter,
    proxies: Vec<IpNet>,
    panel_relay: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    now: NowFn,
    logf: LogFn,
    hash_slots: HashSlots,
}

/// Go `webSessionRevocations`: logged-out sessions, re-read from the
/// database at most every 15 s so the other process of a hot restart sees
/// a logout too.
pub struct WebSessionRevocations {
    pub db: Option<Db>,
    now: NowFn,
    state: Mutex<(HashMap<String, i64>, GoTime)>,
}

/// Go `base64.RawURLEncoding.EncodeToString`.
pub fn raw_url_encode(src: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(src.len() * 4 / 3 + 3);
    for chunk in src.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let v = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        let n = chunk.len() + 1;
        for i in 0..n {
            out.push(ALPHABET[(v >> (18 - 6 * i)) as usize & 0x3f] as char);
        }
    }
    out
}

/// Go `base64.RawURLEncoding.DecodeString` (non-strict: CR and LF are
/// skipped, trailing bits ignored).
pub fn raw_url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(s.len());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'\r' | b'\n' => continue,
            _ => return None,
        };
        vals.push(v as u32);
    }
    if vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut v = 0u32;
        for (i, x) in chunk.iter().enumerate() {
            v |= x << (18 - 6 * i);
        }
        out.push((v >> 16) as u8);
        if chunk.len() > 2 {
            out.push((v >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(v as u8);
        }
    }
    Some(out)
}

/// Go `hmac.Equal` / `subtle.ConstantTimeCompare(...) == 1`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("web auth: random bytes");
    b
}

/// Go `newWebAuth`.
pub fn new_web_auth(
    cfg: Arc<Config>,
    db: Option<Db>,
    panel_relay: Option<Arc<dyn Fn() -> String + Send + Sync>>,
    opts: WebAuthOptions,
) -> WebAuth {
    let key = if opts.key.is_empty() { random_bytes(WEB_SESSION_KEY_BYTES) } else { opts.key };
    let files = if opts.accounts.is_empty() { default_system_account_files() } else { opts.accounts };
    let now: NowFn = opts.now.unwrap_or_else(|| Arc::new(GoTime::now));
    let logf: LogFn = opts.logf.unwrap_or_else(|| Arc::new(|line: &str| veer_gocompat::log::printf!("{line}")));
    let accounts = new_system_account_store(files);
    accounts.set_now(Arc::clone(&now));
    let limiter = ApiAuthFailureLimiter::new();
    limiter.set_now(Arc::clone(&now));
    let read_only_limiter = ApiAuthFailureLimiter::new();
    read_only_limiter.set_now(Arc::clone(&now));
    let proxies = cfg.web_trusted_proxies.iter().filter_map(|v| parse_trusted_proxy(go_trim_space(v)).ok()).collect();
    WebAuth {
        live: Arc::new(LiveConfig::new(&cfg)),
        revoked: WebSessionRevocations { db, now: Arc::clone(&now), state: Mutex::new((HashMap::new(), GoTime::default())) },
        cfg,
        key,
        accounts,
        limiter,
        read_only_keys: opts.read_only_keys,
        read_only_limiter,
        proxies,
        panel_relay,
        now,
        logf,
        hash_slots: HashSlots { used: std::sync::Mutex::new(0), cv: Condvar::new() },
    }
}

#[cfg(unix)]
fn chmod(path: &str, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn chmod(_path: &str, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn mode_perm(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_perm(_meta: &std::fs::Metadata) -> u32 {
    0o600
}

/// Go `loadOrCreateWebSessionKey`: the signing key under `base_dir`,
/// created on first use (0600 in a 0700 directory). A temporary file is
/// linked into place, so concurrent creators settle on one key.
pub fn load_or_create_web_session_key(base_dir: &str) -> Result<Vec<u8>> {
    use std::io::Write;
    let dir = veer_gocompat::filepath::join(&[base_dir, WEB_SESSION_KEY_DIR]);
    let path = veer_gocompat::filepath::join(&[&dir, WEB_SESSION_KEY_FILE]);
    match read_web_session_key(&path) {
        Ok(key) => return Ok(key),
        Err((true, _)) => {}
        Err((false, err)) => return Err(err),
    }
    veer_gocompat::os::mkdir_all(&dir, 0o700).map_err(|e| anyhow!("{e}"))?;
    let info = std::fs::symlink_metadata(&dir).map_err(|e| anyhow!(veer_gocompat::os::path_error("lstat", &dir, &e)))?;
    if !info.is_dir() {
        return Err(anyhow!("{dir} is not a directory"));
    }
    let _ = chmod(&dir, 0o700);
    let key = random_bytes(WEB_SESSION_KEY_BYTES);
    let (mut temp, temp_path) = veer_gocompat::os::create_temp(&dir, ".session.key-*").map_err(|e| anyhow!("{e}"))?;
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = Remove(temp_path.clone());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| anyhow!(veer_gocompat::os::path_error("chmod", &temp_path, &e)))?;
    }
    temp.write_all(&key).map_err(|e| anyhow!(veer_gocompat::os::path_error("write", &temp_path, &e)))?;
    temp.sync_all().map_err(|e| anyhow!(veer_gocompat::os::path_error("sync", &temp_path, &e)))?;
    drop(temp);
    if let Err(e) = std::fs::hard_link(&temp_path, &path) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(anyhow!("link {temp_path} {path}: {}", veer_gocompat::os::io_text(&e)));
        }
    }
    read_web_session_key(&path).map_err(|(_, e)| e)
}

/// Go `readWebSessionKey`; the flag tells a missing file.
fn read_web_session_key(path: &str) -> std::result::Result<Vec<u8>, (bool, anyhow::Error)> {
    let info = std::fs::symlink_metadata(path)
        .map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, anyhow!(veer_gocompat::os::path_error("lstat", path, &e))))?;
    if !info.file_type().is_file() {
        return Err((false, anyhow!("session key {path} is not a regular file")));
    }
    if mode_perm(&info) & 0o077 != 0 {
        if let Err(e) = chmod(path, 0o600) {
            return Err((false, anyhow!("secure session key permissions: {}", veer_gocompat::os::path_error("chmod", path, &e))));
        }
    }
    let key = std::fs::read(path).map_err(|e| (false, anyhow!(veer_gocompat::os::path_error("open", path, &e))))?;
    if key.len() != WEB_SESSION_KEY_BYTES {
        return Err((
            false,
            anyhow!(
                "session key {path} has {} bytes, want {WEB_SESSION_KEY_BYTES}; delete it to create a new one (this ends every panel session)",
                key.len()
            ),
        ));
    }
    Ok(key)
}

/// Go `webRequestTransport`: what the panel knows about the client's
/// connection.
#[derive(Debug, Clone, Default)]
pub struct WebRequestTransport {
    /// The address that connected to the panel.
    pub peer: Option<IpAddr>,
    /// The client, as a trusted proxy reports it.
    pub client: Option<IpAddr>,
    /// Relayed by a trusted proxy.
    pub via_proxy: bool,
    /// The client's own connection uses TLS.
    pub https: bool,
    /// A peer that is not a trusted proxy sent forwarding headers.
    pub relayed: bool,
}

/// Go `webAuthRequestState`: what the middleware attaches for handlers.
#[derive(Debug, Clone, Default)]
pub struct WebAuthRequestState {
    pub identity: Option<WebIdentity>,
    /// Why a session cookie was refused.
    pub refused: String,
}

/// Go `webAuthStateFromRequest`.
pub fn web_auth_state_from_request(r: &Request) -> Option<Arc<WebAuthRequestState>> {
    r.ctx_value::<WebAuthRequestState>()
}

/// Go `requestWebIdentity`.
pub fn request_web_identity(r: &Request) -> Option<WebIdentity> {
    web_auth_state_from_request(r).and_then(|s| s.identity.clone())
}

/// Go `webAuthCheckedPath`.
pub fn web_auth_checked_path(path: &str) -> bool {
    crate::api::api_credential_protected_path(path) || path == "/debug/pprof" || path.starts_with("/debug/pprof/")
}

/// Go `unsafeHTTPMethod`.
pub fn unsafe_http_method(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// Go `strings.Fields`.
pub fn go_fields(s: &str) -> Vec<&str> {
    s.split(|c: char| c.is_whitespace()).filter(|f| !f.is_empty()).collect()
}

/// Go `bearerTokenFromRequest`: the token and whether an Authorization
/// header was present.
pub fn bearer_token_from_request(r: &Request) -> (String, bool) {
    let header = go_trim_space(r.header.get("Authorization"));
    if header.is_empty() {
        return (String::new(), false);
    }
    let fields = go_fields(header);
    if fields.len() == 2 && veer_gocompat::strings::equal_fold(fields[0], "Bearer") {
        return (fields[1].to_string(), true);
    }
    (String::new(), true)
}

/// Go `sanitizeLogUser`: safe in a log line fail2ban parses.
pub fn sanitize_log_user(name: &str) -> String {
    if name.is_empty() {
        return "-".into();
    }
    let mut out = String::new();
    for (count, r) in name.chars().enumerate() {
        if count == WEB_LOG_USER_MAX_RUNES {
            out.push_str("...");
            break;
        }
        if r.is_ascii_alphanumeric() || "._-@$".contains(r) {
            out.push(r);
        } else {
            out.push('?');
        }
    }
    out
}

/// Go `shortSessionID`.
pub fn short_session_id(id: &str) -> &str {
    if id.len() > 8 {
        &id[..8]
    } else {
        id
    }
}

/// Go `normalizeOriginHost`.
pub fn normalize_origin_host(hostport: &str, scheme: &str) -> String {
    let hostport = veer_gocompat::strings::to_lower(go_trim_space(hostport));
    match gohttp::split_host_port(&hostport) {
        Err(_) => {
            let s = hostport.strip_prefix('[').unwrap_or(&hostport);
            s.strip_suffix(']').unwrap_or(s).to_string()
        }
        Ok((host, port)) => {
            if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
                host
            } else {
                gohttp::join_host_port(&host, &port)
            }
        }
    }
}

impl WebAuth {
    pub(crate) fn hash_slots_ref(&self) -> &HashSlots {
        &self.hash_slots
    }

    /// Go `mac`: HMAC-SHA256 over each part followed by a NUL byte.
    pub fn mac(&self, parts: &[&str]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("hmac key");
        for part in parts {
            mac.update(part.as_bytes());
            mac.update(&[0]);
        }
        mac.finalize().into_bytes().to_vec()
    }

    pub fn now(&self) -> GoTime {
        (self.now)()
    }

    pub fn logf(&self, line: &str) {
        (self.logf)(line)
    }

    /// Go `encodeTicket`.
    pub fn encode_ticket(&self, ticket: &WebSessionTicket) -> String {
        let payload = json::marshal(ticket).unwrap_or_default();
        let body = raw_url_encode(&payload);
        let sig = raw_url_encode(&self.mac(&["veer-session", &body]));
        format!("{body}.{sig}")
    }

    /// Go `decodeTicket`.
    pub fn decode_ticket(&self, value: &str) -> Option<WebSessionTicket> {
        if value.is_empty() || value.len() > WEB_SESSION_COOKIE_MAX_BYTES {
            return None;
        }
        let (body, sig) = value.split_once('.')?;
        let want = self.mac(&["veer-session", body]);
        let got = raw_url_decode(sig)?;
        if !constant_time_eq(&got, &want) {
            return None;
        }
        let payload = raw_url_decode(body)?;
        let mut ticket = WebSessionTicket::default();
        if json::unmarshal(&payload, &mut ticket).is_err() || ticket.version != 1 || ticket.id.is_empty() {
            return None;
        }
        Some(ticket)
    }

    /// Go `csrfToken`.
    pub fn csrf_token(&self, ticket: &WebSessionTicket) -> String {
        raw_url_encode(&self.mac(&["csrf", &ticket.id])[..18])
    }

    /// Whether `r` carries the CSRF token of the session.
    pub fn csrf_token_matches(&self, r: &Request, ticket: &WebSessionTicket) -> bool {
        let provided = go_trim_space(r.header.get(WEB_CSRF_HEADER));
        !provided.is_empty() && constant_time_eq(provided.as_bytes(), self.csrf_token(ticket).as_bytes())
    }

    /// Go `tokenFingerprint`, of the API key. With api_key_sha256 the MAC
    /// covers the hash (under its own label); a plaintext api_key keeps Go's
    /// value of the same web_token (the labels stay, so sessions outlive
    /// the rename),
    /// so its sessions survive an upgrade.
    pub fn token_fingerprint(&self) -> String {
        let hashed = go_trim_space(&self.cfg.api_key_sha256).to_ascii_lowercase();
        if !hashed.is_empty() {
            return raw_url_encode(&self.mac(&["token-sha256", &hashed])[..16]);
        }
        raw_url_encode(&self.mac(&["token", go_trim_space(&self.cfg.api_key)])[..16])
    }

    /// Go `systemFingerprint`.
    pub fn system_fingerprint(&self, user: &str, hash: &str) -> String {
        raw_url_encode(&self.mac(&["system", user, hash])[..16])
    }

    /// Go `loginPolicy`.
    pub fn login_policy(&self) -> SystemLoginPolicy {
        SystemLoginPolicy { admin_groups: self.cfg.web_admin_groups().to_vec(), root_login: self.cfg.web_root_login_allowed() }
    }

    /// Go `bearerMatches`.
    pub fn bearer_matches(&self, token: &str) -> bool {
        management_token_matches(self.cfg.api_key_digest().as_ref(), token)
    }

    /// Go `newSession`: issues a session and sets its cookie.
    pub fn new_session(&self, w: &mut ResponseWriter, r: &Request, realm: &str, user: &str, fingerprint: &str) -> WebSessionTicket {
        let now = self.now().unix_sec();
        let ticket = WebSessionTicket {
            version: 1,
            id: raw_url_encode(&random_bytes(16)),
            realm: realm.to_string(),
            user: user.to_string(),
            issued_at: now,
            seen_at: now,
            fingerprint: fingerprint.to_string(),
        };
        self.set_session_cookie(w, r, &ticket);
        ticket
    }

    /// Go `setSessionCookie`.
    pub fn set_session_cookie(&self, w: &mut ResponseWriter, r: &Request, ticket: &WebSessionTicket) {
        let cookie = Cookie {
            name: WEB_SESSION_COOKIE_NAME.into(),
            value: self.encode_ticket(ticket),
            path: "/".into(),
            http_only: true,
            secure: self.transport(r).https,
            same_site: SameSite::Strict,
            ..Default::default()
        };
        set_cookie(w.header(), &cookie);
    }

    /// Go `clearSessionCookie`.
    pub fn clear_session_cookie(&self, w: &mut ResponseWriter, r: &Request) {
        let cookie = Cookie {
            name: WEB_SESSION_COOKIE_NAME.into(),
            value: String::new(),
            path: "/".into(),
            max_age: -1,
            http_only: true,
            secure: self.transport(r).https,
            same_site: SameSite::Strict,
            ..Default::default()
        };
        set_cookie(w.header(), &cookie);
    }

    /// Go `sessionExpiry`.
    pub fn session_expiry(&self, ticket: &WebSessionTicket) -> GoTime {
        GoTime::unix(ticket.issued_at, 0).add(GoDuration::from_std(self.live.session_lifetime()))
    }

    /// Ends a session for good: longer than it lasts by the settings of this
    /// moment, which may be raised while a copy of the cookie is about.
    pub fn revoke_session(&self, ticket: &WebSessionTicket) -> Result<()> {
        let longest = GoDuration::HOUR * MAX_WEB_SESSION_MAX_HOURS;
        self.revoked.add(&ticket.id, &GoTime::unix(ticket.issued_at, 0).add(longest))
    }

    /// Go `checkSession`: "" when the ticket is still good for `r`.
    pub fn check_session(&self, r: &Request, ticket: &WebSessionTicket) -> &'static str {
        let now = self.now();
        let issued = GoTime::unix(ticket.issued_at, 0);
        if issued.after(&now.add(WEB_SESSION_CLOCK_SKEW)) {
            return WEB_SESSION_INVALID;
        }
        if !now.before(&self.session_expiry(ticket)) {
            return WEB_SESSION_EXPIRED;
        }
        if !now.before(&GoTime::unix(ticket.seen_at, 0).add(GoDuration::from_std(self.live.session_idle_timeout()))) {
            return WEB_SESSION_IDLE;
        }
        if !self.cfg.web_auth_realm_enabled(&ticket.realm) {
            return WEB_SESSION_REALM_DISABLED;
        }
        if self.revoked.contains(&ticket.id) {
            return WEB_SESSION_REVOKED;
        }
        match ticket.realm.as_str() {
            WEB_AUTH_REALM_TOKEN => {
                if !constant_time_eq(ticket.fingerprint.as_bytes(), self.token_fingerprint().as_bytes()) {
                    return WEB_SESSION_CREDENTIALS_CHANGED;
                }
            }
            WEB_AUTH_REALM_SYSTEM => {
                if !self.system_transport_allowed(r).0 {
                    return WEB_SESSION_INSECURE;
                }
                let account = match self.accounts.account(&ticket.user, &self.login_policy()) {
                    Ok((Some(account), "")) => account,
                    _ => return WEB_SESSION_ACCOUNT_REFUSED,
                };
                if !constant_time_eq(ticket.fingerprint.as_bytes(), self.system_fingerprint(&account.name, &account.hash).as_bytes()) {
                    return WEB_SESSION_CREDENTIALS_CHANGED;
                }
            }
            _ => return WEB_SESSION_INVALID,
        }
        ""
    }

    /// Go `trustedProxy`.
    pub fn trusted_proxy(&self, ip: Option<&IpAddr>) -> bool {
        let Some(ip) = ip else { return false };
        self.proxies.iter().any(|n| n.contains(ip))
    }

    /// Go `transport`.
    pub fn transport(&self, r: &Request) -> WebRequestTransport {
        let peer = api_addr_ip(&r.remote_addr);
        let mut t = WebRequestTransport { peer, client: peer, https: r.tls.is_some(), ..Default::default() };
        if !self.trusted_proxy(t.peer.as_ref()) {
            t.relayed = api_plain_request_relayed(r).0;
            return t;
        }
        let hops: Vec<&str> = r.header.values("X-Forwarded-For").iter().flat_map(|v| v.split(',')).collect();
        if !hops.is_empty() {
            t.via_proxy = true;
            for hop in hops.iter().rev() {
                let Some(ip) = goip::parse_ip(go_trim_space(hop)) else { break };
                let ip = goip::canonical(&ip);
                t.client = Some(ip);
                if !self.trusted_proxy(Some(&ip)) {
                    break;
                }
            }
        }
        let protos = r.header.values("X-Forwarded-Proto");
        if let Some(last) = protos.last() {
            t.via_proxy = true;
            let value = last.rsplit(',').next().unwrap_or("");
            t.https = veer_gocompat::strings::equal_fold(go_trim_space(value), "https");
        }
        t
    }

    /// Go `clientKey`.
    pub fn client_key(&self, r: &Request) -> String {
        match self.transport(r).client {
            Some(ip) => goip::ip_string(&ip),
            None => api_auth_client_key(Some(r)),
        }
    }

    /// Go `systemTransportAllowed`: whether a system password may travel
    /// over `r`'s connection, and why not.
    pub fn system_transport_allowed(&self, r: &Request) -> (bool, String) {
        let t = self.transport(r);
        if t.via_proxy {
            if t.https {
                return (true, String::new());
            }
            return (false, "a trusted proxy relayed it for a client that did not use HTTPS".into());
        }
        if r.tls.is_some() {
            return (true, String::new());
        }
        if t.relayed {
            return (false, "plain HTTP with forwarding headers from a proxy that is not in web_trusted_proxies".into());
        }
        if !t.peer.map(|p| goip::is_loopback(&p)).unwrap_or(false) {
            return (false, "plain HTTP from a remote client".into());
        }
        if let Some(relay) = &self.panel_relay {
            let relay = relay();
            if !relay.is_empty() {
                return (false, format!("plain HTTP from this host while its {relay} relays clients to the panel port"));
            }
        }
        (true, String::new())
    }

    /// Go `sameOriginRequest`.
    pub fn same_origin_request(&self, r: &Request) -> bool {
        let site = veer_gocompat::strings::to_lower(go_trim_space(r.header.get("Sec-Fetch-Site")));
        if !site.is_empty() && site != "same-origin" && site != "none" {
            return false;
        }
        let origin = go_trim_space(r.header.get("Origin"));
        if origin.is_empty() {
            return true;
        }
        let parsed = match gohttp::url::parse(origin) {
            Ok(u) if !u.host.is_empty() && (u.scheme == "http" || u.scheme == "https") => u,
            _ => return false,
        };
        let mut host = r.host.clone();
        if self.trusted_proxy(api_addr_ip(&r.remote_addr).as_ref()) {
            let forwarded = r.header.values("X-Forwarded-Host");
            if let Some(last) = forwarded.last() {
                host = go_trim_space(last.rsplit(',').next().unwrap_or("")).to_string();
            }
        }
        normalize_origin_host(&parsed.host, &parsed.scheme) == normalize_origin_host(&host, &parsed.scheme)
    }

    /// Go `middleware`: authenticates each management request once.
    pub fn middleware(self: &Arc<Self>, next: BoxHandler) -> BoxHandler {
        let auth = Arc::clone(self);
        Arc::new(move |w: &mut ResponseWriter, r: &mut Request| auth.serve_middleware(w, r, &next))
    }

    /// A request with a read-only key: only what such a key may do goes on.
    /// It clears no count of failed sign-ins, or whoever has one could go on
    /// guessing the API key.
    fn serve_read_only_key(&self, w: &mut ResponseWriter, r: &mut Request, next: &BoxHandler, token: &str, client: &str) {
        let mut state = WebAuthRequestState::default();
        match self.read_only_keys.as_ref().and_then(|keys| keys.find(token)) {
            Some(_) if !read_only_key_allows(r) => return write_web_auth_error(w, 403, READ_ONLY_KEY_ERROR_CODE, READ_ONLY_KEY_ERROR),
            Some(key) => state.identity = Some(key.identity()),
            None => {
                let (allowed, retry_after) = self.read_only_limiter.allow_failure(client);
                if !allowed {
                    return write_api_auth_rate_limit(w, retry_after);
                }
                self.logf(&format!("auth: unknown or revoked read-only key client={client}"));
                state.refused = READ_ONLY_KEY_INVALID.to_string();
            }
        }
        r.ctx = r.ctx.with_value(Arc::new(state));
        next.serve_http(w, r);
    }

    fn serve_middleware(&self, w: &mut ResponseWriter, r: &mut Request, next: &BoxHandler) {
        if !web_auth_checked_path(&r.url.path) {
            next.serve_http(w, r);
            return;
        }
        let mut state = WebAuthRequestState::default();
        let attach = |r: &mut Request, state: WebAuthRequestState| {
            r.ctx = r.ctx.with_value(Arc::new(state));
        };
        let (token, present) = bearer_token_from_request(r);
        if present {
            let client = self.client_key(r);
            if self.bearer_matches(&token) {
                self.limiter.reset(&client);
                state.identity = Some(WebIdentity { realm: WEB_AUTH_REALM_TOKEN.into(), via: "bearer".into(), access: WebAccess::Full, ..Default::default() });
                attach(r, state);
                next.serve_http(w, r);
                return;
            }
            if is_read_only_key(&token) {
                return self.serve_read_only_key(w, r, next, &token, &client);
            }
            let (allowed, retry_after) = self.limiter.allow_failure(&client);
            if !allowed {
                write_api_auth_rate_limit(w, retry_after);
                return;
            }
            self.logf(&format!("auth: bearer token rejected client={client}"));
            attach(r, state);
            next.serve_http(w, r);
            return;
        }
        let cookie = r.cookie(WEB_SESSION_COOKIE_NAME);
        let Some(cookie) = cookie.filter(|c| !c.value.is_empty()) else {
            attach(r, state);
            next.serve_http(w, r);
            return;
        };
        let ticket = self.decode_ticket(&cookie.value);
        let reason = match &ticket {
            Some(t) => self.check_session(r, t),
            None => WEB_SESSION_INVALID,
        };
        if !reason.is_empty() {
            state.refused = reason.to_string();
            self.clear_session_cookie(w, r);
            attach(r, state);
            next.serve_http(w, r);
            return;
        }
        let ticket = ticket.expect("valid ticket");
        let mut identity = WebIdentity { realm: ticket.realm.clone(), user: ticket.user.clone(), via: "session".into(), ticket: Some(ticket.clone()), access: WebAccess::Full };
        if unsafe_http_method(&r.method) && r.url.path != WEB_AUTH_LOGIN_PATH {
            if !self.same_origin_request(r) {
                write_web_auth_error(w, 403, "cross_origin", "request origin does not match this panel");
                return;
            }
            if !self.csrf_token_matches(r, &ticket) {
                write_web_auth_error(w, 403, "csrf", &format!("missing or invalid {WEB_CSRF_HEADER} header"));
                return;
            }
        }
        if r.header.get(WEB_BACKGROUND_HEADER).is_empty() {
            let now = self.now();
            if now.sub(&GoTime::unix(ticket.seen_at, 0)) >= WEB_SESSION_REFRESH_INTERVAL {
                let mut refreshed = ticket.clone();
                refreshed.seen_at = now.unix_sec();
                self.set_session_cookie(w, r, &refreshed);
                identity.ticket = Some(refreshed);
            }
        }
        state.identity = Some(identity);
        attach(r, state);
        next.serve_http(w, r);
    }
}

/// Go `writeWebAuthError`.
pub fn write_web_auth_error(w: &mut ResponseWriter, status: u16, code: &str, message: &str) {
    w.header().set("Cache-Control", "no-store");
    let body: std::collections::BTreeMap<String, String> =
        [("error".to_string(), message.to_string()), ("code".to_string(), code.to_string())].into_iter().collect();
    write_json(w, status, &body);
}

impl WebSessionRevocations {
    /// Go `contains`.
    pub fn contains(&self, id: &str) -> bool {
        let mut st = self.state.lock();
        let now = (self.now)();
        if self.db.is_some() && (st.1.is_zero() || now.sub(&st.1) >= WEB_SESSION_REVOCATIONS_TTL || now.before(&st.1)) {
            self.reload_locked(&mut st, &now);
        }
        matches!(st.0.get(id), Some(expires) if now.unix_sec() < *expires)
    }

    fn reload_locked(&self, st: &mut (HashMap<String, i64>, GoTime), now: &GoTime) {
        use veer_store::RuleStore;
        let Some(db) = &self.db else { return };
        let unix = now.unix_sec();
        if let Err(err) = db.exec("DELETE FROM web_session_revocations WHERE expires_unix <= ?", &[&unix]) {
            veer_gocompat::log::printf!("auth: prune revoked sessions: {err:#}");
        }
        let mut ids: HashMap<String, i64> = HashMap::new();
        let res = db.query("SELECT session_id, expires_unix FROM web_session_revocations", &[], &mut |row| {
            if let (Ok(id), Ok(expires)) = (row.string(0), row.int(1)) {
                ids.insert(id, expires);
            }
            Ok(true)
        });
        if let Err(err) = res {
            veer_gocompat::log::printf!("auth: read revoked sessions: {err:#}");
            return;
        }
        for (id, expires) in &st.0 {
            if !ids.contains_key(id) && *expires > unix {
                ids.insert(id.clone(), *expires);
            }
        }
        st.0 = ids;
        st.1 = now.clone();
    }

    /// Go `add`.
    pub fn add(&self, id: &str, expires: &GoTime) -> Result<()> {
        use veer_store::RuleStore;
        self.state.lock().0.insert(id.to_string(), expires.unix_sec());
        let Some(db) = &self.db else { return Ok(()) };
        let unix = expires.unix_sec();
        db.exec("INSERT OR REPLACE INTO web_session_revocations (session_id, expires_unix) VALUES (?, ?)", &[&id, &unix])?;
        Ok(())
    }
}

/// Go `logWebAuthStartup`.
pub fn log_web_auth_startup(cfg: &Config, a: &WebAuth) {
    use veer_gocompat::log;
    let realms = cfg.web_auth_realms();
    log::printf!(
        "web login: realms {}; sessions end after {} idle or {}",
        realms.join(", "),
        GoDuration::from_std(cfg.web_session_idle_timeout()).go_string(),
        GoDuration::from_std(cfg.web_session_lifetime()).go_string()
    );
    if !cfg.web_auth_realm_enabled(WEB_AUTH_REALM_SYSTEM) {
        return;
    }
    if let Err(err) = a.accounts.readable() {
        log::printf!("web login: system accounts are unavailable: {err:#}");
    }
    if !cfg.web_tls_enabled() && crate::api::api_bind_exposes_remote_clients(Some(cfg)) && a.proxies.is_empty() {
        log::printf!("web login: web_tls is off, so system accounts can log in only from this host (or through web_trusted_proxies over HTTPS)");
    }
    let mut groups = cfg.web_admin_groups().to_vec();
    if groups.is_empty() {
        groups = vec!["(none)".into()];
    }
    log::printf!(
        "web login: system accounts allowed: uid 0 {}, groups {}",
        if cfg.web_root_login_allowed() { "yes" } else { "no" },
        groups.join(", ")
    );
}

#[cfg(test)]
mod tests;
