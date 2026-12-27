//! Port of internal/app/api_tls.go: the panel's TLS certificate.
//!
//! With web_tls on and no web_tls_cert_file/web_tls_key_file, the panel
//! uses a self-signed certificate it creates once under tls/ in its
//! working directory (tls/panel.crt 0644, tls/panel.key 0600, PEM
//! `CERTIFICATE` and SEC1 `EC PRIVATE KEY`, written key first through a
//! temporary file and a rename) and keeps while it is valid, so Go and
//! Rust read each other's files and the fingerprint survives upgrades and
//! rollbacks. New certificates have an ECDSA P-384 key (Go and Rust
//! before December 2026 made P-256, which is kept and logged; `veer tls
//! regenerate` replaces it; x509::generate_self_signed says why). A
//! configured certificate is re-read on a handshake at least 30 s after
//! the last check when its files changed (size or mtime).
//!
//! TLS is rustls with the ring provider: TLS 1.2 and 1.3, ALPN h2 and
//! http/1.1 like Go's `ServeTLS`. Key exchange is X25519MLKEM768 or P-384
//! only (kx.rs; deviation: Go also offers X25519, P-256 and P-521). P-521
//! keys, which ring lacks, are refused (deviation).
//!
//! The certificate can be replaced while the panel serves (manage.rs, the
//! Settings page): the next handshake gets the new one, connections and
//! sessions that are open go on.

pub mod kx;
pub mod manage;
pub mod x509;

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::normalize_web_bind;
use crate::gosync::{Mutex, RwLock};
use crate::model::Config;
pub use x509::{CertificateNames as PanelCertificateNameSet, KeyPair, Leaf};

pub const PANEL_TLS_DIR_NAME: &str = "tls";
pub const PANEL_TLS_CERT_NAME: &str = "panel.crt";
pub const PANEL_TLS_KEY_NAME: &str = "panel.key";
pub const PANEL_TLS_VALIDITY: GoDuration = GoDuration(10 * 365 * 24 * 3_600_000_000_000);
pub const PANEL_TLS_BACKDATE: GoDuration = GoDuration::HOUR;
pub const PANEL_TLS_RELOAD_GAP: GoDuration = GoDuration(30_000_000_000);

/// Go `panelTLS`.
pub struct PanelTls {
    pub config: Arc<rustls::ServerConfig>,
    served: Arc<RwLock<ServedCertificate>>,
}

/// The certificate the panel serves and where it is from.
#[derive(Clone)]
pub enum ServedCertificate {
    /// The one Veer made itself.
    SelfSigned { cert_path: String, pair: Box<KeyPair> },
    /// The configured files, read again when they change.
    Files(Arc<ReloadingPanelCertificate>),
}

impl ServedCertificate {
    /// The pair as it was last read.
    pub fn current(&self) -> Option<KeyPair> {
        match self {
            ServedCertificate::SelfSigned { pair, .. } => Some(KeyPair::clone(pair)),
            ServedCertificate::Files(source) => source.current(),
        }
    }

    pub fn cert_path(&self) -> &str {
        match self {
            ServedCertificate::SelfSigned { cert_path, .. } => cert_path,
            ServedCertificate::Files(source) => &source.cert_file,
        }
    }
}

impl std::fmt::Debug for PanelTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let served = self.served();
        f.debug_struct("PanelTls")
            .field("fingerprint", &self.fingerprint())
            .field("self_signed", &self.self_signed())
            .field("cert_path", &served.cert_path())
            .finish()
    }
}

impl PanelTls {
    fn new(served: ServedCertificate) -> Result<PanelTls> {
        let served = Arc::new(RwLock::new(served));
        let config = server_config(Arc::new(ServedResolver(Arc::clone(&served))))?;
        Ok(PanelTls { config, served })
    }

    pub fn served(&self) -> ServedCertificate {
        self.served.read().clone()
    }

    /// Serves `served` from the next handshake on.
    pub fn serve(&self, served: ServedCertificate) {
        *self.served.write() = served;
    }

    /// Whether the panel serves the certificate it made itself.
    pub fn self_signed(&self) -> bool {
        matches!(*self.served.read(), ServedCertificate::SelfSigned { .. })
    }

    /// The SHA-256 of the served certificate; empty without one.
    pub fn fingerprint(&self) -> String {
        self.current_certificate().map(|pair| panel_certificate_fingerprint(&pair.chain[0])).unwrap_or_default()
    }

    /// Before a handshake: reads configured files that changed. Blocking.
    pub fn refresh(&self) {
        if let ServedCertificate::Files(source) = self.served() {
            let _ = source.get();
        }
    }

    /// Go `coversHost`: whether the served certificate names `host`.
    pub fn covers_host(&self, host: &str) -> bool {
        !host.is_empty() && self.current_certificate().is_some_and(|pair| pair.leaf.verify_hostname(host))
    }

    /// The certificate served now (the configured one's last load).
    pub fn current_certificate(&self) -> Option<KeyPair> {
        self.served().current()
    }
}

/// Go `coversHost` on a possibly nil panel.
pub fn panel_covers_host(panel: Option<&PanelTls>, host: &str) -> bool {
    panel.map(|p| p.covers_host(host)).unwrap_or(false)
}

/// Go `panelTLSPaths`.
pub fn panel_tls_paths(base_dir: &str) -> (String, String) {
    let dir = veer_gocompat::filepath::join(&[base_dir, PANEL_TLS_DIR_NAME]);
    (veer_gocompat::filepath::join(&[&dir, PANEL_TLS_CERT_NAME]), veer_gocompat::filepath::join(&[&dir, PANEL_TLS_KEY_NAME]))
}

struct ServedResolver(Arc<RwLock<ServedCertificate>>);

impl std::fmt::Debug for ServedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ServedResolver")
    }
}

impl ResolvesServerCert for ServedResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match &*self.0.read() {
            ServedCertificate::SelfSigned { pair, .. } => Some(Arc::clone(&pair.certified)),
            ServedCertificate::Files(source) => source.current().map(|pair| pair.certified),
        }
    }
}

/// Go's `tls.Config{MinVersion: tls.VersionTLS12}` served by `ServeTLS`,
/// with the key exchanges of kx.rs.
fn server_config(resolver: Arc<dyn ResolvesServerCert>) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(kx::panel_crypto_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("tls config")?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Go `setupPanelTLS`.
pub fn setup_panel_tls(cfg: Option<&Config>, base_dir: &str) -> Result<PanelTls> {
    if let Some(cfg) = cfg.filter(|c| !c.web_tls_cert_file.is_empty()) {
        let cert_file = resolve_panel_tls_path(base_dir, &cfg.web_tls_cert_file);
        let key_file = resolve_panel_tls_path(base_dir, &cfg.web_tls_key_file);
        let source = Arc::new(ReloadingPanelCertificate::new(&cert_file, &key_file, Arc::new(GoTime::now)));
        let pair = source.load()?;
        log_p256_chain(&cert_file, &pair);
        return PanelTls::new(ServedCertificate::Files(source));
    }
    let (cert_path, key_path) = panel_tls_paths(base_dir);
    let (pair, created) = load_or_create_self_signed_panel_certificate(&cert_path, &key_path, &panel_certificate_names(cfg), &GoTime::now())?;
    if created {
        let fingerprint = panel_certificate_fingerprint(&pair.chain[0]);
        veer_gocompat::log::printf!("web TLS: created a self-signed certificate {cert_path} (sha256 {fingerprint})");
    } else if pair.leaf.has_p256_key() {
        veer_gocompat::log::printf!(
            "web TLS: the self-signed certificate {cert_path} has an ECDSA P-256 key; new ones are P-384. `veer tls regenerate` and a restart replace it (the fingerprint changes)"
        );
    }
    PanelTls::new(ServedCertificate::SelfSigned { cert_path, pair: Box::new(pair) })
}

/// Logs a configured certificate whose chain has an ECDSA P-256 key
/// ([`p256_chain_note`]).
fn log_p256_chain(cert_file: &str, pair: &KeyPair) {
    if let Some(note) = p256_chain_note(pair) {
        veer_gocompat::log::printf!("web TLS: {cert_file}: {note}");
    }
}

/// What to say about ECDSA P-256 keys in a configured chain: Chrome stops
/// trusting P-256 CA keys on 2027-03-15 and asks servers to move their own
/// keys off P-256. None without one.
fn p256_chain_note(pair: &KeyPair) -> Option<String> {
    let (own, issuer) = p256_chain_notes(pair);
    let mut notes = Vec::new();
    if issuer {
        notes.push("an issuing CA certificate in it has an ECDSA P-256 key, which Chrome stops trusting on 2027-03-15: get the certificate from a CA with a P-384 or RSA key");
    }
    if own {
        notes.push("its own key is ECDSA P-256, which Chrome asks servers to move off: prefer a P-384 or RSA-3072 key");
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

/// Whether the certificate's own key is ECDSA P-256, and an issuer's.
fn p256_chain_notes(pair: &KeyPair) -> (bool, bool) {
    let p256 = |der: &Vec<u8>| x509::parse_certificate(der).is_ok_and(|leaf| leaf.has_p256_key());
    (pair.chain.first().is_some_and(p256), pair.chain.iter().skip(1).any(p256))
}

/// Go `resolvePanelTLSPath`.
pub fn resolve_panel_tls_path(base_dir: &str, path: &str) -> String {
    if veer_gocompat::filepath::is_abs(path) || std::path::Path::new(path).is_absolute() {
        return path.to_string();
    }
    veer_gocompat::filepath::join(&[base_dir, path])
}

/// Whether the certificate files the config names load, if it names any:
/// without them HTTPS cannot start. With none named, Veer makes its own.
pub fn check_named_certificate(cfg: &Config, base_dir: &str) -> Result<()> {
    if cfg.web_tls_cert_file.is_empty() {
        return Ok(());
    }
    let path = |file: &str| resolve_panel_tls_path(base_dir, file);
    load_x509_key_pair(&path(&cfg.web_tls_cert_file), &path(&cfg.web_tls_key_file)).map(|_| ())
}

/// Go `tls.LoadX509KeyPair`.
pub fn load_x509_key_pair(cert_file: &str, key_file: &str) -> Result<KeyPair> {
    load_pair_files(cert_file, key_file).map_err(|(_, err)| err)
}

/// `LoadX509KeyPair` and whether its error is Go's `os.ErrNotExist`.
fn load_pair_files(cert_file: &str, key_file: &str) -> std::result::Result<KeyPair, (bool, anyhow::Error)> {
    let read = |path: &str| {
        std::fs::read(path).map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, anyhow!(veer_gocompat::os::path_error("open", path, &e))))
    };
    let cert = read(cert_file)?;
    let key = read(key_file)?;
    x509::x509_key_pair(&cert, &key).map_err(|e| (false, e))
}

/// Go `loadOrCreateSelfSignedPanelCertificate`: the stored certificate
/// while it is valid at `now`, else a new one (and true).
pub fn load_or_create_self_signed_panel_certificate(
    cert_path: &str,
    key_path: &str,
    names: &PanelCertificateNameSet,
    now: &GoTime,
) -> Result<(KeyPair, bool)> {
    match load_pair_files(cert_path, key_path) {
        Ok(pair) => {
            let t = now.unix_sec();
            if t < pair.leaf.not_after && t >= pair.leaf.not_before {
                return Ok((pair, false));
            }
            veer_gocompat::log::printf!(
                "web TLS: self-signed certificate {cert_path} is outside its validity ({} to {}); creating a new one, so its fingerprint changes",
                GoTime::unix(pair.leaf.not_before, 0).utc().format_rfc3339(),
                GoTime::unix(pair.leaf.not_after, 0).utc().format_rfc3339()
            );
        }
        Err((false, err)) => {
            veer_gocompat::log::printf!("web TLS: cannot use {cert_path}: {err:#}; creating a new self-signed certificate, so its fingerprint changes");
        }
        Err(_) => {}
    }
    let pair = write_self_signed_panel_certificate(cert_path, key_path, names, now)?;
    Ok((pair, true))
}

/// Go `writeSelfSignedPanelCertificate`.
pub fn write_self_signed_panel_certificate(cert_path: &str, key_path: &str, names: &PanelCertificateNameSet, now: &GoTime) -> Result<KeyPair> {
    let (cert_pem, key_pem) = generate_self_signed_panel_certificate(names, now)?;
    let dir = path_dir(cert_path);
    veer_gocompat::os::mkdir_all(&dir, 0o700).map_err(|e| anyhow!("create {dir}: {e}"))?;
    write_panel_tls_file(key_path, &key_pem, 0o600)?;
    write_panel_tls_file(cert_path, &cert_pem, 0o644)?;
    x509::x509_key_pair(&cert_pem, &key_pem)
}

#[cfg(unix)]
fn chmod_file(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn chmod_file(_file: &std::fs::File, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Go `writePanelTLSFile`: a temporary file in the same directory, synced
/// and renamed over `path`.
pub fn write_panel_tls_file(path: &str, data: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    let dir = path_dir(path);
    let base = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (mut tmp, name) = veer_gocompat::os::create_temp(&dir, &format!(".{base}.tmp-*")).map_err(|e| anyhow!("write {path}: {e}"))?;
    struct Remove(String);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cleanup = Remove(name.clone());
    chmod_file(&tmp, mode).map_err(|e| anyhow!("write {path}: {}", veer_gocompat::os::path_error("chmod", &name, &e)))?;
    tmp.write_all(data).map_err(|e| anyhow!("write {path}: {}", veer_gocompat::os::path_error("write", &name, &e)))?;
    tmp.sync_all().map_err(|e| anyhow!("write {path}: {}", veer_gocompat::os::path_error("sync", &name, &e)))?;
    drop(tmp);
    std::fs::rename(&name, path).map_err(|e| anyhow!("write {path}: rename {name} {path}: {}", veer_gocompat::os::io_text(&e)))?;
    Ok(())
}

/// Go `filepath.Dir` with the platform's separators (Go's filepath is
/// per-OS; on Linux this is path.Dir).
fn path_dir(path: &str) -> String {
    match std::path::Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_string_lossy().into_owned(),
        _ => ".".into(),
    }
}

/// Go `os.Hostname()`.
pub fn os_hostname() -> Option<String> {
    if cfg!(target_os = "linux") {
        if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            return Some(name.trim_end_matches('\n').to_string());
        }
    }
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).ok()
}

/// Go `net.InterfaceAddrs()`: every address of every interface.
#[cfg(target_os = "linux")]
fn interface_addrs() -> Vec<std::net::IpAddr> {
    veer_sys::netlink::addr_list(None, veer_sys::netlink::AF_UNSPEC).map(|addrs| addrs.iter().filter_map(|a| a.ip()).collect()).unwrap_or_default()
}

#[cfg(not(target_os = "linux"))]
fn interface_addrs() -> Vec<std::net::IpAddr> {
    Vec::new()
}

/// Go `panelCertificateNames`. It reads the host's addresses (netlink).
pub fn panel_certificate_names(cfg: Option<&Config>) -> PanelCertificateNameSet {
    let mut names = PanelCertificateNameSet::default();
    let add_dns = |names: &mut PanelCertificateNameSet, name: &str| {
        let lowered = veer_gocompat::strings::to_lower(crate::config::go_trim_space(name));
        let name = lowered.strip_suffix('.').unwrap_or(&lowered).to_string();
        if name.is_empty() || names.dns.contains(&name) || veer_sys::goip::parse_ip(&name).is_some() {
            return;
        }
        names.dns.push(name);
    };
    let add_ip = |names: &mut PanelCertificateNameSet, ip: std::net::IpAddr| {
        use veer_sys::goip;
        if goip::is_unspecified(&ip) || goip::is_multicast(&ip) || goip::is_link_local_unicast(&ip) {
            return;
        }
        let ip = goip::canonical(&ip);
        if names.ips.iter().any(|seen| goip::ip_string(seen) == goip::ip_string(&ip)) {
            return;
        }
        names.ips.push(ip);
    };
    add_dns(&mut names, "localhost");
    if let Some(hostname) = os_hostname() {
        add_dns(&mut names, &hostname);
    }
    add_ip(&mut names, std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    add_ip(&mut names, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    if let Some(cfg) = cfg {
        let bind = normalize_web_bind(&cfg.web_bind);
        match veer_sys::goip::parse_ip(&bind) {
            Some(ip) => add_ip(&mut names, ip),
            None => add_dns(&mut names, &bind),
        }
    }
    for ip in interface_addrs() {
        add_ip(&mut names, ip);
    }
    names
}

/// Go `generateSelfSignedPanelCertificate`.
pub fn generate_self_signed_panel_certificate(names: &PanelCertificateNameSet, now: &GoTime) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut common_name = String::from("Veer panel");
    if names.dns.len() > 1 {
        common_name.push(' ');
        common_name.push_str(&names.dns[1]);
    }
    let not_before = now.add(-PANEL_TLS_BACKDATE).unix_sec();
    let not_after = now.add(PANEL_TLS_VALIDITY).unix_sec();
    x509::generate_self_signed(&common_name, names, not_before, not_after)
}

/// Go `panelCertificateFingerprint`.
pub fn panel_certificate_fingerprint(der: &[u8]) -> String {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(der);
    sum.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Go `panelCertificateFileFingerprint`: the first certificate of a PEM
/// file, its fingerprint and parsed fields.
pub fn panel_certificate_file_fingerprint(path: &str) -> Result<(String, Leaf)> {
    let data = std::fs::read(path).map_err(|e| anyhow!(veer_gocompat::os::path_error("open", path, &e)))?;
    let mut rest = data.as_slice();
    loop {
        let (block, after) = crate::plugin_package_cli::keys::pem_decode(rest);
        let Some(block) = block else {
            return Err(anyhow!("{path} holds no PEM certificate"));
        };
        rest = after;
        if block.block_type == "CERTIFICATE" {
            let leaf = x509::parse_certificate(&block.bytes).map_err(|e| anyhow!("{path}: {e:#}"))?;
            return Ok((panel_certificate_fingerprint(&block.bytes), leaf));
        }
    }
}

struct ReloadState {
    cert: Option<KeyPair>,
    stamp: String,
    checked: GoTime,
}

/// Go `reloadingPanelCertificate`.
pub struct ReloadingPanelCertificate {
    pub cert_file: String,
    pub key_file: String,
    now: Arc<dyn Fn() -> GoTime + Send + Sync>,
    state: Mutex<ReloadState>,
}

impl ReloadingPanelCertificate {
    pub fn new(cert_file: &str, key_file: &str, now: Arc<dyn Fn() -> GoTime + Send + Sync>) -> ReloadingPanelCertificate {
        ReloadingPanelCertificate {
            cert_file: cert_file.to_string(),
            key_file: key_file.to_string(),
            now,
            state: Mutex::new(ReloadState { cert: None, stamp: String::new(), checked: GoTime::default() }),
        }
    }

    /// Go `load`.
    pub fn load(&self) -> Result<KeyPair> {
        let mut st = self.state.lock();
        self.load_locked(&mut st)
    }

    fn load_locked(&self, st: &mut ReloadState) -> Result<KeyPair> {
        let stamp = panel_tls_file_stamp(&[&self.cert_file, &self.key_file])?;
        let pair = load_x509_key_pair(&self.cert_file, &self.key_file).map_err(|e| anyhow!("load web TLS certificate: {e:#}"))?;
        st.cert = Some(pair.clone());
        st.stamp = stamp;
        st.checked = (self.now)();
        Ok(pair)
    }

    /// Go `current`.
    pub fn current(&self) -> Option<KeyPair> {
        self.state.lock().cert.clone()
    }

    /// Go `get` (the `GetCertificate` hook): reloads changed files at most
    /// every 30 s, keeping the previous pair when the new one is broken.
    /// It reads files: blocking.
    pub fn get(&self) -> Option<KeyPair> {
        let mut st = self.state.lock();
        let now = (self.now)();
        if st.cert.is_some() && now.sub(&st.checked) < PANEL_TLS_RELOAD_GAP {
            return st.cert.clone();
        }
        st.checked = now;
        match panel_tls_file_stamp(&[&self.cert_file, &self.key_file]) {
            Ok(stamp) if stamp != st.stamp => {}
            _ => return st.cert.clone(),
        }
        let previous = st.cert.clone();
        match self.load_locked(&mut st) {
            Err(err) => {
                veer_gocompat::log::printf!("web TLS: reload {}: {err:#}; keeping the previous certificate", self.cert_file);
                st.cert = previous.clone();
                previous
            }
            Ok(pair) => {
                veer_gocompat::log::printf!("web TLS: reloaded {} (sha256 {})", self.cert_file, panel_certificate_fingerprint(&pair.chain[0]));
                log_p256_chain(&self.cert_file, &pair);
                Some(pair)
            }
        }
    }
}

/// Go `panelTLSFileStamp`.
pub fn panel_tls_file_stamp(paths: &[&str]) -> Result<String> {
    let mut out = String::new();
    for path in paths {
        let info = std::fs::metadata(path).map_err(|e| anyhow!("web TLS file: {}", veer_gocompat::os::path_error("stat", path, &e)))?;
        let mtime = info
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or_default();
        out.push_str(&format!("{path}:{}:{mtime};", info.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
