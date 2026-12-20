//! Port of internal/app/plugin_process_binaries.go: plugin-owned
//! executables (`process.binaryInstall/Status/Select/Remove`), immutable
//! artifacts under `<plugins_dir>.veer-state/cores/<plugin>/<id>/<os>-<arch>/<version>`
//! outside the replaceable package, the same layout as Go. An install
//! runs in the background: resolve (a GitHub release when asked), download
//! over HTTPS with the SHA256 checked, extract the one executable (raw,
//! gzip, or one regular tar.gz or zip member), check it is an ELF of this host,
//! optionally run its version check, and select it. At most 4 versions,
//! 8 ids and 1 GiB per plugin; selecting keeps the previous default for a
//! rollback; changing the default never restarts a running process.
//!
//! The download goes through [`PluginBinaryFetcher`] (Go's `http.Client`
//! field, which the Go tests replaced too): HTTPS with the Go system
//! roots, at most 4 redirects each checked like the source, transparent
//! gzip as Go's transport, no proxy.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::{self, Decoder, GoValue};
use veer_gocompat::time::GoTime;

use crate::config::normalize_plugins_dir;
use crate::gosync::Mutex;
use crate::model::Config;
pub use crate::model::{PluginBinaryInfo, PluginBinaryProgress, PluginBinaryRequest, PluginBinarySelection, PluginBinaryStatus};
use crate::plugin_blob_store::{normalize_plugin_blob_digest, replace_plugin_blob_file, sync_plugin_blob_directory};
use crate::plugin_control_client::proxy::PluginControlHTTPProxy;
use crate::plugin_control_exec::{run_plugin_exec, PluginExecRequest};
use crate::plugin_control_process::{platform, plugin_process_id_matches, PluginProcessRegistry};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join};
use crate::plugin_control_runtime::{throwf, HostResult, Latch, PluginControlHost};

pub const PLUGIN_BINARY_MAX_ARCHIVE: i64 = 256 << 20;
pub const PLUGIN_BINARY_MAX_FILE: i64 = 256 << 20;
pub const PLUGIN_BINARY_PLUGIN_QUOTA: i64 = 1 << 30;
pub const PLUGIN_BINARY_MAX_VERSIONS: usize = 4;
const PLUGIN_BINARY_INSTALL_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Go `pluginBinaryVersionPattern`: `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.
fn plugin_binary_version_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty() && bytes.len() <= 64 && bytes[0].is_ascii_alphanumeric() && bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Go `pluginBinaryExecutablePattern`: `^[a-z][a-z0-9-]{0,31}$`.
fn plugin_binary_executable_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty() && bytes.len() <= 32 && bytes[0].is_ascii_lowercase() && bytes[1..].iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Go `pluginBinaryReleasePathPattern`:
/// `^/repos/<owner>/<repo>/releases/(latest|tags/<tag>)$`.
fn plugin_binary_release_path_matches(path: &str) -> bool {
    let name = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    let Some(rest) = path.strip_prefix("/repos/") else { return false };
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        [owner, repo, "releases", "latest"] => name(owner) && name(repo),
        [owner, repo, "releases", "tags", tag] => name(owner) && name(repo) && !tag.is_empty() && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        _ => false,
    }
}

/// Go `validPluginBinaryVersion`.
pub fn valid_plugin_binary_version(value: &str) -> bool {
    plugin_binary_version_matches(value) && !value.contains("..")
}

/// Go `pluginBinaryStatus.value()`: the status through JSON (numbers as
/// float64, as Go's `map[string]any`).
pub fn plugin_binary_status_value(status: &PluginBinaryStatus) -> GoValue {
    let data = json::marshal(status).unwrap_or_default();
    let mut value = GoValue::Nil;
    let _ = json::unmarshal(&data, &mut value);
    value
}

/// Go `validatePluginBinaryURL`: HTTPS, a host, no credentials, no
/// fragment, at most 2048 bytes.
pub fn validate_plugin_binary_url(raw: &str) -> Result<()> {
    let parsed = crate::plugin_control_client::url::parse_go_url(raw);
    let valid = parsed.is_ok_and(|url| raw.len() <= 2048 && url.scheme == "https" && !url.hostname().is_empty() && url.user.is_none() && url.fragment.is_empty());
    if !valid {
        return Err(anyhow!("binary source must be an HTTPS URL without credentials or fragment"));
    }
    Ok(())
}

/// Where a download leaves the host: the host's routes, or one interface
/// (and source address) such as a VPN exit's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginBinaryRoute {
    pub interface: String,
    pub source_ip: Option<std::net::IpAddr>,
    /// The DNS servers asked through `interface`, in order; empty asks
    /// the system's.
    pub resolvers: Vec<(std::net::IpAddr, i64)>,
    /// The connection goes to this proxy, which resolves the source's name.
    pub proxy: Option<PluginControlHTTPProxy>,
}

impl PluginBinaryRoute {
    /// The route of a validated request.
    pub fn of(req: &PluginBinaryRequest) -> PluginBinaryRoute {
        PluginBinaryRoute {
            interface: req.interface.clone(),
            source_ip: veer_sys::goip::parse_ip(&req.source_ip),
            resolvers: req.resolvers.iter().filter_map(|server| crate::plugin_control_client::parse_plugin_control_resolver(server).ok()).collect(),
            proxy: PluginControlHTTPProxy::parse(&req.proxy, &req.proxy_username, &req.proxy_password).ok(),
        }
    }

    /// No interface is named: the host's routes are used, to the source or
    /// to the proxy.
    pub fn is_direct(&self) -> bool {
        self.interface.is_empty()
    }
}

/// Go `validatePluginBinaryRequest`.
pub fn validate_plugin_binary_request(req: &PluginBinaryRequest) -> Result<()> {
    if !plugin_process_id_matches(&req.id) || !plugin_binary_executable_matches(&req.executable) {
        return Err(anyhow!("invalid binary id or executable name"));
    }
    if !matches!(req.format.as_str(), "raw" | "gzip" | "tar.gz" | "zip") {
        return Err(anyhow!("unsupported binary format"));
    }
    if req.check_args.len() > 16 {
        return Err(anyhow!("too many binary check arguments"));
    }
    if req.check_args.iter().any(|arg| arg.len() > 256 || arg.contains('\0')) {
        return Err(anyhow!("invalid binary check argument"));
    }
    if !req.interface.is_empty() {
        crate::plugin_control_net::validate_plugin_control_interface_name(&req.interface, "interface")?;
        if req.interface == "lo" {
            return Err(anyhow!("interface lo cannot reach a binary source"));
        }
    }
    if !req.source_ip.is_empty() && (req.interface.is_empty() || veer_sys::goip::parse_ip(&req.source_ip).is_none()) {
        return Err(anyhow!("source_ip must be an IP address and needs interface"));
    }
    if !req.resolvers.is_empty() {
        if req.interface.is_empty() {
            return Err(anyhow!("resolvers need interface"));
        }
        if req.resolvers.len() > crate::plugin_control_client::PLUGIN_CONTROL_MAX_RESOLVERS {
            return Err(anyhow!("resolvers may list at most {} servers", crate::plugin_control_client::PLUGIN_CONTROL_MAX_RESOLVERS));
        }
        let mut seen = Vec::new();
        for server in req.resolvers.iter() {
            let parsed = crate::plugin_control_client::parse_plugin_control_resolver(server)?;
            if seen.contains(&parsed) {
                return Err(anyhow!("resolver {server} is listed twice"));
            }
            seen.push(parsed);
        }
    }
    if !req.proxy.is_empty() {
        PluginControlHTTPProxy::parse(&req.proxy, &req.proxy_username, &req.proxy_password)?;
        // net_access is declared by interface.
        if req.interface.is_empty() && req.file.is_empty() {
            return Err(anyhow!("proxy needs interface, the one that leads to it"));
        }
    } else if !req.proxy_username.is_empty() || !req.proxy_password.is_empty() {
        return Err(anyhow!("proxy_username and proxy_password need a proxy"));
    }
    if !req.file.is_empty() {
        let valid = crate::plugin_file_store::parse_plugin_file_ref(&req.file).is_ok()
            && req.url.is_empty()
            && req.release_url.is_empty()
            && req.asset.is_empty()
            && req.interface.is_empty()
            && req.source_ip.is_empty()
            && req.proxy.is_empty();
        if !valid {
            return Err(anyhow!("file must name <area>/<name> of the plugin's file areas and cannot be combined with download fields"));
        }
        if !valid_plugin_binary_version(&req.version) {
            return Err(anyhow!("invalid binary version"));
        }
        if !req.sha256.is_empty() {
            normalize_plugin_blob_digest(&req.sha256)?;
        }
    } else if !req.release_url.is_empty() {
        let parsed = crate::plugin_control_client::url::parse_go_url(&req.release_url);
        let valid = parsed.is_ok_and(|url| {
            validate_plugin_binary_url(&req.release_url).is_ok() && url.host == "api.github.com" && plugin_binary_release_path_matches(&url.path) && url.raw_query.is_empty()
        }) && !req.asset.is_empty()
            && req.url.is_empty()
            && req.version.is_empty();
        if !valid {
            return Err(anyhow!("release_url must identify a GitHub release; direct source fields cannot be combined"));
        }
        if !req.sha256.is_empty() {
            normalize_plugin_blob_digest(&req.sha256)?;
        }
    } else {
        validate_plugin_binary_url(&req.url)?;
        if !valid_plugin_binary_version(&req.version) {
            return Err(anyhow!("invalid binary version"));
        }
        if !normalize_plugin_blob_digest(&req.sha256).is_ok_and(|digest| !digest.is_empty()) {
            return Err(anyhow!("binary SHA256 is required"));
        }
    }
    if req.asset.len() > 256 || req.archive_path.len() > 256 {
        return Err(anyhow!("binary asset path is too long"));
    }
    Ok(())
}

/// A download in progress (Go's `*http.Response` body).
pub struct PluginBinaryDownload {
    pub body: Box<dyn Read + Send>,
    /// Go `ContentLength` (-1 when unknown).
    pub content_length: i64,
}

/// Go's `client` field of the store: GET of a binary source.
pub trait PluginBinaryFetcher: Send + Sync {
    /// Go `get`'s `client.Do`: the body of a 200 response. Errors are
    /// Go's texts (`binary source request failed`, `binary source returned
    /// HTTP <code>`).
    fn get(&self, url: &str, cancel: Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload>;

    /// `get` over `route`; a fetcher that cannot bind an interface or use a
    /// proxy refuses anything but the host's routes.
    fn get_via(&self, url: &str, route: &PluginBinaryRoute, cancel: Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload> {
        if !route.is_direct() {
            return Err(anyhow!("binary source request failed: this fetcher cannot bind an interface"));
        }
        if route.proxy.is_some() {
            return Err(anyhow!("binary source request failed: this fetcher cannot use a proxy"));
        }
        self.get(url, cancel, deadline)
    }
}

/// Go `pluginBinaryJob`.
pub struct PluginBinaryJob {
    pub request: PluginBinaryRequest,
    pub progress: Mutex<PluginBinaryProgress>,
    pub cancel: Arc<AtomicBool>,
    pub done: Latch,
    /// The opened source of an install from a file, taken by the install.
    pub source: Mutex<Option<PluginBinaryDownload>>,
}

#[derive(Default)]
struct BinaryState {
    jobs: HashMap<String, Arc<PluginBinaryJob>>,
    closed: bool,
}

/// Go `pluginBinaryStore`.
pub struct PluginBinaryStore {
    mu: Mutex<BinaryState>,
    pub root: String,
    pub fetcher: Mutex<Arc<dyn PluginBinaryFetcher>>,
    /// Go `registry` (a running process keeps its executable).
    pub registry: Mutex<Weak<PluginProcessRegistry>>,
    self_ref: Weak<PluginBinaryStore>,
}

impl std::fmt::Debug for PluginBinaryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginBinaryStore").field("root", &self.root).finish_non_exhaustive()
    }
}

/// Go `newPluginBinaryStore`: the store of the plugins directory of `cfg`
/// (no symlinks), stale staging directories removed.
pub fn new_plugin_binary_store(cfg: Option<&Config>, registry: Weak<PluginProcessRegistry>) -> Result<Arc<PluginBinaryStore>> {
    let dir = normalize_plugins_dir(cfg.map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
    let abs = filepath_abs(&dir)?;
    crate::plugin_blob_store::pending::ensure_plugin_package_directory(&abs, 0o700)?;
    if !filepath_eval_symlinks(&abs).is_ok_and(|real| real == abs) {
        return Err(anyhow!("binary storage requires plugins_dir without symbolic links"));
    }
    let state = format!("{abs}{}", crate::plugin_blob_store::pending::PLUGIN_PACKAGE_STATE_SUFFIX);
    let root = filepath_join(&state, "cores");
    let staging = filepath_join(&root, ".staging");
    for dir in [&state, &root, &staging] {
        crate::plugin_blob_store::pending::ensure_plugin_package_directory(dir, 0o700)?;
    }
    platform::cleanup_plugin_binary_stages(&staging)?;
    Ok(Arc::new_cyclic(|self_ref| PluginBinaryStore {
        mu: Mutex::default(),
        root,
        fetcher: Mutex::new(Arc::new(HttpsPluginBinaryFetcher::default())),
        registry: Mutex::new(registry),
        self_ref: self_ref.clone(),
    }))
}

/// Go `os.IsNotExist(err)`.
fn is_not_exist(err: &anyhow::Error) -> bool {
    crate::plugin_blob_store::plugin_blob_error_is_not_exist(err)
}

fn path_error(op: &str, path: &str, err: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(veer_gocompat::os::PathError::new(op, path, err))
}

/// Go `readPluginBinaryJSON`: a regular file of at most 8 KiB, decoded.
fn read_plugin_binary_json<T: json::Unmarshal>(file: &str, out: &mut T) -> Result<()> {
    let info = std::fs::symlink_metadata(file).map_err(|err| path_error("lstat", file, err))?;
    if !info.is_file() || info.len() > 8192 {
        return Err(anyhow!("invalid binary metadata"));
    }
    let mut data = Vec::new();
    std::fs::File::open(file).map_err(|err| path_error("open", file, err))?.take(8193).read_to_end(&mut data)?;
    let mut decoder = Decoder::new(&data[..]);
    decoder.decode(out).map_err(|err| anyhow!("{err}"))
}

/// Go `readPluginBinarySelection`: none without a selection file.
fn read_plugin_binary_selection(dir: &str) -> Result<PluginBinarySelection> {
    let mut selection = PluginBinarySelection::default();
    match read_plugin_binary_json(&filepath_join(dir, "selected.json"), &mut selection) {
        Err(err) if is_not_exist(&err) => Ok(PluginBinarySelection::default()),
        Err(err) => Err(err),
        Ok(()) => {
            if (!selection.version.is_empty() && !valid_plugin_binary_version(&selection.version)) || (!selection.previous.is_empty() && !valid_plugin_binary_version(&selection.previous)) {
                return Err(anyhow!("invalid binary selection"));
            }
            Ok(selection)
        }
    }
}

/// Go `readPluginBinaryVersion`: an installed version's manifest, its
/// executable present with the recorded size.
fn read_plugin_binary_version(dir: &str, version: &str) -> Result<PluginBinaryInfo> {
    if !valid_plugin_binary_version(version) {
        return Err(anyhow!("invalid binary version"));
    }
    let version_dir = filepath_join(dir, version);
    let info = std::fs::symlink_metadata(&version_dir).map_err(|err| path_error("lstat", &version_dir, err))?;
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err(anyhow!("invalid binary version directory"));
    }
    let mut manifest = PluginBinaryInfo::default();
    read_plugin_binary_json(&filepath_join(&version_dir, "manifest.json"), &mut manifest)?;
    if manifest.version != version || !plugin_binary_executable_matches(&manifest.executable) || manifest.bytes <= 0 || manifest.bytes > PLUGIN_BINARY_MAX_FILE {
        return Err(anyhow!("invalid installed binary manifest"));
    }
    manifest.path = filepath_join(&version_dir, &manifest.executable);
    let file = std::fs::symlink_metadata(&manifest.path).map_err(|err| path_error("lstat", &manifest.path, err))?;
    if !file.is_file() || file.len() as i64 != manifest.bytes {
        return Err(anyhow!("installed binary is missing or changed"));
    }
    Ok(manifest)
}

/// Go `writePluginBinaryJSON`: JSON written atomically into `dir`.
fn write_plugin_binary_json<T: json::Marshal>(dir: &str, name: &str, value: &T) -> Result<()> {
    let data = json::marshal(value)?;
    let temp = platform::create_temp_file(dir, ".metadata-")?;
    let result = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new().write(true).open(&temp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        replace_plugin_blob_file(&temp, &filepath_join(dir, name))?;
        sync_plugin_blob_directory(dir)?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&temp);
    result
}

/// The sha256 of a file, hex.
fn file_sha256(path: &str) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|err| path_error("open", path, err))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex(&hasher.finalize()))
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

impl PluginBinaryStore {
    /// Go `directory`: `<root>/<owner>/<id>/<os>-<arch>`, created (a new id
    /// only while the plugin has fewer than 8).
    pub fn directory(&self, owner: &str, id: &str) -> Result<String> {
        if !crate::plugin_runtime::plugin_id_matches(owner) || !plugin_process_id_matches(id) {
            return Err(anyhow!("invalid binary owner or id"));
        }
        let mut dir = self.root.clone();
        let platform_dir = format!("{}-{}", crate::host_summary::GOOS, crate::host_summary::GOARCH);
        for (index, part) in [owner, id, platform_dir.as_str()].into_iter().enumerate() {
            if index == 1 && std::fs::symlink_metadata(filepath_join(&dir, part)).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
                let entries = std::fs::read_dir(&dir).map_err(|err| path_error("open", &dir, err))?.count();
                if entries >= 8 {
                    return Err(anyhow!("binary id limit reached"));
                }
            }
            dir = filepath_join(&dir, part);
            crate::plugin_blob_store::pending::ensure_plugin_package_directory(&dir, 0o700)?;
        }
        Ok(dir)
    }

    /// Go `statusLocked`.
    fn status_locked(&self, st: &BinaryState, owner: &str, id: &str) -> Result<PluginBinaryStatus> {
        let dir = self.directory(owner, id);
        let mut status = PluginBinaryStatus { id: id.to_string(), directory: dir.as_ref().cloned().unwrap_or_default(), versions: Vec::new().into(), ..Default::default() };
        let dir = dir?;
        let mut entries: Vec<(String, bool)> = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(|err| path_error("open", &dir, err))? {
            let entry = entry?;
            entries.push((entry.file_name().to_string_lossy().into_owned(), entry.file_type().is_ok_and(|kind| kind.is_dir())));
        }
        entries.sort();
        let mut versions = Vec::new();
        for (name, is_dir) in entries {
            if !valid_plugin_binary_version(&name) || name == "selected.json" {
                continue;
            }
            if !is_dir {
                return Err(anyhow!("unexpected binary version entry"));
            }
            versions.push(read_plugin_binary_version(&dir, &name)?);
        }
        versions.sort_by(|a, b| b.installed_at.cmp(&a.installed_at));
        status.versions = versions.into();
        let selection = read_plugin_binary_selection(&dir)?;
        status.version = selection.version;
        status.previous = selection.previous;
        if !status.version.is_empty() {
            let info = read_plugin_binary_version(&dir, &status.version).map_err(|err| anyhow!("selected binary is unavailable: {err:#}"))?;
            status.path = info.path;
        }
        if let Some(job) = st.jobs.get(&format!("{owner}/{id}")) {
            status.install = Some(Box::new(job.progress.lock().clone()));
        }
        Ok(status)
    }

    /// Go `Status`.
    pub fn status(&self, owner: &str, id: &str) -> Result<PluginBinaryStatus> {
        let st = self.mu.lock();
        self.status_locked(&st, owner, id)
    }

    /// Go `Select`: makes `version` the default (its checksum checked).
    pub fn select(&self, owner: &str, id: &str, version: &str) -> Result<PluginBinaryStatus> {
        let st = self.mu.lock();
        if st.closed {
            return Err(anyhow!("binary store is closed"));
        }
        let dir = self.directory(owner, id)?;
        select_locked(&dir, version)?;
        self.status_locked(&st, owner, id)
    }

    /// Go `Remove`: an installed version that is neither the default, nor
    /// being installed, nor run by a managed process.
    pub fn remove(&self, owner: &str, id: &str, version: &str) -> Result<PluginBinaryStatus> {
        let st = self.mu.lock();
        if st.closed {
            return Err(anyhow!("binary store is closed"));
        }
        let dir = self.directory(owner, id)?;
        let status = self.status_locked(&st, owner, id)?;
        if status.install.as_ref().is_some_and(|install| matches!(install.state.as_str(), "resolving" | "downloading" | "verifying")) {
            return Err(anyhow!("binary installation is in progress"));
        }
        if version == status.version {
            return Err(anyhow!("cannot remove the selected binary"));
        }
        let info = read_plugin_binary_version(&dir, version)?;
        if self.registry.lock().upgrade().is_some_and(|registry| registry.binary_in_use(&info.path)) {
            return Err(anyhow!("binary is still referenced by a managed process; reapply or stop its WAN first"));
        }
        if version == status.previous {
            write_plugin_binary_json(&dir, "selected.json", &PluginBinarySelection { version: status.version.clone(), previous: String::new() })?;
        }
        let version_dir = Path::new(&info.path).parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
        std::fs::remove_dir_all(&version_dir).map_err(|err| path_error("unlinkat", &version_dir, err))?;
        self.status_locked(&st, owner, id)
    }

    /// Go `Install`: starts a background install (one per plugin, four in
    /// all at a time).
    pub fn install(&self, owner: &str, req: PluginBinaryRequest) -> Result<PluginBinaryStatus> {
        self.install_from(owner, req, None)
    }

    /// `install`, from an opened source for a request with `file` (its
    /// `sha256` is the file's).
    pub fn install_from(&self, owner: &str, req: PluginBinaryRequest, source: Option<PluginBinaryDownload>) -> Result<PluginBinaryStatus> {
        validate_plugin_binary_request(&req)?;
        if req.file.is_empty() != source.is_none() || (source.is_some() && req.sha256.is_empty()) {
            return Err(anyhow!("a file install needs the opened file and its SHA256"));
        }
        let mut st = self.mu.lock();
        if st.closed {
            return Err(anyhow!("binary store is closed"));
        }
        let mut status = self.status_locked(&st, owner, &req.id)?;
        let mut active = 0;
        for (key, job) in &st.jobs {
            let state = job.progress.lock().state.clone();
            if state == "ready" || state == "failed" {
                continue;
            }
            active += 1;
            if key.starts_with(&format!("{owner}/")) {
                return Err(anyhow!("a binary installation is already in progress for this plugin"));
            }
        }
        if active >= 4 {
            return Err(anyhow!("binary installation concurrency limit reached"));
        }
        let job = Arc::new(PluginBinaryJob {
            request: req.clone(),
            progress: Mutex::new(PluginBinaryProgress { state: "resolving".into(), version: req.version.clone(), ..Default::default() }),
            cancel: Arc::new(AtomicBool::new(false)),
            done: Latch::default(),
            source: Mutex::new(source),
        });
        st.jobs.insert(format!("{owner}/{}", req.id), job.clone());
        status.install = Some(Box::new(job.progress.lock().clone()));
        let store = self.self_ref.upgrade().ok_or_else(|| anyhow!("binary store is closed"))?;
        let owner = owner.to_string();
        std::thread::Builder::new().name("veer-plugin-binary".into()).spawn(move || store.run_install(&owner, &job)).map_err(|err| anyhow!("{err}"))?;
        Ok(status)
    }

    /// The job of an install (tests: Go reads `s.jobs[key].done`).
    pub fn job(&self, owner: &str, id: &str) -> Option<Arc<PluginBinaryJob>> {
        self.mu.lock().jobs.get(&format!("{owner}/{id}")).cloned()
    }

    /// Go `install`: the install and its final state.
    fn run_install(&self, owner: &str, job: &Arc<PluginBinaryJob>) {
        let deadline = Instant::now() + PLUGIN_BINARY_INSTALL_TIMEOUT;
        let result = self.install_artifact(owner, job, deadline);
        {
            let _st = self.mu.lock();
            let mut progress = job.progress.lock();
            match &result {
                Err(err) => {
                    progress.state = "failed".into();
                    progress.error = format!("{err:#}");
                }
                Ok(()) => progress.state = "ready".into(),
            }
        }
        job.cancel.store(true, Ordering::SeqCst);
        job.done.set();
    }

    fn cancelled(job: &PluginBinaryJob, deadline: Instant) -> bool {
        job.cancel.load(Ordering::SeqCst) || Instant::now() >= deadline
    }

    /// Go `resolve`: a GitHub release's tag, asset URL and digest.
    fn resolve(&self, req: &PluginBinaryRequest, cancel: &Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryRequest> {
        let mut req = req.clone();
        if req.release_url.is_empty() {
            req.sha256 = veer_gocompat::strings::to_lower(&req.sha256);
            return Ok(req);
        }
        let mut download = self.get(&req.release_url, &PluginBinaryRoute::of(&req), cancel, deadline)?;
        let mut data = Vec::new();
        let read = (&mut download.body).take((2 << 20) + 1).read_to_end(&mut data);
        if read.is_err() || data.len() > 2 << 20 {
            return Err(anyhow!("release metadata exceeds 2 MiB or is unreadable"));
        }
        veer_gocompat::go_json_struct! {
            #[derive(Debug, Clone, Default)]
            struct ReleaseAsset ["app.releaseAsset"] {
                name: String => "name",
                url: String => "browser_download_url",
                digest: String => "digest",
            }
        }
        veer_gocompat::go_json_struct! {
            #[derive(Debug, Clone, Default)]
            struct Release ["app.release"] {
                tag: String => "tag_name",
                draft: bool => "draft",
                prerelease: bool => "prerelease",
                assets: veer_gocompat::json::GoSlice<ReleaseAsset> => "assets",
            }
        }
        let mut release = Release::default();
        if json::unmarshal(&data, &mut release).is_err() || !valid_plugin_binary_version(&release.tag) || release.draft || (req.release_url.ends_with("/latest") && release.prerelease) {
            return Err(anyhow!("invalid stable release metadata"));
        }
        let version = release.tag.strip_prefix('v').unwrap_or(&release.tag).to_string();
        let expand = |text: &str| text.replace("{tag}", &release.tag).replace("{version}", &version);
        let name = expand(&req.asset);
        for asset in release.assets.iter() {
            if asset.name != name {
                continue;
            }
            let mut digest = asset.digest.strip_prefix("sha256:").unwrap_or(&asset.digest).to_string();
            if !req.sha256.is_empty() {
                digest = req.sha256.clone();
            }
            if !normalize_plugin_blob_digest(&digest).is_ok_and(|digest| !digest.is_empty()) {
                return Err(anyhow!("release asset has no SHA256; supply its verified SHA256 explicitly"));
            }
            validate_plugin_binary_url(&asset.url)?;
            req.version = release.tag.clone();
            req.url = asset.url.clone();
            req.sha256 = veer_gocompat::strings::to_lower(&digest);
            req.archive_path = expand(&req.archive_path);
            return Ok(req);
        }
        Err(anyhow!("release has no asset for this architecture: {name}"))
    }

    /// Go `get`.
    fn get(&self, raw: &str, route: &PluginBinaryRoute, cancel: &Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload> {
        validate_plugin_binary_url(raw)?;
        let fetcher = self.fetcher.lock().clone();
        fetcher.get_via(raw, route, cancel.clone(), deadline)
    }

    fn update(&self, job: &PluginBinaryJob, update: impl FnOnce(&mut PluginBinaryProgress)) {
        let _st = self.mu.lock();
        update(&mut job.progress.lock());
    }

    /// Go `installArtifact`.
    fn install_artifact(&self, owner: &str, job: &Arc<PluginBinaryJob>, deadline: Instant) -> Result<()> {
        let req = self.resolve(&job.request, &job.cancel, deadline)?;
        let status = self.status(owner, &req.id)?;
        let known = status.versions.iter().any(|version| version.version == req.version);
        if !known && status.versions.len() >= PLUGIN_BINARY_MAX_VERSIONS {
            return Err(anyhow!("keep at most {PLUGIN_BINARY_MAX_VERSIONS} binary versions; remove an unused version first"));
        }
        self.update(job, |progress| {
            progress.state = "downloading".into();
            progress.version = req.version.clone();
        });
        let stage = platform::mkdir_temp(&filepath_join(&self.root, ".staging"), &format!("{}-", std::process::id()))?;
        let result = self.install_staged(owner, job, &req, &stage, deadline);
        let _ = std::fs::remove_dir_all(&stage);
        result
    }

    fn install_staged(&self, owner: &str, job: &Arc<PluginBinaryJob>, req: &PluginBinaryRequest, stage: &str, deadline: Instant) -> Result<()> {
        let archive_path = filepath_join(stage, "download");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut archive = options.open(&archive_path).map_err(|err| path_error("open", &archive_path, err))?;
        let opened = job.source.lock().take();
        let mut download = match opened {
            Some(source) => source,
            None => self.get(&req.url, &PluginBinaryRoute::of(req), &job.cancel, deadline)?,
        };
        if download.content_length > PLUGIN_BINARY_MAX_ARCHIVE {
            return Err(anyhow!("binary archive exceeds 256 MiB"));
        }
        self.update(job, |progress| progress.total_bytes = download.content_length.max(0));
        let mut hasher = Sha256::new();
        let mut written: i64 = 0;
        let mut last: Option<Instant> = None;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            if Self::cancelled(job, deadline) {
                return Err(anyhow!("binary download interrupted"));
            }
            let n = match download.body.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(anyhow!("binary download interrupted")),
            };
            let keep = n.min((PLUGIN_BINARY_MAX_ARCHIVE + 1 - written) as usize);
            archive.write_all(&buf[..keep]).map_err(|_| anyhow!("binary download interrupted"))?;
            hasher.update(&buf[..keep]);
            written += keep as i64;
            if last.is_none_or(|last| last.elapsed() >= Duration::from_millis(250)) {
                last = Some(Instant::now());
                self.update(job, |progress| progress.downloaded_bytes = written);
            }
            if written > PLUGIN_BINARY_MAX_ARCHIVE {
                break;
            }
        }
        drop(download);
        if written > PLUGIN_BINARY_MAX_ARCHIVE {
            return Err(anyhow!("binary archive exceeds 256 MiB"));
        }
        if hex(&hasher.finalize()) != req.sha256 {
            return Err(anyhow!("binary archive SHA256 mismatch"));
        }
        self.update(job, |progress| {
            progress.state = "verifying".into();
            progress.downloaded_bytes = written;
        });
        archive.seek(SeekFrom::Start(0))?;
        let payload = filepath_join(stage, "payload");
        #[allow(unused_mut)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&payload).map_err(|err| path_error("mkdir", &payload, err))?;
        let binary = filepath_join(&payload, &req.executable);
        let cancel = job.cancel.clone();
        let cancelled = move || cancel.load(Ordering::SeqCst) || Instant::now() >= deadline;
        let mut info = extract_plugin_binary(&cancelled, &mut archive, &binary, req)?;
        drop(archive);
        if !req.check_args.is_empty() {
            let request = PluginExecRequest { command: binary.clone(), args: req.check_args.clone(), ..Default::default() };
            let (result, err) = run_plugin_exec(&request, Duration::from_secs(10), &cancelled);
            if err.is_some() || result.exit_code != 0 || result.timed_out || result.cancelled || result.truncated {
                return Err(anyhow!("binary cannot run on this host; version check failed"));
            }
        }
        info.version = req.version.clone();
        info.executable = req.executable.clone();
        info.sha256 = req.sha256.clone();
        info.installed_at = GoTime::now().utc().format_rfc3339_nano();
        write_plugin_binary_json(&payload, "manifest.json", &info)?;

        let st = self.mu.lock();
        if st.closed || cancelled() {
            return Err(anyhow!("binary installation cancelled"));
        }
        let dir = self.directory(owner, &req.id)?;
        match read_plugin_binary_version(&dir, &req.version) {
            Ok(old) => {
                if old.sha256 != req.sha256 || old.binary_sha256 != info.binary_sha256 || old.executable != req.executable {
                    return Err(anyhow!("this version is already installed with a different binary"));
                }
                return select_locked(&dir, &req.version);
            }
            Err(err) if is_not_exist(&err) => {}
            Err(err) => return Err(err),
        }
        let status = self.status_locked(&st, owner, &req.id)?;
        if status.versions.len() >= PLUGIN_BINARY_MAX_VERSIONS {
            return Err(anyhow!("binary version limit reached"));
        }
        let bytes = owner_storage_bytes(&filepath_join(&self.root, owner))?;
        if bytes + info.bytes > PLUGIN_BINARY_PLUGIN_QUOTA {
            return Err(anyhow!("plugin binary storage exceeds 1 GiB"));
        }
        let target = filepath_join(&dir, &req.version);
        std::fs::rename(&payload, &target).map_err(|err| anyhow::Error::new(veer_gocompat::os::LinkError::new("rename", &payload, &target, err)))?;
        sync_plugin_blob_directory(&dir).map_err(|err| path_error("sync", &dir, err))?;
        select_locked(&dir, &req.version)
    }

    /// Go `cancelOwner`: cancels the owner's installs (all, closing the
    /// store) and waits for them.
    pub fn cancel_owner(&self, owner: &str, close_store: bool) {
        let jobs: Vec<Arc<PluginBinaryJob>> = {
            let mut st = self.mu.lock();
            if close_store {
                st.closed = true;
            }
            let prefix = format!("{owner}/");
            st.jobs
                .iter()
                .filter(|(key, _)| close_store || key.starts_with(&prefix))
                .map(|(_, job)| {
                    job.cancel.store(true, Ordering::SeqCst);
                    job.clone()
                })
                .collect()
        };
        for job in jobs {
            while !job.done.wait_timeout(Duration::from_secs(1)) {}
        }
    }
}

/// Go's `filepath.WalkDir` of the owner's storage: the bytes of its files
/// (a symlink anywhere is refused).
fn owner_storage_bytes(root: &str) -> Result<i64> {
    let info = std::fs::symlink_metadata(root).map_err(|err| path_error("lstat", root, err))?;
    if info.file_type().is_symlink() {
        return Err(anyhow!("symbolic link in binary storage"));
    }
    if !info.is_dir() {
        return Ok(info.len() as i64);
    }
    let mut bytes = 0i64;
    for entry in std::fs::read_dir(root).map_err(|err| path_error("open", root, err))? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path().to_string_lossy().into_owned();
        if kind.is_symlink() {
            return Err(anyhow!("symbolic link in binary storage"));
        }
        if kind.is_dir() {
            bytes += owner_storage_bytes(&path)?;
        } else {
            bytes += entry.metadata()?.len() as i64;
        }
    }
    Ok(bytes)
}

/// Go `selectLocked`: `version` (checksum verified) becomes the default,
/// the old default its previous.
fn select_locked(dir: &str, version: &str) -> Result<()> {
    let info = read_plugin_binary_version(dir, version)?;
    if file_sha256(&info.path)? != info.binary_sha256 {
        return Err(anyhow!("installed binary checksum mismatch"));
    }
    let selection = read_plugin_binary_selection(dir)?;
    if selection.version == version {
        return Ok(());
    }
    write_plugin_binary_json(dir, "selected.json", &PluginBinarySelection { version: version.to_string(), previous: selection.version })
}

/// An archive the extraction can read and seek (a zip's directory is at its end).
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

fn valid_archive_path(path: &str) -> bool {
    !(path.is_empty() || veer_gocompat::filepath::clean(path) != *path || path.starts_with('/') || path.contains('\\') || path.starts_with("../"))
}

/// Whether archive member `name` is the executable: `path` exactly or,
/// when `by_base` (an import from a file area, whose layout is the
/// uploader's, with a `path` that names no directory), the first member
/// whose base name is `path`.
fn archive_member_matches(name: &[u8], path: &str, by_base: bool) -> bool {
    name == path.as_bytes() || (by_base && !name.ends_with(b"/") && name.rsplit(|&b| b == b'/').next() == Some(path.as_bytes()))
}

/// One regular, stored or deflated member of a zip archive, without
/// zip64, encryption or links; its size and CRC-32 are checked.
fn read_zip_member(cancelled: &dyn Fn() -> bool, archive: &mut dyn ReadSeek, path: &str, by_base: bool) -> Result<Vec<u8>> {
    let invalid = || anyhow!("invalid zip archive");
    let le16 = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as u64;
    let le32 = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64;
    let len = archive.seek(SeekFrom::End(0))?;
    if len < 22 {
        return Err(invalid());
    }
    let tail_len = len.min(22 + 65535);
    archive.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0u8; tail_len as usize];
    archive.read_exact(&mut tail)?;
    let eocd = (0..=tail.len() - 22).rev().find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]).ok_or_else(invalid)?;
    let (entries, cd_size, cd_offset) = (le16(&tail, eocd + 10), le32(&tail, eocd + 12), le32(&tail, eocd + 16));
    if entries == 0xffff || cd_offset == 0xffff_ffff || cd_size == 0xffff_ffff {
        return Err(anyhow!("zip64 archives are not supported"));
    }
    if cd_offset + cd_size > len || cd_size > 16 << 20 {
        return Err(invalid());
    }
    archive.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    archive.read_exact(&mut cd)?;
    let mut pos = 0usize;
    for _ in 0..entries.min(4096) {
        if cancelled() {
            return Err(anyhow!("context canceled"));
        }
        if pos + 46 > cd.len() || cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(invalid());
        }
        let (made_by, flags, method) = (le16(&cd, pos + 4), le16(&cd, pos + 8), le16(&cd, pos + 10));
        let (crc, compressed, size) = (le32(&cd, pos + 16), le32(&cd, pos + 20), le32(&cd, pos + 24));
        let (name_len, extra_len, comment_len) = (le16(&cd, pos + 28) as usize, le16(&cd, pos + 30) as usize, le16(&cd, pos + 32) as usize);
        let (attributes, local) = (le32(&cd, pos + 38), le32(&cd, pos + 42));
        let name_end = pos + 46 + name_len;
        if name_end > cd.len() {
            return Err(invalid());
        }
        let name = &cd[pos + 46..name_end];
        pos = name_end + extra_len + comment_len;
        if !archive_member_matches(name, path, by_base) {
            continue;
        }
        // Unix hosts store the file type in the high half of the attributes.
        let unix_type = if made_by >> 8 == 3 { (attributes >> 16) & 0o170000 } else { 0 };
        if name.ends_with(b"/") || (unix_type != 0 && unix_type != 0o100000) || flags & 1 != 0 {
            return Err(anyhow!("archive executable must be a regular file of at most 256 MiB"));
        }
        if compressed == 0xffff_ffff || size == 0xffff_ffff {
            return Err(anyhow!("zip64 archives are not supported"));
        }
        if size == 0 || size as i64 > PLUGIN_BINARY_MAX_FILE {
            return Err(anyhow!("archive executable must be a regular file of at most 256 MiB"));
        }
        archive.seek(SeekFrom::Start(local))?;
        let mut header = [0u8; 30];
        archive.read_exact(&mut header)?;
        if header[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(invalid());
        }
        archive.seek(SeekFrom::Start(local + 30 + le16(&header, 26) + le16(&header, 28)))?;
        let raw = (&mut *archive).take(compressed);
        let mut data = Vec::with_capacity(size as usize);
        match method {
            0 => raw.take(size + 1).read_to_end(&mut data)?,
            8 => flate2::read::DeflateDecoder::new(raw).take(size + 1).read_to_end(&mut data).map_err(|_| invalid())?,
            _ => return Err(anyhow!("unsupported zip compression")),
        };
        let mut sum = flate2::Crc::new();
        sum.update(&data);
        if data.len() as u64 != size || sum.sum() as u64 != crc {
            return Err(invalid());
        }
        return Ok(data);
    }
    Err(anyhow!("executable not found in archive"))
}

/// Go `extractPluginBinary`: the executable of `archive` written to
/// `target` (0700), checked to be an ELF of this host.
pub fn extract_plugin_binary(cancelled: &dyn Fn() -> bool, archive: &mut dyn ReadSeek, target: &str, req: &PluginBinaryRequest) -> Result<PluginBinaryInfo> {
    let mut member: Option<Vec<u8>> = None;
    let by_base = !req.file.is_empty() && !req.archive_path.contains('/');
    if req.format == "zip" {
        if !valid_archive_path(&req.archive_path) {
            return Err(anyhow!("invalid executable archive path"));
        }
        member = Some(read_zip_member(cancelled, archive, &req.archive_path, by_base)?);
    }
    let mut reader: Box<dyn Read + '_> = if req.format == "raw" || req.format == "zip" {
        Box::new(archive)
    } else {
        Box::new(flate2::read::MultiGzDecoder::new(archive))
    };
    if req.format == "tar.gz" {
        let path = &req.archive_path;
        if !valid_archive_path(path) {
            return Err(anyhow!("invalid executable archive path"));
        }
        let limited = (&mut reader).take((PLUGIN_BINARY_MAX_FILE + (8 << 20)) as u64);
        let mut tar = tar::Archive::new(limited);
        let mut found = false;
        let entries = tar.entries().map_err(|err| anyhow!("{err}"))?;
        for (count, entry) in entries.enumerate() {
            if count >= 1024 {
                break;
            }
            if cancelled() {
                return Err(anyhow!("context canceled"));
            }
            let mut entry = entry.map_err(|err| anyhow!("{err}"))?;
            if !archive_member_matches(&entry.path_bytes(), path, by_base) {
                continue;
            }
            let size = entry.header().size().unwrap_or(0) as i64;
            if !entry.header().entry_type().is_file() || size <= 0 || size > PLUGIN_BINARY_MAX_FILE {
                return Err(anyhow!("archive executable must be a regular file of at most 256 MiB"));
            }
            let mut data = Vec::with_capacity(size as usize);
            (&mut entry).take((PLUGIN_BINARY_MAX_FILE + 1) as u64).read_to_end(&mut data).map_err(|err| anyhow!("{err}"))?;
            member = Some(data);
            found = true;
            break;
        }
        if !found {
            return Err(anyhow!("executable not found in archive"));
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let mut file = options.open(target).map_err(|err| path_error("open", target, err))?;
    let mut hasher = Sha256::new();
    let n = match member {
        Some(data) => {
            file.write_all(&data)?;
            hasher.update(&data);
            data.len() as i64
        }
        None => {
            let mut n = 0i64;
            let mut buf = vec![0u8; 64 << 10];
            let mut limited = (&mut reader).take((PLUGIN_BINARY_MAX_FILE + 1) as u64);
            loop {
                let read = match limited.read(&mut buf) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(anyhow!("{err}")),
                };
                file.write_all(&buf[..read])?;
                hasher.update(&buf[..read]);
                n += read as i64;
            }
            n
        }
    };
    if n <= 0 || n > PLUGIN_BINARY_MAX_FILE {
        return Err(anyhow!("executable exceeds size limit"));
    }
    if cancelled() {
        return Err(anyhow!("context canceled"));
    }
    file.seek(SeekFrom::Start(0))?;
    check_plugin_binary_elf(&mut file, n)?;
    file.sync_all()?;
    Ok(PluginBinaryInfo { bytes: n, binary_sha256: hex(&hasher.finalize()), ..Default::default() })
}

/// Go's `elf.NewFile` and the host checks of `extractPluginBinary`: an
/// ELF executable or shared object of this host's machine, word size and
/// byte order. The header and its tables are checked as Go's parser does.
fn check_plugin_binary_elf(file: &mut std::fs::File, size: i64) -> Result<()> {
    let not_elf = || anyhow!("core must be a Linux ELF executable");
    let mut header = [0u8; 64];
    let read = file.read(&mut header).map_err(|_| not_elf())?;
    if read < 16 || header[..4] != *b"\x7fELF" {
        return Err(not_elf());
    }
    let class = header[4];
    let data = header[5];
    if !matches!(class, 1 | 2) || !matches!(data, 1 | 2) || header[6] != 1 {
        return Err(not_elf());
    }
    let need = if class == 2 { 64 } else { 52 };
    if read < need {
        return Err(not_elf());
    }
    let u16_at = |at: usize| if data == 1 { u16::from_le_bytes([header[at], header[at + 1]]) } else { u16::from_be_bytes([header[at], header[at + 1]]) };
    let u32_at = |at: usize| {
        let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
        if data == 1 { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) }
    };
    let u64_at = |at: usize| {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&header[at..at + 8]);
        if data == 1 { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) }
    };
    let elf_type = u16_at(16);
    let machine = u16_at(18);
    if u32_at(20) != 1 {
        return Err(not_elf());
    }
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if class == 2 {
        (u64_at(32), u64_at(40), u16_at(54), u16_at(56), u16_at(58), u16_at(60), u16_at(62))
    } else {
        (u64::from(u32_at(28)), u64::from(u32_at(32)), u16_at(42), u16_at(44), u16_at(46), u16_at(48), u16_at(50))
    };
    let size = size as u64;
    let table_fits = |offset: u64, entsize: u16, count: u16, want: u16| count == 0 || (entsize == want && offset.checked_add(u64::from(entsize) * u64::from(count)).is_some_and(|end| end <= size));
    let (ph_want, sh_want) = if class == 2 { (56, 64) } else { (32, 40) };
    if (shoff == 0 && shnum != 0) || (shnum > 0 && shstrndx >= shnum) || !table_fits(phoff, phentsize, phnum, ph_want) || !table_fits(shoff, shentsize, shnum, sh_want) {
        return Err(not_elf());
    }
    // Go's machines by GOARCH.
    let host_machine: Option<u16> = match crate::host_summary::GOARCH {
        "amd64" => Some(62),
        "arm64" => Some(183),
        "arm" => Some(40),
        "386" => Some(3),
        "mips" | "mipsle" | "mips64" | "mips64le" => Some(8),
        "riscv64" => Some(243),
        "ppc64le" => Some(21),
        "s390x" => Some(22),
        "loong64" => Some(258),
        _ => None,
    };
    if host_machine != Some(machine) || !matches!(elf_type, 2 | 3) {
        return Err(anyhow!("core executable architecture does not match this host"));
    }
    let want_class = if matches!(crate::host_summary::GOARCH, "386" | "arm" | "mips" | "mipsle") { 1 } else { 2 };
    let want_data = if matches!(crate::host_summary::GOARCH, "mips" | "mips64" | "s390x") { 2 } else { 1 };
    if class != want_class || data != want_data {
        return Err(anyhow!("core executable word size or byte order does not match this host"));
    }
    Ok(())
}

/// The default fetcher: Go's `http.Client` of the store.
#[derive(Default)]
pub struct HttpsPluginBinaryFetcher {
    /// Extra roots (tests: a local server's certificate).
    pub extra_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// Connect here instead of resolving the host (tests).
    pub connect_to: Option<std::net::SocketAddr>,
}

impl PluginBinaryFetcher for HttpsPluginBinaryFetcher {
    fn get(&self, url: &str, cancel: Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload> {
        https::get(self, url, &PluginBinaryRoute::default(), cancel, deadline)
    }

    fn get_via(&self, url: &str, route: &PluginBinaryRoute, cancel: Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload> {
        https::get(self, url, route, cancel, deadline)
    }
}

mod https {
    //! A streaming HTTPS GET on hyper and rustls (the plugin HTTP client's
    //! stack) on a current-thread runtime owned by the download.

    use std::io::Read;
    use std::net::ToSocketAddrs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, Result};
    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty};
    use hyper_util::rt::TokioIo;

    use super::{validate_plugin_binary_url, HttpsPluginBinaryFetcher, PluginBinaryDownload, PluginBinaryRoute};
    use crate::plugin_control_client::url::{parse_go_url, GoUrl};
    use crate::plugin_control_socket::{new_plugin_control_socket_transport, plugin_control_socket_remote_endpoint, plugin_control_socket_resolve_network, PluginControlSocketConn, PluginControlSocketOpenRequest};

    const REQUEST_FAILED: &str = "binary source request failed";

    struct Body {
        runtime: tokio::runtime::Runtime,
        body: hyper::body::Incoming,
        pending: Bytes,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    }

    impl Read for Body {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            while self.pending.is_empty() {
                if self.cancel.load(Ordering::SeqCst) {
                    return Err(std::io::Error::other("context canceled"));
                }
                let remaining = self.deadline.saturating_duration_since(Instant::now());
                // Short slices so a cancellation is seen while a body stalls.
                let wait = remaining.min(Duration::from_millis(250));
                if remaining.is_zero() {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "context deadline exceeded"));
                }
                let body = &mut self.body;
                match self.runtime.block_on(async { tokio::time::timeout(wait, body.frame()).await }) {
                    Err(_) => continue,
                    Ok(None) => return Ok(0),
                    Ok(Some(Err(err))) => return Err(std::io::Error::other(err.to_string())),
                    Ok(Some(Ok(frame))) => {
                        if let Ok(data) = frame.into_data() {
                            self.pending = data;
                        }
                    }
                }
            }
            let n = buf.len().min(self.pending.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            let _ = self.pending.split_to(n);
            Ok(n)
        }
    }

    fn tls_config(fetcher: &HttpsPluginBinaryFetcher) -> Result<Arc<rustls::ClientConfig>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(crate::plugin_control_client::http::go_system_roots().iter().cloned());
        roots.add_parsable_certificates(fetcher.extra_roots.iter().cloned());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|err| anyhow!("{err}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// A connection over `route`'s interface: the name resolved by the
    /// system's resolvers asked through that interface, as plugin HTTP
    /// requests with an interface do.
    fn connect_via(fetcher: &HttpsPluginBinaryFetcher, host: &str, port: u16, route: &PluginBinaryRoute, deadline: Instant) -> Result<std::net::TcpStream> {
        let transport = new_plugin_control_socket_transport();
        let timeout = || deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(30));
        let open = |network: &str, ip: std::net::IpAddr, port: i64| -> Result<PluginControlSocketConn> {
            let network = plugin_control_socket_resolve_network(network, route.source_ip, Some(ip))?;
            transport.dial(&PluginControlSocketOpenRequest {
                network,
                interface: route.interface.clone(),
                local_ip: route.source_ip,
                remote_ip: Some(ip),
                remote_port: port,
                timeout: timeout(),
                no_delay: true,
                ..Default::default()
            })
        };
        let ips: Vec<std::net::IpAddr> = match (fetcher.connect_to, veer_sys::goip::parse_ip(host.trim_matches(|c| c == '[' || c == ']'))) {
            (Some(addr), _) => vec![addr.ip()],
            (None, Some(ip)) => vec![ip],
            (None, None) => {
                let dial = |network: &str, address: &str| -> Result<PluginControlSocketConn> {
                    let (ip, port) = plugin_control_socket_remote_endpoint(address).ok_or_else(|| anyhow!("DNS resolver address is invalid"))?;
                    if !route.resolvers.is_empty() && !route.resolvers.contains(&(ip, port)) {
                        return Err(anyhow!("DNS resolver {address} is not in resolvers"));
                    }
                    open(if network.starts_with("tcp") { "tcp" } else { "udp" }, ip, port)
                };
                let lookup_deadline = deadline.min(Instant::now() + Duration::from_secs(15));
                let resolver = if route.resolvers.is_empty() {
                    crate::plugin_control_client::dns::GoResolver::system(&dial, lookup_deadline)
                } else {
                    let servers = route.resolvers.iter().map(|(ip, port)| std::net::SocketAddr::new(*ip, *port as u16).to_string()).collect();
                    crate::plugin_control_client::dns::GoResolver::with_servers(&dial, lookup_deadline, servers)
                };
                resolver.lookup_ip("ip", host)?
            }
        };
        let port = fetcher.connect_to.map(|addr| addr.port()).unwrap_or(port);
        let mut last = anyhow!("no addresses");
        for ip in ips {
            if timeout().is_zero() {
                break;
            }
            match open("tcp", ip, port as i64) {
                Ok(PluginControlSocketConn::Tcp(stream)) => return Ok(stream),
                Ok(PluginControlSocketConn::Udp(_)) => last = anyhow!("transport returned a datagram socket"),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    fn source_port(url: &GoUrl) -> Result<u16> {
        match url.port() {
            port if port.is_empty() => Ok(443),
            port => port.parse().map_err(|_| anyhow!("invalid port")),
        }
    }

    /// A connection to the source, or to the proxy on the way to it.
    fn connect(fetcher: &HttpsPluginBinaryFetcher, url: &GoUrl, route: &PluginBinaryRoute, deadline: Instant) -> Result<std::net::TcpStream> {
        let (host, port) = match &route.proxy {
            Some(proxy) => (proxy.host.clone(), proxy.port as u16),
            None => (url.hostname(), source_port(url)?),
        };
        if !route.is_direct() {
            return connect_via(fetcher, &host, port, route, deadline);
        }
        let addrs: Vec<std::net::SocketAddr> = match fetcher.connect_to.filter(|_| route.proxy.is_none()) {
            Some(addr) => vec![addr],
            None => (host.as_str(), port).to_socket_addrs()?.collect(),
        };
        let mut last = anyhow!("no addresses");
        for addr in addrs {
            let timeout = deadline.saturating_duration_since(Instant::now()).min(Duration::from_secs(30));
            if timeout.is_zero() {
                break;
            }
            match std::net::TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(err) => last = err.into(),
            }
        }
        Err(last)
    }

    /// One request: the response, or why it failed.
    fn send(
        fetcher: &HttpsPluginBinaryFetcher,
        runtime: &tokio::runtime::Runtime,
        tls: &Arc<rustls::ClientConfig>,
        url: &GoUrl,
        route: &PluginBinaryRoute,
        deadline: Instant,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        let stream = connect(fetcher, url, route, deadline).map_err(|err| match &route.proxy {
            Some(proxy) => anyhow!("proxy {}: {err:#}", proxy.address()),
            None => err,
        })?;
        stream.set_nonblocking(true)?;
        let host = url.hostname();
        let port = source_port(url)?;
        let proxy = route.proxy.clone();
        let request = hyper::Request::builder()
            .method("GET")
            .uri(url.request_uri())
            .header("Host", url.host.as_str())
            .header("User-Agent", "Veer-plugin-binaries")
            .header("Accept-Encoding", "gzip")
            .body(Empty::<Bytes>::new())
            .map_err(|err| anyhow!("{err}"))?;
        let tls = tls.clone();
        runtime.block_on(async move {
            let deadline = tokio::time::Instant::from_std(deadline);
            let exchange = async {
                let mut tcp = tokio::net::TcpStream::from_std(stream)?;
                if let Some(proxy) = &proxy {
                    proxy.open(&mut tcp, &host, port as i64).await?;
                }
                let name = rustls::pki_types::ServerName::try_from(host).map_err(|err| anyhow!("{err}"))?;
                let tls_stream = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(tls).connect(name, tcp)).await.map_err(|_| anyhow!("TLS handshake timeout"))??;
                let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls_stream)).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok::<_, anyhow::Error>(sender.send_request(request).await?)
            };
            match tokio::time::timeout_at(deadline, exchange).await {
                Err(_) => Err(anyhow!("context deadline exceeded")),
                Ok(result) => result,
            }
        })
    }

    /// Go `get` with the store's client: redirects (at most 4, each URL
    /// checked), the status, Go's transparent gzip.
    pub fn get(fetcher: &HttpsPluginBinaryFetcher, raw: &str, route: &PluginBinaryRoute, cancel: Arc<AtomicBool>, deadline: Instant) -> Result<PluginBinaryDownload> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let tls = tls_config(fetcher)?;
        let mut url = parse_go_url(raw).map_err(|_| anyhow!("{REQUEST_FAILED}"))?;
        let mut requests = 0;
        loop {
            // Through an interface or a proxy the cause helps (the exit is
            // down, its resolvers fail, the proxy wants a password); the URL
            // never carries a secret, and the error no credentials.
            let response = send(fetcher, &runtime, &tls, &url, route, deadline).map_err(|err| match (route.is_direct(), &route.proxy) {
                (true, None) => anyhow!("{REQUEST_FAILED}"),
                (true, Some(_)) => anyhow!("{REQUEST_FAILED}: {err:#}"),
                (false, _) => anyhow!("{REQUEST_FAILED} through {}: {err:#}", route.interface),
            })?;
            requests += 1;
            let status = response.status().as_u16();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = response.headers().get("location").and_then(|value| value.to_str().ok()) {
                    let next = parse_go_url(location).map(|reference| url.resolve_reference(&reference)).map_err(|_| anyhow!("{REQUEST_FAILED}"))?;
                    // Go's CheckRedirect: fail at the fifth redirect; each
                    // target must pass validatePluginBinaryURL.
                    if requests >= 5 || validate_plugin_binary_url(&next.to_go_string()).is_err() {
                        return Err(anyhow!("{REQUEST_FAILED}"));
                    }
                    url = next;
                    continue;
                }
            }
            if status != 200 {
                return Err(anyhow!("binary source returned HTTP {status}"));
            }
            let gzip = response.headers().get("content-encoding").is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
            let content_length = if gzip {
                -1
            } else {
                response.headers().get("content-length").and_then(|value| value.to_str().ok()).and_then(|value| value.parse::<i64>().ok()).unwrap_or(-1)
            };
            let body = Body { runtime, body: response.into_body(), pending: Bytes::new(), cancel, deadline };
            let body: Box<dyn Read + Send> = if gzip { Box::new(flate2::read::GzDecoder::new(body)) } else { Box::new(body) };
            return Ok(PluginBinaryDownload { body, content_length });
        }
    }
}

impl PluginControlHost {
    /// Go `managedBinaryStore`: the registry's store, opened on first use.
    pub fn managed_binary_store(&self, api: &str) -> HostResult<Arc<PluginBinaryStore>> {
        let registry = self.managed_process_registry(api)?;
        let mut st = registry.mu.lock();
        if st.closed {
            throwf!("{api}: process registry is closed");
        }
        if let Some(store) = &st.binaries {
            return Ok(store.clone());
        }
        let cfg = self.cfg();
        match new_plugin_binary_store(cfg.as_deref(), Arc::downgrade(&registry)) {
            Ok(store) => {
                st.binaries = Some(store.clone());
                Ok(store)
            }
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// The sources of cores are fixed, a proxy is not: it must be where the
    /// plugin may send HTTP.
    fn require_binary_proxy_access(&self, req: &PluginBinaryRequest) -> HostResult<()> {
        const API: &str = "process.binaryInstall";
        let Some(proxy) = PluginBinaryRoute::of(req).proxy else {
            return Ok(());
        };
        let ip = veer_sys::goip::parse_ip(&proxy.host);
        let name = if ip.is_some() { "" } else { proxy.host.as_str() };
        let policy = crate::plugin_control_net::require_net_endpoint_access(self, "http", &req.interface, name, ip, proxy.port, API)?;
        if ip.is_none() && !policy.allows_any_ip() {
            throwf!("{API}: the proxy must be given by its address to be checked against remote_cidrs");
        }
        Ok(())
    }

    /// Go `processBinaryInstall`.
    pub fn process_binary_install(&self, call: &FunctionCall) -> HostResult<Value> {
        let store = self.managed_binary_store("process.binaryInstall")?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let data = match json::marshal(&obj.export()) {
            Ok(data) if data.len() <= 8192 => data,
            _ => throwf!("invalid binary request"),
        };
        let mut req = PluginBinaryRequest::default();
        let mut decoder = Decoder::new(&data[..]);
        decoder.disallow_unknown_fields();
        if decoder.decode(&mut req).is_err() {
            throwf!("invalid binary request");
        }
        if let Err(err) = validate_plugin_binary_request(&req) {
            throwf!("process.binaryInstall: {err:#}");
        }
        // A download over one interface goes where the plugin may send HTTP,
        // and its DNS servers where it may send DNS.
        if !req.interface.is_empty() {
            crate::plugin_control_net::require_net_access(self, "http", &req.interface, "process.binaryInstall")?;
        }
        self.require_binary_proxy_access(&req)?;
        if !req.resolvers.is_empty() {
            self.require_permission("net.dns")?;
            crate::plugin_control_net::require_net_access(self, "dns", &req.interface, "process.binaryInstall")?;
            for (ip, port) in PluginBinaryRoute::of(&req).resolvers {
                crate::plugin_control_net::require_net_endpoint_access(self, "dns", &req.interface, "", Some(ip), port, "process.binaryInstall")?;
            }
        }
        // A local import: a file of the plugin's file areas, opened now so
        // the plugin may delete it as soon as this returns.
        let mut source = None;
        if !req.file.is_empty() {
            let (info, file) = match self.plugin_file_open(&req.file) {
                Ok(opened) => opened,
                Err(err) => throwf!("process.binaryInstall: file {}: {err:#}", req.file),
            };
            if !req.sha256.is_empty() && !veer_gocompat::strings::to_lower(&req.sha256).eq(&info.sha256) {
                throwf!("process.binaryInstall: file SHA256 does not match");
            }
            req.sha256 = info.sha256.clone();
            source = Some(PluginBinaryDownload { body: Box::new(file), content_length: info.bytes });
        }
        let (id, version) = (req.id.clone(), req.version.clone());
        let status = match store.install_from(self.plugin().id(), req, source) {
            Ok(status) => status,
            Err(err) => throwf!("process.binaryInstall: {err:#}"),
        };
        self.binary_audit("process.binaryInstall", "started", &id, &version);
        Ok(hv::to_value(plugin_binary_status_value(&status)))
    }

    /// Go `processBinaryStatus`.
    pub fn process_binary_status(&self, call: &FunctionCall) -> HostResult<Value> {
        let store = self.managed_binary_store("process.binaryStatus")?;
        let id = self.process_id_arg(call)?;
        match store.status(self.plugin().id(), &id) {
            Ok(status) => Ok(hv::to_value(plugin_binary_status_value(&status))),
            Err(err) => throwf!("process.binaryStatus: {err:#}"),
        }
    }

    /// Go `processBinarySelect`.
    pub fn process_binary_select(&self, call: &FunctionCall) -> HostResult<Value> {
        let store = self.managed_binary_store("process.binarySelect")?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let id = self.required_string_object_field(&obj, "id")?;
        let version = self.required_string_object_field(&obj, "version")?;
        let status = match store.select(self.plugin().id(), &id, &version) {
            Ok(status) => status,
            Err(err) => throwf!("process.binarySelect: {err:#}"),
        };
        self.binary_audit("process.binarySelect", "success", &id, &version);
        Ok(hv::to_value(plugin_binary_status_value(&status)))
    }

    /// Go `processBinaryRemove`.
    pub fn process_binary_remove(&self, call: &FunctionCall) -> HostResult<Value> {
        let store = self.managed_binary_store("process.binaryRemove")?;
        let obj = self.required_object_arg(call, 0, "request")?;
        let id = self.required_string_object_field(&obj, "id")?;
        let version = self.required_string_object_field(&obj, "version")?;
        let status = match store.remove(self.plugin().id(), &id, &version) {
            Ok(status) => status,
            Err(err) => throwf!("process.binaryRemove: {err:#}"),
        };
        self.binary_audit("process.binaryRemove", "success", &id, &version);
        Ok(hv::to_value(plugin_binary_status_value(&status)))
    }

    fn binary_audit(&self, api: &str, outcome: &str, id: &str, version: &str) {
        crate::plugin_control_exec::pending::record_plugin_audit(
            self.db().as_ref(),
            self.plugin().id(),
            api,
            "control",
            outcome,
            [("id".to_string(), GoValue::String(id.to_string())), ("version".to_string(), GoValue::String(version.to_string()))].into_iter().collect(),
        );
    }
}

#[cfg(test)]
mod tests;
