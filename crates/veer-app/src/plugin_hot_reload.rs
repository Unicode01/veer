//! Port of internal/app/plugin_hot_reload.go: the applied snapshot of the
//! plugins directory the daemon runs plugins from, the fingerprints that
//! detect drift between it and the configured directory, the per-plugin
//! update list, and the manual apply (all or a selection) with its
//! rollback.
//!
//! The fingerprint text follows Go's line for line (it is shown in the API
//! and compared across restarts): `root=.`, then per entry of a lexical
//! depth-first walk `path=<rel> mode=<Go FileMode> ...` with the content
//! hash of files up to 16 MiB.
//!
//! The drift check runs off the request path, as Go's goroutine did, on a
//! thread of its own; `plugin_catalog_scan_running` coalesces starts.
//! Locks: `plugin_catalog_update` (Go `pluginCatalogUpdateMu`) is taken
//! before `state` (Go `mu`); neither is held across a reconcile.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;
use veer_gocompat::log;
use veer_gocompat::strings::to_lower;
use veer_gocompat::time::{GoDuration, GoTime};

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::edition;
use crate::model::{Config, LoadedPlugin, PluginCatalog, PluginCatalogHotReload, PluginCatalogUpdate};
use crate::plugin_builtin::{linked_plugins_fingerprint, write_linked_plugins};
use crate::plugin_catalog_watch::{open_plugin_catalog_watcher, plugin_catalog_watch_healthy, plugin_catalog_watch_take_change, PluginCatalogWatcher};
use crate::plugin_paths::path_within_root;
use crate::plugin_runtime::{load_plugin_catalog, plugin_id_matches, reserved_builtin_plugin_id, PLUGIN_OBJECT_MAX_SIZE, PLUGIN_STATUS_ERROR};
use crate::procmgr::{PluginCatalogState, PmState, ProcessManager, PLUGIN_CATALOG_DRIFT_CHECK_EVERY};

#[cfg(test)]
mod tests;

/// Go `pluginHotReloadContentHashMaxBytes`: bigger files are fingerprinted
/// by size and mtime.
pub const PLUGIN_HOT_RELOAD_CONTENT_HASH_MAX_BYTES: i64 = PLUGIN_OBJECT_MAX_SIZE;

/// Go `pluginCatalogFullScanEvery`.
pub const PLUGIN_CATALOG_FULL_SCAN_EVERY: GoDuration = GoDuration::from_secs(30);

pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS: &str = "success";
pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR: &str = "error";
pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_PARTIAL: &str = "partial";
pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_UNCHANGED: &str = "unchanged";
pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_PENDING: &str = "update_available";

pub const PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL: &str = "manual";

pub const PLUGIN_CATALOG_SNAPSHOT_ATTEMPTS: usize = 3;
pub const PLUGIN_CATALOG_SNAPSHOT_PREFIX: &str = "veer-plugin-catalog-";

pub const PLUGIN_CATALOG_UPDATE_ADDED: &str = "added";
pub const PLUGIN_CATALOG_UPDATE_MODIFIED: &str = "modified";
pub const PLUGIN_CATALOG_UPDATE_REMOVED: &str = "removed";

/// With a working directory watch the catalog is scanned after a change, at
/// most every `PLUGIN_CATALOG_DRIFT_CHECK_EVERY`, and otherwise only every
/// `PLUGIN_CATALOG_DRIFT_SAFETY_EVERY`. Without one it is scanned every
/// `PLUGIN_CATALOG_DRIFT_CHECK_EVERY`.
pub const PLUGIN_CATALOG_DRIFT_SAFETY_EVERY: GoDuration = GoDuration::from_secs(5 * 60);
pub const PLUGIN_CATALOG_WATCH_RETRY_EVERY: GoDuration = GoDuration::from_secs(60);

// ---- file metadata as Go sees it ----

/// What Go's `os.FileInfo` gives the fingerprint and its cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCatalogFileInfo {
    /// Go `FileMode` bits (type bits and permissions).
    pub mode: u32,
    pub size: i64,
    /// Go `ModTime().UnixNano()`.
    pub mtime_ns: i64,
    /// Go `os.SameFile` identity (device, inode); None where the platform
    /// has none to offer.
    pub identity: Option<(u64, u64)>,
}

const GO_MODE_DIR: u32 = 1 << 31;
const GO_MODE_SYMLINK: u32 = 1 << 27;
const GO_MODE_DEVICE: u32 = 1 << 26;
const GO_MODE_NAMED_PIPE: u32 = 1 << 25;
const GO_MODE_SOCKET: u32 = 1 << 24;
#[cfg_attr(not(unix), allow(dead_code))]
const GO_MODE_SETUID: u32 = 1 << 23;
#[cfg_attr(not(unix), allow(dead_code))]
const GO_MODE_SETGID: u32 = 1 << 22;
const GO_MODE_CHAR_DEVICE: u32 = 1 << 21;
#[cfg_attr(not(unix), allow(dead_code))]
const GO_MODE_STICKY: u32 = 1 << 20;
const GO_MODE_TYPE: u32 = GO_MODE_DIR | GO_MODE_SYMLINK | GO_MODE_NAMED_PIPE | GO_MODE_SOCKET | GO_MODE_DEVICE | GO_MODE_CHAR_DEVICE | (1 << 19);

impl PluginCatalogFileInfo {
    /// Go's `FileInfo` of `os.Lstat`.
    pub fn from_metadata(meta: &std::fs::Metadata) -> PluginCatalogFileInfo {
        let mtime_ns = meta
            .modified()
            .ok()
            .map(|time| match time.duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_nanos() as i64,
                Err(err) => -(err.duration().as_nanos() as i64),
            })
            .unwrap_or(0);
        PluginCatalogFileInfo { mode: go_file_mode(meta), size: meta.len() as i64, mtime_ns, identity: file_identity(meta) }
    }

    pub fn is_dir(&self) -> bool {
        self.mode & GO_MODE_DIR != 0
    }

    pub fn is_symlink(&self) -> bool {
        self.mode & GO_MODE_SYMLINK != 0
    }

    pub fn is_regular(&self) -> bool {
        self.mode & GO_MODE_TYPE == 0
    }

    /// Go `FileMode.Perm()`.
    pub fn perm(&self) -> u32 {
        self.mode & 0o777
    }

    /// Go `FileMode.String()`.
    pub fn mode_string(&self) -> String {
        go_file_mode_string(self.mode)
    }
}

#[cfg(unix)]
fn go_file_mode(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    let raw = meta.mode();
    let mut mode = raw & 0o777;
    match raw & libc_s_ifmt() {
        0o060000 => mode |= GO_MODE_DEVICE,
        0o020000 => mode |= GO_MODE_DEVICE | GO_MODE_CHAR_DEVICE,
        0o040000 => mode |= GO_MODE_DIR,
        0o010000 => mode |= GO_MODE_NAMED_PIPE,
        0o120000 => mode |= GO_MODE_SYMLINK,
        0o140000 => mode |= GO_MODE_SOCKET,
        _ => {}
    }
    for (bit, go_bit) in [(0o2000, GO_MODE_SETGID), (0o4000, GO_MODE_SETUID), (0o1000, GO_MODE_STICKY)] {
        if raw & bit != 0 {
            mode |= go_bit;
        }
    }
    mode
}

#[cfg(unix)]
const fn libc_s_ifmt() -> u32 {
    0o170000
}

/// Go's FileMode on Windows: read-only or read-write, directories with
/// the execute bits, symlinks by their reparse tag.
#[cfg(not(unix))]
fn go_file_mode(meta: &std::fs::Metadata) -> u32 {
    let mut mode = if meta.permissions().readonly() { 0o444 } else { 0o666 };
    if meta.file_type().is_symlink() {
        mode |= GO_MODE_SYMLINK;
    } else if meta.is_dir() {
        mode |= GO_MODE_DIR | 0o111;
    }
    mode
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_identity(_meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Go `FileMode.String()`.
/// RIIR-NEEDS(gocompat): veer-gocompat's os has no FileMode yet.
pub fn go_file_mode_string(mode: u32) -> String {
    const LETTERS: &[u8] = b"dalTLDpSugct?";
    let mut out = String::with_capacity(16);
    for (i, letter) in LETTERS.iter().enumerate() {
        if mode & (1 << (31 - i)) != 0 {
            out.push(*letter as char);
        }
    }
    if out.is_empty() {
        out.push('-');
    }
    for (i, letter) in b"rwxrwxrwx".iter().enumerate() {
        out.push(if mode & (1 << (8 - i)) != 0 { *letter as char } else { '-' });
    }
    out
}

fn lstat(path: &str) -> std::io::Result<PluginCatalogFileInfo> {
    std::fs::symlink_metadata(path).map(|meta| PluginCatalogFileInfo::from_metadata(&meta))
}

fn path_error(op: &str, path: &str, err: &std::io::Error) -> anyhow::Error {
    anyhow!("{}", veer_gocompat::os::path_error(op, path, err))
}

/// Go `os.ReadDir`: the entry names in byte order.
fn read_dir_names(path: &str) -> std::result::Result<Vec<String>, anyhow::Error> {
    let entries = std::fs::read_dir(path).map_err(|err| path_error("open", path, &err))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| path_error("readdirent", path, &err))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// Paths with one separator: `/` (Windows hands out both; the daemon's
/// Linux paths are unchanged).
fn slash(path: String) -> String {
    if cfg!(unix) {
        return path;
    }
    let mut out = path.replace(std::path::MAIN_SEPARATOR, "/");
    while out.len() > 2 && out[1..].contains("//") {
        out = format!("{}{}", &out[..1], out[1..].replace("//", "/"));
    }
    out
}

fn join(a: &str, b: &str) -> String {
    slash(crate::plugin_control_runtime::pending::filepath_join(a, b))
}

fn abs(path: &str) -> Result<String> {
    crate::plugin_control_runtime::pending::filepath_abs(path).map(slash)
}

fn eval_symlinks(path: &str) -> Result<String> {
    crate::plugin_control_runtime::pending::filepath_eval_symlinks(path).map(slash)
}

/// Go `filepath.Dir`.
fn filepath_dir(path: &str) -> String {
    if cfg!(unix) {
        return veer_gocompat::filepath::dir(path);
    }
    match std::path::Path::new(path).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_string_lossy().into_owned(),
        _ => ".".to_string(),
    }
}

/// Path equality (Windows: either separator).
fn same_path(a: &str, b: &str) -> bool {
    if cfg!(unix) {
        return a == b;
    }
    a.replace('\\', "/").trim_end_matches('/') == b.replace('\\', "/").trim_end_matches('/')
}

/// Go `filepath.Base`.
fn filepath_base(path: &str) -> String {
    if cfg!(unix) {
        return veer_gocompat::filepath::base(path);
    }
    let trimmed = path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return if path.is_empty() { ".".to_string() } else { "/".to_string() };
    }
    match trimmed.rfind(['/', '\\']) {
        Some(i) => trimmed[i + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// Go `filepath.Rel` for paths beneath `root` (both absolute and clean).
fn rel(root: &str, path: &str) -> Option<String> {
    if path == root {
        return Some(".".to_string());
    }
    let rest = path.strip_prefix(root)?;
    let rest = rest.strip_prefix(['/', '\\']).or_else(|| if root.ends_with(['/', '\\']) { Some(rest) } else { None })?;
    Some(rest.replace('\\', "/"))
}

/// Go `filepath.Rel` (general; the symlink targets of a snapshot copy).
fn rel_general(base: &str, target: &str) -> Option<String> {
    let base_parts: Vec<&str> = base.split(['/', '\\']).filter(|part| !part.is_empty()).collect();
    let target_parts: Vec<&str> = target.split(['/', '\\']).filter(|part| !part.is_empty()).collect();
    let common = base_parts.iter().zip(target_parts.iter()).take_while(|(a, b)| a == b).count();
    let mut parts: Vec<&str> = Vec::new();
    for _ in common..base_parts.len() {
        parts.push("..");
    }
    parts.extend(&target_parts[common..]);
    if parts.is_empty() {
        return Some(".".to_string());
    }
    Some(parts.join("/"))
}

// ---- fingerprints ----

/// How a catalog scan treats files whose size and mtime did not change
/// (Go `pluginCatalogScanMode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PluginCatalogScanMode {
    /// Trusts them, hashing everything every
    /// [`PLUGIN_CATALOG_FULL_SCAN_EVERY`]; used while the tree is not watched.
    #[default]
    Auto,
    /// Hashes everything: a watched change may keep a file's size and mtime
    /// (`cp -p`).
    Full,
    /// Trusts them: the safety scan of a watched tree, whose content changes
    /// the watch reports.
    TrustStat,
}

/// Go `pluginCatalogCachedFile`.
#[derive(Debug, Clone)]
pub struct PluginCatalogCachedFile {
    pub info: PluginCatalogFileInfo,
    pub sum: String,
}

/// Go `pluginCatalogFingerprintCache`: used only for update discovery.
/// Snapshots and candidate validation always hash content without it,
/// including same-size, same-mtime edits.
#[derive(Debug, Default)]
pub struct PluginCatalogFingerprintCache {
    pub files: BTreeMap<String, PluginCatalogCachedFile>,
    pub full_scan_at: GoTime,
}

fn same_file(a: &PluginCatalogFileInfo, b: &PluginCatalogFileInfo) -> bool {
    // Go os.SameFile; without an identity (Windows) the path decides.
    a.identity == b.identity
}

impl PluginCatalogFingerprintCache {
    /// Go `fingerprint`.
    pub fn fingerprint(&mut self, root: &str, now: GoTime, mode: PluginCatalogScanMode) -> (String, Option<anyhow::Error>) {
        let full = mode == PluginCatalogScanMode::Full
            || self.full_scan_at.is_zero()
            || (mode == PluginCatalogScanMode::Auto && now.sub(&self.full_scan_at) >= PLUGIN_CATALOG_FULL_SCAN_EVERY);
        let mut files: BTreeMap<String, PluginCatalogCachedFile> = BTreeMap::new();
        let previous = &self.files;
        let (fingerprint, err) = build_plugin_directory_fingerprint_with_hasher(root, &mut |path: &str, info: &PluginCatalogFileInfo| {
            if let Some(cached) = previous.get(path) {
                if !full
                    && same_file(&cached.info, info)
                    && cached.info.mode == info.mode
                    && cached.info.size == info.size
                    && cached.info.mtime_ns == info.mtime_ns
                {
                    files.insert(path.to_string(), cached.clone());
                    return Ok(cached.sum.clone());
                }
            }
            let sum = crate::plugin_object::sha256_file(path)?;
            files.insert(path.to_string(), PluginCatalogCachedFile { info: info.clone(), sum: sum.clone() });
            Ok(sum)
        });
        self.files = files;
        if err.is_some() {
            self.full_scan_at = GoTime::default();
        } else if full {
            self.full_scan_at = now;
        }
        (fingerprint, err)
    }
}

/// Go `buildPluginCatalogFingerprint`.
pub fn build_plugin_catalog_fingerprint(cfg: Option<&Config>) -> (String, Option<anyhow::Error>) {
    match cfg {
        Some(cfg) if cfg.plugins_enabled() && edition::PLUGIN_HOST => build_plugin_directory_fingerprint(&normalize_plugins_dir(&cfg.plugins_dir)),
        Some(cfg) if cfg.plugins_enabled() => (linked_plugins_fingerprint(), None),
        _ => ("plugins-disabled".to_string(), None),
    }
}

/// Go `buildPluginDirectoryFingerprint`: every file hashed.
pub fn build_plugin_directory_fingerprint(root: &str) -> (String, Option<anyhow::Error>) {
    build_plugin_directory_fingerprint_with_hasher(root, &mut |path: &str, _: &PluginCatalogFileInfo| crate::plugin_object::sha256_file(path))
}

struct FingerprintWalk<'a> {
    hash: Sha256,
    first_err: Option<anyhow::Error>,
    abs_root: String,
    hash_file: &'a mut dyn FnMut(&str, &PluginCatalogFileInfo) -> Result<String>,
    /// The lines hashed (tests).
    record: Option<Vec<String>>,
}

impl FingerprintWalk<'_> {
    fn line(&mut self, text: String) {
        self.hash.update(text.as_bytes());
        self.hash.update(b"\n");
        if let Some(record) = self.record.as_mut() {
            record.push(text);
        }
    }

    fn note(&mut self, err: anyhow::Error) {
        if self.first_err.is_none() {
            self.first_err = Some(err);
        }
    }

    /// Go's `filepath.WalkDir` callback for one entry, then (for a
    /// directory it did not skip) its children in name order.
    fn walk(&mut self, path: &str, is_dir_entry: bool) {
        let rel_path = if path == self.abs_root {
            ".".to_string()
        } else {
            match rel(&self.abs_root, path) {
                Some(value) => value,
                None => path.replace('\\', "/"),
            }
        };
        if rel_path != "." {
            let info = match lstat(path) {
                Ok(info) => info,
                Err(err) => {
                    let err = path_error("lstat", path, &err);
                    self.line(format!("info-error path={rel_path} err={err:#}"));
                    self.note(err);
                    return;
                }
            };
            let mode = info.mode_string();
            if is_dir_entry {
                self.line(format!("path={rel_path} mode={mode} type=dir"));
            } else if info.is_symlink() {
                self.line(format!("path={rel_path} mode={mode} type=symlink"));
                match std::fs::read_link(path) {
                    Err(err) => {
                        let err = path_error("readlink", path, &err);
                        self.line(format!("symlink-error path={rel_path} err={err:#}"));
                        self.note(err);
                    }
                    Ok(target) => self.line(format!("symlink-target path={rel_path} target={}", target.to_string_lossy())),
                }
            } else if info.is_regular() {
                self.line(format!("path={rel_path} mode={mode} size={} type=file", info.size));
                if info.size > PLUGIN_HOT_RELOAD_CONTENT_HASH_MAX_BYTES {
                    self.line(format!(
                        "content-skip path={rel_path} reason=size>{PLUGIN_HOT_RELOAD_CONTENT_HASH_MAX_BYTES} mtime={}",
                        info.mtime_ns
                    ));
                } else {
                    match (self.hash_file)(path, &info) {
                        Err(err) => {
                            self.line(format!("content-error path={rel_path} err={err:#}"));
                            self.note(err);
                        }
                        Ok(sum) => self.line(format!("content-sha256 path={rel_path} sha256={sum}")),
                    }
                }
            } else {
                self.line(format!("path={rel_path} mode={mode} size={} mtime={} type=other", info.size, info.mtime_ns));
            }
        }
        if !is_dir_entry {
            return;
        }
        let names = match read_dir_names(path) {
            Ok(names) => names,
            Err(err) => {
                // Go's second callback for a directory that cannot be read:
                // it is skipped.
                self.line(format!("walk-error path={rel_path} err={err:#}"));
                self.note(err);
                return;
            }
        };
        for name in names {
            let child = join(path, &name);
            let is_dir = std::fs::symlink_metadata(&child).map(|meta| meta.is_dir()).unwrap_or(false);
            self.walk(&child, is_dir);
        }
    }
}

/// Go `buildPluginDirectoryFingerprintWithHasher`: the fingerprint, and
/// the first error met (the fingerprint is still returned with it).
pub fn build_plugin_directory_fingerprint_with_hasher(
    root: &str,
    hash_file: &mut dyn FnMut(&str, &PluginCatalogFileInfo) -> Result<String>,
) -> (String, Option<anyhow::Error>) {
    let (fingerprint, err, _) = fingerprint_walk(root, hash_file, false);
    (fingerprint, err)
}

/// The text a fingerprint hashes, line by line (tests and diagnostics).
pub fn plugin_directory_fingerprint_lines(root: &str) -> Vec<String> {
    fingerprint_walk(root, &mut |path: &str, _: &PluginCatalogFileInfo| crate::plugin_object::sha256_file(path), true).2
}

fn fingerprint_walk(
    root: &str,
    hash_file: &mut dyn FnMut(&str, &PluginCatalogFileInfo) -> Result<String>,
    record: bool,
) -> (String, Option<anyhow::Error>, Vec<String>) {
    let (fingerprint, err, lines) = fingerprint_walk_inner(root, hash_file, record);
    (fingerprint, err, lines.unwrap_or_default())
}

fn fingerprint_walk_inner(
    root: &str,
    hash_file: &mut dyn FnMut(&str, &PluginCatalogFileInfo) -> Result<String>,
    record: bool,
) -> (String, Option<anyhow::Error>, Option<Vec<String>>) {
    let abs_root = match abs(root) {
        Ok(path) => path,
        Err(err) => return (format!("plugins-dir-error:{root}:{err:#}"), Some(err), None),
    };
    let mut walk = FingerprintWalk { hash: Sha256::new(), first_err: None, abs_root: abs_root.clone(), hash_file, record: record.then(Vec::new) };
    walk.line("root=.".to_string());
    let info = match lstat(&abs_root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            walk.line("missing".to_string());
            return (hex(walk.hash), None, walk.record);
        }
        Err(err) => {
            let err = path_error("lstat", &abs_root, &err);
            walk.line(format!("root-error={err:#}"));
            return (hex(walk.hash), Some(err), walk.record);
        }
        Ok(info) => info,
    };
    if !info.is_dir() {
        let err = anyhow!("plugins_dir {} is not a directory", quote(root));
        walk.line(format!("not-dir mode={} size={} mtime={}", info.mode_string(), info.size, info.mtime_ns));
        return (hex(walk.hash), Some(err), walk.record);
    }
    walk.walk(&abs_root, true);
    let first_err = walk.first_err.take();
    (hex(walk.hash), first_err, walk.record)
}

fn hex(hash: Sha256) -> String {
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

// ---- snapshots ----

/// Whether `dir` is named like a private copy of the plugins directory.
pub fn is_plugin_catalog_snapshot(dir: &str) -> bool {
    filepath_base(dir).starts_with(PLUGIN_CATALOG_SNAPSHOT_PREFIX)
}

/// Go `snapshotPluginCatalogDirectory`: a private copy of the plugins
/// directory, with the plugins linked into this binary added, whose
/// fingerprint did not change while it was made (up to
/// three attempts). Returns the directory and fingerprint, and the error
/// with the fingerprint Go reported alongside it.
pub fn snapshot_plugin_catalog_directory(cfg: Option<&Config>) -> (String, String, Option<anyhow::Error>) {
    let Some(cfg) = cfg.filter(|cfg| cfg.plugins_enabled()) else {
        return (String::new(), "plugins-disabled".to_string(), None);
    };
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..PLUGIN_CATALOG_SNAPSHOT_ATTEMPTS {
        let (before, err) = build_plugin_catalog_fingerprint(Some(cfg));
        if let Some(err) = err {
            return (String::new(), before, Some(err));
        }
        let dir = match veer_gocompat::os::mkdir_temp("", PLUGIN_CATALOG_SNAPSHOT_PREFIX) {
            Ok(dir) => dir,
            Err(err) => return (String::new(), before, Some(anyhow!("create plugin catalog snapshot: {err}"))),
        };
        let root = normalize_plugins_dir(&cfg.plugins_dir);
        let copied = if edition::PLUGIN_HOST { copy_plugin_catalog_directory(&root, &dir) } else { Ok(()) };
        if let Err(err) = copied.and_then(|()| write_linked_plugins(&dir)) {
            let _ = remove_plugin_catalog_snapshot(&dir);
            return (String::new(), before, Some(err));
        }
        let (after, err) = build_plugin_catalog_fingerprint(Some(cfg));
        if let Some(err) = err {
            let _ = remove_plugin_catalog_snapshot(&dir);
            return (String::new(), after, Some(err));
        }
        if before == after {
            return (dir, after, None);
        }
        let _ = remove_plugin_catalog_snapshot(&dir);
        last_err = Some(anyhow!("plugin directory changed while creating snapshot"));
    }
    (String::new(), String::new(), last_err)
}

/// Go `copyPluginCatalogDirectory`: the tree beneath `root` copied into
/// `destination` (modes and mtimes kept; symlinks re-pointed into the copy,
/// refused when they leave the root).
pub fn copy_plugin_catalog_directory(root: &str, destination: &str) -> Result<()> {
    let abs_root = abs(root).map_err(|err| anyhow!("resolve plugin source directory: {err:#}"))?;
    let info = match lstat(&abs_root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(anyhow!("inspect plugin source directory: {:#}", path_error("lstat", &abs_root, &err))),
        Ok(info) => info,
    };
    if !info.is_dir() {
        return Err(anyhow!("plugins_dir {} is not a directory", quote(root)));
    }
    let real_root = eval_symlinks(&abs_root).map_err(|err| anyhow!("resolve plugin source directory: {err:#}"))?;
    copy_walk(&real_root, &real_root, destination, true)
}

fn copy_walk(real_root: &str, source_path: &str, destination: &str, is_dir: bool) -> Result<()> {
    let rel_path = rel(real_root, source_path).ok_or_else(|| anyhow!("Rel: can't make {source_path} relative to {real_root}"))?;
    let target_path = if rel_path == "." { destination.to_string() } else { join(destination, &rel_path) };
    let info = lstat(source_path).map_err(|err| path_error("lstat", source_path, &err))?;
    if is_dir {
        if rel_path != "." {
            veer_gocompat::os::mkdir_all(&target_path, 0o700).map_err(|err| anyhow!("{err}"))?;
            chmod(&target_path, info.perm())?;
        }
        for name in read_dir_names(source_path)? {
            let child = join(source_path, &name);
            let child_is_dir = std::fs::symlink_metadata(&child).map(|meta| meta.is_dir()).unwrap_or(false);
            copy_walk(real_root, &child, destination, child_is_dir)?;
        }
        return Ok(());
    }
    if info.is_symlink() {
        let real_target = eval_symlinks(source_path).map_err(|err| anyhow!("resolve plugin symlink {rel_path}: {err:#}"))?;
        if !path_within_root(real_root, &real_target) {
            return Err(anyhow!("plugin symlink {rel_path} escapes plugin root"));
        }
        let target_rel = rel(real_root, &real_target).ok_or_else(|| anyhow!("Rel: can't make {real_target} relative to {real_root}"))?;
        let staged_target = if target_rel == "." { destination.to_string() } else { join(destination, &target_rel) };
        let parent = filepath_dir(&target_path);
        let link_target = rel_general(&parent, &staged_target).ok_or_else(|| anyhow!("Rel: can't make {staged_target} relative to {parent}"))?;
        return symlink(&link_target, &target_path);
    }
    if info.is_regular() {
        return copy_plugin_catalog_file(source_path, &target_path, info.perm());
    }
    Err(anyhow!("plugin path {rel_path} has unsupported mode {}", info.mode_string()))
}

#[cfg(unix)]
fn symlink(target: &str, link: &str) -> Result<()> {
    std::os::unix::fs::symlink(target, link).map_err(|err| anyhow!("{}", veer_gocompat::os::LinkError::new("symlink", target, link, err)))
}

#[cfg(not(unix))]
fn symlink(target: &str, link: &str) -> Result<()> {
    std::os::windows::fs::symlink_file(target, link).map_err(|err| anyhow!("{}", veer_gocompat::os::LinkError::new("symlink", target, link, err)))
}

#[cfg(unix)]
fn chmod(path: &str, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| path_error("chmod", path, &err))
}

#[cfg(not(unix))]
fn chmod(path: &str, mode: u32) -> Result<()> {
    let mut permissions = std::fs::metadata(path).map_err(|err| path_error("chmod", path, &err))?.permissions();
    permissions.set_readonly(mode & 0o200 == 0);
    std::fs::set_permissions(path, permissions).map_err(|err| path_error("chmod", path, &err))
}

/// Go `copyPluginCatalogFile`.
pub fn copy_plugin_catalog_file(source_path: &str, target_path: &str, mode: u32) -> Result<()> {
    let mut source = std::fs::File::open(source_path).map_err(|err| path_error("open", source_path, &err))?;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut target = options.open(target_path).map_err(|err| path_error("open", target_path, &err))?;
    std::io::copy(&mut source, &mut target).map_err(|err| path_error("write", target_path, &err))?;
    drop(target);
    chmod(target_path, mode)?;
    let modified = std::fs::metadata(source_path).map_err(|err| path_error("stat", source_path, &err))?.modified().map_err(|err| path_error("stat", source_path, &err))?;
    let file = std::fs::OpenOptions::new().write(true).open(target_path).or_else(|_| std::fs::File::open(target_path)).map_err(|err| path_error("chtimes", target_path, &err))?;
    file.set_times(std::fs::FileTimes::new().set_accessed(modified).set_modified(modified)).map_err(|err| path_error("chtimes", target_path, &err))
}

/// Go `removePluginCatalogSnapshot`: only snapshot directories inside the
/// temporary directory are removed.
pub fn remove_plugin_catalog_snapshot(dir: &str) -> Result<()> {
    let dir = go_trim_space(dir);
    if dir.is_empty() || !is_plugin_catalog_snapshot(dir) {
        return Ok(());
    }
    let abs_temp = abs(&std::env::temp_dir().to_string_lossy())?;
    let abs_dir = abs(dir)?;
    if !path_within_root(&abs_temp, &abs_dir) || abs_dir == abs_temp {
        return Err(anyhow!("refuse to remove plugin snapshot outside temporary directory"));
    }
    match std::fs::remove_dir_all(&abs_dir) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(path_error("unlinkat", &abs_dir, &err)),
        _ => Ok(()),
    }
}

/// Go `pluginCatalogConfigForDir`.
pub fn plugin_catalog_config_for_dir(cfg: Option<&Config>, dir: &str) -> Config {
    let mut out = cfg.cloned().unwrap_or_default();
    out.plugins_dir = dir.to_string();
    out
}

fn enabled_config_for_dir(dir: &str) -> Config {
    Config { plugins_dir: dir.to_string(), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() }
}

// ---- updates ----

/// Go `pluginCatalogUpdatesBetweenDirs`: per plugin source of the applied
/// and detected directories, what changed (paired by source, then by id),
/// sorted by plugin id.
pub fn plugin_catalog_updates_between_dirs(applied_dir: &str, detected_dir: &str) -> Vec<PluginCatalogUpdate> {
    let applied = external_plugins_by_source_in_dir(applied_dir);
    let detected = external_plugins_by_source_in_dir(detected_dir);
    let mut paired_applied: BTreeSet<String> = BTreeSet::new();
    let mut paired_detected: BTreeSet<String> = BTreeSet::new();
    let mut updates: Vec<PluginCatalogUpdate> = Vec::with_capacity(applied.len() + detected.len());

    for (source, current) in &applied {
        let Some(candidate) = detected.get(source) else { continue };
        paired_applied.insert(source.clone());
        paired_detected.insert(source.clone());
        if current.source_fingerprint == candidate.source_fingerprint {
            continue;
        }
        updates.push(new_plugin_catalog_update(Some(current), Some(candidate)));
    }

    let mut detected_by_id: BTreeMap<String, &LoadedPlugin> = BTreeMap::new();
    for (source, plugin) in &detected {
        if paired_detected.contains(source) {
            continue;
        }
        detected_by_id.entry(plugin.id().to_string()).or_insert(plugin);
    }
    for (source, current) in &applied {
        if paired_applied.contains(source) {
            continue;
        }
        let Some(candidate) = detected_by_id.get(current.id()) else { continue };
        paired_applied.insert(source.clone());
        paired_detected.insert(candidate.source.clone());
        updates.push(new_plugin_catalog_update(Some(current), Some(candidate)));
    }

    for (source, current) in &applied {
        if !paired_applied.contains(source) {
            updates.push(new_plugin_catalog_update(Some(current), None));
        }
    }
    for (source, candidate) in &detected {
        if !paired_detected.contains(source) {
            updates.push(new_plugin_catalog_update(None, Some(candidate)));
        }
    }
    updates.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
    updates
}

/// Go `newPluginCatalogUpdate`.
pub fn new_plugin_catalog_update(current: Option<&LoadedPlugin>, candidate: Option<&LoadedPlugin>) -> PluginCatalogUpdate {
    let mut update = PluginCatalogUpdate::default();
    if let Some(current) = current {
        update.plugin_id = current.id().to_string();
        update.source = current.source.clone();
        update.name = current.plugin_manifest__name.clone();
        update.kind = current.plugin_manifest__kind.clone();
        update.applied_version = current.plugin_manifest__version.clone();
        update.applied_source = current.source.clone();
    }
    if let Some(candidate) = candidate {
        if update.plugin_id.is_empty() {
            update.plugin_id = candidate.id().to_string();
        }
        update.source = candidate.source.clone();
        update.name = candidate.plugin_manifest__name.clone();
        update.kind = candidate.plugin_manifest__kind.clone();
        update.detected_version = candidate.plugin_manifest__version.clone();
        update.detected_source = candidate.source.clone();
    }
    update.change = match (current, candidate) {
        (None, _) => PLUGIN_CATALOG_UPDATE_ADDED,
        (_, None) => PLUGIN_CATALOG_UPDATE_REMOVED,
        _ => PLUGIN_CATALOG_UPDATE_MODIFIED,
    }
    .to_string();
    update
}

/// Go `externalPluginsBySourceInDir`.
pub fn external_plugins_by_source_in_dir(dir: &str) -> BTreeMap<String, LoadedPlugin> {
    let mut plugins = BTreeMap::new();
    if go_trim_space(dir).is_empty() {
        return plugins;
    }
    for plugin in load_plugin_catalog(Some(&enabled_config_for_dir(dir))).plugins {
        if plugin.builtin || go_trim_space(&plugin.source).is_empty() {
            continue;
        }
        plugins.insert(plugin.source.clone(), plugin);
    }
    plugins
}

/// Go `clonePluginCatalogUpdates` (nil when empty).
pub fn clone_plugin_catalog_updates(updates: &[PluginCatalogUpdate]) -> Vec<PluginCatalogUpdate> {
    updates.to_vec()
}

/// Go `normalizePluginCatalogUpdateSelection`: the selected plugin ids,
/// each with a pending update, de-duplicated and sorted.
pub fn normalize_plugin_catalog_update_selection(plugin_ids: &[String], updates: &[PluginCatalogUpdate]) -> Result<Vec<String>> {
    let available: BTreeSet<&str> = updates.iter().map(|update| update.plugin_id.as_str()).collect();
    let mut selected: Vec<String> = Vec::with_capacity(plugin_ids.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for raw in plugin_ids {
        let id = go_trim_space(&to_lower(raw)).to_string();
        if !plugin_id_matches(&id) || reserved_builtin_plugin_id(&id) {
            return Err(anyhow!("invalid plugin update id {}", quote(raw)));
        }
        if !available.contains(id.as_str()) {
            return Err(anyhow!("plugin {} has no pending update", quote(&id)));
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        selected.push(id);
    }
    if selected.is_empty() {
        return Err(anyhow!("select at least one pending plugin update"));
    }
    selected.sort();
    Ok(selected)
}

/// Go `pluginCatalogDirectChild`: `root/source` for a source naming a
/// direct child.
pub fn plugin_catalog_direct_child(root: &str, source: &str) -> Result<String> {
    let source = go_trim_space(source);
    if source.is_empty() || source == "." || filepath_base(source) != source {
        return Err(anyhow!("invalid plugin source {}", quote(source)));
    }
    let abs_root = abs(root)?;
    let path = join(&abs_root, source);
    let abs_path = abs(&path)?;
    if !same_path(&filepath_dir(&abs_path), &abs_root) || !path_within_root(&abs_root, &abs_path) {
        return Err(anyhow!("plugin source {} escapes catalog root", quote(source)));
    }
    Ok(abs_path)
}

/// Go `mergeSelectedPluginCatalogUpdates`: a new snapshot of the applied
/// directory with the selected plugins replaced (or removed) from the
/// detected one, and its fingerprint.
pub fn merge_selected_plugin_catalog_updates(applied_dir: &str, detected_dir: &str, updates: &[PluginCatalogUpdate], selected: &[String]) -> Result<(String, String)> {
    if go_trim_space(applied_dir).is_empty() {
        return Err(anyhow!("applied plugin catalog snapshot is unavailable; select all pending updates"));
    }
    let (merged_dir, _, err) = snapshot_plugin_catalog_directory(Some(&enabled_config_for_dir(applied_dir)));
    if let Some(err) = err {
        return Err(anyhow!("snapshot applied plugin catalog: {err:#}"));
    }
    let fail = |err: anyhow::Error| -> Result<(String, String)> {
        let _ = remove_plugin_catalog_snapshot(&merged_dir);
        Err(err)
    };
    let mut update_by_id: BTreeMap<&str, &PluginCatalogUpdate> = BTreeMap::new();
    for update in updates {
        update_by_id.insert(&update.plugin_id, update);
    }
    for id in selected {
        let Some(update) = update_by_id.get(id.as_str()) else {
            return fail(anyhow!("plugin {} has no pending update", quote(id)));
        };
        if !update.applied_source.is_empty() {
            let target = match plugin_catalog_direct_child(&merged_dir, &update.applied_source) {
                Ok(target) => target,
                Err(err) => return fail(err),
            };
            if let Err(err) = remove_all(&target) {
                return fail(anyhow!("remove applied plugin {id}: {err:#}"));
            }
        }
        if update.detected_source.is_empty() {
            continue;
        }
        let source = match plugin_catalog_direct_child(detected_dir, &update.detected_source) {
            Ok(source) => source,
            Err(err) => return fail(err),
        };
        let target = match plugin_catalog_direct_child(&merged_dir, &update.detected_source) {
            Ok(target) => target,
            Err(err) => return fail(err),
        };
        if let Err(err) = remove_all(&target) {
            return fail(anyhow!("replace plugin {id}: {err:#}"));
        }
        if let Err(err) = veer_gocompat::os::mkdir_all(&target, 0o700) {
            return fail(anyhow!("prepare plugin {id}: {err}"));
        }
        if let Err(err) = copy_plugin_catalog_directory(&source, &target) {
            return fail(anyhow!("copy plugin {id}: {err:#}"));
        }
    }
    let (fingerprint, err) = build_plugin_directory_fingerprint(&merged_dir);
    if let Some(err) = err {
        return fail(anyhow!("fingerprint merged plugin catalog: {err:#}"));
    }
    Ok((merged_dir, fingerprint))
}

/// Go `os.RemoveAll`.
fn remove_all(path: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(path_error("lstat", path, &err)),
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path).map_err(|err| path_error("unlinkat", path, &err)),
        Ok(_) => std::fs::remove_file(path).map_err(|err| path_error("unlinkat", path, &err)),
    }
}

/// Go `pluginCatalogValidationError`: the plugins a candidate catalog
/// failed to load, sorted.
pub fn plugin_catalog_validation_error(catalog: &PluginCatalog) -> Result<()> {
    let mut issues: Vec<String> = Vec::new();
    for plugin in catalog.plugins.iter() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ERROR {
            continue;
        }
        let message = go_trim_space(&plugin.error);
        let message = if message.is_empty() { "validation failed" } else { message };
        issues.push(format!("{}: {message}", plugin.id()));
    }
    if issues.is_empty() {
        return Ok(());
    }
    issues.sort();
    Err(anyhow!("plugin catalog validation failed: {}", issues.join("; ")))
}

/// Go `pluginCatalogHotReloadTime`.
pub fn plugin_catalog_hot_reload_time(value: &GoTime) -> String {
    if value.is_zero() {
        return String::new();
    }
    value.utc().format_rfc3339_nano()
}

/// Go `pluginCatalogFingerprintShortHash`.
pub fn plugin_catalog_fingerprint_short_hash(value: &str) -> String {
    let value = go_trim_space(value);
    if value.len() <= 12 {
        return value.to_string();
    }
    value[..12].to_string()
}

// ---- where the running catalog is read from ----

/// Go `pluginCatalogSource`: where the running catalog is read from.
#[derive(Debug, Clone, Default)]
pub struct PluginCatalogSource {
    /// The configuration with plugins_dir pointing at the applied
    /// snapshot, when there is one.
    pub cfg: Config,
    /// The configured plugins directory the catalog reports.
    pub source_dir: String,
    /// Nothing changes cfg's plugin directory under the process: it is the
    /// applied snapshot, which only the update monitor's apply replaces, or
    /// external plugins are off. A configured directory read in place (a
    /// process manager without a snapshot) is not.
    pub fixed: bool,
}

/// Go `appliedPluginCatalogSource` (`pm` is Go's possibly nil receiver).
pub fn applied_plugin_catalog_source(pm: Option<&ProcessManager>, fallback: Option<&Config>) -> PluginCatalogSource {
    let base = pm.and_then(|pm| pm.cfg.as_deref()).or(fallback);
    let mut out = base.cloned().unwrap_or_default();
    let mut source = PluginCatalogSource { source_dir: normalize_plugins_dir(&out.plugins_dir), ..Default::default() };
    let mut disable_external_plugins = false;
    if let Some(pm) = pm {
        let guard = pm.state.lock();
        let state = &guard.plugin_catalog;
        if !state.plugin_catalog_source_dir.is_empty() {
            source.source_dir = state.plugin_catalog_source_dir.clone();
        }
        if !state.plugin_catalog_applied_dir.is_empty() {
            out.plugins_dir = state.plugin_catalog_applied_dir.clone();
            source.fixed = true;
        } else if out.plugins_enabled()
            && state.plugin_catalog_last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR
            && !state.plugin_catalog_last_check_error.is_empty()
        {
            disable_external_plugins = true;
        }
    }
    if disable_external_plugins {
        out.plugins_enabled_setting = Some(Box::new(false));
        out.plugins_dataplane_setting = Some(Box::new(false));
    }
    if !out.plugins_enabled() {
        source.fixed = true;
    }
    source.cfg = out;
    source
}

/// Go `pluginCatalogConfigForProcess`: the applied snapshot's config for a
/// process manager, `fallback` without one.
pub fn plugin_catalog_config_for_process(pm: Option<&ProcessManager>, fallback: Option<&Config>) -> Option<Config> {
    match pm {
        None => fallback.cloned(),
        Some(pm) => Some(pm.applied_plugin_catalog_config(fallback).0),
    }
}

impl PluginCatalogState {
    /// Go `pluginCatalogWatchLocked`: the watch on `root`, opened when there
    /// is none, it follows another directory, or it stopped seeing changes.
    /// An open that fails is retried after
    /// [`PLUGIN_CATALOG_WATCH_RETRY_EVERY`].
    pub fn plugin_catalog_watch_locked(&mut self, root: &str, now: &GoTime) -> Option<Arc<PluginCatalogWatcher>> {
        let watch = self.plugin_catalog_watch.clone();
        if let Some(watch) = &watch {
            if watch.root == root && watch.healthy() {
                return Some(watch.clone());
            }
        }
        if !self.plugin_catalog_watch_open_at.is_zero() && now.sub(&self.plugin_catalog_watch_open_at) < PLUGIN_CATALOG_WATCH_RETRY_EVERY {
            return watch;
        }
        self.plugin_catalog_watch_open_at = now.clone();
        if let Some(watch) = watch {
            watch.close();
            self.plugin_catalog_watch = None;
        }
        let opened = Arc::new(open_plugin_catalog_watcher(root).ok()?);
        self.plugin_catalog_watch = Some(opened.clone());
        Some(opened)
    }
}

impl PmState {
    /// Go `shouldCheckPluginCatalogDriftLocked` (`cfg` is the process
    /// manager's).
    pub fn should_check_plugin_catalog_drift_locked(&mut self, cfg: Option<&Config>, now: GoTime) -> bool {
        let Some(cfg) = cfg else { return false };
        if !edition::PLUGIN_HOST || !cfg.plugins_enabled() || self.plugin_catalog.plugin_catalog_scan_running {
            return false;
        }
        let now = if now.is_zero() { GoTime::now() } else { now };
        let state = &mut self.plugin_catalog;
        let watch = state.plugin_catalog_watch_locked(&normalize_plugins_dir(&cfg.plugins_dir), &now);
        if state.plugin_catalog_check_at.is_zero() {
            let _ = plugin_catalog_watch_take_change(watch.as_deref());
            return true;
        }
        let since = now.sub(&state.plugin_catalog_check_at);
        if !plugin_catalog_watch_healthy(watch.as_deref()) {
            return since >= PLUGIN_CATALOG_DRIFT_CHECK_EVERY;
        }
        if since < PLUGIN_CATALOG_DRIFT_CHECK_EVERY {
            return false;
        }
        if plugin_catalog_watch_take_change(watch.as_deref()) {
            // A watched change may keep a file's size and mtime (cp -p),
            // which the incremental fingerprint would trust: hash everything.
            state.plugin_catalog_scan_mode = PluginCatalogScanMode::Full;
            return true;
        }
        if since >= PLUGIN_CATALOG_DRIFT_SAFETY_EVERY {
            state.plugin_catalog_scan_mode = PluginCatalogScanMode::TrustStat;
            return true;
        }
        false
    }
}

impl ProcessManager {
    /// Go `initializePluginCatalogSnapshot`: the first applied snapshot.
    /// When it fails, external plugins stay disabled until a manual reload
    /// succeeds.
    pub fn initialize_plugin_catalog_snapshot(&self) {
        let source_dir = normalize_plugins_dir(self.cfg.as_deref().map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
        let (dir, fingerprint, err) = snapshot_plugin_catalog_directory(self.cfg.as_deref());
        let now = GoTime::now();
        {
            let mut st = self.state.lock();
            let state = &mut st.plugin_catalog;
            state.plugin_catalog_source_dir = source_dir;
            state.plugin_catalog_applied_dir = dir;
            state.plugin_catalog_applied_fingerprint = fingerprint.clone();
            state.plugin_catalog_detected_fingerprint = fingerprint;
            state.plugin_catalog_pending_updates = Vec::new();
            state.plugin_catalog_check_at = now;
            state.plugin_catalog_last_check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS.to_string();
            state.plugin_catalog_last_check_error = String::new();
            if let Some(err) = &err {
                state.plugin_catalog_last_check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR.to_string();
                state.plugin_catalog_last_check_error = format!("{err:#}");
            }
        }
        self.invalidate_plugin_catalog_cache();
        if let Some(err) = err {
            log::printf!(
                "plugin update monitor: initialize applied snapshot failed; external plugins remain disabled until a manual reload succeeds: {err:#}"
            );
        }
    }

    /// Go `cleanupPluginCatalogSnapshot`: the applied snapshot removed (at
    /// shutdown).
    pub fn cleanup_plugin_catalog_snapshot(&self) {
        let _update = self.plugin_catalog_update.lock();
        let dir = std::mem::take(&mut self.state.lock().plugin_catalog.plugin_catalog_applied_dir);
        self.invalidate_plugin_catalog_cache();
        if let Err(err) = remove_plugin_catalog_snapshot(&dir) {
            log::printf!("plugin update monitor: clean applied snapshot: {err:#}");
        }
    }

    /// Go `appliedPluginCatalogConfig`: the config for the applied snapshot
    /// and the configured directory.
    pub fn applied_plugin_catalog_config(&self, fallback: Option<&Config>) -> (Config, String) {
        let source = applied_plugin_catalog_source(Some(self), fallback);
        (source.cfg, source.source_dir)
    }

    /// Go `closePluginCatalogWatch`.
    pub fn close_plugin_catalog_watch(&self) {
        let watch = self.state.lock().plugin_catalog.plugin_catalog_watch.take();
        if let Some(watch) = watch {
            watch.close();
        }
    }

    /// Go `startPluginCatalogDriftCheck`: a drift check in the background,
    /// unless one runs or the manager is shutting down.
    pub fn start_plugin_catalog_drift_check(self: &Arc<Self>) {
        {
            let mut st = self.state.lock();
            if st.shutting_down || st.plugin_catalog.plugin_catalog_scan_running {
                return;
            }
            st.plugin_catalog.plugin_catalog_scan_running = true;
        }
        let pm = self.clone();
        let spawned = std::thread::Builder::new().name("plugin-catalog-scan".to_string()).spawn(move || {
            struct Done(Arc<ProcessManager>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.state.lock().plugin_catalog.plugin_catalog_scan_running = false;
                }
            }
            let done = Done(pm);
            done.0.detect_plugin_catalog_drift();
        });
        if spawned.is_err() {
            self.state.lock().plugin_catalog.plugin_catalog_scan_running = false;
        }
    }

    /// Go `detectPluginCatalogDrift`: compares the plugins directory with
    /// the applied snapshot and records the pending updates. It never
    /// loads code. Reports whether an update is available.
    pub fn detect_plugin_catalog_drift(&self) -> bool {
        let mut update = self.plugin_catalog_update.lock();
        if self.state.lock().shutting_down {
            return false;
        }
        let mode = std::mem::take(&mut self.state.lock().plugin_catalog.plugin_catalog_scan_mode);
        let (next, err) = match self.cfg.as_deref() {
            Some(cfg) if cfg.plugins_enabled() => {
                update.plugin_catalog_scan_cache.fingerprint(&normalize_plugins_dir(&cfg.plugins_dir), GoTime::now(), mode)
            }
            _ => ("plugins-disabled".to_string(), None),
        };
        let now = GoTime::now();
        let mut check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS;
        let mut check_error = String::new();
        if let Some(err) = &err {
            check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR;
            check_error = format!("{err:#}");
        }
        let (applied, applied_dir, source_dir, previous_detected, previous_updates) = {
            let st = self.state.lock();
            let state = &st.plugin_catalog;
            (
                go_trim_space(&state.plugin_catalog_applied_fingerprint).to_string(),
                state.plugin_catalog_applied_dir.clone(),
                state.plugin_catalog_source_dir.clone(),
                go_trim_space(&state.plugin_catalog_detected_fingerprint).to_string(),
                clone_plugin_catalog_updates(&state.plugin_catalog_pending_updates),
            )
        };
        if applied.is_empty() {
            {
                let mut st = self.state.lock();
                let state = &mut st.plugin_catalog;
                state.plugin_catalog_applied_fingerprint = next.clone();
                state.plugin_catalog_detected_fingerprint = next;
                state.plugin_catalog_pending_updates = Vec::new();
                state.plugin_catalog_check_at = now;
                state.plugin_catalog_last_check_result = check_result.to_string();
                state.plugin_catalog_last_check_error = check_error;
            }
            if let Some(err) = err {
                log::printf!("plugin update monitor: catalog fingerprint scan issue: {err:#}");
            }
            return false;
        }
        let mut updates = previous_updates;
        if err.is_none() {
            if next == applied {
                updates = Vec::new();
            } else if next != previous_detected || applied != update.plugin_catalog_compared_applied {
                updates = Vec::new();
                if !applied_dir.is_empty() && !source_dir.is_empty() {
                    updates = plugin_catalog_updates_between_dirs(&applied_dir, &source_dir);
                }
            }
            update.plugin_catalog_compared_applied = applied.clone();
        }
        let update_available = !updates.is_empty();
        if update_available && err.is_none() {
            check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_PENDING;
        } else if !update_available && err.is_none() {
            check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_UNCHANGED;
        }
        let shutting_down = {
            let mut st = self.state.lock();
            let state = &mut st.plugin_catalog;
            state.plugin_catalog_detected_fingerprint = next.clone();
            state.plugin_catalog_pending_updates = updates;
            state.plugin_catalog_check_at = now;
            state.plugin_catalog_last_check_result = check_result.to_string();
            state.plugin_catalog_last_check_error = check_error;
            st.shutting_down
        };
        drop(update);
        if let Some(err) = err {
            log::printf!("plugin update monitor: catalog fingerprint scan issue: {err:#}");
        }
        if shutting_down || !update_available {
            return false;
        }
        if next != previous_detected {
            log::printf!("plugin update monitor: plugin catalog update detected; waiting for manual apply");
        }
        true
    }

    /// Go `applyPluginCatalogUpdate`: every pending update.
    pub fn apply_plugin_catalog_update(&self) -> Result<()> {
        self.apply_plugin_catalog_update_selection(None)
    }

    /// Go `applyPluginCatalogUpdateSelection`: a new snapshot (or, with a
    /// selection that leaves updates out, the applied one with the selected
    /// plugins merged in), validated with registration, applied with a full
    /// reconcile; on failure the previous snapshot is restored and
    /// reconciled again. `None` is Go's nil selection (everything).
    pub fn apply_plugin_catalog_update_selection(&self, plugin_ids: Option<&[String]>) -> Result<()> {
        let mut update = self.plugin_catalog_update.lock();
        update.plugin_catalog_scan_cache = PluginCatalogFingerprintCache::default();
        update.plugin_catalog_compared_applied.clear();

        let (detected_dir, detected_fingerprint, err) = snapshot_plugin_catalog_directory(self.cfg.as_deref());
        let (previous_dir, previous_fingerprint) = {
            let mut st = self.state.lock();
            let state = &mut st.plugin_catalog;
            let previous = (state.plugin_catalog_applied_dir.clone(), state.plugin_catalog_applied_fingerprint.clone());
            state.plugin_catalog_detected_fingerprint = detected_fingerprint.clone();
            state.plugin_catalog_check_at = GoTime::now();
            match &err {
                Some(err) => {
                    state.plugin_catalog_last_check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR.to_string();
                    state.plugin_catalog_last_check_error = format!("{err:#}");
                }
                None => {
                    state.plugin_catalog_last_check_result = PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS.to_string();
                    state.plugin_catalog_last_check_error.clear();
                }
            }
            previous
        };
        if let Some(err) = err {
            self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, Some(&err));
            return Err(err);
        }

        let updates = plugin_catalog_updates_between_dirs(&previous_dir, &detected_dir);
        self.state.lock().plugin_catalog.plugin_catalog_pending_updates = clone_plugin_catalog_updates(&updates);

        let mut selected: Vec<String> = Vec::new();
        if let Some(plugin_ids) = plugin_ids {
            match normalize_plugin_catalog_update_selection(plugin_ids, &updates) {
                Ok(ids) => selected = ids,
                Err(err) => {
                    let _ = remove_plugin_catalog_snapshot(&detected_dir);
                    self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, Some(&err));
                    return Err(err);
                }
            }
        }

        let mut candidate_dir = detected_dir.clone();
        let mut candidate_fingerprint = detected_fingerprint.clone();
        if plugin_ids.is_some() && selected.len() < updates.len() {
            match merge_selected_plugin_catalog_updates(&previous_dir, &detected_dir, &updates, &selected) {
                Ok((dir, fingerprint)) => {
                    candidate_dir = dir;
                    candidate_fingerprint = fingerprint;
                }
                Err(err) => {
                    let _ = remove_plugin_catalog_snapshot(&detected_dir);
                    self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, Some(&err));
                    return Err(err);
                }
            }
        }
        let cleanup_candidates = || {
            if candidate_dir != detected_dir {
                let _ = remove_plugin_catalog_snapshot(&candidate_dir);
            }
            let _ = remove_plugin_catalog_snapshot(&detected_dir);
        };

        let candidate_cfg = plugin_catalog_config_for_dir(self.cfg.as_deref(), &candidate_dir);
        let validation_catalog = crate::plugin_control_runtime::pending::load_plugin_catalog_with_control_registration_and_state(Some(&candidate_cfg), self.db.as_ref());
        if let Err(err) = plugin_catalog_validation_error(&validation_catalog) {
            cleanup_candidates();
            self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, Some(&err));
            return Err(err);
        }

        {
            let mut st = self.state.lock();
            st.plugin_catalog.plugin_catalog_applied_dir = candidate_dir.clone();
            st.plugin_catalog.plugin_catalog_applied_fingerprint = candidate_fingerprint;
        }
        self.invalidate_plugin_catalog_cache();

        if let (_, Err(apply_err)) = self.reconcile_plugins_for_runtime_with_error() {
            {
                let mut st = self.state.lock();
                st.plugin_catalog.plugin_catalog_applied_dir = previous_dir;
                st.plugin_catalog.plugin_catalog_applied_fingerprint = previous_fingerprint;
            }
            self.invalidate_plugin_catalog_cache();
            let mut apply_err = apply_err;
            if let (_, Err(rollback_err)) = self.reconcile_plugins_for_runtime_with_error() {
                apply_err = anyhow!("{apply_err:#}; rollback previous plugin catalog: {rollback_err:#}");
            }
            cleanup_candidates();
            self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, Some(&apply_err));
            self.request_redistribute_workers(GoDuration(0));
            return Err(apply_err);
        }

        if let Err(err) = remove_plugin_catalog_snapshot(&previous_dir) {
            log::printf!("plugin update monitor: clean previous applied snapshot: {err:#}");
        }
        let remaining = plugin_catalog_updates_between_dirs(&candidate_dir, &detected_dir);
        {
            let mut st = self.state.lock();
            let state = &mut st.plugin_catalog;
            state.plugin_catalog_detected_fingerprint = detected_fingerprint;
            state.plugin_catalog_last_check_result =
                if remaining.is_empty() { PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS } else { PLUGIN_CATALOG_HOT_RELOAD_RESULT_PENDING }.to_string();
            state.plugin_catalog_pending_updates = remaining;
        }
        if candidate_dir != detected_dir {
            let _ = remove_plugin_catalog_snapshot(&detected_dir);
        }
        drop(update);
        self.mark_plugin_catalog_reload_completed(PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL, None);
        self.request_redistribute_workers(GoDuration(0));
        Ok(())
    }

    /// Go `markPluginCatalogReloadCompleted`.
    pub fn mark_plugin_catalog_reload_completed(&self, source: &str, err: Option<&anyhow::Error>) {
        let mut source = go_trim_space(&to_lower(source)).to_string();
        if source.is_empty() {
            source = PLUGIN_CATALOG_HOT_RELOAD_SOURCE_MANUAL.to_string();
        }
        let (result, err_text) = match err {
            Some(err) => (PLUGIN_CATALOG_HOT_RELOAD_RESULT_PARTIAL, format!("{err:#}")),
            None => (PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS, String::new()),
        };
        let mut st = self.state.lock();
        let state = &mut st.plugin_catalog;
        state.plugin_catalog_last_reload_at = GoTime::now();
        state.plugin_catalog_last_reload_source = source;
        state.plugin_catalog_last_reload_result = result.to_string();
        state.plugin_catalog_last_reload_error = err_text;
    }

    /// Go `snapshotPluginCatalogHotReloadStatus`: the `hot_reload` part of
    /// the catalog the API serves.
    pub fn snapshot_plugin_catalog_hot_reload_status(&self) -> PluginCatalogHotReload {
        let enabled = edition::PLUGIN_HOST && self.cfg.as_deref().is_some_and(|cfg| cfg.plugins_enabled());
        let st = self.state.lock();
        let state = &st.plugin_catalog;
        let applied = go_trim_space(&state.plugin_catalog_applied_fingerprint).to_string();
        let detected = go_trim_space(&state.plugin_catalog_detected_fingerprint).to_string();
        PluginCatalogHotReload {
            enabled,
            check_interval_ms: PLUGIN_CATALOG_DRIFT_CHECK_EVERY.0 / 1_000_000,
            update_available: !state.plugin_catalog_pending_updates.is_empty(),
            last_check_at: plugin_catalog_hot_reload_time(&state.plugin_catalog_check_at),
            last_check_result: state.plugin_catalog_last_check_result.clone(),
            last_check_error: state.plugin_catalog_last_check_error.clone(),
            last_reload_at: plugin_catalog_hot_reload_time(&state.plugin_catalog_last_reload_at),
            last_reload_source: state.plugin_catalog_last_reload_source.clone(),
            last_reload_result: state.plugin_catalog_last_reload_result.clone(),
            last_reload_error: state.plugin_catalog_last_reload_error.clone(),
            catalog_fingerprint: applied.clone(),
            fingerprint_short_hash: plugin_catalog_fingerprint_short_hash(&applied),
            applied_fingerprint: applied.clone(),
            applied_fingerprint_short_hash: plugin_catalog_fingerprint_short_hash(&applied),
            detected_fingerprint: detected.clone(),
            detected_fingerprint_short_hash: plugin_catalog_fingerprint_short_hash(&detected),
            updates: GoSlice::appended(clone_plugin_catalog_updates(&state.plugin_catalog_pending_updates)),
        }
    }
}
