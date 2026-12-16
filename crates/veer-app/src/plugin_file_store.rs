//! Plugin file areas (`control.files`, control.files.v1): plain files a
//! plugin declares in its manifest, uploaded and read as raw HTTP bodies
//! (`/api/plugins/{id}/files/...`, api/plugin_files.rs) and through the
//! `files.*` host methods; no JSON, no Base64, nothing in SQLite.
//!
//! Layout under `<plugins_dir>.veer-state/files/`:
//!
//! * `<plugin>/objects/<sha256>`: the data, immutable, named by its digest;
//! * `<plugin>/areas/<area>/<name>`: a pointer (the JSON file info);
//! * `.staging/<id>`: uploads in flight (cleared when the store opens).
//!
//! A write streams into staging while hashing, then renames the data to its
//! object and atomically replaces the pointer; objects no pointer names are
//! removed afterwards (and when the store opens). The host checks only the
//! owner, the names, the area's declared size, count and suffixes and
//! config.json's backstop quotas (`plugins_resource_limits.plugin_file_mb`,
//! `global_file_mb`); what a file may contain is the plugin's call (the
//! area's `verify_action`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::{Arc, OnceLock};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, GoSlice};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::gosync::Mutex;
use crate::model::{Config, LoadedPlugin, PluginFileArea, PluginFileInfo};
use crate::plugin_blob_store::pending::{ensure_plugin_package_directory, remove_plugin_package_managed_path, PLUGIN_PACKAGE_STATE_SUFFIX};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join, fill_random};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_runtime::{plugin_id_matches, plugin_token_matches, reserved_builtin_plugin_id};

pub const PLUGIN_FILE_DIRECTORY_NAME: &str = "files";
pub const PLUGIN_FILE_STAGING_DIRECTORY_NAME: &str = ".staging";
pub const PLUGIN_FILE_MAX_AREAS: usize = 16;
pub const PLUGIN_FILE_MAX_FILES_PER_AREA: i64 = 4096;
pub const PLUGIN_FILE_MAX_EXTENSIONS: usize = 16;
/// The most a `files.read` returns at once (the host frame carries hex).
pub const PLUGIN_FILE_MAX_CHUNK_BYTES: usize = 1 << 20;
pub const PLUGIN_FILE_MAX_UPLOADS_PER_PLUGIN: usize = 4;
pub const PLUGIN_FILE_MAX_UPLOADS_GLOBAL: usize = 16;
/// What a plugin's own page may be granted on an area (`ui`).
pub const PLUGIN_FILE_UI_METHODS: &[&str] = &["list", "get", "put", "delete"];
const PLUGIN_FILE_POINTER_MAX_BYTES: u64 = 4096;

/// What went wrong, for the HTTP status of the file API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginFileErrorKind {
    Invalid,
    NotFound,
    TooLarge,
    TooMany,
    Quota,
    Busy,
}

#[derive(Debug)]
pub struct PluginFileError {
    pub kind: PluginFileErrorKind,
    pub message: String,
}

impl fmt::Display for PluginFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PluginFileError {}

fn file_error(kind: PluginFileErrorKind, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(PluginFileError { kind, message: message.into() })
}

/// The kind of a file store error (None for I/O and other failures).
pub fn plugin_file_error_kind(err: &anyhow::Error) -> Option<PluginFileErrorKind> {
    err.downcast_ref::<PluginFileError>().map(|err| err.kind)
}

fn io_error(op: &str, path: &str, err: io::Error) -> anyhow::Error {
    anyhow!("{}", veer_gocompat::os::path_error(op, path, &err))
}

/// `^[a-z0-9][a-z0-9_-]{0,31}$`.
pub fn plugin_file_area_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// A file name's limit in bytes.
pub const PLUGIN_FILE_NAME_MAX_BYTES: usize = 128;

/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`: one path segment, never `.` or
/// `..`, never hidden.
pub fn plugin_file_name_matches(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= PLUGIN_FILE_NAME_MAX_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_' || *c == b'-')
}

fn lower_trim(value: &str) -> String {
    go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string()
}

/// Normalizes and checks `control.files`: unique area ids, positive limits,
/// suffixes such as `.srs`, a verify action id and the page grants.
pub fn normalize_plugin_file_areas(areas: &mut GoSlice<PluginFileArea>) -> Result<()> {
    if areas.len() > PLUGIN_FILE_MAX_AREAS {
        return Err(anyhow!("at most {PLUGIN_FILE_MAX_AREAS} file areas are allowed"));
    }
    let mut seen = HashSet::new();
    for area in areas.iter_mut() {
        area.area = lower_trim(&area.area);
        if !plugin_file_area_matches(&area.area) {
            return Err(anyhow!("area {} must match ^[a-z0-9][a-z0-9_-]{{0,31}}$", quote(&area.area)));
        }
        if !seen.insert(area.area.clone()) {
            return Err(anyhow!("area {} is declared twice", quote(&area.area)));
        }
        let name = quote(&area.area);
        area.description = go_trim_space(&area.description).to_string();
        if area.description.chars().count() > 200 {
            return Err(anyhow!("description of area {name} must be at most 200 characters"));
        }
        if area.max_bytes < 1 {
            return Err(anyhow!("max_bytes of area {name} must be positive"));
        }
        if area.max_files < 1 || area.max_files > PLUGIN_FILE_MAX_FILES_PER_AREA {
            return Err(anyhow!("max_files of area {name} must be between 1 and {PLUGIN_FILE_MAX_FILES_PER_AREA}"));
        }
        if area.extensions.len() > PLUGIN_FILE_MAX_EXTENSIONS {
            return Err(anyhow!("area {name} allows at most {PLUGIN_FILE_MAX_EXTENSIONS} extensions"));
        }
        let mut extensions = BTreeSet::new();
        for extension in area.extensions.iter() {
            let extension = lower_trim(extension);
            let valid = extension.len() >= 2
                && extension.len() <= 16
                && extension.starts_with('.')
                && extension[1..].bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'_' || c == b'-');
            if !valid {
                return Err(anyhow!("extension {} of area {name} must be a dot and 1-15 of a-z 0-9 . _ -", quote(&extension)));
            }
            extensions.insert(extension);
        }
        area.extensions = if extensions.is_empty() { GoSlice::nil() } else { extensions.into_iter().collect() };
        area.verify_action = lower_trim(&area.verify_action);
        if !area.verify_action.is_empty() && !plugin_token_matches(&area.verify_action) {
            return Err(anyhow!("verify_action of area {name} is not a valid action id"));
        }
        let mut ui = BTreeSet::new();
        for method in area.ui.iter() {
            let method = lower_trim(method);
            if !PLUGIN_FILE_UI_METHODS.contains(&method.as_str()) {
                return Err(anyhow!("ui method {} of area {name} must be one of list, get, put, delete", quote(&method)));
            }
            ui.insert(method);
        }
        area.ui = if ui.is_empty() { GoSlice::nil() } else { ui.into_iter().collect() };
    }
    Ok(())
}

/// The file areas `plugin` declares.
pub fn plugin_file_areas(plugin: &LoadedPlugin) -> Vec<PluginFileArea> {
    plugin.plugin_manifest__control.as_ref().map(|control| control.files.to_vec()).unwrap_or_default()
}

/// Area `area` of `plugin`.
pub fn plugin_file_area(plugin: &LoadedPlugin, area: &str) -> Option<PluginFileArea> {
    plugin.plugin_manifest__control.as_ref().and_then(|control| control.files.iter().find(|item| item.area == area).cloned())
}

/// Whether `name` has one of the area's suffixes (any when none).
pub fn plugin_file_extension_allowed(area: &PluginFileArea, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    area.extensions.is_empty() || area.extensions.iter().any(|extension| lower.ends_with(extension.as_str()) && lower.len() > extension.len())
}

/// A reference `<area>/<name>`, as `process.binaryInstall` and
/// `process.start` take it.
pub fn parse_plugin_file_ref(value: &str) -> Result<(String, String)> {
    let Some((area, name)) = value.split_once('/') else {
        return Err(anyhow!("file must be <area>/<name>"));
    };
    if !plugin_file_area_matches(area) || !plugin_file_name_matches(name) {
        return Err(anyhow!("file must be <area>/<name> with a valid area and name"));
    }
    Ok((area.to_string(), name.to_string()))
}

/// `<plugins_dir>.veer-state` of `cfg` (plugins_dir must not be a symlink).
pub fn plugin_file_state_root(cfg: Option<&Config>) -> Result<String> {
    let dir = normalize_plugins_dir(cfg.map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
    let abs = filepath_abs(&dir).map_err(|err| anyhow!("resolve plugins directory: {err:#}"))?;
    ensure_plugin_package_directory(&abs, 0o700).map_err(|err| anyhow!("prepare plugins directory: {err:#}"))?;
    if !filepath_eval_symlinks(&abs).is_ok_and(|real| real == abs) {
        return Err(anyhow!("plugin file areas require plugins_dir without symbolic links"));
    }
    Ok(format!("{abs}{PLUGIN_PACKAGE_STATE_SUFFIX}"))
}

/// Removes a plugin's file areas under a state root (uninstall with
/// purge).
pub fn purge_plugin_file_data(state_root: &str, plugin_id: &str) -> Result<()> {
    let plugin_id = lower_trim(plugin_id);
    if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
        return Err(anyhow!("plugin id is invalid"));
    }
    let root = filepath_join(state_root, PLUGIN_FILE_DIRECTORY_NAME);
    match remove_plugin_package_managed_path(&root, &filepath_join(&root, &plugin_id)) {
        Err(err) if !crate::plugin_blob_store::plugin_blob_error_is_not_exist(&err) && std::fs::symlink_metadata(&root).is_ok() => Err(err),
        _ => Ok(()),
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_matches(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(unix)]
fn sync_dir(path: &str) {
    if let Ok(dir) = File::open(path) {
        let _ = dir.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_path: &str) {}

fn create_private_file(path: &str, exclusive: bool) -> Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if exclusive {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|err| io_error("open", path, err))
}

/// Regular files of `dir` (sorted), none for a missing directory.
fn regular_files(dir: &str) -> Result<Vec<(String, u64)>> {
    let entries = match std::fs::read_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(io_error("open", dir, err)),
        Ok(entries) => entries,
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| io_error("readdir", dir, err))?;
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_file() {
            out.push((entry.file_name().to_string_lossy().into_owned(), meta.len()));
        }
    }
    out.sort();
    Ok(out)
}

/// Directories of `dir` (sorted, not following symlinks).
fn sub_dirs(dir: &str) -> Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(io_error("open", dir, err)),
        Ok(entries) => entries,
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| io_error("readdir", dir, err))?;
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            out.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    out.sort();
    Ok(out)
}

struct UploadEntry {
    plugin: String,
    path: String,
    written: i64,
    /// Committed bytes when the upload began (the quota baseline).
    base_plugin: i64,
    base_global: i64,
}

#[derive(Default)]
struct FileStoreState {
    plugin_limit: i64,
    global_limit: i64,
    uploads: HashMap<String, UploadEntry>,
}

/// The file areas of one plugins directory.
pub struct PluginFileStore {
    root: String,
    staging: String,
    mu: Mutex<FileStoreState>,
}

impl fmt::Debug for PluginFileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginFileStore").field("root", &self.root).finish_non_exhaustive()
    }
}

/// The store of the plugins directory of `cfg` (one per directory and
/// process; the quotas follow the current config).
pub fn plugin_file_store(cfg: Option<&Config>) -> Result<Arc<PluginFileStore>> {
    static STORES: OnceLock<Mutex<HashMap<String, Arc<PluginFileStore>>>> = OnceLock::new();
    let state_root = plugin_file_state_root(cfg)?;
    let root = filepath_join(&state_root, PLUGIN_FILE_DIRECTORY_NAME);
    let limits = plugin_resource_limits_from_config(cfg);
    let mut stores = STORES.get_or_init(Mutex::default).lock();
    let store = match stores.get(&root) {
        Some(store) => store.clone(),
        None => {
            let store = Arc::new(PluginFileStore::open_root(&state_root, &root)?);
            stores.insert(root, store.clone());
            store
        }
    };
    {
        let mut st = store.mu.lock();
        st.plugin_limit = limits.plugin_file_bytes;
        st.global_limit = limits.global_file_bytes;
    }
    Ok(store)
}

impl PluginFileStore {
    fn open_root(state_root: &str, root: &str) -> Result<PluginFileStore> {
        let staging = filepath_join(root, PLUGIN_FILE_STAGING_DIRECTORY_NAME);
        for dir in [state_root, root] {
            ensure_plugin_package_directory(dir, 0o700).map_err(|err| anyhow!("prepare plugin file areas: {err:#}"))?;
        }
        if std::fs::symlink_metadata(&staging).is_ok() {
            remove_plugin_package_managed_path(root, &staging).map_err(|err| anyhow!("clean stale plugin file uploads: {err:#}"))?;
        }
        ensure_plugin_package_directory(&staging, 0o700).map_err(|err| anyhow!("prepare plugin file uploads: {err:#}"))?;
        let store = PluginFileStore { root: root.to_string(), staging, mu: Mutex::default() };
        for plugin in sub_dirs(root)? {
            if plugin_id_matches(&plugin) {
                let _ = store.collect_garbage(&plugin);
            }
        }
        Ok(store)
    }

    fn plugin_dir(&self, plugin: &str) -> String {
        filepath_join(&self.root, plugin)
    }

    fn objects_dir(&self, plugin: &str) -> String {
        filepath_join(&self.plugin_dir(plugin), "objects")
    }

    fn areas_dir(&self, plugin: &str) -> String {
        filepath_join(&self.plugin_dir(plugin), "areas")
    }

    fn area_dir(&self, plugin: &str, area: &str) -> String {
        filepath_join(&self.areas_dir(plugin), area)
    }

    fn check_owner(plugin: &str, area: &str, name: Option<&str>) -> Result<()> {
        if !plugin_id_matches(plugin) || reserved_builtin_plugin_id(plugin) {
            return Err(file_error(PluginFileErrorKind::Invalid, "plugin id is invalid"));
        }
        if !plugin_file_area_matches(area) {
            return Err(file_error(PluginFileErrorKind::Invalid, "file area is invalid"));
        }
        if let Some(name) = name {
            if !plugin_file_name_matches(name) {
                return Err(file_error(PluginFileErrorKind::Invalid, "file name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"));
            }
        }
        Ok(())
    }

    fn read_pointer(&self, plugin: &str, area: &str, name: &str) -> Result<Option<PluginFileInfo>> {
        let path = filepath_join(&self.area_dir(plugin, area), name);
        let meta = match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error("lstat", &path, err)),
            Ok(meta) => meta,
        };
        if !meta.is_file() || meta.len() > PLUGIN_FILE_POINTER_MAX_BYTES {
            return Err(anyhow!("file {area}/{name} is damaged"));
        }
        let data = std::fs::read(&path).map_err(|err| io_error("read", &path, err))?;
        let mut info = PluginFileInfo::default();
        json::unmarshal(&data, &mut info).map_err(|err| anyhow!("file {area}/{name} is damaged: {err}"))?;
        if info.area != area || info.name != name || !sha256_matches(&info.sha256) || info.bytes < 0 {
            return Err(anyhow!("file {area}/{name} is damaged"));
        }
        Ok(Some(info))
    }

    fn committed_bytes(&self, plugin: &str) -> Result<i64> {
        Ok(regular_files(&self.objects_dir(plugin))?.iter().map(|(_, size)| *size as i64).sum())
    }

    fn global_committed_bytes(&self) -> Result<i64> {
        let mut total = 0;
        for plugin in sub_dirs(&self.root)? {
            if plugin_id_matches(&plugin) {
                total += self.committed_bytes(&plugin)?;
            }
        }
        Ok(total)
    }

    /// The files of an area, by name.
    pub fn list(&self, plugin: &str, area: &str) -> Result<Vec<PluginFileInfo>> {
        Self::check_owner(plugin, area, None)?;
        let mut out = Vec::new();
        for (name, _) in regular_files(&self.area_dir(plugin, area))? {
            if !plugin_file_name_matches(&name) {
                continue;
            }
            if let Ok(Some(info)) = self.read_pointer(plugin, area, &name) {
                out.push(info);
            }
        }
        Ok(out)
    }

    /// The bytes the plugin's files take (each object once).
    pub fn usage(&self, plugin: &str) -> Result<i64> {
        if !plugin_id_matches(plugin) {
            return Err(file_error(PluginFileErrorKind::Invalid, "plugin id is invalid"));
        }
        self.committed_bytes(plugin)
    }

    /// The backstop quotas (per plugin, all plugins), in bytes.
    pub fn limits(&self) -> (i64, i64) {
        let st = self.mu.lock();
        (st.plugin_limit, st.global_limit)
    }

    pub fn stat(&self, plugin: &str, area: &str, name: &str) -> Result<Option<PluginFileInfo>> {
        Self::check_owner(plugin, area, Some(name))?;
        self.read_pointer(plugin, area, name)
    }

    /// The file and its data, opened for reading; None when missing.
    pub fn open(&self, plugin: &str, area: &str, name: &str) -> Result<Option<(PluginFileInfo, File)>> {
        Self::check_owner(plugin, area, Some(name))?;
        // A replace between the pointer read and the open removes the old
        // object: read the pointer again once.
        for attempt in 0..2 {
            let Some(info) = self.read_pointer(plugin, area, name)? else { return Ok(None) };
            let path = filepath_join(&self.objects_dir(plugin), &info.sha256);
            match File::open(&path) {
                Err(err) if err.kind() == io::ErrorKind::NotFound && attempt == 0 => continue,
                Err(err) => return Err(anyhow!("file {area}/{name}: data is missing: {}", veer_gocompat::os::path_error("open", &path, &err))),
                Ok(file) => {
                    let size = file.metadata().map(|meta| meta.len() as i64).unwrap_or(-1);
                    if size != info.bytes {
                        return Err(anyhow!("file {area}/{name}: data is damaged"));
                    }
                    return Ok(Some((info, file)));
                }
            }
        }
        Ok(None)
    }

    /// Up to `max_bytes` of a file from `offset`, and whether that is the
    /// end; None when missing.
    pub fn read(&self, plugin: &str, area: &str, name: &str, offset: i64, max_bytes: usize) -> Result<Option<(PluginFileInfo, Vec<u8>, bool)>> {
        let Some((info, mut file)) = self.open(plugin, area, name)? else { return Ok(None) };
        let (data, eof) = read_range(&mut file, info.bytes, offset, max_bytes)?;
        Ok(Some((info, data, eof)))
    }

    /// Up to `max_bytes` of upload `id` of `plugin` (for its verify action),
    /// with the bytes written so far and whether that is the end.
    pub fn read_upload(&self, plugin: &str, id: &str, offset: i64, max_bytes: usize) -> Result<(i64, Vec<u8>, bool)> {
        let (path, written) = {
            let st = self.mu.lock();
            match st.uploads.get(id) {
                Some(entry) if entry.plugin == plugin => (entry.path.clone(), entry.written),
                _ => return Err(file_error(PluginFileErrorKind::NotFound, "upload not found")),
            }
        };
        let mut file = File::open(&path).map_err(|err| io_error("open", &path, err))?;
        let (data, eof) = read_range(&mut file, written, offset, max_bytes)?;
        Ok((written, data, eof))
    }

    /// Starts an upload of `name` into `area` (`content_length` -1 when
    /// unknown).
    pub fn begin(self: &Arc<Self>, plugin: &str, area: &PluginFileArea, name: &str, content_length: i64) -> Result<PluginFileUpload> {
        Self::check_owner(plugin, &area.area, Some(name))?;
        if !plugin_file_extension_allowed(area, name) {
            return Err(file_error(
                PluginFileErrorKind::Invalid,
                format!("file name must end with one of {}", area.extensions.iter().map(String::as_str).collect::<Vec<_>>().join(", ")),
            ));
        }
        if content_length > area.max_bytes {
            return Err(file_error(PluginFileErrorKind::TooLarge, format!("the file is larger than {} bytes", area.max_bytes)));
        }
        let mut st = self.mu.lock();
        if st.uploads.len() >= PLUGIN_FILE_MAX_UPLOADS_GLOBAL || st.uploads.values().filter(|entry| entry.plugin == plugin).count() >= PLUGIN_FILE_MAX_UPLOADS_PER_PLUGIN {
            return Err(file_error(PluginFileErrorKind::Busy, "too many uploads are in progress"));
        }
        self.check_count(plugin, area, name)?;
        let base_plugin = self.committed_bytes(plugin)?;
        let base_global = self.global_committed_bytes()?;
        let expected = content_length.max(0);
        if base_plugin + inflight(&st, Some(plugin)) + expected > st.plugin_limit || base_global + inflight(&st, None) + expected > st.global_limit {
            return Err(quota_error(&st));
        }
        let mut raw = [0u8; 16];
        fill_random(&mut raw)?;
        let id = format!("upload_{}", hex(&raw));
        let path = filepath_join(&self.staging, &id);
        let file = create_private_file(&path, true)?;
        st.uploads.insert(id.clone(), UploadEntry { plugin: plugin.to_string(), path: path.clone(), written: 0, base_plugin, base_global });
        Ok(PluginFileUpload {
            store: self.clone(),
            id,
            plugin: plugin.to_string(),
            area: area.clone(),
            name: name.to_string(),
            file: Some(file),
            path,
            hasher: Sha256::new(),
            written: 0,
            sha256: String::new(),
            done: false,
        })
    }

    /// A new name must fit the area's count.
    fn check_count(&self, plugin: &str, area: &PluginFileArea, name: &str) -> Result<()> {
        let dir = self.area_dir(plugin, &area.area);
        if std::fs::symlink_metadata(filepath_join(&dir, name)).is_ok() {
            return Ok(());
        }
        let count = regular_files(&dir)?.iter().filter(|(name, _)| plugin_file_name_matches(name)).count() as i64;
        if count >= area.max_files {
            return Err(file_error(PluginFileErrorKind::TooMany, format!("the area holds at most {} files", area.max_files)));
        }
        Ok(())
    }

    /// Removes a file; false when it was missing.
    pub fn delete(&self, plugin: &str, area: &str, name: &str) -> Result<bool> {
        Self::check_owner(plugin, area, Some(name))?;
        let _st = self.mu.lock();
        let dir = self.area_dir(plugin, area);
        let path = filepath_join(&dir, name);
        match std::fs::remove_file(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(io_error("remove", &path, err)),
            Ok(()) => {}
        }
        sync_dir(&dir);
        let _ = self.collect_garbage(plugin);
        Ok(true)
    }

    /// Writes a whole small file (a plugin's own `files.put`).
    pub fn put(self: &Arc<Self>, plugin: &str, area: &PluginFileArea, name: &str, data: &[u8]) -> Result<PluginFileInfo> {
        let mut upload = self.begin(plugin, area, name, data.len() as i64)?;
        upload.write(data)?;
        upload.finish()?;
        upload.commit()
    }

    /// Removes the objects no pointer names (callers hold the lock or own
    /// the store alone).
    fn collect_garbage(&self, plugin: &str) -> Result<()> {
        let mut referenced = HashSet::new();
        for area in sub_dirs(&self.areas_dir(plugin))? {
            if !plugin_file_area_matches(&area) {
                continue;
            }
            for (name, _) in regular_files(&self.area_dir(plugin, &area))? {
                if !plugin_file_name_matches(&name) {
                    // A pointer left half-written by a crash.
                    let _ = std::fs::remove_file(filepath_join(&self.area_dir(plugin, &area), &name));
                    continue;
                }
                // A damaged pointer keeps every object (never lose data).
                match self.read_pointer(plugin, &area, &name) {
                    Ok(Some(info)) => {
                        referenced.insert(info.sha256);
                    }
                    _ => return Ok(()),
                }
            }
        }
        let objects = self.objects_dir(plugin);
        for (name, _) in regular_files(&objects)? {
            if !referenced.contains(&name) {
                let _ = std::fs::remove_file(filepath_join(&objects, &name));
            }
        }
        Ok(())
    }
}

fn inflight(st: &FileStoreState, plugin: Option<&str>) -> i64 {
    st.uploads.values().filter(|entry| plugin.is_none_or(|plugin| entry.plugin == plugin)).map(|entry| entry.written).sum()
}

fn quota_error(st: &FileStoreState) -> anyhow::Error {
    file_error(
        PluginFileErrorKind::Quota,
        format!(
            "plugin file storage is full (plugins_resource_limits.plugin_file_mb {}, global_file_mb {})",
            st.plugin_limit >> 20,
            st.global_limit >> 20
        ),
    )
}

fn read_range(file: &mut File, size: i64, offset: i64, max_bytes: usize) -> Result<(Vec<u8>, bool)> {
    if offset < 0 || offset > size {
        return Err(file_error(PluginFileErrorKind::Invalid, "offset is out of range"));
    }
    let max_bytes = if max_bytes == 0 { PLUGIN_FILE_MAX_CHUNK_BYTES } else { max_bytes.min(PLUGIN_FILE_MAX_CHUNK_BYTES) };
    let want = ((size - offset) as u64).min(max_bytes as u64) as usize;
    file.seek(SeekFrom::Start(offset as u64)).map_err(|err| anyhow!("seek: {err}"))?;
    let mut data = vec![0u8; want];
    file.read_exact(&mut data).map_err(|err| anyhow!("read: {err}"))?;
    Ok((data, offset + want as i64 >= size))
}

/// An upload in flight: write, finish (hash and sync), then commit; dropped
/// before the commit it leaves nothing behind.
pub struct PluginFileUpload {
    store: Arc<PluginFileStore>,
    id: String,
    plugin: String,
    area: PluginFileArea,
    name: String,
    file: Option<File>,
    path: String,
    hasher: Sha256,
    written: i64,
    sha256: String,
    done: bool,
}

impl fmt::Debug for PluginFileUpload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginFileUpload").field("id", &self.id).field("area", &self.area.area).field("name", &self.name).finish_non_exhaustive()
    }
}

impl PluginFileUpload {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn bytes(&self) -> i64 {
        self.written
    }

    /// Appends `data`: past the area's max_bytes or the backstop quota the
    /// upload fails.
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let n = data.len() as i64;
        if self.written + n > self.area.max_bytes {
            return Err(file_error(PluginFileErrorKind::TooLarge, format!("the file is larger than {} bytes", self.area.max_bytes)));
        }
        {
            let mut st = self.store.mu.lock();
            let (base_plugin, base_global) = match st.uploads.get(&self.id) {
                Some(entry) => (entry.base_plugin, entry.base_global),
                None => return Err(anyhow!("upload was cancelled")),
            };
            if base_plugin + inflight(&st, Some(&self.plugin)) + n > st.plugin_limit || base_global + inflight(&st, None) + n > st.global_limit {
                return Err(quota_error(&st));
            }
            if let Some(entry) = st.uploads.get_mut(&self.id) {
                entry.written += n;
            }
        }
        let Some(file) = self.file.as_mut() else { return Err(anyhow!("upload is finished")) };
        file.write_all(data).map_err(|err| io_error("write", &self.path, err))?;
        self.hasher.update(data);
        self.written += n;
        Ok(())
    }

    /// Syncs the data and returns its size and SHA-256.
    pub fn finish(&mut self) -> Result<(i64, String)> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(|err| io_error("sync", &self.path, err))?;
            self.sha256 = hex(&std::mem::take(&mut self.hasher).finalize());
        }
        Ok((self.written, self.sha256.clone()))
    }

    /// Moves the data into place and replaces the file atomically.
    pub fn commit(mut self) -> Result<PluginFileInfo> {
        self.finish()?;
        let store = self.store.clone();
        let mut st = store.mu.lock();
        store.check_count(&self.plugin, &self.area, &self.name)?;
        let objects = store.objects_dir(&self.plugin);
        let area_dir = store.area_dir(&self.plugin, &self.area.area);
        for dir in [store.plugin_dir(&self.plugin), objects.clone(), store.areas_dir(&self.plugin), area_dir.clone()] {
            ensure_plugin_package_directory(&dir, 0o700)?;
        }
        let object = filepath_join(&objects, &self.sha256);
        let same = std::fs::symlink_metadata(&object).is_ok_and(|meta| meta.is_file() && meta.len() as i64 == self.written);
        if same {
            let _ = std::fs::remove_file(&self.path);
        } else {
            std::fs::rename(&self.path, &object).map_err(|err| io_error("rename", &object, err))?;
            sync_dir(&objects);
        }
        let info = PluginFileInfo {
            area: self.area.area.clone(),
            name: self.name.clone(),
            bytes: self.written,
            sha256: self.sha256.clone(),
            updated_at: GoTime::now().utc().format(RFC3339_NANO),
        };
        let pointer = filepath_join(&area_dir, &self.name);
        let temp = filepath_join(&area_dir, &format!(".{}.tmp", self.name));
        let written = (|| -> Result<()> {
            let mut file = create_private_file(&temp, false)?;
            file.write_all(&json::marshal(&info)?).map_err(|err| io_error("write", &temp, err))?;
            file.sync_all().map_err(|err| io_error("sync", &temp, err))?;
            drop(file);
            std::fs::rename(&temp, &pointer).map_err(|err| io_error("rename", &pointer, err))?;
            sync_dir(&area_dir);
            Ok(())
        })();
        st.uploads.remove(&self.id);
        self.done = true;
        if let Err(err) = written {
            let _ = std::fs::remove_file(&temp);
            let _ = store.collect_garbage(&self.plugin);
            return Err(err);
        }
        let _ = store.collect_garbage(&self.plugin);
        drop(st);
        Ok(info)
    }
}

impl Drop for PluginFileUpload {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
        self.store.mu.lock().uploads.remove(&self.id);
    }
}

#[cfg(test)]
mod tests;
