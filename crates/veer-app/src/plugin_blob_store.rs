//! Port of internal/app/plugin_blob_store.go and
//! plugin_blob_replace_{other,windows}.go: plugin blobs under
//! `<plugins_dir>.veer-state/blobs/<plugin>/<key>.blob`. Each file is a
//! 4096-byte header (magic `VEERBLB1`, a big-endian length, the JSON
//! header with key, size, sha256 and times) followed by the data, so Go and
//! Rust read each other's blobs. Uploads are staged in
//! `blob-uploads/<plugin>/<id>.upload` (removed at start), owned by one
//! control generation, and renamed into place on commit; per-object,
//! per-plugin, global and count quotas apply to committed and staged
//! bytes.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, Decoder, EmptyStruct};
use veer_gocompat::os::PathError;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::gosync::Mutex;
use crate::model::{Config, PluginResourceLimits};
pub use crate::model::{PluginBlobHeader, PluginBlobInfo, PluginBlobUploadInfo};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join, fill_random, plugin_path_token};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::plugin_runtime::{plugin_id_matches, plugin_token_matches, reserved_builtin_plugin_id};
use crate::procmgr::ProcessManager;

pub const PLUGIN_BLOB_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_BLOB_HEADER_BYTES: usize = 4096;
pub const PLUGIN_BLOB_MAX_CHUNK_BYTES: usize = 1 << 20;
pub const PLUGIN_BLOB_MAX_UPLOADS_PER_PLUGIN: usize = 8;
pub const PLUGIN_BLOB_MAX_UPLOADS_GLOBAL: usize = 64;
pub const PLUGIN_BLOB_MAX_LIST_ENTRIES: i64 = 1000;
pub const PLUGIN_BLOB_DIRECTORY_NAME: &str = "blobs";
pub const PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME: &str = "blob-uploads";
pub const PLUGIN_BLOB_FILE_SUFFIX: &str = ".blob";
pub const PLUGIN_BLOB_UPLOAD_SUFFIX: &str = ".upload";

/// Go `pluginBlobMagic`.
pub const PLUGIN_BLOB_MAGIC: [u8; 8] = *b"VEERBLB1";

/// Go `pluginBlobReadResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginBlobReadResult {
    pub info: PluginBlobInfo,
    pub offset: i64,
    pub data: Vec<u8>,
    pub eof: bool,
}

/// Go `pluginBlobUsage`.
#[derive(Debug, Clone, Copy, Default)]
struct PluginBlobUsage {
    objects: i64,
    bytes: i64,
}

/// Go `pluginBlobUpload`.
struct PluginBlobUpload {
    plugin_id: String,
    generation: String,
    id: String,
    key: String,
    path: String,
    file: Option<File>,
    hash: Sha256,
    size: i64,
    expected_bytes: i64,
    expected_sha256: String,
    created_at: GoTime,
}

impl PluginBlobUpload {
    /// Go `info`.
    fn info(&self) -> PluginBlobUploadInfo {
        PluginBlobUploadInfo {
            upload_id: self.id.clone(),
            key: self.key.clone(),
            bytes: self.size,
            expected_bytes: self.expected_bytes,
            expected_sha256: self.expected_sha256.clone(),
            created_at: self.created_at.format_rfc3339_nano(),
        }
    }
}

/// What Go's `mu` guards.
#[derive(Default)]
struct BlobState {
    uploads: HashMap<String, PluginBlobUpload>,
    usage: HashMap<String, PluginBlobUsage>,
    global: PluginBlobUsage,
    closed: bool,
}

/// Go `pluginBlobStore`.
pub struct PluginBlobStore {
    mu: Mutex<BlobState>,
    pub state_root: String,
    pub blob_root: String,
    pub upload_root: String,
    limits: PluginResourceLimits,
}

impl std::fmt::Debug for PluginBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginBlobStore").field("blob_root", &self.blob_root).finish_non_exhaustive()
    }
}

/// Go `os.ErrNotExist`.
fn err_not_exist() -> anyhow::Error {
    anyhow::Error::new(io::Error::new(io::ErrorKind::NotFound, "file does not exist"))
}

/// Go `errors.Is(err, os.ErrNotExist)` of a blob store error.
pub fn plugin_blob_error_is_not_exist(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|io| io.kind() == io::ErrorKind::NotFound)
            || cause.downcast_ref::<PathError>().is_some_and(|path| path.is_not_exist())
    })
}

fn path_error(op: &str, path: &str, err: io::Error) -> anyhow::Error {
    anyhow::Error::new(PathError::new(op, path, err))
}

/// Go `newPluginBlobStore`: the store of the plugins directory of `cfg`
/// (which must not be a symlink), stale uploads removed and committed
/// usage counted against the quotas.
pub fn new_plugin_blob_store(cfg: Option<&Config>) -> Result<Arc<PluginBlobStore>> {
    let plugins_dir = normalize_plugins_dir(cfg.map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
    let abs_plugins = filepath_abs(&plugins_dir).map_err(|err| anyhow!("resolve plugins directory: {err:#}"))?;
    pending::ensure_plugin_package_directory(&abs_plugins, 0o700).map_err(|err| anyhow!("prepare plugins directory: {err:#}"))?;
    let real_plugins = filepath_eval_symlinks(&abs_plugins).map_err(|err| anyhow!("resolve plugins directory: {err:#}"))?;
    if real_plugins != abs_plugins {
        return Err(anyhow!("plugin blob storage requires plugins_dir itself not to be a symbolic link"));
    }
    let state_root = format!("{real_plugins}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX);
    let blob_root = filepath_join(&state_root, PLUGIN_BLOB_DIRECTORY_NAME);
    let upload_root = filepath_join(&state_root, PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME);
    for dir in [&state_root, &blob_root] {
        pending::ensure_plugin_package_directory(dir, 0o700).map_err(|err| anyhow!("prepare plugin blob storage: {err:#}"))?;
    }
    if let Err(err) = pending::remove_plugin_package_managed_path(&state_root, &upload_root) {
        if !plugin_blob_error_is_not_exist(&err) {
            return Err(anyhow!("clean stale plugin blob uploads: {err:#}"));
        }
    }
    pending::ensure_plugin_package_directory(&upload_root, 0o700).map_err(|err| anyhow!("prepare plugin blob uploads: {err:#}"))?;
    let store = PluginBlobStore { mu: Mutex::default(), state_root, blob_root, upload_root, limits: plugin_resource_limits_from_config(cfg) };
    {
        let mut st = store.mu.lock();
        store.scan_usage_locked(&mut st)?;
    }
    Ok(Arc::new(store))
}

/// Go `os.ReadDir`: the entries sorted by name, with their kinds (not
/// following symlinks).
fn read_dir_sorted(dir: &str) -> io::Result<Vec<(String, bool)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let is_dir = entry.file_type()?.is_dir();
        out.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
    }
    out.sort();
    Ok(out)
}

impl PluginBlobStore {
    /// Go `Begin`: a new upload of `key` owned by the plugin's control
    /// generation.
    pub fn begin(&self, plugin_id: &str, generation: &str, key: &str, expected_bytes: i64, expected_sha256: &str) -> Result<PluginBlobUploadInfo> {
        let mut st = self.mu.lock();
        require_open_locked(&st)?;
        let (plugin_id, generation, key) = normalize_plugin_blob_owner(plugin_id, generation, key)?;
        let expected_sha256 = normalize_plugin_blob_digest(expected_sha256)?;
        if expected_bytes < 0 || expected_bytes > self.limits.blob_object_bytes {
            return Err(anyhow!("expected_bytes must be between 0 and {}", self.limits.blob_object_bytes));
        }
        let (plugin_uploads, upload_bytes) = active_upload_usage_locked(&st, &plugin_id);
        if plugin_uploads >= PLUGIN_BLOB_MAX_UPLOADS_PER_PLUGIN || st.uploads.len() >= PLUGIN_BLOB_MAX_UPLOADS_GLOBAL {
            return Err(anyhow!("plugin blob upload limit reached"));
        }
        if upload_bytes > self.limits.plugin_blob_bytes || active_upload_bytes_locked(&st) > self.limits.global_blob_bytes {
            return Err(anyhow!("plugin blob temporary quota is exhausted"));
        }
        let plugin_upload_root = filepath_join(&self.upload_root, &plugin_id);
        pending::ensure_plugin_package_directory(&plugin_upload_root, 0o700)?;
        let upload_id = new_plugin_blob_upload_id()?;
        let path = filepath_join(&plugin_upload_root, &format!("{upload_id}{PLUGIN_BLOB_UPLOAD_SUFFIX}"));
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|err| path_error("open", &path, err))?;
        if let Err(err) = file.write_all(&[0u8; PLUGIN_BLOB_HEADER_BYTES]) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(path_error("write", &path, err));
        }
        let upload = PluginBlobUpload {
            plugin_id,
            generation,
            id: upload_id.clone(),
            key,
            path,
            file: Some(file),
            hash: Sha256::new(),
            size: 0,
            expected_bytes,
            expected_sha256,
            created_at: GoTime::now().utc(),
        };
        let info = upload.info();
        st.uploads.insert(upload_id, upload);
        Ok(info)
    }

    /// Go `Write`: the next chunk (1 byte to 1 MiB) of an upload.
    pub fn write(&self, plugin_id: &str, generation: &str, upload_id: &str, offset: i64, data: &[u8]) -> Result<PluginBlobUploadInfo> {
        let mut st = self.mu.lock();
        let id = upload_locked(&st, plugin_id, generation, upload_id)?;
        let (size, expected_bytes, owner) = {
            let upload = &st.uploads[&id];
            (upload.size, upload.expected_bytes, upload.plugin_id.clone())
        };
        if offset != size {
            return Err(anyhow!("blob upload offset {offset} does not match next offset {size}"));
        }
        if data.is_empty() || data.len() > PLUGIN_BLOB_MAX_CHUNK_BYTES {
            return Err(anyhow!("blob upload chunk must be between 1 and {PLUGIN_BLOB_MAX_CHUNK_BYTES} bytes"));
        }
        let next_size = size + data.len() as i64;
        if next_size > self.limits.blob_object_bytes {
            return Err(anyhow!("blob exceeds per-object limit {}", self.limits.blob_object_bytes));
        }
        if expected_bytes > 0 && next_size > expected_bytes {
            return Err(anyhow!("blob exceeds expected_bytes {expected_bytes}"));
        }
        let (_, plugin_temp_bytes) = active_upload_usage_locked(&st, &owner);
        let global_temp_bytes = active_upload_bytes_locked(&st);
        if plugin_temp_bytes + data.len() as i64 > self.limits.plugin_blob_bytes || global_temp_bytes + data.len() as i64 > self.limits.global_blob_bytes {
            return Err(anyhow!("plugin blob temporary quota exceeded"));
        }
        let upload = st.uploads.get_mut(&id).expect("upload found above");
        let Some(file) = upload.file.as_mut() else { return Err(anyhow!("write {}: file already closed", upload.path)) };
        file.write_all(data).map_err(|err| path_error("write", &upload.path, err))?;
        upload.hash.update(data);
        upload.size = next_size;
        Ok(upload.info())
    }

    /// Go `Commit`: checks size and digest, writes the header and renames
    /// the upload over the key's blob (keeping its creation time).
    pub fn commit(&self, plugin_id: &str, generation: &str, upload_id: &str) -> Result<PluginBlobInfo> {
        let mut st = self.mu.lock();
        let id = upload_locked(&st, plugin_id, generation, upload_id)?;
        let (owner, key, size) = {
            let upload = &st.uploads[&id];
            if upload.expected_bytes > 0 && upload.size != upload.expected_bytes {
                return Err(anyhow!("blob size {} does not match expected_bytes {}", upload.size, upload.expected_bytes));
            }
            (upload.plugin_id.clone(), upload.key.clone(), upload.size)
        };
        let digest = hex(&st.uploads[&id].hash.clone().finalize());
        let expected_sha256 = st.uploads[&id].expected_sha256.clone();
        if !expected_sha256.is_empty() && digest != expected_sha256 {
            return Err(anyhow!("blob sha256 {digest} does not match expected {expected_sha256}"));
        }
        let target_dir = filepath_join(&self.blob_root, &owner);
        pending::ensure_plugin_package_directory(&target_dir, 0o700)?;
        let target = filepath_join(&target_dir, &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}"));
        let mut created_at = st.uploads[&id].created_at.clone();
        let mut old_size = 0i64;
        let mut old_exists = false;
        match self.stat_path_locked(&key, &target) {
            Ok(old) => {
                old_exists = true;
                old_size = old.bytes;
                if let Ok(parsed) = GoTime::parse(RFC3339_NANO, &old.created_at) {
                    created_at = parsed;
                }
            }
            Err(err) if plugin_blob_error_is_not_exist(&err) => {}
            Err(err) => return Err(err),
        }
        let usage = st.usage.get(&owner).copied().unwrap_or_default();
        let next_objects = if old_exists { usage.objects } else { usage.objects + 1 };
        let next_bytes = usage.bytes - old_size + size;
        let global_bytes = st.global.bytes - old_size + size;
        if next_objects > self.limits.blob_objects_per_plugin || next_bytes > self.limits.plugin_blob_bytes || global_bytes > self.limits.global_blob_bytes {
            return Err(anyhow!("plugin blob committed quota exceeded"));
        }
        let now = GoTime::now().utc();
        let header = PluginBlobHeader {
            format_version: PLUGIN_BLOB_FORMAT_VERSION,
            key: key.clone(),
            bytes: size,
            sha256: digest,
            created_at: created_at.utc().format_rfc3339_nano(),
            updated_at: now.format_rfc3339_nano(),
        };
        let header_bytes = encode_plugin_blob_header(&header)?;
        let upload = st.uploads.get_mut(&id).expect("upload found above");
        let path = upload.path.clone();
        {
            let Some(file) = upload.file.as_mut() else { return Err(anyhow!("write {path}: file already closed")) };
            file.seek(SeekFrom::Start(0)).and_then(|_| file.write_all(&header_bytes)).map_err(|err| path_error("write", &path, err))?;
            file.sync_all().map_err(|err| path_error("sync", &path, err))?;
        }
        // Go's Close error path (a std File reports none on drop).
        upload.file = None;
        if let Err(err) = replace_plugin_blob_file(&path, &target) {
            st.uploads.remove(&id);
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        st.uploads.remove(&id);
        st.usage.insert(owner.clone(), PluginBlobUsage { objects: next_objects, bytes: next_bytes });
        st.global.objects += next_objects - usage.objects;
        st.global.bytes = global_bytes;
        let info = plugin_blob_info_from_header(&header);
        if let Err(err) = sync_plugin_blob_directory(&target_dir) {
            return Err(anyhow!("blob committed but directory sync failed: {}", PathError::new("sync", &target_dir, err)));
        }
        Ok(info)
    }

    /// Go `Put`: one begin/write/commit of at most 1 MiB, aborted on
    /// failure.
    pub fn put(&self, plugin_id: &str, generation: &str, key: &str, data: &[u8], expected_sha256: &str) -> Result<PluginBlobInfo> {
        if data.len() > PLUGIN_BLOB_MAX_CHUNK_BYTES {
            return Err(anyhow!("blob.put payload exceeds {PLUGIN_BLOB_MAX_CHUNK_BYTES} bytes; use begin/write/commit"));
        }
        let upload = self.begin(plugin_id, generation, key, data.len() as i64, expected_sha256)?;
        let result = (|| {
            if !data.is_empty() {
                self.write(plugin_id, generation, &upload.upload_id, 0, data)?;
            }
            self.commit(plugin_id, generation, &upload.upload_id)
        })();
        if result.is_err() {
            let _ = self.abort(plugin_id, generation, &upload.upload_id);
        }
        result
    }

    /// Go `Abort`: whether the upload existed.
    pub fn abort(&self, plugin_id: &str, generation: &str, upload_id: &str) -> Result<bool> {
        let mut st = self.mu.lock();
        let id = match upload_locked(&st, plugin_id, generation, upload_id) {
            Ok(id) => id,
            Err(err) if plugin_blob_error_is_not_exist(&err) => return Ok(false),
            Err(err) => return Err(err),
        };
        abort_upload_locked(&mut st, &id);
        Ok(true)
    }

    /// Go `Read`: up to `max_bytes` (default 64 KiB, at most 1 MiB) of a
    /// blob from `offset`.
    pub fn read(&self, plugin_id: &str, key: &str, offset: i64, max_bytes: usize) -> Result<PluginBlobReadResult> {
        let _st = self.mu.lock();
        let (plugin_id, _, key) = normalize_plugin_blob_owner(plugin_id, "read", key)?;
        if offset < 0 {
            return Err(anyhow!("offset must be non-negative"));
        }
        let max_bytes = if max_bytes == 0 { 64 << 10 } else { max_bytes };
        if max_bytes > PLUGIN_BLOB_MAX_CHUNK_BYTES {
            return Err(anyhow!("max_bytes must be between 1 and {PLUGIN_BLOB_MAX_CHUNK_BYTES}"));
        }
        let path = filepath_join(&filepath_join(&self.blob_root, &plugin_id), &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}"));
        let (mut file, header) = open_plugin_blob_file(&path, &key, self.limits.blob_object_bytes)?;
        if offset > header.bytes {
            return Err(anyhow!("offset {offset} exceeds blob size {}", header.bytes));
        }
        let read_bytes = (max_bytes as i64).min(header.bytes - offset);
        let mut data = vec![0u8; read_bytes as usize];
        if read_bytes > 0 {
            file.seek(SeekFrom::Start(PLUGIN_BLOB_HEADER_BYTES as u64 + offset as u64))
                .and_then(|_| file.read_exact(&mut data))
                .map_err(|err| path_error("read", &path, err))?;
        }
        Ok(PluginBlobReadResult { info: plugin_blob_info_from_header(&header), offset, data, eof: offset + read_bytes >= header.bytes })
    }

    /// Go `Stat`.
    pub fn stat(&self, plugin_id: &str, key: &str) -> Result<PluginBlobInfo> {
        let _st = self.mu.lock();
        let (plugin_id, _, key) = normalize_plugin_blob_owner(plugin_id, "stat", key)?;
        self.stat_path_locked(&key, &filepath_join(&filepath_join(&self.blob_root, &plugin_id), &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}")))
    }

    /// Go `List`: the plugin's blobs after `after` in key order (default
    /// 100, at most 1000).
    pub fn list(&self, plugin_id: &str, after: &str, limit: i64) -> Result<Vec<PluginBlobInfo>> {
        let _st = self.mu.lock();
        let (plugin_id, _, _) = normalize_plugin_blob_owner(plugin_id, "list", "placeholder")?;
        let after = if after.is_empty() { String::new() } else { plugin_path_token(after).map_err(|err| anyhow!("after: {err:#}"))? };
        let limit = if limit == 0 { 100 } else { limit };
        if !(1..=PLUGIN_BLOB_MAX_LIST_ENTRIES).contains(&limit) {
            return Err(anyhow!("limit must be between 1 and {PLUGIN_BLOB_MAX_LIST_ENTRIES}"));
        }
        let dir = filepath_join(&self.blob_root, &plugin_id);
        let entries = match read_dir_sorted(&dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(path_error("open", &dir, err)),
            Ok(entries) => entries,
        };
        let mut keys: Vec<String> = entries
            .into_iter()
            .filter(|(name, is_dir)| !is_dir && name.ends_with(PLUGIN_BLOB_FILE_SUFFIX))
            .map(|(name, _)| name[..name.len() - PLUGIN_BLOB_FILE_SUFFIX.len()].to_string())
            .filter(|key| plugin_token_matches(key) && *key > after)
            .collect();
        keys.sort();
        keys.truncate(limit as usize);
        keys.iter().map(|key| self.stat_path_locked(key, &filepath_join(&dir, &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}")))).collect()
    }

    /// Go `Delete`: whether the blob existed.
    pub fn delete(&self, plugin_id: &str, key: &str) -> Result<bool> {
        let mut st = self.mu.lock();
        let (plugin_id, _, key) = normalize_plugin_blob_owner(plugin_id, "delete", key)?;
        let dir = filepath_join(&self.blob_root, &plugin_id);
        let path = filepath_join(&dir, &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}"));
        let info = match self.stat_path_locked(&key, &path) {
            Err(err) if is_go_path_not_exist(&err) => return Ok(false),
            Err(err) => return Err(err),
            Ok(info) => info,
        };
        std::fs::remove_file(&path).map_err(|err| path_error("remove", &path, err))?;
        let mut usage = st.usage.get(&plugin_id).copied().unwrap_or_default();
        usage.objects -= 1;
        usage.bytes -= info.bytes;
        if usage.objects <= 0 {
            st.usage.remove(&plugin_id);
        } else {
            st.usage.insert(plugin_id.clone(), usage);
        }
        st.global.objects -= 1;
        st.global.bytes -= info.bytes;
        if let Err(err) = sync_plugin_blob_directory(&dir) {
            return Err(anyhow!("blob deleted but directory sync failed: {}", PathError::new("sync", &dir, err)));
        }
        Ok(true)
    }

    /// Go `Verify`: the blob's data hashed against its header.
    pub fn verify(&self, plugin_id: &str, key: &str) -> Result<PluginBlobInfo> {
        let _st = self.mu.lock();
        let (plugin_id, _, key) = normalize_plugin_blob_owner(plugin_id, "verify", key)?;
        let path = filepath_join(&filepath_join(&self.blob_root, &plugin_id), &format!("{key}{PLUGIN_BLOB_FILE_SUFFIX}"));
        let (mut file, header) = open_plugin_blob_file(&path, &key, self.limits.blob_object_bytes)?;
        file.seek(SeekFrom::Start(PLUGIN_BLOB_HEADER_BYTES as u64)).map_err(|err| path_error("seek", &path, err))?;
        let mut hasher = Sha256::new();
        let written = io::copy(&mut (&mut file).take(header.bytes as u64 + 1), &mut hasher).map_err(|err| path_error("read", &path, err))?;
        if written as i64 != header.bytes || hex(&hasher.finalize()) != header.sha256 {
            return Err(anyhow!("blob {key} failed sha256 verification"));
        }
        Ok(plugin_blob_info_from_header(&header))
    }

    /// Go `AbortGeneration`: aborts the uploads of one control generation.
    pub fn abort_generation(&self, plugin_id: &str, generation: &str) -> usize {
        let mut st = self.mu.lock();
        let ids: Vec<String> = st.uploads.values().filter(|upload| upload.plugin_id == plugin_id && upload.generation == generation).map(|upload| upload.id.clone()).collect();
        for id in &ids {
            abort_upload_locked(&mut st, id);
        }
        ids.len()
    }

    /// Go `AbortPlugin`: aborts every upload of a plugin.
    pub fn abort_plugin(&self, plugin_id: &str) -> usize {
        let mut st = self.mu.lock();
        let ids: Vec<String> = st.uploads.values().filter(|upload| upload.plugin_id == plugin_id).map(|upload| upload.id.clone()).collect();
        for id in &ids {
            abort_upload_locked(&mut st, id);
        }
        ids.len()
    }

    /// Go `PurgePlugin`: a plugin's uploads and blobs removed.
    pub fn purge_plugin(&self, plugin_id: &str) -> Result<()> {
        let mut st = self.mu.lock();
        let ids: Vec<String> = st.uploads.values().filter(|upload| upload.plugin_id == plugin_id).map(|upload| upload.id.clone()).collect();
        for id in &ids {
            abort_upload_locked(&mut st, id);
        }
        let usage = st.usage.get(plugin_id).copied().unwrap_or_default();
        for root in [&self.blob_root, &self.upload_root] {
            if let Err(err) = pending::remove_plugin_package_managed_path(root, &filepath_join(root, plugin_id)) {
                if !plugin_blob_error_is_not_exist(&err) {
                    return Err(err);
                }
            }
        }
        st.usage.remove(plugin_id);
        st.global.objects -= usage.objects;
        st.global.bytes -= usage.bytes;
        Ok(())
    }

    /// Go `Close`: later uploads fail; staged ones are removed.
    pub fn close(&self) -> Result<()> {
        let mut st = self.mu.lock();
        if st.closed {
            return Ok(());
        }
        st.closed = true;
        let ids: Vec<String> = st.uploads.keys().cloned().collect();
        for id in &ids {
            abort_upload_locked(&mut st, id);
        }
        Ok(())
    }

    /// The staged file of an upload (tests: Go reads `uploads[id].path`).
    #[cfg(test)]
    pub(crate) fn upload_path_for_test(&self, upload_id: &str) -> Option<String> {
        self.mu.lock().uploads.get(upload_id).map(|upload| upload.path.clone())
    }

    /// Go `scanUsageLocked`: the committed usage of every plugin, checked
    /// against the quotas.
    fn scan_usage_locked(&self, st: &mut BlobState) -> Result<()> {
        let entries = read_dir_sorted(&self.blob_root).map_err(|err| path_error("open", &self.blob_root, err))?;
        for (plugin_id, is_dir) in entries {
            if !is_dir || !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
                return Err(anyhow!("plugin blob root contains invalid entry {plugin_id}"));
            }
            let dir = filepath_join(&self.blob_root, &plugin_id);
            let files = read_dir_sorted(&dir).map_err(|err| path_error("open", &dir, err))?;
            let mut usage = PluginBlobUsage::default();
            for (name, is_dir) in files {
                if is_dir || !name.ends_with(PLUGIN_BLOB_FILE_SUFFIX) {
                    return Err(anyhow!("plugin blob directory contains invalid entry {plugin_id}/{name}"));
                }
                let key = &name[..name.len() - PLUGIN_BLOB_FILE_SUFFIX.len()];
                let info = self.stat_path_locked(key, &filepath_join(&dir, &name))?;
                usage.objects += 1;
                usage.bytes += info.bytes;
            }
            if usage.objects > self.limits.blob_objects_per_plugin || usage.bytes > self.limits.plugin_blob_bytes {
                return Err(anyhow!("plugin {plugin_id} blob usage exceeds configured quota"));
            }
            st.global.objects += usage.objects;
            st.global.bytes += usage.bytes;
            st.usage.insert(plugin_id, usage);
        }
        if st.global.bytes > self.limits.global_blob_bytes {
            return Err(anyhow!("global plugin blob usage exceeds configured quota"));
        }
        Ok(())
    }

    /// Go `statPathLocked`.
    fn stat_path_locked(&self, key: &str, path: &str) -> Result<PluginBlobInfo> {
        let (_, header) = open_plugin_blob_file(path, key, self.limits.blob_object_bytes)?;
        Ok(plugin_blob_info_from_header(&header))
    }
}

/// Go `os.IsNotExist(err)`: only an error that is itself a path error or
/// errno (not one wrapped with context).
fn is_go_path_not_exist(err: &anyhow::Error) -> bool {
    err.downcast_ref::<PathError>().is_some_and(|path| path.is_not_exist()) || err.downcast_ref::<io::Error>().is_some_and(|io| io.kind() == io::ErrorKind::NotFound)
}

/// Go `requireOpenLocked`.
fn require_open_locked(st: &BlobState) -> Result<()> {
    if st.closed {
        return Err(crate::plugin_runtime_update::err_plugin_runtime_target_not_loaded());
    }
    Ok(())
}

/// Go `uploadLocked`: the id of the plugin generation's upload.
fn upload_locked(st: &BlobState, plugin_id: &str, generation: &str, upload_id: &str) -> Result<String> {
    require_open_locked(st)?;
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
    let generation = go_trim_space(generation);
    let upload_id = go_trim_space(&veer_gocompat::strings::to_lower(upload_id)).to_string();
    match st.uploads.get(&upload_id) {
        Some(upload) if upload.plugin_id == plugin_id && upload.generation == generation => Ok(upload_id),
        _ => Err(err_not_exist()),
    }
}

/// Go `abortUploadLocked`.
fn abort_upload_locked(st: &mut BlobState, id: &str) {
    if let Some(mut upload) = st.uploads.remove(id) {
        upload.file = None;
        let _ = std::fs::remove_file(&upload.path);
    }
}

/// Go `activeUploadUsageLocked`.
fn active_upload_usage_locked(st: &BlobState, plugin_id: &str) -> (usize, i64) {
    st.uploads.values().filter(|upload| upload.plugin_id == plugin_id).fold((0, 0), |(count, bytes), upload| (count + 1, bytes + upload.size))
}

/// Go `activeUploadBytesLocked`.
fn active_upload_bytes_locked(st: &BlobState) -> i64 {
    st.uploads.values().map(|upload| upload.size).sum()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `normalizePluginBlobOwner`.
pub fn normalize_plugin_blob_owner(plugin_id: &str, generation: &str, key: &str) -> Result<(String, String, String)> {
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
    let generation = go_trim_space(generation).to_string();
    if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) || generation.is_empty() {
        return Err(anyhow!("plugin blob owner is invalid"));
    }
    let key = plugin_path_token(key).map_err(|err| anyhow!("blob key: {err:#}"))?;
    Ok((plugin_id, generation, key))
}

/// Go `normalizePluginBlobDigest`: empty, or 64 hex characters.
pub fn normalize_plugin_blob_digest(value: &str) -> Result<String> {
    let value = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
    if value.is_empty() {
        return Ok(value);
    }
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(anyhow!("sha256 must be 64 lowercase hexadecimal characters"));
    }
    Ok(value)
}

/// Go `newPluginBlobUploadID`.
fn new_plugin_blob_upload_id() -> Result<String> {
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    Ok(format!("upload_{}", hex(&raw)))
}

/// Go `encodePluginBlobHeader`: magic, big-endian length, JSON, zero
/// padding to 4096 bytes.
pub fn encode_plugin_blob_header(header: &PluginBlobHeader) -> Result<Vec<u8>> {
    let data = json::marshal(header)?;
    if data.len() > PLUGIN_BLOB_HEADER_BYTES - 12 {
        return Err(anyhow!("plugin blob header is too large"));
    }
    let mut out = vec![0u8; PLUGIN_BLOB_HEADER_BYTES];
    out[..8].copy_from_slice(&PLUGIN_BLOB_MAGIC);
    out[8..12].copy_from_slice(&(data.len() as u32).to_be_bytes());
    out[12..12 + data.len()].copy_from_slice(&data);
    Ok(out)
}

/// Go `openPluginBlobFile`: a regular (not symlinked) blob file of the
/// right size, its header decoded and checked.
fn open_plugin_blob_file(path: &str, expected_key: &str, max_bytes: i64) -> Result<(File, PluginBlobHeader)> {
    let info = std::fs::symlink_metadata(path).map_err(|err| path_error("lstat", path, err))?;
    if info.file_type().is_symlink() || !info.is_file() || info.len() < PLUGIN_BLOB_HEADER_BYTES as u64 {
        return Err(anyhow!("plugin blob {expected_key} is not a regular blob file"));
    }
    let mut file = File::open(path).map_err(|err| path_error("open", path, err))?;
    let mut header_bytes = vec![0u8; PLUGIN_BLOB_HEADER_BYTES];
    file.read_exact(&mut header_bytes).map_err(|err| path_error("read", path, err))?;
    let header = decode_plugin_blob_header(&header_bytes, expected_key, max_bytes, info.len() as i64)?;
    Ok((file, header))
}

/// Go `decodePluginBlobHeader`.
pub fn decode_plugin_blob_header(header_bytes: &[u8], expected_key: &str, max_bytes: i64, file_bytes: i64) -> Result<PluginBlobHeader> {
    if header_bytes.len() != PLUGIN_BLOB_HEADER_BYTES {
        return Err(anyhow!("plugin blob {expected_key} has an invalid header size"));
    }
    if header_bytes[..8] != PLUGIN_BLOB_MAGIC {
        return Err(anyhow!("plugin blob {expected_key} has an invalid header"));
    }
    let header_length = u32::from_be_bytes(header_bytes[8..12].try_into().expect("four bytes")) as usize;
    if !(2..=PLUGIN_BLOB_HEADER_BYTES - 12).contains(&header_length) {
        return Err(anyhow!("plugin blob {expected_key} has an invalid header length"));
    }
    let mut decoder = Decoder::new(&header_bytes[12..12 + header_length]);
    decoder.disallow_unknown_fields();
    let mut header = PluginBlobHeader::default();
    decoder.decode(&mut header).map_err(|err| anyhow!("decode plugin blob {expected_key} header: {err}"))?;
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        Ok(()) => return Err(anyhow!("plugin blob {expected_key} header contains trailing JSON values")),
        Err(err) => return Err(anyhow!("decode trailing plugin blob {expected_key} header content: {err}")),
    }
    let digest = normalize_plugin_blob_digest(&header.sha256);
    let created_at = GoTime::parse(RFC3339_NANO, &header.created_at);
    let updated_at = GoTime::parse(RFC3339_NANO, &header.updated_at);
    let valid = header.format_version == PLUGIN_BLOB_FORMAT_VERSION
        && header.key == expected_key
        && header.bytes >= 0
        && header.bytes <= max_bytes
        && digest.as_ref().is_ok_and(|digest| !digest.is_empty())
        && match (&created_at, &updated_at) {
            (Ok(created), Ok(updated)) => !updated.before(created),
            _ => false,
        }
        && file_bytes == PLUGIN_BLOB_HEADER_BYTES as i64 + header.bytes;
    if !valid {
        return Err(anyhow!("plugin blob {expected_key} metadata is invalid"));
    }
    Ok(header)
}

/// Go `pluginBlobInfoFromHeader`.
pub fn plugin_blob_info_from_header(header: &PluginBlobHeader) -> PluginBlobInfo {
    PluginBlobInfo {
        key: header.key.clone(),
        bytes: header.bytes,
        sha256: header.sha256.clone(),
        created_at: header.created_at.clone(),
        updated_at: header.updated_at.clone(),
    }
}

/// Go `purgePluginBlobData`: a plugin's blobs and uploads under a state
/// root removed (no store open).
pub fn purge_plugin_blob_data(state_root: &str, plugin_id: &str) -> Result<()> {
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
    if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
        return Err(anyhow!("plugin id is invalid"));
    }
    for root in [filepath_join(state_root, PLUGIN_BLOB_DIRECTORY_NAME), filepath_join(state_root, PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME)] {
        if let Err(err) = pending::remove_plugin_package_managed_path(&root, &filepath_join(&root, &plugin_id)) {
            if !plugin_blob_error_is_not_exist(&err) {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Go `purgePluginBlobDataForRuntime`: through the control runtime's open
/// store when there is one.
pub fn purge_plugin_blob_data_for_runtime(pm: Option<&ProcessManager>, state_root: &str, plugin_id: &str) -> Result<()> {
    if let Some(manager) = pm.and_then(|pm| pm.plugin_control_runtime()).and_then(|runtime| runtime.as_plugin_control_manager()) {
        if let Some(store) = manager.current_plugin_blob_store() {
            return store.purge_plugin(plugin_id);
        }
    }
    purge_plugin_blob_data(state_root, plugin_id)
}

/// Go `replacePluginBlobFile`: a rename over the target (Windows: Rust's
/// rename replaces an existing file, as MoveFileEx with
/// MOVEFILE_REPLACE_EXISTING; Go also asked for write-through).
pub fn replace_plugin_blob_file(source: &str, target: &str) -> Result<()> {
    std::fs::rename(source, target).map_err(|err| anyhow::Error::new(veer_gocompat::os::LinkError::new("rename", source, target, err)))
}

/// Go `syncPluginBlobDirectory`: fsync of a directory (nothing on
/// Windows).
pub fn sync_plugin_blob_directory(path: &str) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Items of the package groups the store calls.
pub mod pending {
    use anyhow::{anyhow, Result};

    /// Go `pluginPackageStateSuffix` (plugin_package_types.go,
    /// RIIR-NEEDS(3c-12), faithful).
    pub const PLUGIN_PACKAGE_STATE_SUFFIX: &str = ".veer-state";

    /// Go `ensurePluginPackageDirectory` (plugin_package_trust.go,
    /// RIIR-NEEDS(3c-13), faithful): a directory created with `mode`, or
    /// an existing real directory chmodded only when its mode differs
    /// (a no-op chmod still wakes inotify watchers of the plugins
    /// directory). Windows keeps its default attributes.
    pub fn ensure_plugin_package_directory(path: &str, mode: u32) -> Result<()> {
        let info = match std::fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(mode);
                }
                return builder.create(path).map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("mkdir", path, err)));
            }
            Err(err) => return Err(anyhow::Error::new(veer_gocompat::os::PathError::new("lstat", path, err))),
            Ok(info) => info,
        };
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(anyhow!("{path} is not a regular directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            const MODE_BITS: u32 = 0o7777;
            if info.permissions().mode() & MODE_BITS != mode & MODE_BITS {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("chmod", path, err)))?;
            }
        }
        #[cfg(not(unix))]
        let _ = mode;
        Ok(())
    }

    /// Go `removePluginPackageManagedPath` (plugin_package_archive.go,
    /// RIIR-NEEDS(3c-12), faithful): `os.RemoveAll` of a path strictly
    /// beneath `root`.
    pub fn remove_plugin_package_managed_path(root: &str, target: &str) -> Result<()> {
        let abs_root = crate::plugin_control_runtime::pending::filepath_abs(root)?;
        let abs_target = crate::plugin_control_runtime::pending::filepath_abs(target)?;
        if abs_target == abs_root || !crate::plugin_paths::path_within_root(&abs_root, &abs_target) {
            return Err(anyhow!("refuse to remove path outside plugin package state root"));
        }
        let result = match std::fs::symlink_metadata(&abs_target) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
            Ok(info) if info.is_dir() => std::fs::remove_dir_all(&abs_target),
            Ok(_) => std::fs::remove_file(&abs_target),
        };
        result.map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("unlinkat", &abs_target, err)))
    }
}

#[cfg(test)]
mod tests;
