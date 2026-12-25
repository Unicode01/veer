//! Port of go-tuf v2 `metadata/updater` and `metadata/config`: the TUF
//! client workflow over a local metadata cache and a fetcher.
//!
//! The cache is go-tuf's: `<LocalMetadataDir>/<role>.json` for root,
//! timestamp, snapshot and targets (written through a `tuf_tmp*` temporary
//! file renamed into place and read back), downloaded targets under
//! `<LocalTargetsDir>/<url.PathEscape(path)>`. A cache either
//! implementation left behind is used by the other.

use std::io::Write;

use anyhow::{anyhow, Result};

use super::metadata::{hex_string, Metadata, TargetFiles, TargetsType, ROOT, SNAPSHOT, TARGETS, TIMESTAMP};
use super::trusted::TrustedMetadata;
use super::{is_equal_version_error, is_repository_error, TufError};

/// Go `fetcher.Fetcher`: one download of at most `max_length` bytes.
pub trait Fetcher {
    fn download_file(&self, url: &str, max_length: i64) -> Result<Vec<u8>>;
}

/// Go `config.UpdaterConfig`.
pub struct UpdaterConfig {
    pub max_root_rotations: i64,
    pub max_delegations: i64,
    pub root_max_length: i64,
    pub timestamp_max_length: i64,
    pub snapshot_max_length: i64,
    pub targets_max_length: i64,
    pub fetcher: Box<dyn Fetcher + Send>,
    pub local_trusted_root: Vec<u8>,
    /// The root version an earlier refresh ended with; none older counts.
    pub known_root_version: i64,
    pub local_metadata_dir: String,
    pub local_targets_dir: String,
    pub remote_metadata_url: String,
    pub remote_targets_url: String,
    pub disable_local_cache: bool,
    pub prefix_targets_with_hash: bool,
}

impl UpdaterConfig {
    /// Go `config.New`: go-tuf's defaults (the caller overrides the limits).
    pub fn new(remote_url: &str, root_bytes: Vec<u8>, fetcher: Box<dyn Fetcher + Send>) -> Result<UpdaterConfig> {
        Ok(UpdaterConfig {
            max_root_rotations: 256,
            max_delegations: 32,
            root_max_length: 512000,
            timestamp_max_length: 16384,
            snapshot_max_length: 2000000,
            targets_max_length: 5000000,
            fetcher,
            local_trusted_root: root_bytes,
            known_root_version: 0,
            local_metadata_dir: String::new(),
            local_targets_dir: String::new(),
            remote_metadata_url: remote_url.to_string(),
            remote_targets_url: url_join_path(remote_url, "targets"),
            disable_local_cache: false,
            prefix_targets_with_hash: true,
        })
    }

    /// Go `EnsurePathsExist`.
    fn ensure_paths_exist(&self) -> Result<()> {
        if self.disable_local_cache {
            return Ok(());
        }
        for path in [&self.local_metadata_dir, &self.local_targets_dir] {
            mkdir_all(path)?;
        }
        Ok(())
    }
}

/// Go `url.JoinPath(base, elem)` for the default targets URL (the caller
/// replaces it).
fn url_join_path(base: &str, elem: &str) -> String {
    format!("{}/{elem}", base.trim_end_matches('/'))
}

/// Go `os.MkdirAll(path, 0700)`.
fn mkdir_all(path: &str) -> Result<()> {
    veer_gocompat::os::mkdir_all(path, 0o700).map_err(|err| anyhow!("{err}"))
}

/// Go `updater.Updater`.
pub struct Updater {
    pub trusted: TrustedMetadata,
    pub cfg: UpdaterConfig,
}

impl Updater {
    /// Go `updater.New`: the trusted set over the configured root, the
    /// cache directories, and the initial root persisted to the cache.
    /// Unlike there a newer root in the cache stays and is the one to go on
    /// from: an earlier refresh verified it. From the configured one a
    /// server that hides the later roots could have the keys believed again
    /// that those replaced.
    pub fn new(cfg: UpdaterConfig) -> Result<Updater> {
        if cfg.local_trusted_root.is_empty() || cfg.remote_metadata_url.is_empty() {
            return Err(anyhow!("no initial trusted root metadata or remote URL provided"));
        }
        let trusted = TrustedMetadata::new(&cfg.local_trusted_root)?;
        let mut updater = Updater { trusted, cfg };
        updater.cfg.ensure_paths_exist()?;
        match updater.newer_cached_root() {
            Some(trusted) => updater.trusted = trusted,
            None => updater.persist_metadata(ROOT, &updater.cfg.local_trusted_root)?,
        }
        Ok(updater)
    }

    /// The cached root, when it is whole and newer than the configured one.
    fn newer_cached_root(&self) -> Option<TrustedMetadata> {
        if self.cfg.disable_local_cache {
            return None;
        }
        let data = self.load_local_metadata(ROOT).ok()?;
        let cached = TrustedMetadata::new_at(&data, self.trusted.ref_time.clone()).ok()?;
        (cached.root.signed.version > self.trusted.root.signed.version).then_some(cached)
    }

    /// Go `Refresh` (online): root -> timestamp -> snapshot -> targets.
    pub fn refresh(&mut self) -> Result<()> {
        self.load_root()?;
        self.load_timestamp()?;
        self.load_snapshot()?;
        self.load_targets(TARGETS, ROOT)?;
        Ok(())
    }

    /// Go `GetTargetInfo`: refreshes when no targets are trusted yet, then
    /// looks the path up (top-level targets only; see the module docs).
    pub fn get_target_info(&mut self, target_path: &str) -> Result<TargetFiles> {
        if !self.trusted.targets.contains_key(TARGETS) {
            self.refresh()?;
        }
        self.pre_order_depth_first_walk(target_path)
    }

    /// Go `DownloadTarget` with an empty `filePath`: the target from
    /// `target_base_url` (hash-prefixed with consistent snapshots),
    /// verified, cached, returned with its local path.
    pub fn download_target(&self, target_file: &TargetFiles, target_base_url: &str) -> Result<(String, Vec<u8>)> {
        let file_path = self.generate_target_file_path(target_file)?;
        let base = if target_base_url.is_empty() {
            if self.cfg.remote_targets_url.is_empty() {
                return Err(TufError::Value("targetBaseURL must be set in either DownloadTarget() or the Updater struct".to_string()).into());
            }
            ensure_trailing_slash(&self.cfg.remote_targets_url)
        } else {
            ensure_trailing_slash(target_base_url)
        };
        let target_file_path = target_file.path.clone();
        let mut target_remote_path = target_file_path.clone();
        if self.trusted.root.signed.consistent_snapshot && self.cfg.prefix_targets_with_hash {
            // Go takes the first hash in (random) map order; with several
            // hashes this takes the first by name.
            let hashes = target_file.hashes.values().next().map(hex_string).unwrap_or_default();
            let base_name = go_path_base(&target_file_path);
            match target_file_path.strip_suffix(&format!("/{base_name}")) {
                Some(dir_name) => target_remote_path = format!("{dir_name}/{hashes}.{base_name}"),
                None => target_remote_path = format!("{hashes}.{base_name}"),
            }
        }
        let full_url = format!("{base}{target_remote_path}");
        let data = self.cfg.fetcher.download_file(&full_url, target_file.length)?;
        target_file.verify_length_hashes(&data)?;
        if !self.cfg.disable_local_cache {
            write_file(&file_path, &data, 0o644)?;
        }
        Ok((file_path, data))
    }

    /// Go `loadTimestamp`: the cached timestamp (if valid) then the remote
    /// one; an equal version keeps the cached one.
    fn load_timestamp(&mut self) -> Result<()> {
        if let Ok(data) = self.load_local_metadata(TIMESTAMP) {
            if let Err(err) = self.trusted.update_timestamp(&data) {
                if !is_repository_error(&err) {
                    return Err(err);
                }
            }
        }
        let data = self.download_metadata(TIMESTAMP, self.cfg.timestamp_max_length, "")?;
        if let Err(err) = self.trusted.update_timestamp(&data) {
            if is_equal_version_error(&err) {
                return Ok(());
            }
            return Err(err);
        }
        self.persist_metadata(TIMESTAMP, &data)
    }

    /// Go `loadSnapshot`: the cached snapshot when it is still the one the
    /// timestamp names, else the remote one.
    fn load_snapshot(&mut self) -> Result<()> {
        if let Ok(data) = self.load_local_metadata(SNAPSHOT) {
            match self.trusted.update_snapshot(&data, true) {
                Ok(()) => return Ok(()),
                Err(err) if !is_repository_error(&err) => return Err(err),
                Err(_) => {}
            }
        }
        let Some(timestamp) = &self.trusted.timestamp else {
            return Err(anyhow!("trusted timestamp not set"));
        };
        // A missing entry was refused when the timestamp was loaded.
        let snapshot_meta = timestamp.signed.meta.get("snapshot.json").cloned().flatten().unwrap_or_default();
        let mut length = snapshot_meta.length;
        if length == 0 {
            length = self.cfg.snapshot_max_length;
        }
        let version = if self.trusted.root.signed.consistent_snapshot { snapshot_meta.version.to_string() } else { String::new() };
        let data = self.download_metadata(SNAPSHOT, length, &version)?;
        self.trusted.update_snapshot(&data, false)?;
        self.persist_metadata(SNAPSHOT, &data)
    }

    /// Go `loadTargets`: the cached role when it matches the snapshot, else
    /// the remote one.
    fn load_targets(&mut self, role_name: &str, parent_name: &str) -> Result<Metadata<TargetsType>> {
        if let Some(role) = self.trusted.targets.get(role_name) {
            return Ok(role.clone());
        }
        if let Ok(data) = self.load_local_metadata(role_name) {
            match self.trusted.update_delegated_targets(&data, role_name, parent_name) {
                Ok(()) => return Ok(self.trusted.targets.get(role_name).cloned().expect("stored above")),
                Err(err) if !is_repository_error(&err) => return Err(err),
                Err(_) => {}
            }
        }
        let Some(snapshot) = &self.trusted.snapshot else {
            return Err(anyhow!("trusted snapshot not set"));
        };
        let meta_info = match snapshot.signed.meta.get(&format!("{role_name}.json")) {
            Some(info) => info.clone().unwrap_or_default(),
            None => return Err(anyhow!("role {role_name} not found in snapshot")),
        };
        let mut length = meta_info.length;
        if length == 0 {
            length = self.cfg.targets_max_length;
        }
        let version = if self.trusted.root.signed.consistent_snapshot { meta_info.version.to_string() } else { String::new() };
        let data = self.download_metadata(role_name, length, &version)?;
        self.trusted.update_delegated_targets(&data, role_name, parent_name)?;
        self.persist_metadata(role_name, &data)?;
        Ok(self.trusted.targets.get(role_name).cloned().expect("stored above"))
    }

    /// Go `loadRoot`: every newer root version until a 404, each verified
    /// and persisted. The last one is not older than what an earlier
    /// refresh had, also when the cache was lost since.
    fn load_root(&mut self) -> Result<()> {
        let lower_bound = self.trusted.root.signed.version + 1;
        let upper_bound = lower_bound + self.cfg.max_root_rotations;
        let mut next_version = lower_bound;
        while next_version < upper_bound {
            match self.download_metadata(ROOT, self.cfg.root_max_length, &next_version.to_string()) {
                Err(err) => {
                    if let Some(TufError::DownloadHttp { status_code, .. }) = super::tuf_error(&err) {
                        if *status_code != 404 {
                            return Err(err);
                        }
                        break;
                    }
                    return Err(err);
                }
                Ok(data) => {
                    self.trusted.update_root(&data)?;
                    self.persist_metadata(ROOT, &data)?;
                }
            }
            next_version += 1;
        }
        let (version, known) = (self.trusted.root.signed.version, self.cfg.known_root_version);
        if version < known {
            return Err(TufError::BadVersionNumber(format!("root version {version} is older than version {known} of an earlier refresh")).into());
        }
        Ok(())
    }

    /// Go `preOrderDepthFirstWalk` with `MaxDelegations = 0` semantics
    /// beyond the top level: the top-level targets are searched; delegated
    /// roles are not followed (the repository code never configures any).
    fn pre_order_depth_first_walk(&mut self, target_file_path: &str) -> Result<TargetFiles> {
        let targets = self.load_targets(TARGETS, ROOT)?;
        if let Some(target) = targets.signed.targets.get(target_file_path) {
            return match target {
                Some(target) => Ok(target.clone()),
                // Go returns the nil pointer; the caller then refuses it.
                None => Ok(TargetFiles { path: target_file_path.to_string(), ..Default::default() }),
            };
        }
        if self.cfg.max_delegations > 0 && targets.signed.delegations.is_some() {
            return Err(anyhow!("delegated targets roles are not supported"));
        }
        Err(anyhow!("target {target_file_path} not found"))
    }

    /// Go `persistMetadata`: an atomic write of `<role>.json`, read back.
    fn persist_metadata(&self, role_name: &str, data: &[u8]) -> Result<()> {
        if self.cfg.disable_local_cache {
            return Ok(());
        }
        let dir = &self.cfg.local_metadata_dir;
        let file_name = join(dir, &format!("{}.json", path_escape(role_name)));
        let (mut file, temp_name) = veer_gocompat::os::create_temp(dir, "tuf_tmp").map_err(|err| anyhow!("{err}"))?;
        if let Err(err) = set_mode(&file, 0o644).and_then(|()| file.write_all(data).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("write", &temp_name, &err)))) {
            drop(file);
            let removed = std::fs::remove_file(&temp_name);
            return match removed {
                Ok(()) => Err(err),
                Err(remove_err) => Err(anyhow!("{err:#}\n{}", veer_gocompat::os::path_error("remove", &temp_name, &remove_err))),
            };
        }
        drop(file);
        std::fs::rename(&temp_name, &file_name).map_err(|err| anyhow!("{}", go_link_error("rename", &temp_name, &file_name, &err)))?;
        let read = std::fs::read(&file_name).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &file_name, &err)))?;
        if read != data {
            return Err(anyhow!("failed to persist metadata"));
        }
        Ok(())
    }

    /// Go `downloadMetadata`.
    fn download_metadata(&self, role_name: &str, length: i64, version: &str) -> Result<Vec<u8>> {
        let base = ensure_trailing_slash(&self.cfg.remote_metadata_url);
        let url = if version.is_empty() { format!("{base}{}.json", path_escape(role_name)) } else { format!("{base}{version}.{}.json", path_escape(role_name)) };
        self.cfg.fetcher.download_file(&url, length)
    }

    /// Go `generateTargetFilePath`.
    fn generate_target_file_path(&self, target: &TargetFiles) -> Result<String> {
        if self.cfg.local_targets_dir.is_empty() && !self.cfg.disable_local_cache {
            return Err(TufError::Value("LocalTargetsDir must be set if filepath is not given".to_string()).into());
        }
        Ok(join(&self.cfg.local_targets_dir, &path_escape(&target.path)))
    }

    /// Go `loadLocalMetadata`.
    fn load_local_metadata(&self, role_name: &str) -> std::io::Result<Vec<u8>> {
        std::fs::read(join(&self.cfg.local_metadata_dir, &format!("{role_name}.json")))
    }

}

fn join(dir: &str, name: &str) -> String {
    crate::plugin_control_runtime::pending::filepath_join(dir, name)
}

/// Go `filepath.Base` of a target path (slash separated; Veer refuses
/// backslashes in target paths).
fn go_path_base(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return if path.is_empty() { ".".to_string() } else { "/".to_string() };
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed).to_string()
}

/// Go `ensureTrailingSlash` (URLs never look like Windows paths).
fn ensure_trailing_slash(url: &str) -> String {
    if url.ends_with('/') {
        url.to_string()
    } else {
        format!("{url}/")
    }
}

/// Go `url.PathEscape`.
pub fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'$' | b'&' | b'+' | b':' | b'=' | b'@');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Go `os.WriteFile(path, data, mode)`.
fn write_file(path: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", path, &err)))?;
    file.write_all(data).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("write", path, &err)))?;
    Ok(())
}

fn set_mode(file: &std::fs::File, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(|err| anyhow!("chmod: {}", veer_gocompat::os::io_text(&err)))?;
    }
    #[cfg(not(unix))]
    let _ = (file, mode);
    Ok(())
}

/// Go `*os.LinkError` text.
fn go_link_error(op: &str, old: &str, new: &str, err: &std::io::Error) -> String {
    format!("{op} {old} {new}: {}", veer_gocompat::os::io_text(err))
}
