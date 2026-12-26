//! Read-only API keys (not in Go): named keys for monitoring and scripts,
//! each revocable on its own. A key reads the status, statistics and
//! configuration lists in [`READ_ONLY_KEY_PATHS`] and nothing else: every
//! other path and every method but GET answers 403 `{"code":
//! "read_only_key"}`, whoever adds a route later. It is a Bearer token
//! only; it does not sign in to the panel.
//!
//! The keys live in `auth/read-only-keys.json` in the install directory,
//! beside the panel's session key: name, time and the SHA-256 of each, never
//! the key itself. The file is in no backup. A revocation applies at once in
//! this process and within a second in the other one of a hot restart. A
//! file that exists but cannot be trusted (unreadable, invalid, not owned by
//! the daemon's user or writable by others) makes every key invalid, and
//! nothing here overwrites it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, GoSlice};

use crate::api_read_only::check_read_only_file_owner;
use crate::config::go_trim_space;
use crate::gohttp::Request;
use crate::gosync::Mutex;
use crate::host_settings::refusal;
use crate::management_token::{decode_management_token_sha256, generate_management_token, management_token_sha256, TokenDigest};
use crate::plugin_blob_store::sync_plugin_blob_directory;
use crate::plugin_package_trust::hex_encode;
use crate::web_auth::{constant_time_eq, WebAccess, WebIdentity, WEB_SESSION_KEY_DIR};

/// What every read-only key starts with, so one is told from the API key in
/// a config, a log or a secret scanner.
pub const READ_ONLY_KEY_PREFIX: &str = "veer_ro_";
pub const READ_ONLY_KEYS_FILE: &str = "read-only-keys.json";
pub const READ_ONLY_KEYS_MAX: usize = 64;
pub const READ_ONLY_KEY_NAME_MAX: usize = 64;
/// The realm of a request made with a read-only key.
pub const READ_ONLY_KEY_REALM: &str = "read_only_key";
/// The `code` of a request a read-only key may not make.
pub const READ_ONLY_KEY_ERROR_CODE: &str = "read_only_key";
pub const READ_ONLY_KEY_ERROR: &str = "a read-only key cannot do this: it only reads status, statistics and configuration lists";
/// X-Veer-Auth-Reason of a key that is unknown or revoked.
pub const READ_ONLY_KEY_INVALID: &str = "read_only_key_invalid";

const KEYS_FILE_MAX_BYTES: u64 = 64 << 10;
/// How long a read of the file is reused.
const RECHECK: Duration = Duration::from_secs(1);

/// What a read-only key may GET, by exact path. Left out on purpose:
/// everything that holds or may hold a secret (backups, plugin records,
/// files, logs, audit, dead letters and error texts), the panel's own
/// access settings, and what changes or runs something.
pub const READ_ONLY_KEY_PATHS: &[&str] = &[
    "/api/auth/session",
    "/api/dataplane/accounting",
    "/api/dataplane/latency",
    "/api/devices",
    "/api/egress-nats",
    "/api/egress-nats/stats",
    "/api/egress-targets",
    "/api/host-network",
    "/api/interfaces",
    "/api/ipv6-assignments",
    "/api/kernel/memory",
    "/api/kernel/runtime",
    "/api/managed-network-reservations",
    "/api/managed-networks",
    "/api/managed-networks/runtime-status",
    "/api/ranges",
    "/api/ranges/stats",
    "/api/rules",
    "/api/rules/stats",
    "/api/settings/certificate",
    "/api/settings/system",
    "/api/sites",
    "/api/sites/stats",
    "/api/stats/current-conns",
    "/api/tags",
    "/api/workers",
    "/metrics",
];

/// Whether a read-only key may make this request: a GET of a listed path,
/// written plainly (no escapes the route table could read another way).
pub fn read_only_key_allows(r: &Request) -> bool {
    r.method == "GET" && r.url.raw_path.is_empty() && READ_ONLY_KEY_PATHS.contains(&r.url.path.as_str())
}

/// Whether a presented token claims to be a read-only key.
pub fn is_read_only_key(token: &str) -> bool {
    token.starts_with(READ_ONLY_KEY_PREFIX)
}

veer_gocompat::go_json_struct! {
    /// One key of the file.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ReadOnlyKey ["app.ReadOnlyKey"] {
        /// The first 12 hex digits of `sha256`.
        pub id: String => "id",
        pub name: String => "name",
        /// The key's SHA-256 in lowercase hex.
        pub sha256: String => "sha256",
        /// Unix seconds.
        pub created_at: i64 => "created_at" as "int",
    }
}

veer_gocompat::go_json_struct! {
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    struct ReadOnlyKeysFile ["app.ReadOnlyKeysFile"] {
        keys: GoSlice<ReadOnlyKey> => "keys",
    }
}

fn key_id(digest: &TokenDigest) -> String {
    hex_encode(&digest[..6])
}

type Keys = std::result::Result<Vec<(TokenDigest, ReadOnlyKey)>, String>;

fn decode_keys(data: &[u8]) -> Keys {
    let mut file = ReadOnlyKeysFile::default();
    let mut decoder = json::Decoder::new(data);
    // A field a later version adds may limit a key: refuse, not ignore.
    decoder.disallow_unknown_fields();
    decoder.decode(&mut file).map_err(|err| format!("invalid JSON: {err:#}"))?;
    let mut keys: Vec<(TokenDigest, ReadOnlyKey)> = Vec::with_capacity(file.keys.len());
    for key in file.keys.iter() {
        let digest = decode_management_token_sha256(&key.sha256).ok_or_else(|| format!("key {} has no valid sha256", quote(&key.name)))?;
        if key.id != key_id(&digest) || keys.iter().any(|(_, other)| other.id == key.id) {
            return Err(format!("key {} has a wrong or repeated id", quote(&key.name)));
        }
        keys.push((digest, key.clone()));
    }
    Ok(keys)
}

/// The keys of `path`: none without a file, Err when it cannot be trusted.
fn read_keys(path: &str) -> Keys {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(veer_gocompat::os::path_error("stat", path, &err)),
    };
    if !meta.file_type().is_file() {
        return Err("not a regular file".to_string());
    }
    check_read_only_file_owner(&meta)?;
    if meta.len() > KEYS_FILE_MAX_BYTES {
        return Err(format!("larger than {KEYS_FILE_MAX_BYTES} bytes"));
    }
    let data = std::fs::read(path).map_err(|err| veer_gocompat::os::path_error("open", path, &err))?;
    decode_keys(&data)
}

/// The name a key is made with: trimmed, one line, not empty.
fn checked_name(name: &str) -> Result<String> {
    let name = go_trim_space(name);
    if name.is_empty() || name.chars().count() > READ_ONLY_KEY_NAME_MAX || name.chars().any(char::is_control) {
        return Err(refusal(400, "key_name_invalid", format!("a read-only key needs a name of 1 to {READ_ONLY_KEY_NAME_MAX} characters without control characters")));
    }
    Ok(name.to_string())
}

struct Cached {
    checked_at: Option<Instant>,
    keys: Keys,
}

/// The daemon's view of the keys and the only way to change them.
pub struct ReadOnlyKeys {
    dir: String,
    path: String,
    cache: Mutex<Cached>,
}

impl ReadOnlyKeys {
    /// The keys of the installation in `base_dir`.
    pub fn in_dir(base_dir: &str) -> Arc<ReadOnlyKeys> {
        let dir = veer_gocompat::filepath::join(&[base_dir, WEB_SESSION_KEY_DIR]);
        let path = veer_gocompat::filepath::join(&[&dir, READ_ONLY_KEYS_FILE]);
        Arc::new(ReadOnlyKeys { dir, path, cache: Mutex::new(Cached { checked_at: None, keys: Ok(Vec::new()) }) })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Reads the file again on the next request (tests).
    #[cfg(test)]
    pub(crate) fn invalidate(&self) {
        self.cache.lock().checked_at = None;
    }

    /// Takes what was read; logs a file that stops or starts being usable.
    fn store(&self, cache: &mut Cached, keys: Keys) {
        if let Err(err) = &keys {
            if cache.keys.as_ref().err() != Some(err) {
                veer_gocompat::log::printf!("auth: {} cannot be used ({err}), so no read-only key is accepted", self.path);
            }
        } else if cache.keys.is_err() {
            veer_gocompat::log::printf!("auth: {} is usable again", self.path);
        }
        cache.keys = keys;
        cache.checked_at = Some(Instant::now());
    }

    /// The key `token` is, from a read at most a second old.
    pub fn find(&self, token: &str) -> Option<ReadOnlyKey> {
        if !is_read_only_key(token) {
            return None;
        }
        let digest = management_token_sha256(token);
        let mut cache = self.cache.lock();
        if cache.checked_at.is_none_or(|at| at.elapsed() >= RECHECK) {
            self.store(&mut cache, read_keys(&self.path));
        }
        let keys = cache.keys.as_ref().ok()?;
        keys.iter().find(|(known, _)| constant_time_eq(known, &digest)).map(|(_, key)| key.clone())
    }

    fn unusable(&self, err: &str) -> anyhow::Error {
        refusal(500, "keys_unusable", format!("{} cannot be used ({err}): repair it, or delete it to start without read-only keys", self.path))
    }

    /// The keys, oldest first.
    pub fn list(&self) -> Result<Vec<ReadOnlyKey>> {
        let mut cache = self.cache.lock();
        self.store(&mut cache, read_keys(&self.path));
        match &cache.keys {
            Ok(keys) => Ok(keys.iter().map(|(_, key)| key.clone()).collect()),
            Err(err) => Err(self.unusable(err)),
        }
    }

    /// Reads the file, changes it and writes it, one process at a time (the
    /// two of a hot restart both answer the API for a moment).
    fn change<T>(&self, change: impl FnOnce(&mut Vec<ReadOnlyKey>) -> Result<T>) -> Result<T> {
        let mut cache = self.cache.lock();
        veer_gocompat::os::mkdir_all(&self.dir, 0o700).map_err(|err| anyhow!("{err}"))?;
        let _lock = lock_file(&format!("{}.lock", self.path))?;
        let mut keys: Vec<ReadOnlyKey> = match read_keys(&self.path) {
            Ok(keys) => keys.into_iter().map(|(_, key)| key).collect(),
            Err(err) => {
                let refused = self.unusable(&err);
                self.store(&mut cache, Err(err));
                return Err(refused);
            }
        };
        let done = change(&mut keys)?;
        let mut data = json::marshal_indent(&ReadOnlyKeysFile { keys: keys.into() }, "", "  ")?;
        data.push(b'\n');
        let written = crate::plugin_repository::write_plugin_package_file_atomic(&self.path, &data, true, 0o600)
            // A revoked key must not come back after a power loss.
            .and_then(|()| sync_plugin_blob_directory(&self.dir).map_err(|err| anyhow!(veer_gocompat::os::path_error("sync", &self.dir, &err))));
        // Whatever the write left behind is what counts from here on.
        self.store(&mut cache, read_keys(&self.path));
        written.map(|()| done)
    }

    /// Makes a key: its record and the key itself, which nothing shows again.
    pub fn create(&self, name: &str) -> Result<(ReadOnlyKey, String)> {
        let name = checked_name(name)?;
        let token = format!("{READ_ONLY_KEY_PREFIX}{}", generate_management_token()?);
        let digest = management_token_sha256(&token);
        let key = ReadOnlyKey { id: key_id(&digest), name, sha256: hex_encode(&digest), created_at: veer_gocompat::time::GoTime::now().unix_sec() };
        self.change(|keys| {
            if keys.len() >= READ_ONLY_KEYS_MAX {
                return Err(refusal(409, "key_limit", format!("there are {READ_ONLY_KEYS_MAX} read-only keys already: revoke one first")));
            }
            if keys.iter().any(|other| other.name.to_lowercase() == key.name.to_lowercase()) {
                return Err(refusal(409, "key_name_taken", format!("there is a read-only key named {} already", quote(&key.name))));
            }
            keys.push(key.clone());
            Ok(())
        })?;
        Ok((key, token))
    }

    /// Revokes the key with this id.
    pub fn revoke(&self, id: &str) -> Result<ReadOnlyKey> {
        self.change(|keys| {
            let at = keys.iter().position(|key| key.id == id).ok_or_else(|| refusal(404, "key_not_found", format!("there is no read-only key {}", quote(id))))?;
            Ok(keys.remove(at))
        })
    }
}

/// Holds an exclusive lock on `path` until dropped.
fn lock_file(path: &str) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|err| anyhow!(veer_gocompat::os::path_error("open", path, &err)))?;
    file.lock().map_err(|err| anyhow!(veer_gocompat::os::path_error("lock", path, &err)))?;
    Ok(file)
}

impl ReadOnlyKey {
    /// Who a request with this key acts as.
    pub fn identity(&self) -> WebIdentity {
        WebIdentity { realm: READ_ONLY_KEY_REALM.into(), user: self.name.clone(), via: "bearer".into(), ticket: None, access: WebAccess::ReadOnlyKey }
    }
}

#[cfg(test)]
mod tests;
