//! Port of internal/app/plugin_secrets.go: the plugin secret store. A
//! keyring file beside the database (`<db>.veer-secrets.key`, mode 0600,
//! at most 8 keys) holds AES-256-GCM master keys; secret values are stored
//! as envelopes `{"$veer_secret":{"v":1,"kid":..,"nonce":..,"ciphertext":..}}`
//! whose AAD binds plugin, resource, record key and value path, so records
//! written by Go decrypt here and the other way round. Records of the
//! `$secrets` resource are one envelope; resources with `secret_fields`
//! encrypt each such field at any depth (plugin_secret_fields). Migration
//! encrypts plaintext and re-encrypts envelopes of an older key; rotation
//! writes a transitional keyring (old and new keys), re-encrypts, then
//! keeps the new key alone, and recovers an interrupted rotation first.
//!
//! Go walks maps in random order; here operation fields go in a fixed
//! order and objects in key order (only which error of a broken row comes
//! first can differ).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, Decoder, EmptyStruct, GoMap, GoValue, RawJson};
use veer_gocompat::time::GoTime;
use veer_store::{self as store, Db, PluginOperation, PluginRecord, RuleStore};

use crate::gosync::{Mutex, RwLock};
use crate::model::{PluginCatalog, PluginResource, LoadedPlugin};
use crate::plugin_control_operations::{PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN, PLUGIN_OPERATION_SECRET_RESOURCE_ID};
use crate::plugin_control_runtime::pending::fill_random;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost, PluginControlManager, PLUGIN_CONTROL_SECRET_RESOURCE_ID};
use crate::plugin_secret_fields::{plugin_secret_value_path, transform_plugin_secret_fields, walk_plugin_json};
use crate::procmgr::ProcessManager;

pub const PLUGIN_SECRET_KEYRING_VERSION: i64 = 1;
pub const PLUGIN_SECRET_ENVELOPE_VERSION: i64 = 1;
pub const PLUGIN_SECRET_MASTER_KEY_BYTES: usize = 32;
pub const PLUGIN_SECRET_KEY_FILE_SUFFIX: &str = ".veer-secrets.key";
pub const PLUGIN_SECRET_ENVELOPE_FIELD: &str = "$veer_secret";
pub const PLUGIN_SECRET_AAD_DOMAIN: &str = "veer-plugin-secret-v1\x00";
pub const PLUGIN_SECRET_KEYRING_MAX_BYTES: u64 = 64 << 10;
pub const PLUGIN_SECRET_KEYRING_MAX_KEYS: usize = 8;

veer_gocompat::go_json_struct! {
    /// Go `pluginSecretKeyringFile`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginSecretKeyringFile ["app.pluginSecretKeyringFile"] {
        pub version: i64 => "version" as "int",
        pub active_key: String => "active_key",
        pub keys: GoMap<String, String> => "keys",
        pub updated_at: String => "updated_at",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginSecretEnvelope`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginSecretEnvelope ["app.pluginSecretEnvelope"] {
        pub version: i64 => "v" as "int",
        pub key_id: String => "kid",
        pub nonce: String => "nonce",
        pub ciphertext: String => "ciphertext",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginSecretEnvelopeObject`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginSecretEnvelopeObject ["app.pluginSecretEnvelopeObject"] {
        pub secret: Option<Box<PluginSecretEnvelope>> => "$veer_secret",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginSecretRotationResult`.
    #[derive(Debug, Clone, Default, PartialEq)]
    pub struct PluginSecretRotationResult ["app.pluginSecretRotationResult"] {
        pub active_key: String => "active_key",
        pub rotated_at: String => "rotated_at",
    }
}

/// Go's `activeID` and `keys` (behind `mu`).
#[derive(Default)]
struct Keys {
    active_id: String,
    keys: HashMap<String, Vec<u8>>,
}

/// Go `pluginSecretStore`. `operation_mu` is Go's `operationMu`: record
/// encryption and plugin operations hold it shared, migration and
/// rotation exclusively.
pub struct PluginSecretStore {
    pub operation_mu: RwLock<()>,
    keys: RwLock<Keys>,
    /// Go `db` (None for a store opened over a bare rule store, which can
    /// encrypt and decrypt but not migrate or rotate).
    db: Option<Db>,
    pub key_path: String,
}

impl std::fmt::Debug for PluginSecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginSecretStore").field("key_path", &self.key_path).finish_non_exhaustive()
    }
}

/// Go `pluginSecretKeyFileMu`.
static PLUGIN_SECRET_KEY_FILE_MU: Mutex<()> = Mutex::new(());

/// Go `newPluginSecretStore`: the keyring next to the database file
/// (created on first use), or an ephemeral key for an in-memory
/// database; None without a database.
pub fn new_plugin_secret_store(db: Option<&Db>) -> Result<Option<Arc<PluginSecretStore>>> {
    let Some(db) = db else { return Ok(None) };
    open_plugin_secret_store(db, Some(db.clone())).map(Some)
}

/// [`new_plugin_secret_store`] over any rule store (no migration or
/// rotation: those need the database itself).
pub fn new_plugin_secret_store_for_rules(db: &dyn RuleStore) -> Result<Arc<PluginSecretStore>> {
    open_plugin_secret_store(db, None)
}

fn open_plugin_secret_store(rules: &dyn RuleStore, db: Option<Db>) -> Result<Arc<PluginSecretStore>> {
    let database_path = plugin_secret_database_path(rules)?;
    let mut keys = Keys::default();
    let mut key_path = String::new();
    if database_path.is_empty() {
        let mut key = vec![0u8; PLUGIN_SECRET_MASTER_KEY_BYTES];
        fill_random(&mut key).map_err(|err| anyhow!("generate ephemeral plugin secret key: {err:#}"))?;
        keys.active_id = plugin_secret_key_id(&key);
        keys.keys.insert(keys.active_id.clone(), key);
    } else {
        key_path = format!("{database_path}{PLUGIN_SECRET_KEY_FILE_SUFFIX}");
        let _guard = PLUGIN_SECRET_KEY_FILE_MU.lock();
        let keyring = load_or_create_plugin_secret_keyring(&key_path)?;
        keys.active_id = keyring.active_key.clone();
        for (id, encoded) in keyring.keys.iter() {
            let key = veer_gocompat::base64::decode_string(encoded).ok().filter(|key| key.len() == PLUGIN_SECRET_MASTER_KEY_BYTES && plugin_secret_key_id(key) == *id);
            let Some(key) = key else { return Err(anyhow!("plugin secret key {id} failed integrity validation")) };
            keys.keys.insert(id.clone(), key);
        }
        if !keys.keys.contains_key(&keys.active_id) {
            return Err(anyhow!("plugin secret active key {} is missing", keys.active_id));
        }
    }
    Ok(Arc::new(PluginSecretStore { operation_mu: RwLock::new(()), keys: RwLock::new(keys), db, key_path }))
}

/// Go `pluginSecretDatabasePath`: the absolute path of the `main`
/// database, empty for an in-memory one.
pub fn plugin_secret_database_path(db: &dyn RuleStore) -> Result<String> {
    let rows = store::query_rows(db, "PRAGMA database_list", &[], |row| Ok((row.string(1)?, row.string(2)?)))
        .map_err(|err| anyhow!("query plugin secret database path: {err:#}"))?;
    for (name, path) in rows {
        if name == "main" {
            if crate::config::go_trim_space(&path).is_empty() {
                return Ok(String::new());
            }
            let absolute = std::path::absolute(&path)?;
            return Ok(absolute.to_string_lossy().into_owned());
        }
    }
    Ok(String::new())
}

/// Go `os.MkdirAll(dir, 0o700)`.
fn mkdir_all_private(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Go `os.SameFile` (device and inode; Windows has no stable file index
/// in std, so only the kind is compared there).
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.is_file() == b.is_file()
    }
}

/// Go `loadOrCreatePluginSecretKeyring`: the keyring at `path`, a new
/// one-key keyring when there is none. The file must be a regular file
/// (not a symlink, not replaced while it is opened) of at most 64 KiB; it
/// is made 0600 and decoded strictly.
pub fn load_or_create_plugin_secret_keyring(path: &str) -> Result<PluginSecretKeyringFile> {
    let abs_path = std::path::absolute(path)?;
    let parent = abs_path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("/"));
    mkdir_all_private(&parent)?;
    let info = match std::fs::symlink_metadata(&abs_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut key = vec![0u8; PLUGIN_SECRET_MASTER_KEY_BYTES];
            fill_random(&mut key)?;
            let id = plugin_secret_key_id(&key);
            let keyring = PluginSecretKeyringFile {
                version: PLUGIN_SECRET_KEYRING_VERSION,
                active_key: id.clone(),
                keys: GoMap::from(BTreeMap::from([(id, veer_gocompat::base64::encode_to_string(&key))])),
                updated_at: GoTime::now().utc().format_rfc3339_nano(),
            };
            write_plugin_secret_keyring_atomic(&abs_path, &keyring)?;
            return Ok(keyring);
        }
        Err(err) => return Err(err.into()),
        Ok(info) => info,
    };
    if info.file_type().is_symlink() || !info.is_file() {
        return Err(anyhow!("plugin secret key path must be a regular file"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let mut file = options.open(&abs_path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || !same_file(&info, &opened) {
        return Err(anyhow!("plugin secret key path changed while opening"));
    }
    if opened.len() == 0 || opened.len() > PLUGIN_SECRET_KEYRING_MAX_BYTES {
        return Err(anyhow!("plugin secret keyring size is invalid"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|err| anyhow!("secure plugin secret key permissions: {err}"))?;
    }
    let (data, _) = crate::plugin_paths::read_bounded_regular_file(&mut file, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
    let mut decoder = Decoder::new(&data[..]);
    decoder.disallow_unknown_fields();
    let mut keyring = PluginSecretKeyringFile::default();
    decoder.decode(&mut keyring).map_err(|err| anyhow!("decode plugin secret keyring: {err}"))?;
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        Ok(()) => return Err(anyhow!("plugin secret keyring contains trailing JSON")),
        Err(err) => return Err(anyhow!("decode plugin secret keyring trailer: {err}")),
    }
    validate_plugin_secret_keyring(&keyring)?;
    Ok(keyring)
}

/// Go `writePluginSecretKeyringAtomic`: indented JSON in a 0600 temp file
/// beside `path`, synced and renamed into place.
pub fn write_plugin_secret_keyring_atomic(path: &Path, keyring: &PluginSecretKeyringFile) -> Result<()> {
    validate_plugin_secret_keyring(keyring)?;
    let data = json::marshal_indent(keyring, "", "  ")?;
    let dir = path.parent().ok_or_else(|| anyhow!("plugin secret key path has no directory"))?;
    mkdir_all_private(dir)?;
    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let temp: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let temp_path = dir.join(format!(".veer-secrets-{temp}"));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp_path, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

/// Go `validatePluginSecretKeyring`.
pub fn validate_plugin_secret_keyring(keyring: &PluginSecretKeyringFile) -> Result<()> {
    if keyring.version != PLUGIN_SECRET_KEYRING_VERSION
        || keyring.active_key.len() != 32
        || keyring.keys.is_empty()
        || keyring.keys.len() > PLUGIN_SECRET_KEYRING_MAX_KEYS
    {
        return Err(anyhow!("plugin secret keyring is invalid"));
    }
    if !keyring.keys.contains_key(&keyring.active_key) {
        return Err(anyhow!("plugin secret active key {} is missing", keyring.active_key));
    }
    for (id, encoded) in keyring.keys.iter() {
        let valid = veer_gocompat::base64::decode_string(encoded).ok().is_some_and(|key| key.len() == PLUGIN_SECRET_MASTER_KEY_BYTES && plugin_secret_key_id(&key) == *id);
        if !valid {
            return Err(anyhow!("plugin secret key {id} failed integrity validation"));
        }
    }
    Ok(())
}

/// Go `pluginSecretKeyID`: the first 16 bytes of the key's sha256, hex.
pub fn plugin_secret_key_id(key: &[u8]) -> String {
    Sha256::digest(key)[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `pluginSecretAAD`.
pub fn plugin_secret_aad(plugin_id: &str, resource_id: &str, record_key: &str, path: &str) -> Vec<u8> {
    format!("{PLUGIN_SECRET_AAD_DOMAIN}{plugin_id}\x00{resource_id}\x00{record_key}\x00{path}").into_bytes()
}

/// Go `decodePluginSecretEnvelope`: None when `value` is not an envelope
/// object, else the envelope or why it is invalid.
pub fn decode_plugin_secret_envelope(value: &[u8]) -> Option<Result<PluginSecretEnvelope>> {
    let mut fields: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(value, &mut fields).is_err() || fields.is_nil() {
        return None;
    }
    if !fields.contains_key(PLUGIN_SECRET_ENVELOPE_FIELD) {
        return None;
    }
    let mut decoder = Decoder::new(value);
    decoder.disallow_unknown_fields();
    let mut object = PluginSecretEnvelopeObject::default();
    if let Err(err) = decoder.decode(&mut object) {
        return Some(Err(anyhow!("decode plugin secret envelope: {err}")));
    }
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        _ => return Some(Err(anyhow!("plugin secret envelope contains trailing JSON"))),
    }
    let Some(secret) = object.secret else { return Some(Err(anyhow!("plugin secret envelope is invalid"))) };
    if secret.key_id.len() != 32 || secret.nonce.is_empty() || secret.ciphertext.is_empty() {
        return Some(Err(anyhow!("plugin secret envelope is invalid")));
    }
    if !secret.key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(Err(anyhow!("plugin secret envelope key id is invalid")));
    }
    Some(Ok(*secret))
}

/// Go `pluginSecretEnvelopeKeyID`: the key id of a valid envelope.
pub fn plugin_secret_envelope_key_id(raw: &[u8]) -> Option<String> {
    match decode_plugin_secret_envelope(raw) {
        Some(Ok(envelope)) => Some(envelope.key_id),
        _ => None,
    }
}

/// The key id of `value` when it unmarshals (leniently, as Go's
/// `json.Unmarshal` into `pluginSecretEnvelopeObject`) to an envelope.
fn lenient_envelope_key_id(value: &[u8]) -> Option<String> {
    let mut envelope = PluginSecretEnvelopeObject::default();
    if json::unmarshal(value, &mut envelope).is_err() {
        return None;
    }
    envelope.secret.map(|secret| secret.key_id)
}

impl PluginSecretStore {
    /// A store with one given key and no keyring file (tests and fixtures).
    pub fn with_key(key: Vec<u8>) -> PluginSecretStore {
        let id = plugin_secret_key_id(&key);
        PluginSecretStore {
            operation_mu: RwLock::new(()),
            keys: RwLock::new(Keys { active_id: id.clone(), keys: HashMap::from([(id, key)]) }),
            db: None,
            key_path: String::new(),
        }
    }

    /// The active key's id (Go `activeID`).
    pub fn active_key_id(&self) -> String {
        self.keys.read().active_id.clone()
    }

    /// How many keys the store holds (Go `len(keys)`).
    pub fn key_count(&self) -> usize {
        self.keys.read().keys.len()
    }

    /// Makes `key` the active key next to the others (tests: an interrupted
    /// rotation's in-memory state).
    #[cfg(test)]
    pub(crate) fn insert_active_key_for_test(&self, key: Vec<u8>) -> BTreeMap<String, String> {
        let mut keys = self.keys.write();
        let id = plugin_secret_key_id(&key);
        keys.active_id = id.clone();
        keys.keys.insert(id, key);
        keys.keys.iter().map(|(id, key)| (id.clone(), veer_gocompat::base64::encode_to_string(key))).collect()
    }

    /// Go `encryptJSON`: AES-256-GCM with a random nonce under the active
    /// key, as an envelope.
    pub fn encrypt_json(&self, plugin_id: &str, resource_id: &str, record_key: &str, path: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        fill_random(&mut nonce)?;
        self.encrypt_json_with_nonce(plugin_id, resource_id, record_key, path, plaintext, &nonce)
    }

    /// [`encrypt_json`](Self::encrypt_json) with a given nonce (fixtures).
    pub fn encrypt_json_with_nonce(&self, plugin_id: &str, resource_id: &str, record_key: &str, path: &str, plaintext: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>> {
        let (key_id, key) = {
            let keys = self.keys.read();
            (keys.active_id.clone(), keys.keys.get(&keys.active_id).cloned().unwrap_or_default())
        };
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("crypto/aes: invalid key size {}", key.len()))?;
        let aad = plugin_secret_aad(plugin_id, resource_id, record_key, path);
        let ciphertext = cipher.encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: &aad }).map_err(|_| anyhow!("cipher: message authentication failed"))?;
        let envelope = PluginSecretEnvelopeObject {
            secret: Some(Box::new(PluginSecretEnvelope {
                version: PLUGIN_SECRET_ENVELOPE_VERSION,
                key_id,
                nonce: veer_gocompat::base64::encode_to_string(nonce),
                ciphertext: veer_gocompat::base64::encode_to_string(&ciphertext),
            })),
        };
        Ok(json::marshal(&envelope)?)
    }

    /// Go `decryptJSON`: the clear JSON and whether `value` was an
    /// envelope (a plain value comes back as it is).
    pub fn decrypt_json(&self, plugin_id: &str, resource_id: &str, record_key: &str, path: &str, value: &[u8]) -> Result<(Vec<u8>, bool)> {
        let envelope = match decode_plugin_secret_envelope(value) {
            None => return Ok((value.to_vec(), false)),
            Some(Err(err)) => return Err(err),
            Some(Ok(envelope)) => envelope,
        };
        if envelope.version != PLUGIN_SECRET_ENVELOPE_VERSION {
            return Err(anyhow!("unsupported plugin secret envelope version {}", envelope.version));
        }
        let key = self.keys.read().keys.get(&envelope.key_id).cloned().unwrap_or_default();
        if key.len() != PLUGIN_SECRET_MASTER_KEY_BYTES {
            return Err(anyhow!("plugin secret key {} is unavailable", envelope.key_id));
        }
        let nonce = veer_gocompat::base64::decode_string(&envelope.nonce).map_err(|err| anyhow!("decode plugin secret nonce: {err}"))?;
        let ciphertext = veer_gocompat::base64::decode_string(&envelope.ciphertext).map_err(|err| anyhow!("decode plugin secret ciphertext: {err}"))?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| anyhow!("crypto/aes: invalid key size {}", key.len()))?;
        if nonce.len() != 12 {
            return Err(anyhow!("plugin secret nonce has length {}, want 12", nonce.len()));
        }
        if ciphertext.len() < 16 {
            return Err(anyhow!("plugin secret ciphertext is shorter than the authentication tag"));
        }
        let aad = plugin_secret_aad(plugin_id, resource_id, record_key, path);
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ciphertext, aad: &aad })
            .map_err(|_| anyhow!("authenticate plugin secret {plugin_id}/{resource_id}/{record_key}: cipher: message authentication failed"))?;
        if !json::valid(&plaintext) {
            return Err(anyhow!("decrypted plugin secret is not valid JSON"));
        }
        Ok((plaintext, true))
    }

    /// Go `encryptRecordData`.
    pub fn encrypt_record_data(&self, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str) -> Result<String> {
        let _op = self.operation_mu.read();
        self.encrypt_record_data_unlocked(plugin_id, resource, record_key, data_json)
    }

    /// Go `encryptRecordDataUnlocked`: a `$secrets` record becomes one
    /// envelope; each secret field not yet an envelope is encrypted.
    pub fn encrypt_record_data_unlocked(&self, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str) -> Result<String> {
        if resource.id == PLUGIN_CONTROL_SECRET_RESOURCE_ID {
            let encrypted = self.encrypt_json(plugin_id, &resource.id, record_key, "$", data_json.as_bytes())?;
            return Ok(String::from_utf8_lossy(&encrypted).into_owned());
        }
        if resource.secret_fields.is_empty() {
            return Ok(data_json.to_string());
        }
        require_json_object(data_json)?;
        let out = transform_plugin_secret_fields(data_json.as_bytes(), resource, &mut |path, value| {
            let (_, encrypted) = self.decrypt_json(plugin_id, &resource.id, record_key, path, value)?;
            if encrypted {
                return Ok(value.to_vec());
            }
            self.encrypt_json(plugin_id, &resource.id, record_key, path, value)
        })?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Go `decryptRecordData`: the clear data and whether anything was
    /// encrypted.
    pub fn decrypt_record_data(&self, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str) -> Result<(String, bool)> {
        let _op = self.operation_mu.read();
        self.decrypt_record_data_unlocked(plugin_id, resource, record_key, data_json)
    }

    /// Go `decryptRecordDataUnlocked`.
    pub fn decrypt_record_data_unlocked(&self, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str) -> Result<(String, bool)> {
        if resource.id == PLUGIN_CONTROL_SECRET_RESOURCE_ID {
            let (value, encrypted) = self.decrypt_json(plugin_id, &resource.id, record_key, "$", data_json.as_bytes())?;
            return Ok((String::from_utf8_lossy(&value).into_owned(), encrypted));
        }
        if resource.secret_fields.is_empty() {
            return Ok((data_json.to_string(), false));
        }
        require_json_object(data_json)?;
        let mut changed = false;
        let out = transform_plugin_secret_fields(data_json.as_bytes(), resource, &mut |path, value| {
            let (plaintext, encrypted) = self.decrypt_json(plugin_id, &resource.id, record_key, path, value)?;
            changed |= encrypted;
            Ok(plaintext)
        })?;
        Ok((String::from_utf8_lossy(&out).into_owned(), changed))
    }

    /// Go `decryptRecord`.
    pub fn decrypt_record(&self, mut record: PluginRecord, resource: &PluginResource) -> Result<PluginRecord> {
        let (data_json, _) = self.decrypt_record_data(&record.plugin_id, resource, &record.record_key, &record.data_json)?;
        record.data_json = data_json;
        Ok(record)
    }

    /// Go `decryptRecords`.
    pub fn decrypt_records(&self, records: Vec<PluginRecord>, resource: &PluginResource) -> Result<Vec<PluginRecord>> {
        records.into_iter().map(|record| self.decrypt_record(record, resource)).collect()
    }

    /// Go `migratePluginSecrets`: encrypts what is still plaintext and
    /// re-encrypts envelopes of older keys across every plugin's records
    /// and operations, then drops the older keys from the keyring.
    pub fn migrate_plugin_secrets(&self, catalog: &PluginCatalog) -> Result<()> {
        let _op = self.operation_mu.write();
        self.migrate_plugin_secrets_unlocked(catalog)?;
        let _file = PLUGIN_SECRET_KEY_FILE_MU.lock();
        self.finalize_transitional_keyring_locked(&GoTime::now().utc())
    }

    /// Go `migratePluginSecretsUnlocked`: one transaction over the
    /// `$secrets` records, the secret-field resources of the catalog's
    /// plugins, envelopes found in any other record, and every operation.
    pub fn migrate_plugin_secrets_unlocked(&self, catalog: &PluginCatalog) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        let tx = db.begin()?;
        let mut seen = HashSet::new();
        let secret_records = store::get_plugin_records_by_resource(&tx, PLUGIN_CONTROL_SECRET_RESOURCE_ID)?;
        let secret_resource = PluginResource { id: PLUGIN_CONTROL_SECRET_RESOURCE_ID.to_string(), ..Default::default() };
        self.migrate_plugin_secret_record_set(&tx, &secret_records, &secret_resource, &mut seen)?;
        for plugin in catalog.plugins.iter() {
            if plugin.builtin {
                continue;
            }
            for resource in plugin.resources.iter() {
                if resource.secret_fields.is_empty() {
                    continue;
                }
                let records = store::get_plugin_records(&tx, plugin.id(), &resource.id)?;
                self.migrate_plugin_secret_record_set(&tx, &records, resource, &mut seen)?;
            }
        }
        for record in store::get_all_plugin_records(&tx)? {
            if seen.contains(&record.id) {
                continue;
            }
            let (updated, changed) = self.reencrypt_discovered_envelopes(&record)?;
            if changed {
                store::rewrite_plugin_record_data(&tx, record.id, &updated)?;
            }
        }
        for operation in store::get_all_plugin_operations(&tx)? {
            let (updated, changed) = self.reencrypt_plugin_operation(operation)?;
            if changed {
                store::rewrite_plugin_operation_payloads(&tx, &updated)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Go `migratePluginSecretsForPlugin`: [`migrate_plugin_secrets`] for
    /// one plugin's secret-field resources and operations (no keyring
    /// finalization).
    pub fn migrate_plugin_secrets_for_plugin(&self, plugin: &LoadedPlugin) -> Result<()> {
        let Some(db) = &self.db else { return Ok(()) };
        let _op = self.operation_mu.write();
        let tx = db.begin()?;
        let mut seen = HashSet::new();
        for resource in plugin.resources.iter() {
            if resource.secret_fields.is_empty() {
                continue;
            }
            let records = store::get_plugin_records(&tx, plugin.id(), &resource.id)?;
            self.migrate_plugin_secret_record_set(&tx, &records, resource, &mut seen)?;
        }
        for operation in store::get_plugin_operations(&tx, plugin.id(), "", "", PLUGIN_OPERATION_MAX_RECORDS_PER_PLUGIN)? {
            let (updated, changed) = self.reencrypt_plugin_operation(operation)?;
            if changed {
                store::rewrite_plugin_operation_payloads(&tx, &updated)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Go `reencryptPluginOperation`: every payload field not already an
    /// envelope of the active key is (decrypted and) encrypted under it.
    fn reencrypt_plugin_operation(&self, mut operation: PluginOperation) -> Result<(PluginOperation, bool)> {
        let active = self.active_key_id();
        let mut changed = false;
        let plugin_id = operation.plugin_id.clone();
        let operation_id = operation.operation_id.clone();
        for (field, target) in [
            ("input", &mut operation.input_json),
            ("state", &mut operation.state_json),
            ("result", &mut operation.result_json),
            ("error", &mut operation.error_json),
        ] {
            let raw = target.as_bytes();
            if plugin_secret_envelope_key_id(raw).is_some_and(|key_id| key_id == active) {
                continue;
            }
            let (decoded, encrypted) = self.decrypt_json(&plugin_id, PLUGIN_OPERATION_SECRET_RESOURCE_ID, &operation_id, field, raw)?;
            let plaintext = if encrypted { decoded } else { raw.to_vec() };
            if !json::valid(&plaintext) {
                return Err(anyhow!("plugin operation {operation_id} field {field} is invalid JSON"));
            }
            let ciphertext = self.encrypt_json(&plugin_id, PLUGIN_OPERATION_SECRET_RESOURCE_ID, &operation_id, field, &plaintext)?;
            *target = String::from_utf8_lossy(&ciphertext).into_owned();
            changed = true;
        }
        Ok((operation, changed))
    }

    /// Go `migratePluginSecretRecordSet`.
    fn migrate_plugin_secret_record_set(&self, tx: &dyn RuleStore, records: &[PluginRecord], resource: &PluginResource, seen: &mut HashSet<i64>) -> Result<()> {
        for record in records {
            if !seen.insert(record.id) {
                continue;
            }
            let (plaintext, encrypted) = self.decrypt_record_data_unlocked(&record.plugin_id, resource, &record.record_key, &record.data_json)?;
            if encrypted && self.record_uses_active_key(&record.data_json, resource) {
                continue;
            }
            let encrypted_json = self.encrypt_record_data_unlocked(&record.plugin_id, resource, &record.record_key, &plaintext)?;
            if encrypted_json != record.data_json {
                store::rewrite_plugin_record_data(tx, record.id, &encrypted_json)?;
            }
        }
        Ok(())
    }

    /// Go `recordUsesActiveKey`: whether every secret of the record is an
    /// envelope of the active key.
    fn record_uses_active_key(&self, data_json: &str, resource: &PluginResource) -> bool {
        let active = self.active_key_id();
        if resource.id == PLUGIN_CONTROL_SECRET_RESOURCE_ID {
            return lenient_envelope_key_id(data_json.as_bytes()).is_some_and(|key_id| key_id == active);
        }
        let mut all_active = true;
        let result = transform_plugin_secret_fields(data_json.as_bytes(), resource, &mut |_, value| {
            if lenient_envelope_key_id(value).is_none_or(|key_id| key_id != active) {
                all_active = false;
            }
            Ok(value.to_vec())
        });
        result.is_ok() && all_active
    }

    /// Go `reencryptDiscoveredEnvelopes`: a record outside the secret
    /// contracts that holds envelopes (whole or nested) of an older key
    /// gets them re-encrypted; envelopes that do not decrypt stay as they
    /// are.
    pub fn reencrypt_discovered_envelopes(&self, record: &PluginRecord) -> Result<(String, bool)> {
        let active = self.active_key_id();
        let raw = record.data_json.as_bytes();
        if let Some(key_id) = plugin_secret_envelope_key_id(raw) {
            if key_id == active {
                return Ok((record.data_json.clone(), false));
            }
            let Ok((plaintext, _)) = self.decrypt_json(&record.plugin_id, &record.resource_id, &record.record_key, "$", raw) else {
                return Ok((record.data_json.clone(), false));
            };
            let encrypted = self.encrypt_json(&record.plugin_id, &record.resource_id, &record.record_key, "$", &plaintext)?;
            return Ok((String::from_utf8_lossy(&encrypted).into_owned(), true));
        }
        let mut changed = false;
        let mut visit = |path: &[String], value: &[u8]| -> Result<(Vec<u8>, bool)> {
            let Some(key_id) = plugin_secret_envelope_key_id(value) else { return Ok((value.to_vec(), false)) };
            if key_id == active {
                return Ok((value.to_vec(), true));
            }
            let field = plugin_secret_value_path(path);
            let Ok((plaintext, _)) = self.decrypt_json(&record.plugin_id, &record.resource_id, &record.record_key, &field, value) else {
                return Ok((value.to_vec(), true));
            };
            let encrypted = self.encrypt_json(&record.plugin_id, &record.resource_id, &record.record_key, &field, &plaintext)?;
            changed = true;
            Ok((encrypted, true))
        };
        let out = walk_plugin_json(raw, &mut Vec::new(), &mut visit)?;
        Ok((String::from_utf8_lossy(&out).into_owned(), changed))
    }

    /// Go `rotate`: a new active key. Refused while resource migrations
    /// are pending; an interrupted rotation (several keys) is completed
    /// first.
    pub fn rotate(&self, catalog: &PluginCatalog) -> Result<PluginSecretRotationResult> {
        let Some(db) = &self.db else { return Err(anyhow!("persistent plugin secret key rotation is unavailable")) };
        if self.key_path.is_empty() {
            return Err(anyhow!("persistent plugin secret key rotation is unavailable"));
        }
        let _op = self.operation_mu.write();
        let pending = store::get_plugin_resource_migrations(db, "")?;
        if !pending.is_empty() {
            return Err(anyhow!("plugin secret rotation is blocked by {} pending resource migration(s)", pending.len()));
        }
        let mut key = vec![0u8; PLUGIN_SECRET_MASTER_KEY_BYTES];
        fill_random(&mut key)?;
        let new_id = plugin_secret_key_id(&key);
        let rotated_at = GoTime::now().utc();

        let _file = PLUGIN_SECRET_KEY_FILE_MU.lock();
        if self.key_count() > 1 {
            self.migrate_plugin_secrets_unlocked(catalog).map_err(|err| anyhow!("recover transitional plugin secret keyring: {err:#}"))?;
            self.finalize_transitional_keyring_locked(&rotated_at).map_err(|err| anyhow!("recover transitional plugin secret keyring: {err:#}"))?;
        }
        let mut all_keys: BTreeMap<String, String> =
            self.keys.read().keys.iter().map(|(id, existing)| (id.clone(), veer_gocompat::base64::encode_to_string(existing))).collect();
        all_keys.insert(new_id.clone(), veer_gocompat::base64::encode_to_string(&key));
        let transitional = PluginSecretKeyringFile {
            version: PLUGIN_SECRET_KEYRING_VERSION,
            active_key: new_id.clone(),
            keys: GoMap::from(all_keys),
            updated_at: rotated_at.format_rfc3339_nano(),
        };
        write_plugin_secret_keyring_atomic(Path::new(&self.key_path), &transitional)?;
        {
            let mut keys = self.keys.write();
            keys.active_id = new_id.clone();
            keys.keys.insert(new_id.clone(), key);
        }
        self.migrate_plugin_secrets_unlocked(catalog).map_err(|err| anyhow!("re-encrypt plugin secrets: {err:#}"))?;
        self.finalize_transitional_keyring_locked(&rotated_at).map_err(|err| anyhow!("finalize plugin secret keyring: {err:#}"))?;
        Ok(PluginSecretRotationResult { active_key: new_id, rotated_at: rotated_at.format_rfc3339_nano() })
    }

    /// Go `finalizeTransitionalKeyringLocked`: with several keys, the
    /// keyring keeps the active key alone (the caller holds the key file
    /// lock).
    fn finalize_transitional_keyring_locked(&self, updated_at: &GoTime) -> Result<()> {
        if self.key_path.is_empty() {
            return Ok(());
        }
        let (active_id, active_key) = {
            let keys = self.keys.read();
            if keys.keys.len() <= 1 {
                return Ok(());
            }
            (keys.active_id.clone(), keys.keys.get(&keys.active_id).cloned().unwrap_or_default())
        };
        if active_key.len() != PLUGIN_SECRET_MASTER_KEY_BYTES {
            return Err(anyhow!("plugin secret active key {active_id} is unavailable"));
        }
        let keyring = PluginSecretKeyringFile {
            version: PLUGIN_SECRET_KEYRING_VERSION,
            active_key: active_id.clone(),
            keys: GoMap::from(BTreeMap::from([(active_id.clone(), veer_gocompat::base64::encode_to_string(&active_key))])),
            updated_at: updated_at.format_rfc3339_nano(),
        };
        write_plugin_secret_keyring_atomic(Path::new(&self.key_path), &keyring)?;
        self.keys.write().keys = HashMap::from([(active_id, active_key)]);
        Ok(())
    }

    /// Go `status`: `{"active_key","available","key_count","persistent"}`.
    pub fn status(&self) -> GoValue {
        let keys = self.keys.read();
        GoValue::Object(BTreeMap::from([
            ("active_key".to_string(), GoValue::String(keys.active_id.clone())),
            ("available".to_string(), GoValue::Bool(true)),
            ("key_count".to_string(), GoValue::Int(keys.keys.len() as i64)),
            ("persistent".to_string(), GoValue::Bool(!self.key_path.is_empty())),
        ]))
    }
}

/// Go `(*pluginSecretStore)(nil).status()`.
pub fn unavailable_plugin_secret_status() -> GoValue {
    GoValue::Object(BTreeMap::from([("available".to_string(), GoValue::Bool(false))]))
}

/// Go's check that data with secret fields is a JSON object.
fn require_json_object(data_json: &str) -> Result<()> {
    let mut object: GoMap<String, RawJson> = GoMap::nil();
    if json::unmarshal(data_json.as_bytes(), &mut object).is_err() || object.is_nil() {
        return Err(anyhow!("resource with secret_fields must contain a JSON object"));
    }
    Ok(())
}

/// Whether a resource's records go through the secret store.
pub fn plugin_resource_uses_secret_store(resource: &PluginResource) -> bool {
    resource.id == PLUGIN_CONTROL_SECRET_RESOURCE_ID || !resource.secret_fields.is_empty()
}

impl PluginControlManager {
    /// Go `requirePluginSecretStore`.
    pub fn require_plugin_secret_store(&self) -> Result<Arc<PluginSecretStore>> {
        match &self.ext.secret_store {
            Err(err) => Err(anyhow!("{err}")),
            Ok(None) => Err(anyhow!("plugin secret store is unavailable")),
            Ok(Some(store)) => Ok(store.clone()),
        }
    }
}

/// Go `pluginSecretStoreForRequest`: the control runtime's store, else a
/// store opened over `db` (without the database handle: no rotation).
pub fn plugin_secret_store_for_request(db: &dyn RuleStore, pm: Option<&ProcessManager>) -> Result<Arc<PluginSecretStore>> {
    if let Some(manager) = pm.and_then(|pm| pm.plugin_control_runtime()).and_then(|runtime| runtime.as_plugin_control_manager()) {
        return manager.require_plugin_secret_store();
    }
    new_plugin_secret_store_for_rules(db)
}

/// [`plugin_secret_store_for_request`] with the database itself (the API:
/// a fallback store can rotate).
pub fn plugin_secret_store_for_request_db(db: &Db, pm: Option<&ProcessManager>) -> Result<Arc<PluginSecretStore>> {
    if let Some(manager) = pm.and_then(|pm| pm.plugin_control_runtime()).and_then(|runtime| runtime.as_plugin_control_manager()) {
        return manager.require_plugin_secret_store();
    }
    open_plugin_secret_store(db, Some(db.clone()))
}

/// Go `decryptPluginRecordForRequest`.
pub fn decrypt_plugin_record_for_request(db: &dyn RuleStore, pm: Option<&ProcessManager>, record: PluginRecord, resource: &PluginResource) -> Result<PluginRecord> {
    if !plugin_resource_uses_secret_store(resource) {
        return Ok(record);
    }
    plugin_secret_store_for_request(db, pm)?.decrypt_record(record, resource)
}

/// Go `decryptPluginRecordsForRequest`.
pub fn decrypt_plugin_records_for_request(db: &dyn RuleStore, pm: Option<&ProcessManager>, records: Vec<PluginRecord>, resource: &PluginResource) -> Result<Vec<PluginRecord>> {
    if !plugin_resource_uses_secret_store(resource) {
        return Ok(records);
    }
    plugin_secret_store_for_request(db, pm)?.decrypt_records(records, resource)
}

/// Go `encryptPluginRecordDataForRequest`.
pub fn encrypt_plugin_record_data_for_request(db: &dyn RuleStore, pm: Option<&ProcessManager>, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str) -> Result<String> {
    if !plugin_resource_uses_secret_store(resource) {
        return Ok(data_json.to_string());
    }
    plugin_secret_store_for_request(db, pm)?.encrypt_record_data(plugin_id, resource, record_key, data_json)
}

impl PluginControlHost {
    /// Go `pluginSecretStore` (the host's view: a thrown error).
    pub fn plugin_secret_store(&self, api: &str) -> HostResult<Arc<PluginSecretStore>> {
        let Some(rt) = self.runtime() else { throwf!("{api}: plugin secret store is unavailable") };
        match rt.require_plugin_secret_store() {
            Ok(store) => Ok(store),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `decryptPluginRecord`.
    pub fn decrypt_plugin_record(&self, record: PluginRecord, resource: &PluginResource, api: &str) -> HostResult<PluginRecord> {
        if !plugin_resource_uses_secret_store(resource) {
            return Ok(record);
        }
        match self.plugin_secret_store(api)?.decrypt_record(record, resource) {
            Ok(record) => Ok(record),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `decryptPluginRecords`.
    pub fn decrypt_plugin_records(&self, records: Vec<PluginRecord>, resource: &PluginResource, api: &str) -> HostResult<Vec<PluginRecord>> {
        if !plugin_resource_uses_secret_store(resource) {
            return Ok(records);
        }
        match self.plugin_secret_store(api)?.decrypt_records(records, resource) {
            Ok(records) => Ok(records),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }

    /// Go `encryptPluginRecordData`.
    pub fn encrypt_plugin_record_data(&self, plugin_id: &str, resource: &PluginResource, record_key: &str, data_json: &str, api: &str) -> HostResult<String> {
        if !plugin_resource_uses_secret_store(resource) {
            return Ok(data_json.to_string());
        }
        match self.plugin_secret_store(api)?.encrypt_record_data(plugin_id, resource, record_key, data_json) {
            Ok(data) => Ok(data),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod interop_tests;
