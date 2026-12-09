//! Port of internal/app/plugin_package_trust.go: the package manager (its
//! state directories under `<plugins_dir>.veer-state/` and the recovery
//! order at construction: trust rotations, batch transactions, single
//! transactions, probation groups, then expired stages), the trust store
//! (`trust/<signer_id>.json`, keys with scopes, revocation), the Ed25519
//! signature check of a package archive, and the atomic JSON files every
//! package state file is written with.
//!
//! # Design
//!
//! Go builds a `*pluginPackageManager` per API request or probation pass
//! and drops it afterwards; so does this port. The manager borrows the
//! ProcessManager (`pm`), so a `ProcessManager` method can build one for
//! itself. Go's test hooks (`runtimeApply`, `runtimeApplyBatch`,
//! `batchFault`) are boxed closures, and the two flags Go flips around a
//! nested operation (`suppressProbation`, `probationRecovery`) are atomics,
//! so every method takes `&self` as Go's pointer receivers did.
//!
//! Errors keep the OS error in their chain wherever Go returned it
//! unwrapped and a caller tests `os.IsNotExist`; [`plugin_package_error_is_not_exist`]
//! is that test.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, GoSlice, GoValue, Unmarshal};
use veer_gocompat::time::{GoTime, RFC3339_NANO};
use veer_store::Db;

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::model::{Config, LoadedPlugin};
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_join, fill_random};
use crate::plugin_package_types::{
    PluginPackageSignature, PluginTrustKey, PluginTrustKeyRequest, PluginTrustScope, PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL,
    PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE, PLUGIN_PACKAGE_SIGNATURE_DOMAIN, PLUGIN_PACKAGE_STATE_SUFFIX,
};
use crate::plugin_runtime::{plugin_id_matches, PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE};
use crate::procmgr::ProcessManager;

pub const PLUGIN_TRUST_STATUS_ACTIVE: &str = "active";
pub const PLUGIN_TRUST_STATUS_REVOKED: &str = "revoked";
pub const PLUGIN_TRUST_SCOPE_MAX_ITEMS: usize = 128;

/// Go `pluginPackageManager.runtimeApply`: the test hook that replaces the
/// runtime change of one plugin.
pub type PluginPackageRuntimeApplyHook = Box<dyn Fn(&str) -> Result<bool> + Send + Sync>;
/// Go `pluginPackageManager.runtimeApplyBatch`.
pub type PluginPackageRuntimeApplyBatchHook = Box<dyn Fn(&[String]) -> Result<bool> + Send + Sync>;
/// Go `pluginPackageManager.batchFault`: the batch fault injection hook.
pub type PluginPackageBatchFaultHook = Box<dyn Fn(&str) -> Result<()> + Send + Sync>;

/// Moves when a [`PluginPackageManager`] is built and again when it is
/// dropped. Every change to the package state (`<plugins_dir>.veer-state`)
/// is made through a manager: the API's package operations, the probation
/// check, repository refreshes, startup recovery. A generation that did
/// not move across a window saw no manager live in it, so the package
/// state did not change in it.
static PLUGIN_PACKAGE_STATE_GENERATION: AtomicU64 = AtomicU64::new(0);

/// See [`PLUGIN_PACKAGE_STATE_GENERATION`].
pub fn plugin_package_state_generation() -> u64 {
    PLUGIN_PACKAGE_STATE_GENERATION.load(Ordering::SeqCst)
}

/// The [`PluginPackageManager`] field that moves the package state
/// generation when the manager is built and when it is dropped.
#[derive(Debug)]
pub struct PluginPackageStateTouch(());

impl PluginPackageStateTouch {
    pub fn new() -> PluginPackageStateTouch {
        PLUGIN_PACKAGE_STATE_GENERATION.fetch_add(1, Ordering::SeqCst);
        PluginPackageStateTouch(())
    }
}

impl Default for PluginPackageStateTouch {
    fn default() -> PluginPackageStateTouch {
        PluginPackageStateTouch::new()
    }
}

impl Drop for PluginPackageStateTouch {
    fn drop(&mut self) {
        PLUGIN_PACKAGE_STATE_GENERATION.fetch_add(1, Ordering::SeqCst);
    }
}

/// Go `pluginPackageManager`.
pub struct PluginPackageManager<'a> {
    pub cfg: Option<Arc<Config>>,
    pub db: Option<Db>,
    pub pm: Option<&'a ProcessManager>,
    pub plugins_root: String,
    pub state_root: String,
    pub runtime_apply: Option<PluginPackageRuntimeApplyHook>,
    pub runtime_apply_batch: Option<PluginPackageRuntimeApplyBatchHook>,
    pub batch_fault: Option<PluginPackageBatchFaultHook>,
    pub suppress_probation: AtomicBool,
    pub probation_recovery: AtomicBool,
    /// Go `repositoryHTTPClient` (plugin_repository.go's, 3c-13).
    pub repository_http_client: Option<pending::PluginRepositoryHttpClient>,
    /// Not in Go: see [`plugin_package_state_generation`].
    pub state_touch: PluginPackageStateTouch,
}

/// Go `pluginPackageVerifiedSignature`.
#[derive(Debug, Clone, Default)]
pub struct PluginPackageVerifiedSignature {
    pub signed: bool,
    pub signer_id: String,
    pub public_key: String,
    pub trust_key: Option<PluginTrustKey>,
}

/// Go `newPluginPackageManager`: the manager of `cfg`'s plugins directory
/// (which must be a real directory), its state directories created, and
/// interrupted trust rotations, batches, transactions and probation groups
/// recovered in that order; expired stages are removed.
pub fn new_plugin_package_manager<'a>(cfg: Option<Arc<Config>>, db: Option<Db>, pm: Option<&'a ProcessManager>) -> Result<PluginPackageManager<'a>> {
    let plugins_dir = normalize_plugins_dir(cfg.as_deref().map(|cfg| cfg.plugins_dir.as_str()).unwrap_or(""));
    let abs_plugins = filepath_abs(&plugins_dir).map_err(|err| anyhow!("resolve plugins directory: {err:#}"))?;
    ensure_plugin_package_directory(&abs_plugins, 0o700).map_err(|err| anyhow!("prepare plugins directory: {err:#}"))?;
    let real_plugins = filepath_eval_symlinks(&abs_plugins).map_err(|err| anyhow!("resolve plugins directory: {err:#}"))?;
    if real_plugins != abs_plugins {
        return Err(anyhow!("managed plugin installation requires plugins_dir itself not to be a symbolic link"));
    }
    let state_root = format!("{real_plugins}{PLUGIN_PACKAGE_STATE_SUFFIX}");
    let mut dirs = vec![state_root.clone()];
    for name in [
        "staging",
        "history",
        "transactions",
        "batches",
        "trust",
        "trust-rotations",
        "probation",
        "probation-groups",
        "repositories",
        "repository-policies",
        "provenance",
    ] {
        dirs.push(filepath_join(&state_root, name));
    }
    for dir in &dirs {
        ensure_plugin_package_directory(dir, 0o700).map_err(|err| anyhow!("prepare plugin package state: {err:#}"))?;
    }
    let manager = PluginPackageManager {
        cfg,
        db,
        pm,
        plugins_root: real_plugins,
        state_root,
        runtime_apply: None,
        runtime_apply_batch: None,
        batch_fault: None,
        suppress_probation: AtomicBool::new(false),
        probation_recovery: AtomicBool::new(false),
        repository_http_client: None,
        state_touch: PluginPackageStateTouch::new(),
    };
    manager.recover_plugin_trust_rotations()?;
    manager.recover_batch_transactions()?;
    manager.recover_transactions()?;
    manager.recover_plugin_package_probation_groups()?;
    manager.cleanup_expired_stages(&GoTime::now());
    Ok(manager)
}

/// Go `recoverPluginPackageStateIfPresent`: at startup, before the
/// database's plugin state is used, the package state (when there is one)
/// is recovered and the probations count the start.
pub fn recover_plugin_package_state_if_present(cfg: &Arc<Config>, db: &Db) -> Result<()> {
    let plugins_dir = normalize_plugins_dir(&cfg.plugins_dir);
    let abs_plugins = filepath_abs(&plugins_dir)?;
    let state_root = format!("{abs_plugins}{PLUGIN_PACKAGE_STATE_SUFFIX}");
    match std::fs::symlink_metadata(&state_root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(path_error("lstat", &state_root, err)),
        Ok(_) => {}
    }
    let manager = new_plugin_package_manager(Some(cfg.clone()), Some(db.clone()), None)?;
    manager.recover_plugin_package_probations_on_startup(&GoTime::now())
}

static DEFAULT_CONFIG: OnceLock<Config> = OnceLock::new();

impl PluginPackageManager<'_> {
    /// The configuration, or Go's answers for a nil `*Config` (those of a
    /// zero Config).
    pub fn cfg(&self) -> &Config {
        self.cfg.as_deref().unwrap_or_else(|| DEFAULT_CONFIG.get_or_init(Config::default))
    }

    pub fn db(&self) -> Option<&Db> {
        self.db.as_ref()
    }

    pub fn suppress_probation(&self) -> bool {
        self.suppress_probation.load(Ordering::SeqCst)
    }

    pub fn set_suppress_probation(&self, value: bool) -> bool {
        self.suppress_probation.swap(value, Ordering::SeqCst)
    }

    pub fn probation_recovery(&self) -> bool {
        self.probation_recovery.load(Ordering::SeqCst)
    }

    pub fn set_probation_recovery(&self, value: bool) -> bool {
        self.probation_recovery.swap(value, Ordering::SeqCst)
    }

    /// `filepath.Join(m.stateRoot, parts...)`.
    pub fn state_path(&self, parts: &[&str]) -> String {
        parts.iter().fold(self.state_root.clone(), |path, part| filepath_join(&path, part))
    }

    fn trust_key_path(&self, id: &str) -> String {
        self.state_path(&["trust", &format!("{id}.json")])
    }

    /// Go `AddTrustKey`: a new active key (an existing file, even a revoked
    /// key's, is refused); with `replaces`, a rotation of that key whose
    /// scope is inherited or must not be broader.
    pub fn add_trust_key(&self, request: &PluginTrustKeyRequest) -> Result<PluginTrustKey> {
        let name = go_trim_space(&request.name).to_string();
        if name.is_empty() || name.len() > 128 || name.contains(['\0', '\r', '\n']) {
            return Err(anyhow!("trust key name must contain 1 to 128 printable characters"));
        }
        let public_key = decode_plugin_trust_public_key(&request.public_key)?;
        let id = plugin_trust_key_id(&public_key);
        let mut scope = normalize_plugin_trust_scope(request.scope.as_deref())?;
        let replaces = go_trim_space(&veer_gocompat::strings::to_lower(&request.replaces)).to_string();
        if !replaces.is_empty() {
            if replaces == id || replaces.len() != 32 {
                return Err(anyhow!("replacement trust key id is invalid"));
            }
            let old_key = self.load_plugin_trust_key(&replaces)?;
            if request.scope.is_none() {
                scope = clone_plugin_trust_scope(old_key.scope.as_deref());
            } else if !plugin_trust_scope_contains(old_key.scope.as_deref(), scope.as_deref()) {
                return Err(anyhow!("replacement trust scope cannot be broader than the active key"));
            }
        }
        let key = PluginTrustKey {
            id: id.clone(),
            name,
            public_key: veer_gocompat::base64::encode_to_string(&public_key),
            status: PLUGIN_TRUST_STATUS_ACTIVE.to_string(),
            created_at: GoTime::now().utc().format(RFC3339_NANO),
            scope,
            ..Default::default()
        };
        let path = self.trust_key_path(&id);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return Err(anyhow!("trust key {id} already exists")),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(path_error("lstat", &path, err)),
        }
        if !replaces.is_empty() {
            self.rotate_plugin_trust_key(&replaces, &key).map_err(|err| anyhow!("rotate trust key: {err:#}"))?;
        } else {
            write_plugin_package_json_atomic(&path, &key, false)?;
        }
        record_plugin_audit(
            self.db(),
            "",
            "trust.add",
            "system",
            "success",
            audit_details([
                ("key_id", GoValue::String(key.id.clone())),
                ("name", GoValue::String(key.name.clone())),
                ("replaces", GoValue::String(replaces)),
                ("scope", GoValue::dynamic(key.scope.clone())),
            ]),
        );
        Ok(key)
    }

    /// Go `ListTrustKeys`: every key, each checked against its file name,
    /// its public key and its state, sorted by id.
    pub fn list_trust_keys(&self) -> Result<Vec<PluginTrustKey>> {
        let dir = self.state_path(&["trust"]);
        let entries = read_dir_sorted(&dir)?;
        let mut keys = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != ".json" {
                continue;
            }
            let mut key: PluginTrustKey =
                read_plugin_package_json(&filepath_join(&dir, &entry.name)).map_err(|err| anyhow!("read trust key {}: {err:#}", entry.name))?;
            let public_key = decode_plugin_trust_public_key(&key.public_key);
            if key.status.is_empty() {
                key.status = PLUGIN_TRUST_STATUS_ACTIVE.to_string();
            }
            let valid = public_key.is_ok_and(|public_key| plugin_trust_key_id(&public_key) == key.id)
                && entry.name == format!("{}.json", key.id)
                && validate_plugin_trust_key_state(&key).is_ok();
            if !valid {
                return Err(anyhow!("trust key {} failed integrity validation", entry.name));
            }
            keys.push(key);
        }
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(keys)
    }

    /// Go `DeleteTrustKey`: the key is revoked (trust files are never
    /// deleted).
    pub fn delete_trust_key(&self, id: &str) -> Result<()> {
        let id = go_trim_space(&veer_gocompat::strings::to_lower(id)).to_string();
        if id.len() != 32 || hex_decode(&id).is_none() {
            return Err(anyhow!("invalid trust key id"));
        }
        self.revoke_trust_key(&id, "")?;
        record_plugin_audit(self.db(), "", "trust.revoke", "system", "success", audit_details([("key_id", GoValue::String(id))]));
        Ok(())
    }

    /// Go `revokeTrustKey`.
    pub fn revoke_trust_key(&self, id: &str, replaced_by: &str) -> Result<()> {
        let id = go_trim_space(&veer_gocompat::strings::to_lower(id)).to_string();
        if id.len() != 32 {
            return Err(anyhow!("invalid trust key id"));
        }
        let path = self.trust_key_path(&id);
        let mut key: PluginTrustKey = match read_plugin_package_json(&path) {
            Ok(key) => key,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Err(anyhow!("trust key {id} not found")),
            Err(err) => return Err(err),
        };
        if key.status.is_empty() {
            key.status = PLUGIN_TRUST_STATUS_ACTIVE.to_string();
        }
        validate_plugin_trust_key_state(&key)?;
        if key.status == PLUGIN_TRUST_STATUS_REVOKED {
            return Err(anyhow!("trust key {id} is already revoked"));
        }
        if !replaced_by.is_empty() {
            if replaced_by.len() != 32 || replaced_by == id {
                return Err(anyhow!("replacement trust key id is invalid"));
            }
            key.replaced_by = replaced_by.to_string();
        }
        key.status = PLUGIN_TRUST_STATUS_REVOKED.to_string();
        key.revoked_at = GoTime::now().utc().format(RFC3339_NANO);
        write_plugin_package_json_atomic(&path, &key, true)
    }

    /// Go `verifyArchiveSignature`: nothing for an unsigned archive; for a
    /// signed one the signer id must be the key's, the Ed25519 signature
    /// must cover the domain and the archive digest, and a key in the trust
    /// store (when there is one) must match and be in a valid state.
    pub fn verify_archive_signature(&self, archive_digest: &str, candidate: &PluginPackageSignature) -> Result<PluginPackageVerifiedSignature> {
        let signer_id = go_trim_space(&veer_gocompat::strings::to_lower(&candidate.signer_id)).to_string();
        let public_key_value = go_trim_space(&candidate.public_key);
        let signature = go_trim_space(&candidate.signature);
        if signer_id.is_empty() && public_key_value.is_empty() && signature.is_empty() {
            return Ok(PluginPackageVerifiedSignature::default());
        }
        if signer_id.is_empty() || public_key_value.is_empty() || signature.is_empty() {
            return Err(anyhow!("signer id, public key, and signature are all required"));
        }
        let public_key = decode_plugin_trust_public_key(public_key_value)?;
        if signer_id.len() != 32 || plugin_trust_key_id(&public_key) != signer_id {
            return Err(anyhow!("plugin package signer id does not match its public key"));
        }
        let signature_bytes = decode_plugin_package_signature(signature)?;
        let digest_bytes = match hex_decode(archive_digest) {
            Some(bytes) if bytes.len() == 32 => bytes,
            _ => return Err(anyhow!("invalid plugin archive digest")),
        };
        let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
        message.extend_from_slice(&digest_bytes);
        if !ed25519_verify(&public_key, &message, &signature_bytes) {
            return Err(anyhow!("plugin package signature verification failed"));
        }
        let mut identity = PluginPackageVerifiedSignature {
            signed: true,
            signer_id: signer_id.clone(),
            public_key: veer_gocompat::base64::encode_to_string(&public_key),
            trust_key: None,
        };
        let mut key: PluginTrustKey = match read_plugin_package_json(&self.trust_key_path(&signer_id)) {
            Ok(key) => key,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(identity),
            Err(err) => return Err(err),
        };
        if key.status.is_empty() {
            key.status = PLUGIN_TRUST_STATUS_ACTIVE.to_string();
        }
        let trusted = decode_plugin_trust_public_key(&key.public_key);
        if !trusted.is_ok_and(|trusted| plugin_trust_key_id(&trusted) == signer_id && key.id == signer_id && trusted == public_key) {
            return Err(anyhow!("trusted signer {signer_id} failed integrity validation"));
        }
        validate_plugin_trust_key_state(&key)?;
        identity.trust_key = Some(key);
        Ok(identity)
    }
}

/// Go `ensurePluginPackageDirectory`: a directory created with `mode`, or
/// an existing real directory chmodded only when its mode differs (a no-op
/// chmod still wakes inotify watchers of the plugins directory). Windows
/// keeps its default attributes.
pub fn ensure_plugin_package_directory(path: &str, mode: u32) -> Result<()> {
    let info = match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(mode);
            }
            return builder.create(path).map_err(|err| path_error("mkdir", path, err));
        }
        Err(err) => return Err(path_error("lstat", path, err)),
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
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| path_error("chmod", path, err))?;
        }
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Go `validatePluginTrustKeyState`.
pub fn validate_plugin_trust_key_state(key: &PluginTrustKey) -> Result<()> {
    if key.status != PLUGIN_TRUST_STATUS_ACTIVE && key.status != PLUGIN_TRUST_STATUS_REVOKED {
        return Err(anyhow!("trust key {} has invalid status", key.id));
    }
    if GoTime::parse(RFC3339_NANO, &key.created_at).is_err() {
        return Err(anyhow!("trust key {} has invalid creation time", key.id));
    }
    match normalize_plugin_trust_scope(key.scope.as_deref()) {
        Ok(normalized) if equal_plugin_trust_scopes(normalized.as_deref(), key.scope.as_deref()) => {}
        _ => return Err(anyhow!("trust key {} has invalid scope", key.id)),
    }
    if key.status == PLUGIN_TRUST_STATUS_ACTIVE {
        if !key.revoked_at.is_empty() || !key.replaced_by.is_empty() {
            return Err(anyhow!("active trust key {} contains revocation metadata", key.id));
        }
        return Ok(());
    }
    if GoTime::parse(RFC3339_NANO, &key.revoked_at).is_err() {
        return Err(anyhow!("revoked trust key {} has invalid revocation time", key.id));
    }
    if !key.replaced_by.is_empty() && key.replaced_by.len() != 32 {
        return Err(anyhow!("revoked trust key {} has invalid replacement", key.id));
    }
    Ok(())
}

/// Go `normalizePluginTrustScope`: lower-cased, deduplicated and sorted
/// restrictions (at least one); plugin ids are exact or end in one `*`.
pub fn normalize_plugin_trust_scope(scope: Option<&PluginTrustScope>) -> Result<Option<Box<PluginTrustScope>>> {
    let Some(scope) = scope else { return Ok(None) };
    if scope.plugin_ids.len() > PLUGIN_TRUST_SCOPE_MAX_ITEMS
        || scope.permissions.len() > PLUGIN_TRUST_SCOPE_MAX_ITEMS
        || scope.execution_tiers.len() > PLUGIN_TRUST_SCOPE_MAX_ITEMS
        || scope.stabilities.len() > PLUGIN_TRUST_SCOPE_MAX_ITEMS
    {
        return Err(anyhow!("trust scope exceeds {PLUGIN_TRUST_SCOPE_MAX_ITEMS} entries per field"));
    }
    let mut plugin_ids: Vec<String> = Vec::with_capacity(scope.plugin_ids.len());
    for raw in scope.plugin_ids.iter() {
        let pattern = go_trim_space(&veer_gocompat::strings::to_lower(raw)).to_string();
        if pattern.is_empty() {
            continue;
        }
        let base = pattern.strip_suffix('*').unwrap_or(&pattern);
        if base.is_empty() || !plugin_id_matches(base) || pattern.matches('*').count() > 1 || (pattern.contains('*') && !pattern.ends_with('*')) {
            return Err(anyhow!(
                "trust scope plugin id {} must be an exact plugin id or a trailing-prefix pattern",
                veer_gocompat::fmt::quote(&pattern)
            ));
        }
        if plugin_ids.contains(&pattern) {
            continue;
        }
        plugin_ids.push(pattern);
    }
    let permissions = crate::plugin_manifest::normalize_plugin_tokens(&scope.permissions, "trust scope permission")?;
    let execution_tiers = normalize_plugin_trust_enum(
        &scope.execution_tiers,
        "execution tier",
        &[PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL, PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE],
    )?;
    let stabilities = normalize_plugin_trust_enum(
        &scope.stabilities,
        "stability",
        &[PLUGIN_STABILITY_STABLE, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_DEPRECATED],
    )?;
    plugin_ids.sort();
    let permissions_restricted = scope.permissions_restricted || !permissions.is_empty();
    if plugin_ids.is_empty() && !permissions_restricted && execution_tiers.is_empty() && stabilities.is_empty() {
        return Err(anyhow!("trust scope must contain at least one restriction"));
    }
    Ok(Some(Box::new(PluginTrustScope {
        plugin_ids: GoSlice::from(plugin_ids),
        permissions,
        permissions_restricted,
        execution_tiers: GoSlice::from(execution_tiers),
        stabilities: GoSlice::from(stabilities),
    })))
}

/// Go `normalizePluginTrustEnum`.
fn normalize_plugin_trust_enum(values: &[String], label: &str, allowed: &[&str]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for raw in values {
        let value = go_trim_space(&veer_gocompat::strings::to_lower(raw)).to_string();
        if value.is_empty() {
            continue;
        }
        if !allowed.contains(&value.as_str()) {
            return Err(anyhow!("trust scope {label} {} is not supported", veer_gocompat::fmt::quote(&value)));
        }
        if out.contains(&value) {
            continue;
        }
        out.push(value);
    }
    out.sort();
    Ok(out)
}

/// Go `clonePluginTrustScope`.
pub fn clone_plugin_trust_scope(scope: Option<&PluginTrustScope>) -> Option<Box<PluginTrustScope>> {
    let scope = scope?;
    Some(Box::new(PluginTrustScope {
        plugin_ids: clone_nil_able(&scope.plugin_ids),
        permissions: clone_nil_able(&scope.permissions),
        permissions_restricted: scope.permissions_restricted,
        execution_tiers: clone_nil_able(&scope.execution_tiers),
        stabilities: clone_nil_able(&scope.stabilities),
    }))
}

/// Go `append([]string(nil), values...)`: nil for no values.
fn clone_nil_able(values: &GoSlice<String>) -> GoSlice<String> {
    GoSlice::appended(values.to_vec())
}

/// Go `equalPluginTrustScopes`.
pub fn equal_plugin_trust_scopes(left: Option<&PluginTrustScope>, right: Option<&PluginTrustScope>) -> bool {
    let (Some(left), Some(right)) = (left, right) else {
        return left.is_none() && right.is_none();
    };
    left.plugin_ids[..] == right.plugin_ids[..]
        && left.permissions[..] == right.permissions[..]
        && plugin_trust_permissions_restricted(Some(left)) == plugin_trust_permissions_restricted(Some(right))
        && left.execution_tiers[..] == right.execution_tiers[..]
        && left.stabilities[..] == right.stabilities[..]
}

/// Go `pluginTrustScopeContains`: whether `inner` restricts at least as
/// much as `outer` (no scope is unrestricted).
pub fn plugin_trust_scope_contains(outer: Option<&PluginTrustScope>, inner: Option<&PluginTrustScope>) -> bool {
    let Some(outer) = outer else { return true };
    let Some(inner) = inner else { return false };
    plugin_trust_plugin_patterns_contain(&outer.plugin_ids, &inner.plugin_ids)
        && plugin_trust_permissions_contain(outer, inner)
        && plugin_trust_values_contain(&outer.execution_tiers, &inner.execution_tiers)
        && plugin_trust_values_contain(&outer.stabilities, &inner.stabilities)
}

/// Go `pluginTrustPermissionsRestricted`.
pub fn plugin_trust_permissions_restricted(scope: Option<&PluginTrustScope>) -> bool {
    scope.is_some_and(|scope| scope.permissions_restricted || !scope.permissions.is_empty())
}

fn plugin_trust_permissions_contain(outer: &PluginTrustScope, inner: &PluginTrustScope) -> bool {
    if !plugin_trust_permissions_restricted(Some(outer)) {
        return true;
    }
    if !plugin_trust_permissions_restricted(Some(inner)) {
        return false;
    }
    inner.permissions.iter().all(|value| outer.permissions.contains(value))
}

fn plugin_trust_values_contain(outer: &[String], inner: &[String]) -> bool {
    if outer.is_empty() {
        return true;
    }
    if inner.is_empty() {
        return false;
    }
    inner.iter().all(|value| outer.contains(value))
}

fn plugin_trust_plugin_patterns_contain(outer: &[String], inner: &[String]) -> bool {
    if outer.is_empty() {
        return true;
    }
    if inner.is_empty() {
        return false;
    }
    inner.iter().all(|candidate| {
        let candidate_prefix = candidate.strip_suffix('*').unwrap_or(candidate);
        outer.iter().any(|allowed| {
            let allowed_prefix = allowed.strip_suffix('*').unwrap_or(allowed);
            allowed == candidate || (allowed.ends_with('*') && candidate_prefix.starts_with(allowed_prefix))
        })
    })
}

/// Go `validatePluginTrustKeyScope`: whether a scoped key may sign `plugin`
/// (its id, stability, execution tier and permissions).
pub fn validate_plugin_trust_key_scope(key: &PluginTrustKey, plugin: &LoadedPlugin) -> Result<()> {
    let Some(scope) = key.scope.as_deref() else { return Ok(()) };
    if !scope.plugin_ids.is_empty() {
        let id = plugin.id();
        let allowed = scope.plugin_ids.iter().any(|pattern| pattern == id || (pattern.ends_with('*') && id.starts_with(pattern.strip_suffix('*').unwrap_or(pattern))));
        if !allowed {
            return Err(anyhow!("trusted signer {} is not authorized for plugin {id}", key.id));
        }
    }
    let stability = plugin.plugin_manifest__stability.as_str();
    if !scope.stabilities.is_empty() && !scope.stabilities.iter().any(|value| value == stability) {
        return Err(anyhow!("trusted signer {} is not authorized for {stability} stability", key.id));
    }
    let tier = crate::plugin_package_stage::plugin_package_execution_tier(plugin);
    if !scope.execution_tiers.is_empty() && !scope.execution_tiers.iter().any(|value| value == tier) {
        return Err(anyhow!("trusted signer {} is not authorized for {tier} execution tier", key.id));
    }
    if plugin_trust_permissions_restricted(Some(scope)) {
        if let Some(control) = plugin.control() {
            for permission in control.permissions.iter() {
                if !scope.permissions.contains(permission) {
                    return Err(anyhow!("trusted signer {} is not authorized for permission {permission}", key.id));
                }
            }
        }
    }
    Ok(())
}

/// Ed25519 verification (Go `ed25519.Verify`), with ring.
pub fn ed25519_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key).verify(message, signature).is_ok()
}

/// Go `decodePluginTrustPublicKey`: base64 (padded, then raw) or hex, 32
/// bytes. 64 hex digits are valid base64 too, so a hex key decodes as 48
/// bytes and is refused, as in Go.
pub fn decode_plugin_trust_public_key(value: &str) -> Result<Vec<u8>> {
    let value = go_trim_space(value);
    let raw = decode_base64_or_hex(value).ok_or_else(|| anyhow!("public key must be base64 or hexadecimal Ed25519 data"))?;
    if raw.len() != 32 {
        return Err(anyhow!("Ed25519 public key must be 32 bytes"));
    }
    Ok(raw)
}

/// Go `decodePluginPackageSignature`: 64 bytes.
pub fn decode_plugin_package_signature(value: &str) -> Result<Vec<u8>> {
    let raw = decode_base64_or_hex(value).ok_or_else(|| anyhow!("plugin package signature must be base64 or hexadecimal"))?;
    if raw.len() != 64 {
        return Err(anyhow!("Ed25519 signature must be 64 bytes"));
    }
    Ok(raw)
}

/// Go's decode order: `base64.StdEncoding`, `RawStdEncoding`, hex.
fn decode_base64_or_hex(value: &str) -> Option<Vec<u8>> {
    veer_gocompat::base64::decode_string(value).ok().or_else(|| decode_raw_base64(value)).or_else(|| hex_decode(value))
}

/// Go `base64.RawStdEncoding.DecodeString`: unpadded (newlines are skipped
/// as Go's decoder does; padding is refused).
fn decode_raw_base64(value: &str) -> Option<Vec<u8>> {
    let clean: String = value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    if clean.contains('=') || clean.len() % 4 == 1 {
        return None;
    }
    let padded = format!("{clean}{}", "=".repeat((4 - clean.len() % 4) % 4));
    veer_gocompat::base64::decode_string(&padded).ok()
}

/// Go `hex.DecodeString` (either case, even length).
pub fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i + 2], 16).ok()).collect()
}

/// `hex.EncodeToString`.
pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `pluginTrustKeyID`: the first 16 bytes of the key's sha256, hex.
pub fn plugin_trust_key_id(public_key: &[u8]) -> String {
    hex_encode(&Sha256::digest(public_key)[..16])
}

/// Go `newPluginPackageID`: 16 random bytes, hex.
pub fn new_plugin_package_id() -> Result<String> {
    let mut raw = [0u8; 16];
    fill_random(&mut raw)?;
    Ok(hex_encode(&raw))
}

/// Go `writePluginPackageJSONAtomic`: indented JSON and a newline in a
/// random temporary file (0600), renamed over `path` (only when it does not
/// exist, unless `replace`).
pub fn write_plugin_package_json_atomic<T: json::Marshal + ?Sized>(path: &str, value: &T, replace: bool) -> Result<()> {
    let mut data = json::marshal_indent(value, "", "  ").map_err(|err| anyhow!("{err}"))?;
    data.push(b'\n');
    let dir = std::path::Path::new(path).parent().map(|dir| dir.to_string_lossy().into_owned()).filter(|dir| !dir.is_empty()).unwrap_or_else(|| ".".to_string());
    mkdir_all_private(&dir)?;
    let temp_id = new_plugin_package_id()?;
    let temp_path = format!("{path}.tmp-{temp_id}");
    let mut file = create_new_private(&temp_path)?;
    let written = file.write_all(&data).map_err(|err| path_error("write", &temp_path, err));
    let synced = file.sync_all().map_err(|err| path_error("sync", &temp_path, err));
    drop(file);
    if let Err(err) = written.and(synced) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    if !replace {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(anyhow!("path already exists"));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(path_error("lstat", path, err));
            }
        }
    }
    if let Err(mut err) = rename(&temp_path, path) {
        let mut renamed = false;
        if replace {
            match std::fs::remove_file(path) {
                Err(remove_err) if remove_err.kind() != std::io::ErrorKind::NotFound => {}
                _ => match rename(&temp_path, path) {
                    Ok(()) => renamed = true,
                    Err(retry_err) => err = retry_err,
                },
            }
        }
        if !renamed {
            let _ = std::fs::remove_file(&temp_path);
            return Err(err);
        }
    }
    chmod(path, 0o600)
}

/// Go `readPluginPackageJSON`: a bounded (1 MiB) regular file, not a
/// symlink, holding exactly one JSON value decoded strictly (unknown fields
/// refused). A missing file is reported as such (see
/// [`plugin_package_error_is_not_exist`]).
pub fn read_plugin_package_json<T: Unmarshal + Default>(path: &str) -> Result<T> {
    let data = match crate::plugin_paths::read_bounded_regular_file_at_path(path, 1 << 20, false) {
        Ok((data, _)) => data,
        Err(err) if plugin_package_error_is_not_exist(&err) => return Err(err),
        Err(err) => return Err(anyhow!("metadata path is not a bounded regular file: {err:#}")),
    };
    let mut decoder = json::Decoder::new(data.as_slice());
    decoder.disallow_unknown_fields();
    let mut target = T::default();
    decoder.decode(&mut target).map_err(|err| anyhow!("{err}"))?;
    let mut trailing = GoValue::Nil;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => Ok(target),
        Ok(()) => Err(anyhow!("metadata contains trailing JSON values")),
        Err(err) => Err(anyhow!("metadata contains trailing content: {err}")),
    }
}

/// Go `os.IsNotExist(err)` for the errors this group's file operations
/// return (an OS error, possibly inside Go's `*PathError`).
pub fn plugin_package_error_is_not_exist(err: &anyhow::Error) -> bool {
    crate::plugin_paths::error_is_not_exist(err)
        || err.chain().any(|cause| {
            cause.downcast_ref::<veer_gocompat::os::PathError>().is_some_and(|err| err.is_not_exist())
                || cause.downcast_ref::<veer_gocompat::os::LinkError>().is_some_and(|err| err.err.kind() == std::io::ErrorKind::NotFound)
        })
}

/// The audit details map (Go `map[string]any{...}`).
pub fn audit_details<const N: usize>(entries: [(&str, GoValue); N]) -> std::collections::BTreeMap<String, GoValue> {
    entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect()
}

/// A string slice as Go stores it in an `any` (nil stays `null`).
pub fn audit_strings(values: &GoSlice<String>) -> GoValue {
    GoValue::dynamic(values.clone())
}

// ---- file operations with Go's error texts (the OS error stays in the chain) ----

/// Go `*os.PathError` as an error.
pub fn path_error(op: &str, path: &str, err: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(veer_gocompat::os::PathError::new(op, path, err))
}

/// Go `os.Rename`.
pub fn rename(from: &str, to: &str) -> Result<()> {
    std::fs::rename(from, to).map_err(|err| anyhow::Error::new(veer_gocompat::os::LinkError::new("rename", from, to, err)))
}

/// Go `os.Mkdir(path, 0o700)`.
pub fn mkdir_private(path: &str) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| path_error("mkdir", path, err))
}

/// Go `os.MkdirAll(path, 0o700)`.
pub fn mkdir_all_private(path: &str) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| path_error("mkdir", path, err))
}

/// Go `os.OpenFile(path, O_CREATE|O_EXCL|O_WRONLY, 0o600)`.
fn create_new_private(path: &str) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|err| path_error("open", path, err))
}

/// Go `os.Chmod` (nothing off Unix, where Go changes only the read-only
/// flag, which 0600 leaves writable).
pub fn chmod(path: &str, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| path_error("chmod", path, err))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

/// Go `os.Remove`.
pub fn remove_file(path: &str) -> Result<()> {
    let result = match std::fs::symlink_metadata(path) {
        Ok(info) if info.is_dir() => std::fs::remove_dir(path),
        _ => std::fs::remove_file(path),
    };
    result.map_err(|err| path_error("remove", path, err))
}

/// One entry of [`read_dir_sorted`] (Go `os.DirEntry`).
#[derive(Debug, Clone)]
pub struct PluginPackageDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Go `os.ReadDir`: the entries sorted by name (types from lstat).
pub fn read_dir_sorted(dir: &str) -> Result<Vec<PluginPackageDirEntry>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|err| path_error("open", dir, err))? {
        let entry = entry.map_err(|err| path_error("readdirent", dir, err))?;
        let file_type = entry.file_type().map_err(|err| path_error("lstat", dir, err))?;
        entries.push(PluginPackageDirEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            is_dir: file_type.is_dir(),
            is_symlink: file_type.is_symlink(),
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Items of later groups' Go files the manager uses.
pub mod pending {
    /// Go's `*http.Client` of the repository code (plugin_repository.go):
    /// the manager's repository HTTP client, which only the repository code
    /// sets and uses.
    pub use crate::plugin_repository::PluginRepositoryHttpClient;

    /// Go `lockPluginPackageOperations` (api_plugin_packages.go).
    pub use crate::api::plugin_packages::lock_plugin_package_operations;
}

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod interop_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
