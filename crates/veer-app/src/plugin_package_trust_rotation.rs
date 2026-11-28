//! Port of internal/app/plugin_package_trust_rotation.go: a trust key is
//! rotated through a journal (`trust-rotations/<id>.json`) written before
//! the new key and the revocation of the old one, so a rotation that was
//! interrupted completes when the next manager starts.

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_state_restore::valid_plugin_package_id;
use crate::plugin_package_trust::{
    audit_details, decode_plugin_trust_public_key, equal_plugin_trust_scopes, new_plugin_package_id, plugin_package_error_is_not_exist,
    plugin_trust_key_id, read_dir_sorted, read_plugin_package_json, remove_file, validate_plugin_trust_key_state, write_plugin_package_json_atomic,
    PluginPackageManager, PLUGIN_TRUST_STATUS_ACTIVE, PLUGIN_TRUST_STATUS_REVOKED,
};
use crate::plugin_package_types::PluginTrustKey;

pub use crate::model::PluginTrustRotationJournal;

pub const PLUGIN_TRUST_ROTATION_FORMAT_VERSION: i64 = 1;

impl PluginPackageManager<'_> {
    /// Go `rotatePluginTrustKey`: journal, then complete.
    pub fn rotate_plugin_trust_key(&self, old_key_id: &str, new_key: &PluginTrustKey) -> Result<()> {
        let old_key_id = go_trim_space(&veer_gocompat::strings::to_lower(old_key_id)).to_string();
        let old_key = self.load_plugin_trust_key(&old_key_id)?;
        if old_key.status != PLUGIN_TRUST_STATUS_ACTIVE {
            return Err(anyhow!("trust key {old_key_id} is not active"));
        }
        if new_key.status != PLUGIN_TRUST_STATUS_ACTIVE || new_key.id == old_key_id {
            return Err(anyhow!("replacement trust key is invalid"));
        }
        let id = new_plugin_package_id()?;
        let now = GoTime::now().utc().format(RFC3339_NANO);
        let journal = PluginTrustRotationJournal {
            format_version: PLUGIN_TRUST_ROTATION_FORMAT_VERSION,
            id: id.clone(),
            old_key_id,
            new_key: new_key.clone(),
            created_at: now.clone(),
            revoked_at: now,
        };
        let journal_path = self.state_path(&["trust-rotations", &format!("{id}.json")]);
        write_plugin_package_json_atomic(&journal_path, &journal, false)?;
        self.complete_plugin_trust_rotation(&journal_path, &journal)
    }

    /// Go `recoverPluginTrustRotations`: every journal completed in name
    /// order; anything else in the directory stops the manager.
    pub fn recover_plugin_trust_rotations(&self) -> Result<()> {
        let root = self.state_path(&["trust-rotations"]);
        for entry in read_dir_sorted(&root)? {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != ".json" {
                return Err(anyhow!("plugin trust rotation directory contains unexpected entry {}", entry.name));
            }
            let path = crate::plugin_control_runtime::pending::filepath_join(&root, &entry.name);
            let journal: PluginTrustRotationJournal = read_plugin_package_json(&path)?;
            if entry.name != format!("{}.json", journal.id) {
                return Err(anyhow!("plugin trust rotation journal identity mismatch"));
            }
            self.complete_plugin_trust_rotation(&path, &journal)?;
            record_plugin_audit(
                self.db(),
                "",
                "trust.rotate_recovered",
                "system",
                "success",
                audit_details([("old_key_id", GoValue::String(journal.old_key_id.clone())), ("new_key_id", GoValue::String(journal.new_key.id.clone()))]),
            );
        }
        Ok(())
    }

    /// Go `completePluginTrustRotation`: the new key written (or found
    /// equal), the old key revoked with the journal's time and replacement
    /// (or found so), then the journal removed.
    pub fn complete_plugin_trust_rotation(&self, journal_path: &str, journal: &PluginTrustRotationJournal) -> Result<()> {
        validate_plugin_trust_rotation_journal(journal)?;
        let new_path = self.state_path(&["trust", &format!("{}.json", journal.new_key.id)]);
        match self.load_plugin_trust_key(&journal.new_key.id) {
            Ok(existing) => {
                if !equal_plugin_trust_keys(&existing, &journal.new_key) {
                    return Err(anyhow!("replacement trust key {} does not match its rotation journal", journal.new_key.id));
                }
            }
            Err(err) if !plugin_package_error_is_not_exist(&err) => return Err(err),
            Err(_) => write_plugin_package_json_atomic(&new_path, &journal.new_key, false)?,
        }
        let mut old_key = self.load_plugin_trust_key(&journal.old_key_id)?;
        match old_key.status.as_str() {
            PLUGIN_TRUST_STATUS_ACTIVE => {
                old_key.status = PLUGIN_TRUST_STATUS_REVOKED.to_string();
                old_key.revoked_at = journal.revoked_at.clone();
                old_key.replaced_by = journal.new_key.id.clone();
                write_plugin_package_json_atomic(&self.state_path(&["trust", &format!("{}.json", old_key.id)]), &old_key, true)?;
            }
            PLUGIN_TRUST_STATUS_REVOKED => {
                if old_key.replaced_by != journal.new_key.id || old_key.revoked_at != journal.revoked_at {
                    return Err(anyhow!("revoked trust key {} does not match its rotation journal", old_key.id));
                }
            }
            _ => return Err(anyhow!("trust key {} has invalid status", old_key.id)),
        }
        remove_file(journal_path)
    }

    /// Go `loadPluginTrustKey`: the key file of `id`, checked against its
    /// public key and its state (a missing file is reported as such).
    pub fn load_plugin_trust_key(&self, id: &str) -> Result<PluginTrustKey> {
        let id = go_trim_space(&veer_gocompat::strings::to_lower(id)).to_string();
        if id.len() != 32 {
            return Err(anyhow!("invalid trust key id"));
        }
        let mut key: PluginTrustKey = read_plugin_package_json(&self.state_path(&["trust", &format!("{id}.json")]))?;
        if key.status.is_empty() {
            key.status = PLUGIN_TRUST_STATUS_ACTIVE.to_string();
        }
        let public_key = decode_plugin_trust_public_key(&key.public_key);
        if !public_key.is_ok_and(|public_key| plugin_trust_key_id(&public_key) == id) || key.id != id {
            return Err(anyhow!("trust key {id} failed integrity validation"));
        }
        validate_plugin_trust_key_state(&key)?;
        Ok(key)
    }
}

/// Go `validatePluginTrustRotationJournal`.
pub fn validate_plugin_trust_rotation_journal(journal: &PluginTrustRotationJournal) -> Result<()> {
    if journal.format_version != PLUGIN_TRUST_ROTATION_FORMAT_VERSION || !valid_plugin_package_id(&journal.id) {
        return Err(anyhow!("plugin trust rotation journal is invalid"));
    }
    if !valid_plugin_package_id(&journal.old_key_id) || journal.old_key_id == journal.new_key.id {
        return Err(anyhow!("plugin trust rotation key identity is invalid"));
    }
    if GoTime::parse(RFC3339_NANO, &journal.created_at).is_err() {
        return Err(anyhow!("plugin trust rotation creation time is invalid"));
    }
    if GoTime::parse(RFC3339_NANO, &journal.revoked_at).is_err() {
        return Err(anyhow!("plugin trust rotation revocation time is invalid"));
    }
    if validate_plugin_trust_key_state(&journal.new_key).is_err() || journal.new_key.status != PLUGIN_TRUST_STATUS_ACTIVE {
        return Err(anyhow!("plugin trust rotation replacement key is invalid"));
    }
    let public_key = decode_plugin_trust_public_key(&journal.new_key.public_key);
    if !public_key.is_ok_and(|public_key| plugin_trust_key_id(&public_key) == journal.new_key.id) {
        return Err(anyhow!("plugin trust rotation replacement key failed integrity validation"));
    }
    Ok(())
}

/// Go `equalPluginTrustKeys`.
pub fn equal_plugin_trust_keys(left: &PluginTrustKey, right: &PluginTrustKey) -> bool {
    left.id == right.id
        && left.name == right.name
        && left.public_key == right.public_key
        && left.status == right.status
        && left.created_at == right.created_at
        && left.revoked_at == right.revoked_at
        && left.replaced_by == right.replaced_by
        && equal_plugin_trust_scopes(left.scope.as_deref(), right.scope.as_deref())
}

#[cfg(test)]
mod tests;
