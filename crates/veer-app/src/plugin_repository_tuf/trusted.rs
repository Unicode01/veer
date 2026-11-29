//! Port of go-tuf v2 `metadata/trustedmetadata`: the set of trusted
//! metadata through the client workflow, with every check go-tuf applies
//! (root chain and self-signature, version steps, rollback, expiry of the
//! final roles, snapshot and targets hashes and lengths).
//!
//! As in Go, an update stores the new role before its final checks
//! (expiry, version match), so an intermediate, expired timestamp or
//! snapshot still protects the next one against rollback.

use anyhow::Result;
use veer_gocompat::json::GoMap;
use veer_gocompat::time::GoTime;

use super::metadata::{Metadata, MetaFiles, RootType, SignedType, SnapshotType, TargetsType, TimestampType, ROOT, SNAPSHOT, TARGETS, TIMESTAMP};
use super::TufError;

/// Go `trustedmetadata.TrustedMetadata`.
#[derive(Debug, Clone)]
pub struct TrustedMetadata {
    pub root: Metadata<RootType>,
    pub snapshot: Option<Metadata<SnapshotType>>,
    pub timestamp: Option<Metadata<TimestampType>>,
    pub targets: GoMap<String, Metadata<TargetsType>>,
    pub ref_time: GoTime,
}

/// The `<role>.json` meta entry of a timestamp or snapshot. Go reads a
/// missing entry as a nil pointer and panics on it; here it is a
/// repository error.
fn meta_entry<'m>(meta: &'m GoMap<String, Option<MetaFiles>>, name: &str, owner: &str) -> std::result::Result<&'m MetaFiles, TufError> {
    match meta.get(name) {
        Some(Some(entry)) => Ok(entry),
        _ => Err(TufError::Repository(format!("{owner} does not contain information for {name}"))),
    }
}

impl TrustedMetadata {
    /// Go `trustedmetadata.New`: a set trusting `root_data` (verified by
    /// itself; an expired initial root is accepted, expiry is checked for
    /// the final root only). The reference time is now.
    pub fn new(root_data: &[u8]) -> Result<TrustedMetadata> {
        Self::new_at(root_data, super::now_utc())
    }

    /// [`TrustedMetadata::new`] with an explicit reference time.
    pub fn new_at(root_data: &[u8], ref_time: GoTime) -> Result<TrustedMetadata> {
        let root = load_trusted_root(root_data)?;
        Ok(TrustedMetadata { root, snapshot: None, timestamp: None, targets: GoMap::new(), ref_time })
    }

    /// Go `UpdateRoot`: the next root, signed by the trusted root and by
    /// itself, exactly one version newer.
    pub fn update_root(&mut self, root_data: &[u8]) -> Result<()> {
        if self.timestamp.is_some() {
            return Err(TufError::Runtime("cannot update root after timestamp".to_string()).into());
        }
        let new_root = Metadata::<RootType>::from_bytes(root_data)?;
        if new_root.signed.type_ != ROOT {
            return Err(TufError::Repository(format!("expected {ROOT}, got {}", new_root.signed.type_)).into());
        }
        self.root.verify_delegate(ROOT, &new_root)?;
        if new_root.signed.version != self.root.signed.version + 1 {
            return Err(TufError::BadVersionNumber(format!(
                "bad version number, expected {}, got {}",
                self.root.signed.version + 1,
                new_root.signed.version
            ))
            .into());
        }
        new_root.verify_delegate(ROOT, &new_root)?;
        self.root = new_root;
        Ok(())
    }

    /// Go `UpdateTimestamp`.
    pub fn update_timestamp(&mut self, timestamp_data: &[u8]) -> Result<()> {
        if self.snapshot.is_some() {
            return Err(TufError::Runtime("cannot update timestamp after snapshot".to_string()).into());
        }
        if self.root.signed.is_expired(&self.ref_time) {
            return Err(TufError::ExpiredMetadata("final root.json is expired".to_string()).into());
        }
        let new_timestamp = Metadata::<TimestampType>::from_bytes(timestamp_data)?;
        if new_timestamp.signed.type_ != TIMESTAMP {
            return Err(TufError::Repository(format!("expected {TIMESTAMP}, got {}", new_timestamp.signed.type_)).into());
        }
        self.root.verify_delegate(TIMESTAMP, &new_timestamp)?;
        if let Some(current) = &self.timestamp {
            if new_timestamp.signed.version < current.signed.version {
                return Err(TufError::BadVersionNumber(format!(
                    "new timestamp version {} must be >= {}",
                    new_timestamp.signed.version, current.signed.version
                ))
                .into());
            }
            if new_timestamp.signed.version == current.signed.version {
                return Err(TufError::EqualVersionNumber(format!(
                    "new timestamp version {} equals the old one {}",
                    new_timestamp.signed.version, current.signed.version
                ))
                .into());
            }
            let snapshot_meta = meta_entry(&current.signed.meta, "snapshot.json", "timestamp")?;
            let new_snapshot_meta = meta_entry(&new_timestamp.signed.meta, "snapshot.json", "timestamp")?;
            if new_snapshot_meta.version < snapshot_meta.version {
                return Err(TufError::BadVersionNumber(format!(
                    "new snapshot version {} must be >= {}",
                    new_snapshot_meta.version, snapshot_meta.version
                ))
                .into());
            }
        }
        self.timestamp = Some(new_timestamp);
        self.check_final_timestamp()?;
        Ok(())
    }

    /// Go `checkFinalTimestamp`.
    fn check_final_timestamp(&self) -> std::result::Result<(), TufError> {
        let timestamp = self.timestamp.as_ref().expect("timestamp is loaded");
        if timestamp.signed.is_expired(&self.ref_time) {
            return Err(TufError::ExpiredMetadata("timestamp.json is expired".to_string()));
        }
        Ok(())
    }

    /// Go `UpdateSnapshot`: `is_trusted` data (the local cache) skips the
    /// hash check against the timestamp.
    pub fn update_snapshot(&mut self, snapshot_data: &[u8], is_trusted: bool) -> Result<()> {
        let Some(timestamp) = &self.timestamp else {
            return Err(TufError::Runtime("cannot update snapshot before timestamp".to_string()).into());
        };
        if self.targets.contains_key(TARGETS) {
            return Err(TufError::Runtime("cannot update snapshot after targets".to_string()).into());
        }
        self.check_final_timestamp()?;
        let snapshot_meta = meta_entry(&timestamp.signed.meta, "snapshot.json", "timestamp")?;
        if !is_trusted {
            snapshot_meta.verify_length_hashes(snapshot_data)?;
        }
        let new_snapshot = Metadata::<SnapshotType>::from_bytes(snapshot_data)?;
        if new_snapshot.signed.type_ != SNAPSHOT {
            return Err(TufError::Repository(format!("expected {SNAPSHOT}, got {}", new_snapshot.signed.type_)).into());
        }
        self.root.verify_delegate(SNAPSHOT, &new_snapshot)?;
        if let Some(current) = &self.snapshot {
            // Go walks the old meta in map order; with several rollbacks the
            // first name in sorted order is reported here.
            for (name, info) in current.signed.meta.iter() {
                let Some(new_info) = new_snapshot.signed.meta.get(name) else {
                    return Err(TufError::Repository(format!("new snapshot is missing info for {name}")).into());
                };
                let old_version = info.as_ref().map(|info| info.version).unwrap_or_default();
                let new_version = new_info.as_ref().map(|info| info.version).unwrap_or_default();
                if new_version < old_version {
                    return Err(TufError::BadVersionNumber(format!("expected {name} version {new_version}, got {old_version}")).into());
                }
            }
        }
        self.snapshot = Some(new_snapshot);
        self.check_final_snapshot()?;
        Ok(())
    }

    /// Go `checkFinalSnapshot`.
    fn check_final_snapshot(&self) -> std::result::Result<(), TufError> {
        let snapshot = self.snapshot.as_ref().expect("snapshot is loaded");
        if snapshot.signed.is_expired(&self.ref_time) {
            return Err(TufError::ExpiredMetadata("snapshot.json is expired".to_string()));
        }
        let timestamp = self.timestamp.as_ref().expect("timestamp is loaded");
        let snapshot_meta = meta_entry(&timestamp.signed.meta, "snapshot.json", "timestamp")?;
        if snapshot.signed.version != snapshot_meta.version {
            return Err(TufError::BadVersionNumber(format!("expected {}, got {}", snapshot_meta.version, snapshot.signed.version)));
        }
        Ok(())
    }

    /// Go `UpdateTargets`.
    pub fn update_targets(&mut self, targets_data: &[u8]) -> Result<()> {
        self.update_delegated_targets(targets_data, TARGETS, ROOT)
    }

    /// Go `UpdateDelegatedTargets` for the top-level targets role (the only
    /// one the repository updater loads; see the module docs of
    /// plugin_repository_tuf).
    pub fn update_delegated_targets(&mut self, targets_data: &[u8], role_name: &str, delegator_name: &str) -> Result<()> {
        let Some(snapshot) = &self.snapshot else {
            return Err(TufError::Runtime("cannot load targets before snapshot".to_string()).into());
        };
        self.check_final_snapshot()?;
        if delegator_name != ROOT {
            return Err(TufError::Runtime("cannot load targets before delegator".to_string()).into());
        }
        let meta = match snapshot.signed.meta.get(&format!("{role_name}.json")) {
            Some(Some(meta)) => meta.clone(),
            Some(None) => MetaFiles::default(),
            None => return Err(TufError::Repository(format!("snapshot does not contain information for {role_name}")).into()),
        };
        meta.verify_length_hashes(targets_data)?;
        let new_delegate = Metadata::<TargetsType>::from_bytes(targets_data)?;
        if new_delegate.signed.type_ != TARGETS {
            return Err(TufError::Repository(format!("expected {TARGETS}, got {}", new_delegate.signed.type_)).into());
        }
        self.root.verify_delegate(role_name, &new_delegate)?;
        if new_delegate.signed.version != meta.version {
            return Err(TufError::BadVersionNumber(format!("expected {role_name} version {}, got {}", meta.version, new_delegate.signed.version)).into());
        }
        if new_delegate.signed.is_expired(&self.ref_time) {
            return Err(TufError::ExpiredMetadata(format!("new {role_name} is expired")).into());
        }
        self.targets.insert(role_name.to_string(), new_delegate);
        Ok(())
    }
}

/// Go `loadTrustedRoot`.
fn load_trusted_root(root_data: &[u8]) -> Result<Metadata<RootType>> {
    let new_root = Metadata::<RootType>::from_bytes(root_data)?;
    if new_root.signed.type_ != ROOT {
        return Err(TufError::Repository(format!("expected {ROOT}, got {}", new_root.signed.type_)).into());
    }
    new_root.verify_delegate(ROOT, &new_root)?;
    Ok(new_root)
}
