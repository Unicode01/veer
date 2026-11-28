//! Port of internal/app/plugin_package_provenance.go: the repository
//! provenance of an installed plugin (`provenance/<id>.json`), carried
//! through stages, transactions and history, and the provenance list the
//! API reports with each target's current repository state.

use anyhow::{anyhow, Result};

use crate::config::go_trim_space;
use crate::model::{PluginPackageProvenance, PluginPackageProvenanceStatus};
use crate::plugin_package_trust::{
    hex_decode, plugin_package_error_is_not_exist, read_dir_sorted, read_plugin_package_json, write_plugin_package_json_atomic, PluginPackageManager,
};
use crate::plugin_package_types::{PluginPackageBatchTransaction, PluginPackageStage, PluginPackageTransaction};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

/// Go `pluginRepositoryProvenance`: a repository stage's provenance (the
/// stage's own for a history stage).
pub fn plugin_repository_provenance(stage: &PluginPackageStage) -> Option<Box<PluginPackageProvenance>> {
    if stage.repository_id.is_empty() {
        return clone_plugin_package_provenance(stage.provenance.as_deref());
    }
    Some(Box::new(PluginPackageProvenance {
        format_version: pending::PLUGIN_REPOSITORY_FORMAT_VERSION,
        plugin_id: stage.plugin_id.clone(),
        version: stage.version.clone(),
        source: "tuf".to_string(),
        repository_id: stage.repository_id.clone(),
        repository_target: stage.repository_target.clone(),
        repository_channel: stage.repository_channel.clone(),
        repository_version: stage.repository_version,
        archive_sha256: stage.archive_sha256.clone(),
        applied_at: String::new(),
    }))
}

/// Go `clonePluginPackageProvenance`.
pub fn clone_plugin_package_provenance(value: Option<&PluginPackageProvenance>) -> Option<Box<PluginPackageProvenance>> {
    value.map(|value| Box::new(value.clone()))
}

/// Go `equalPluginPackageProvenance`.
pub fn equal_plugin_package_provenance(left: Option<&PluginPackageProvenance>, right: Option<&PluginPackageProvenance>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            left.format_version == right.format_version
                && left.plugin_id == right.plugin_id
                && left.version == right.version
                && left.source == right.source
                && left.repository_id == right.repository_id
                && left.repository_target == right.repository_target
                && left.repository_channel == right.repository_channel
                && left.repository_version == right.repository_version
                && left.archive_sha256 == right.archive_sha256
                && left.applied_at == right.applied_at
        }
        (None, None) => true,
        _ => false,
    }
}

/// Go `validatePluginPackageProvenanceForPackage`: none, or a valid one
/// of this plugin and version.
pub fn validate_plugin_package_provenance_for_package(value: Option<&PluginPackageProvenance>, plugin_id: &str, version: &str) -> Result<()> {
    let Some(value) = value else { return Ok(()) };
    validate_plugin_package_provenance(value)?;
    if value.plugin_id != plugin_id || value.version != version {
        return Err(anyhow!("plugin provenance package identity mismatch"));
    }
    Ok(())
}

/// Go `validatePluginPackageProvenance`.
pub fn validate_plugin_package_provenance(value: &PluginPackageProvenance) -> Result<()> {
    if value.format_version != pending::PLUGIN_REPOSITORY_FORMAT_VERSION || value.source != "tuf" {
        return Err(anyhow!("plugin provenance format is invalid"));
    }
    if !plugin_id_matches(&value.plugin_id) || reserved_builtin_plugin_id(&value.plugin_id) {
        return Err(anyhow!("plugin provenance plugin id is invalid"));
    }
    if !crate::plugin_compatibility::normalize_plugin_semantic_version(&value.version).is_ok_and(|version| version == value.version) {
        return Err(anyhow!("plugin provenance version is invalid"));
    }
    if !plugin_id_matches(&value.repository_id) || !pending::valid_plugin_repository_target_path(&value.repository_target) {
        return Err(anyhow!("plugin provenance repository identity is invalid"));
    }
    if pending::normalize_plugin_repository_channel(&value.repository_channel).is_err() {
        return Err(anyhow!("plugin provenance repository channel is invalid"));
    }
    if value.repository_version < 1 || value.archive_sha256.len() != 64 {
        return Err(anyhow!("plugin provenance repository version or archive digest is invalid"));
    }
    if hex_decode(&value.archive_sha256).is_none() {
        return Err(anyhow!("plugin provenance archive digest is invalid"));
    }
    if !value.applied_at.is_empty() && veer_gocompat::time::GoTime::parse(veer_gocompat::time::RFC3339_NANO, &value.applied_at).is_err() {
        return Err(anyhow!("plugin provenance apply time is invalid"));
    }
    Ok(())
}

impl PluginPackageManager<'_> {
    /// Go `loadPluginPackageProvenance`: the plugin's provenance, or none.
    pub fn load_plugin_package_provenance(&self, plugin_id: &str) -> Result<Option<Box<PluginPackageProvenance>>> {
        if !plugin_id_matches(plugin_id) || reserved_builtin_plugin_id(plugin_id) {
            return Err(anyhow!("plugin provenance id is invalid"));
        }
        let value: PluginPackageProvenance = match read_plugin_package_json(&self.state_path(&["provenance", &format!("{plugin_id}.json")])) {
            Ok(value) => value,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        if value.plugin_id != plugin_id {
            return Err(anyhow!("plugin provenance identity mismatch"));
        }
        validate_plugin_package_provenance(&value)?;
        Ok(Some(Box::new(value)))
    }

    /// Go `applyPluginPackageProvenance`: the plugin's provenance replaced
    /// (stamped with `applied_at` when it has none) or removed.
    pub fn apply_plugin_package_provenance(&self, plugin_id: &str, value: Option<&PluginPackageProvenance>, applied_at: &str) -> Result<()> {
        let path = self.state_path(&["provenance", &format!("{plugin_id}.json")]);
        let Some(value) = value else {
            return match std::fs::remove_file(&path) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(crate::plugin_package_trust::path_error("remove", &path, err)),
                _ => Ok(()),
            };
        };
        let mut copy = value.clone();
        copy.plugin_id = plugin_id.to_string();
        if go_trim_space(&copy.applied_at).is_empty() {
            copy.applied_at = applied_at.to_string();
        }
        validate_plugin_package_provenance(&copy)?;
        write_plugin_package_json_atomic(&path, &copy, true)
    }

    /// Go `applyPluginPackageTransactionProvenance`.
    pub fn apply_plugin_package_transaction_provenance(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.apply_plugin_package_provenance(&tx.plugin_id, tx.candidate_provenance.as_deref(), &tx.created_at)
    }

    /// Go `restorePluginPackageTransactionProvenance`.
    pub fn restore_plugin_package_transaction_provenance(&self, tx: &PluginPackageTransaction) -> Result<()> {
        self.apply_plugin_package_provenance(&tx.plugin_id, tx.previous_provenance.as_deref(), &tx.created_at)
    }

    /// Go `applyPluginPackageBatchProvenance`: every member's candidate (or
    /// previous) provenance.
    pub fn apply_plugin_package_batch_provenance(&self, tx: &PluginPackageBatchTransaction, candidate: bool) -> Result<()> {
        for item in tx.items.iter() {
            let value = if candidate { item.candidate_provenance.as_deref() } else { item.previous_provenance.as_deref() };
            self.apply_plugin_package_provenance(&item.plugin_id, value, &tx.created_at)
                .map_err(|err| anyhow!("apply plugin {} provenance: {err:#}", item.plugin_id))?;
        }
        Ok(())
    }

    /// Go `ListPluginPackageProvenance`: every provenance with the state of
    /// its target in the repository's current catalog.
    pub fn list_plugin_package_provenance(&self) -> Result<Vec<PluginPackageProvenanceStatus>> {
        let mut out = Vec::new();
        for entry in read_dir_sorted(&self.state_path(&["provenance"]))? {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != ".json" {
                return Err(anyhow!("plugin provenance directory contains unexpected entry {}", entry.name));
            }
            let plugin_id = entry.name.strip_suffix(".json").unwrap_or(&entry.name);
            let Some(value) = self.load_plugin_package_provenance(plugin_id)? else { continue };
            let mut status = plugin_package_provenance_status(&value, "trusted");
            let repository = match self.load_plugin_repository(&value.repository_id) {
                Ok(repository) => repository,
                Err(_) => {
                    status.status = "repository_unavailable".to_string();
                    out.push(status);
                    continue;
                }
            };
            let catalog = match self.load_repository_catalog(&repository.id) {
                Ok(catalog) => catalog,
                Err(_) => {
                    status.status = "metadata_unavailable".to_string();
                    out.push(status);
                    continue;
                }
            };
            status.status = "target_unavailable".to_string();
            for target in catalog.targets.iter() {
                if target.target != value.repository_target || target.plugin_id != value.plugin_id || target.version != value.version || target.sha256 != value.archive_sha256
                {
                    continue;
                }
                if target.revoked {
                    status.status = "revoked".to_string();
                    status.revocation_reason = target.revocation_reason.clone();
                } else {
                    status.status = "trusted".to_string();
                }
                break;
            }
            out.push(status);
        }
        out.sort_by(|a, b| a.plugin_package_provenance__plugin_id.cmp(&b.plugin_package_provenance__plugin_id));
        Ok(out)
    }
}

/// Go `PluginPackageProvenanceStatus{PluginPackageProvenance: value, Status: status}`.
pub fn plugin_package_provenance_status(value: &PluginPackageProvenance, status: &str) -> PluginPackageProvenanceStatus {
    PluginPackageProvenanceStatus {
        plugin_package_provenance__format_version: value.format_version,
        plugin_package_provenance__plugin_id: value.plugin_id.clone(),
        plugin_package_provenance__version: value.version.clone(),
        plugin_package_provenance__source: value.source.clone(),
        plugin_package_provenance__repository_id: value.repository_id.clone(),
        plugin_package_provenance__repository_target: value.repository_target.clone(),
        plugin_package_provenance__repository_channel: value.repository_channel.clone(),
        plugin_package_provenance__repository_version: value.repository_version,
        plugin_package_provenance__archive_sha256: value.archive_sha256.clone(),
        plugin_package_provenance__applied_at: value.applied_at.clone(),
        status: status.to_string(),
        revocation_reason: String::new(),
    }
}

/// Items of plugin_repository.go and plugin_repository_types.go (3c-13)
/// the provenance and stage code use.
pub mod pending {
    use anyhow::{anyhow, Result};

    use crate::config::go_trim_space;
    use crate::model::{PluginRepository, PluginRepositoryCatalog};
    use crate::plugin_package_trust::PluginPackageManager;
    use crate::plugin_package_types::PluginPackageStage;

    /// Go `pluginRepositoryFormatVersion` (RIIR-NEEDS(3c-13), faithful).
    pub const PLUGIN_REPOSITORY_FORMAT_VERSION: i64 = 1;
    /// Go `pluginRepositoryChannelStable` (RIIR-NEEDS(3c-13), faithful).
    pub const PLUGIN_REPOSITORY_CHANNEL_STABLE: &str = "stable";
    /// Go `pluginRepositoryChannelPreview` (RIIR-NEEDS(3c-13), faithful).
    pub const PLUGIN_REPOSITORY_CHANNEL_PREVIEW: &str = "preview";

    /// Go `normalizePluginRepositoryChannel` (RIIR-NEEDS(3c-13), faithful).
    pub fn normalize_plugin_repository_channel(value: &str) -> Result<String> {
        let mut value = go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string();
        if value.is_empty() {
            value = PLUGIN_REPOSITORY_CHANNEL_STABLE.to_string();
        }
        if value != PLUGIN_REPOSITORY_CHANNEL_STABLE && value != PLUGIN_REPOSITORY_CHANNEL_PREVIEW {
            return Err(anyhow!("channel must be stable or preview"));
        }
        Ok(value)
    }

    /// Go `validPluginRepositoryTargetPath` (RIIR-NEEDS(3c-13), faithful).
    pub fn valid_plugin_repository_target_path(value: &str) -> bool {
        if value.is_empty() || value.len() > 512 || value.contains('\\') || value.starts_with('/') || value.contains('\0') {
            return false;
        }
        value.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
    }

    impl PluginPackageManager<'_> {
        /// Go `validateRepositoryStage` (plugin_repository.go,
        /// RIIR-NEEDS(3c-13)): a repository stage checked against its
        /// repository's current metadata.
        pub fn validate_repository_stage(&self, _stage: &PluginPackageStage) -> Result<()> {
            todo!("RIIR-NEEDS(3c-13): validate_repository_stage")
        }

        /// Go `loadPluginRepository` (plugin_repository.go,
        /// RIIR-NEEDS(3c-13)).
        pub fn load_plugin_repository(&self, _id: &str) -> Result<PluginRepository> {
            todo!("RIIR-NEEDS(3c-13): load_plugin_repository")
        }

        /// Go `LoadRepositoryCatalog` (plugin_repository.go,
        /// RIIR-NEEDS(3c-13)).
        pub fn load_repository_catalog(&self, _id: &str) -> Result<PluginRepositoryCatalog> {
            todo!("RIIR-NEEDS(3c-13): load_repository_catalog")
        }
    }
}
