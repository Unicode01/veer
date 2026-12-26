//! Port of internal/app/plugin_repository.go: TUF plugin repositories on
//! the daemon side. A repository is `repositories/<id>/` under the package
//! state (`repository.json`, the pinned initial `root.json`, go-tuf's
//! `metadata/` cache and `targets/` downloads, `catalog.json` from the last
//! refresh, the anti-downgrade ledger `versions.json`). Adding pins the
//! root; refreshing runs the TUF client workflow
//! (plugin_repository_tuf.rs) and rebuilds the catalog from the Veer
//! custom metadata of the targets; staging downloads a verified target and
//! stages it as a TUF-trusted package (`trust_source` "tuf", with
//! provenance).
//!
//! The repository HTTP client ([`PluginRepositoryHttpClient`]) is Go's
//! `newPluginRepositoryHTTPClient`: HTTPS with Go's system roots, TLS 1.2+,
//! a 30 s timeout, at most two same-origin redirects.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue, Unmarshal};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::model::{PluginCompatibility, PluginConflict, PluginDependency, PluginPackageStageRecord};
use crate::plugin_compatibility::semver::Version;
use crate::plugin_compatibility::{normalize_plugin_compatibility, normalize_plugin_conflicts, normalize_plugin_dependencies, normalize_plugin_semantic_version, validate_plugin_relationship_overlap};
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_manifest::valid_plugin_stability;
use crate::plugin_package_archive::remove_plugin_package_managed_path;
use crate::plugin_package_provenance::{plugin_repository_provenance, validate_plugin_package_provenance};
use crate::plugin_package_stage::clone_plugin_compatibility;
use crate::plugin_package_trust::{
    audit_details, chmod, ensure_plugin_package_directory, hex_decode, hex_encode, new_plugin_package_id, path_error, plugin_package_error_is_not_exist,
    read_dir_sorted, read_plugin_package_json, write_plugin_package_json_atomic, PluginPackageManager,
};
use crate::plugin_package_types::{PluginPackageStage, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES, PLUGIN_PACKAGE_STAGE_METADATA_FILE};
use crate::plugin_repository_tuf::{self as tuf, TargetFiles, Updater, UpdaterConfig};
use crate::plugin_repository_types::*;
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id, PLUGIN_STABILITY_PREVIEW, PLUGIN_STABILITY_STABLE};
use crate::plugin_state_restore::valid_plugin_package_id;

mod http;

pub use http::PluginRepositoryHttpClient;

fn trim_lower(value: &str) -> String {
    go_trim_space(&veer_gocompat::strings::to_lower(value)).to_string()
}

fn now_rfc3339_nano() -> String {
    tuf::now_utc().format(RFC3339_NANO)
}

fn strict_version(value: &str) -> Option<Version> {
    Version::strict_new(value).ok()
}

/// Go `semver.StrictNewVersion` comparisons on versions validated earlier
/// (an invalid one compares as 0.0.0, where Go would dereference nil).
pub(crate) fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let zero = || Version::strict_new("0.0.0").expect("valid version");
    strict_version(left).unwrap_or_else(zero).compare(&strict_version(right).unwrap_or_else(zero))
}

fn valid_repository_id(id: &str) -> bool {
    plugin_id_matches(id) && !reserved_builtin_plugin_id(id)
}

fn contains_any(value: &str, chars: &[char]) -> bool {
    value.contains(chars)
}

impl PluginPackageManager<'_> {
    /// Go `AddRepository`: a repository pinned to the given TUF root
    /// (valid, self-signed, unexpired) with HTTPS metadata and target URLs.
    pub fn add_repository(&self, request: &PluginRepositoryRequest) -> Result<PluginRepository> {
        let id = trim_lower(&request.id);
        if !valid_repository_id(&id) {
            return Err(anyhow!("repository id is invalid"));
        }
        let name = go_trim_space(&request.name).to_string();
        if name.is_empty() || name.len() > 128 || contains_any(&name, &['\0', '\r', '\n']) {
            return Err(anyhow!("repository name must contain 1 to 128 printable characters"));
        }
        let metadata_url = normalize_plugin_repository_url(&request.metadata_url).map_err(|err| anyhow!("metadata_url: {err:#}"))?;
        let targets_url = normalize_plugin_repository_url(&request.targets_url).map_err(|err| anyhow!("targets_url: {err:#}"))?;
        let channel = normalize_plugin_repository_channel(&request.channel)?;
        let root = trim_json_space(request.root.as_bytes());
        if root.is_empty() || root.len() as i64 > PLUGIN_REPOSITORY_MAX_ROOT_BYTES || !json::valid(root) {
            return Err(anyhow!("root must be valid TUF JSON of at most {PLUGIN_REPOSITORY_MAX_ROOT_BYTES} bytes"));
        }
        let trusted = tuf::TrustedMetadata::new(root).map_err(|err| anyhow!("root is not valid TUF metadata: {err:#}"))?;
        if trusted.root.signed.version < 1 {
            return Err(anyhow!("root TUF metadata version is invalid"));
        }
        if !trusted.root.signed.expires.after(&tuf::now_utc()) {
            return Err(anyhow!("root TUF metadata is expired"));
        }
        let repository_dir = self.plugin_repository_dir(&id);
        match std::fs::symlink_metadata(&repository_dir) {
            Ok(_) => return Err(anyhow!("repository {id} already exists")),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(path_error("lstat", &repository_dir, err)),
        }
        for dir in [repository_dir.clone(), filepath_join(&repository_dir, "metadata"), filepath_join(&repository_dir, "targets")] {
            if let Err(err) = ensure_plugin_package_directory(&dir, 0o700) {
                let _ = remove_plugin_package_managed_path(&self.state_root, &repository_dir);
                return Err(err);
            }
        }
        let result = (|| -> Result<PluginRepository> {
            let now = now_rfc3339_nano();
            let repository = PluginRepository {
                format_version: PLUGIN_REPOSITORY_FORMAT_VERSION,
                id: id.clone(),
                name,
                metadata_url,
                targets_url,
                channel,
                root_sha256: hex_encode(&Sha256::digest(root)),
                created_at: now.clone(),
                updated_at: now,
                root_version: trusted.root.signed.version,
                ..Default::default()
            };
            write_plugin_package_file_atomic(&filepath_join(&repository_dir, "root.json"), root, false, 0o600)?;
            write_plugin_package_json_atomic(&filepath_join(&repository_dir, "repository.json"), &repository, false)?;
            Ok(repository)
        })();
        let repository = match result {
            Ok(repository) => repository,
            Err(err) => {
                let _ = remove_plugin_package_managed_path(&self.state_root, &repository_dir);
                return Err(err);
            }
        };
        record_plugin_audit(
            self.db(),
            "",
            "repository.add",
            "system",
            "success",
            audit_details([
                ("repository_id", GoValue::String(repository.id.clone())),
                ("channel", GoValue::String(repository.channel.clone())),
                ("root_sha256", GoValue::String(repository.root_sha256.clone())),
            ]),
        );
        Ok(repository)
    }

    /// Go `ListRepositories`: every repository, sorted by id.
    pub fn list_repositories(&self) -> Result<Vec<PluginRepository>> {
        let root = self.state_path(&["repositories"]);
        let entries = read_dir_sorted(&root)?;
        let mut repositories = Vec::with_capacity(entries.len());
        for entry in entries {
            if !entry.is_dir || !valid_repository_id(&entry.name) {
                return Err(anyhow!("repository state contains unexpected entry {}", entry.name));
            }
            repositories.push(self.load_plugin_repository(&entry.name)?);
        }
        repositories.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(repositories)
    }

    /// Go `DeleteRepository`: refused while a policy or a pending stage
    /// references it.
    pub fn delete_repository(&self, id: &str) -> Result<()> {
        let id = trim_lower(id);
        if !valid_repository_id(&id) {
            return Err(anyhow!("repository id is invalid"));
        }
        self.load_plugin_repository(&id)?;
        for policy in self.list_repository_policies()? {
            if policy.repository_id == id {
                return Err(anyhow!("repository {id} is referenced by policy for plugin {}", policy.plugin_id));
            }
        }
        for entry in read_dir_sorted(&self.state_path(&["staging"]))? {
            if !entry.is_dir || !valid_plugin_package_id(&entry.name) {
                continue;
            }
            let record: PluginPackageStageRecord = read_plugin_package_json(&self.state_path(&["staging", &entry.name, PLUGIN_PACKAGE_STAGE_METADATA_FILE]))?;
            if record.stage.repository_id == id {
                return Err(anyhow!("repository {id} has pending stage {}", record.stage.id));
            }
        }
        remove_plugin_package_managed_path(&self.state_root, &self.plugin_repository_dir(&id))?;
        record_plugin_audit(self.db(), "", "repository.delete", "system", "success", audit_details([("repository_id", GoValue::String(id))]));
        Ok(())
    }

    /// Go `RefreshRepository`.
    pub fn refresh_repository(&self, id: &str) -> Result<PluginRepositoryCatalog> {
        let repository = self.load_plugin_repository(id)?;
        let (catalog, _) = self.refresh_plugin_repository(&repository)?;
        Ok(catalog)
    }

    /// Go `LoadRepositoryCatalog`: the catalog of the last refresh.
    pub fn load_repository_catalog(&self, id: &str) -> Result<PluginRepositoryCatalog> {
        let repository = self.load_plugin_repository(id)?;
        let mut catalog = PluginRepositoryCatalog::default();
        if let Err(err) = read_plugin_repository_json(&filepath_join(&self.plugin_repository_dir(&repository.id), "catalog.json"), PLUGIN_REPOSITORY_MAX_CATALOG_BYTES, &mut catalog) {
            if plugin_package_error_is_not_exist(&err) {
                return Err(anyhow!("repository {} has not been refreshed", repository.id));
            }
            return Err(err);
        }
        validate_plugin_repository_catalog(&repository, &catalog)?;
        Ok(catalog)
    }

    /// Go `StageFromRepository`: the newest (or requested) non-revoked
    /// target of the effective channel, after a refresh, staged.
    pub fn stage_from_repository(&self, request: &PluginRepositoryStageRequest) -> Result<PluginPackageStage> {
        let repository = self.load_plugin_repository(&request.repository_id)?;
        let plugin_id = trim_lower(&request.plugin_id);
        if !valid_repository_id(&plugin_id) {
            return Err(anyhow!("plugin id is invalid"));
        }
        let requested_version = go_trim_space(&request.version).to_string();
        if !requested_version.is_empty() {
            match normalize_plugin_semantic_version(&requested_version) {
                Ok(normalized) if normalized == requested_version => {}
                _ => return Err(anyhow!("plugin version must be strict SemVer")),
            }
        }
        let (channel, requested_version, policy) = self.effective_repository_selection(&repository, &plugin_id, &requested_version)?;
        let (catalog, mut client) = self.refresh_plugin_repository(&repository)?;
        let target = select_plugin_repository_target(&catalog, &channel, &plugin_id, &requested_version)?;
        self.enforce_repository_hold(policy.as_ref(), &plugin_id, &target.version)?;
        self.stage_plugin_repository_target(&repository, &catalog, &mut client, &target, request.defer_relationships)
    }

    /// Go `stagePluginRepositoryTarget`: the target checked against the
    /// policy and the ledger, downloaded through TUF, staged, and its
    /// manifest compared with the signed target metadata.
    pub fn stage_plugin_repository_target(
        &self,
        repository: &PluginRepository,
        catalog: &PluginRepositoryCatalog,
        client: &mut Updater,
        target: &PluginRepositoryTarget,
        deferred_relationships: bool,
    ) -> Result<PluginPackageStage> {
        self.validate_repository_target_policy(repository, target)?;
        self.check_plugin_repository_anti_downgrade(repository, target)?;
        let target_info = client.get_target_info(&target.target).map_err(|err| anyhow!("resolve repository target: {err:#}"))?;
        verify_plugin_repository_target_info(target, Some(&target_info))?;
        let (_, archive) = client.download_target(&target_info, &repository.targets_url).map_err(|err| anyhow!("download repository target: {err:#}"))?;
        let mut stage = self.stage_with_deferred_relationships(&mut &archive[..], deferred_relationships)?;
        let staged_dir = stage.stage_dir.clone();
        let result = (|| -> Result<PluginPackageStage> {
            if stage.plugin_id != target.plugin_id || stage.version != target.version {
                return Err(anyhow!("repository target metadata does not match plugin manifest"));
            }
            if repository.channel == PLUGIN_REPOSITORY_CHANNEL_STABLE && stage.runtime_surface_digest.is_empty() {
                return Err(anyhow!("repository candidate has no runtime surface digest"));
            }
            let (candidate, _, _) = self.validate_candidate_directory_with_options(&stage.candidate_dir, deferred_relationships)?;
            validate_plugin_repository_candidate_stability(&repository.channel, &candidate.plugin_manifest__stability)?;
            if !target.stability.is_empty() && target.stability != candidate.plugin_manifest__stability {
                return Err(anyhow!("repository target stability does not match plugin manifest"));
            }
            if target.name != candidate.plugin_manifest__name
                || target.description != candidate.plugin_manifest__description
                || !deep_equal_compatibility(target.compatibility.as_deref(), candidate.plugin_manifest__compatibility.as_deref())
                || !deep_equal_dependencies(&target.dependencies, &candidate.plugin_manifest__dependencies)
                || !deep_equal_conflicts(&target.conflicts, &candidate.plugin_manifest__conflicts)
            {
                return Err(anyhow!("repository target manifest metadata does not match plugin manifest"));
            }
            stage.trusted = true;
            stage.trust_source = "tuf".to_string();
            stage.repository_id = repository.id.clone();
            stage.repository_target = target.target.clone();
            stage.repository_channel = target.channel.clone();
            stage.repository_version = catalog.targets_version;
            stage.provenance = plugin_repository_provenance(&stage);
            write_plugin_package_json_atomic(
                &filepath_join(&stage.stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE),
                &PluginPackageStageRecord { stage: stage.clone(), ..Default::default() },
                true,
            )?;
            self.record_plugin_repository_version(repository, target)?;
            Ok(stage.clone())
        })();
        let stage = match result {
            Ok(stage) => stage,
            Err(err) => {
                let _ = remove_plugin_package_managed_path(&self.state_root, &staged_dir);
                return Err(err);
            }
        };
        record_plugin_audit(
            self.db(),
            &stage.plugin_id,
            "repository.stage",
            "system",
            "success",
            audit_details([
                ("repository_id", GoValue::String(repository.id.clone())),
                ("target", GoValue::String(target.target.clone())),
                ("version", GoValue::String(target.version.clone())),
                ("channel", GoValue::String(target.channel.clone())),
            ]),
        );
        Ok(stage)
    }

    /// Go `validateRepositoryTargetPolicy`.
    pub fn validate_repository_target_policy(&self, repository: &PluginRepository, target: &PluginRepositoryTarget) -> Result<()> {
        let policy = self.load_repository_policy(&target.plugin_id)?;
        let Some(policy) = policy.filter(|policy| policy.repository_id == repository.id) else {
            return Ok(());
        };
        if target.channel != policy.channel {
            return Err(anyhow!("plugin {} repository policy requires channel {}", target.plugin_id, policy.channel));
        }
        if !policy.pinned_version.is_empty() && target.version != policy.pinned_version {
            return Err(anyhow!("plugin {} is pinned to version {}", target.plugin_id, policy.pinned_version));
        }
        self.enforce_repository_hold(Some(&policy), &target.plugin_id, &target.version)
    }

    /// Go `validateRepositoryStage`: a staged repository package is still
    /// what the repository serves (refreshed now): same channel, the
    /// target present, not revoked, same digest, no targets rollback.
    pub fn validate_repository_stage(&self, stage: &PluginPackageStage) -> Result<()> {
        if stage.repository_id.is_empty() || !stage.history_id.is_empty() {
            return Err(anyhow!("repository stage trust metadata is invalid"));
        }
        let want = plugin_repository_provenance(stage);
        let matches = match (stage.provenance.as_deref(), want.as_deref()) {
            (Some(have), Some(want)) => crate::plugin_package_provenance::equal_plugin_package_provenance(Some(have), Some(want)),
            _ => false,
        };
        if !matches {
            return Err(anyhow!("repository stage provenance does not match its trust metadata"));
        }
        validate_plugin_package_provenance(stage.provenance.as_deref().expect("checked above"))?;
        let repository = self.load_plugin_repository(&stage.repository_id)?;
        if repository.channel != stage.repository_channel {
            return Err(anyhow!("repository channel changed after staging"));
        }
        let (catalog, mut client) = self.refresh_plugin_repository(&repository)?;
        if catalog.targets_version < stage.repository_version {
            return Err(anyhow!("repository targets metadata rolled back from {} to {}", stage.repository_version, catalog.targets_version));
        }
        let Some(target) = catalog.targets.iter().find(|candidate| candidate.target == stage.repository_target && candidate.plugin_id == stage.plugin_id && candidate.version == stage.version) else {
            return Err(anyhow!("repository target {} is no longer available", stage.repository_target));
        };
        if target.revoked {
            return Err(anyhow!("repository target {} is revoked: {}", target.target, target.revocation_reason));
        }
        if target.sha256 != stage.archive_sha256 {
            return Err(anyhow!("repository target digest changed after staging"));
        }
        let info = client.get_target_info(&target.target)?;
        verify_plugin_repository_target_info(target, Some(&info))?;
        self.check_plugin_repository_ledger(&repository, target)
    }

    /// Go `refreshPluginRepository`: the TUF refresh, the catalog written
    /// and noted in `repository.json` (a failure is noted too).
    pub fn refresh_plugin_repository(&self, repository: &PluginRepository) -> Result<(PluginRepositoryCatalog, Updater)> {
        let mut client = self.new_plugin_repository_updater(repository)?;
        if let Err(err) = client.refresh() {
            let _ = self.note_plugin_repository_refresh(repository, &PluginRepositoryCatalog::default(), Some(&err));
            return Err(anyhow!("refresh TUF repository {}: {err:#}", repository.id));
        }
        let catalog = match build_plugin_repository_catalog(repository, &client) {
            Ok(catalog) => catalog,
            Err(err) => {
                let _ = self.note_plugin_repository_refresh(repository, &PluginRepositoryCatalog::default(), Some(&err));
                return Err(err);
            }
        };
        write_plugin_package_json_atomic(&filepath_join(&self.plugin_repository_dir(&repository.id), "catalog.json"), &catalog, true)?;
        self.note_plugin_repository_refresh(repository, &catalog, None)?;
        record_plugin_audit(
            self.db(),
            "",
            "repository.refresh",
            "system",
            "success",
            audit_details([
                ("repository_id", GoValue::String(repository.id.clone())),
                ("targets_version", GoValue::Int(catalog.targets_version)),
                ("target_count", GoValue::Int(catalog.targets.len() as i64)),
            ]),
        );
        Ok((catalog, client))
    }

    /// Go `newPluginRepositoryUpdater`: go-tuf's updater over the pinned
    /// root (checked against its digest), the repository's cache and URLs,
    /// with Veer's limits and no delegations.
    pub fn new_plugin_repository_updater(&self, repository: &PluginRepository) -> Result<Updater> {
        let dir = self.plugin_repository_dir(&repository.id);
        let root = read_plugin_repository_file(&filepath_join(&dir, "root.json"), PLUGIN_REPOSITORY_MAX_ROOT_BYTES)?;
        if hex_encode(&Sha256::digest(&root)) != repository.root_sha256 {
            return Err(anyhow!("repository {} root digest does not match configuration", repository.id));
        }
        let client = self.repository_http_client.clone().unwrap_or_default();
        let mut cfg = UpdaterConfig::new(&repository.metadata_url, root, Box::new(client))?;
        cfg.known_root_version = repository.root_version;
        cfg.local_metadata_dir = filepath_join(&dir, "metadata");
        cfg.local_targets_dir = filepath_join(&dir, "targets");
        cfg.remote_targets_url = repository.targets_url.clone();
        cfg.root_max_length = PLUGIN_REPOSITORY_MAX_ROOT_BYTES;
        cfg.timestamp_max_length = 64 << 10;
        cfg.snapshot_max_length = 2 << 20;
        cfg.targets_max_length = PLUGIN_REPOSITORY_MAX_CATALOG_BYTES;
        cfg.max_root_rotations = 1024;
        cfg.max_delegations = 0;
        Updater::new(cfg)
    }

    /// Go `checkPluginRepositoryAntiDowngrade`: the ledger, and a target
    /// newer than the installed version (rollback goes through history).
    pub fn check_plugin_repository_anti_downgrade(&self, repository: &PluginRepository, target: &PluginRepositoryTarget) -> Result<()> {
        self.check_plugin_repository_ledger(repository, target)?;
        let Some(current) = self.load_current_plugin(&target.plugin_id)? else {
            return Ok(());
        };
        let current_version = Version::strict_new(current.version()).map_err(|err| anyhow!("installed plugin version is invalid: {err}"))?;
        let candidate_version = strict_version(&target.version).unwrap_or_else(|| Version::strict_new("0.0.0").expect("valid version"));
        if candidate_version.compare(&current_version) != std::cmp::Ordering::Greater {
            return Err(anyhow!(
                "repository target version {} is not newer than installed version {}; use verified local history for rollback",
                target.version,
                current.version()
            ));
        }
        Ok(())
    }

    /// Go `checkPluginRepositoryLedger`: never below the highest trusted
    /// version, and a trusted version keeps its digest.
    pub fn check_plugin_repository_ledger(&self, repository: &PluginRepository, target: &PluginRepositoryTarget) -> Result<()> {
        let ledger = self.load_plugin_repository_ledger(&repository.id)?;
        let Some(previous) = ledger.entries.get(&target.plugin_id) else {
            return Ok(());
        };
        if strict_version(&previous.version).is_none() {
            return Err(anyhow!("repository version ledger is invalid"));
        }
        match compare_versions(&target.version, &previous.version) {
            std::cmp::Ordering::Less => Err(anyhow!("repository target version {} is below highest trusted version {}", target.version, previous.version)),
            std::cmp::Ordering::Equal if previous.sha256 != target.sha256 => {
                Err(anyhow!("repository target version {} changed digest after it was trusted", target.version))
            }
            _ => Ok(()),
        }
    }

    /// Go `recordPluginRepositoryVersion`.
    pub fn record_plugin_repository_version(&self, repository: &PluginRepository, target: &PluginRepositoryTarget) -> Result<()> {
        let mut ledger = self.load_plugin_repository_ledger(&repository.id)?;
        if ledger.entries.is_nil() {
            ledger.entries = GoMap::new();
        }
        if let Some(previous) = ledger.entries.get(&target.plugin_id) {
            let order = compare_versions(&target.version, &previous.version);
            if order == std::cmp::Ordering::Less || (order == std::cmp::Ordering::Equal && previous.sha256 != target.sha256) {
                return Err(anyhow!("repository version ledger refused a downgrade"));
            }
            if order == std::cmp::Ordering::Equal {
                return Ok(());
            }
        }
        ledger.entries.insert(
            target.plugin_id.clone(),
            PluginRepositoryVersionRecord { version: target.version.clone(), sha256: target.sha256.clone(), target: target.target.clone(), seen_at: now_rfc3339_nano() },
        );
        write_plugin_package_json_atomic(&filepath_join(&self.plugin_repository_dir(&repository.id), "versions.json"), &ledger, true)
    }

    /// Go `loadPluginRepositoryLedger`.
    pub fn load_plugin_repository_ledger(&self, id: &str) -> Result<PluginRepositoryVersionLedger> {
        let path = filepath_join(&self.plugin_repository_dir(id), "versions.json");
        let ledger: PluginRepositoryVersionLedger = match read_plugin_package_json(&path) {
            Ok(ledger) => ledger,
            Err(err) if plugin_package_error_is_not_exist(&err) => {
                return Ok(PluginRepositoryVersionLedger { format_version: PLUGIN_REPOSITORY_FORMAT_VERSION, entries: GoMap::new() });
            }
            Err(err) => return Err(err),
        };
        if ledger.format_version != PLUGIN_REPOSITORY_FORMAT_VERSION || ledger.entries.is_nil() || ledger.entries.len() > PLUGIN_REPOSITORY_MAX_TARGETS {
            return Err(anyhow!("repository version ledger is invalid"));
        }
        for (plugin_id, record) in ledger.entries.iter() {
            let invalid = || anyhow!("repository version ledger entry {plugin_id} is invalid");
            if !plugin_id_matches(plugin_id) || record.version.is_empty() || record.sha256.len() != 64 || !valid_plugin_repository_target_path(&record.target) {
                return Err(invalid());
            }
            if strict_version(&record.version).is_none() || hex_decode(&record.sha256).is_none() || GoTime::parse(RFC3339_NANO, &record.seen_at).is_err() {
                return Err(invalid());
            }
        }
        Ok(ledger)
    }

    /// Go `loadPluginRepository`: `repository.json`, its identity, URLs,
    /// channel, root digest and times checked.
    pub fn load_plugin_repository(&self, id: &str) -> Result<PluginRepository> {
        let id = trim_lower(id);
        if !valid_repository_id(&id) {
            return Err(anyhow!("repository id is invalid"));
        }
        let repository: PluginRepository = match read_plugin_package_json(&filepath_join(&self.plugin_repository_dir(&id), "repository.json")) {
            Ok(repository) => repository,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Err(anyhow!("repository {id} not found")),
            Err(err) => return Err(err),
        };
        if repository.id != id || repository.format_version != PLUGIN_REPOSITORY_FORMAT_VERSION {
            return Err(anyhow!("repository {id} metadata failed identity validation"));
        }
        if normalize_plugin_repository_url(&repository.metadata_url).is_err() {
            return Err(anyhow!("repository {id} metadata URL is invalid"));
        }
        if normalize_plugin_repository_url(&repository.targets_url).is_err() {
            return Err(anyhow!("repository {id} targets URL is invalid"));
        }
        if normalize_plugin_repository_channel(&repository.channel).is_err() {
            return Err(anyhow!("repository {id} channel is invalid"));
        }
        if repository.root_sha256.len() != 64 {
            return Err(anyhow!("repository {id} root digest is invalid"));
        }
        if GoTime::parse(RFC3339_NANO, &repository.created_at).is_err() {
            return Err(anyhow!("repository {id} creation time is invalid"));
        }
        if GoTime::parse(RFC3339_NANO, &repository.updated_at).is_err() {
            return Err(anyhow!("repository {id} update time is invalid"));
        }
        Ok(repository)
    }

    /// Go `notePluginRepositoryRefresh`: the refresh time and outcome (and
    /// the versions after a success) in `repository.json`.
    pub fn note_plugin_repository_refresh(&self, repository: &PluginRepository, catalog: &PluginRepositoryCatalog, refresh_err: Option<&anyhow::Error>) -> Result<()> {
        let now = now_rfc3339_nano();
        let mut repository = repository.clone();
        repository.updated_at = now.clone();
        repository.last_refresh_at = now;
        match refresh_err {
            Some(err) => repository.last_refresh_error = crate::plugin_schema::compact_plugin_schema_error(&format!("{err:#}")),
            None => {
                repository.last_refresh_error = String::new();
                repository.root_version = catalog.root_version;
                repository.timestamp_version = catalog.timestamp_version;
                repository.snapshot_version = catalog.snapshot_version;
                repository.targets_version = catalog.targets_version;
                repository.target_count = catalog.targets.len() as i64;
            }
        }
        write_plugin_package_json_atomic(&filepath_join(&self.plugin_repository_dir(&repository.id), "repository.json"), &repository, true)
    }

    /// Go `pluginRepositoryDir`.
    pub fn plugin_repository_dir(&self, id: &str) -> String {
        self.state_path(&["repositories", id])
    }
}

/// Go `bytes.TrimSpace` (ASCII whitespace, as JSON whitespace is).
fn trim_json_space(data: &[u8]) -> &[u8] {
    let is_space = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = data.iter().position(|b| !is_space(b)).unwrap_or(data.len());
    let end = data.iter().rposition(|b| !is_space(b)).map(|i| i + 1).unwrap_or(start);
    &data[start..end.max(start)]
}

/// Go `buildPluginRepositoryCatalog`: the Veer targets of the trusted
/// top-level targets metadata, validated, sorted by plugin, version, path.
/// Go walks the targets map in random order, so with several invalid or
/// duplicate targets the one reported may differ from run to run; here the
/// first by path is reported.
pub fn build_plugin_repository_catalog(repository: &PluginRepository, client: &Updater) -> Result<PluginRepositoryCatalog> {
    let trusted = &client.trusted;
    let (Some(timestamp), Some(snapshot), Some(targets_meta)) = (&trusted.timestamp, &trusted.snapshot, trusted.targets.get(tuf::TARGETS)) else {
        return Err(anyhow!("repository trusted metadata set is incomplete"));
    };
    let targets = &targets_meta.signed.targets;
    if targets.len() > PLUGIN_REPOSITORY_MAX_TARGETS {
        return Err(anyhow!("repository target count {} exceeds {PLUGIN_REPOSITORY_MAX_TARGETS}", targets.len()));
    }
    let mut catalog = PluginRepositoryCatalog {
        repository_id: repository.id.clone(),
        refreshed_at: now_rfc3339_nano(),
        root_version: trusted.root.signed.version,
        timestamp_version: timestamp.signed.version,
        snapshot_version: snapshot.signed.version,
        targets_version: targets_meta.signed.version,
        targets: GoSlice::from(Vec::with_capacity(targets.len())),
    };
    let mut seen: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (target_path, info) in targets.iter() {
        let Some(target) = parse_plugin_repository_target(target_path, info.as_ref())? else {
            continue;
        };
        let key = format!("{}\0{}\0{}", target.plugin_id, target.version, target.channel);
        if let Some(previous) = seen.get(&key) {
            return Err(anyhow!("repository contains duplicate plugin target {previous} and {}", target.target));
        }
        seen.insert(key, target.target.clone());
        catalog.targets.push(target);
    }
    catalog.targets.as_vec_mut().sort_by(|left, right| {
        left.plugin_id.cmp(&right.plugin_id).then_with(|| compare_versions(&left.version, &right.version)).then_with(|| left.target.cmp(&right.target))
    });
    match json::marshal(&catalog) {
        Ok(encoded) if encoded.len() as i64 <= PLUGIN_REPOSITORY_MAX_CATALOG_BYTES => Ok(catalog),
        _ => Err(anyhow!("repository catalog exceeds {PLUGIN_REPOSITORY_MAX_CATALOG_BYTES} bytes")),
    }
}

veer_gocompat::go_json_struct! {
    /// The `struct { Kind string }` header Go peeks at.
    #[derive(Debug, Clone, Default)]
    struct TargetKindHeader ["struct { Kind string \"json:\\\"kind\\\"\" }"] {
        kind: String => "kind",
    }
}

/// Go `parsePluginRepositoryTarget`: the Veer target of one TUF target
/// (`None` for targets without Veer custom metadata).
pub fn parse_plugin_repository_target(target_path: &str, info: Option<&TargetFiles>) -> Result<Option<PluginRepositoryTarget>> {
    let Some(info) = info else { return Ok(None) };
    let Some(custom) = info.custom.as_ref() else { return Ok(None) };
    let custom_data = custom.as_bytes();
    let mut header = TargetKindHeader::default();
    json::unmarshal(custom_data, &mut header).map_err(|err| anyhow!("target {target_path} custom metadata is invalid: {err}"))?;
    if header.kind != PLUGIN_REPOSITORY_TARGET_KIND {
        return Ok(None);
    }
    let mut meta = PluginRepositoryTargetMetadata::default();
    decode_plugin_repository_json(custom_data, &mut meta).map_err(|err| anyhow!("target {target_path} custom metadata: {err:#}"))?;
    if meta.format_version != PLUGIN_REPOSITORY_TARGET_FORMAT_VERSION || meta.kind != PLUGIN_REPOSITORY_TARGET_KIND {
        return Err(anyhow!("target {target_path} has unsupported Veer metadata version"));
    }
    if !valid_plugin_repository_target_path(target_path) {
        return Err(anyhow!("repository target path {} is invalid", veer_gocompat::fmt::quote(target_path)));
    }
    meta.plugin_id = trim_lower(&meta.plugin_id);
    if !valid_repository_id(&meta.plugin_id) {
        return Err(anyhow!("target {target_path} plugin id is invalid"));
    }
    meta.name = go_trim_space(&meta.name).to_string();
    meta.description = go_trim_space(&meta.description).to_string();
    if meta.name.is_empty() || meta.name.len() > 128 || contains_any(&meta.name, &['\0', '\r', '\n']) {
        return Err(anyhow!("target {target_path} plugin name is invalid"));
    }
    if meta.description.len() > 2048 || contains_any(&meta.description, &['\0', '\r']) {
        return Err(anyhow!("target {target_path} plugin description is invalid"));
    }
    normalize_plugin_compatibility(meta.compatibility.as_deref_mut()).map_err(|err| anyhow!("target {target_path} compatibility: {err:#}"))?;
    normalize_plugin_dependencies(&meta.plugin_id, &mut meta.dependencies).map_err(|err| anyhow!("target {target_path} dependencies: {err:#}"))?;
    normalize_plugin_conflicts(&meta.plugin_id, &mut meta.conflicts).map_err(|err| anyhow!("target {target_path} conflicts: {err:#}"))?;
    validate_plugin_relationship_overlap(&meta.dependencies, &meta.conflicts).map_err(|err| anyhow!("target {target_path} relationships: {err:#}"))?;
    let version = match Version::strict_new(go_trim_space(&meta.version)) {
        Ok(version) if version.to_string() == meta.version => version,
        _ => return Err(anyhow!("target {target_path} version must be strict SemVer")),
    };
    let channel = normalize_plugin_repository_channel(&meta.channel).map_err(|err| anyhow!("target {target_path}: {err:#}"))?;
    if channel == PLUGIN_REPOSITORY_CHANNEL_STABLE && !version.prerelease().is_empty() {
        return Err(anyhow!("stable target {target_path} cannot use a prerelease version"));
    }
    if info.length <= 0 || info.length > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES {
        return Err(anyhow!("target {target_path} length {} is outside package limits", info.length));
    }
    let digest = match info.hashes.get("sha256") {
        Some(digest) if digest.0.len() == 32 => digest.0.clone(),
        _ => return Err(anyhow!("target {target_path} is missing a SHA256 digest")),
    };
    meta.stability = trim_lower(&meta.stability);
    if !meta.stability.is_empty() && !valid_plugin_stability(&meta.stability) {
        return Err(anyhow!("target {target_path} stability is invalid"));
    }
    meta.revocation_reason = go_trim_space(&meta.revocation_reason).to_string();
    if meta.revocation_reason.len() > 1024 || contains_any(&meta.revocation_reason, &['\0', '\r', '\n']) {
        return Err(anyhow!("target {target_path} revocation reason is invalid"));
    }
    if meta.revoked && meta.revocation_reason.is_empty() {
        return Err(anyhow!("target {target_path} revocation requires a reason"));
    }
    if !meta.revoked && !meta.revocation_reason.is_empty() {
        return Err(anyhow!("target {target_path} has a revocation reason but is not revoked"));
    }
    Ok(Some(PluginRepositoryTarget {
        target: target_path.to_string(),
        plugin_id: meta.plugin_id,
        name: meta.name,
        description: meta.description,
        version: meta.version,
        channel,
        stability: meta.stability,
        compatibility: clone_plugin_compatibility(meta.compatibility.as_deref()),
        dependencies: GoSlice::appended(meta.dependencies.to_vec()),
        conflicts: GoSlice::appended(meta.conflicts.to_vec()),
        length: info.length,
        sha256: hex_encode(&digest),
        revoked: meta.revoked,
        revocation_reason: meta.revocation_reason,
    }))
}

/// Go `selectPluginRepositoryTarget`: the newest non-revoked target of the
/// plugin on the channel (the requested version only, when given).
pub fn select_plugin_repository_target(catalog: &PluginRepositoryCatalog, channel: &str, plugin_id: &str, requested_version: &str) -> Result<PluginRepositoryTarget> {
    let mut selected: Option<&PluginRepositoryTarget> = None;
    for target in catalog.targets.iter() {
        if target.plugin_id != plugin_id || target.channel != channel || target.revoked {
            continue;
        }
        if !requested_version.is_empty() && target.version != requested_version {
            continue;
        }
        match selected {
            None => selected = Some(target),
            Some(current) => {
                if compare_versions(&target.version, &current.version) == std::cmp::Ordering::Greater {
                    selected = Some(target);
                }
            }
        }
    }
    match selected {
        Some(target) => Ok(target.clone()),
        None if requested_version.is_empty() => Err(anyhow!("repository has no non-revoked {channel} target for plugin {plugin_id}")),
        None => Err(anyhow!("repository has no non-revoked {channel} target for plugin {plugin_id} version {requested_version}")),
    }
}

/// Go `verifyPluginRepositoryTargetInfo`.
pub fn verify_plugin_repository_target_info(target: &PluginRepositoryTarget, info: Option<&TargetFiles>) -> Result<()> {
    let Some(info) = info.filter(|info| info.length == target.length) else {
        return Err(anyhow!("repository target length does not match trusted catalog"));
    };
    match info.hashes.get("sha256") {
        Some(digest) if hex_encode(&digest.0) == target.sha256 => Ok(()),
        _ => Err(anyhow!("repository target digest does not match trusted catalog")),
    }
}

/// Go `validatePluginRepositoryCatalog`: a catalog read back from disk.
pub fn validate_plugin_repository_catalog(repository: &PluginRepository, catalog: &PluginRepositoryCatalog) -> Result<()> {
    if catalog.repository_id != repository.id || catalog.root_version < 1 || catalog.timestamp_version < 1 || catalog.snapshot_version < 1 || catalog.targets_version < 1 {
        return Err(anyhow!("repository catalog metadata is invalid"));
    }
    if GoTime::parse(RFC3339_NANO, &catalog.refreshed_at).is_err() || catalog.targets.len() > PLUGIN_REPOSITORY_MAX_TARGETS {
        return Err(anyhow!("repository catalog metadata is invalid"));
    }
    let mut seen_targets = std::collections::BTreeSet::new();
    let mut seen_versions = std::collections::BTreeSet::new();
    for target in catalog.targets.iter() {
        validate_plugin_repository_catalog_target(target).map_err(|err| anyhow!("repository catalog target {} is invalid: {err:#}", target.target))?;
        if !seen_targets.insert(target.target.clone()) {
            return Err(anyhow!("repository catalog contains duplicate target {}", target.target));
        }
        if !seen_versions.insert(format!("{}\0{}\0{}", target.plugin_id, target.version, target.channel)) {
            return Err(anyhow!("repository catalog contains duplicate plugin version"));
        }
    }
    Ok(())
}

/// Go `validatePluginRepositoryCatalogTarget`: every field already in its
/// normalized form.
pub fn validate_plugin_repository_catalog_target(target: &PluginRepositoryTarget) -> Result<()> {
    if !valid_plugin_repository_target_path(&target.target) || !valid_repository_id(&target.plugin_id) {
        return Err(anyhow!("target identity is invalid"));
    }
    if go_trim_space(&target.name) != target.name || target.name.is_empty() || target.name.len() > 128 || contains_any(&target.name, &['\0', '\r', '\n']) {
        return Err(anyhow!("target name is invalid"));
    }
    if go_trim_space(&target.description) != target.description || target.description.len() > 2048 || contains_any(&target.description, &['\0', '\r']) {
        return Err(anyhow!("target description is invalid"));
    }
    match normalize_plugin_semantic_version(&target.version) {
        Ok(version) if version == target.version => {}
        _ => return Err(anyhow!("target version is invalid")),
    }
    match normalize_plugin_repository_channel(&target.channel) {
        Ok(channel) if channel == target.channel && validate_plugin_repository_candidate_stability(&channel, &target.stability).is_ok() => {}
        _ => return Err(anyhow!("target channel or stability is invalid")),
    }
    if target.length <= 0 || target.length > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES || target.sha256.len() != 64 {
        return Err(anyhow!("target archive metadata is invalid"));
    }
    if hex_decode(&target.sha256).is_none() {
        return Err(anyhow!("target archive digest is invalid"));
    }
    let mut compatibility = clone_plugin_compatibility(target.compatibility.as_deref());
    if normalize_plugin_compatibility(compatibility.as_deref_mut()).is_err() || !deep_equal_compatibility(compatibility.as_deref(), target.compatibility.as_deref()) {
        return Err(anyhow!("target compatibility is invalid"));
    }
    let mut dependencies = GoSlice::appended(target.dependencies.to_vec());
    if normalize_plugin_dependencies(&target.plugin_id, &mut dependencies).is_err() || !deep_equal_dependencies(&dependencies, &target.dependencies) {
        return Err(anyhow!("target dependencies are invalid"));
    }
    let mut conflicts = GoSlice::appended(target.conflicts.to_vec());
    if normalize_plugin_conflicts(&target.plugin_id, &mut conflicts).is_err() || !deep_equal_conflicts(&conflicts, &target.conflicts) {
        return Err(anyhow!("target conflicts are invalid"));
    }
    if validate_plugin_relationship_overlap(&dependencies, &conflicts).is_err() {
        return Err(anyhow!("target relationships are invalid"));
    }
    if go_trim_space(&target.revocation_reason) != target.revocation_reason
        || target.revocation_reason.len() > 1024
        || contains_any(&target.revocation_reason, &['\0', '\r', '\n'])
        || (target.revoked && target.revocation_reason.is_empty())
        || (!target.revoked && !target.revocation_reason.is_empty())
    {
        return Err(anyhow!("target revocation metadata is invalid"));
    }
    Ok(())
}

/// Go `validatePluginRepositoryCandidateStability`.
pub fn validate_plugin_repository_candidate_stability(channel: &str, stability: &str) -> Result<()> {
    let stability = trim_lower(stability);
    match channel {
        PLUGIN_REPOSITORY_CHANNEL_STABLE => {
            if stability != PLUGIN_STABILITY_STABLE {
                return Err(anyhow!("stable repository target requires plugin stability stable, found {stability}"));
            }
        }
        PLUGIN_REPOSITORY_CHANNEL_PREVIEW => {
            if stability != PLUGIN_STABILITY_STABLE && stability != PLUGIN_STABILITY_PREVIEW {
                return Err(anyhow!("preview repository target requires plugin stability preview or stable, found {stability}"));
            }
        }
        _ => return Err(anyhow!("repository channel is invalid")),
    }
    Ok(())
}

/// Go `normalizePluginRepositoryChannel`: stable (the default) or preview.
pub fn normalize_plugin_repository_channel(value: &str) -> Result<String> {
    let mut value = trim_lower(value);
    if value.is_empty() {
        value = PLUGIN_REPOSITORY_CHANNEL_STABLE.to_string();
    }
    if value != PLUGIN_REPOSITORY_CHANNEL_STABLE && value != PLUGIN_REPOSITORY_CHANNEL_PREVIEW {
        return Err(anyhow!("channel must be stable or preview"));
    }
    Ok(value)
}

/// Go `normalizePluginRepositoryURL`: an absolute HTTPS URL without
/// credentials, query, fragment or `..` segments, with a trailing slash.
pub fn normalize_plugin_repository_url(value: &str) -> Result<String> {
    let value = go_trim_space(value);
    let parsed = crate::plugin_control_client::url::parse_go_url(value);
    let mut parsed = match parsed {
        Ok(parsed) if !parsed.scheme.is_empty() && veer_gocompat::strings::to_lower(&parsed.scheme) == "https" && !parsed.host.is_empty() => parsed,
        _ => return Err(anyhow!("URL must be an absolute HTTPS URL")),
    };
    if parsed.user.is_some() || !parsed.raw_query.is_empty() || !parsed.fragment.is_empty() || !parsed.opaque.is_empty() {
        return Err(anyhow!("URL must not contain credentials, query, fragment, or opaque data"));
    }
    for part in parsed.escaped_path().replace('\\', "/").split('/') {
        match path_unescape(part) {
            Some(decoded) if decoded != ".." && !decoded.contains('\\') => {}
            _ => return Err(anyhow!("URL path is invalid")),
        }
    }
    parsed.path = format!("{}/", parsed.path.trim_end_matches('/'));
    parsed.raw_path = String::new();
    Ok(parsed.to_go_string())
}

/// Go `url.PathUnescape` (`None` for a malformed escape).
fn path_unescape(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go `validPluginRepositoryTargetPath`: a relative slash path of plain
/// segments, at most 512 bytes.
pub fn valid_plugin_repository_target_path(value: &str) -> bool {
    if value.is_empty() || value.len() > 512 || value.contains('\\') || value.starts_with('/') || value.contains('\0') {
        return false;
    }
    value.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Go `decodePluginRepositoryJSON`: duplicate keys and unknown fields
/// refused, exactly one value.
pub fn decode_plugin_repository_json<T: Unmarshal + ?Sized>(data: &[u8], target: &mut T) -> Result<()> {
    crate::plugin_json::reject_plugin_duplicate_json_keys(data)?;
    let mut decoder = json::Decoder::new(data);
    decoder.disallow_unknown_fields();
    decoder.decode(target).map_err(|err| anyhow!("{err}"))?;
    let mut trailing = json::EmptyStruct::default();
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => Ok(()),
        Ok(()) => Err(anyhow!("JSON contains trailing values")),
        Err(err) => Err(anyhow!("{err}")),
    }
}

/// Go `readPluginRepositoryFile`: a bounded, non-empty regular file (not a
/// symlink).
pub fn read_plugin_repository_file(path: &str, max_bytes: i64) -> Result<Vec<u8>> {
    let info = std::fs::symlink_metadata(path).map_err(|err| path_error("lstat", path, err))?;
    if info.file_type().is_symlink() || !info.is_file() || info.len() == 0 || info.len() as i64 > max_bytes {
        return Err(anyhow!("repository file is not a bounded regular file"));
    }
    std::fs::read(path).map_err(|err| path_error("open", path, err))
}

/// Go `readPluginRepositoryJSON`.
pub fn read_plugin_repository_json<T: Unmarshal + ?Sized>(path: &str, max_bytes: i64, target: &mut T) -> Result<()> {
    let data = read_plugin_repository_file(path, max_bytes)?;
    decode_plugin_repository_json(&data, target)
}

/// Go `writePluginPackageFileAtomic`: `data` in a random temporary file
/// (created with `mode`), synced, renamed over `path` (only when it does
/// not exist, unless `replace`), then chmod'ed to `mode`.
pub fn write_plugin_package_file_atomic(path: &str, data: &[u8], replace: bool, mode: u32) -> Result<()> {
    let dir = std::path::Path::new(path).parent().map(|dir| dir.to_string_lossy().into_owned()).filter(|dir| !dir.is_empty()).unwrap_or_else(|| ".".to_string());
    veer_gocompat::os::mkdir_all(&dir, 0o700).map_err(|err| anyhow::Error::new(err))?;
    let temporary = format!("{path}.tmp-{}", new_plugin_package_id()?);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&temporary).map_err(|err| path_error("open", &temporary, err))?;
    let written = std::io::Write::write_all(&mut file, data).map_err(|err| path_error("write", &temporary, err));
    let synced = file.sync_all().map_err(|err| path_error("sync", &temporary, err));
    drop(file);
    if let Err(err) = written.and(synced) {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    if !replace {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(anyhow!("path already exists"));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(path_error("lstat", path, err));
            }
        }
    }
    if let Err(mut err) = crate::plugin_package_trust::rename(&temporary, path) {
        let mut renamed = false;
        if replace {
            match std::fs::remove_file(path) {
                Err(remove_err) if remove_err.kind() != std::io::ErrorKind::NotFound => {}
                _ => match crate::plugin_package_trust::rename(&temporary, path) {
                    Ok(()) => renamed = true,
                    Err(retry_err) => err = retry_err,
                },
            }
        }
        if !renamed {
            let _ = std::fs::remove_file(&temporary);
            return Err(err);
        }
    }
    chmod(path, mode)
}

// ---- reflect.DeepEqual of the manifest relationship fields ----------------

fn deep_equal_slices<T>(a: &GoSlice<T>, b: &GoSlice<T>, eq: impl Fn(&T, &T) -> bool) -> bool {
    a.is_nil() == b.is_nil() && a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| eq(x, y))
}

/// Go `reflect.DeepEqual` of two `*PluginCompatibility` (nil and empty
/// slices differ, as in Go).
pub fn deep_equal_compatibility(a: Option<&PluginCompatibility>, b: Option<&PluginCompatibility>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.runtime == b.runtime
                && a.control_apiabi == b.control_apiabi
                && a.tc_pipeline_abi == b.tc_pipeline_abi
                && deep_equal_slices(&a.os, &b.os, |x, y| x == y)
                && deep_equal_slices(&a.architectures, &b.architectures, |x, y| x == y)
                && a.kernel == b.kernel
                && deep_equal_slices(&a.features, &b.features, |x, y| x == y)
        }
        _ => false,
    }
}

/// Go `reflect.DeepEqual` of two `[]PluginDependency`.
pub fn deep_equal_dependencies(a: &GoSlice<PluginDependency>, b: &GoSlice<PluginDependency>) -> bool {
    deep_equal_slices(a, b, |x, y| x.id == y.id && x.version == y.version && x.optional == y.optional)
}

/// Go `reflect.DeepEqual` of two `[]PluginConflict`.
pub fn deep_equal_conflicts(a: &GoSlice<PluginConflict>, b: &GoSlice<PluginConflict>) -> bool {
    deep_equal_slices(a, b, |x, y| x.id == y.id && x.version == y.version)
}

#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod fixture_tests;
