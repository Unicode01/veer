//! Port of internal/app/plugin_package_stage.go: staging an uploaded
//! package (archive or signed container) into `staging/<id>/`, the
//! validation of a candidate against the installed catalog, and the
//! digests a stage is approved by (privilege summary, runtime surface)
//! with the execution tier and publisher state the WebUI shows.

use std::io::Read;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, GoSlice, GoValue};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

use crate::model::{
    Config, LoadedPlugin, PluginCatalog, PluginCompatibility, PluginObjectProgram, PluginObjectStateMap, PluginObjectVariant, PluginRuntimeSurface,
};
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_archive::{extract_plugin_package_archive, remove_plugin_package_managed_path, write_bounded_plugin_package_file};
use crate::plugin_package_container::{
    extract_plugin_package_container, is_plugin_package_container, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, PLUGIN_PACKAGE_MAX_CONTAINER_BYTES,
};
use crate::plugin_package_trust::{
    audit_details, audit_strings, clone_plugin_trust_scope, hex_encode, mkdir_private, new_plugin_package_id, plugin_package_error_is_not_exist,
    read_dir_sorted, read_plugin_package_json, rename, remove_file, validate_plugin_trust_key_scope, write_plugin_package_json_atomic,
    PluginPackageManager, PluginPackageVerifiedSignature, PLUGIN_TRUST_STATUS_REVOKED,
};
use crate::plugin_package_types::{
    PluginPackageSignature, PluginPackageStage, PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL, PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE,
    PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES, PLUGIN_PACKAGE_PUBLISHER_NONE, PLUGIN_PACKAGE_PUBLISHER_REVOKED, PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH,
    PLUGIN_PACKAGE_PUBLISHER_TRUSTED, PLUGIN_PACKAGE_PUBLISHER_UNKNOWN, PLUGIN_PACKAGE_STAGE_LIFETIME, PLUGIN_PACKAGE_STAGE_METADATA_FILE,
};
use crate::plugin_runtime::{plugin_id_matches, PLUGIN_STATUS_ACTIVE, PLUGIN_STATUS_ERROR};

pub use crate::model::PluginPackageStageRecord;

veer_gocompat::go_json_struct! {
    /// The object surface `pluginPrivilegeSummary` hashes (an anonymous
    /// struct in Go).
    #[derive(Debug, Clone, Default)]
    struct PluginPrivilegeObjectSurface ["app.pluginPrivilegeObjectSurface"] {
        path: String => "path",
        sha256: String => "sha256",
        variants: GoSlice<PluginObjectVariant> => "variants" [omitempty],
        programs: GoSlice<PluginObjectProgram> => "programs" [omitempty],
        state_maps: GoSlice<PluginObjectStateMap> => "state_maps" [omitempty],
    }
}

/// What `validateCandidateDirectoryWithOptions` returns: the candidate as
/// it would run, the installed plugin it replaces, and the plugins it
/// makes available again.
pub type PluginPackageCandidate = (LoadedPlugin, Option<LoadedPlugin>, GoSlice<String>);

impl PluginPackageManager<'_> {
    /// Go `Stage`.
    pub fn stage(&self, reader: &mut dyn Read) -> Result<PluginPackageStage> {
        self.stage_with_deferred_relationships(reader, false)
    }

    /// Go `StageWithDeferredRelationships`: the upload written (bounded),
    /// a container's signature checked, the archive extracted and its
    /// plugin validated, then `stage.json` written; anything that fails
    /// removes the stage directory.
    pub fn stage_with_deferred_relationships(&self, reader: &mut dyn Read, deferred_relationships: bool) -> Result<PluginPackageStage> {
        self.enforce_plugin_package_stage_quota()?;
        let stage_id = new_plugin_package_id()?;
        let stage_dir = self.state_path(&["staging", &stage_id]);
        mkdir_private(&stage_dir)?;
        let result = self.stage_into(reader, deferred_relationships, &stage_id, &stage_dir);
        if result.is_err() {
            let _ = remove_plugin_package_managed_path(&self.state_root, &stage_dir);
        }
        let stage = result?;
        record_plugin_audit(
            self.db(),
            &stage.plugin_id,
            "package.stage",
            "system",
            "success",
            audit_details([
                ("stage_id", GoValue::String(stage.id.clone())),
                ("version", GoValue::String(stage.version.clone())),
                ("signed", GoValue::Bool(stage.signed)),
                ("trusted", GoValue::Bool(stage.trusted)),
                ("signer_id", GoValue::String(stage.signer_id.clone())),
                ("publisher_status", GoValue::String(stage.publisher_status.clone())),
                ("privilege_additions", audit_strings(&stage.privilege_additions)),
            ]),
        );
        Ok(stage)
    }

    fn stage_into(&self, reader: &mut dyn Read, deferred_relationships: bool, stage_id: &str, stage_dir: &str) -> Result<PluginPackageStage> {
        let upload_path = filepath_join(stage_dir, "upload");
        let (upload_digest, upload_bytes) = write_bounded_plugin_package_file(reader, &upload_path, PLUGIN_PACKAGE_MAX_CONTAINER_BYTES, "plugin package upload")?;
        let archive_path = filepath_join(stage_dir, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME);
        let container = is_plugin_package_container(&upload_path)?;
        let mut archive_digest = upload_digest;
        let mut signature = PluginPackageSignature::default();
        if container {
            (archive_digest, signature) = extract_plugin_package_container(&upload_path, &archive_path)?;
            remove_file(&upload_path)?;
        } else {
            if upload_bytes > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES {
                return Err(anyhow!("plugin package archive exceeds {PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES} bytes"));
            }
            rename(&upload_path, &archive_path)?;
        }
        let verified_signature = self.verify_archive_signature(&archive_digest, &signature)?;
        let extract_dir = filepath_join(stage_dir, "extracted");
        let candidate_dir = extract_plugin_package_archive(&archive_path, &extract_dir)?;
        let (candidate, previous, affected) = self.validate_candidate_directory_with_options(&candidate_dir, deferred_relationships)?;
        let base = path_base(&candidate_dir);
        if base != candidate.id() {
            return Err(anyhow!(
                "plugin package directory {} does not match manifest id {}",
                veer_gocompat::fmt::quote(&base),
                veer_gocompat::fmt::quote(candidate.id())
            ));
        }
        let (trusted, publisher_status) = plugin_package_publisher_state(&verified_signature, &candidate);
        if previous.is_none() {
            self.enforce_plugin_package_installed_quota(1)?;
        }
        let fingerprint = plugin_directory_fingerprint(&candidate_dir).map_err(|err| anyhow!("fingerprint plugin candidate: {err:#}"))?;
        let (privileges, privilege_digest) = plugin_privilege_summary(&candidate);
        let runtime_surface = plugin_runtime_surface_from_loaded(&candidate);
        let runtime_surface_digest = plugin_runtime_surface_digest(&runtime_surface);
        let mut previous_privileges = GoSlice::nil();
        let mut existing_version = String::new();
        let mut existing_fingerprint = String::new();
        if let Some(previous) = previous.as_ref() {
            existing_version = previous.version().to_string();
            previous_privileges = plugin_privilege_summary(previous).0;
            existing_fingerprint = plugin_directory_fingerprint_lossy(&filepath_join(&self.plugins_root, previous.id()));
        }
        let additions = plugin_privilege_additions(&previous_privileges, &privileges);
        let now = GoTime::now().utc();
        let trust_source = if verified_signature.signed { "signature" } else { "unsigned" };
        let mut stage = PluginPackageStage {
            id: stage_id.to_string(),
            plugin_id: candidate.id().to_string(),
            name: candidate.plugin_manifest__name.clone(),
            version: candidate.version().to_string(),
            existing_version,
            existing_fingerprint,
            archive_sha256: archive_digest,
            candidate_fingerprint: fingerprint,
            signed: verified_signature.signed,
            trusted,
            signer_id: verified_signature.signer_id.clone(),
            signer_public_key: verified_signature.public_key.clone(),
            publisher_status: publisher_status.to_string(),
            execution_tier: plugin_package_execution_tier(&candidate).to_string(),
            stability: candidate.plugin_manifest__stability.clone(),
            privilege_digest,
            privilege_additions: additions,
            affected_plugins: affected,
            created_at: now.format(RFC3339_NANO),
            expires_at: now.add(PLUGIN_PACKAGE_STAGE_LIFETIME).format(RFC3339_NANO),
            compatibility: clone_plugin_compatibility(candidate.plugin_manifest__compatibility.as_deref()),
            dependencies: GoSlice::appended(candidate.plugin_manifest__dependencies.to_vec()),
            conflicts: GoSlice::appended(candidate.plugin_manifest__conflicts.to_vec()),
            runtime_surface,
            runtime_surface_digest,
            deferred_relationships,
            trust_source: trust_source.to_string(),
            archive_path,
            candidate_dir,
            stage_dir: stage_dir.to_string(),
            signature: crate::config::go_trim_space(&signature.signature).to_string(),
            ..Default::default()
        };
        if let Some(control) = candidate.control() {
            stage.permissions = GoSlice::appended(control.permissions.to_vec());
        }
        if let Some(key) = verified_signature.trust_key.as_ref() {
            stage.signer_name = key.name.clone();
            stage.signer_scope = clone_plugin_trust_scope(key.scope.as_deref());
        }
        let record = PluginPackageStageRecord { stage: stage.clone(), signature: stage.signature.clone() };
        write_plugin_package_json_atomic(&filepath_join(stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE), &record, false)?;
        Ok(stage)
    }

    /// Go `LoadStage`: a stage re-validated from its files: identity and
    /// expiry, archive (or history/repository trust source), signer (whose
    /// current trust state and scope are reported), candidate fingerprint
    /// and the approved digests.
    pub fn load_stage(&self, stage_id: &str) -> Result<PluginPackageStage> {
        validate_plugin_package_id(stage_id)?;
        let stage_dir = self.state_path(&["staging", stage_id]);
        let record: PluginPackageStageRecord = match read_plugin_package_json(&filepath_join(&stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE)) {
            Ok(record) => record,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Err(anyhow!("plugin package stage {stage_id} not found")),
            Err(err) => return Err(err),
        };
        let mut stage = record.stage;
        if stage.id != stage_id || !plugin_id_matches(&stage.plugin_id) {
            return Err(anyhow!("plugin package stage metadata failed identity validation"));
        }
        match GoTime::parse(RFC3339_NANO, &stage.expires_at) {
            Ok(expires_at) if !GoTime::now().after(&expires_at) => {}
            _ => {
                let _ = remove_plugin_package_managed_path(&self.state_root, &stage_dir);
                return Err(anyhow!("plugin package stage {stage_id} has expired"));
            }
        }
        stage.archive_path = filepath_join(&stage_dir, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME);
        stage.candidate_dir = filepath_join(&filepath_join(&stage_dir, "extracted"), &stage.plugin_id);
        stage.stage_dir = stage_dir;
        stage.signature = record.signature;
        if stage.history_id.is_empty() {
            let archive_digest = crate::plugin_object::sha256_file(&stage.archive_path);
            if !archive_digest.is_ok_and(|digest| digest == stage.archive_sha256) {
                return Err(anyhow!("plugin package stage archive failed integrity validation"));
            }
        } else {
            if !crate::plugin_package_apply::valid_plugin_package_history_id(&stage.history_id)
                || !stage.trusted
                || stage.trust_source != "history"
                || !stage.repository_id.is_empty()
            {
                return Err(anyhow!("plugin rollback stage metadata failed validation"));
            }
            crate::plugin_package_provenance::validate_plugin_package_provenance_for_package(stage.provenance.as_deref(), &stage.plugin_id, &stage.version)
                .map_err(|err| anyhow!("plugin rollback stage provenance failed validation: {err:#}"))?;
        }
        if !stage.repository_id.is_empty() {
            stage.trusted = false;
            if stage.trust_source != "tuf" || stage.signed || !stage.history_id.is_empty() {
                return Err(anyhow!("plugin repository stage trust metadata failed validation"));
            }
            self.validate_repository_stage(&stage)?;
            stage.trusted = true;
            stage.publisher_status = PLUGIN_PACKAGE_PUBLISHER_NONE.to_string();
        } else if stage.trusted && !stage.signed && stage.history_id.is_empty() {
            return Err(anyhow!("plugin package stage has an unverified trust source"));
        } else if stage.history_id.is_empty() && stage.provenance.is_some() {
            return Err(anyhow!("local plugin stage cannot carry repository provenance"));
        }
        if stage.repository_id.is_empty() && stage.history_id.is_empty() {
            if stage.signed && stage.trust_source != "signature" {
                return Err(anyhow!("signed plugin package stage has an invalid trust source"));
            }
            if !stage.signed && stage.trust_source != "unsigned" {
                return Err(anyhow!("unsigned plugin package stage has an invalid trust source"));
            }
        } else if !stage.history_id.is_empty() {
            stage.publisher_status = PLUGIN_PACKAGE_PUBLISHER_NONE.to_string();
        }
        let mut verified_signature = PluginPackageVerifiedSignature::default();
        if stage.signed {
            verified_signature = self.verify_archive_signature(
                &stage.archive_sha256,
                &PluginPackageSignature { signer_id: stage.signer_id.clone(), public_key: stage.signer_public_key.clone(), signature: stage.signature.clone() },
            )?;
            if !verified_signature.signed || verified_signature.signer_id != stage.signer_id || verified_signature.public_key != stage.signer_public_key {
                return Err(anyhow!("plugin package stage signer identity changed"));
            }
        } else if !stage.signer_id.is_empty() || !stage.signer_public_key.is_empty() || !stage.signature.is_empty() {
            return Err(anyhow!("unsigned plugin package stage contains signer metadata"));
        }
        let fingerprint = plugin_directory_fingerprint(&stage.candidate_dir);
        if !fingerprint.is_ok_and(|fingerprint| fingerprint == stage.candidate_fingerprint) {
            return Err(anyhow!("plugin package stage candidate failed integrity validation"));
        }
        let (candidate, _, _) = self.validate_candidate_directory_with_options(&stage.candidate_dir, stage.deferred_relationships)?;
        if stage.signed {
            let (trusted, status) = plugin_package_publisher_state(&verified_signature, &candidate);
            stage.trusted = trusted;
            stage.publisher_status = status.to_string();
            stage.signer_name.clear();
            stage.signer_scope = None;
            if let Some(key) = verified_signature.trust_key.as_ref() {
                stage.signer_name = key.name.clone();
                stage.signer_scope = clone_plugin_trust_scope(key.scope.as_deref());
            }
        } else if stage.repository_id.is_empty() && stage.history_id.is_empty() {
            stage.trusted = false;
            stage.publisher_status = PLUGIN_PACKAGE_PUBLISHER_NONE.to_string();
        }
        if stage.execution_tier != plugin_package_execution_tier(&candidate) || stage.stability != candidate.plugin_manifest__stability {
            return Err(anyhow!("plugin package stage execution trust metadata changed"));
        }
        let (_, privilege_digest) = plugin_privilege_summary(&candidate);
        let runtime_surface = plugin_runtime_surface_from_loaded(&candidate);
        if candidate.id() != stage.plugin_id
            || candidate.version() != stage.version
            || privilege_digest != stage.privilege_digest
            || plugin_runtime_surface_digest(&runtime_surface) != stage.runtime_surface_digest
        {
            return Err(anyhow!("plugin package stage candidate no longer matches approved metadata"));
        }
        Ok(stage)
    }

    /// Go `validateCandidateDirectory`.
    pub fn validate_candidate_directory(&self, candidate_dir: &str) -> Result<PluginPackageCandidate> {
        self.validate_candidate_directory_with_options(candidate_dir, false)
    }

    /// Go `validateCandidateDirectoryWithOptions`: the candidate loaded,
    /// registered in a throwaway control runtime and preflighted; its
    /// contracts checked against the installed version; then (unless the
    /// relationships are deferred to a batch) the catalog resolved with it,
    /// which must not make another plugin unavailable.
    pub fn validate_candidate_directory_with_options(&self, candidate_dir: &str, deferred_relationships: bool) -> Result<PluginPackageCandidate> {
        let mut candidate = crate::plugin_runtime::load_plugin_from_dir(candidate_dir, &path_base(candidate_dir))?;
        if candidate.status != PLUGIN_STATUS_ACTIVE {
            return Err(anyhow!("plugin candidate is invalid: {}", candidate.error));
        }
        if self.cfg().plugin_remote_install_enabled() && crate::plugin_control::plugin_control_has_permission(&candidate, "exec") {
            return Err(anyhow!(
                "remote plugin packages cannot request exec permission; deploy this plugin locally with remote installation disabled"
            ));
        }
        let validation_cfg = plugin_package_validation_config(self.cfg.as_deref(), &self.plugins_root);
        candidate = register_plugin_package_candidate(candidate, Some(&validation_cfg))?;
        crate::plugin_host_preflight::check_plugin_host_prerequisites(&candidate).map_err(|err| anyhow!("plugin candidate host preflight failed: {err:#}"))?;
        let mut baseline = load_plugin_catalog_for_validation(&validation_cfg, self.db());
        let mut baseline_status: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
        let mut previous: Option<LoadedPlugin> = None;
        for plugin in baseline.plugins.iter() {
            baseline_status.insert(plugin.id().to_string(), plugin.status.clone());
            if plugin.id() == candidate.id() {
                previous = Some(plugin.clone());
            }
        }
        if let Some(previous) = previous.as_ref() {
            crate::plugin_action_schema::validate_plugin_action_contract_upgrade(previous, &candidate)
                .map_err(|err| anyhow!("plugin action contract is incompatible: {err:#}"))?;
            crate::plugin_control_events::validate_plugin_event_contract_upgrade(previous, &candidate)
                .map_err(|err| anyhow!("plugin event contract is incompatible: {err:#}"))?;
            crate::plugin_services::validate_plugin_service_contract_upgrade(previous, &candidate)
                .map_err(|err| anyhow!("plugin service contract is incompatible: {err:#}"))?;
        }
        mark_plugin_package_candidate_active(&mut candidate);
        let env = crate::plugin_compatibility::current_plugin_host_environment();
        if deferred_relationships {
            crate::plugin_compatibility::check_plugin_compatibility(&candidate, &env).map_err(|err| anyhow!("plugin candidate is incompatible: {err:#}"))?;
            return Ok((candidate, previous, GoSlice::nil()));
        }
        replace_or_append_plugin(&mut baseline, candidate.clone());
        let resolved = crate::plugin_compatibility::resolve_plugin_catalog_relationships(baseline, &env);
        let Some(resolved_candidate) = relationship_plugin_by_id_value(&resolved, candidate.id()) else {
            return Err(anyhow!("plugin candidate disappeared during catalog validation"));
        };
        if resolved_candidate.status != PLUGIN_STATUS_ACTIVE {
            return Err(anyhow!("plugin candidate is incompatible: {}", resolved_candidate.error));
        }
        let mut affected = GoSlice::new();
        for plugin in resolved.plugins.iter() {
            if plugin.builtin || plugin.id() == candidate.id() {
                continue;
            }
            let before = baseline_status.get(plugin.id()).map(String::as_str).unwrap_or("");
            if before != PLUGIN_STATUS_ERROR && plugin.status == PLUGIN_STATUS_ERROR {
                return Err(anyhow!("plugin candidate would make {} unavailable: {}", plugin.id(), plugin.error));
            }
            if before == PLUGIN_STATUS_ERROR && plugin.status == PLUGIN_STATUS_ACTIVE {
                affected.push(plugin.id().to_string());
            }
        }
        affected.as_vec_mut().sort();
        Ok((resolved_candidate.clone(), previous, affected))
    }

    /// Go `cleanupExpiredStages`: stage directories whose metadata is
    /// unreadable or expired are removed.
    pub fn cleanup_expired_stages(&self, now: &GoTime) {
        let root = self.state_path(&["staging"]);
        let Ok(entries) = read_dir_sorted(&root) else { return };
        for entry in entries {
            if !entry.is_dir || validate_plugin_package_id(&entry.name).is_err() {
                continue;
            }
            let path = filepath_join(&root, &entry.name);
            if let Ok(record) = read_plugin_package_json::<PluginPackageStageRecord>(&filepath_join(&path, PLUGIN_PACKAGE_STAGE_METADATA_FILE)) {
                if GoTime::parse(RFC3339_NANO, &record.stage.expires_at).is_ok_and(|expires_at| now.before(&expires_at)) {
                    continue;
                }
            }
            let _ = remove_plugin_package_managed_path(&self.state_root, &path);
        }
    }
}

/// Go's `candidate.Enabled = true; Status = active; Runtime = external;
/// Error = ""; resolutionError = false`.
pub fn mark_plugin_package_candidate_active(candidate: &mut LoadedPlugin) {
    candidate.enabled = true;
    candidate.status = PLUGIN_STATUS_ACTIVE.to_string();
    candidate.runtime = crate::plugin_runtime::external_plugin_runtime_state();
    candidate.error.clear();
    candidate.resolution_error = false;
}

/// Go's loop that puts a candidate in place of the catalog's plugin with
/// its id, or appends it.
pub fn replace_or_append_plugin(catalog: &mut PluginCatalog, candidate: LoadedPlugin) {
    match catalog.plugins.iter_mut().find(|plugin| plugin.id() == candidate.id()) {
        Some(slot) => *slot = candidate,
        None => catalog.plugins.push(candidate),
    }
}

/// Go `loadPluginCatalogWithControlRegistrationAndState(validationCfg, m.db)`.
pub fn load_plugin_catalog_for_validation(cfg: &Config, db: Option<&veer_store::Db>) -> PluginCatalog {
    crate::plugin_dataplane::load_plugin_catalog_with_control_registration_and_state(Some(cfg), db.map(|db| db as &dyn veer_store::RuleStore))
}

/// Go `buildPluginDirectoryFingerprint` as `(string, error)`.
pub fn plugin_directory_fingerprint(root: &str) -> Result<String> {
    match crate::plugin_hot_reload::build_plugin_directory_fingerprint(root) {
        (_, Some(err)) => Err(err),
        (fingerprint, None) => Ok(fingerprint),
    }
}

/// Go `fingerprint, _ := buildPluginDirectoryFingerprint(root)`: the
/// fingerprint string even when the walk failed (Go's error fingerprint).
pub fn plugin_directory_fingerprint_lossy(root: &str) -> String {
    crate::plugin_hot_reload::build_plugin_directory_fingerprint(root).0
}

/// `filepath.Base`.
pub fn path_base(path: &str) -> String {
    let trimmed = path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return if path.is_empty() { ".".to_string() } else { path[..1].to_string() };
    }
    let start = if cfg!(unix) { trimmed.rfind('/') } else { trimmed.rfind(['/', '\\']) };
    match start {
        Some(index) => trimmed[index + 1..].to_string(),
        None => trimmed.to_string(),
    }
}

/// Go `registerPluginPackageCandidate`: a plugin with a control script
/// runs its `register` handler in a throwaway control runtime of a
/// plugins-enabled copy of `cfg`, and the surface it registers is applied.
pub fn register_plugin_package_candidate(mut plugin: LoadedPlugin, cfg: Option<&Config>) -> Result<LoadedPlugin> {
    if plugin.control().is_none() || plugin.control_main_path.is_empty() {
        return Ok(plugin);
    }
    let (ok, reason) = crate::plugin_control::plugin_control_registration_allowed(&plugin);
    if !ok {
        return Err(anyhow!("plugin control registration is unavailable: {reason}"));
    }
    let mut validation_config = cfg.cloned().unwrap_or_default();
    validation_config.plugins_enabled_setting = Some(Box::new(true));
    let Some(runtime) = crate::plugin_control_runtime::new_plugin_control_manager(None, Some(Arc::new(validation_config)), Default::default()) else {
        return Err(anyhow!("plugin control runtime is unavailable"));
    };
    let surface = runtime.run_plugin_control_with_surface(&plugin, crate::plugin_control_runtime::PluginControlEvent::kind("register"), true);
    let _ = runtime.close_runtime();
    let surface = surface.map_err(|err| anyhow!("register plugin candidate: {err:#}"))?;
    crate::plugin_dataplane::apply_plugin_runtime_surface(&mut plugin, &surface);
    if plugin.status != PLUGIN_STATUS_ACTIVE {
        return Err(anyhow!("validate plugin candidate surface: {}", plugin.error));
    }
    Ok(plugin)
}

/// Go `pluginPackageValidationConfig`: a copy of `cfg` with plugins
/// enabled in `plugins_root`.
pub fn plugin_package_validation_config(cfg: Option<&Config>, plugins_root: &str) -> Config {
    let mut copy = cfg.cloned().unwrap_or_default();
    copy.plugins_enabled_setting = Some(Box::new(true));
    copy.plugins_dir = plugins_root.to_string();
    copy
}

/// Go `pluginRuntimeSurfaceFromLoaded`.
pub fn plugin_runtime_surface_from_loaded(plugin: &LoadedPlugin) -> PluginRuntimeSurface {
    PluginRuntimeSurface {
        capabilities: GoSlice::appended(plugin.capabilities.to_vec()),
        virtual_interfaces: GoSlice::appended(plugin.virtual_interfaces.to_vec()),
        objects: GoSlice::appended(plugin.objects.to_vec()),
        hooks: crate::plugin_dataplane::clone_plugin_hooks(&plugin.hooks),
        resources: GoSlice::appended(plugin.resources.to_vec()),
        actions: GoSlice::appended(plugin.actions.to_vec()),
        services: crate::plugin_services::clone_plugin_services(&plugin.services),
        event_subscriptions: GoSlice::appended(plugin.event_subscriptions.to_vec()),
        ring_subscriptions: GoSlice::appended(plugin.ring_subscriptions.to_vec()),
        ui: crate::plugin_control_lifecycle::clone_plugin_ui(plugin.ui.as_deref()),
    }
}

/// Go `pluginRuntimeSurfaceDigest`: the sha256 of the surface's JSON, hex
/// ("" when it cannot be encoded).
pub fn plugin_runtime_surface_digest(surface: &PluginRuntimeSurface) -> String {
    match json::marshal(surface) {
        Ok(data) => hex_encode(&Sha256::digest(&data)),
        Err(_) => String::new(),
    }
}

/// Go `clonePluginCompatibility`.
pub fn clone_plugin_compatibility(value: Option<&PluginCompatibility>) -> Option<Box<PluginCompatibility>> {
    let value = value?;
    let mut clone = value.clone();
    clone.os = GoSlice::appended(value.os.to_vec());
    clone.architectures = GoSlice::appended(value.architectures.to_vec());
    clone.features = GoSlice::appended(value.features.to_vec());
    Some(Box::new(clone))
}

/// Go `pluginPrivilegeSummary`: the sorted privilege entries of a plugin
/// (permissions, cross-plugin access, network and namespace scopes, UI
/// capabilities, eBPF objects and hooks) and the sha256 of their lines.
pub fn plugin_privilege_summary(plugin: &LoadedPlugin) -> (GoSlice<String>, String) {
    let mut entries: Vec<String> = Vec::new();
    if let Some(control) = plugin.control() {
        for permission in control.permissions.iter() {
            entries.push(format!("permission:{permission}"));
        }
        for access in control.resource_access.iter() {
            entries.push(format!("resource:{}/{}:{}", access.plugin, access.resource, access.methods.join(",")));
        }
        for access in control.action_access.iter() {
            entries.push(format!("action:{}:{}", access.plugin, access.actions.join(",")));
        }
        for access in control.event_access.iter() {
            entries.push(format!("event:{}:{}", access.plugin, access.topic_prefixes.join(",")));
        }
        for access in control.net_access.iter() {
            let data = json::marshal(access).unwrap_or_default();
            entries.push(format!("network:{}", String::from_utf8_lossy(&data)));
        }
        for pattern in control.namespace_access.iter() {
            entries.push(format!("namespace:{pattern}"));
        }
    }
    if let Some(ui) = plugin.ui.as_deref() {
        for access in ui.resources.iter() {
            entries.push(format!("ui-resource:{}:{}", access.resource, access.methods.join(",")));
        }
        for action in ui.actions.iter() {
            entries.push(format!("ui-action:{action}"));
        }
        for access in ui.resource_access.iter() {
            entries.push(format!("ui-cross-resource:{}/{}:{}", access.plugin, access.resource, access.methods.join(",")));
        }
    }
    for object in plugin.objects.iter() {
        let hash = if object.resolved_sha256.is_empty() { object.sha256.clone() } else { object.resolved_sha256.clone() };
        let surface = PluginPrivilegeObjectSurface {
            path: object.path.clone(),
            sha256: hash,
            variants: object.variants.clone(),
            programs: object.programs.clone(),
            state_maps: object.state_maps.clone(),
        };
        let data = json::marshal(&surface).unwrap_or_default();
        entries.push(format!("object:{}:{}", object.id, String::from_utf8_lossy(&data)));
    }
    for hook in plugin.hooks.iter() {
        let data = json::marshal(hook).unwrap_or_default();
        entries.push(format!("hook:{}", String::from_utf8_lossy(&data)));
    }
    entries.sort();
    let digest = hex_encode(&Sha256::digest(entries.join("\n").as_bytes()));
    (GoSlice::from(entries), digest)
}

/// Go `pluginPackageExecutionTier`: dataplane when the plugin has eBPF
/// objects or hooks or may load or attach them; control otherwise.
pub fn plugin_package_execution_tier(plugin: &LoadedPlugin) -> &'static str {
    if !plugin.objects.is_empty() || !plugin.hooks.is_empty() {
        return PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE;
    }
    if plugin.control().is_some()
        && (crate::plugin_control::plugin_control_has_permission(plugin, "ebpf.load") || crate::plugin_control::plugin_control_has_permission(plugin, "hook.attach"))
    {
        return PLUGIN_PACKAGE_EXECUTION_TIER_DATAPLANE;
    }
    PLUGIN_PACKAGE_EXECUTION_TIER_CONTROL
}

/// Go `pluginPackagePublisherState`: whether a signed package is trusted,
/// and its publisher status.
pub fn plugin_package_publisher_state(signature: &PluginPackageVerifiedSignature, plugin: &LoadedPlugin) -> (bool, &'static str) {
    if !signature.signed {
        return (false, PLUGIN_PACKAGE_PUBLISHER_NONE);
    }
    let Some(key) = signature.trust_key.as_ref() else {
        return (false, PLUGIN_PACKAGE_PUBLISHER_UNKNOWN);
    };
    if key.status == PLUGIN_TRUST_STATUS_REVOKED {
        return (false, PLUGIN_PACKAGE_PUBLISHER_REVOKED);
    }
    if validate_plugin_trust_key_scope(key, plugin).is_err() {
        return (false, PLUGIN_PACKAGE_PUBLISHER_SCOPE_MISMATCH);
    }
    (true, PLUGIN_PACKAGE_PUBLISHER_TRUSTED)
}

/// Go `pluginPrivilegeAdditions`: the candidate entries the previous set
/// lacks (an empty, non-nil list when none).
pub fn plugin_privilege_additions(previous: &[String], candidate: &[String]) -> GoSlice<String> {
    let seen: std::collections::HashSet<&str> = previous.iter().map(String::as_str).collect();
    let mut additions = GoSlice::new();
    for value in candidate {
        if !seen.contains(value.as_str()) {
            additions.push(value.clone());
        }
    }
    additions
}

/// Go `relationshipPluginByIDValue`.
pub fn relationship_plugin_by_id_value<'c>(catalog: &'c PluginCatalog, id: &str) -> Option<&'c LoadedPlugin> {
    catalog.plugins.iter().find(|plugin| plugin.id() == id)
}

/// Go `validatePluginPackageID`: 32 hex digits.
pub fn validate_plugin_package_id(value: &str) -> Result<()> {
    if !crate::plugin_state_restore::valid_plugin_package_id(value) {
        return Err(anyhow!("invalid plugin package identifier"));
    }
    Ok(())
}
