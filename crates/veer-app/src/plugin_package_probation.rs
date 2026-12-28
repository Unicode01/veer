//! Port of internal/app/plugin_package_probation.go: after an install or
//! update a plugin is on probation (`probation/<id>.json`) for ten minutes
//! of running; three instance restarts above the baseline, a fatal control
//! error or three unclean daemon starts roll it back to its previous
//! history (or disable a first install). The ProcessManager checks the
//! probations every five seconds and marks a clean shutdown.
//!
//! Not in Go: a check builds a package manager, which prepares a dozen
//! state directories and runs the crash recoveries, about 55 file system
//! calls. When a check finds no probation, the next ones are skipped until
//! a package manager is built again (every change to the package state is
//! made through one) or [`PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY`]
//! passed. The recoveries a check would have run then wait for the next
//! manager: they only find work after a crash, which the daemon's start
//! recovers, or after an operation failed past its own rollback.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};
use veer_gocompat::json::GoValue;
use veer_gocompat::log;
use veer_gocompat::time::{GoDuration, GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::plugin_control_exec::pending::record_plugin_audit;
use crate::plugin_control_health::{bounded_plugin_control_health_error, PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD};
use crate::plugin_control_runtime::PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES;
use crate::plugin_package_apply::valid_plugin_package_history_id;
use crate::plugin_package_stage::validate_plugin_package_id;
use crate::plugin_package_trust::{
    audit_details, new_plugin_package_manager, pending::lock_plugin_package_operations, plugin_package_state_generation, read_dir_sorted,
    read_plugin_package_json, plugin_package_error_is_not_exist, write_plugin_package_json_atomic, PluginPackageManager,
};
use crate::plugin_package_types::{
    PluginPackageApplyRequest, PluginPackageOperationResult, PluginPackageProbation, PluginPackageRollbackRequest, PLUGIN_PACKAGE_PROBATION_BOOTS,
    PLUGIN_PACKAGE_PROBATION_DURATION, PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX, PLUGIN_PACKAGE_PROBATION_RESTARTS,
};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};
use crate::procmgr::ProcessManager;

pub const PLUGIN_PACKAGE_PROBATION_CHECK_EVERY: GoDuration = GoDuration::from_secs(5);
/// After a check that found no probation, how long the checks may be
/// skipped while no package manager is built.
pub const PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY: GoDuration = GoDuration::from_secs(5 * 60);

/// Whether a probation check may be skipped: the last check found no
/// probation (`idle` holds the package state generation after it and its
/// time), no package manager was built or dropped since, and the idle
/// recheck is not due.
pub fn plugin_package_probation_check_idle(idle: Option<&(u64, GoTime)>, generation: u64, now: &GoTime) -> bool {
    match idle {
        Some((at_generation, at)) => *at_generation == generation && now.sub(at) < PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY,
        None => false,
    }
}

impl PluginPackageManager<'_> {
    /// Go `startPluginPackageProbation`.
    pub fn start_plugin_package_probation(&self, plugin_id: &str, version: &str, previous_history_id: &str, runtime_applied: bool) -> Result<PluginPackageProbation> {
        self.start_plugin_package_probation_with_group(plugin_id, version, previous_history_id, "", runtime_applied)
    }

    /// Go `startPluginPackageProbationWithGroup`: a pending probation,
    /// active at once when the runtime was applied and the plugin can run.
    pub fn start_plugin_package_probation_with_group(
        &self,
        plugin_id: &str,
        version: &str,
        previous_history_id: &str,
        group_id: &str,
        runtime_applied: bool,
    ) -> Result<PluginPackageProbation> {
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
        if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
            return Err(anyhow!("invalid plugin probation id"));
        }
        crate::plugin_compatibility::normalize_plugin_semantic_version(version).map_err(|err| anyhow!("invalid plugin probation version: {err:#}"))?;
        if !previous_history_id.is_empty() && !valid_plugin_package_history_id(previous_history_id) {
            return Err(anyhow!("invalid plugin probation history id"));
        }
        if !group_id.is_empty() && validate_plugin_package_id(group_id).is_err() {
            return Err(anyhow!("invalid plugin probation group id"));
        }
        let now = GoTime::now().utc();
        let mut record = PluginPackageProbation {
            plugin_id: plugin_id.clone(),
            version: version.to_string(),
            previous_history_id: previous_history_id.to_string(),
            created_at: now.format(RFC3339_NANO),
            group_id: group_id.to_string(),
            pending: true,
            ..Default::default()
        };
        if runtime_applied && self.plugin_package_probation_can_run(&plugin_id) {
            self.activate_plugin_package_probation(&mut record, &now);
        }
        self.write_plugin_package_probation(&record)?;
        Ok(record)
    }

    /// Go `pluginPackageProbationCanRun`: plugins are enabled and the
    /// plugin is not disabled.
    pub fn plugin_package_probation_can_run(&self, plugin_id: &str) -> bool {
        if self.cfg.is_none() || !self.cfg().plugins_enabled() {
            return false;
        }
        let Some(db) = self.db() else { return true };
        match veer_store::plugin_state_or_nil(db, plugin_id) {
            Ok(state) => state.is_none_or(|state| state.enabled),
            Err(_) => false,
        }
    }

    /// Go `activatePluginPackageProbation`: the window starts now with the
    /// current restart count as baseline.
    pub fn activate_plugin_package_probation(&self, record: &mut PluginPackageProbation, now: &GoTime) {
        let now = now.utc();
        record.pending = false;
        record.started_at = now.format(RFC3339_NANO);
        record.expires_at = now.add(PLUGIN_PACKAGE_PROBATION_DURATION).format(RFC3339_NANO);
        record.baseline_restarts = self.plugin_package_restart_count(&record.plugin_id);
        record.unclean_starts = 0;
        record.clean_shutdown = false;
        record.recovery_attempts = 0;
        record.next_recovery_at.clear();
        record.last_failure.clear();
        record.last_failure_at.clear();
    }

    /// Go `pluginPackageRestartCount`.
    pub fn plugin_package_restart_count(&self, plugin_id: &str) -> u64 {
        self.pm
            .and_then(|pm| pm.plugin_control_runtime())
            .and_then(|runtime| runtime.as_plugin_control_manager())
            .map(|runtime| runtime.plugin_host_isolation_snapshot(plugin_id).restart_count)
            .unwrap_or(0)
    }

    /// Go `ListProbations`: every probation record, checked, by plugin id.
    pub fn list_probations(&self) -> Result<Vec<PluginPackageProbation>> {
        let root = self.state_path(&["probation"]);
        let entries = match read_dir_sorted(&root) {
            Ok(entries) => entries,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.is_dir || veer_gocompat::filepath::ext(&entry.name) != PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX {
                continue;
            }
            let plugin_id = entry.name.strip_suffix(PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX).unwrap_or(&entry.name).to_string();
            if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
                return Err(anyhow!("invalid plugin probation file {}", veer_gocompat::fmt::quote(&entry.name)));
            }
            let record: PluginPackageProbation = read_plugin_package_json(&crate::plugin_control_runtime::pending::filepath_join(&root, &entry.name))
                .map_err(|err| anyhow!("read plugin probation {plugin_id}: {err:#}"))?;
            validate_plugin_package_probation(&record).map_err(|err| anyhow!("validate plugin probation {plugin_id}: {err:#}"))?;
            if record.plugin_id != plugin_id {
                return Err(anyhow!("plugin probation file identity mismatch for {plugin_id}"));
            }
            out.push(record);
        }
        out.sort_by(|a, b| a.plugin_id.cmp(&b.plugin_id));
        Ok(out)
    }

    /// Go `loadPluginPackageProbation` (a missing record is reported as
    /// such).
    pub fn load_plugin_package_probation(&self, plugin_id: &str) -> Result<PluginPackageProbation> {
        let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
        if !plugin_id_matches(&plugin_id) || reserved_builtin_plugin_id(&plugin_id) {
            return Err(anyhow!("invalid plugin probation id"));
        }
        let record: PluginPackageProbation = read_plugin_package_json(&self.plugin_package_probation_path(&plugin_id))?;
        validate_plugin_package_probation(&record)?;
        if record.plugin_id != plugin_id {
            return Err(anyhow!("plugin probation identity mismatch"));
        }
        Ok(record)
    }

    /// Go `writePluginPackageProbation`.
    pub fn write_plugin_package_probation(&self, record: &PluginPackageProbation) -> Result<()> {
        validate_plugin_package_probation(record)?;
        write_plugin_package_json_atomic(&self.plugin_package_probation_path(&record.plugin_id), record, true)
    }

    /// Go `removePluginPackageProbation`.
    pub fn remove_plugin_package_probation(&self, plugin_id: &str) -> Result<()> {
        let path = self.plugin_package_probation_path(plugin_id);
        match std::fs::remove_file(&path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(crate::plugin_package_trust::path_error("remove", &path, err)),
            _ => Ok(()),
        }
    }

    /// Go `pluginPackageProbationPath`.
    pub fn plugin_package_probation_path(&self, plugin_id: &str) -> String {
        self.state_path(&["probation", &format!("{plugin_id}{PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX}")])
    }

    /// Go `markPluginPackageProbationsCleanShutdown`.
    pub fn mark_plugin_package_probations_clean_shutdown(&self) -> Result<()> {
        for mut record in self.list_probations()? {
            if record.pending || record.clean_shutdown {
                continue;
            }
            record.clean_shutdown = true;
            self.write_plugin_package_probation(&record)?;
        }
        Ok(())
    }

    /// Go `recoverPluginPackageProbationsOnStartup`: an elapsed window
    /// passes, a clean shutdown is consumed, an unclean start is counted
    /// (three recover the plugin, or its whole group).
    pub fn recover_plugin_package_probations_on_startup(&self, now: &GoTime) -> Result<()> {
        let records = self.list_probations()?;
        let now = now.utc();
        let mut recovered_groups: BTreeSet<String> = BTreeSet::new();
        for mut record in records {
            if !record.group_id.is_empty() && recovered_groups.contains(&record.group_id) {
                continue;
            }
            if record.pending {
                continue;
            }
            let expires_at = GoTime::parse(RFC3339_NANO, &record.expires_at).unwrap_or_default();
            if !now.before(&expires_at) {
                self.complete_plugin_package_probation(&record, "probation window elapsed while service was stopped")?;
                continue;
            }
            if record.clean_shutdown {
                record.clean_shutdown = false;
                self.write_plugin_package_probation(&record)?;
                continue;
            }
            record.unclean_starts += 1;
            record.last_failure = "service exited without completing plugin probation shutdown marker".to_string();
            record.last_failure_at = now.format(RFC3339_NANO);
            self.write_plugin_package_probation(&record)?;
            if record.unclean_starts < PLUGIN_PACKAGE_PROBATION_BOOTS {
                continue;
            }
            if !record.group_id.is_empty() {
                recovered_groups.insert(record.group_id.clone());
            }
            let reason = record.last_failure.clone();
            self.recover_plugin_package_probation(&record, &reason, "startup")
                .map_err(|err| anyhow!("recover plugin probation {} on startup: {err:#}", record.plugin_id))?;
        }
        Ok(())
    }

    /// Go `completePluginPackageProbation`: the record removed, the group
    /// completed when it was the last member.
    pub fn complete_plugin_package_probation(&self, record: &PluginPackageProbation, reason: &str) -> Result<()> {
        self.remove_plugin_package_probation(&record.plugin_id)?;
        record_plugin_audit(
            self.db(),
            &record.plugin_id,
            "package.probation_passed",
            "system",
            "success",
            audit_details([("version", GoValue::String(record.version.clone())), ("reason", GoValue::String(reason.to_string()))]),
        );
        self.complete_plugin_package_probation_group_if_finished(&record.group_id, reason)
    }

    /// Go `recoverPluginPackageProbation`: a package on probation rolled
    /// back (its group as one batch, or a rollback to its history, or a
    /// first install disabled). It is a plugin change (see the mutation
    /// gate): API writes wait for its passes rather than fail on the
    /// resources they journal.
    pub fn recover_plugin_package_probation(&self, record: &PluginPackageProbation, reason: &str, actor: &str) -> Result<PluginPackageOperationResult> {
        let _change = self.pm.map(|pm| pm.enter_plugin_change());
        let reason = bounded_plugin_control_health_error(reason);
        if !record.group_id.is_empty() {
            let mut group = self.load_plugin_package_probation_group(&record.group_id)?;
            return match self.recover_plugin_package_probation_group(&group) {
                Err(recovery_err) => {
                    if let Err(write_err) = self.note_plugin_package_probation_group_recovery_failure(&mut group, &reason, &recovery_err) {
                        return Err(anyhow!("{recovery_err:#}; persist probation group recovery failure: {write_err:#}"));
                    }
                    record_plugin_audit(
                        self.db(),
                        "",
                        "package.probation_group_recovery",
                        actor,
                        "error",
                        audit_details([
                            ("group_id", GoValue::String(group.id.clone())),
                            ("plugin_ids", crate::plugin_package_trust::audit_strings(&crate::plugin_package_probation_group::plugin_package_probation_group_ids(&group))),
                            ("reason", GoValue::String(reason.clone())),
                            ("error", GoValue::String(format!("{recovery_err:#}"))),
                            ("attempt", GoValue::Int(group.recovery_attempts)),
                        ]),
                    );
                    Err(recovery_err)
                }
                Ok(result) => {
                    record_plugin_audit(
                        self.db(),
                        "",
                        "package.probation_group_recovery",
                        actor,
                        "success",
                        audit_details([
                            ("group_id", GoValue::String(group.id.clone())),
                            ("plugin_ids", crate::plugin_package_trust::audit_strings(&crate::plugin_package_probation_group::plugin_package_probation_group_ids(&group))),
                            ("reason", GoValue::String(reason.clone())),
                            ("recovery_batch_id", GoValue::String(result.id.clone())),
                        ]),
                    );
                    Ok(PluginPackageOperationResult {
                        plugin_id: record.plugin_id.clone(),
                        version: record.version.clone(),
                        operation: "batch_recovery".to_string(),
                        runtime_applied: result.runtime_applied,
                        ..Default::default()
                    })
                }
            };
        }
        let previous_recovery = self.set_probation_recovery(true);
        let recovered = if !record.previous_history_id.is_empty() {
            self.prepare_rollback(&PluginPackageRollbackRequest { plugin_id: record.plugin_id.clone(), history_id: record.previous_history_id.clone() }).and_then(
                |stage| {
                    let previous_suppress = self.set_suppress_probation(true);
                    let result = self.apply_stage(&PluginPackageApplyRequest {
                        stage_id: stage.id.clone(),
                        approved_privilege_digest: stage.privilege_digest.clone(),
                        ..Default::default()
                    });
                    self.set_suppress_probation(previous_suppress);
                    result
                },
            )
        } else {
            let disabled = match self.db() {
                Some(db) => veer_store::set_plugin_enabled(db, &record.plugin_id, false),
                None => Err(anyhow!("plugin data store is unavailable")),
            };
            disabled.and_then(|()| {
                let runtime_applied = self.apply_runtime_disable(&record.plugin_id)?;
                Ok(PluginPackageOperationResult {
                    plugin_id: record.plugin_id.clone(),
                    version: record.version.clone(),
                    operation: "auto_disable".to_string(),
                    runtime_applied,
                    ..Default::default()
                })
            })
        };
        self.set_probation_recovery(previous_recovery);
        let result = match recovered {
            Ok(result) => result,
            Err(err) => {
                let mut record = record.clone();
                if let Err(write_err) = self.note_plugin_package_probation_recovery_failure(&mut record, &reason, &err) {
                    return Err(anyhow!("{err:#}; persist probation recovery failure: {write_err:#}"));
                }
                record_plugin_audit(
                    self.db(),
                    &record.plugin_id,
                    "package.probation_recovery",
                    actor,
                    "error",
                    audit_details([
                        ("version", GoValue::String(record.version.clone())),
                        ("reason", GoValue::String(reason.clone())),
                        ("error", GoValue::String(format!("{err:#}"))),
                        ("attempt", GoValue::Int(record.recovery_attempts)),
                    ]),
                );
                return Err(err);
            }
        };
        self.remove_plugin_package_probation(&record.plugin_id)?;
        record_plugin_audit(
            self.db(),
            &record.plugin_id,
            "package.probation_recovery",
            actor,
            "success",
            audit_details([
                ("version", GoValue::String(record.version.clone())),
                ("reason", GoValue::String(reason)),
                ("operation", GoValue::String(result.operation.clone())),
                ("restored_version", GoValue::String(result.version.clone())),
            ]),
        );
        Ok(result)
    }

    /// Go `notePluginPackageProbationRecoveryFailure`: the attempt counted
    /// and the next one scheduled after 1, 2, 4, then 8 minutes.
    pub fn note_plugin_package_probation_recovery_failure(&self, record: &mut PluginPackageProbation, reason: &str, recovery_err: &anyhow::Error) -> Result<()> {
        record.recovery_attempts += 1;
        record.last_failure = bounded_plugin_control_health_error(&format!("{reason}; recovery: {recovery_err:#}"));
        let now = GoTime::now().utc();
        record.last_failure_at = now.format(RFC3339_NANO);
        record.next_recovery_at = now.add(plugin_package_recovery_delay(record.recovery_attempts)).format(RFC3339_NANO);
        self.write_plugin_package_probation(record)
    }
}

/// Go `time.Minute << min(attempts-1, 3)`.
pub fn plugin_package_recovery_delay(attempts: i64) -> GoDuration {
    GoDuration::from_secs(60 << (attempts - 1).clamp(0, 3))
}

/// Go `validatePluginPackageProbation`.
pub fn validate_plugin_package_probation(record: &PluginPackageProbation) -> Result<()> {
    if !plugin_id_matches(&record.plugin_id) || reserved_builtin_plugin_id(&record.plugin_id) {
        return Err(anyhow!("invalid plugin id"));
    }
    if !crate::plugin_compatibility::normalize_plugin_semantic_version(&record.version).is_ok_and(|normalized| normalized == record.version) {
        return Err(anyhow!("invalid plugin version"));
    }
    if !record.previous_history_id.is_empty() && !valid_plugin_package_history_id(&record.previous_history_id) {
        return Err(anyhow!("invalid previous history id"));
    }
    if !record.group_id.is_empty() && validate_plugin_package_id(&record.group_id).is_err() {
        return Err(anyhow!("invalid probation group id"));
    }
    let created_at = match GoTime::parse(RFC3339_NANO, &record.created_at) {
        Ok(created_at) if !created_at.is_zero() => created_at,
        _ => return Err(anyhow!("invalid creation time")),
    };
    if record.pending {
        if !record.started_at.is_empty() || !record.expires_at.is_empty() {
            return Err(anyhow!("pending probation cannot have an active time window"));
        }
    } else {
        match (GoTime::parse(RFC3339_NANO, &record.started_at), GoTime::parse(RFC3339_NANO, &record.expires_at)) {
            (Ok(started_at), Ok(expires_at)) if !started_at.before(&created_at) && expires_at.after(&started_at) => {}
            _ => return Err(anyhow!("invalid probation time window")),
        }
    }
    if record.unclean_starts < 0 || record.recovery_attempts < 0 {
        return Err(anyhow!("invalid probation counters"));
    }
    if !record.next_recovery_at.is_empty() && GoTime::parse(RFC3339_NANO, &record.next_recovery_at).is_err() {
        return Err(anyhow!("invalid next recovery time"));
    }
    if !record.last_failure_at.is_empty() && GoTime::parse(RFC3339_NANO, &record.last_failure_at).is_err() {
        return Err(anyhow!("invalid failure time"));
    }
    if record.last_failure.len() > PLUGIN_CONTROL_MAX_LOG_MESSAGE_BYTES {
        return Err(anyhow!("probation failure message is too large"));
    }
    Ok(())
}

/// Go `pluginPackageProbationFatalControlError`: control errors that mean
/// the plugin itself is broken (not an external failure it reports).
pub fn plugin_package_probation_fatal_control_error(message: &str) -> bool {
    let message = go_trim_space(&veer_gocompat::strings::to_lower(message)).to_string();
    [
        "execution timed out",
        "deadline exceeded",
        "out of memory",
        "memory limit",
        "plugin host process",
        "plugin host protocol",
        "protocol violation",
        "stack overflow",
        "panicked",
        "panic:",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}

impl ProcessManager {
    /// Go `checkPluginPackageProbations`: one pass of the probation
    /// monitor (every five seconds; a blocking call).
    pub fn check_plugin_package_probations(&self, now: &GoTime) {
        let Some(cfg) = self.cfg.clone() else { return };
        if plugin_package_probation_check_idle(self.state.lock().plugin_reconcile.plugin_probation_idle.as_ref(), plugin_package_state_generation(), now) {
            return;
        }
        let before = plugin_package_state_generation();
        let idle = self.check_plugin_package_probations_with(cfg, now);
        // The check's own manager moved the generation twice; any other
        // manager in the window may have written a probation the check
        // did not see, so the next check runs.
        let after = plugin_package_state_generation();
        self.state.lock().plugin_reconcile.plugin_probation_idle = (idle && after == before + 2).then(|| (after, now.clone()));
    }

    /// The check itself; true when there was no probation (the manager is
    /// dropped by then).
    fn check_plugin_package_probations_with(&self, cfg: std::sync::Arc<crate::model::Config>, now: &GoTime) -> bool {
        let _unlock = lock_plugin_package_operations(Some(self));
        let manager = match new_plugin_package_manager(Some(cfg), self.db.clone(), Some(self)) {
            Ok(manager) => manager,
            Err(err) => {
                log::printf!("plugin probation: initialize manager: {err:#}");
                return false;
            }
        };
        let records = match manager.list_probations() {
            Ok(records) => records,
            Err(err) => {
                log::printf!("plugin probation: list: {err:#}");
                return false;
            }
        };
        if records.is_empty() {
            return true;
        }
        let now = now.utc();
        let mut recovered_groups: BTreeSet<String> = BTreeSet::new();
        for mut record in records {
            if !record.group_id.is_empty() && recovered_groups.contains(&record.group_id) {
                continue;
            }
            let current = match manager.load_current_plugin(&record.plugin_id) {
                Ok(current) => current,
                Err(err) => {
                    log::printf!("plugin probation {}: load current plugin: {err:#}", record.plugin_id);
                    continue;
                }
            };
            if current.as_ref().is_none_or(|current| current.version() != record.version) {
                if !record.group_id.is_empty() {
                    recovered_groups.insert(record.group_id.clone());
                    if let Err(err) = manager.recover_plugin_package_probation(&record, "plugin source changed during grouped probation", "monitor") {
                        log::printf!("plugin probation group {}: recover changed source: {err:#}", record.group_id);
                    }
                    continue;
                }
                if let Err(err) = manager.remove_plugin_package_probation(&record.plugin_id) {
                    log::printf!("plugin probation {}: remove stale state: {err:#}", record.plugin_id);
                }
                continue;
            }
            if !manager.plugin_package_probation_can_run(&record.plugin_id) {
                if !record.pending {
                    record.pending = true;
                    record.started_at.clear();
                    record.expires_at.clear();
                    record.clean_shutdown = false;
                    if let Err(err) = manager.write_plugin_package_probation(&record) {
                        log::printf!("plugin probation {}: pause: {err:#}", record.plugin_id);
                    }
                }
                continue;
            }
            if record.pending {
                manager.activate_plugin_package_probation(&mut record, &now);
                if let Err(err) = manager.write_plugin_package_probation(&record) {
                    log::printf!("plugin probation {}: activate: {err:#}", record.plugin_id);
                    continue;
                }
                record_plugin_audit(
                    self.db.as_ref(),
                    &record.plugin_id,
                    "package.probation_started",
                    "system",
                    "success",
                    audit_details([("version", GoValue::String(record.version.clone())), ("expires_at", GoValue::String(record.expires_at.clone()))]),
                );
            }
            if !record.next_recovery_at.is_empty() {
                let next = GoTime::parse(RFC3339_NANO, &record.next_recovery_at).unwrap_or_default();
                if now.before(&next) {
                    continue;
                }
                if !record.group_id.is_empty() {
                    recovered_groups.insert(record.group_id.clone());
                }
                let reason = record.last_failure.clone();
                if let Err(err) = manager.recover_plugin_package_probation(&record, &reason, "monitor") {
                    log::printf!("plugin probation {}: retry recovery: {err:#}", record.plugin_id);
                }
                continue;
            }
            let expires_at = GoTime::parse(RFC3339_NANO, &record.expires_at).unwrap_or_default();
            if !now.before(&expires_at) {
                if let Err(err) = manager.complete_plugin_package_probation(&record, "probation window completed") {
                    log::printf!("plugin probation {}: complete: {err:#}", record.plugin_id);
                }
                continue;
            }
            let reason = self.plugin_package_probation_failure(&record);
            if !reason.is_empty() {
                if !record.group_id.is_empty() {
                    recovered_groups.insert(record.group_id.clone());
                }
                if let Err(err) = manager.recover_plugin_package_probation(&record, &reason, "monitor") {
                    log::printf!("plugin probation {}: automatic recovery: {err:#}", record.plugin_id);
                }
            }
        }
        false
    }

    /// Go `pluginPackageProbationFailure`: why the plugin failed probation
    /// ("" while it has not).
    pub fn plugin_package_probation_failure(&self, record: &PluginPackageProbation) -> String {
        let Some(runtime) = self.plugin_control_runtime().and_then(|runtime| runtime.as_plugin_control_manager()) else {
            return String::new();
        };
        let isolation = runtime.plugin_host_isolation_snapshot(&record.plugin_id);
        if isolation.restart_count >= record.baseline_restarts + PLUGIN_PACKAGE_PROBATION_RESTARTS {
            return format!(
                "plugin instances restarted {} times during probation: {}",
                isolation.restart_count - record.baseline_restarts,
                isolation.last_error
            );
        }
        let started_at = GoTime::parse(RFC3339_NANO, &record.started_at).unwrap_or_default();
        let health = runtime.plugin_control_health_snapshot(&record.plugin_id);
        for circuit in health.circuits.iter() {
            let Ok(failed_at) = GoTime::parse(RFC3339_NANO, &circuit.last_failure_at) else { continue };
            if failed_at.before(&started_at) || circuit.consecutive_failures < PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD {
                continue;
            }
            if plugin_package_probation_fatal_control_error(&circuit.last_error) {
                return format!("control circuit {} repeatedly failed during probation: {}", circuit.key, circuit.last_error);
            }
        }
        String::new()
    }

    /// Go `markPluginPackageProbationsCleanShutdown` (at daemon shutdown; a
    /// blocking call).
    pub fn mark_plugin_package_probations_clean_shutdown(&self) {
        let Some(cfg) = self.cfg.clone() else { return };
        let _unlock = lock_plugin_package_operations(Some(self));
        let manager = match new_plugin_package_manager(Some(cfg), self.db.clone(), Some(self)) {
            Ok(manager) => manager,
            Err(err) => {
                log::printf!("plugin probation: initialize shutdown marker: {err:#}");
                return;
            }
        };
        if let Err(err) = manager.mark_plugin_package_probations_clean_shutdown() {
            log::printf!("plugin probation: mark clean shutdown: {err:#}");
        }
    }
}

#[cfg(test)]
mod tests;
