//! Port of internal/app/plugin_package_quota.go: at most 128 installed
//! and 32 staged plugins and 2048 MiB of managed storage (plugins
//! directory and state) by default; when the storage quota is short, the
//! oldest history that no probation needs (and that is not a plugin's
//! newest) is pruned first.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};
use veer_gocompat::time::GoTime;

use crate::model::PluginCatalog;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_apply::path_dir;
use crate::plugin_package_archive::remove_plugin_package_managed_path;
use crate::plugin_package_trust::{plugin_package_error_is_not_exist, read_dir_sorted, read_plugin_package_json, PluginPackageManager};
use crate::plugin_package_types::{
    PluginPackageHistoryEntry, PluginPackageProbation, PluginPackageProbationGroup, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES, PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES,
    PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX, PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX,
};
use crate::plugin_runtime::{plugin_id_matches, reserved_builtin_plugin_id};

pub const PLUGIN_PACKAGE_MANAGED_MAX_ENTRIES: i64 = 262144;
pub const PLUGIN_PACKAGE_DEFAULT_INSTALLED: i64 = 128;
pub const PLUGIN_PACKAGE_DEFAULT_STAGED: i64 = 32;
pub const PLUGIN_PACKAGE_DEFAULT_STORAGE_MB: i64 = 2048;

/// Go `pluginPackageDiskUsage`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PluginPackageDiskUsage {
    pub entries: i64,
    pub bytes: i64,
}

impl PluginPackageManager<'_> {
    /// Go `pluginPackageMaxInstalled`.
    pub fn plugin_package_max_installed(&self) -> i64 {
        match self.cfg.as_deref() {
            Some(cfg) if cfg.plugins_max_installed > 0 => cfg.plugins_max_installed,
            _ => PLUGIN_PACKAGE_DEFAULT_INSTALLED,
        }
    }

    /// Go `pluginPackageMaxStaged`.
    pub fn plugin_package_max_staged(&self) -> i64 {
        match self.cfg.as_deref() {
            Some(cfg) if cfg.plugins_max_staged > 0 => cfg.plugins_max_staged,
            _ => PLUGIN_PACKAGE_DEFAULT_STAGED,
        }
    }

    /// Go `pluginPackageStorageLimit`: in bytes.
    pub fn plugin_package_storage_limit(&self) -> i64 {
        let megabytes = match self.cfg.as_deref() {
            Some(cfg) if cfg.plugins_storage_limit_mb > 0 => cfg.plugins_storage_limit_mb,
            _ => PLUGIN_PACKAGE_DEFAULT_STORAGE_MB,
        };
        megabytes << 20
    }

    /// Go `enforcePluginPackageStageQuota`: expired stages removed, then a
    /// free stage slot and room for one more archive and its extraction.
    pub fn enforce_plugin_package_stage_quota(&self) -> Result<()> {
        self.cleanup_expired_stages(&plugin_package_now());
        let staged = count_plugin_package_directories(&self.state_path(&["staging"]))?;
        if staged >= self.plugin_package_max_staged() {
            return Err(anyhow!("plugin staging limit reached: {}", self.plugin_package_max_staged()));
        }
        self.enforce_plugin_package_storage_quota(PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES + PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES)
    }

    /// Go `enforcePluginPackageStorageQuota`: room for `reserve` more
    /// bytes, pruning old history when needed.
    pub fn enforce_plugin_package_storage_quota(&self, reserve: i64) -> Result<()> {
        let mut usage = measure_plugin_package_managed_usage(&[self.plugins_root.as_str(), self.state_root.as_str()])?;
        let limit = self.plugin_package_storage_limit();
        if reserve < 0 {
            return Err(anyhow!("plugin storage reserve is invalid"));
        }
        if usage.bytes > limit || reserve > limit - usage.bytes {
            self.prune_plugin_package_history_for_quota(reserve)?;
            usage = measure_plugin_package_managed_usage(&[self.plugins_root.as_str(), self.state_root.as_str()])?;
        }
        if usage.bytes > limit || reserve > limit - usage.bytes {
            return Err(anyhow!("plugin storage quota exceeded: used={} reserve={reserve} limit={limit} bytes", usage.bytes));
        }
        Ok(())
    }

    /// Go `prunePluginPackageHistoryForQuota`: unprotected history, oldest
    /// first, until `reserve` fits.
    pub fn prune_plugin_package_history_for_quota(&self, reserve: i64) -> Result<()> {
        let mut protected = self.protected_plugin_package_histories()?;
        let history_root = self.state_path(&["history"]);
        let plugins = match read_dir_sorted(&history_root) {
            Ok(plugins) => plugins,
            Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(()),
            Err(err) => return Err(err),
        };
        let mut candidates: Vec<(String, PluginPackageHistoryEntry)> = Vec::new();
        for plugin_dir in plugins {
            if !plugin_dir.is_dir || !plugin_id_matches(&plugin_dir.name) || reserved_builtin_plugin_id(&plugin_dir.name) {
                continue;
            }
            let history = self.list_history(&plugin_dir.name)?;
            if let Some(newest) = history.first() {
                protected.insert(plugin_package_history_quota_key(&plugin_dir.name, &newest.id));
            }
            for entry in history {
                if !protected.contains(&plugin_package_history_quota_key(&plugin_dir.name, &entry.id)) {
                    candidates.push((plugin_dir.name.clone(), entry));
                }
            }
        }
        candidates.sort_by(|a, b| {
            a.1.created_at
                .cmp(&b.1.created_at)
                .then_with(|| plugin_package_history_quota_key(&a.0, &a.1.id).cmp(&plugin_package_history_quota_key(&b.0, &b.1.id)))
        });
        let limit = self.plugin_package_storage_limit();
        for (_, entry) in candidates {
            let usage = measure_plugin_package_managed_usage(&[self.plugins_root.as_str(), self.state_root.as_str()])?;
            if usage.bytes <= limit && reserve <= limit - usage.bytes {
                return Ok(());
            }
            remove_plugin_package_managed_path(&self.state_root, &path_dir(&entry.plugin_dir))?;
        }
        Ok(())
    }

    /// Go `protectedPluginPackageHistories`: the histories a probation or
    /// probation group would roll back to.
    pub fn protected_plugin_package_histories(&self) -> Result<BTreeSet<String>> {
        let mut protected = BTreeSet::new();
        let probation_root = self.state_path(&["probation"]);
        match read_dir_sorted(&probation_root) {
            Ok(entries) => {
                for entry in entries {
                    if entry.is_dir || !entry.name.ends_with(PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX) {
                        continue;
                    }
                    let probation: PluginPackageProbation = read_plugin_package_json(&filepath_join(&probation_root, &entry.name))?;
                    if !probation.previous_history_id.is_empty() {
                        protected.insert(plugin_package_history_quota_key(&probation.plugin_id, &probation.previous_history_id));
                    }
                }
            }
            Err(err) if plugin_package_error_is_not_exist(&err) => {}
            Err(err) => return Err(err),
        }
        let group_root = self.state_path(&["probation-groups"]);
        match read_dir_sorted(&group_root) {
            Ok(entries) => {
                for entry in entries {
                    if entry.is_dir || !entry.name.ends_with(PLUGIN_PACKAGE_PROBATION_GROUP_FILE_SUFFIX) {
                        continue;
                    }
                    let group: PluginPackageProbationGroup = read_plugin_package_json(&filepath_join(&group_root, &entry.name))?;
                    for member in group.members.iter() {
                        if !member.previous_history_id.is_empty() {
                            protected.insert(plugin_package_history_quota_key(&member.plugin_id, &member.previous_history_id));
                        }
                    }
                }
            }
            Err(err) if plugin_package_error_is_not_exist(&err) => {}
            Err(err) => return Err(err),
        }
        Ok(protected)
    }

    /// Go `enforcePluginPackageInstalledQuota`.
    pub fn enforce_plugin_package_installed_quota(&self, additional: i64) -> Result<()> {
        if additional <= 0 {
            return Ok(());
        }
        let installed = count_plugin_package_directories(&self.plugins_root)?;
        let limit = self.plugin_package_max_installed();
        if installed > limit - additional {
            return Err(anyhow!("installed plugin limit exceeded: current={installed} additional={additional} limit={limit}"));
        }
        Ok(())
    }

    /// Go `validatePluginPackageCatalogQuota`.
    pub fn validate_plugin_package_catalog_quota(&self, catalog: &PluginCatalog) -> Result<()> {
        let installed = catalog.plugins.iter().filter(|plugin| !plugin.builtin).count() as i64;
        if installed > self.plugin_package_max_installed() {
            return Err(anyhow!("installed plugin limit exceeded: final={installed} limit={}", self.plugin_package_max_installed()));
        }
        Ok(())
    }
}

/// Go `pluginPackageHistoryQuotaKey`.
pub fn plugin_package_history_quota_key(plugin_id: &str, history_id: &str) -> String {
    format!("{plugin_id}\0{history_id}")
}

/// Go `measurePluginPackageManagedUsage`: entries and bytes of regular
/// files below each root (a missing root counts nothing); symlinks and
/// special files are refused, and so are more than 262144 entries.
pub fn measure_plugin_package_managed_usage(roots: &[&str]) -> Result<PluginPackageDiskUsage> {
    let mut usage = PluginPackageDiskUsage::default();
    for root in roots {
        let info = match std::fs::symlink_metadata(root) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(crate::plugin_package_trust::path_error("lstat", root, err)),
            Ok(info) => info,
        };
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(anyhow!("plugin managed root {root} must be a regular directory"));
        }
        measure_tree(root, &mut usage)?;
    }
    Ok(usage)
}

/// Go's `filepath.WalkDir` of `measurePluginPackageManagedUsage` (lexical
/// order).
fn measure_tree(dir: &str, usage: &mut PluginPackageDiskUsage) -> Result<()> {
    for entry in read_dir_sorted(dir)? {
        let path = filepath_join(dir, &entry.name);
        usage.entries += 1;
        if usage.entries > PLUGIN_PACKAGE_MANAGED_MAX_ENTRIES {
            return Err(anyhow!("plugin managed state contains more than {PLUGIN_PACKAGE_MANAGED_MAX_ENTRIES} entries"));
        }
        let info = std::fs::symlink_metadata(&path).map_err(|err| crate::plugin_package_trust::path_error("lstat", &path, err))?;
        if info.file_type().is_symlink() {
            return Err(anyhow!("plugin managed state contains symbolic link {path}"));
        }
        if info.is_dir() {
            measure_tree(&path, usage)?;
            continue;
        }
        if !info.is_file() {
            return Err(anyhow!("plugin managed state contains unsupported file {path}"));
        }
        let size = info.len() as i64;
        if usage.bytes > i64::MAX - size {
            return Err(anyhow!("plugin managed state size overflow"));
        }
        usage.bytes += size;
    }
    Ok(())
}

/// Go `countPluginPackageDirectories`: the directories directly in `root`
/// (a symlink there is an error).
pub fn count_plugin_package_directories(root: &str) -> Result<i64> {
    let entries = match read_dir_sorted(root) {
        Ok(entries) => entries,
        Err(err) if plugin_package_error_is_not_exist(&err) => return Ok(0),
        Err(err) => return Err(err),
    };
    let mut count = 0;
    for entry in entries {
        if entry.is_symlink {
            return Err(anyhow!("plugin managed root contains symbolic link {}", filepath_join(root, &entry.name)));
        }
        if entry.is_dir {
            count += 1;
        }
    }
    Ok(count)
}

/// Go `pluginPackageNow` (a variable tests could replace; none does).
pub fn plugin_package_now() -> GoTime {
    GoTime::now()
}

#[cfg(test)]
mod tests;
