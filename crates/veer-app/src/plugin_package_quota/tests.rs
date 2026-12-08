//! Port of plugin_package_quota_test.go.

use veer_gocompat::time::{GoDuration, GoTime, RFC3339_NANO};

use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_package_apply::join_paths;
use crate::plugin_package_stage::PluginPackageStageRecord;
use crate::plugin_package_trust::test_support::*;
use crate::plugin_package_trust::write_plugin_package_json_atomic;
use crate::plugin_package_types::*;

/// Go `writePluginPackageQuotaFile`: a sparse file of `size` bytes.
fn write_plugin_package_quota_file(path: &str, size: u64) {
    std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
    let file = std::fs::OpenOptions::new().write(true).create_new(true).open(path).unwrap();
    file.set_len(size).unwrap();
}

/// Go TestPluginPackageInstalledAndStagingQuotas.
#[test]
fn installed_and_staging_quotas() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_max_installed = 1;
    std::fs::create_dir(filepath_join(&manager.plugins_root, "existing_plugin")).unwrap();
    let err = err_text(&manager.enforce_plugin_package_installed_quota(1));
    assert!(err.contains("installed plugin limit"), "installed quota error = {err}");

    manager.cfg_mut().plugins_max_staged = 1;
    let stage_id = "a".repeat(32);
    let stage_dir = manager.state_path(&["staging", &stage_id]);
    std::fs::create_dir(&stage_dir).unwrap();
    let stage = PluginPackageStage {
        id: stage_id.clone(),
        plugin_id: "existing_plugin".into(),
        expires_at: GoTime::now().add(GoDuration::from_secs(3600)).utc().format(RFC3339_NANO),
        ..Default::default()
    };
    write_plugin_package_json_atomic(&filepath_join(&stage_dir, PLUGIN_PACKAGE_STAGE_METADATA_FILE), &PluginPackageStageRecord { stage, signature: String::new() }, false).unwrap();
    let err = err_text(&manager.enforce_plugin_package_stage_quota());
    assert!(err.contains("staging limit"), "staging quota error = {err}");
}

/// Go TestPluginPackageStorageQuotaPrunesOldUnprotectedHistory.
#[test]
fn storage_quota_prunes_old_unprotected_history() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_storage_limit_mb = 1;
    let plugin_id = "quota_plugin";
    std::fs::create_dir(filepath_join(&manager.plugins_root, plugin_id)).unwrap();
    write_plugin_package_quota_file(&join_paths(&manager.plugins_root, &[plugin_id, "current.bin"]), 96 << 10);
    let histories = [
        ("20260101T010101.000000000Z-aaaaaaaa", "2026-01-01T01:01:01Z"),
        ("20260201T010101.000000000Z-bbbbbbbb", "2026-02-01T01:01:01Z"),
        ("20260301T010101.000000000Z-cccccccc", "2026-03-01T01:01:01Z"),
    ];
    for (id, created_at) in histories {
        let history_dir = manager.state_path(&["history", plugin_id, id]);
        let plugin_dir = filepath_join(&history_dir, "plugin");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        write_plugin_package_quota_file(&filepath_join(&plugin_dir, "payload.bin"), 400 << 10);
        let entry = PluginPackageHistoryEntry {
            id: id.into(),
            plugin_id: plugin_id.into(),
            version: "1.0.0".into(),
            created_at: created_at.into(),
            reason: "quota test".into(),
            ..Default::default()
        };
        write_plugin_package_json_atomic(&filepath_join(&history_dir, PLUGIN_PACKAGE_HISTORY_METADATA_FILE), &entry, false).unwrap();
    }
    let now = GoTime::now().utc();
    let probation = PluginPackageProbation {
        plugin_id: plugin_id.into(),
        version: "2.0.0".into(),
        previous_history_id: histories[0].0.into(),
        created_at: now.format(RFC3339_NANO),
        started_at: now.format(RFC3339_NANO),
        expires_at: now.add(GoDuration::from_secs(3600)).format(RFC3339_NANO),
        ..Default::default()
    };
    write_plugin_package_json_atomic(&manager.state_path(&["probation", &format!("{plugin_id}{PLUGIN_PACKAGE_PROBATION_FILE_SUFFIX}")]), &probation, false).unwrap();

    manager.enforce_plugin_package_storage_quota(96 << 10).expect("enforce quota");
    let exists = |id: &str| std::fs::metadata(manager.state_path(&["history", plugin_id, id])).is_ok();
    assert!(exists(histories[0].0), "probation-protected history was removed");
    assert!(exists(histories[2].0), "newest history was removed");
    assert!(!exists(histories[1].0), "old unprotected history remains");
}

/// Go TestPluginPackageStorageQuotaRejectsWhenNothingCanBePruned.
#[test]
fn storage_quota_rejects_when_nothing_can_be_pruned() {
    let mut manager = new_plugin_package_manager_for_test();
    manager.cfg_mut().plugins_storage_limit_mb = 1;
    write_plugin_package_quota_file(&filepath_join(&manager.plugins_root, "large.bin"), 900 << 10);
    let err = err_text(&manager.enforce_plugin_package_storage_quota(200 << 10));
    assert!(err.contains("storage quota exceeded"), "storage quota error = {err}");
}
