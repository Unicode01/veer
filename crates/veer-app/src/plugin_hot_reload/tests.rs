//! Port of plugin_catalog_scan_test.go and the hot reload cases of
//! plugin_runtime_test.go (fingerprints, snapshots, update classification,
//! drift detection). The manual apply cases (TestPluginCatalogDriftWaitsForManualApply's
//! second half, TestPluginCatalogManualApply*, TestPluginCatalogSnapshotFailureDisablesExternalPlugins'
//! recovery) run a reconcile pass, which is 3c-10's.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::*;
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, write_plugin_control_script, write_test_plugin, TempDir};

fn test_cfg(dir: &Path) -> Config {
    plugins_enabled_test_config(Config { plugins_dir: dir.to_string_lossy().into_owned(), ..Default::default() })
}

fn fingerprint(cfg: &Config) -> String {
    let (value, err) = build_plugin_catalog_fingerprint(Some(cfg));
    assert!(err.is_none(), "buildPluginCatalogFingerprint error = {err:?}");
    value
}

fn set_mtime(path: &Path, secs: u64, nanos: u32) {
    let time = UNIX_EPOCH + Duration::new(secs, nanos);
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(std::fs::FileTimes::new().set_accessed(time).set_modified(time)).unwrap();
}

fn manifest(id: &str, version: &str) -> String {
    format!(r#"{{"api_version":"v1","id":"{id}","name":"{id}","version":"{version}","kind":"control"}}"#)
}

const HOT_PLUGIN: &str = r#"{
  "api_version": "v1",
  "id": "hot_plugin",
  "name": "Hot Plugin",
  "version": "0.1.0",
  "kind": "control",
  "control": {
    "main": "control.js"
  }
}"#;

/// Go TestPluginCatalogScanCacheRetainsFullContentVerification.
#[test]
fn scan_cache_retains_full_content_verification() {
    let dir = TempDir::new();
    let path = dir.0.as_path().join("control.js");
    let write = |content: &str| {
        std::fs::write(&path, content).unwrap();
        set_mtime(&path, 123, 0);
    };
    write("one");
    let root = dir.0.as_path().to_string_lossy().into_owned();
    let mut cache = PluginCatalogFingerprintCache::default();
    let now = GoTime::now();
    let (first, err) = cache.fingerprint(&root, now.clone(), PluginCatalogScanMode::Auto);
    assert!(err.is_none());
    let (got, err) = cache.fingerprint(&root, now.add(GoDuration::from_secs(1)), PluginCatalogScanMode::Auto);
    assert!(err.is_none() && got == first, "unchanged scan = {got}");
    write("two");
    let (full, err) = build_plugin_directory_fingerprint(&root);
    assert!(err.is_none() && full != first, "uncached candidate validation missed content change");
    let (got, err) = cache.fingerprint(&root, now.add(PLUGIN_CATALOG_FULL_SCAN_EVERY), PluginCatalogScanMode::Auto);
    assert!(err.is_none() && got == full, "periodic verification missed preserved-metadata edit");
    write("longer");
    let (got, err) = cache.fingerprint(&root, now.add(GoDuration(PLUGIN_CATALOG_FULL_SCAN_EVERY.0 + 1_000_000_000)), PluginCatalogScanMode::Auto);
    assert!(err.is_none() && got != full, "metadata change not detected immediately");
    std::fs::remove_file(&path).unwrap();
    let (_, err) = cache.fingerprint(&root, now.add(GoDuration(PLUGIN_CATALOG_FULL_SCAN_EVERY.0 + 2_000_000_000)), PluginCatalogScanMode::Auto);
    assert!(err.is_none());
    assert!(cache.files.is_empty(), "removed file retained in cache");
}

#[test]
fn scan_cache_trusts_stat_only_when_asked() {
    let dir = TempDir::new();
    let path = dir.0.as_path().join("control.js");
    std::fs::write(&path, "one").unwrap();
    set_mtime(&path, 123, 0);
    let root = dir.0.as_path().to_string_lossy().into_owned();
    let mut cache = PluginCatalogFingerprintCache::default();
    let now = GoTime::now();
    let (first, _) = cache.fingerprint(&root, now.clone(), PluginCatalogScanMode::Auto);
    std::fs::write(&path, "two").unwrap();
    set_mtime(&path, 123, 0);
    // A watched tree's safety scan trusts size and mtime, even when a full
    // scan is due; a watched change hashes everything.
    let (trusted, _) = cache.fingerprint(&root, now.add(GoDuration::from_secs(600)), PluginCatalogScanMode::TrustStat);
    assert_eq!(trusted, first);
    let (full, _) = cache.fingerprint(&root, now.add(GoDuration::from_secs(601)), PluginCatalogScanMode::Full);
    assert_ne!(full, first);
}

/// Go TestPluginCatalogScanDoesNotBlockMonitorAndCoalesces.
#[test]
fn scan_does_not_block_monitor_and_coalesces() {
    let dir = TempDir::new();
    let pm = Arc::new(ProcessManager { cfg: Some(Arc::new(test_cfg(dir.0.as_path()))), ..ProcessManager::bare() });
    let update = pm.plugin_catalog_update.lock();
    pm.start_plugin_catalog_drift_check();
    pm.start_plugin_catalog_drift_check();
    let running = {
        let mut st = pm.state.lock();
        st.shutting_down = true;
        st.plugin_catalog.plugin_catalog_scan_running
    };
    drop(update);
    assert!(running, "background scan was not reserved");
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (running, checked) = {
            let st = pm.state.lock();
            (st.plugin_catalog.plugin_catalog_scan_running, !st.plugin_catalog.plugin_catalog_check_at.is_zero())
        };
        if !running {
            assert!(!checked, "scan published results after shutdown");
            break;
        }
        assert!(Instant::now() < deadline, "background scan did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Go TestPluginCatalogFingerprintDetectsPluginFileChanges.
#[test]
fn fingerprint_detects_plugin_file_changes() {
    let dir = TempDir::new();
    let cfg = test_cfg(dir.0.as_path());
    let initial = fingerprint(&cfg);
    write_test_plugin(dir.0.as_path(), "hot_plugin", HOT_PLUGIN);
    let added = fingerprint(&cfg);
    assert_ne!(added, initial, "plugin catalog fingerprint did not change after adding plugin");
    std::fs::write(dir.0.as_path().join("hot_plugin").join("control.js"), "exports.onReconcile = function () { return 'changed'; };\n").unwrap();
    let modified = fingerprint(&cfg);
    assert_ne!(modified, added, "plugin catalog fingerprint did not change after modifying plugin control script");
    std::fs::remove_dir_all(dir.0.as_path().join("hot_plugin")).unwrap();
    let removed = fingerprint(&cfg);
    assert_ne!(removed, modified, "plugin catalog fingerprint did not change after removing plugin");
    assert_eq!(removed, initial);
}

/// Go TestPluginCatalogFingerprintDetectsContentChangesWithPreservedMetadata.
#[test]
fn fingerprint_detects_content_changes_with_preserved_metadata() {
    let dir = TempDir::new();
    let cfg = test_cfg(dir.0.as_path());
    write_test_plugin(dir.0.as_path(), "hot_plugin", HOT_PLUGIN);
    let control = dir.0.as_path().join("hot_plugin").join("control.js");
    std::fs::write(&control, "exports.version = 'one';\n").unwrap();
    set_mtime(&control, 1700000000, 123456789);
    let before = fingerprint(&cfg);
    std::fs::write(&control, "exports.version = 'two';\n").unwrap();
    set_mtime(&control, 1700000000, 123456789);
    let after = fingerprint(&cfg);
    assert_ne!(after, before, "plugin catalog fingerprint did not change after same-size content change with preserved mtime");
}

#[test]
fn fingerprint_of_missing_disabled_and_file_roots() {
    let dir = TempDir::new();
    assert_eq!(build_plugin_catalog_fingerprint(None).0, "plugins-disabled");
    assert_eq!(build_plugin_catalog_fingerprint(Some(&Config::default())).0, "plugins-disabled");
    let missing = dir.0.as_path().join("missing");
    let (value, err) = build_plugin_directory_fingerprint(&missing.to_string_lossy());
    assert!(err.is_none());
    // sha256("root=.\nmissing\n")
    assert_eq!(value, crate::plugin_object::sha256_hex(b"root=.\nmissing\n"));
    let file = dir.0.as_path().join("file");
    std::fs::write(&file, "x").unwrap();
    let (_, err) = build_plugin_directory_fingerprint(&file.to_string_lossy());
    assert_eq!(format!("{:#}", err.unwrap()), format!("plugins_dir {} is not a directory", veer_gocompat::fmt::quote(&file.to_string_lossy())));
    // An empty directory: the root line only.
    let empty = dir.0.as_path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    assert_eq!(build_plugin_directory_fingerprint(&empty.to_string_lossy()).0, crate::plugin_object::sha256_hex(b"root=.\n"));
}

#[test]
fn go_file_mode_strings() {
    assert_eq!(go_file_mode_string(0o644), "-rw-r--r--");
    assert_eq!(go_file_mode_string(GO_MODE_DIR | 0o755), "drwxr-xr-x");
    assert_eq!(go_file_mode_string(GO_MODE_SYMLINK | 0o777), "Lrwxrwxrwx");
    assert_eq!(go_file_mode_string(GO_MODE_DIR | GO_MODE_SETGID | 0o2775 & 0o777), "dgrwxrwxr-x");
    assert_eq!(go_file_mode_string(GO_MODE_DIR | GO_MODE_STICKY | 0o777), "dtrwxrwxrwx");
    assert_eq!(go_file_mode_string(GO_MODE_DEVICE | GO_MODE_CHAR_DEVICE | 0o666), "Dcrw-rw-rw-");
    assert_eq!(go_file_mode_string(0), "----------");
}

/// Go TestPluginCatalogSnapshotPreservesContentFingerprint.
#[cfg_attr(feature = "linked-plugins", ignore = "counts the plugins of the directory alone")]
#[test]
fn snapshot_preserves_content_fingerprint() {
    let dir = TempDir::new();
    write_test_plugin(
        dir.0.as_path(),
        "snapshot_plugin",
        r#"{"api_version":"v1","id":"snapshot_plugin","name":"Snapshot Plugin","version":"1.0.0","kind":"control","control":{"main":"control.js"}}"#,
    );
    write_plugin_control_script(dir.0.as_path(), "snapshot_plugin", "exports.onReconcile = function () {};");
    let cfg = test_cfg(dir.0.as_path());
    let source = fingerprint(&cfg);
    let (snapshot_dir, candidate, err) = snapshot_plugin_catalog_directory(Some(&cfg));
    assert!(err.is_none(), "snapshotPluginCatalogDirectory() error = {err:?}");
    let snapshot = fingerprint(&test_cfg(Path::new(&snapshot_dir)));
    if source != snapshot {
        let a = plugin_directory_fingerprint_lines(&dir.0.to_string_lossy());
        let b = plugin_directory_fingerprint_lines(&snapshot_dir);
        let _ = remove_plugin_catalog_snapshot(&snapshot_dir);
        panic!("source lines {a:#?}
snapshot lines {b:#?}");
    }
    let _ = remove_plugin_catalog_snapshot(&snapshot_dir);
    assert!(source == candidate && source == snapshot, "fingerprints source/candidate/snapshot = {source}/{candidate}/{snapshot}, want equal");
    assert!(!Path::new(&snapshot_dir).exists(), "snapshot was not removed");
}

#[test]
fn remove_snapshot_refuses_other_directories() {
    let dir = TempDir::new();
    let outside = dir.0.as_path().join(format!("{PLUGIN_CATALOG_SNAPSHOT_PREFIX}x"));
    std::fs::create_dir(&outside).unwrap();
    let in_temp = outside.starts_with(std::env::temp_dir());
    let result = remove_plugin_catalog_snapshot(&outside.to_string_lossy());
    if !in_temp {
        assert_eq!(format!("{:#}", result.unwrap_err()), "refuse to remove plugin snapshot outside temporary directory");
        assert!(outside.exists());
    }
    // Not a snapshot name: nothing happens.
    let other = dir.0.as_path().join("other");
    std::fs::create_dir(&other).unwrap();
    remove_plugin_catalog_snapshot(&other.to_string_lossy()).unwrap();
    assert!(other.exists());
}

/// Go TestPluginCatalogSnapshotFailureDisablesExternalPlugins (the failure;
/// the recovering manual apply is 3c-10's reconcile).
#[test]
fn snapshot_failure_disables_external_plugins() {
    let dir = TempDir::new();
    let root = dir.0.as_path().join("plugins-not-directory");
    std::fs::write(&root, "not a directory").unwrap();
    let cfg = test_cfg(&root);
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let pm = ProcessManager { cfg: Some(Arc::new(cfg.clone())), db: Some((*db).clone()), ..ProcessManager::bare() };
    pm.initialize_plugin_catalog_snapshot();
    let status = pm.snapshot_plugin_catalog_hot_reload_status();
    assert!(
        status.last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR && !status.last_check_error.is_empty(),
        "hot reload status = {status:?}, want snapshot error"
    );
    let (runtime_cfg, source_dir) = pm.applied_plugin_catalog_config(Some(&cfg));
    assert!(!runtime_cfg.plugins_enabled() && !runtime_cfg.plugins_dataplane_enabled(), "runtime plugin settings are not fail-closed");
    assert_eq!(source_dir, root.to_string_lossy());
    pm.cleanup_plugin_catalog_snapshot();
}

/// Go TestPluginCatalogUpdatesBetweenDirsClassifiesChanges.
#[test]
fn updates_between_dirs_classify_changes() {
    let applied = TempDir::new();
    let detected = TempDir::new();
    write_test_plugin(applied.0.as_path(), "modified_plugin", &manifest("modified_plugin", "1.0.0"));
    write_test_plugin(applied.0.as_path(), "removed_plugin", &manifest("removed_plugin", "1.0.0"));
    write_test_plugin(applied.0.as_path(), "stable_plugin", &manifest("stable_plugin", "1.0.0"));
    write_test_plugin(detected.0.as_path(), "added_plugin", &manifest("added_plugin", "1.0.0"));
    write_test_plugin(detected.0.as_path(), "modified_plugin", &manifest("modified_plugin", "2.0.0"));
    write_test_plugin(detected.0.as_path(), "stable_plugin", &manifest("stable_plugin", "1.0.0"));
    let updates = plugin_catalog_updates_between_dirs(&applied.0.as_path().to_string_lossy(), &detected.0.as_path().to_string_lossy());
    let changes: Vec<(String, String)> = updates.iter().map(|update| (update.plugin_id.clone(), update.change.clone())).collect();
    assert_eq!(
        changes,
        vec![
            ("added_plugin".to_string(), PLUGIN_CATALOG_UPDATE_ADDED.to_string()),
            ("modified_plugin".to_string(), PLUGIN_CATALOG_UPDATE_MODIFIED.to_string()),
            ("removed_plugin".to_string(), PLUGIN_CATALOG_UPDATE_REMOVED.to_string()),
        ]
    );
    let modified = &updates[1];
    assert_eq!((modified.applied_version.as_str(), modified.detected_version.as_str()), ("1.0.0", "2.0.0"));
    assert_eq!((modified.applied_source.as_str(), modified.detected_source.as_str()), ("modified_plugin", "modified_plugin"));
}

#[test]
fn update_selection_is_normalised() {
    let updates: Vec<PluginCatalogUpdate> =
        ["alpha", "beta"].iter().map(|id| PluginCatalogUpdate { plugin_id: id.to_string(), change: "added".into(), ..Default::default() }).collect();
    let ids = |values: &[&str]| values.iter().map(|value| value.to_string()).collect::<Vec<_>>();
    assert_eq!(normalize_plugin_catalog_update_selection(&ids(&[" Beta ", "alpha", "beta"]), &updates).unwrap(), ids(&["alpha", "beta"]));
    let err = |values: &[&str]| format!("{:#}", normalize_plugin_catalog_update_selection(&ids(values), &updates).unwrap_err());
    assert_eq!(err(&["veer_core"]), r#"invalid plugin update id "veer_core""#);
    assert_eq!(err(&["Bad ID"]), r#"invalid plugin update id "Bad ID""#);
    assert_eq!(err(&["gamma"]), r#"plugin "gamma" has no pending update"#);
    assert_eq!(err(&[]), "select at least one pending plugin update");
}

#[test]
fn direct_child_rejects_escapes() {
    let dir = TempDir::new();
    let root = dir.0.as_path().to_string_lossy().into_owned();
    let child = plugin_catalog_direct_child(&root, "alpha").unwrap();
    assert!(child.ends_with("alpha"));
    for (source, want) in [("", r#"invalid plugin source """#), (".", r#"invalid plugin source ".""#), ("a/b", r#"invalid plugin source "a/b""#)] {
        assert_eq!(format!("{:#}", plugin_catalog_direct_child(&root, source).unwrap_err()), want);
    }
    assert_eq!(format!("{:#}", plugin_catalog_direct_child(&root, "..").unwrap_err()), r#"plugin source ".." escapes catalog root"#);
}

/// The selection merge (Go mergeSelectedPluginCatalogUpdates): only the
/// selected plugins change in the merged snapshot.
#[cfg_attr(feature = "linked-plugins", ignore = "counts the plugins of the directory alone")]
#[test]
fn merge_selected_updates_leaves_the_others() {
    let applied_src = TempDir::new();
    let detected_src = TempDir::new();
    write_test_plugin(applied_src.0.as_path(), "alpha", &manifest("alpha", "1.0.0"));
    write_test_plugin(applied_src.0.as_path(), "beta", &manifest("beta", "1.0.0"));
    write_test_plugin(applied_src.0.as_path(), "gone", &manifest("gone", "1.0.0"));
    write_test_plugin(detected_src.0.as_path(), "alpha", &manifest("alpha", "2.0.0"));
    write_test_plugin(detected_src.0.as_path(), "beta", &manifest("beta", "2.0.0"));
    let (applied, _, err) = snapshot_plugin_catalog_directory(Some(&test_cfg(applied_src.0.as_path())));
    assert!(err.is_none());
    let (detected, _, err) = snapshot_plugin_catalog_directory(Some(&test_cfg(detected_src.0.as_path())));
    assert!(err.is_none());
    let updates = plugin_catalog_updates_between_dirs(&applied, &detected);
    assert_eq!(updates.len(), 3);
    let (merged, fingerprint) = merge_selected_plugin_catalog_updates(&applied, &detected, &updates, &["alpha".to_string(), "gone".to_string()]).unwrap();
    let versions: BTreeMap<String, String> =
        external_plugins_by_source_in_dir(&merged).into_iter().map(|(source, plugin)| (source, plugin.plugin_manifest__version)).collect();
    assert_eq!(versions, [("alpha".to_string(), "2.0.0".to_string()), ("beta".to_string(), "1.0.0".to_string())].into_iter().collect());
    assert_eq!(fingerprint, build_plugin_directory_fingerprint(&merged).0);
    let remaining = plugin_catalog_updates_between_dirs(&merged, &detected);
    assert_eq!(remaining.iter().map(|update| update.plugin_id.as_str()).collect::<Vec<_>>(), vec!["beta"]);
    let err = merge_selected_plugin_catalog_updates("", &detected, &updates, &["alpha".to_string()]).unwrap_err();
    assert_eq!(format!("{err:#}"), "applied plugin catalog snapshot is unavailable; select all pending updates");
    for dir in [applied, detected, merged] {
        remove_plugin_catalog_snapshot(&dir).unwrap();
    }
}

#[test]
fn validation_error_lists_broken_plugins() {
    let mut catalog = PluginCatalog::default();
    let mut broken = LoadedPlugin { plugin_manifest_id: "zeta".into(), status: PLUGIN_STATUS_ERROR.into(), error: " bad ".into(), ..Default::default() };
    catalog.plugins.push(broken.clone());
    broken.plugin_manifest_id = "alpha".into();
    broken.error.clear();
    catalog.plugins.push(broken);
    assert_eq!(format!("{:#}", plugin_catalog_validation_error(&catalog).unwrap_err()), "plugin catalog validation failed: alpha: validation failed; zeta: bad");
    assert!(plugin_catalog_validation_error(&PluginCatalog::default()).is_ok());
    assert_eq!(plugin_catalog_fingerprint_short_hash(" 0123456789abcdef "), "0123456789ab");
    assert_eq!(plugin_catalog_hot_reload_time(&GoTime::default()), "");
}

/// Go TestPluginCatalogDriftWaitsForManualApply (detection; the apply is
/// 3c-10's reconcile).
#[cfg_attr(feature = "linked-plugins", ignore = "counts the plugins of the directory alone")]
#[test]
fn drift_waits_for_manual_apply() {
    let dir = TempDir::new();
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let cfg = test_cfg(dir.0.as_path());
    let pm = ProcessManager { cfg: Some(Arc::new(cfg.clone())), db: Some((*db).clone()), ..ProcessManager::bare() };
    pm.initialize_plugin_catalog_snapshot();
    let status = pm.snapshot_plugin_catalog_hot_reload_status();
    assert!(
        !status.update_available && !status.last_check_at.is_empty() && status.last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_SUCCESS,
        "initial hot reload status = {status:?}"
    );
    assert!(!pm.detect_plugin_catalog_drift(), "drift before plugin directory changes");
    let status = pm.snapshot_plugin_catalog_hot_reload_status();
    assert!(status.last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_UNCHANGED && status.last_check_error.is_empty(), "unchanged status = {status:?}");

    write_test_plugin(dir.0.as_path(), "hot_plugin", HOT_PLUGIN);
    write_plugin_control_script(dir.0.as_path(), "hot_plugin", "\nexports.onReconcile = function () {};\n");
    assert!(pm.detect_plugin_catalog_drift(), "no drift after plugin directory changes");
    assert!(!pm.state.lock().redistribute.redistribute_pending, "redistributePending = true before manual catalog apply");
    let status = pm.snapshot_plugin_catalog_hot_reload_status();
    assert!(
        status.update_available && status.last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_PENDING && status.last_reload_at.is_empty(),
        "changed hot reload status = {status:?}"
    );
    assert!(
        !status.applied_fingerprint.is_empty() && !status.detected_fingerprint.is_empty() && status.applied_fingerprint != status.detected_fingerprint,
        "pending fingerprint fields = {status:?}"
    );
    assert_eq!(status.updates.len(), 1);
    assert_eq!((status.updates[0].plugin_id.as_str(), status.updates[0].change.as_str()), ("hot_plugin", PLUGIN_CATALOG_UPDATE_ADDED));
    // The applied catalog does not show the pending plugin.
    let (catalog, runtime_cfg, source_dir) = pm.plugin_catalog_with_state(Some(&cfg));
    assert!(!catalog.plugins.iter().any(|plugin| plugin.id() == "hot_plugin"), "pending plugin unexpectedly visible in applied catalog");
    assert_ne!(runtime_cfg.plugins_dir, cfg.plugins_dir, "runtime plugin directory is not the private applied snapshot");
    assert_eq!(source_dir, cfg.plugins_dir);
    // A second check with nothing new keeps the update pending, quietly.
    assert!(pm.detect_plugin_catalog_drift());
    pm.cleanup_plugin_catalog_snapshot();
    assert!(!Path::new(&runtime_cfg.plugins_dir).exists(), "applied snapshot left behind");
}

#[test]
fn drift_check_runs_when_due() {
    let dir = TempDir::new();
    let cfg = test_cfg(dir.0.as_path());
    let mut st = PmState::default();
    let now = GoTime::now();
    assert!(!st.should_check_plugin_catalog_drift_locked(None, now.clone()));
    assert!(st.should_check_plugin_catalog_drift_locked(Some(&cfg), now.clone()), "a first check is due");
    st.plugin_catalog.plugin_catalog_check_at = now.clone();
    assert!(!st.should_check_plugin_catalog_drift_locked(Some(&cfg), now.add(GoDuration::from_millis(500))));
    st.plugin_catalog.plugin_catalog_scan_running = true;
    assert!(!st.should_check_plugin_catalog_drift_locked(Some(&cfg), now.add(GoDuration::from_secs(600))), "a running scan is not doubled");
    st.plugin_catalog.plugin_catalog_scan_running = false;
    // Without a healthy watch every interval; with one, the safety scan.
    let due = st.should_check_plugin_catalog_drift_locked(Some(&cfg), now.add(PLUGIN_CATALOG_DRIFT_SAFETY_EVERY));
    assert!(due);
    if let Some(watch) = st.plugin_catalog.plugin_catalog_watch.take() {
        watch.close();
    }
    let _ = SystemTime::now();
}

