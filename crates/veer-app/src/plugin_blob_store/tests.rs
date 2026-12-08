//! Ports of plugin_blob_store_test.go.

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::db::test_support::{open_test_db, TempDir};
use crate::model::{LoadedPlugin, PluginAction, PluginControl, PluginResourceLimitConfig};
use crate::plugin_control_runtime::test_support::*;

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn config(plugins_dir: &Path) -> Config {
    plugins_enabled_test_config(Config { plugins_dir: plugins_dir.to_string_lossy().into_owned(), ..Default::default() })
}

fn err_text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

/// Go TestPluginBlobStoreAtomicLifecycleAndPersistence.
#[test]
fn atomic_lifecycle_and_persistence() {
    let dir = TempDir::new();
    let cfg = config(&dir.0.join("plugins"));
    let store = new_plugin_blob_store(Some(&cfg)).unwrap();
    let first = store.put("blob_plugin", "generation-a", "cache", &[1, 2, 3], "").unwrap();
    assert!(first.bytes == 3 && first.sha256 == sha256_hex(&[1, 2, 3]), "first blob = {first:?}");
    let read = store.read("blob_plugin", "cache", 1, 1).unwrap();
    assert!(read.data == [2] && !read.eof, "Read(partial) = {read:?}");
    let read = store.read("blob_plugin", "cache", 2, 64).unwrap();
    assert!(read.data == [3] && read.eof, "Read(final) = {read:?}");
    let second = store.put("blob_plugin", "generation-a", "cache", &[0xaa], "").unwrap();
    assert!(second.created_at == first.created_at && second.bytes == 1 && second.sha256 == sha256_hex(&[0xaa]), "replacement blob = {second:?}, first = {first:?}");
    let listed = store.list("blob_plugin", "", 100).unwrap();
    assert!(listed.len() == 1 && listed[0].key == "cache", "List() = {listed:?}");
    store.verify("blob_plugin", "cache").unwrap();
    store.close().unwrap();

    let reopened = new_plugin_blob_store(Some(&cfg)).unwrap();
    let stat = reopened.stat("blob_plugin", "cache").unwrap();
    assert_eq!(stat.sha256, second.sha256);
    assert!(reopened.delete("blob_plugin", "cache").unwrap());
    let err = reopened.stat("blob_plugin", "cache").unwrap_err();
    assert!(plugin_blob_error_is_not_exist(&err), "Stat(deleted) error = {err:#}");
    assert!(!reopened.delete("blob_plugin", "cache").unwrap(), "a second delete finds nothing");
    reopened.close().unwrap();
}

/// Go TestPluginBlobStoreChunkedUploadIntegrityAndGenerationIsolation.
#[test]
fn chunked_upload_integrity_and_generation_isolation() {
    let dir = TempDir::new();
    let store = new_plugin_blob_store(Some(&config(&dir.0.join("plugins")))).unwrap();
    let payload = b"abcdef";
    let upload = store.begin("blob_plugin", "generation-a", "routes", payload.len() as i64, &sha256_hex(payload)).unwrap();
    let err = store.write("blob_plugin", "generation-a", &upload.upload_id, 1, &payload[..3]).unwrap_err();
    assert!(err_text(&err).contains("next offset 0"), "Write(wrong offset) error = {err:#}");
    let err = store.write("blob_plugin", "generation-b", &upload.upload_id, 0, &payload[..3]).unwrap_err();
    assert!(plugin_blob_error_is_not_exist(&err), "cross-generation Write() error = {err:#}");
    store.write("blob_plugin", "generation-a", &upload.upload_id, 0, &payload[..3]).unwrap();
    store.write("blob_plugin", "generation-a", &upload.upload_id, 3, &payload[3..]).unwrap();
    let info = store.commit("blob_plugin", "generation-a", &upload.upload_id).unwrap();
    assert!(info.bytes == payload.len() as i64 && info.sha256 == sha256_hex(payload), "Commit() = {info:?}");

    let bad = store.begin("blob_plugin", "generation-a", "bad", 1, &"0".repeat(64)).unwrap();
    store.write("blob_plugin", "generation-a", &bad.upload_id, 0, &[1]).unwrap();
    let err = store.commit("blob_plugin", "generation-a", &bad.upload_id).unwrap_err();
    assert!(err_text(&err).contains("does not match expected"), "Commit(bad digest) error = {err:#}");
    assert_eq!(store.abort_generation("blob_plugin", "generation-a"), 1);
    store.close().unwrap();
}

/// Go TestPluginBlobStoreEnforcesObjectTemporaryAndCountQuotas.
#[test]
fn enforces_object_temporary_and_count_quotas() {
    let dir = TempDir::new();
    let mut cfg = config(&dir.0.join("plugins"));
    cfg.plugins_resource_limits = PluginResourceLimitConfig { blob_objects_per_plugin: 1, blob_object_mb: 1, plugin_blob_mb: 1, global_blob_mb: 1, ..Default::default() };
    let store = new_plugin_blob_store(Some(&cfg)).unwrap();
    assert!(store.begin("blob_plugin", "generation-a", "too_large", (1 << 20) + 1, "").is_err(), "Begin() accepted an object above blob_object_mb");
    store.put("blob_plugin", "generation-a", "one", &[1], "").unwrap();
    let err = store.put("blob_plugin", "generation-a", "two", &[2], "").unwrap_err();
    assert!(err_text(&err).contains("quota"), "Put(second object) error = {err:#}");
    let first = store.begin("temp_plugin", "generation-a", "one", 0, "").unwrap();
    store.write("temp_plugin", "generation-a", &first.upload_id, 0, &vec![0; 1 << 20]).unwrap();
    let second = store.begin("temp_plugin", "generation-a", "two", 0, "").unwrap();
    let err = store.write("temp_plugin", "generation-a", &second.upload_id, 0, &[1]).unwrap_err();
    assert!(err_text(&err).contains("temporary quota"), "Write(over temporary quota) error = {err:#}");
    store.close().unwrap();
}

/// Go TestPluginBlobStoreBackupIncludesCommittedDataAndSkipsUploads.
#[test]
fn backup_includes_committed_data_and_skips_uploads() {
    let root = TempDir::new();
    let plugins_dir = root.0.join("plugins");
    let store = new_plugin_blob_store(Some(&config(&plugins_dir))).unwrap();
    store.put("blob_plugin", "generation-a", "committed", b"ok", "").unwrap();
    store.begin("blob_plugin", "generation-a", "pending", 0, "").unwrap();
    let database = root.join("snapshot.db");
    std::fs::write(&database, b"database").unwrap();
    let sources = crate::plugin_state_backup::collect_plugin_state_backup_sources(&database, "", &plugins_dir.to_string_lossy()).unwrap();
    let mut found_blob = false;
    for source in &sources {
        assert!(
            !source.archive_path.contains(PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME) && !source.archive_path.ends_with(PLUGIN_BLOB_UPLOAD_SUFFIX),
            "backup includes volatile upload {}",
            source.archive_path
        );
        found_blob |= source.archive_path == "state/blobs/blob_plugin/committed.blob";
    }
    assert!(found_blob, "backup sources do not include committed blob: {:?}", sources.iter().map(|source| &source.archive_path).collect::<Vec<_>>());
    store.close().unwrap();
}

/// Go `pluginBlobRawHeaderForTest`.
fn raw_header(data: &str) -> Vec<u8> {
    let mut out = vec![0u8; PLUGIN_BLOB_HEADER_BYTES];
    out[..8].copy_from_slice(&PLUGIN_BLOB_MAGIC);
    out[8..12].copy_from_slice(&(data.len() as u32).to_be_bytes());
    out[12..12 + data.len()].copy_from_slice(data.as_bytes());
    out
}

/// Go TestPluginBlobHeaderRejectsMalformedAndTrailingContent.
#[test]
fn header_rejects_malformed_and_trailing_content() {
    let now = GoTime::now().utc().format_rfc3339_nano();
    let header = PluginBlobHeader { format_version: PLUGIN_BLOB_FORMAT_VERSION, key: "state".into(), bytes: 1, sha256: sha256_hex(&[1]), created_at: now.clone(), updated_at: now };
    let valid = encode_plugin_blob_header(&header).unwrap();
    let decoded = decode_plugin_blob_header(&valid, "state", 1024, PLUGIN_BLOB_HEADER_BYTES as i64 + 1).unwrap();
    assert_eq!(json::marshal(&decoded).unwrap(), json::marshal(&header).unwrap());

    let mut bad_magic = valid.clone();
    bad_magic[0] ^= 0xff;
    let mut bad_length = valid.clone();
    bad_length[8..12].copy_from_slice(&(PLUGIN_BLOB_HEADER_BYTES as u32).to_be_bytes());
    let wrong_key = encode_plugin_blob_header(&PluginBlobHeader { key: "other".into(), ..header.clone() }).unwrap();
    let header_json = String::from_utf8(json::marshal(&header).unwrap()).unwrap();
    let unknown_field = raw_header(&format!("{},\"unknown\":true}}", header_json.strip_suffix('}').unwrap()));
    let trailing_json = raw_header(&format!("{header_json} {{}}"));
    for (name, data) in [
        ("short", valid[..PLUGIN_BLOB_HEADER_BYTES - 1].to_vec()),
        ("magic", bad_magic),
        ("length", bad_length),
        ("key", wrong_key),
        ("unknown_field", unknown_field),
        ("trailing_json", trailing_json),
    ] {
        assert!(decode_plugin_blob_header(&data, "state", 1024, PLUGIN_BLOB_HEADER_BYTES as i64 + 1).is_err(), "decodePluginBlobHeader({name}) accepted malformed data");
    }
}

/// Go TestPluginBlobStoreRejectsInvalidOwnersPathsAndSymlinks.
#[test]
fn rejects_invalid_owners_paths_and_symlinks() {
    let dir = TempDir::new();
    let store = new_plugin_blob_store(Some(&config(&dir.0.join("plugins")))).unwrap();
    for (plugin_id, generation, key) in [
        ("../escape", "generation-a", "state"),
        ("veer_core", "generation-a", "state"),
        ("blob_plugin", "", "state"),
        ("blob_plugin", "generation-a", "../state"),
        ("blob_plugin", "generation-a", "nested/state"),
    ] {
        assert!(store.begin(plugin_id, generation, key, 0, "").is_err(), "Begin({plugin_id:?}, {generation:?}, {key:?}) accepted an invalid owner or path");
    }
    store.put("blob_plugin", "generation-a", "state", b"ok", "").unwrap();
    let plugin_dir = Path::new(&store.blob_root).join("blob_plugin");
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(plugin_dir.join("state.blob"), plugin_dir.join("alias.blob"));
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(plugin_dir.join("state.blob"), plugin_dir.join("alias.blob"));
    match linked {
        Err(err) => eprintln!("symbolic links are unavailable in this test environment: {err}"),
        Ok(()) => {
            let err = store.stat("blob_plugin", "alias").unwrap_err();
            assert!(err_text(&err).contains("not a regular blob file"), "Stat(symlink) error = {err:#}");
        }
    }
    store.close().unwrap();
}

/// Go `testPersistentSocketPlugin` for the blob API.
fn blob_plugin(dir: &Path, id: &str, permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_api_version = "v1".into();
    plugin.plugin_manifest_id = id.into();
    plugin.plugin_manifest__name = "Socket Test".into();
    plugin.plugin_manifest__version = "0.1.0".into();
    plugin.plugin_manifest__kind = "control".into();
    plugin.plugin_manifest__stability = crate::plugin_runtime::PLUGIN_STABILITY_STABLE.into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: permissions.iter().map(|value| value.to_string()).collect::<Vec<_>>().into(),
        net_access: vec![crate::model::PluginNetAccess { interfaces: vec!["eth*".to_string()].into(), ..Default::default() }].into(),
        ..Default::default()
    }));
    plugin.status = "active".into();
    plugin.control_main_path = dir.join(id).join("control.js").to_string_lossy().into_owned();
    plugin
}

/// Go TestPluginControlBlobAPIWorksAcrossHandlersAndWorkers.
#[test]
fn control_blob_api_works_across_handlers_and_workers() {
    let db = open_test_db();
    let dir = TempDir::new();
    std::fs::create_dir_all(dir.0.join("blob_control")).unwrap();
    write_plugin_control_script(
        &dir.0,
        "blob_control",
        r#"
exports.onAction = function (ctx) {
  if (ctx.payload.op === 'put') {
    blob.put({key: 'state', payload_hex: '00010203'});
    worker.call('reader', 'readBlob', {});
    return;
  }
  var upload = blob.begin({key: 'chunked', expected_bytes: 3});
  blob.write({upload_id: upload.upload_id, offset: 0, payload_hex: 'aabb'});
  blob.write({upload_id: upload.upload_id, offset: 2, payload_hex: 'cc'});
  blob.commit({upload_id: upload.upload_id});
  kv.set('chunked', blob.read({key: 'chunked', offset: 1, max_bytes: 2}));
};
exports.readBlob = function () {
  var value = blob.read({key: 'state', offset: 1, max_bytes: 2});
  kv.set('worker_read', {payload: value.payload_hex, verified: blob.verify({key: 'state'}).verified});
};
"#,
    );
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let plugin = blob_plugin(&dir.0, "blob_control", &["blob", "kv", "worker"]);
    let action = PluginAction { id: "blob".into(), ..Default::default() };
    rt.apply_action(&plugin, &action, br#"{"op":"put"}"#).unwrap();
    let worker_read: serde_json::Value = serde_json::from_str(&kv_data(&db, "blob_control", "worker_read").expect("worker_read")).unwrap();
    assert!(worker_read["payload"] == "0102" && worker_read["verified"] == true, "worker blob read = {worker_read}");
    rt.apply_action(&plugin, &action, br#"{"op":"chunk"}"#).unwrap();
    let chunked: serde_json::Value = serde_json::from_str(&kv_data(&db, "blob_control", "chunked").expect("chunked")).unwrap();
    assert!(chunked["payload_hex"] == "bbcc" && chunked["eof"] == true, "chunked blob read = {chunked}");
    rt.close_runtime().unwrap();
}

/// Go TestPluginControlUpgradeAbortsOldBlobUploadsAndKeepsCommittedData.
#[test]
fn control_upgrade_aborts_old_blob_uploads_and_keeps_committed_data() {
    let db = open_test_db();
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "blob_upgrade",
        r#"{
  "api_version":"v1",
  "id":"blob_upgrade",
  "name":"Blob Upgrade",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "control":{"main":"control.js","permissions":["blob"]}
}"#,
    );
    let write_version = |version: i64| {
        write_plugin_control_script(
            &dir.0,
            "blob_upgrade",
            &format!(
                r#"
var version = {version};
exports.onUpgradeSnapshot = function () {{ return {{schema_version: 1, version: version}}; }};
exports.onUpgradeRestore = function () {{}};
"#
            ),
        );
    };
    write_version(1);
    let cfg = test_config(&dir.0);
    let runtime = new_test_runtime(&db, &cfg);
    let vm_key = |runtime: &Arc<crate::plugin_control_runtime::PluginControlManager>| {
        runtime.mu.lock().control_vms.as_ref().and_then(|vms| vms.get("blob_upgrade").map(|vm| vm.key.clone()))
    };
    let first = runtime.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let state = first.plugins.as_ref().and_then(|plugins| plugins.get("blob_upgrade").cloned()).unwrap_or_default();
    assert!(state.error.is_empty(), "initial blob plugin reconcile = {state:?}");
    let old_key = vm_key(&runtime).filter(|key| !key.is_empty()).expect("initial blob plugin VM was not installed");
    let blobs = runtime.plugin_blob_store_or_create().unwrap();
    let committed = blobs.put("blob_upgrade", &old_key, "committed", b"keep", "").unwrap();
    let upload = blobs.begin("blob_upgrade", &old_key, "pending", 4, "").unwrap();
    blobs.write("blob_upgrade", &old_key, &upload.upload_id, 0, b"pa").unwrap();
    let pending_path = blobs.upload_path_for_test(&upload.upload_id).unwrap();

    write_version(2);
    let second = runtime.reconcile_catalog(&load_plugin_catalog_with_control_registration_and_state_for_test(&cfg, &db));
    let state = second.plugins.as_ref().and_then(|plugins| plugins.get("blob_upgrade").cloned()).unwrap_or_default();
    assert!(state.error.is_empty(), "upgraded blob plugin reconcile = {state:?}");
    let new_key = vm_key(&runtime).expect("upgraded blob plugin VM");
    assert_ne!(new_key, old_key, "upgraded blob plugin VM key");
    let err = blobs.write("blob_upgrade", &old_key, &upload.upload_id, 2, b"rt").unwrap_err();
    assert!(plugin_blob_error_is_not_exist(&err), "old-generation blob upload remained writable: {err:#}");
    assert!(std::fs::symlink_metadata(&pending_path).is_err_and(|err| err.kind() == io::ErrorKind::NotFound), "old-generation blob upload file remained after upgrade");
    let info = blobs.stat("blob_upgrade", "committed").unwrap();
    assert_eq!(info.sha256, committed.sha256, "committed blob after upgrade");
    blobs.put("blob_upgrade", &new_key, "after_upgrade", b"ok", "").unwrap();
    runtime.close_runtime().unwrap();
}
