//! Package state across implementations: the Rust half of
//! tests/gocompat/plugin_package_interop_test.go.txt. One ignored test runs
//! one step of one scenario, driven by environment variables
//! (VEER_TEST_PACKAGE_STATE, _STEP write|recover, _SCENARIO, _RESULT), so a
//! driver can let Go write a state and Rust recover it and the other way
//! round, and compare the masked dumps of the four pairings. The packages
//! are the ones Go built (tests/fixtures/plugin_package/stage-archives.json),
//! so both writers produce the same archives.

use std::collections::BTreeMap;
use std::sync::Arc;

use sha2::Digest;
use veer_gocompat::json::{self, GoSlice, GoValue, RawJson};

use super::test_support::plugin_package_provenance_for_test;
use super::*;
use crate::model::Config;
use crate::plugin_control_runtime::pending::filepath_join;
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_package_apply::{clean_path, plugin_package_history_id};
use crate::plugin_package_batch::{PLUGIN_PACKAGE_BATCH_PHASE_PREPARED, PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING};
use crate::plugin_package_trust_rotation::{PluginTrustRotationJournal, PLUGIN_TRUST_ROTATION_FORMAT_VERSION};
use crate::plugin_package_types::*;

const ARCHIVES: &str = include_str!("../../tests/fixtures/plugin_package/stage-archives.json");
const INTEROP_TIME: &str = "2026-01-01T00:00:00Z";

fn rename(from: &str, to: &str) {
    std::fs::rename(from, to).unwrap_or_else(|err| panic!("rename {from} {to}: {err}"));
}

/// One step of one scenario (see the Go file for the list).
#[test]
#[ignore = "driven by VEER_TEST_PACKAGE_* (the package interop driver)"]
fn riir_package_state_interop() {
    let (Ok(dir), Ok(step), Ok(scenario)) =
        (std::env::var("VEER_TEST_PACKAGE_STATE"), std::env::var("VEER_TEST_PACKAGE_STEP"), std::env::var("VEER_TEST_PACKAGE_SCENARIO"))
    else {
        return;
    };
    let dir = clean_path(&dir);
    let archives: BTreeMap<String, GoValue> = json::from_slice(ARCHIVES.as_bytes()).expect("archives");
    let archive = |name: &str| -> Vec<u8> {
        let value = archives.get(name).and_then(|value| value.as_str()).unwrap_or_else(|| panic!("archive {name}"));
        veer_gocompat::base64::decode_string(value).expect("archive base64")
    };
    let db = veer_store::init_db(&filepath_join(&dir, "veer.db")).expect("init db");
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: filepath_join(&dir, "plugins"), ..Default::default() }));
    let mut manager = new_plugin_package_manager(Some(cfg.clone()), Some(db.clone()), None).unwrap_or_else(|err| panic!("newPluginPackageManager: {err:#}"));
    let install = |manager: &PluginPackageManager<'_>, name: &str| {
        let stage = manager.stage(&mut &archive(name)[..]).unwrap_or_else(|err| panic!("stage {name}: {err:#}"));
        manager
            .apply_stage(&PluginPackageApplyRequest {
                stage_id: stage.id.clone(),
                approved_privilege_digest: stage.privilege_digest.clone(),
                approve_unsigned: true,
                ..Default::default()
            })
            .unwrap_or_else(|err| panic!("apply {name}: {err:#}"))
    };
    let provenance = |plugin_id: &str, version: &str, digest: &str| plugin_package_provenance_for_test(plugin_id, version, digest);
    let (scenario, phase) = if let Some(phase) = scenario.strip_prefix("tx_") {
        ("tx".to_string(), phase.to_string())
    } else if let Some(phase) = scenario.strip_prefix("batch_") {
        ("batch".to_string(), phase.to_string())
    } else {
        (scenario.clone(), String::new())
    };
    if step == "write" {
        match scenario.as_str() {
            "probation_update" => {
                install(&manager, "interop/a#0");
                install(&manager, "interop/a");
            }
            "stage_apply" => {
                manager.stage(&mut &archive("interop/a#0")[..]).expect("stage");
            }
            "tx" => {
                manager.set_suppress_probation(true);
                install(&manager, "interop/a#0");
                manager.apply_plugin_package_provenance("interop_a", Some(&provenance("interop_a", "1.0.0", "a")), INTEROP_TIME).unwrap();
                let mut stage = manager.stage(&mut &archive("interop/a")[..]).expect("stage");
                stage.provenance = Some(Box::new(provenance("interop_a", "2.0.0", "b")));
                let current = manager.load_current_plugin("interop_a").expect("current").expect("installed");
                let mut tx = manager.prepare_install_transaction(&stage, Some(&current)).expect("prepare");
                match phase.as_str() {
                    "old_moved" => rename(&tx.target_dir, &tx.backup_dir),
                    "new_moved" | "runtime_prepared" | "runtime_applied" => {
                        rename(&tx.target_dir, &tx.backup_dir);
                        rename(&tx.candidate_dir, &tx.target_dir);
                    }
                    _ => {}
                }
                tx.phase = phase.clone();
                manager.write_transaction(&tx).expect("write transaction");
                manager.apply_plugin_package_provenance("interop_a", tx.candidate_provenance.as_deref(), &tx.created_at).unwrap();
            }
            "batch" => {
                manager.set_suppress_probation(true);
                install(&manager, "interop/a#0");
                install(&manager, "interop/b#0");
                for id in ["interop_a", "interop_b"] {
                    manager.apply_plugin_package_provenance(id, Some(&provenance(id, "1.0.0", "a")), INTEROP_TIME).unwrap();
                }
                let mut requests = GoSlice::new();
                for name in ["interop/a", "interop/b"] {
                    let stage = manager.stage_with_deferred_relationships(&mut &archive(name)[..], true).expect("stage");
                    requests.push(PluginPackageApplyRequest {
                        stage_id: stage.id.clone(),
                        approve_unsigned: true,
                        approved_privilege_digest: stage.privilege_digest.clone(),
                        ..Default::default()
                    });
                }
                let mut candidates = manager.validate_plugin_package_batch_request(&PluginPackageBatchApplyRequest { stages: requests }).expect("validate");
                for candidate in candidates.iter_mut() {
                    let id = candidate.stage.plugin_id.clone();
                    candidate.stage.provenance = Some(Box::new(provenance(&id, "2.0.0", "b")));
                }
                let mut tx = manager.prepare_plugin_package_batch_transaction(&candidates).expect("prepare");
                if phase != PLUGIN_PACKAGE_BATCH_PHASE_PREPARED {
                    let limit = if phase == PLUGIN_PACKAGE_BATCH_PHASE_SOURCES_APPLYING { 1 } else { tx.items.len() };
                    for item in tx.items[..limit].iter() {
                        rename(&item.target_dir, &item.backup_dir);
                        rename(&item.candidate_dir, &item.target_dir);
                    }
                }
                tx.phase = phase.clone();
                manager.write_plugin_package_batch_transaction(&tx).expect("write batch");
                manager.apply_plugin_package_batch_provenance(&tx, true).expect("provenance");
            }
            "group_probation" => {
                manager.set_suppress_probation(true);
                install(&manager, "interop/a#0");
                install(&manager, "interop/b#0");
                manager.set_suppress_probation(false);
                let mut requests = GoSlice::new();
                for name in ["interop/a", "interop/b"] {
                    let stage = manager.stage_with_deferred_relationships(&mut &archive(name)[..], true).expect("stage");
                    requests.push(PluginPackageApplyRequest {
                        stage_id: stage.id.clone(),
                        approve_unsigned: true,
                        approved_privilege_digest: stage.privilege_digest.clone(),
                        ..Default::default()
                    });
                }
                manager.runtime_apply_batch = Some(Box::new(|_| Ok(true)));
                manager.apply_batch(&PluginPackageBatchApplyRequest { stages: requests }).expect("batch");
            }
            "trust_rotation" => {
                let seed_key = |seed: &str| {
                    use ring::signature::KeyPair;
                    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&hex_decode(&seed.repeat(32)).unwrap()).unwrap();
                    pair.public_key().as_ref().to_vec()
                };
                let old_public = seed_key("0a");
                let old_key = manager
                    .add_trust_key(&PluginTrustKeyRequest { name: "Old".into(), public_key: veer_gocompat::base64::encode_to_string(&old_public), ..Default::default() })
                    .expect("trust");
                manager.stage(&mut &archive("interop/signed")[..]).expect("stage signed");
                let new_public = seed_key("0b");
                let journal = PluginTrustRotationJournal {
                    format_version: PLUGIN_TRUST_ROTATION_FORMAT_VERSION,
                    id: "c".repeat(32),
                    old_key_id: old_key.id.clone(),
                    new_key: PluginTrustKey {
                        id: plugin_trust_key_id(&new_public),
                        name: "New".into(),
                        public_key: veer_gocompat::base64::encode_to_string(&new_public),
                        status: PLUGIN_TRUST_STATUS_ACTIVE.into(),
                        created_at: INTEROP_TIME.into(),
                        ..Default::default()
                    },
                    created_at: INTEROP_TIME.into(),
                    revoked_at: INTEROP_TIME.into(),
                };
                write_plugin_package_json_atomic(&manager.state_path(&["trust-rotations", &format!("{}.json", journal.id)]), &journal, false).unwrap();
            }
            "uninstall_purge" => {
                manager.set_suppress_probation(true);
                install(&manager, "interop/a#0");
                manager.apply_plugin_package_provenance("interop_a", Some(&provenance("interop_a", "1.0.0", "d")), INTEROP_TIME).unwrap();
                veer_store::add_plugin_record(
                    &db,
                    &veer_store::PluginRecord {
                        plugin_id: "interop_a".into(),
                        resource_id: "settings".into(),
                        record_key: "default".into(),
                        data_json: r#"{"v":1}"#.into(),
                        enabled: true,
                        ..Default::default()
                    },
                )
                .unwrap();
                let blobs = crate::plugin_blob_store::new_plugin_blob_store(Some(&cfg)).expect("blob store");
                blobs.put("interop_a", "generation-a", "state", b"persistent", "").expect("put");
                blobs.close().expect("close");
                let previous = manager.load_plugin_package_provenance("interop_a").expect("provenance");
                let current = manager.load_current_plugin("interop_a").expect("current").expect("installed");
                let tx_id = new_plugin_package_id().unwrap();
                let tx_dir = manager.state_path(&["transactions", &tx_id]);
                std::fs::create_dir(&tx_dir).unwrap();
                let (_, privilege_digest) = crate::plugin_package_stage::plugin_privilege_summary(&current);
                let fingerprint = crate::plugin_package_stage::plugin_directory_fingerprint(&filepath_join(&manager.plugins_root, "interop_a")).unwrap();
                let created_at = veer_gocompat::time::GoTime::parse(veer_gocompat::time::RFC3339_NANO, INTEROP_TIME).unwrap();
                let tx = PluginPackageTransaction {
                    id: tx_id.clone(),
                    history_id: plugin_package_history_id(&created_at, &tx_id),
                    operation: "uninstall".into(),
                    plugin_id: "interop_a".into(),
                    previous_version: current.version().to_string(),
                    previous_privilege_digest: privilege_digest,
                    previous_fingerprint: fingerprint,
                    phase: "runtime_applied".into(),
                    target_dir: filepath_join(&manager.plugins_root, "interop_a"),
                    backup_dir: filepath_join(&tx_dir, "backup"),
                    purge_data: true,
                    created_at: INTEROP_TIME.into(),
                    previous_provenance: previous,
                    ..Default::default()
                };
                rename(&tx.target_dir, &tx.backup_dir);
                manager.write_transaction(&tx).expect("write transaction");
            }
            "startup_unclean" => {
                manager.runtime_apply = Some(Box::new(|_| Ok(true)));
                install(&manager, "interop/a#0");
            }
            other => panic!("unknown scenario {other:?}"),
        }
        drop(manager);
        let _ = db.close();
        return;
    }

    match scenario.as_str() {
        "probation_update" | "group_probation" => {
            let records = manager.list_probations().expect("probations");
            assert!(!records.is_empty(), "no probations");
            manager.recover_plugin_package_probation(&records[0], "interop failure", "test").unwrap_or_else(|err| panic!("recover probation: {err:#}"));
        }
        "stage_apply" | "trust_rotation" => {
            let entries = read_dir_sorted(&manager.state_path(&["staging"])).expect("staging");
            assert_eq!(entries.len(), 1, "staging");
            let stage = manager.load_stage(&entries[0].name).unwrap_or_else(|err| panic!("LoadStage: {err:#}"));
            manager
                .apply_stage(&PluginPackageApplyRequest {
                    stage_id: stage.id.clone(),
                    approved_privilege_digest: stage.privilege_digest.clone(),
                    approve_unsigned: true,
                    approve_publisher: true,
                    ..Default::default()
                })
                .unwrap_or_else(|err| panic!("ApplyStage: {err:#}"));
        }
        "startup_unclean" => {
            for i in 0..PLUGIN_PACKAGE_PROBATION_BOOTS {
                recover_plugin_package_state_if_present(&cfg, &db).unwrap_or_else(|err| panic!("recover start {i}: {err:#}"));
            }
        }
        _ => {}
    }
    manager.runtime_apply = None;
    let result = std::env::var("VEER_TEST_PACKAGE_RESULT").expect("VEER_TEST_PACKAGE_RESULT");
    std::fs::write(result, dump_state(&dir, &db)).expect("write result");
    drop(manager);
    let _ = db.close();
}

/// Go `riirPkgMaskStateText`.
fn mask_state_text(value: &str, root: &str) -> String {
    let value = value.replace(root, "@ROOT@");
    let value = regex::Regex::new(r"[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[0-9a-f]{8}").unwrap().replace_all(&value, "<history>").into_owned();
    regex::Regex::new(r"[0-9a-f]+")
        .unwrap()
        .replace_all(&value, |caps: &regex::Captures<'_>| if caps[0].len() == 32 { "<id>".to_string() } else { caps[0].to_string() })
        .into_owned()
}

const TIME_FIELDS: &[&str] = &["created_at", "expires_at", "started_at", "revoked_at", "applied_at", "last_failure_at", "next_recovery_at"];

/// Go `riirPkgMaskStateValue`.
fn mask_state_value(value: GoValue, root: &str, key: &str) -> GoValue {
    match value {
        GoValue::Object(map) => GoValue::Object(
            map.into_iter()
                .map(|(k, v)| {
                    let masked = mask_state_value(v, root, &k);
                    (k, masked)
                })
                .collect(),
        ),
        GoValue::Array(items) => GoValue::Array(items.into_iter().map(|item| mask_state_value(item, root, key)).collect()),
        GoValue::String(text) => {
            if TIME_FIELDS.contains(&key) && !text.is_empty() {
                return GoValue::String("<time>".into());
            }
            GoValue::String(mask_state_text(&text, root))
        }
        other => other,
    }
}

fn walk(dir: &str, path: &str, files: &mut Vec<String>) {
    let rel = path.strip_prefix(dir).unwrap_or(path).trim_start_matches(['/', '\\']).replace('\\', "/");
    let mut item: BTreeMap<String, GoValue> = BTreeMap::new();
    item.insert("path".into(), GoValue::String(mask_state_text(&rel, dir)));
    let info = std::fs::symlink_metadata(path).unwrap_or_else(|err| panic!("walk {path}: {err}"));
    if info.is_dir() {
        item.insert("type".into(), GoValue::String("dir".into()));
        files.push(String::from_utf8(json::marshal(&GoValue::Object(item)).unwrap()).unwrap());
        let mut entries: Vec<String> = std::fs::read_dir(path).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        entries.sort();
        for name in entries {
            walk(dir, &filepath_join(path, &name), files);
        }
        return;
    }
    let data = std::fs::read(path).unwrap();
    item.insert("type".into(), GoValue::String("file".into()));
    match (path.ends_with(".json"), json::from_slice::<GoValue>(&data)) {
        (true, Ok(decoded)) => {
            item.insert("json".into(), mask_state_value(decoded, dir, ""));
        }
        _ => {
            item.insert("sha256".into(), GoValue::String(hex_encode(&sha2::Sha256::digest(&data))));
        }
    }
    files.push(String::from_utf8(json::marshal(&GoValue::Object(item)).unwrap()).unwrap());
}

/// Go `riirPkgDumpState`.
fn dump_state(dir: &str, db: &veer_store::Db) -> Vec<u8> {
    let mut files = Vec::new();
    for root in ["plugins", "plugins.veer-state"] {
        let path = filepath_join(dir, root);
        if std::fs::symlink_metadata(&path).is_ok() {
            walk(dir, &path, &mut files);
        }
    }
    files.sort();
    let files: Vec<GoValue> = files.into_iter().map(|item| GoValue::Raw(RawJson::from(item))).collect();
    let text = |value: String| GoValue::String(mask_state_text(&value, dir));
    let states = veer_store::query_rows(db, "SELECT plugin_id, enabled FROM plugin_states ORDER BY plugin_id", &[], |row| {
        Ok(GoValue::Array(vec![text(row.string(0)?), GoValue::Int(row.int64(1)?)]))
    })
    .unwrap();
    let records = veer_store::query_rows(
        db,
        "SELECT plugin_id, resource_id, record_key, data_json, enabled FROM plugin_records ORDER BY plugin_id, resource_id, record_key",
        &[],
        |row| {
            Ok(GoValue::Array(vec![text(row.string(0)?), text(row.string(1)?), text(row.string(2)?), text(row.string(3)?), GoValue::Int(row.int64(4)?)]))
        },
    )
    .unwrap();
    let audit = veer_store::query_rows(db, "SELECT plugin_id, operation, actor, outcome, details_json FROM plugin_audit_logs ORDER BY id", &[], |row| {
        let details = mask_state_text(&row.string(4)?, dir);
        let details = json::from_slice::<GoValue>(details.as_bytes()).map(|value| mask_state_value(value, dir, "")).unwrap_or(GoValue::Nil);
        Ok(GoValue::Array(vec![text(row.string(0)?), text(row.string(1)?), text(row.string(2)?), text(row.string(3)?), details]))
    })
    .unwrap();
    let dump = GoValue::Object(BTreeMap::from([
        ("files".to_string(), GoValue::Array(files)),
        ("states".to_string(), GoValue::Array(states)),
        ("records".to_string(), GoValue::Array(records)),
        ("audit".to_string(), GoValue::Array(audit)),
    ]));
    let mut data = json::marshal_indent(&dump, "", " ").unwrap();
    data.push(b'\n');
    data
}
