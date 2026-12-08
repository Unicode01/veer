//! Port of plugin_state_map_migration_test.go (JS test plugins with Go's
//! in-memory map controller). plugin_state_map_migration_orchestration_test.go
//! drives `reconcilePluginCatalogForRuntime` (plugin_dataplane.go, 3c-10).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use anyhow::anyhow;

use super::*;
use crate::model::{PluginRuntimeState, PluginEBPFStateMigration};
use crate::plugin_control_ebpf_transaction::{PluginEBPFMapTransactionRequest, PLUGIN_EBPF_MAP_MUTATION_DELETE, PLUGIN_EBPF_MAP_MUTATION_PUT};
use crate::plugin_control_runtime::pending::{
    apply_plugin_runtime_snapshot, PluginEBPFMapScanController, PluginEBPFMapScanEntry, PluginEBPFMapScanRequest, PluginEBPFMapScanResult,
    PluginEBPFMapTransactionController,
};
use crate::plugin_control_runtime::test_support::{open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_control_runtime::{err_plugin_runtime_target_not_loaded, new_plugin_control_manager, PluginControlControllers, PluginEBPFMapController};
use crate::plugin_manifest::pending::PLUGIN_OBJECT_MAP_RESET;
use crate::plugin_resource_migration::test_support::assert_plugin_reconcile_success;

/// Go `pluginStateMigrationMapControllerTest`.
#[derive(Default)]
struct MapControllerTest {
    maps: Mutex<BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>>,
    scan_calls: Mutex<usize>,
    transaction_calls: Mutex<usize>,
    transaction_err: Option<String>,
}

fn map_key(object_id: &str, map_name: &str) -> String {
    format!("{object_id}\x00{map_name}")
}

impl MapControllerTest {
    fn put(&self, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) {
        self.maps.lock().unwrap().entry(map_key(object_id, map_name)).or_default().insert(key.to_vec(), value.to_vec());
    }
}

impl PluginEBPFMapController for MapControllerTest {
    fn get_plugin_map_value(&self, _plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.maps.lock().unwrap().get(&map_key(object_id, map_name)).and_then(|map| map.get(key)).cloned().ok_or_else(err_plugin_runtime_target_not_loaded)
    }
    fn put_plugin_map_value(&self, _plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> anyhow::Result<()> {
        self.put(object_id, map_name, key, value);
        Ok(())
    }
    fn delete_plugin_map_value(&self, _plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> anyhow::Result<()> {
        if let Some(map) = self.maps.lock().unwrap().get_mut(&map_key(object_id, map_name)) {
            map.remove(key);
        }
        Ok(())
    }
    fn clear_plugin_map(&self, _plugin_id: &str, object_id: &str, map_name: &str) -> anyhow::Result<()> {
        self.maps.lock().unwrap().remove(&map_key(object_id, map_name));
        Ok(())
    }
}

impl PluginEBPFMapScanController for MapControllerTest {
    fn scan_plugin_map(&self, _plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> anyhow::Result<PluginEBPFMapScanResult> {
        *self.scan_calls.lock().unwrap() += 1;
        let maps = self.maps.lock().unwrap();
        let empty = BTreeMap::new();
        let records = maps.get(&map_key(object_id, map_name)).unwrap_or(&empty);
        let keys: Vec<&Vec<u8>> = records.keys().collect();
        let mut start = 0;
        if !request.cursor.is_empty() {
            start = keys.partition_point(|key| key.as_slice() < request.cursor.as_slice());
            if start < keys.len() && keys[start].as_slice() == request.cursor.as_slice() {
                start += 1;
            }
        }
        let mut result = PluginEBPFMapScanResult::default();
        let mut bytes_used = 0i64;
        let mut index = start;
        while index < keys.len() && (result.entries.len() as i64) < request.limit {
            let key = keys[index].clone();
            let value = records[keys[index]].clone();
            if bytes_used + (key.len() + value.len()) as i64 > request.max_bytes {
                break;
            }
            bytes_used += (key.len() + value.len()) as i64;
            result.entries.push(PluginEBPFMapScanEntry { key, value });
            index += 1;
        }
        result.done = start + result.entries.len() >= keys.len();
        if !result.done && !result.entries.is_empty() {
            result.cursor = result.entries.last().unwrap().key.clone();
        }
        Ok(result)
    }
}

impl PluginEBPFMapTransactionController for MapControllerTest {
    fn transaction_plugin_maps(&self, _plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> anyhow::Result<()> {
        *self.transaction_calls.lock().unwrap() += 1;
        if let Some(err) = &self.transaction_err {
            return Err(anyhow!("{err}"));
        }
        for mutation in &request.operations {
            match mutation.operation.as_str() {
                PLUGIN_EBPF_MAP_MUTATION_PUT => self.put(&mutation.object_id, &mutation.map_name, &mutation.key, &mutation.value),
                PLUGIN_EBPF_MAP_MUTATION_DELETE => {
                    if let Some(map) = self.maps.lock().unwrap().get_mut(&map_key(&mutation.object_id, &mutation.map_name)) {
                        map.remove(&mutation.key);
                    }
                }
                other => return Err(anyhow!("unexpected mutation {}", veer_gocompat::fmt::quote(other))),
            }
        }
        Ok(())
    }
}

/// Go `writePluginStateMigrationTestPlugin`.
fn write_plugin_state_migration_test_plugin(dir: &TempDir, plugin_id: &str, handler: &str) {
    write_test_plugin(
        &dir.0,
        plugin_id,
        &format!(
            r#"{{
  "api_version":"v1","id":{},"name":"State Migration Plugin","version":"1.0.0","kind":"control",
  "control":{{"main":"control.js","permissions":["ebpf.map_read","ebpf.map_write"]}}
}}"#,
            veer_gocompat::fmt::quote(plugin_id)
        ),
    );
    write_plugin_control_script(&dir.0, plugin_id, &format!("exports.onReconcile = function () {{}};\n{handler}"));
}

/// Go `testPluginEBPFStateMigration`.
fn test_plugin_ebpf_state_migration(plugin_id: &str) -> PluginEBPFStateMigration {
    PluginEBPFStateMigration {
        plugin_id: plugin_id.into(),
        source_map: "sessions_v1".into(),
        target_map: "sessions_v2".into(),
        from_schema_version: 1,
        to_schema_version: 2,
        ..Default::default()
    }
}

fn attached(plugin_id: &str) -> PluginRuntimeSnapshot {
    PluginRuntimeSnapshot {
        plugins: Some(BTreeMap::from([(
            plugin_id.to_string(),
            PluginRuntimeState { mode: crate::plugin_manifest::pending::PLUGIN_RUNTIME_MODE_DATAPLANE.into(), attached: true, ..Default::default() },
        )])),
        surfaces: None,
    }
}

/// Runs `migration` for `plugin_id` against a runtime with `controller`.
fn run_migration(dir: &TempDir, plugin_id: &str, controller: Arc<MapControllerTest>) -> (Vec<PluginEBPFStateMigration>, Option<BTreeMap<String, anyhow::Error>>) {
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let controllers = PluginControlControllers { map: Some(controller.clone()), scan: Some(controller.clone()), transaction: Some(controller), ..Default::default() };
    let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg.clone()), controllers).expect("plugins are enabled");
    let mut catalog = test_catalog(&cfg, Some(&db));
    assert_plugin_reconcile_success(&rt, &catalog, plugin_id);
    apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
    let result = rt.apply_plugin_ebpf_state_migrations(&catalog, &attached(plugin_id), &[test_plugin_ebpf_state_migration(plugin_id)]);
    let _ = rt.close_runtime();
    result
}

/// Go TestPluginGojaEBPFStateMigrationCopiesInBoundedBatches.
#[test]
fn migration_copies_in_bounded_batches() {
    let dir = TempDir::new();
    write_plugin_state_migration_test_plugin(
        &dir,
        "state_migrate",
        r#"
exports.onEBPFStateMigrate = function (ctx) {
  var migration = ctx.ebpf_migration;
  if (migration.protocol_version !== 1 || migration.max_entries !== 256 || migration.max_bytes !== 1048576) {
    throw new Error("unexpected migration protocol");
  }
  var page = ebpf.mapScan(migration.source_map, {cursor:migration.cursor, limit:1, max_bytes:migration.max_bytes});
  if (page.entries.length) {
    ebpf.mapTransaction({operations:page.entries.map(function (entry) {
      return {op:"put", map:migration.target_map, key:entry.key, value:entry.value + "00"};
    })});
  }
  return {done:page.done, cursor:page.cursor, processed:page.entries.length};
};"#,
    );
    let controller = Arc::new(MapControllerTest::default());
    controller.put("", "sessions_v1", &[1], &[10]);
    controller.put("", "sessions_v1", &[2], &[11]);
    controller.put("", "sessions_v1", &[3], &[12]);
    let migration = test_plugin_ebpf_state_migration("state_migrate");
    let (completed, failures) = run_migration(&dir, "state_migrate", controller.clone());
    assert!(failures.is_none() && completed.len() == 1 && completed[0].key() == migration.key(), "migration result completed={completed:?} failures={failures:?}");
    let (scans, transactions) = (*controller.scan_calls.lock().unwrap(), *controller.transaction_calls.lock().unwrap());
    assert!(scans == 3 && transactions == 3, "migration calls scan={scans} transaction={transactions}, want 3/3");
    for (key, want) in [(1u8, vec![10u8, 0]), (2, vec![11, 0]), (3, vec![12, 0])] {
        let got = controller.get_plugin_map_value("state_migrate", "", "sessions_v2", &[key]).unwrap();
        assert_eq!(got, want, "target key {key}");
    }
}

/// Go TestPluginGojaEBPFStateMigrationRejectsIncompleteHandlers.
#[test]
fn migration_rejects_incomplete_handlers() {
    let cases = [
        ("missing", "", "does not export onEBPFStateMigrate"),
        ("missing_done", r#"exports.onEBPFStateMigrate = function () { return {cursor:"01", processed:1}; };"#, "must include done"),
        ("stalled", r#"exports.onEBPFStateMigrate = function () { return {done:false, cursor:"01", processed:0}; };"#, "incomplete migration must report processed entries"),
        ("unchanged_cursor", r#"exports.onEBPFStateMigrate = function (ctx) { return {done:false, cursor:"01", processed:1}; };"#, "unchanged cursor"),
        ("completed_cursor", r#"exports.onEBPFStateMigrate = function () { return {done:true, cursor:"01", processed:1}; };"#, "completed migration must return an empty cursor"),
    ];
    for (name, handler, want) in cases {
        let dir = TempDir::new();
        let plugin_id = format!("state_migrate_{name}");
        write_plugin_state_migration_test_plugin(&dir, &plugin_id, handler);
        let (_, failures) = run_migration(&dir, &plugin_id, Arc::new(MapControllerTest::default()));
        let failure = failures.as_ref().and_then(|failures| failures.get(&plugin_id)).map(|err| format!("{err:#}"));
        assert!(failure.as_deref().is_some_and(|text| text.contains(want)), "{name}: migration failure = {failure:?}, want {want:?}");
    }
}

/// Go TestPluginGojaEBPFStateMigrationPropagatesMapTransactionFailure.
#[test]
fn migration_propagates_map_transaction_failure() {
    let dir = TempDir::new();
    write_plugin_state_migration_test_plugin(
        &dir,
        "state_migrate_failure",
        r#"
exports.onEBPFStateMigrate = function (ctx) {
  var migration = ctx.ebpf_migration;
  var page = ebpf.mapScan(migration.source_map, {cursor:migration.cursor, limit:1});
  ebpf.mapTransaction({operations:[{op:"put", map:migration.target_map, key:page.entries[0].key, value:page.entries[0].value}]});
  return {done:page.done, cursor:page.cursor, processed:page.entries.length};
};"#,
    );
    let controller = Arc::new(MapControllerTest { transaction_err: Some("injected migration transaction failure".into()), ..Default::default() });
    controller.put("", "sessions_v1", &[1], &[10]);
    let (_, failures) = run_migration(&dir, "state_migrate_failure", controller.clone());
    let failure = failures.as_ref().and_then(|failures| failures.get("state_migrate_failure")).map(|err| format!("{err:#}"));
    assert!(failure.as_deref().is_some_and(|text| text.contains("injected migration transaction failure")), "migration failure = {failure:?}");
    assert_eq!(*controller.transaction_calls.lock().unwrap(), 1, "transaction calls");
}

/// Go TestPluginStateMapMigrationRollbackRequiresPreservedSource.
#[test]
fn rollback_requires_preserved_source() {
    let contract = |name: &str, policy: &str, schema_version: i64, migrate_from: &str| PluginObjectStateMap {
        name: name.into(),
        policy: policy.into(),
        schema_version,
        migrate_from: migrate_from.into(),
    };
    let previous: BTreeMap<String, PluginObjectStateMap> = BTreeMap::from([
        ("sessions_v1".to_string(), contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, "")),
        ("sessions_v2".to_string(), contract("sessions_v2", PLUGIN_OBJECT_MAP_MIGRATE, 2, "sessions_v1")),
    ]);
    let migrated = previous["sessions_v2"].clone();
    assert!(
        plugin_state_map_migration_rollback_allowed(&migrated, &previous, &BTreeMap::from([("sessions_v1".to_string(), contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 1, ""))])),
        "rollback to the preserved source schema should be allowed"
    );
    for (name, next) in [
        ("missing_source", BTreeMap::new()),
        ("reset_source", BTreeMap::from([("sessions_v1".to_string(), contract("sessions_v1", PLUGIN_OBJECT_MAP_RESET, 0, ""))])),
        ("changed_source_schema", BTreeMap::from([("sessions_v1".to_string(), contract("sessions_v1", PLUGIN_OBJECT_MAP_PRESERVE, 3, ""))])),
    ] {
        assert!(!plugin_state_map_migration_rollback_allowed(&migrated, &previous, &next), "{name}: unsafe rollback accepted for {next:?}");
    }
}

/// The progress checks of a batch result.
#[test]
fn progress_results_are_validated() {
    let ok = decode_plugin_ebpf_state_migration_result(br#"{"done":false,"cursor":" 0A:0b ","processed":2}"#).unwrap();
    assert_eq!((ok.done, ok.cursor.as_str(), ok.processed), (false, "0a0b", 2));
    let errors = [
        (r#"{"done":false,"cursor":"zz","processed":1}"#, "cursor: "),
        (r#"{"done":false,"processed":1}"#, "incomplete migration must return a cursor"),
        (r#"{"done":true,"processed":257}"#, "processed must be between 0 and 256"),
        (r#"[1]"#, "decode migration progress: json: cannot unmarshal array into Go value of type app.pluginEBPFStateMigrationJSONResult"),
    ];
    for (data, want) in errors {
        let err = decode_plugin_ebpf_state_migration_result(data.as_bytes()).unwrap_err();
        assert!(format!("{err:#}").starts_with(want) || format!("{err:#}").contains(want), "{data}: {err:#}");
    }
    let value = GoValue::dynamic(PluginEBPFStateMigrationResult { done: true, cursor: String::new(), processed: 0 });
    assert!(normalize_plugin_ebpf_state_migration_result(&value).unwrap().done);
}

/// Inactive and detached plugins fail before any handler runs.
#[test]
fn inactive_or_detached_plugins_fail() {
    let migration = test_plugin_ebpf_state_migration("absent");
    let dir = TempDir::new();
    let cfg = test_config(&dir.0);
    let rt = new_plugin_control_manager(None, Some(cfg), PluginControlControllers::default()).unwrap();
    let (completed, failures) = rt.apply_plugin_ebpf_state_migrations(&crate::model::PluginCatalog::default(), &PluginRuntimeSnapshot::default(), &[migration]);
    assert!(completed.is_empty());
    assert_eq!(format!("{:#}", failures.unwrap()["absent"]), "plugin is not active for eBPF state migration");
    assert_eq!(rt.apply_plugin_ebpf_state_migrations(&crate::model::PluginCatalog::default(), &PluginRuntimeSnapshot::default(), &[]).0.len(), 0);
    let _ = rt.close_runtime();
}

/// The bounded-batch migration over real kernel maps (hash maps pinned in
/// the private bpffs of $VEER_TEST_BPFFS), the Rust half of
/// tests/gocompat/plugin_state_map_migration_live_test.go.txt: with
/// RIIR_MAP_OUT set it writes the result there, which must equal Go's.
#[cfg(target_os = "linux")]
mod live {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use anyhow::anyhow;
    use veer_gocompat::json::{self, GoValue};

    use super::*;

    const ENTRIES: u32 = 300;

    struct LiveMaps {
        maps: BTreeMap<String, veer_ebpf::Map>,
        scan_calls: Mutex<usize>,
        transaction_calls: Mutex<usize>,
    }

    impl LiveMaps {
        fn map(&self, name: &str) -> anyhow::Result<&veer_ebpf::Map> {
            self.maps.get(name).ok_or_else(err_plugin_runtime_target_not_loaded)
        }
    }

    impl PluginEBPFMapController for LiveMaps {
        fn get_plugin_map_value(&self, _plugin_id: &str, _object_id: &str, map_name: &str, key: &[u8]) -> anyhow::Result<Vec<u8>> {
            self.map(map_name)?.lookup_bytes(key)?.ok_or_else(err_plugin_runtime_target_not_loaded)
        }
        fn put_plugin_map_value(&self, _plugin_id: &str, _object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> anyhow::Result<()> {
            Ok(self.map(map_name)?.put_raw(key, value)?)
        }
        fn delete_plugin_map_value(&self, _plugin_id: &str, _object_id: &str, map_name: &str, key: &[u8]) -> anyhow::Result<()> {
            Ok(self.map(map_name)?.delete_raw(key)?)
        }
        fn clear_plugin_map(&self, _plugin_id: &str, _object_id: &str, map_name: &str) -> anyhow::Result<()> {
            let map = self.map(map_name)?;
            while let Some(key) = map.next_key_bytes(None)? {
                map.delete_raw(&key)?;
            }
            Ok(())
        }
    }

    impl PluginEBPFMapScanController for LiveMaps {
        fn scan_plugin_map(&self, _plugin_id: &str, _object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> anyhow::Result<PluginEBPFMapScanResult> {
            *self.scan_calls.lock().unwrap() += 1;
            let map = self.map(map_name)?;
            let mut result = PluginEBPFMapScanResult::default();
            let mut cursor = (!request.cursor.is_empty()).then(|| request.cursor.clone());
            let mut bytes_used = 0i64;
            while (result.entries.len() as i64) < request.limit {
                let Some(key) = map.next_key_bytes(cursor.as_deref())? else {
                    result.done = true;
                    break;
                };
                let value = map.lookup_bytes(&key)?.ok_or_else(|| anyhow!("key vanished during the scan"))?;
                if bytes_used + (key.len() + value.len()) as i64 > request.max_bytes {
                    break;
                }
                bytes_used += (key.len() + value.len()) as i64;
                result.entries.push(PluginEBPFMapScanEntry { key: key.clone(), value });
                cursor = Some(key);
            }
            if !result.done && !result.entries.is_empty() {
                result.cursor = result.entries.last().unwrap().key.clone();
            }
            Ok(result)
        }
    }

    impl PluginEBPFMapTransactionController for LiveMaps {
        fn transaction_plugin_maps(&self, _plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> anyhow::Result<()> {
            *self.transaction_calls.lock().unwrap() += 1;
            for mutation in &request.operations {
                let map = self.map(&mutation.map_name)?;
                match mutation.operation.as_str() {
                    PLUGIN_EBPF_MAP_MUTATION_PUT => map.put_raw(&mutation.key, &mutation.value)?,
                    PLUGIN_EBPF_MAP_MUTATION_DELETE => map.delete_raw(&mutation.key)?,
                    other => return Err(anyhow!("unexpected mutation {}", veer_gocompat::fmt::quote(other))),
                }
            }
            Ok(())
        }
    }

    fn hash_map(name: &str, value_size: u32, bpffs: &str) -> veer_ebpf::Map {
        let spec = veer_ebpf::MapSpec {
            name: name.into(),
            map_type: veer_ebpf::MapType::HASH,
            key_size: 4,
            value_size,
            max_entries: 512,
            flags: 0,
            pinning: veer_ebpf::PinType::NONE,
            contents: None,
            section: veer_ebpf::spec::MapSection::Maps,
        };
        let mut map = veer_ebpf::Map::new(&spec).unwrap_or_else(|err| panic!("create {name}: {err:#}"));
        let path = format!("{bpffs}/{name}");
        let _ = std::fs::remove_file(&path);
        map.pin(&path).unwrap_or_else(|err| panic!("pin {path}: {err:#}"));
        map
    }

    #[test]
    #[ignore = "root: creates kernel hash maps in the private bpffs of VEER_TEST_BPFFS"]
    fn root_ebpf_state_migration_with_real_maps() {
        let Ok(bpffs) = std::env::var("VEER_TEST_BPFFS") else { return };
        let source = hash_map("riir_rs_src", 4, &bpffs);
        for i in 0..ENTRIES {
            source.put_raw(&i.to_le_bytes(), &(i * 7).to_le_bytes()).unwrap();
        }
        let target = hash_map("riir_rs_dst", 5, &bpffs);
        let controller = Arc::new(LiveMaps {
            maps: BTreeMap::from([("sessions_v1".to_string(), source), ("sessions_v2".to_string(), target)]),
            scan_calls: Mutex::new(0),
            transaction_calls: Mutex::new(0),
        });
        let dir = TempDir::new();
        write_plugin_state_migration_test_plugin(
            &dir,
            "state_migrate",
            r#"
exports.onEBPFStateMigrate = function (ctx) {
  var migration = ctx.ebpf_migration;
  var page = ebpf.mapScan(migration.source_map, {cursor:migration.cursor, limit:64, max_bytes:migration.max_bytes});
  if (page.entries.length) {
    ebpf.mapTransaction({operations:page.entries.map(function (entry) {
      return {op:"put", map:migration.target_map, key:entry.key, value:entry.value + "00"};
    })});
  }
  return {done:page.done, cursor:page.cursor, processed:page.entries.length};
};"#,
        );
        let cfg = test_config(&dir.0);
        let db = open_test_db();
        let controllers = PluginControlControllers { map: Some(controller.clone()), scan: Some(controller.clone()), transaction: Some(controller.clone()), ..Default::default() };
        let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg.clone()), controllers).expect("plugins are enabled");
        let mut catalog = test_catalog(&cfg, Some(&db));
        assert_plugin_reconcile_success(&rt, &catalog, "state_migrate");
        apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
        let (completed, failures) = rt.apply_plugin_ebpf_state_migrations(&catalog, &attached("state_migrate"), &[test_plugin_ebpf_state_migration("state_migrate")]);
        let _ = rt.close_runtime();
        let target = controller.map("sessions_v2").unwrap();
        let mut entries = BTreeMap::new();
        let mut cursor: Option<Vec<u8>> = None;
        while let Some(key) = target.next_key_bytes(cursor.as_deref()).unwrap() {
            let value = target.lookup_bytes(&key).unwrap().unwrap();
            entries.insert(crate::plugin_state_backup::hex(&key), GoValue::String(crate::plugin_state_backup::hex(&value)));
            cursor = Some(key);
        }
        let failures: Vec<GoValue> = failures.unwrap_or_default().into_iter().map(|(key, err)| GoValue::String(format!("{key}: {err:#}"))).collect();
        let out = GoValue::Object(BTreeMap::from([
            ("completed".to_string(), GoValue::Array(completed.iter().map(|migration| GoValue::String(migration.key())).collect())),
            ("failures".to_string(), GoValue::Array(failures)),
            ("scan_calls".to_string(), GoValue::Int(*controller.scan_calls.lock().unwrap() as i64)),
            ("transaction_calls".to_string(), GoValue::Int(*controller.transaction_calls.lock().unwrap() as i64)),
            ("target".to_string(), GoValue::Object(entries.clone())),
        ]));
        if let Ok(path) = std::env::var("RIIR_MAP_OUT") {
            let mut data = json::marshal_indent(&out, "", " ").unwrap();
            data.push(b'\n');
            std::fs::write(path, data).unwrap();
        }
        for name in ["riir_rs_src", "riir_rs_dst"] {
            let _ = std::fs::remove_file(format!("{bpffs}/{name}"));
        }
        assert_eq!(completed.len(), 1, "completed = {completed:?}");
        assert_eq!(entries.len(), ENTRIES as usize, "target entries");
        for i in [0u32, 1, 299] {
            let mut want = (i * 7).to_le_bytes().to_vec();
            want.push(0);
            assert_eq!(entries[&crate::plugin_state_backup::hex(&i.to_le_bytes())], GoValue::String(crate::plugin_state_backup::hex(&want)), "target key {i}");
        }
    }
}
