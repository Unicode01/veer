//! Port of plugin_control_ebpf_transaction_test.go.

use std::sync::{Arc, Mutex};

use anyhow::anyhow;
use veer_gocompat::json;

use super::*;
use crate::plugin_control_runtime::pending::{apply_plugin_runtime_snapshot, PluginEBPFMapTransactionController};
use crate::plugin_control_runtime::test_support::{open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers, PluginControlManager};
use crate::model::{LoadedPlugin, PluginCatalog};

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

/// Go `pluginControlMapTransactionControllerTest`.
#[derive(Default)]
struct MapTransactionControllerTest {
    request: Mutex<PluginEBPFMapTransactionRequest>,
    err: Option<String>,
    called: Mutex<usize>,
}

impl PluginEBPFMapTransactionController for MapTransactionControllerTest {
    fn transaction_plugin_maps(&self, _plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> anyhow::Result<()> {
        *self.called.lock().unwrap() += 1;
        *self.request.lock().unwrap() = request.clone();
        match &self.err {
            Some(err) => Err(anyhow!("{err}")),
            None => Ok(()),
        }
    }
}

/// Go `writeEBPFMapTransactionPlugin`.
fn write_ebpf_map_transaction_plugin(dir: &TempDir, plugin_id: &str, handler: &str) {
    write_test_plugin(
        &dir.0,
        plugin_id,
        &format!(
            r#"{{
  "api_version":"v1","id":"{plugin_id}","name":"Map Transaction Plugin","version":"1.0.0","kind":"control",
  "actions":[{{"id":"apply","runtime_update":"runtime_query"}}],
  "control":{{"main":"control.js","permissions":["ebpf.map_write"]}}
}}"#
        ),
    );
    write_plugin_control_script(&dir.0, plugin_id, &format!("exports.onReconcile = function () {{}};{handler}"));
}

/// Go's setup: a runtime with the controller, reconciled
/// (`assertPluginReconcileSuccess`), and the plugin with its surface
/// (`transactionPluginWithRuntimeSurfaceForTest`).
fn transaction_runtime(dir: &TempDir, plugin_id: &str, controller: Arc<MapTransactionControllerTest>) -> (Arc<PluginControlManager>, LoadedPlugin, crate::db::test_support::TestDb) {
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let controllers = PluginControlControllers { transaction: Some(controller), ..Default::default() };
    let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg.clone()), controllers).unwrap();
    let mut catalog: PluginCatalog = test_catalog(&cfg, Some(&db));
    let snapshot = rt.reconcile_catalog(&catalog);
    let state = snapshot.state_for(plugin_id).unwrap_or_default();
    assert!(state.error.is_empty() && snapshot.state_for(plugin_id).is_some(), "plugin reconcile failed: {state:?}");
    apply_plugin_runtime_snapshot(&mut catalog, &rt.snapshot_state());
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == plugin_id).cloned().unwrap_or_else(|| panic!("plugin {plugin_id} not found"));
    (rt, plugin, db)
}

/// Go TestPluginGojaEBPFMapTransactionUsesController.
#[test]
fn map_transaction_uses_controller() {
    let dir = TempDir::new();
    write_ebpf_map_transaction_plugin(
        &dir,
        "map_tx",
        r#"
exports.onAction = function () {
  return ebpf.mapTransaction({
    operations: [
      {op:"put", map:"config", key:"01000000", value:"1400000000000000"},
      {op:"delete", map:"config", key:"02000000"}
    ],
    commit: {map:"selector", key:"00000000", value:"01000000"}
  });
};"#,
    );
    let controller = Arc::new(MapTransactionControllerTest::default());
    let (rt, plugin, _db) = transaction_runtime(&dir, "map_tx", controller.clone());
    let _closer = Closer(rt.clone());
    let result = rt.query_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    let data = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    for want in [r#""committed":true"#, r#""operations":2"#, r#""status":"completed""#] {
        assert!(data.contains(want), "transaction result = {data}, missing {want}");
    }
    let request = controller.request.lock().unwrap().clone();
    assert!(request.operations.len() == 2 && request.commit.is_some(), "controller request = {request:?}");
    let first = &request.operations[0];
    let hex = |data: &[u8]| data.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(format!("{}:{}:{}:{}", first.operation, first.map_name, hex(&first.key), hex(&first.value)), "put:config:01000000:1400000000000000");
    let commit = request.commit.unwrap();
    assert!(commit.map_name == "selector" && hex(&commit.value) == "01000000", "commit = {commit:?}");
}

/// Go TestPluginGojaEBPFMapTransactionRejectsDuplicateBeforeController.
#[test]
fn map_transaction_rejects_duplicate_before_controller() {
    let dir = TempDir::new();
    write_ebpf_map_transaction_plugin(
        &dir,
        "map_tx_duplicate",
        r#"
exports.onAction = function () {
  return ebpf.mapTransaction({operations: [
    {op:"put", map:"config", key:"01000000", value:"0100000000000000"},
    {op:"delete", map:"config", key:"01000000"}
  ]});
};"#,
    );
    let controller = Arc::new(MapTransactionControllerTest::default());
    let (rt, plugin, _db) = transaction_runtime(&dir, "map_tx_duplicate", controller.clone());
    let _closer = Closer(rt.clone());
    let err = rt.query_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    assert!(format!("{err:#}").contains("duplicate map slot"), "transaction error = {err:#}, want duplicate slot");
    assert!(format!("{err:#}").contains("duplicate map slot object= map=config key=01000000"), "Go's text: {err:#}");
    assert_eq!(*controller.called.lock().unwrap(), 0, "controller calls, want zero");
}

/// Go TestPluginGojaEBPFMapTransactionPropagatesControllerFailure.
#[test]
fn map_transaction_propagates_controller_failure() {
    let dir = TempDir::new();
    write_ebpf_map_transaction_plugin(
        &dir,
        "map_tx_failure",
        r#"
exports.onAction = function () {
  return ebpf.mapTransaction({operations: [
    {op:"put", map:"config", key:"01000000", value:"0100000000000000"}
  ]});
};"#,
    );
    let controller = Arc::new(MapTransactionControllerTest { err: Some("injected map transaction failure".to_string()), ..Default::default() });
    let (rt, plugin, _db) = transaction_runtime(&dir, "map_tx_failure", controller);
    let _closer = Closer(rt.clone());
    let err = rt.query_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    assert!(format!("{err:#}").contains("injected map transaction failure"), "transaction error = {err:#}");
}

/// The byte limits (kept out of the Go fixture for size): 1 MiB of keys
/// and values in total, commit included, and no hex text longer than the
/// limit allows.
#[test]
fn map_transaction_byte_limits() {
    use veer_gocompat::hostvalue::{self as hv, FunctionCall};
    use veer_gocompat::json::GoValue;

    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "probe".to_string();
    plugin.plugin_manifest__control =
        Some(Box::new(crate::model::PluginControl { permissions: vec!["ebpf.map_write".to_string()].into(), ..Default::default() }));
    let host = crate::plugin_control_runtime::PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let controller = Arc::new(MapTransactionControllerTest::default());
    host.state.lock().controllers.transaction = Some(controller.clone());
    let call = |request: &str| {
        let value: GoValue = json::from_slice(request.as_bytes()).unwrap();
        host.ebpf_map_transaction(&FunctionCall { arguments: vec![hv::to_value(value)], ..Default::default() }).map(|_| ()).map_err(|err| err.to_string())
    };
    let op = |value_hex: String| format!(r#"{{"op":"put","map":"m","key":"01","value":"{value_hex}"}}"#);
    let max = PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES;
    call(&format!(r#"{{"operations":[{}]}}"#, op("ab".repeat(max - 1)))).expect("exactly the limit");
    assert_eq!(call(&format!(r#"{{"operations":[{}]}}"#, op("ab".repeat(max)))).unwrap_err(), format!("ebpf.mapTransaction: key/value bytes {} exceed limit {max}", max + 1));
    let commit = r#"{"map":"m","key":"02","value":"03"}"#;
    assert_eq!(
        call(&format!(r#"{{"operations":[{}],"commit":{commit}}}"#, op("ab".repeat(max - 2)))).unwrap_err(),
        format!("ebpf.mapTransaction: key/value bytes {} exceed limit {max}", max + 1)
    );
    assert_eq!(
        call(&format!(r#"{{"operations":[{}]}}"#, op("a".repeat(max * 2 + 1026)))).unwrap_err(),
        "ebpf.mapTransaction: operation 0 value: hex value exceeds transaction byte limit"
    );
    assert_eq!(*controller.called.lock().unwrap(), 1, "only the request at the limit reached the controller");
}
