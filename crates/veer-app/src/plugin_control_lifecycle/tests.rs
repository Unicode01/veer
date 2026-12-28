//! Port of plugin_control_lifecycle_test.go and the transactional upgrade
//! and hot reload cases of plugin_runtime_test.go.

use std::sync::mpsc;
use std::time::Duration;

use veer_gocompat::hostvalue as hv;

use super::*;
use crate::plugin_control_script::test_engine::{run_test_js, set_test_js_global};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE as ACTIVE;

fn later(d: Duration) -> Option<Instant> {
    Some(Instant::now() + d)
}

/// Go TestPluginControlUpgradeGateDrainsInheritedWork.
#[test]
fn upgrade_gate_drains_inherited_work() {
    let gate = Arc::new(PluginControlUpgradeGate::default());
    let outer = gate.enter(false, later(Duration::from_secs(1))).expect("enter outer lease");
    let (tx, rx) = mpsc::channel();
    {
        let gate = gate.clone();
        std::thread::spawn(move || {
            let _ = tx.send(gate.begin(later(Duration::from_secs(1))));
        });
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while !gate.upgrading_for_test() {
        assert!(Instant::now() < deadline, "upgrade gate did not enter quiescing state");
        std::thread::sleep(Duration::from_millis(1));
    }
    let inherited = gate.enter(true, later(Duration::from_secs(1))).expect("enter inherited lease while quiescing");
    outer.release();
    if let Ok(result) = rx.recv_timeout(Duration::from_millis(20)) {
        if let Ok(lease) = &result {
            lease.release();
        }
        panic!("upgrade started before inherited work drained: {:?}", result.err());
    }
    inherited.release();
    let exclusive = rx.recv_timeout(Duration::from_secs(1)).expect("upgrade did not start after inherited work drained").expect("begin upgrade");

    let (reader_tx, reader_rx) = mpsc::channel();
    {
        let gate = gate.clone();
        std::thread::spawn(move || {
            let result = gate.enter(false, later(Duration::from_secs(1)));
            if let Ok(lease) = &result {
                lease.release();
            }
            let _ = reader_tx.send(result.map(|_| ()));
        });
    }
    if let Ok(result) = reader_rx.recv_timeout(Duration::from_millis(20)) {
        panic!("normal request entered during exclusive upgrade: {:?}", result.err());
    }
    exclusive.release();
    reader_rx.recv_timeout(Duration::from_secs(1)).expect("normal request did not resume after upgrade").expect("normal request after upgrade");
}

/// Go TestPluginControlUpgradeGateTimeoutLeavesOldRuntimeAvailable.
#[test]
fn upgrade_gate_timeout_leaves_old_runtime_available() {
    let gate = Arc::new(PluginControlUpgradeGate::default());
    let active = gate.enter(false, later(Duration::from_secs(1))).expect("enter active lease");
    match gate.begin(later(Duration::from_millis(20))) {
        Ok(lease) => {
            lease.release();
            panic!("begin upgrade error = nil, want drain timeout");
        }
        Err(err) => assert_eq!(format!("{err:#}"), "plugin control upgrade timed out while draining 1 request(s)"),
    }
    let probe = gate.enter(false, later(Duration::from_secs(1))).expect("old runtime gate remained blocked after timeout");
    probe.release();
    active.release();
}

/// Go TestPluginControlUpgradeSnapshotStateLimit.
#[test]
fn upgrade_snapshot_state_limit() {
    let host = PluginControlHost::new_unbound(LoadedPlugin::default());
    let oversized = hv::to_value(GoValue::String("x".repeat(crate::plugin_control_runtime::PLUGIN_CONTROL_UPGRADE_MAX_STATE_BYTES)));
    let err = host.export_upgrade_state(&oversized).expect_err("size rejection");
    assert!(format!("{err:#}").contains("exceeds"), "exportUpgradeState(oversized) error = {err:#}");
    let valid = hv::to_value(GoValue::Object([("ok".to_string(), GoValue::Bool(true))].into_iter().collect()));
    let state = host.export_upgrade_state(&valid).expect("valid state");
    assert!(!matches!(state, GoValue::Nil), "exportUpgradeState(valid) = nil");
}

/// Go TestPluginControlUpgradeSnapshotPreservesJavaScriptNumberSemantics and
/// TestPluginControlUpgradeSnapshotConsecutiveNumericHandoffs: the state
/// decodes numbers as float64 and a restored count keeps adding up.
#[test]
fn upgrade_snapshot_preserves_javascript_number_semantics() {
    let host = PluginControlHost::new_unbound(LoadedPlugin::default());
    host.install().unwrap();
    let mut state = GoValue::Object(
        [("schema_version".to_string(), GoValue::Float(1.0)), ("handoffs".to_string(), GoValue::Float(0.0))].into_iter().collect(),
    );
    for generation in 1..=2 {
        set_test_js_global(&host, "state", &state).unwrap();
        let value = run_test_js(
            &host,
            "if (typeof state.schema_version !== 'number' || state.schema_version !== 1) throw new Error('schema'); ({schema_version: state.schema_version, handoffs: state.handoffs + 1})",
        )
        .unwrap_or_else(|err| panic!("generation {generation} restore state: {err}"));
        state = host.export_upgrade_state(&hv::to_value(value.json.clone().expect("object"))).unwrap();
        let GoValue::Object(decoded) = &state else { panic!("upgrade state type = {state:?}") };
        for key in ["schema_version", "handoffs"] {
            assert!(matches!(decoded[key], GoValue::Float(_)), "upgrade state {key} = {:?}, want float64", decoded[key]);
        }
        assert_eq!(decoded["handoffs"], GoValue::Float(generation as f64));
        assert_eq!(decoded["handoffs"].sprint(), generation.to_string());
    }
}

#[test]
fn synchronous_call_graph_rejects_cycles() {
    let rt = crate::plugin_control_runtime::new_plugin_control_manager(
        None,
        Some(Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Default::default()))),
        Default::default(),
    )
    .unwrap();
    rt.begin_synchronous_plugin_call("a", "b").unwrap();
    rt.begin_synchronous_plugin_call("b", "c").unwrap();
    let err = rt.begin_synchronous_plugin_call("c", "a").expect_err("cycle");
    assert_eq!(format!("{err:#}"), "synchronous plugin call cycle rejected: c -> a -> b -> c");
    assert_eq!(format!("{:#}", rt.begin_synchronous_plugin_call("a", "a").unwrap_err()), "synchronous self-call is not supported");
    rt.end_synchronous_plugin_call("b", "c");
    rt.begin_synchronous_plugin_call("c", "a").unwrap();
    let _ = rt.close_runtime();
    let _ = ACTIVE;
}

// ---- the JS-driven replacement cases of plugin_runtime_test.go ----

use crate::model::{Config, PluginAction, PluginCatalog};
use crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot;
use crate::plugin_control_runtime::test_support::{
    kv_data, load_test_plugin_by_id, new_test_runtime, open_test_db, plugins_enabled_test_config, test_sha256_hex, wait_for_plugin_record_for_test,
    write_plugin_control_script, write_test_plugin, TempDir, TestDb,
};
use crate::plugin_control_runtime::{PluginControlManager, PluginControlTimerKey, PluginRuntimeSnapshot, PLUGIN_CONTROL_KV_RESOURCE_ID};

struct Fixture {
    dir: TempDir,
    cfg: Arc<Config>,
    db: TestDb,
    rt: Arc<PluginControlManager>,
}

impl Fixture {
    fn new(id: &str, manifest: &str, source: &str) -> Fixture {
        let dir = TempDir::new();
        write_test_plugin(&dir.0, id, manifest);
        write_plugin_control_script(&dir.0, id, source);
        let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        Fixture { dir, cfg, db, rt }
    }

    fn script(&self, id: &str, source: &str) {
        write_plugin_control_script(&self.dir.0, id, source);
    }

    fn catalog(&self) -> PluginCatalog {
        crate::plugin_runtime::load_plugin_catalog_with_state(Some(&self.cfg), Some(&self.db.db as &dyn veer_store::RuleStore))
    }

    /// Reconciles a fresh catalog; the catalog with the snapshot applied.
    fn reconcile(&self) -> (PluginCatalog, PluginRuntimeSnapshot) {
        let mut catalog = self.catalog();
        let snapshot = self.rt.reconcile_catalog(&catalog);
        apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
        (catalog, snapshot)
    }

    fn kv(&self, plugin: &str, key: &str) -> String {
        kv_data(&self.db, plugin, key).unwrap_or_else(|| panic!("kv {plugin}/{key} missing"))
    }

    fn control_vm(&self, id: &str) -> Option<Arc<PluginControlVM>> {
        self.rt.mu.lock().control_vms.as_ref().and_then(|vms| vms.get(id)).cloned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

fn by_id(catalog: &PluginCatalog, id: &str) -> LoadedPlugin {
    catalog.plugins.iter().find(|plugin| plugin.id() == id).cloned().unwrap_or_else(|| panic!("plugin {id} not in catalog"))
}

fn action(plugin: &LoadedPlugin, id: &str) -> PluginAction {
    plugin.actions.iter().find(|action| action.id == id).cloned().unwrap_or_else(|| panic!("action {id} missing"))
}

fn assert_contains(data: &str, wants: &[&str]) {
    for want in wants {
        assert!(data.contains(want), "data = {data}, want {want}");
    }
}

const UPGRADE_MANIFEST: &str = r#"{
  "api_version": "v1",
  "id": "upgrade_plugin",
  "name": "Upgrade Plugin",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "apply", "runtime_update": "runtime_apply"}],
  "control": {"main": "control.js", "permissions": ["kv"]}
}"#;

const CONTROL_MANIFEST: &str = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{"id": "apply", "runtime_update": "runtime_apply"}],
  "control": {"main": "control.js", "permissions": ["kv"]}
}"#;

const COUNTING_V1: &str = "\nvar calls = 0;\nexports.onAction = function () {\n  calls++;\n  kv.set('state', {version: 1, calls: calls});\n};\n";

/// Go TestPluginGojaControlRestartsPersistentVMWhenScriptChanges.
#[test]
fn restarts_persistent_vm_when_script_changes() {
    let version = |n: i32| format!("\nvar actionCount = 0;\nexports.onAction = function () {{\n  actionCount++;\n  kv.set('state', {{version: {n}, action_count: actionCount}});\n}};\n");
    let fx = Fixture::new("control_plugin", CONTROL_MANIFEST, &version(1));
    let plugin = load_test_plugin_by_id(&fx.cfg, "control_plugin");
    fx.rt.apply_action(&plugin, &plugin.actions[0], b"{}").expect("ApplyPluginAction(version 1)");
    fx.script("control_plugin", &version(2));
    let plugin = load_test_plugin_by_id(&fx.cfg, "control_plugin");
    fx.rt.apply_action(&plugin, &plugin.actions[0], b"{}").expect("ApplyPluginAction(version 2)");
    assert_contains(&fx.kv("control_plugin", "state"), &[r#""version":2"#, r#""action_count":1"#]);
}

/// Go TestPluginGojaControlRestartsPersistentVMWhenAssetChanges.
#[test]
fn restarts_persistent_vm_when_asset_changes() {
    let manifest = CONTROL_MANIFEST.replace(r#""permissions": ["kv"]"#, r#""permissions": ["crypto", "kv", "ui"]"#);
    let fx = Fixture::new(
        "control_plugin",
        &manifest,
        r#"
var actionCount = 0;
var assetHash = crypto.sha256File('ui/index.html');
ui.register({static_dir: 'ui', entry: 'index.html', sha256: assetHash});
exports.onAction = function () {
  actionCount++;
  kv.set('state', {asset_hash: assetHash, action_count: actionCount});
};
"#,
    );
    let ui_path = fx.dir.0.join("control_plugin").join("ui").join("index.html");
    std::fs::write(&ui_path, "<p>asset-v1</p>\n").unwrap();
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "control_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").expect("ApplyPluginAction(asset v1)");

    std::fs::write(&ui_path, "<p>asset-v2</p>\n").unwrap();
    let (catalog, snapshot) = fx.reconcile();
    let state = snapshot.state_for("control_plugin").expect("state");
    assert!(state.error.is_empty(), "asset reload state = {state:?}");
    let plugin = by_id(&catalog, "control_plugin");
    let want_hash = test_sha256_hex("<p>asset-v2</p>\n");
    let ui = plugin.ui.as_ref().expect("ui");
    assert!(ui.sha256 == want_hash && ui.resolved_sha256 == want_hash, "plugin UI = {ui:?}");
    fx.rt.apply_action(&plugin, &apply, b"{}").expect("ApplyPluginAction(asset v2)");
    assert_contains(&fx.kv("control_plugin", "state"), &[&format!(r#""asset_hash":"{want_hash}""#), r#""action_count":1"#]);
}

/// Go TestPluginGojaControlTransactionalUpgradePreservesStateTimersAndWorkers.
#[test]
fn transactional_upgrade_preserves_state_timers_and_workers() {
    let manifest = UPGRADE_MANIFEST.replace(r#""permissions": ["kv"]"#, r#""permissions": ["kv", "timer", "worker"]"#);
    let version = |n: i32| {
        format!(
            r#"
var buildVersion = {n};
var controlCalls = 0;
var workerCalls = 0;
exports.onReconcile = function () {{
  var timers = timer.list();
  var found = false;
  for (var i = 0; i < timers.length; i++) if (timers[i].name === 'preserved') found = true;
  if (!found) timer.setTimeout('preserved', 3600000, {{created_by: buildVersion}});
}};
exports.onAction = function (ctx) {{
  if (ctx.payload && ctx.payload.worker) {{
    var result = worker.call('stateful', 'onWorkerCall', {{}});
    kv.set('worker_state', result);
    return;
  }}
  controlCalls = controlCalls + 1;
  kv.set('control_state', {{build: buildVersion, calls: controlCalls}});
}};
exports.onWorkerCall = function () {{
  workerCalls = workerCalls + 1;
  return {{build: buildVersion, calls: workerCalls}};
}};
exports.onUpgradeSnapshot = function (ctx) {{
  if (ctx.upgrade.scope === 'worker') return {{calls: workerCalls}};
  return {{calls: controlCalls}};
}};
exports.onUpgradeRestore = function (ctx) {{
  var state = ctx.upgrade.state || {{calls: 0}};
  if (ctx.upgrade.scope === 'worker') workerCalls = state.calls || 0;
  else controlCalls = state.calls || 0;
}};
"#
        )
    };
    let fx = Fixture::new("upgrade_plugin", &manifest, &version(1));
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "upgrade_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").expect("control v1");
    fx.rt.apply_action(&plugin, &apply, br#"{"worker":true}"#).expect("worker v1");

    let timer_key = PluginControlTimerKey { plugin_id: plugin.id().to_string(), name: "preserved".to_string() };
    let worker_key = PluginControlWorkerKey { plugin_id: plugin.id().to_string(), name: "stateful".to_string() };
    let snapshot_vms = || {
        let st = fx.rt.mu.lock();
        (
            st.timers.get(&timer_key).map(|timer| timer.generation),
            st.plugin_workers.as_ref().and_then(|workers| workers.get(&worker_key)).cloned(),
            st.control_vms.as_ref().and_then(|vms| vms.get(plugin.id())).cloned(),
        )
    };
    let (before_timer, before_worker, before_control) = snapshot_vms();
    let (before_worker, before_control) = (before_worker.expect("worker"), before_control.expect("control"));
    assert!(before_timer.is_some(), "pre-upgrade timer missing");

    for n in [2, 3] {
        fx.script("upgrade_plugin", &version(n));
        let (catalog, snapshot) = fx.reconcile();
        let state = snapshot.state_for(plugin.id()).expect("state");
        assert!(state.error.is_empty(), "upgrade {n} state = {state:?}");
        let plugin = by_id(&catalog, plugin.id());
        let apply = action(&plugin, "apply");
        if n == 2 {
            let (after_timer, after_worker, after_control) = snapshot_vms();
            assert_eq!(after_timer, before_timer, "timer changed across the transaction");
            let after_worker = after_worker.expect("worker after upgrade");
            assert!(!Arc::ptr_eq(&after_worker, &before_worker) && after_worker.key != before_worker.key, "worker VM was not replaced");
            let after_control = after_control.expect("control after upgrade");
            assert!(!Arc::ptr_eq(&after_control, &before_control) && after_control.key != before_control.key, "control VM was not replaced");
        }
        fx.rt.apply_action(&plugin, &apply, b"{}").unwrap_or_else(|err| panic!("control v{n}: {err:#}"));
        fx.rt.apply_action(&plugin, &apply, br#"{"worker":true}"#).unwrap_or_else(|err| panic!("worker v{n}: {err:#}"));
        for key in ["control_state", "worker_state"] {
            assert_contains(&fx.kv("upgrade_plugin", key), &[&format!(r#""build":{n}"#), &format!(r#""calls":{n}"#)]);
        }
    }
}

/// Go TestPluginGojaControlTransactionalUpgradeRollbackBlocksHostSideEffects.
#[test]
fn transactional_upgrade_rollback_blocks_host_side_effects() {
    let fx = Fixture::new(
        "upgrade_plugin",
        UPGRADE_MANIFEST,
        r#"
var calls = 0;
exports.onAction = function () { calls++; kv.set('state', {build: 1, calls: calls}); };
exports.onUpgradeSnapshot = function () { return {calls: calls}; };
exports.onUpgradeRestore = function () {};
"#,
    );
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "upgrade_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    let old_vm = fx.control_vm(plugin.id()).unwrap();
    fx.script(
        "upgrade_plugin",
        r#"
var calls = 0;
exports.onAction = function () { calls++; kv.set('state', {build: 2, calls: calls}); };
exports.onUpgradeRestore = function (ctx) {
  kv.set('upgrade_side_effect', {unexpected: true});
  calls = (ctx.upgrade.state || {}).calls || 0;
};
"#,
    );
    let snapshot = fx.rt.reconcile_catalog(&fx.catalog());
    let state = snapshot.state_for(plugin.id()).expect("state");
    assert!(
        state.reason.contains("previous runtime preserved") && state.error.contains("unavailable during plugin upgrade"),
        "failed upgrade state = {state:?}"
    );
    assert!(Arc::ptr_eq(&fx.control_vm(plugin.id()).unwrap(), &old_vm), "failed upgrade replaced the old VM");
    assert!(kv_data(&fx.db, plugin.id(), "upgrade_side_effect").is_none(), "upgrade restore wrote to kv");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    assert_contains(&fx.kv(plugin.id(), "state"), &[r#""build":1"#, r#""calls":2"#]);
}

/// Go TestPluginGojaControlRequestWaitingForUpgradeUsesCandidateVM. The
/// busy wait spins in a helper: the test engine stops a call frame after
/// LOOP_ITERATION_LIMIT iterations, which a bare 150 ms loop reaches on a
/// fast host.
#[test]
fn request_waiting_for_upgrade_uses_candidate_vm() {
    let version = |n: i32| {
        format!(
            r#"
var buildVersion = {n};
var calls = 0;
function spin() {{ for (var i = 0; i < 200; i++) {{}} }}
exports.onAction = function (ctx) {{
  if (ctx.payload && ctx.payload.slow) {{
    kv.set('started', {{build: buildVersion}});
    var until = Date.now() + 150;
    while (Date.now() < until) {{ spin(); }}
  }}
  calls++;
  kv.set('last', {{build: buildVersion, calls: calls}});
}};
exports.onUpgradeSnapshot = function () {{ return {{calls: calls}}; }};
exports.onUpgradeRestore = function (ctx) {{ calls = (ctx.upgrade.state || {{}}).calls || 0; }};
"#
        )
    };
    let fx = Arc::new(Fixture::new("upgrade_plugin", UPGRADE_MANIFEST, &version(1)));
    let (catalog, _) = fx.reconcile();
    let old_plugin = by_id(&catalog, "upgrade_plugin");
    let apply = action(&old_plugin, "apply");
    let slow = {
        let (fx, plugin, apply) = (fx.clone(), old_plugin.clone(), apply.clone());
        std::thread::spawn(move || fx.rt.apply_action(&plugin, &apply, br#"{"slow":true}"#))
    };
    wait_for_plugin_record_for_test(&fx.db, old_plugin.id(), PLUGIN_CONTROL_KV_RESOURCE_ID, "started", Duration::from_secs(1));
    fx.script("upgrade_plugin", &version(2));
    let upgrade_catalog = fx.catalog();
    let reconcile = {
        let fx = fx.clone();
        std::thread::spawn(move || fx.rt.reconcile_catalog(&upgrade_catalog))
    };
    let gate = fx.rt.plugin_control_upgrade_gate(old_plugin.id()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while !gate.upgrading_for_test() {
        assert!(Instant::now() < deadline, "upgrade did not enter quiescing state");
        std::thread::sleep(Duration::from_millis(1));
    }
    let waiting = {
        let (fx, plugin, apply) = (fx.clone(), old_plugin.clone(), apply.clone());
        std::thread::spawn(move || fx.rt.apply_action(&plugin, &apply, b"{}"))
    };
    slow.join().unwrap().expect("slow action");
    let snapshot = reconcile.join().unwrap();
    let state = snapshot.state_for(old_plugin.id()).expect("state");
    assert!(state.error.is_empty(), "upgrade state = {state:?}");
    waiting.join().unwrap().expect("waiting action");
    assert_contains(&fx.kv(old_plugin.id(), "last"), &[r#""build":2"#, r#""calls":2"#]);
}

/// Go TestPluginGojaControlUpgradeRejectsCandidateWithoutRestoreHook.
#[test]
fn upgrade_rejects_candidate_without_restore_hook() {
    let fx = Fixture::new(
        "upgrade_plugin",
        UPGRADE_MANIFEST,
        r#"
var calls = 0;
exports.onAction = function () { calls++; kv.set('state', {build: 1, calls: calls}); };
exports.onUpgradeSnapshot = function () { return {calls: calls}; };
exports.onUpgradeRestore = function () {};
"#,
    );
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "upgrade_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    let old_vm = fx.control_vm(plugin.id()).unwrap();
    fx.script("upgrade_plugin", "\nvar calls = 0;\nexports.onAction = function () { calls++; kv.set('state', {build: 2, calls: calls}); };\n");
    let snapshot = fx.rt.reconcile_catalog(&fx.catalog());
    let state = snapshot.state_for(plugin.id()).expect("state");
    assert!(state.error.contains("does not export onUpgradeRestore"), "upgrade without restore state = {state:?}");
    assert!(Arc::ptr_eq(&fx.control_vm(plugin.id()).unwrap(), &old_vm), "rejected upgrade replaced the old VM");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    assert_contains(&fx.kv(plugin.id(), "state"), &[r#""build":1"#, r#""calls":2"#]);
}

/// Go TestPluginGojaControlBrokenHotReloadPreservesPreviousVM.
#[test]
fn broken_hot_reload_preserves_previous_vm() {
    let fx = Fixture::new("control_plugin", CONTROL_MANIFEST, COUNTING_V1);
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "control_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    fx.script("control_plugin", "exports.onAction = function () {");
    let broken = fx.catalog();
    let snapshot = fx.rt.reconcile_catalog(&broken);
    let state = snapshot.state_for("control_plugin").expect("state");
    assert!(state.reason.contains("previous runtime preserved") && !state.error.is_empty(), "broken hot reload state = {state:?}");
    fx.rt.apply_action(&by_id(&broken, "control_plugin"), &apply, b"{}").expect("action after broken reload");
    assert_contains(&fx.kv("control_plugin", "state"), &[r#""version":1"#, r#""calls":2"#]);
}

/// Go TestPluginGojaControlInvalidSurfaceHotReloadPreservesPreviousVM.
#[test]
fn invalid_surface_hot_reload_preserves_previous_vm() {
    let manifest = CONTROL_MANIFEST.replace(r#""permissions": ["kv"]"#, r#""permissions": ["kv", "ui"]"#);
    let fx = Fixture::new("control_plugin", &manifest, COUNTING_V1);
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "control_plugin");
    let apply = action(&plugin, "apply");
    fx.rt.apply_action(&plugin, &apply, b"{}").unwrap();
    fx.script("control_plugin", "\nui.register({static_dir: 'missing-ui', entry: 'index.html'});\nexports.onAction = function () { kv.set('state', {version: 2}); };\n");
    let broken = fx.catalog();
    let state = fx.rt.reconcile_catalog(&broken).state_for("control_plugin").expect("state");
    assert!(!state.error.is_empty() && state.reason.contains("previous runtime preserved"), "invalid surface state = {state:?}");
    fx.rt.apply_action(&by_id(&broken, "control_plugin"), &apply, b"{}").expect("action after invalid reload");
    assert_contains(&fx.kv("control_plugin", "state"), &[r#""version":1"#, r#""calls":2"#]);
}

/// Go TestPluginGojaControlScriptChangeClearsStaleTimers.
#[test]
fn script_change_clears_stale_timers() {
    let manifest = r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["timer"]}}"#;
    let fx = Fixture::new("control_plugin", manifest, "\nexports.onReconcile = function () {\n  timer.setInterval('stale_timer', 60000, {version: 1});\n};\n");
    fx.rt.reconcile_catalog(&fx.catalog());
    let timers = fx.rt.plugin_timer_list("control_plugin");
    assert!(matches!(&timers, GoValue::Array(items) if items.len() == 1), "timers = {timers:?}");
    fx.script("control_plugin", "\nexports.onReconcile = function () {};\n");
    fx.rt.reconcile_catalog(&fx.catalog());
    let timers = fx.rt.plugin_timer_list("control_plugin");
    assert!(matches!(&timers, GoValue::Array(items) if items.is_empty()), "timers after script change = {timers:?}");
}

/// Go TestPluginStateDisableInterruptsRunningControlHandler. The test
/// engine cannot be interrupted inside a pure-JavaScript loop; it stops
/// such a loop after its iteration limit and reports the deadline, so the
/// handler's error may come before the disable.
#[test]
fn state_disable_interrupts_running_control_handler() {
    let manifest = CONTROL_MANIFEST.replace(r#""id": "apply""#, r#""id": "spin""#);
    let fx = Arc::new(Fixture::new("control_plugin", &manifest, "\nexports.onAction = function () {\n  kv.set('started', {value: true});\n  for (;;) {}\n};\n"));
    let (catalog, _) = fx.reconcile();
    let plugin = by_id(&catalog, "control_plugin");
    let spin = action(&plugin, "spin");
    assert!(fx.control_vm("control_plugin").is_some(), "control VM missing after initial reconcile");
    let running = {
        let (fx, plugin, spin) = (fx.clone(), plugin.clone(), spin.clone());
        std::thread::spawn(move || fx.rt.apply_action(&plugin, &spin, b"{}"))
    };
    wait_for_plugin_record_for_test(&fx.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "started", Duration::from_secs(2));
    let started = Instant::now();
    veer_store::set_plugin_enabled(&fx.db.db, "control_plugin", false).unwrap();
    fx.rt.reconcile_catalog(&fx.catalog());
    assert!(running.join().unwrap().is_err(), "ApplyPluginAction(spin) error = nil, want an interrupt error");
    assert!(started.elapsed() <= Duration::from_secs(2), "disable interrupt took {:?}", started.elapsed());
    assert!(fx.control_vm("control_plugin").is_none(), "control VM still present after disabling running plugin");
}

/// Go TestPluginGojaControlRunsDeactivateHandler.
#[test]
fn runs_deactivate_handler() {
    let manifest = r#"{"api_version":"v1","id":"control_plugin","name":"Control Plugin","version":"0.1.0","kind":"control","control":{"main":"control.js","permissions":["kv"]}}"#;
    let fx = Fixture::new("control_plugin", manifest, "\nexports.onDeactivate = function (ctx) {\n  kv.set('deactivated', {reason: ctx.reason, kind: ctx.kind});\n};\n");
    fx.rt.reconcile_catalog(&fx.catalog());
    veer_store::set_plugin_enabled(&fx.db.db, "control_plugin", false).unwrap();
    fx.rt.reconcile_catalog(&fx.catalog());
    assert_contains(&fx.kv("control_plugin", "deactivated"), &[r#""kind":"deactivate""#, r#""reason":"plugin disabled, removed, or no longer loadable""#]);
}

/// A plugin that opens something in its reconcile and closes it when it is
/// deactivated, which only the instance that opened it can do.
const SESSION_MANIFEST: &str = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "resources": [{"id": "settings", "methods": ["list", "create"], "runtime_update": "runtime_apply"}],
  "actions": [{"id": "apply", "runtime_update": "runtime_apply"}, {"id": "status", "runtime_update": "runtime_query"}],
  "control": {"main": "control.js", "permissions": ["kv", "timer", "resource"]}
}"#;

const SESSION_PLUGIN: &str = r#"
var session = 'none';
function ran(kind) { kv.set('ran_' + kind, {value: true}); }
exports.onReconcile = function () {
  session = 'opened';
  timer.setInterval('keepalive', 60000);
};
exports.onTimer = function () { ran('timer'); };
exports.onAction = function (ctx) { ran(ctx.action.id); return {session: session}; };
exports.onResourceApply = function () { ran('resource_apply'); };
"#;

/// Keeps a handler of the plugin running until [`release`], in short loops
/// (the test engine limits one).
const WAIT_FOR_RELEASE: &str = r#"
var until = 0;
function released() {
  for (var i = 0; i < 100 && Date.now() < until; i++) if (kv.get('released')) return true;
  return Date.now() >= until;
}
function waitForRelease() {
  until = Date.now() + 10000;
  while (!released()) {}
  return !!kv.get('released');
}
"#;

fn release(fx: &Fixture) {
    let record = veer_store::PluginRecord {
        plugin_id: "control_plugin".into(),
        resource_id: PLUGIN_CONTROL_KV_RESOURCE_ID.into(),
        record_key: "released".into(),
        data_json: "true".into(),
        enabled: true,
        ..Default::default()
    };
    veer_store::add_plugin_record(&fx.db.db, &record).unwrap();
}

fn keepalive() -> PluginControlTimerKey {
    PluginControlTimerKey { plugin_id: "control_plugin".into(), name: "keepalive".into() }
}

/// Lets the keepalive timer of the plugin come due.
fn fire_keepalive(fx: &Fixture) {
    let generation = fx.rt.mu.lock().timers[&keepalive()].generation;
    fx.rt.fire_plugin_timer(&keepalive(), generation);
}

/// What still calls a plugin after it was disabled and before the reconcile
/// that follows is refused, and leaves the plugin as it is: the reconcile
/// runs onDeactivate, in the instance that has something to close.
#[test]
fn a_refused_call_of_a_disabled_plugin_leaves_its_deactivation_to_the_reconcile() {
    for kind in ["timer", "apply", "status", "resource_apply"] {
        let source = format!("{SESSION_PLUGIN}exports.onDeactivate = function () {{ kv.set('deactivated', {{session: session}}); }};\n");
        let fx = Fixture::new("control_plugin", SESSION_MANIFEST, &source);
        let (catalog, _) = fx.reconcile();
        let plugin = by_id(&catalog, "control_plugin");
        veer_store::set_plugin_enabled(&fx.db.db, "control_plugin", false).unwrap();
        let refused = match kind {
            "timer" => {
                fire_keepalive(&fx);
                None
            }
            "apply" => fx.rt.apply_action(&plugin, &action(&plugin, "apply"), b"{}").err(),
            "status" => fx.rt.query_action(&plugin, &action(&plugin, "status"), b"{}").err(),
            _ => fx.rt.apply_resource_data(&plugin, &plugin.resources[0], &[]).err(),
        };
        assert!(kind == "timer" || refused.as_ref().is_some_and(crate::plugin_control_runtime::is_plugin_control_disabled_by_state), "{kind}: {refused:?}");
        assert!(kv_data(&fx.db, "control_plugin", &format!("ran_{kind}")).is_none(), "{kind} ran in a disabled plugin");

        fx.rt.reconcile_catalog(&fx.catalog());
        let deactivated = kv_data(&fx.db, "control_plugin", "deactivated");
        assert!(deactivated.as_ref().is_some_and(|data| data.contains(r#""session":"opened""#)), "{kind}: onDeactivate saw {deactivated:?}");
        assert!(fx.control_vm("control_plugin").is_none(), "{kind}: the instance stayed");
        assert!(!fx.rt.mu.lock().timers.contains_key(&keepalive()), "{kind}: the timer stayed");
    }
}

/// The same while onDeactivate runs, which takes a while for a plugin that
/// says goodbye to another host: a timer that comes due then does not take
/// the plugin away from under it.
#[test]
fn a_timer_due_while_a_plugin_is_deactivated_does_not_end_its_handler() {
    let source = format!(
        "{SESSION_PLUGIN}{WAIT_FOR_RELEASE}{}",
        r#"
exports.onDeactivate = function () {
  kv.set('deactivating', {value: true});
  kv.set('deactivated', {released: waitForRelease(), session: session});
};
"#
    );
    let fx = Arc::new(Fixture::new("control_plugin", SESSION_MANIFEST, &source));
    fx.reconcile();
    veer_store::set_plugin_enabled(&fx.db.db, "control_plugin", false).unwrap();
    let reconcile = {
        let fx = fx.clone();
        std::thread::spawn(move || {
            fx.rt.reconcile_catalog(&fx.catalog());
        })
    };
    wait_for_plugin_record_for_test(&fx.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "deactivating", Duration::from_secs(5));
    fire_keepalive(&fx);
    release(&fx);
    reconcile.join().unwrap();
    assert_contains(&fx.kv("control_plugin", "deactivated"), &[r#""session":"opened""#, r#""released":true"#]);
    assert!(kv_data(&fx.db, "control_plugin", "ran_timer").is_none(), "the timer ran in a disabled plugin");
    assert!(fx.control_vm("control_plugin").is_none(), "the instance stayed");
}

/// A timer handler is followed by the resources that failed to apply before.
/// Not when the plugin is disabled meanwhile: its onDeactivate is next then,
/// and they would set up again what that took down.
#[test]
fn a_timer_of_a_plugin_disabled_meanwhile_applies_no_resource_again() {
    let manifest = SESSION_MANIFEST.replace(
        r#""runtime_update": "runtime_apply"}],"#,
        r#""runtime_update": "runtime_apply"}, {"id": "rules", "methods": ["list"], "runtime_update": "runtime_apply"}],"#,
    );
    for (disabled_in, applied) in [("", ["settings", "rules"].as_slice()), ("timer", &[]), ("settings", &["settings"])] {
        let source = format!(
            "{SESSION_PLUGIN}{WAIT_FOR_RELEASE}function step(name) {{ ran(name); if (name === '{disabled_in}') waitForRelease(); }}\n\
             exports.onTimer = function () {{ step('timer'); }};\nexports.onResourceApply = function (ctx) {{ step(ctx.resource.id); }};\n"
        );
        let fx = Arc::new(Fixture::new("control_plugin", &manifest, &source));
        fx.reconcile();
        for resource in ["settings", "rules"] {
            let failed = veer_store::PluginRuntimeStatus {
                plugin_id: "control_plugin".into(),
                target_type: "resource".into(),
                target_id: resource.into(),
                status: "error".into(),
                ..Default::default()
            };
            veer_store::upsert_plugin_runtime_status(&fx.db.db, failed).unwrap();
        }
        let timer = {
            let fx = fx.clone();
            std::thread::spawn(move || fire_keepalive(&fx))
        };
        if !disabled_in.is_empty() {
            let running = format!("ran_{disabled_in}");
            wait_for_plugin_record_for_test(&fx.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, &running, Duration::from_secs(5));
            veer_store::set_plugin_enabled(&fx.db.db, "control_plugin", false).unwrap();
            release(&fx);
        }
        timer.join().unwrap();
        let ran: Vec<&str> = ["settings", "rules"].into_iter().filter(|id| kv_data(&fx.db, "control_plugin", &format!("ran_{id}")).is_some()).collect();
        assert_eq!(ran, applied, "disabled in {disabled_in:?}: resources applied after the timer");
    }
}

/// Go TestPluginGojaControlKVSetHonorsRecordLimit.
#[test]
fn kv_set_honors_record_limit() {
    let fx = Fixture::new("control_plugin", CONTROL_MANIFEST, "\nexports.onAction = function () {\n  kv.set('overflow', {value: true});\n};\n");
    let plugin = load_test_plugin_by_id(&fx.cfg, "control_plugin");
    for i in 0..crate::plugin_control_runtime::PLUGIN_CONTROL_MAX_KV_RECORDS {
        veer_store::add_plugin_record(
            &fx.db.db,
            &veer_store::PluginRecord {
                plugin_id: "control_plugin".into(),
                resource_id: PLUGIN_CONTROL_KV_RESOURCE_ID.into(),
                record_key: format!("k{i:04}"),
                data_json: r#"{"value":true}"#.into(),
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let err = fx.rt.apply_action(&plugin, &plugin.actions[0], b"{}").expect_err("record limit");
    assert!(format!("{err:#}").contains("kv.set: resource record limit reached"), "{err:#}");
    assert!(kv_data(&fx.db, "control_plugin", "overflow").is_none());
}
