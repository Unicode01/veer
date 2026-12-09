//! Port of plugin_mutation_gate_test.go. TestPluginActionWaitsForBackgroundReconcilePass
//! (through the HTTP API) is in api/plugin_tests.rs;
//! TestPluginPackageMigrationWaitsForReconcilePass came with 3c-12.

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use super::*;

/// Go TestBackgroundReconcilePassDefersToAPIMutation.
#[test]
fn background_reconcile_pass_defers_to_api_mutation() {
    let pm = Arc::new(ProcessManager::bare());
    let mut release = pm.plugin_mutation_gate.enter_mutation();
    let (ran, err) = pm.reconcile_plugins_in_background();
    assert!(!ran && err.is_ok(), "pass during an API mutation ran={ran}");
    release.release();
    let (ran, err) = pm.reconcile_plugins_in_background();
    assert!(ran && err.is_ok(), "pass after the mutation ran={ran} err={:?}", err.err().map(|err| format!("{err:#}")));

    // And an API mutation waits for a pass that is running.
    assert!(pm.plugin_mutation_gate.try_enter_pass(), "idle gate refused a pass");
    let (tx, rx) = mpsc::channel();
    {
        let pm = pm.clone();
        std::thread::spawn(move || {
            drop(pm.plugin_mutation_gate.enter_mutation());
            let _ = tx.send(());
        });
    }
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err(), "an API mutation entered during a pass");
    pm.plugin_mutation_gate.leave_pass();
    rx.recv_timeout(Duration::from_secs(2)).expect("the API mutation never entered after the pass");
}

/// Go TestPluginChangesTakeTurns.
#[test]
fn plugin_changes_take_turns() {
    let pm = Arc::new(ProcessManager::bare());
    let mut first = pm.enter_plugin_change();
    let (tx, rx) = mpsc::channel();
    {
        let pm = pm.clone();
        std::thread::spawn(move || {
            drop(pm.enter_plugin_change());
            let _ = tx.send(());
        });
    }
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err(), "a second change entered while the first ran");
    first.release();
    first.release(); // leaving twice is harmless
    rx.recv_timeout(Duration::from_secs(2)).expect("the second change never entered after the first");
    assert!(pm.plugin_mutation_gate.try_enter_pass(), "the gate refused a background pass after every change left");
    pm.plugin_mutation_gate.leave_pass();
}

#[test]
fn a_pass_is_refused_while_another_runs() {
    let gate = PluginMutationGate::default();
    assert!(gate.try_enter_pass());
    assert!(!gate.try_enter_pass());
    assert_eq!(gate.busy(), (false, true));
    gate.leave_pass();
    let guard = gate.enter_mutation();
    assert!(!gate.try_enter_pass());
    drop(guard);
    assert_eq!(gate.busy(), (false, false));
}

/// Go TestPluginPackageMigrationWaitsForReconcilePass: a package install or
/// batch that opens its resource migration while a reconcile pass owns one
/// waits for the pass instead of failing.
#[test]
fn plugin_package_migration_waits_for_reconcile_pass() {
    use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_config, write_plugin_control_script, write_test_plugin, TempDir};
    use crate::plugin_package_trust::PluginPackageManager;
    use crate::plugin_package_types::{PluginPackageBatchTransaction, PluginPackageTransaction};

    let dir = TempDir::new();
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    write_test_plugin(
        &dir.0,
        "gate_slow",
        r#"{
  "api_version":"v1","id":"gate_slow","name":"Gate Slow","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register"]}
}"#,
    );
    // The inner loop keeps the outer one under the test engine's loop
    // iteration limit (see plugin_control_script/test_engine.rs).
    write_plugin_control_script(
        &dir.0,
        "gate_slow",
        r#"
function spin() { for (var i = 0; i < 200; i++) {} }
exports.onReconcile = function () { var end = Date.now() + 500; while (Date.now() < end) { spin(); } };
"#,
    );
    let control = new_test_runtime(&db, &cfg);
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(cfg.clone()), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(control.clone());

    for kind in ["package", "batch"] {
        let pass = {
            let pm = pm.clone();
            std::thread::spawn(move || pm.reconcile_plugins_for_runtime_with_error().1)
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while control.plugin_resource_migration_transaction_id().is_empty() {
            assert!(std::time::Instant::now() < deadline, "{kind}: the pass never opened its transaction");
            std::thread::sleep(Duration::from_millis(1));
        }
        let id = crate::plugin_package_trust::new_plugin_package_id().unwrap();
        let manager = PluginPackageManager {
            cfg: Some(cfg.clone()),
            db: Some(db.db.clone()),
            pm: Some(&pm),
            plugins_root: String::new(),
            state_root: String::new(),
            runtime_apply: None,
            runtime_apply_batch: None,
            batch_fault: None,
            suppress_probation: Default::default(),
            probation_recovery: Default::default(),
            repository_http_client: None,
            state_touch: Default::default(),
        };
        let begun = if kind == "package" {
            manager.begin_package_resource_migration(&PluginPackageTransaction { resource_migration_id: id.clone(), ..Default::default() })
        } else {
            manager.begin_plugin_package_batch_resource_migration(&PluginPackageBatchTransaction { resource_migration_id: id.clone(), ..Default::default() })
        };
        if let Err(err) = begun {
            panic!("{kind}: begin during a pass: {err:#}");
        }
        if let Err(err) = pass.join().unwrap() {
            panic!("{kind}: pass: {err:#}");
        }
        assert_eq!(control.plugin_resource_migration_transaction_id(), id, "{kind}: open transaction");
        control.rollback_plugin_resource_migration_transaction().unwrap();
    }
    let _ = control.close_runtime();
}
