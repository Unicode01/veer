//! Port of plugin_mutation_gate_test.go. The cases that run a real
//! reconcile pass (TestPluginActionWaitsForBackgroundReconcilePass,
//! TestPluginPackageMigrationWaitsForReconcilePass, and the second half of
//! TestBackgroundReconcilePassDefersToAPIMutation) need
//! `reconcile_plugins_for_runtime_with_error` (plugin_dataplane.go, 3c-10).

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use super::*;

/// Go TestBackgroundReconcilePassDefersToAPIMutation (the gate; a pass that
/// runs is 3c-10's).
#[test]
fn background_reconcile_pass_defers_to_api_mutation() {
    let pm = Arc::new(ProcessManager::bare());
    let mut release = pm.plugin_mutation_gate.enter_mutation();
    let (ran, err) = pm.reconcile_plugins_in_background();
    assert!(!ran && err.is_ok(), "pass during an API mutation ran={ran}");
    release.release();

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
