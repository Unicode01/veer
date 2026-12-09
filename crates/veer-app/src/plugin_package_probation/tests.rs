//! The skipped idle probation checks (not in Go).

use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::plugin_package_trust::test_support::new_plugin_package_manager_for_test;

#[test]
fn idle_probation_checks_wait_for_a_package_manager_or_the_recheck() {
    let now = GoTime::now();
    assert!(!plugin_package_probation_check_idle(None, 7, &now), "no idle check yet");
    let idle = (7, now.clone());
    assert!(plugin_package_probation_check_idle(Some(&idle), 7, &now.add(GoDuration::from_secs(5))));
    assert!(!plugin_package_probation_check_idle(Some(&idle), 8, &now.add(GoDuration::from_secs(5))), "a manager was built since");
    let due = now.add(PLUGIN_PACKAGE_PROBATION_IDLE_RECHECK_EVERY);
    assert!(!plugin_package_probation_check_idle(Some(&idle), 7, &due), "the idle recheck is due");
}

#[test]
fn a_package_manager_moves_the_generation_when_built_and_dropped() {
    let before = plugin_package_state_generation();
    let fixture = new_plugin_package_manager_for_test();
    let built = plugin_package_state_generation();
    assert!(built > before, "building a manager moves the generation");
    // A probation written now is seen by a check because the drop moves the
    // generation after the write.
    let record = fixture.manager.start_plugin_package_probation("idle_probe", "1.0.0", "", false).expect("start probation");
    assert_eq!(record.plugin_id, "idle_probe");
    drop(fixture);
    assert!(plugin_package_state_generation() > built, "dropping a manager moves the generation");
}
