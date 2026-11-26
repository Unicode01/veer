//! Port of plugin_control_health_test.go.

use std::sync::Arc;

use super::*;
use crate::model::{Config, PluginAction};
use crate::plugin_control_runtime::test_support::plugins_enabled_test_config;
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers};

fn ms(n: i64) -> GoDuration {
    GoDuration(n * 1_000_000)
}

/// Go TestPluginControlCircuitIsolatesFailingHandlerAndRecovers.
#[test]
fn circuit_isolates_failing_handler_and_recovers() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default()).unwrap();
    let plugin = LoadedPlugin { plugin_manifest_id: "circuit_plugin".into(), ..Default::default() };
    let event = PluginControlEvent { action: Some(PluginAction { id: "fail".into(), ..Default::default() }), ..PluginControlEvent::kind("action") };
    let started = GoTime::unix(100, 0);

    for i in 0..PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD {
        let invocation = rt.begin_plugin_control_invocation(&plugin, &event, started.add(ms(i))).unwrap_or_else(|err| panic!("begin failure {i}: {err:#}"));
        let finished = invocation.started.add(ms(5));
        rt.finish_plugin_control_invocation(invocation, Some(&anyhow!("handler failed")), finished);
    }

    let err = rt.begin_plugin_control_invocation(&plugin, &event, started.add(ms(20))).expect_err("open circuit");
    assert!(format!("{err:#}").contains("is open until"), "begin open circuit error = {err:#}");
    let other = PluginControlEvent { action: Some(PluginAction { id: "healthy".into(), ..Default::default() }), ..PluginControlEvent::kind("action") };
    let other_invocation = rt.begin_plugin_control_invocation(&plugin, &other, started.add(ms(20))).expect("healthy handler was blocked by another circuit");
    let finished = other_invocation.started.add(ms(1));
    rt.finish_plugin_control_invocation(other_invocation, None, finished);

    let health = rt.plugin_control_health_snapshot(plugin.id());
    assert!(
        health.status == "quarantined" && health.open_circuits == 1 && health.failures == PLUGIN_CONTROL_CIRCUIT_FAILURE_THRESHOLD as u64 && health.rejected == 1,
        "health while open = {health:?}"
    );
    assert!(health.average_duration_ms > 0.0 && health.max_duration_ms >= 5.0, "health duration metrics = {health:?}");

    let probe_at = started.add(GoDuration(2 * PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF.0));
    let probe = rt.begin_plugin_control_invocation(&plugin, &event, probe_at.clone()).expect("begin recovery probe");
    assert!(probe.probe, "expired circuit invocation was not marked as a recovery probe");
    rt.finish_plugin_control_invocation(probe, None, probe_at.add(ms(2)));
    let health = rt.plugin_control_health_snapshot(plugin.id());
    assert!(health.status == "healthy" && health.open_circuits == 0, "health after successful recovery probe = {health:?}");
    let _ = rt.close_runtime();
}

/// Go TestPluginControlCircuitBackoffIsBounded.
#[test]
fn circuit_backoff_is_bounded() {
    assert_eq!(plugin_control_circuit_backoff(1), PLUGIN_CONTROL_CIRCUIT_BASE_BACKOFF);
    assert_eq!(plugin_control_circuit_backoff(100), PLUGIN_CONTROL_CIRCUIT_MAX_BACKOFF);
    assert_eq!(plugin_control_circuit_backoff(3), GoDuration::from_secs(4));
}

#[test]
fn circuits_are_dropped_when_the_plugin_or_its_files_change() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default()).unwrap();
    let plugin = |id: &str, version: &str, fingerprint: &str| {
        let mut plugin = LoadedPlugin { plugin_manifest_id: id.into(), plugin_manifest__version: version.into(), ..Default::default() };
        plugin.source_fingerprint = fingerprint.into();
        plugin
    };
    let event = PluginControlEvent::kind("timer");
    for id in ["kept", "bumped", "edited", "gone"] {
        let invocation = rt.begin_plugin_control_invocation(&plugin(id, "1.0.0", "a"), &event, GoTime::unix(1, 0)).unwrap();
        rt.finish_plugin_control_invocation(invocation, None, GoTime::unix(2, 0));
    }
    let previous: BTreeMap<String, LoadedPlugin> =
        ["kept", "bumped", "edited", "gone"].iter().map(|id| (id.to_string(), plugin(id, "1.0.0", "a"))).collect();
    let current: BTreeMap<String, LoadedPlugin> =
        [plugin("kept", "1.0.0", "a"), plugin("bumped", "1.1.0", "a"), plugin("edited", "1.0.0", "b")].into_iter().map(|p| (p.id().to_string(), p)).collect();
    rt.reconcile_plugin_control_circuits(Some(&previous), &current);
    let ids: Vec<String> = rt.ext.circuits.lock().values().map(|circuit| circuit.plugin_id.clone()).collect();
    assert_eq!(ids, vec!["kept".to_string()]);
    // A first reconcile (no previous plugins) drops every circuit, as in Go.
    rt.reconcile_plugin_control_circuits(None, &current);
    assert!(rt.ext.circuits.lock().is_empty());
    let _ = rt.close_runtime();
}
