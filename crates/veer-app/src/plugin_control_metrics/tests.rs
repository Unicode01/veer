//! Port of plugin_control_metrics_test.go.

use std::sync::Arc;

use super::*;
use crate::model::{Config, PluginControl};
use crate::plugin_control_runtime::test_support::{
    new_test_runtime, open_test_db, plugins_enabled_test_config, runtime_test_host, test_catalog, test_config, write_plugin_control_script,
    write_test_plugin, TempDir,
};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers};
use crate::plugin_control_script::test_engine::run_test_js;

struct Closer(Arc<PluginControlManager>);

impl Drop for Closer {
    fn drop(&mut self) {
        let _ = self.0.close_runtime();
    }
}

/// Go `&pluginControlManager{pluginMetrics: ...}`: a runtime without a
/// database.
fn bare_runtime() -> Arc<PluginControlManager> {
    new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), PluginControlControllers::default()).unwrap()
}

fn metric_plugin(id: &str, permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".to_string(),
        permissions: permissions.iter().map(|value| value.to_string()).collect(),
        ..Default::default()
    }));
    plugin
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
}

/// Go TestPluginMetricsGojaAPIValidatesAndAggregates.
#[test]
fn metrics_api_validates_and_aggregates() {
    let rt = bare_runtime();
    let _closer = Closer(rt.clone());
    let plugin = metric_plugin("metric_plugin", &["metrics"]);
    let host = runtime_test_host(&rt, &plugin, false);
    run_test_js(
        &host,
        r#"
metrics.counter('requests_total', {direction: 'forward'});
metrics.counter('requests_total', 2, {direction: 'forward'});
metrics.gauge('session_up', 1, {wan: 'wan0'});
"#,
    )
    .unwrap();
    let metrics = rt.plugin_metric_snapshot(plugin.id());
    assert_eq!(metrics.len(), 2, "metrics = {metrics:?}, want two series");
    assert!(
        metrics[0].name == "requests_total"
            && metrics[0].r#type == PLUGIN_METRIC_TYPE_COUNTER
            && metrics[0].value == 3.0
            && metrics[0].labels.get("direction").map(String::as_str) == Some("forward"),
        "counter = {:?}",
        metrics[0]
    );
    assert!(
        metrics[1].name == "session_up"
            && metrics[1].r#type == PLUGIN_METRIC_TYPE_GAUGE
            && metrics[1].value == 1.0
            && metrics[1].labels.get("wan").map(String::as_str) == Some("wan0"),
        "gauge = {:?}",
        metrics[1]
    );
    for (source, want) in [
        ("metrics.gauge('requests_total', 1, {direction: 'forward'});", "already a counter"),
        ("metrics.counter('bad name');", "must match"),
        ("metrics.gauge('bad_label', 1, {key: 1});", "must be a string"),
        ("metrics.gauge('not_finite', Infinity);", "finite number"),
        ("metrics.counter('requests_total', -1);", "must not be negative"),
    ] {
        let err = run_test_js(&host, source).expect_err(source);
        assert!(err.contains(want), "{source} error = {err}, want {want}");
    }
    run_test_js(&host, "metrics.delete('requests_total', {direction: 'forward'});").unwrap();
    let metrics = rt.plugin_metric_snapshot(plugin.id());
    assert!(metrics.len() == 1 && metrics[0].name == "session_up", "metrics after delete = {metrics:?}");
    run_test_js(&host, "metrics.clear();").unwrap();
    assert!(rt.plugin_metric_snapshot(plugin.id()).is_empty(), "metrics after clear");
}

/// Go TestPluginMetricsPermissionIsRequired.
#[test]
fn metrics_permission_is_required() {
    let rt = bare_runtime();
    let _closer = Closer(rt.clone());
    let host = runtime_test_host(&rt, &metric_plugin("no_metrics", &[]), false);
    let err = run_test_js(&host, "metrics.counter('requests_total');").unwrap_err();
    assert!(err.contains("permission metrics is required"), "permission error = {err}");
}

/// Go TestPluginMetricRuntimeEnforcesCardinalityLimits.
#[test]
fn metric_runtime_enforces_cardinality_limits() {
    let rt = bare_runtime();
    let _closer = Closer(rt.clone());
    for i in 0..PLUGIN_METRIC_MAX_NAMES_PER_PLUGIN {
        rt.update_plugin_metric("names", &format!("metric_{i}"), PLUGIN_METRIC_TYPE_GAUGE, i as f64, None, false).unwrap();
    }
    let err = rt.update_plugin_metric("names", "one_too_many", PLUGIN_METRIC_TYPE_GAUGE, 1.0, None, false).unwrap_err();
    assert!(format!("{err:#}").contains("name limit"), "name limit error = {err:#}");

    for i in 0..PLUGIN_METRIC_MAX_SERIES_PER_PLUGIN {
        rt.update_plugin_metric("series", "connections", PLUGIN_METRIC_TYPE_GAUGE, i as f64, Some(&labels(&[("id", &i.to_string())])), false).unwrap();
    }
    let err = rt.update_plugin_metric("series", "connections", PLUGIN_METRIC_TYPE_GAUGE, 1.0, Some(&labels(&[("id", "overflow")])), false).unwrap_err();
    assert!(format!("{err:#}").contains("series limit"), "series limit error = {err:#}");
}

/// Go TestPluginMetricsCrossIsolatedHostBoundary.
#[test]
fn metrics_cross_isolated_host_boundary() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "isolated_metrics",
        r#"{
  "api_version":"v1",
  "id":"isolated_metrics",
  "name":"Isolated Metrics",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "control":{"main":"control.js","permissions":["metrics","worker"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "isolated_metrics",
        r#"
exports.onReconcile = function () {
  metrics.counter('reconciles_total', 2, {source: 'isolated'});
  metrics.gauge('ready', 1);
  worker.call('metrics', 'onWork', {});
};
exports.onWork = function () {
  metrics.counter('worker_calls_total', {worker: 'metrics'});
  return {ok: true};
};
"#,
    );
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let snapshot = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = snapshot.state_for("isolated_metrics").expect("isolated metric plugin state");
    assert!(state.error.is_empty(), "isolated metric plugin state = {state:?}");
    let metrics = &state.metrics;
    assert_eq!(metrics.len(), 3, "isolated metric snapshot = {metrics:?}, want three metrics");
    assert!(
        metrics[0].name == "ready"
            && metrics[0].value == 1.0
            && metrics[1].name == "reconciles_total"
            && metrics[1].value == 2.0
            && metrics[2].name == "worker_calls_total"
            && metrics[2].value == 1.0,
        "isolated metric snapshot = {metrics:?}"
    );
}

/// Go TestPluginMetricsSurviveHotReloadAndClearOnDisable.
#[test]
fn metrics_survive_hot_reload_and_clear_on_disable() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "reload_metrics",
        r#"{
  "api_version":"v1",
  "id":"reload_metrics",
  "name":"Reload Metrics",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "control":{"main":"control.js","permissions":["metrics"]}
}"#,
    );
    let write_control = |version: i32| {
        write_plugin_control_script(
            &dir.0,
            "reload_metrics",
            &format!(
                r#"
var version = {version};
exports.onReconcile = function () {{ metrics.counter('reconciles_total'); }};
exports.onUpgradeSnapshot = function () {{ return {{version: version}}; }};
exports.onUpgradeRestore = function () {{}};
"#
            ),
        )
    };
    write_control(1);
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let rt = new_test_runtime(&db, &cfg);
    let _closer = Closer(rt.clone());
    let assert_metric_value = |want: f64| {
        let metrics = rt.plugin_metric_snapshot("reload_metrics");
        assert!(
            metrics.len() == 1 && metrics[0].name == "reconciles_total" && metrics[0].value == want,
            "metrics = {metrics:?}, want reconciles_total={want}"
        );
    };

    let first = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = first.state_for("reload_metrics").expect("initial state");
    assert!(state.error.is_empty(), "initial state = {state:?}");
    assert_metric_value(1.0);

    write_control(2);
    let second = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = second.state_for("reload_metrics").expect("updated state");
    assert!(state.error.is_empty(), "updated state = {state:?}");
    assert_metric_value(2.0);

    write_plugin_control_script(&dir.0, "reload_metrics", "this is not valid javascript");
    let failed = rt.reconcile_catalog(&test_catalog(&cfg, Some(&db)));
    let state = failed.state_for("reload_metrics").unwrap_or_default();
    assert!(state.reason.contains("previous runtime preserved"), "failed update state = {state:?}");
    assert_metric_value(2.0);

    rt.reconcile_catalog(&PluginCatalog::default());
    let metrics = rt.plugin_metric_snapshot("reload_metrics");
    assert!(metrics.is_empty(), "disabled plugin metrics = {metrics:?}, want empty");
}

/// Go TestClearInactivePluginMetricsRemovesRevokedPermission.
#[test]
fn clear_inactive_plugin_metrics_removes_revoked_permission() {
    let rt = bare_runtime();
    let _closer = Closer(rt.clone());
    rt.update_plugin_metric("active", "value", PLUGIN_METRIC_TYPE_GAUGE, 1.0, None, false).unwrap();
    rt.update_plugin_metric("revoked", "value", PLUGIN_METRIC_TYPE_GAUGE, 1.0, None, false).unwrap();
    rt.clear_inactive_plugin_metrics(&BTreeMap::from([
        ("active".to_string(), metric_plugin("active", &["metrics"])),
        ("revoked".to_string(), metric_plugin("revoked", &[])),
    ]));
    assert_eq!(rt.plugin_metric_snapshot("active").len(), 1, "active plugin metric was removed");
    assert!(rt.plugin_metric_snapshot("revoked").is_empty(), "revoked plugin metric was retained");
}

/// Go's series key: the sorted labels, length-prefixed.
#[test]
fn series_key_is_length_prefixed() {
    assert_eq!(plugin_metric_series_key("m", None), "m");
    assert_eq!(plugin_metric_series_key("m", Some(&labels(&[("b", "2"), ("a", "x=y")]))), "m\x001:a=3:x=y\x001:b=1:2");
    assert!(plugin_metric_name_matches("a.b-c_9") && !plugin_metric_name_matches("9a") && !plugin_metric_name_matches(&"a".repeat(65)));
    assert!(plugin_metric_label_key_matches("_x9") && !plugin_metric_label_key_matches("a-b") && !plugin_metric_label_key_matches(&"a".repeat(33)));
}

use crate::model::PluginCatalog;
