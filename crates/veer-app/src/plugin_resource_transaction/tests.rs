//! Port of plugin_resource_transaction_test.go.

use std::path::Path;

use crate::plugin_control_runtime::test_support::{new_test_runtime, open_test_db, test_catalog, test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_resource_migration::test_support::{assert_plugin_reconcile_success, assert_plugin_resource_record_json, transaction_plugin_with_runtime_surface_for_test};

/// Go `writePluginResourceTransactionFixture`.
fn write_plugin_resource_transaction_fixture(dir: &Path, runtime_apply: bool) {
    write_test_plugin(
        dir,
        "transaction_plugin",
        r#"{
  "api_version":"v1","id":"transaction_plugin","name":"Transaction Plugin","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register","resource"]}
}"#,
    );
    let (runtime_update, apply_handler) = if runtime_apply {
        (
            "runtime_apply",
            r#"
exports.onResourceApply = function (ctx) {
  if (ctx.resource.id !== "beta") return;
  for (var i = 0; i < ctx.records.length; i++) {
    if (ctx.records[i].data && ctx.records[i].data.fail === true) throw new Error("injected beta apply failure");
  }
};"#,
        )
    } else {
        ("manual", "")
    };
    write_plugin_control_script(
        dir,
        "transaction_plugin",
        &format!(
            r#"
plugin.resource({{id:"alpha", methods:["list","get","create","update","delete"], control_methods:["list","get","create","update","delete"], runtime_update:"{runtime_update}", schema:{{type:"object",required:["value"],properties:{{value:{{type:"integer"}}}},additionalProperties:false}}}});
plugin.resource({{id:"beta", methods:["list","get","create","update","delete"], control_methods:["list","get","create","update","delete"], runtime_update:"{runtime_update}", schema:{{type:"object",required:["value"],properties:{{value:{{type:"integer"}},fail:{{type:"boolean"}}}},additionalProperties:false}}}});
plugin.action({{id:"apply", runtime_update:"runtime_query", max_payload_bytes:1048576}});
exports.onReconcile = function () {{}};
exports.onAction = function (ctx) {{ return resources.transaction(ctx.payload.operations, {{apply:ctx.payload.apply === true}}); }};
{apply_handler}"#
        ),
    );
}

/// Go TestPluginResourceTransactionCommitsAllOrNothing.
#[test]
fn transaction_commits_all_or_nothing() {
    let dir = TempDir::new();
    write_plugin_resource_transaction_fixture(&dir.0, false);
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let catalog = test_catalog(&cfg, Some(&db));
    assert_plugin_reconcile_success(&rt, &catalog, "transaction_plugin");
    let plugin = transaction_plugin_with_runtime_surface_for_test(&rt, &catalog, "transaction_plugin");
    let action = plugin.actions[0].clone();

    rt.query_action(
        &plugin,
        &action,
        br#"{
  "operations": [
    {"op":"set","resource":"alpha","key":"default","data":{"value":1}},
    {"op":"set","resource":"beta","key":"default","data":{"value":2}}
  ]
}"#,
    )
    .unwrap_or_else(|err| panic!("initial transaction error = {err:#}"));
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "alpha", "default", r#"{"value":1}"#);
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "beta", "default", r#"{"value":2}"#);

    let err = rt
        .query_action(
            &plugin,
            &action,
            br#"{
  "operations": [
    {"op":"set","resource":"alpha","key":"default","data":{"value":10}},
    {"op":"set","resource":"beta","key":"default","data":{"value":"invalid"}}
  ]
}"#,
        )
        .unwrap_err();
    assert!(format!("{err:#}").contains("does not match schema"), "invalid transaction error = {err:#}");
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "alpha", "default", r#"{"value":1}"#);
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "beta", "default", r#"{"value":2}"#);
    let _ = rt.close_runtime();
}

/// Go TestPluginResourceTransactionRestoresDatabaseAndRuntimeOnApplyFailure.
#[test]
fn transaction_restores_database_and_runtime_on_apply_failure() {
    let dir = TempDir::new();
    write_plugin_resource_transaction_fixture(&dir.0, true);
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let catalog = test_catalog(&cfg, Some(&db));
    assert_plugin_reconcile_success(&rt, &catalog, "transaction_plugin");
    let plugin = transaction_plugin_with_runtime_surface_for_test(&rt, &catalog, "transaction_plugin");
    let action = plugin.actions[0].clone();
    rt.query_action(
        &plugin,
        &action,
        br#"{
  "operations": [
    {"op":"set","resource":"alpha","key":"default","data":{"value":1}},
    {"op":"set","resource":"beta","key":"default","data":{"value":2,"fail":false}}
  ],
  "apply": true
}"#,
    )
    .unwrap_or_else(|err| panic!("seed transaction error = {err:#}"));

    let err = rt
        .query_action(
            &plugin,
            &action,
            br#"{
  "operations": [
    {"op":"set","resource":"alpha","key":"default","data":{"value":10}},
    {"op":"set","resource":"beta","key":"default","data":{"value":20,"fail":true}}
  ],
  "apply": true
}"#,
        )
        .unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("injected beta apply failure") && text.contains("changes rolled back"), "failing apply transaction error = {text}");
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "alpha", "default", r#"{"value":1}"#);
    assert_plugin_resource_record_json(&db.db, "transaction_plugin", "beta", "default", r#"{"fail":false,"value":2}"#);
    let _ = rt.close_runtime();
}

/// Go TestPluginCrossResourceTransactionEnforcesAccessAndIsAtomic.
#[test]
fn cross_resource_transaction_enforces_access_and_is_atomic() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "target_plugin",
        r#"{
  "api_version":"v1","id":"target_plugin","name":"Target","version":"1.0.0","kind":"control",
  "control":{"main":"control.js","permissions":["plugin.register"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "target_plugin",
        r#"
plugin.resource({id:"settings", methods:["list","get","create","update","delete"], schema:{type:"object",required:["value"],properties:{value:{type:"integer"}},additionalProperties:false}});
exports.onReconcile = function () {};
"#,
    );
    write_test_plugin(
        &dir.0,
        "orchestrator",
        r#"{
  "api_version":"v1","id":"orchestrator","name":"Orchestrator","version":"1.0.0","kind":"control",
  "dependencies":[{"id":"target_plugin","version":"^1.0.0"}],
  "control":{
    "main":"control.js",
    "permissions":["plugin.register","plugin.resource"],
    "resource_access":[{"plugin":"target_plugin","resource":"settings","methods":["create","update","delete"]}]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "orchestrator",
        r#"
plugin.action({id:"apply", runtime_update:"runtime_query"});
exports.onAction = function (ctx) { return plugins.resources.transaction(ctx.payload.operations, {apply:false}); };
"#,
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let catalog = test_catalog(&cfg, Some(&db));
    let snapshot = rt.reconcile_catalog(&catalog);
    for id in ["target_plugin", "orchestrator"] {
        let state = snapshot.state_for(id);
        assert!(state.as_ref().is_some_and(|state| state.error.is_empty()), "{id} reconcile state = {state:?}");
    }
    let orchestrator = transaction_plugin_with_runtime_surface_for_test(&rt, &catalog, "orchestrator");
    rt.query_action(
        &orchestrator,
        &orchestrator.actions[0],
        br#"{
  "operations":[
    {"op":"set","plugin":"target_plugin","resource":"settings","key":"one","data":{"value":1}},
    {"op":"set","plugin":"target_plugin","resource":"settings","key":"two","data":{"value":2}}
  ]
}"#,
    )
    .unwrap_or_else(|err| panic!("cross-plugin transaction error = {err:#}"));
    assert_plugin_resource_record_json(&db.db, "target_plugin", "settings", "one", r#"{"value":1}"#);
    assert_plugin_resource_record_json(&db.db, "target_plugin", "settings", "two", r#"{"value":2}"#);

    let result = rt.query_action(
        &orchestrator,
        &orchestrator.actions[0],
        br#"{
  "operations":[
    {"op":"set","plugin":"target_plugin","resource":"settings","key":"one","data":{"value":10}},
    {"op":"set","plugin":"target_plugin","resource":"settings","key":"two","data":{"value":"invalid"}}
  ]
}"#,
    );
    assert!(result.is_err(), "invalid cross-plugin transaction error = nil");
    assert_plugin_resource_record_json(&db.db, "target_plugin", "settings", "one", r#"{"value":1}"#);
    assert_plugin_resource_record_json(&db.db, "target_plugin", "settings", "two", r#"{"value":2}"#);
    let _ = rt.close_runtime();
}
