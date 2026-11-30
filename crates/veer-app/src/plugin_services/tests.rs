//! Port of plugin_services_test.go. TestPluginRuntimeSurfaceClonePreservesIndependentServices
//! holds by construction (`Clone` copies the endpoint lists).

use std::path::Path;
use std::sync::Arc;

use super::*;
use crate::model::{Config, PluginCatalog};
use crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot;
use crate::plugin_control_runtime::test_support::{
    new_test_runtime, open_test_db, plugins_enabled_test_config, write_plugin_control_script, write_test_plugin, TempDir,
};
use crate::plugin_runtime::{load_plugin_catalog_with_state, PLUGIN_STATUS_ERROR};

fn test_cfg(dir: &Path) -> Arc<Config> {
    Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.to_string_lossy().into_owned(), ..Default::default() }))
}

fn plugin_by_id(catalog: &PluginCatalog, id: &str) -> LoadedPlugin {
    catalog.plugins.iter().find(|plugin| plugin.id() == id).cloned().unwrap_or_else(|| panic!("plugin {id} not found"))
}

fn action_by_id(plugin: &LoadedPlugin, id: &str) -> PluginAction {
    plugin.actions.iter().find(|action| action.id == id).cloned().unwrap_or_else(|| panic!("action {id} not found"))
}

fn load_with_registration(cfg: &Arc<Config>) -> PluginCatalog {
    crate::plugin_control_runtime::test_support::load_plugin_catalog_with_control_registration_for_test(cfg)
}

/// Go TestPluginServiceRegistrationRejectsUnknownEndpoints.
#[test]
fn service_registration_rejects_unknown_endpoints() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "invalid_service",
        r#"{"api_version":"v1","id":"invalid_service","name":"Invalid Service","version":"1.0.0","kind":"control","control":{"main":"control.js","permissions":["plugin.register"]}}"#,
    );
    write_plugin_control_script(&dir.0, "invalid_service", "\nplugin.service({id:'wan.adapter', version:'1.0.0', actions:['missing']});\n");
    let catalog = load_with_registration(&test_cfg(&dir.0));
    let plugin = plugin_by_id(&catalog, "invalid_service");
    assert!(
        plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("references undeclared action missing"),
        "invalid service plugin = status:{} error:{:?}",
        plugin.status,
        plugin.error
    );
}

fn write_provider(dir: &Path, id: &str, version: &str) {
    write_test_plugin(
        dir,
        id,
        &format!(
            r#"{{"api_version":"v1","id":"{id}","name":"Service Provider","version":"1.0.0","kind":"control","control":{{"main":"control.js","permissions":["plugin.register"]}}}}"#
        ),
    );
    write_plugin_control_script(
        dir,
        id,
        &format!(
            r#"
plugin.action({{id:'echo', runtime_update:'runtime_query'}});
plugin.action({{id:'hidden', runtime_update:'runtime_query'}});
plugin.resource({{id:'status', methods:['list','get'], runtime_update:'manual'}});
plugin.resource({{id:'internal', methods:['list','get'], runtime_update:'manual'}});
plugin.service({{
  id:'wan.adapter', version:'{version}',
  actions:['echo','hidden'], resources:['status','internal']
}});
exports.onAction = function (ctx) {{ return {{value:ctx.payload.value, provider:'{id}'}}; }};
"#
        ),
    );
}

fn write_consumer(dir: &Path, provider: &str, call: bool) {
    let providers: Vec<&str> = if provider.is_empty() { vec!["wan_provider", "wan_provider_two"] } else { vec![provider] };
    let action_access: Vec<String> = providers.iter().map(|id| format!(r#"{{"plugin":"{id}","actions":["echo"]}}"#)).collect();
    let resource_access: Vec<String> = providers.iter().map(|id| format!(r#"{{"plugin":"{id}","resource":"status","methods":["list","get"]}}"#)).collect();
    write_test_plugin(
        dir,
        "service_consumer",
        &format!(
            r#"{{
  "api_version":"v1",
  "id":"service_consumer",
  "name":"Service Consumer",
  "version":"1.0.0",
  "kind":"control",
  "control":{{
    "main":"control.js",
    "permissions":["plugin.register","plugin.action","plugin.resource"],
    "action_access":[{}],
    "resource_access":[{}]
  }}
}}"#,
            action_access.join(","),
            resource_access.join(",")
        ),
    );
    let provider_field = if provider.is_empty() { String::new() } else { format!(", provider:'{provider}'") };
    let mut body = format!("var selected = plugins.services.resolve({{service:'wan.adapter', version:'^1.0.0'{provider_field}}});");
    if call {
        body.push_str(&format!(
            "var called = plugins.services.call({{service:'wan.adapter', version:'^1.0.0'{provider_field}, action:'echo', payload:{{value:'alpha'}}}});\
             return {{providers:plugins.services.list({{service:'wan.adapter'}}), selected:selected, called:called, \
             js_shape:{{plugin_id:selected.plugin_id, service_id:selected.service.id, actions:selected.service.actions, resources:selected.service.resources}}}};"
        ));
    } else {
        body.push_str("return selected;");
    }
    write_plugin_control_script(
        dir,
        "service_consumer",
        &format!("\nplugin.action({{id:'run', runtime_update:'runtime_query'}});\nexports.onAction = function () {{ {body} }};\n"),
    );
}

/// Go TestPluginServiceDiscoveryFiltersAuthorizedEndpointsAndCallsProvider.
#[test]
fn service_discovery_filters_authorized_endpoints_and_calls_provider() {
    let dir = TempDir::new();
    write_provider(&dir.0, "wan_provider", "1.2.0");
    write_consumer(&dir.0, "wan_provider", true);
    let cfg = test_cfg(&dir.0);
    let db = open_test_db();
    let runtime = new_test_runtime(&db, &cfg);
    let mut catalog = load_plugin_catalog_with_state(Some(&cfg), Some(&db.db as &dyn veer_store::RuleStore));
    let snapshot = runtime.reconcile_catalog(&catalog);
    apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let consumer = plugin_by_id(&catalog, "service_consumer");
    let result = runtime.query_action(&consumer, &action_by_id(&consumer, "run"), b"{}").unwrap_or_else(|err| panic!("QueryPluginAction() error = {err:#}"));
    let raw = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    for want in [r#""plugin_id":"wan_provider""#, r#""id":"wan.adapter""#, r#""version":"1.2.0""#, r#""actions":["echo"]"#, r#""resources":["status"]"#, r#""value":"alpha""#] {
        assert!(raw.contains(want), "service result = {raw}, missing {want}");
    }
    assert!(!raw.contains(r#""hidden""#), "service result exposed unauthorized endpoint: {raw}");
    let _ = runtime.close_runtime();
}

/// Go TestPluginHostIsolationBrokersTypedServiceDiscoveryAndCall
/// (plugin_host_test.go): the typed service lookup and call between two
/// plugins goes through the host broker, which is how every plugin reaches
/// the host (script plugins through the test engine's dispatch, native
/// ones through the worker).
#[test]
fn host_isolation_brokers_typed_service_discovery_and_call() {
    let dir = TempDir::new();
    write_provider(&dir.0, "wan_provider", "1.2.0");
    write_consumer(&dir.0, "wan_provider", true);
    let cfg = test_cfg(&dir.0);
    let db = open_test_db();
    let runtime = new_test_runtime(&db, &cfg);
    let mut catalog = load_plugin_catalog_with_state(Some(&cfg), Some(&db.db as &dyn veer_store::RuleStore));
    let snapshot = runtime.reconcile_catalog(&catalog);
    apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let consumer = plugin_by_id(&catalog, "service_consumer");
    let result = runtime.query_action(&consumer, &action_by_id(&consumer, "run"), b"{}").unwrap_or_else(|err| panic!("isolated typed service call: {err:#}"));
    let raw = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    for want in [r#""plugin_id":"wan_provider""#, r#""service":"wan.adapter""#, r#""value":"alpha""#] {
        assert!(raw.contains(want), "isolated typed service result = {raw}, missing {want}");
    }
    let _ = runtime.close_runtime();
}

/// Go TestPluginServiceResolutionRejectsAmbiguousAndDisabledProviders.
#[test]
fn service_resolution_rejects_ambiguous_and_disabled_providers() {
    let dir = TempDir::new();
    write_provider(&dir.0, "wan_provider", "1.2.0");
    write_provider(&dir.0, "wan_provider_two", "1.3.0");
    write_consumer(&dir.0, "", false);
    let cfg = test_cfg(&dir.0);
    let db = open_test_db();
    let runtime = new_test_runtime(&db, &cfg);
    let mut catalog = load_plugin_catalog_with_state(Some(&cfg), Some(&db.db as &dyn veer_store::RuleStore));
    let snapshot = runtime.reconcile_catalog(&catalog);
    apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let consumer = plugin_by_id(&catalog, "service_consumer");
    let run = action_by_id(&consumer, "run");
    let err = runtime.query_action(&consumer, &run, b"{}").expect_err("ambiguous");
    assert!(format!("{err:#}").contains("ambiguous across providers wan_provider, wan_provider_two"), "ambiguous service error = {err:#}");

    veer_store::set_plugin_enabled(&db.db, "wan_provider_two", false).unwrap();
    let result = runtime.query_action(&consumer, &run, b"{}").unwrap_or_else(|err| panic!("resolve after disabling second provider: {err:#}"));
    let raw = String::from_utf8(json::marshal(&result).unwrap()).unwrap();
    assert!(raw.contains(r#""plugin_id":"wan_provider""#), "resolved provider after disable = {raw}");

    veer_store::set_plugin_enabled(&db.db, "wan_provider", false).unwrap();
    let err = runtime.query_action(&consumer, &run, b"{}").expect_err("no provider");
    assert!(format!("{err:#}").contains("no authorized provider satisfies service wan.adapter"), "disabled providers error = {err:#}");
    let _ = runtime.close_runtime();
}

/// Go TestPluginServiceContractUpgradeRequiresSemanticVersioning.
#[test]
fn service_contract_upgrade_requires_semantic_versioning() {
    let mut base = LoadedPlugin { plugin_manifest_id: "provider".into(), plugin_manifest__version: "1.0.0".into(), ..Default::default() };
    base.actions = vec![
        PluginAction { id: "apply".into(), runtime_update: "runtime_apply".into(), ..Default::default() },
        PluginAction { id: "status".into(), runtime_update: "runtime_query".into(), ..Default::default() },
    ]
    .into();
    base.services = vec![PluginService { id: "wan.adapter".into(), version: "1.0.0".into(), actions: vec!["apply".to_string(), "status".to_string()].into(), ..Default::default() }].into();
    let err_text = |result: Result<()>| result.err().map(|err| format!("{err:#}")).unwrap_or_default();

    let mut changed = base.clone();
    changed.plugin_manifest__version = "1.1.0".into();
    changed.actions[0].max_payload_bytes = 2048;
    assert!(err_text(validate_plugin_service_contract_upgrade(&base, &changed)).contains("contract changed without increasing service version"));
    changed.services[0].version = "1.1.0".into();
    validate_plugin_service_contract_upgrade(&base, &changed).expect("versioned service contract change");

    let mut removed_endpoint = changed.clone();
    removed_endpoint.services[0].actions = vec!["apply".to_string()].into();
    assert!(err_text(validate_plugin_service_contract_upgrade(&base, &removed_endpoint)).contains("removed an endpoint"));
    removed_endpoint.services[0].version = "2.0.0".into();
    validate_plugin_service_contract_upgrade(&base, &removed_endpoint).expect("major-version endpoint removal");

    let mut removed_service = base.clone();
    removed_service.plugin_manifest__version = "1.1.0".into();
    removed_service.services = Default::default();
    assert!(err_text(validate_plugin_service_contract_upgrade(&base, &removed_service)).contains("removed without increasing plugin major"));
    removed_service.plugin_manifest__version = "2.0.0".into();
    validate_plugin_service_contract_upgrade(&base, &removed_service).expect("major-version service removal");

    let mut downgraded = changed.clone();
    downgraded.services[0].version = "0.9.0".into();
    assert_eq!(err_text(validate_plugin_service_contract_upgrade(&base, &downgraded)), "service wan.adapter version decreased from 1.0.0 to 0.9.0");
}

#[test]
fn services_are_normalised_and_checked() {
    let mut plugin = LoadedPlugin::default();
    plugin.actions = vec![PluginAction { id: "apply".into(), ..Default::default() }].into();
    plugin.services = vec![PluginService { id: " WAN.Adapter ".into(), version: "1.0.0".into(), actions: vec!["apply".to_string(), "apply".to_string()].into(), ..Default::default() }].into();
    validate_plugin_services(&mut plugin).unwrap();
    assert_eq!(plugin.services[0].id, "wan.adapter");
    assert_eq!(plugin.services[0].actions.to_vec(), vec!["apply".to_string()]);
    plugin.services.push(plugin.services[0].clone());
    assert_eq!(format!("{:#}", validate_plugin_services(&mut plugin).unwrap_err()), r#"duplicate service "wan.adapter""#);
    let mut empty = PluginService { id: "svc".into(), version: "1.0.0".into(), ..Default::default() };
    assert_eq!(format!("{:#}", normalize_plugin_service(&mut empty).unwrap_err()), "service must expose at least one action or resource");
    let mut bad = PluginService { id: "Bad ID".into(), ..Default::default() };
    assert_eq!(format!("{:#}", normalize_plugin_service(&mut bad).unwrap_err()), "id must match ^[a-z0-9][a-z0-9_.-]{0,63}$");
}

// ---- plugins.actions.call (invokePluginAction): plugin_runtime_test.go ----

fn plugin_manifest(id: &str, actions: &str, control: &str) -> String {
    format!(r#"{{"api_version":"v1","id":"{id}","name":"{id}","version":"0.1.0","kind":"control","actions":{actions}{control}}}"#)
}

const RUN_ACTION: &str = r#"[{"id":"run","runtime_update":"runtime_apply"}]"#;
const APPLY_ACTION: &str = r#"[{"id":"apply","runtime_update":"runtime_apply"}]"#;

fn control(permissions: &str, access: &str) -> String {
    let access = if access.is_empty() { String::new() } else { format!(r#","action_access":{access}"#) };
    format!(r#","control":{{"main":"control.js","permissions":{permissions}{access}}}"#)
}

const CALL_TARGET: &str = "\nexports.onAction = function () {\n  plugins.actions.call('target_plugin', 'apply', {value: 'alpha'});\n};\n";
const TARGET_SETS_CALLED: &str = "\nexports.onAction = function () {\n  kv.set('called', {value: true});\n};\n";
const TARGET_ACCESS: &str = r#"[{"plugin":"target_plugin","actions":["apply"]}]"#;

struct ActionCall {
    _dir: TempDir,
    cfg: Arc<Config>,
    db: crate::plugin_control_runtime::test_support::TestDb,
    rt: Option<Arc<crate::plugin_control_runtime::PluginControlManager>>,
}

impl ActionCall {
    fn new(plugins: &[(&str, String, &str)]) -> ActionCall {
        let dir = TempDir::new();
        for (id, manifest, source) in plugins {
            write_test_plugin(&dir.0, id, manifest);
            if !source.is_empty() {
                write_plugin_control_script(&dir.0, id, source);
            }
        }
        let cfg = test_cfg(&dir.0);
        let db = open_test_db();
        ActionCall { _dir: dir, cfg, db, rt: None }
    }

    fn runtime(&mut self) -> Arc<crate::plugin_control_runtime::PluginControlManager> {
        if self.rt.is_none() {
            self.rt = Some(new_test_runtime(&self.db, &self.cfg));
        }
        self.rt.clone().unwrap()
    }

    fn run(&mut self, source: &str, action_id: &str) -> Result<()> {
        let plugin = crate::plugin_control_runtime::test_support::load_test_plugin_by_id(&self.cfg, source);
        let action = action_by_id(&plugin, action_id);
        self.runtime().apply_action(&plugin, &action, b"{}")
    }

    fn kv(&self, plugin: &str, key: &str) -> Option<String> {
        crate::plugin_control_runtime::test_support::kv_data(&self.db, plugin, key)
    }
}

impl Drop for ActionCall {
    fn drop(&mut self) {
        if let Some(rt) = &self.rt {
            let _ = rt.close_runtime();
        }
    }
}

fn expect_err(result: Result<()>, want: &str) {
    let err = result.expect_err(want);
    assert!(format!("{err:#}").contains(want), "error = {err:#}, want {want}");
}

/// Go TestPluginGojaControlPluginActionCallRequiresPermission.
#[test]
fn action_call_requires_permission() {
    let mut fx = ActionCall::new(&[
        ("source_plugin", plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["kv"]"#, "")), CALL_TARGET),
        ("target_plugin", plugin_manifest("target_plugin", APPLY_ACTION, &control(r#"["kv"]"#, "")), TARGET_SETS_CALLED),
    ]);
    expect_err(fx.run("source_plugin", "run"), "permission plugin.action is required");
    assert!(fx.kv("target_plugin", "called").is_none());
}

/// Go TestPluginGojaControlPluginActionCallRequiresActionAccess.
#[test]
fn action_call_requires_action_access() {
    let mut fx = ActionCall::new(&[
        ("source_plugin", plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, "")), CALL_TARGET),
        ("target_plugin", plugin_manifest("target_plugin", APPLY_ACTION, &control(r#"["kv"]"#, "")), TARGET_SETS_CALLED),
    ]);
    expect_err(fx.run("source_plugin", "run"), "action access target_plugin/apply is not declared");
    assert!(fx.kv("target_plugin", "called").is_none());
}

/// Go TestPluginGojaControlPluginActionCallRejectsDisabledTarget.
#[test]
fn action_call_rejects_disabled_target() {
    let mut fx = ActionCall::new(&[
        ("source_plugin", plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, TARGET_ACCESS)), CALL_TARGET),
        ("target_plugin", plugin_manifest("target_plugin", APPLY_ACTION, &control(r#"["kv"]"#, "")), TARGET_SETS_CALLED),
    ]);
    veer_store::set_plugin_enabled(&fx.db.db, "target_plugin", false).unwrap();
    expect_err(fx.run("source_plugin", "run"), "plugin target_plugin is not active");
    assert!(fx.kv("target_plugin", "called").is_none());
}

/// Go TestPluginGojaControlPluginActionCallRejectsStaleRuntimeDisabledTarget.
#[test]
fn action_call_rejects_stale_runtime_disabled_target() {
    let mut fx = ActionCall::new(&[
        ("source_plugin", plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, TARGET_ACCESS)), CALL_TARGET),
        ("target_plugin", plugin_manifest("target_plugin", APPLY_ACTION, &control(r#"["kv"]"#, "")), TARGET_SETS_CALLED),
    ]);
    let rt = fx.runtime();
    let catalog = crate::plugin_control_runtime::pending::load_plugin_catalog_with_control_registration_and_state(Some(&fx.cfg), Some(&fx.db.db));
    rt.reconcile_catalog(&catalog);
    veer_store::set_plugin_enabled(&fx.db.db, "target_plugin", false).unwrap();
    expect_err(fx.run("source_plugin", "run"), "plugin target_plugin is not active");
    assert!(fx.kv("target_plugin", "called").is_none());
}

/// Go TestPluginGojaControlPluginActionCallRejectsUnknownTargetAction.
#[test]
fn action_call_rejects_unknown_target_action() {
    let mut fx = ActionCall::new(&[
        (
            "source_plugin",
            plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, r#"[{"plugin":"target_plugin","actions":["missing"]}]"#)),
            "\nexports.onAction = function () {\n  plugins.actions.call('target_plugin', 'missing', {});\n};\n",
        ),
        ("target_plugin", plugin_manifest("target_plugin", APPLY_ACTION, ""), ""),
    ]);
    expect_err(fx.run("source_plugin", "run"), "action target_plugin/missing is not declared");
}

/// Go TestPluginGojaControlPluginActionCallRejectsLargePayload.
#[test]
fn action_call_rejects_large_payload() {
    let mut fx = ActionCall::new(&[
        (
            "source_plugin",
            plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, TARGET_ACCESS)),
            "\nexports.onAction = function () {\n  plugins.actions.call('target_plugin', 'apply', {value: 'too-large'});\n};\n",
        ),
        (
            "target_plugin",
            plugin_manifest("target_plugin", r#"[{"id":"apply","runtime_update":"runtime_apply","max_payload_bytes":4}]"#, &control(r#"["kv"]"#, "")),
            TARGET_SETS_CALLED,
        ),
    ]);
    expect_err(fx.run("source_plugin", "run"), "invalid action payload");
    assert!(fx.kv("target_plugin", "called").is_none());
}

/// Go TestPluginGojaControlPluginActionCallRejectsSelfCall.
#[test]
fn action_call_rejects_self_call() {
    let mut fx = ActionCall::new(&[(
        "source_plugin",
        plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["plugin.action"]"#, r#"[{"plugin":"source_plugin","actions":["run"]}]"#)),
        "\nexports.onAction = function () {\n  plugins.actions.call('source_plugin', 'run', {});\n};\n",
    )]);
    expect_err(fx.run("source_plugin", "run"), "self action calls are not supported");
}

/// Go TestPluginGojaControlPluginActionCallRejectsCrossPluginCycle.
#[test]
fn action_call_rejects_cross_plugin_cycle() {
    let mut fx = ActionCall::new(&[
        (
            "plugin_a",
            plugin_manifest(
                "plugin_a",
                r#"[{"id":"start","runtime_update":"runtime_apply"},{"id":"resume","runtime_update":"runtime_apply"}]"#,
                &control(r#"["kv","plugin.action"]"#, r#"[{"plugin":"plugin_b","actions":["bounce"]}]"#),
            ),
            "\nexports.onAction = function (ctx) {\n  if (ctx.action.id === 'start') return plugins.actions.call('plugin_b', 'bounce', {});\n  kv.set('unexpected_resume', {value: true});\n};\n",
        ),
        (
            "plugin_b",
            plugin_manifest("plugin_b", r#"[{"id":"bounce","runtime_update":"runtime_apply"}]"#, &control(r#"["plugin.action"]"#, r#"[{"plugin":"plugin_a","actions":["resume"]}]"#)),
            "\nexports.onAction = function () {\n  return plugins.actions.call('plugin_a', 'resume', {});\n};\n",
        ),
    ]);
    let err = fx.run("plugin_a", "start").expect_err("cycle");
    let text = format!("{err:#}");
    assert!(text.contains("synchronous plugin call cycle rejected") && text.contains("plugin_b -> plugin_a -> plugin_b"), "error = {text}");
    assert!(fx.kv("plugin_a", "unexpected_resume").is_none());
}

/// Go TestPluginGojaControlPluginActionCallAppliesTargetAction.
#[test]
fn action_call_applies_target_action() {
    let mut fx = ActionCall::new(&[
        (
            "source_plugin",
            plugin_manifest("source_plugin", RUN_ACTION, &control(r#"["kv","plugin.action"]"#, TARGET_ACCESS)),
            "\nexports.onAction = function () {\n  var result = plugins.actions.call('target_plugin', 'apply', {value: 'alpha'});\n  kv.set('call_result', result);\n};\n",
        ),
        (
            "target_plugin",
            plugin_manifest("target_plugin", APPLY_ACTION, &control(r#"["kv"]"#, "")),
            "\nexports.onAction = function (ctx) {\n  kv.set('last_payload', {\n    plugin: ctx.plugin.id,\n    action: ctx.action.id,\n    value: ctx.payload.value\n  });\n};\n",
        ),
    ]);
    fx.run("source_plugin", "run").expect("ApplyPluginAction");
    let target = fx.kv("target_plugin", "last_payload").expect("target payload");
    for want in [r#""plugin":"target_plugin""#, r#""action":"apply""#, r#""value":"alpha""#] {
        assert!(target.contains(want), "target payload = {target}, missing {want}");
    }
    let result = fx.kv("source_plugin", "call_result").expect("call result");
    for want in [r#""status":"completed""#, r#""plugin":"target_plugin""#, r#""action":"apply""#, r#""runtime_update":"runtime_apply""#] {
        assert!(result.contains(want), "call result = {result}, missing {want}");
    }
    let status = veer_store::plugin_runtime_status_or_nil(&fx.db.db, "target_plugin", "action", "apply").unwrap().expect("status");
    assert!(status.status == "applied" && status.applied_revision != 0, "target action runtime status = {status:?}");
}
