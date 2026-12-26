//! Port of plugin_control_attachments_test.go (the in-process cases; the
//! isolated variant needs a native worker, and
//! TestProcessManagerPluginAttachmentRuntimeStateCombinesOwnSnapshots the
//! kernel and plugin dataplane runtimes' snapshots, 3c-9/3c-10).

use std::sync::{Arc, Mutex as StdMutex};

use veer_gocompat::json;

use super::*;
use crate::model::PluginAttachmentState;
use crate::plugin_control_runtime::test_support::{new_test_runtime, plugins_enabled_test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers};

struct StatusController {
    states: BTreeMap<String, PluginRuntimeState>,
    requested: StdMutex<Vec<String>>,
    pinned: bool,
}

impl PluginAttachmentStatusProvider for StatusController {
    fn plugin_attachment_runtime_state(&self, plugin_id: &str) -> PluginRuntimeState {
        self.requested.lock().unwrap().push(plugin_id.to_string());
        self.states.get(plugin_id).cloned().unwrap_or_default()
    }

    fn plugin_core_engine_pinned_to_tc(&self) -> bool {
        self.pinned
    }
}

const SCRIPT: &str = r#"
var registrationErrors = [];
try { plugin.attachments(); } catch (err) { registrationErrors.push(String(err)); }
try { ebpf.monotonicMs(); } catch (err) { registrationErrors.push(String(err)); }
exports.onAction = function () {
  var host = plugin.host();
  var before = ebpf.monotonicMs();
  return {
    registration_errors: registrationErrors,
    main: plugin.attachments(),
    worker: worker.call('probe', 'onProbe', {}),
    order: host.kernel_engine_order,
    pinned: host.core_engine_pinned_to_tc,
    before: before,
    after: ebpf.monotonicMs()
  };
};
exports.onProbe = function () {
  return {status: plugin.attachments(), now: ebpf.monotonicMs()};
};
"#;

fn write_status_plugin(dir: &std::path::Path, id: &str) {
    write_test_plugin(
        dir,
        id,
        &format!(
            r#"{{
  "api_version":"v1",
  "id":"{id}",
  "name":"Attachment Status",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "actions":[{{"id":"status","runtime_update":"runtime_query"}}],
  "control":{{"main":"control.js","permissions":["worker"]}}
}}"#
        ),
    );
    write_plugin_control_script(dir, id, SCRIPT);
}

fn query(cfg: Config, controller: Option<Arc<StatusController>>, id: &str) -> GoValue {
    let cfg = Arc::new(cfg);
    let plugin = crate::plugin_control_runtime::test_support::load_test_plugin_by_id(&cfg, id);
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let controllers = PluginControlControllers {
        attachment_status: controller.map(|controller| controller as Arc<dyn PluginAttachmentStatusProvider>),
        ..Default::default()
    };
    let runtime = new_plugin_control_manager(Some(db.db.clone()), Some(cfg), controllers).unwrap();
    let value = runtime.query_action(&plugin, &plugin.actions[0], b"{}").unwrap_or_else(|err| panic!("QueryPluginAction() error = {err:#}"));
    let _ = runtime.close_runtime();
    // Through JSON, as the Go test decoded it.
    json::from_slice(&json::marshal(&value).unwrap()).unwrap()
}

fn field<'a>(value: &'a GoValue, name: &str) -> &'a GoValue {
    match value {
        GoValue::Object(map) => map.get(name).unwrap_or_else(|| panic!("missing {name} in {value:?}")),
        other => panic!("not an object: {other:?}"),
    }
}

fn number(value: &GoValue) -> f64 {
    match value {
        GoValue::Float(f) => *f,
        other => panic!("not a number: {other:?}"),
    }
}

fn expected(json_text: &str) -> GoValue {
    json::from_slice(json_text.as_bytes()).unwrap()
}

/// Go TestPluginAttachmentsReportOnlyTheCallingPlugin (in_process).
#[test]
fn attachments_report_only_the_calling_plugin() {
    let dir = TempDir::new();
    write_status_plugin(&dir.0, "attach_status");
    let mut cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    cfg.kernel_engine_order = vec!["xdp".to_string(), "tc".to_string()].into();
    let attachment = |interface: &str, xdp_mode: &str| PluginAttachmentState {
        hook_id: "filter".into(),
        engine: "xdp".into(),
        attach: "ingress".into(),
        stage: "pre_forward".into(),
        interface: interface.into(),
        program: "fw:xdp_filter".into(),
        mode: "enforce".into(),
        chain_slot: 3,
        xdp_mode: xdp_mode.into(),
        status: "attached".into(),
        ..Default::default()
    };
    let mut states = BTreeMap::new();
    states.insert(
        "attach_status".to_string(),
        PluginRuntimeState {
            mode: "dataplane".into(),
            attached: true,
            reason: "xdp hook filter skipped missing interface eth9".into(),
            attachments: vec![attachment("eth0", "generic"), attachment("eth1", "driver")].into(),
            ..Default::default()
        },
    );
    states.insert(
        "other_plugin".to_string(),
        PluginRuntimeState {
            mode: "dataplane".into(),
            attached: true,
            attachments: vec![PluginAttachmentState { hook_id: "secret".into(), engine: "xdp".into(), interface: "eth7".into(), xdp_mode: "driver".into(), status: "attached".into(), ..Default::default() }].into(),
            ..Default::default()
        },
    );
    let controller = Arc::new(StatusController { states, requested: StdMutex::new(Vec::new()), pinned: true });
    let result = query(cfg, Some(controller.clone()), "attach_status");

    let errors = field(&result, "registration_errors");
    let GoValue::Array(errors) = errors else { panic!("registration errors = {errors:?}") };
    assert_eq!(errors.len(), 2, "registration errors = {errors:?}");
    assert!(errors[0].sprint().contains("plugin.attachments is unavailable during plugin registration"), "{errors:?}");
    assert!(errors[1].sprint().contains("ebpf.monotonicMs is unavailable during plugin registration"), "{errors:?}");
    let want_main = expected(
        r#"{"mode":"dataplane","attached":true,"reason":"xdp hook filter skipped missing interface eth9","error":"","attachments":[
        {"hook_id":"filter","engine":"xdp","attach":"ingress","stage":"pre_forward","interface":"eth0","program":"fw:xdp_filter","status":"attached","error":"","xdp_mode":"generic"},
        {"hook_id":"filter","engine":"xdp","attach":"ingress","stage":"pre_forward","interface":"eth1","program":"fw:xdp_filter","status":"attached","error":"","xdp_mode":"driver"}]}"#,
    );
    assert_eq!(field(&result, "main"), &want_main);
    assert_eq!(field(field(&result, "worker"), "status"), &want_main);
    let requested = controller.requested.lock().unwrap().clone();
    assert_eq!(requested, vec!["attach_status".to_string(), "attach_status".to_string()], "attachment state requests (main and worker)");
    // A build without XDP keeps tc alone.
    assert_eq!(field(&result, "order"), &expected(if crate::edition::XDP { r#"["xdp","tc"]"# } else { r#"["tc"]"# }));
    assert_eq!(field(&result, "pinned"), &GoValue::Bool(true));
    let (before, after, now) = (number(field(&result, "before")), number(field(&result, "after")), number(field(field(&result, "worker"), "now")));
    assert!(before > 0.0 && after >= before && now >= before, "monotonic clock went backwards or is unset: before={before} after={after} worker={now}");
}

/// Go TestPluginAttachmentsEmptyWithoutDataplane.
#[test]
fn attachments_empty_without_dataplane() {
    let dir = TempDir::new();
    write_status_plugin(&dir.0, "attach_empty");
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let result = query(cfg, None, "attach_empty");
    let want = expected(r#"{"mode":"registered","attached":false,"reason":"","error":"","attachments":[]}"#);
    assert_eq!(field(&result, "main"), &want);
    assert_eq!(field(field(&result, "worker"), "status"), &want);
    assert_eq!(field(&result, "order"), &expected(r#"["tc"]"#));
    assert_eq!(field(&result, "pinned"), &GoValue::Bool(false));
}

/// Go TestPluginAttachmentsReportDataplaneFailure.
#[test]
fn attachments_report_dataplane_failure() {
    let dir = TempDir::new();
    write_status_plugin(&dir.0, "attach_failed");
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let failure = "attach xdp plugin dispatcher on eth1: interface already has xdp program id 7; Veer will not replace it";
    let mut state = crate::plugin_control_runtime::pending::plugin_runtime_error_state(failure);
    state.reason = "xdp plugin pipeline failed".into();
    let controller =
        Arc::new(StatusController { states: [("attach_failed".to_string(), state)].into_iter().collect(), requested: StdMutex::new(Vec::new()), pinned: false });
    let result = query(cfg, Some(controller), "attach_failed");
    let want = GoValue::Object(
        [
            ("mode".to_string(), GoValue::String("error".into())),
            ("attached".to_string(), GoValue::Bool(false)),
            ("reason".to_string(), GoValue::String("xdp plugin pipeline failed".into())),
            ("error".to_string(), GoValue::String(failure.into())),
            ("attachments".to_string(), GoValue::Array(Vec::new())),
        ]
        .into_iter()
        .collect(),
    );
    assert_eq!(field(&result, "main"), &want);
}

/// Go TestPluginAttachmentStatusMapEngineFields.
#[test]
fn attachment_status_map_engine_fields() {
    let status = plugin_attachment_status_map(&PluginRuntimeState {
        attachments: vec![
            PluginAttachmentState {
                hook_id: "tc".into(),
                engine: "tc".into(),
                attach: "ingress".into(),
                stage: "pre_forward".into(),
                interface: "veer-pipeline".into(),
                program: "obj:tc".into(),
                status: "chained".into(),
                ..Default::default()
            },
            PluginAttachmentState {
                hook_id: "nf".into(),
                engine: PLUGIN_ENGINE_NETFILTER.into(),
                attach: "forward".into(),
                stage: "filter".into(),
                interface: "host".into(),
                family: "ipv4".into(),
                netfilter_hook: "forward".into(),
                phase: "filter".into(),
                namespace: "host".into(),
                program: "obj:nf".into(),
                status: "staging".into(),
                ..Default::default()
            },
        ]
        .into(),
        ..Default::default()
    });
    assert_eq!(field(&status, "attached"), &GoValue::Bool(true));
    assert_eq!(field(&status, "mode"), &GoValue::String(PLUGIN_RUNTIME_MODE_REGISTERED.into()));
    let GoValue::Array(attachments) = field(&status, "attachments") else { panic!() };
    let GoValue::Object(tc) = &attachments[0] else { panic!() };
    assert!(!tc.contains_key("namespace") && tc["xdp_mode"] == GoValue::String(String::new()) && tc["status"] == GoValue::String("chained".into()));
    let GoValue::Object(nf) = &attachments[1] else { panic!() };
    for (key, want) in [("namespace", "host"), ("family", "ipv4"), ("netfilter_hook", "forward"), ("phase", "filter"), ("xdp_mode", "")] {
        assert_eq!(nf[key], GoValue::String(want.into()), "netfilter attachment {key}");
    }
}

#[test]
fn process_manager_without_runtimes_reports_nothing() {
    let pm = ProcessManager::bare();
    let state = pm.plugin_attachment_runtime_state("fw");
    assert!(state.mode.is_empty() && state.attachments.is_empty());
    assert!(!pm.plugin_core_engine_pinned_to_tc());
    let _ = new_test_runtime;
}
