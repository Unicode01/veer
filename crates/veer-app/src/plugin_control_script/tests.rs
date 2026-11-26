//! Ports of plugin_control_script_test.go's engine checks and
//! plugin_host_protocol_test.go's TestPluginControlScriptRejectsInheritedHandler.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::test_engine::{new_test_control_script, run_test_js, set_test_js_global};
use veer_gocompat::json::GoValue;
use crate::model::{LoadedPlugin, PluginControl};
use crate::plugin_control_runtime::test_support::TempDir;
use crate::plugin_control_runtime::PluginControlHost;
use crate::plugin_host_protocol::PluginHostEventRequest;

fn plugin(id: &str, root: &TempDir) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { main: "control.js".to_string(), ..Default::default() }));
    plugin.root_dir = root.0.to_string_lossy().into_owned();
    plugin
}

/// Go TestPluginControlScriptRejectsInheritedHandler: a handler name must
/// be the script's own export, not an inherited property.
#[test]
fn script_rejects_inherited_handler() {
    let root = TempDir::new();
    let plugin = plugin("handler_guard", &root);
    let host = PluginControlHost::new_unbound(plugin.clone());
    let script = new_test_control_script(&host, &plugin, "exports.onAction = function () {};", Instant::now() + Duration::from_secs(1)).unwrap();
    let request = PluginHostEventRequest { handler: "constructor".to_string(), ..Default::default() };
    let (_, err) = script.run(request, Instant::now() + Duration::from_secs(1));
    let err = err.expect("constructor handler must fail");
    assert!(format!("{err:#}").contains("does not export constructor"), "constructor handler error = {err:#}");
}

#[test]
fn test_js_reaches_host_methods_through_proxies() {
    let root = TempDir::new();
    let host = PluginControlHost::new_unbound(plugin("probe", &root));
    host.install().unwrap();
    let value = run_test_js(&host, r#"(function(){ try { kv.get("k"); return "ok"; } catch (e) { return String(e && e.message || e); } })()"#).unwrap();
    assert_eq!(value.string, "permission kv is required");
    let value = run_test_js(&host, "var counter = 41; counter + 1").unwrap();
    assert_eq!(value.string, "42");
    let value = run_test_js(&host, "counter").unwrap();
    assert_eq!(value.string, "41", "globals persist per host");
    set_test_js_global(&host, "seed", &GoValue::Object([("n".to_string(), GoValue::Int(7))].into_iter().collect())).unwrap();
    let value = run_test_js(&host, "({ doubled: seed.n * 2 })").unwrap();
    assert_eq!(value.json, Some(GoValue::Object([("doubled".to_string(), GoValue::Float(14.0))].into_iter().collect())), "set_test_js_global value = {value:?}");
    let _ = Arc::strong_count(&host);
}
