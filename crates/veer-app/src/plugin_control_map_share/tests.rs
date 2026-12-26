use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::model::PluginObject;
use crate::plugin_control_runtime::test_support::{load_test_plugin_by_id, open_test_db, test_config, write_plugin_control_script, write_test_plugin, TempDir};
use crate::plugin_control_runtime::{new_plugin_control_manager, PluginControlControllers};
use crate::plugin_ebpf_maps::PluginEBPFMapOpenController;

/// Every plugin's `steer` object is loaded, with one map.
struct OneMap;

impl PluginEBPFMapOpenController for OneMap {
    fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> anyhow::Result<PluginEBPFMapHandle> {
        anyhow::ensure!((plugin_id, object_id, map_name) == ("owner", "steer", "hosts"), "map {plugin_id}/{object_id}/{map_name} not found");
        let fd = std::fs::File::open("/dev/null")?.into();
        Ok(PluginEBPFMapHandle { fd, map_type: 1, key_size: 4, value_size: 8, max_entries: 16, per_cpu: false, id: 77 })
    }
}

#[test]
fn a_plugin_opens_a_map_another_one_shares_with_it() {
    let dir = TempDir::new();
    let script = r#"
exports.onReconcile = function () {};
exports.onAction = function (ctx) {
  var p = ctx.payload;
  return p.share ? ebpf.mapShare(p.object || 'steer', 'hosts', {plugins: p.share}) : ebpf.mapOpen('steer', p.map || 'hosts', {plugin: p.open});
};"#;
    for (id, permissions) in [
        ("owner", r#"["ebpf.load","ebpf.map_read","ebpf.map_write"]"#),
        ("user", r#"["ebpf.map_read","ebpf.map_write"]"#),
        ("other", r#"["ebpf.map_read","ebpf.map_write"]"#),
        ("reader", r#"["ebpf.map_read"]"#),
    ] {
        write_test_plugin(
            &dir.0,
            id,
            &format!(
                r#"{{"api_version":"v1","id":"{id}","name":"{id}","version":"1.0.0","kind":"control",
  "actions":[{{"id":"run","runtime_update":"runtime_query"}}],
  "control":{{"main":"control.js","permissions":{permissions}}}}}"#
            ),
        );
        write_plugin_control_script(&dir.0, id, script);
    }
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let controllers = PluginControlControllers { open: Some(Arc::new(OneMap)), ..Default::default() };
    let rt = new_plugin_control_manager(Some(db.db.clone()), Some(cfg.clone()), controllers).unwrap();
    let plugins = ["owner", "user", "other", "reader"].map(|id| (id, load_test_plugin_by_id(&cfg, id)));
    let plugins = BTreeMap::from(plugins);
    let run = |id: &str, payload: &str| -> Result<String, String> {
        let plugin = &plugins[id];
        rt.query_action(plugin, &plugin.actions[0], payload.as_bytes())
            .map(|value| String::from_utf8(veer_gocompat::json::marshal(&value).unwrap()).unwrap())
            .map_err(|err| format!("{err:#}"))
    };
    let refused = |id: &str, payload: &str, want: &str| {
        let err = run(id, payload).unwrap_err();
        assert!(err.contains(want), "{id} {payload}: {err}");
    };
    // Past the checks: these test plugins have no worker to take it.
    const OPENED: &str = "only a native plugin worker can hold map handles";
    let open = r#"{"open":"owner"}"#;

    refused("owner", r#"{"share":["user"]}"#, "object steer is not declared");
    // Registering an object takes a real file, so it is put in here, into
    // the plugin as the runtime holds it after its first call.
    let object = PluginObject { id: "steer".to_string(), ..Default::default() };
    rt.mu.lock().plugins.as_mut().unwrap().get_mut("owner").unwrap().objects = vec![object].into();

    refused("user", open, "plugin owner does not share map steer/hosts with this plugin");
    let shape = run("owner", r#"{"share":["user","reader"]}"#).unwrap();
    assert!(shape.contains(r#""id":77"#) && shape.contains(r#""max_entries":16"#), "{shape}");
    refused("user", open, OPENED);
    refused("other", open, "does not share map");
    refused("user", r#"{"open":"owner","map":"rules"}"#, "does not share map steer/rules");
    // A shared map can be written, so reading alone is not enough.
    refused("reader", open, "ebpf.map_write");

    // The list replaces the former one; an empty one ends the grant.
    run("owner", r#"{"share":["other"]}"#).unwrap();
    refused("user", open, "does not share map");
    refused("other", open, OPENED);
    refused("owner", r#"{"share":["owner"]}"#, "plugins must name other plugins");
    refused("owner", r#"{"share":["a","b","c","d","e","f","g","h","i"]}"#, "at most 8 plugins");
    refused("owner", r#"{"share":["other"],"object":"elsewhere"}"#, "object elsewhere is not declared");
    refused("user", r#"{"share":["other"]}"#, "object steer is not declared");
    run("owner", r#"{"share":["user"]}"#).unwrap();
    refused("user", open, OPENED);

    // The grant ends with the control instance that gave it.
    rt.close_runtime().unwrap();
    let key = ("owner".to_string(), "steer".to_string(), "hosts".to_string());
    assert!(!rt.ext.map_shares.allows(&key, "user"));
}
