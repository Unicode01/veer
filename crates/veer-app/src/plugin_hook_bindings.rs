//! Port of internal/app/plugin_hook_bindings.go: the `hook_bindings`
//! resource records that bind a plugin's hooks to interfaces (and keep
//! `binding_required` hooks off every interface until they are bound).

use std::collections::{BTreeMap, BTreeSet};

use veer_gocompat::fmt::quote;
use veer_gocompat::json;
use veer_gocompat::log;
use veer_store::PluginRecord;

use crate::config::go_trim_space;
use crate::db::SqlRuleStore;
use crate::model::{LoadedPlugin, PluginCatalog, PluginHookBindingRecordData};
use crate::plugin_manifest::pending::{plugin_id_matches, PLUGIN_ENGINE_NETFILTER, PLUGIN_STATUS_ACTIVE};
use crate::plugin_manifest::{normalize_plugin_interface_names, trim_lower};

pub const PLUGIN_HOOK_BINDINGS_RESOURCE_ID: &str = "hook_bindings";

/// Go `pluginHookBindingSet`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHookBindingSet {
    pub interfaces: BTreeMap<String, Vec<String>>,
    pub disabled: BTreeSet<String>,
    pub no_tc_egress: BTreeSet<String>,
}

/// Go `applyPluginHookBindingsFromDB`: active plugins that declare the
/// `hook_bindings` resource get their hooks' interfaces from its enabled
/// records; a disabled record drops its hook, and a hook with
/// `binding_required` runs nowhere until it is bound (also when the
/// records cannot be read).
pub fn apply_plugin_hook_bindings_from_db(mut catalog: PluginCatalog, db: Option<&dyn SqlRuleStore>) -> PluginCatalog {
    let plugin_ids: Vec<String> = catalog
        .plugins
        .iter()
        .filter(|plugin| {
            !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE && plugin_has_resource(plugin, PLUGIN_HOOK_BINDINGS_RESOURCE_ID)
        })
        .map(|plugin| plugin.plugin_manifest_id.clone())
        .collect();
    let mut records_by_plugin = BTreeMap::new();
    if let Some(db) = db {
        match veer_store::get_plugin_records_by_plugin_ids(db, &plugin_ids, PLUGIN_HOOK_BINDINGS_RESOURCE_ID) {
            Ok(records) => records_by_plugin = records,
            Err(err) => log::printf!("plugin hook bindings: batch load failed: {err:#}"),
        }
    }
    for plugin in catalog.plugins.iter_mut() {
        if plugin.builtin || plugin.status != PLUGIN_STATUS_ACTIVE || plugin.hooks.is_empty() {
            continue;
        }
        let records = records_by_plugin.get(&plugin.plugin_manifest_id).map(Vec::as_slice).unwrap_or_default();
        let bindings = plugin_hook_bindings_from_records(&plugin.plugin_manifest_id, records);
        let mut hooks = Vec::with_capacity(plugin.hooks.len());
        for hook in plugin.hooks.iter() {
            let hook_id = trim_lower(&hook.id);
            if bindings.disabled.contains(&hook_id) {
                continue;
            }
            let bound = bindings.interfaces.get(&hook_id);
            // Dynamic adapters must never fall back to a global hook,
            // including before the first reconcile and when binding storage
            // is unavailable.
            if hook.binding_required && bound.is_none() {
                continue;
            }
            let mut hook = hook.clone();
            if let Some(interfaces) = bound {
                if hook.engine != PLUGIN_ENGINE_NETFILTER {
                    hook.interfaces = interfaces.clone().into();
                }
                if bindings.no_tc_egress.contains(&hook_id) {
                    hook.tc_egress = String::new();
                }
            }
            hooks.push(hook);
        }
        plugin.hooks = hooks.into();
    }
    catalog
}

/// Go `pluginHasResource`.
pub fn plugin_has_resource(plugin: &LoadedPlugin, resource_id: &str) -> bool {
    plugin.resources.iter().any(|resource| resource.id == resource_id)
}

/// Go `pluginHookBindingsFromRecords`.
pub fn plugin_hook_bindings_from_records(plugin_id: &str, records: &[PluginRecord]) -> PluginHookBindingSet {
    let mut out = PluginHookBindingSet::default();
    for record in records {
        let mut data = PluginHookBindingRecordData::default();
        if let Err(err) = json::unmarshal(record.data_json.as_bytes(), &mut data) {
            if record.enabled {
                log::printf!("plugin hook bindings: {plugin_id}/{} skip invalid JSON: {err}", record.record_key);
                continue;
            }
        }
        let mut hook_id = trim_lower(&data.hook_id);
        if hook_id.is_empty() {
            hook_id = trim_lower(&data.hook);
        }
        if hook_id.is_empty() {
            hook_id = trim_lower(&record.record_key);
        }
        if !plugin_id_matches(&hook_id) {
            log::printf!("plugin hook bindings: {plugin_id}/{} skip invalid hook_id {}", record.record_key, quote(&hook_id));
            continue;
        }
        if !record.enabled {
            out.disabled.insert(hook_id.clone());
            out.interfaces.remove(&hook_id);
            continue;
        }
        if out.disabled.contains(&hook_id) {
            continue;
        }
        let mut interfaces: Vec<String> = data.interfaces.to_vec();
        if !go_trim_space(&data.interface).is_empty() {
            interfaces.push(data.interface.clone());
        }
        let interfaces = match normalize_plugin_interface_names(&interfaces) {
            Ok(interfaces) => interfaces,
            Err(err) => {
                log::printf!("plugin hook bindings: {plugin_id}/{} skip invalid interfaces: {err:#}", record.record_key);
                continue;
            }
        };
        if interfaces.is_empty() {
            continue;
        }
        out.interfaces.insert(hook_id.clone(), interfaces.into_vec());
        if data.tc_egress.as_deref() == Some(&false) {
            out.no_tc_egress.insert(hook_id);
        } else {
            out.no_tc_egress.remove(&hook_id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_support::open_test_db;
    use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
    use crate::model::{PluginHook, PluginManifest, PluginResource};
    use crate::plugin_manifest::normalize_plugin_hook;

    fn hook_ids(hooks: &[PluginHook]) -> Vec<(String, Vec<String>)> {
        hooks.iter().map(|hook| (hook.id.clone(), hook.interfaces.to_vec())).collect()
    }

    /// Go TestRequiredPluginHookBindingsNeverBecomeGlobal.
    #[test]
    fn required_plugin_hook_bindings_never_become_global() {
        struct Case {
            name: &'static str,
            data: &'static str,
            disabled: bool,
            storage: &'static str,
            want: Option<Vec<&'static str>>,
        }
        let case = |name, data, disabled, storage, want| Case { name, data, disabled, storage, want };
        let cases = [
            case("first load", "", false, "", None),
            case("nil database", "", false, "nil", None),
            case("failed database read", "", false, "closed", None),
            case("undeclared resource", "", false, "undeclared", None),
            case("disabled", r#"{"interfaces":["vpn0"]}"#, true, "", None),
            case("empty interfaces", r#"{"interfaces":[]}"#, false, "", None),
            case("invalid interfaces", r#"{"interfaces":["bad name"]}"#, false, "", None),
            case("invalid JSON", "{", false, "", None),
            case("wrong hook", r#"{"hook_id":"other","interfaces":["vpn0"]}"#, false, "", None),
            case("bound", r#"{"interfaces":["vpn0","peer0"]}"#, false, "", Some(vec!["peer0", "vpn0"])),
        ];
        for tc in cases {
            let test_db = (tc.storage != "nil").then(open_test_db);
            if let Some(db) = &test_db {
                if !tc.data.is_empty() {
                    let record = PluginRecord {
                        plugin_id: "adapter".into(),
                        resource_id: PLUGIN_HOOK_BINDINGS_RESOURCE_ID.into(),
                        record_key: "link".into(),
                        data_json: tc.data.into(),
                        enabled: !tc.disabled,
                        ..Default::default()
                    };
                    veer_store::add_plugin_record(&db.db, &record).unwrap();
                }
                if tc.storage == "closed" {
                    db.db.close().unwrap();
                }
            }
            for engine in [KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP] {
                for fallback in [None, Some(vec!["old0".to_string()])] {
                    let mut plugin = LoadedPlugin::from_manifest(PluginManifest { id: "adapter".into(), ..Default::default() });
                    plugin.status = PLUGIN_STATUS_ACTIVE.into();
                    plugin.resources = vec![PluginResource { id: PLUGIN_HOOK_BINDINGS_RESOURCE_ID.into(), ..Default::default() }].into();
                    plugin.hooks = vec![
                        PluginHook {
                            id: "link".into(),
                            engine: engine.into(),
                            binding_required: true,
                            interfaces: veer_gocompat::json::GoSlice(fallback.clone()),
                            ..Default::default()
                        },
                        PluginHook { id: "global".into(), engine: KERNEL_ENGINE_TC.into(), ..Default::default() },
                        PluginHook {
                            id: "static".into(),
                            engine: KERNEL_ENGINE_TC.into(),
                            interfaces: vec!["eth0".to_string()].into(),
                            ..Default::default()
                        },
                    ]
                    .into();
                    if tc.storage == "undeclared" {
                        plugin.resources = Default::default();
                    }
                    let catalog = PluginCatalog { plugins: vec![plugin.clone()].into(), ..Default::default() };
                    let db = test_db.as_ref().map(|db| &db.db as &dyn SqlRuleStore);
                    let got = apply_plugin_hook_bindings_from_db(catalog, db).plugins[0].hooks.clone();
                    let mut want: Vec<PluginHook> = plugin.hooks[1..].to_vec();
                    if let Some(interfaces) = &tc.want {
                        let mut hook = plugin.hooks[0].clone();
                        hook.interfaces = interfaces.iter().map(|s| s.to_string()).collect();
                        want.insert(0, hook);
                    }
                    assert_eq!(hook_ids(&got), hook_ids(&want), "{} engine={engine} fallback={fallback:?}", tc.name);
                }
            }
        }
    }

    /// Go TestRequiredPluginHookBindingEngineAndFeature (the normalization
    /// half; pluginRequiredHostFeatures is 3c-4's).
    #[test]
    fn required_plugin_hook_binding_engine() {
        for engine in [KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP, "control", PLUGIN_ENGINE_NETFILTER] {
            let mut hook = PluginHook {
                id: "link".into(),
                engine: engine.into(),
                stage: "pre_forward".into(),
                program: "adapter:forward".into(),
                binding_required: true,
                ..Default::default()
            };
            if engine == PLUGIN_ENGINE_NETFILTER {
                hook.stage = String::new();
                hook.netfilter_hook = "forward".into();
            }
            let err = normalize_plugin_hook(&mut hook);
            let want_err = engine != KERNEL_ENGINE_TC && engine != KERNEL_ENGINE_XDP;
            assert_eq!(err.is_err(), want_err, "engine={engine} error={err:?}");
        }
    }

    fn binding_record(key: &str, data: &str, enabled: bool) -> PluginRecord {
        PluginRecord { plugin_id: "p".into(), resource_id: PLUGIN_HOOK_BINDINGS_RESOURCE_ID.into(), record_key: key.into(), data_json: data.into(), enabled, ..Default::default() }
    }

    #[test]
    fn binding_records_disable_override_and_opt_out_of_tc_egress() {
        let set = plugin_hook_bindings_from_records(
            "p",
            &[
                binding_record("a", r#"{"interfaces":["eth1"," eth0 "],"interface":"eth2"}"#, true),
                binding_record("b", r#"{"hook_id":"B","interfaces":["vpn0"],"tc_egress":false}"#, true),
                binding_record("c", r#"{"interfaces":["x"]}"#, false),
                binding_record("c", r#"{"interfaces":["y"]}"#, true),
                binding_record("d", r#"{"hook":"Bad Hook"}"#, true),
            ],
        );
        assert_eq!(set.interfaces.get("a").unwrap(), &["eth0", "eth1", "eth2"]);
        assert_eq!(set.interfaces.get("b").unwrap(), &["vpn0"]);
        assert!(set.no_tc_egress.contains("b"));
        assert!(set.disabled.contains("c") && !set.interfaces.contains_key("c"));
        assert_eq!(set.interfaces.len(), 2);
    }
}
