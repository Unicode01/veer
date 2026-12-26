//! Maps one plugin opens to another (`ebpf.mapShare`, and `ebpf.mapOpen`
//! with a `plugin`): the owner names the plugins that may open a map of one
//! of its objects, and their native workers then read and write it without
//! the host in between. dns_core fills vpn_core's table of addresses that
//! belong behind the exit this way, before it answers a client.
//!
//! A grant lives as long as the control instance that gave it: a plugin
//! that is disabled, upgraded or reloaded grants again in its reconcile.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::gosync::Mutex;
use crate::plugin_control_runtime::{pending, throwf, HostResult, PluginControlHost};
use crate::plugin_ebpf_maps::PluginEBPFMapHandle;

/// Plugins one map may be shared with.
pub const PLUGIN_MAP_SHARE_MAX_PLUGINS: usize = 8;
/// Maps one control instance may share.
pub const PLUGIN_MAP_SHARE_MAX_MAPS: usize = 32;

/// The owner, its object and the map.
type SharedMapKey = (String, String, String);

struct PluginMapShare {
    owner: Weak<PluginControlHost>,
    plugins: BTreeSet<String>,
}

/// The grants in force.
#[derive(Default)]
pub struct PluginMapShares {
    shares: Mutex<BTreeMap<SharedMapKey, PluginMapShare>>,
}

impl PluginMapShares {
    /// Replaces the plugins a map of `owner` is shared with; none ends it.
    fn set(&self, owner: &Arc<PluginControlHost>, key: SharedMapKey, plugins: BTreeSet<String>) -> Result<(), String> {
        let mut shares = self.shares.lock();
        shares.retain(|_, share| share.owner.strong_count() > 0);
        if plugins.is_empty() {
            shares.remove(&key);
            return Ok(());
        }
        if !shares.contains_key(&key) && shares.keys().filter(|(plugin, _, _)| *plugin == key.0).count() >= PLUGIN_MAP_SHARE_MAX_MAPS {
            return Err(format!("a plugin shares at most {PLUGIN_MAP_SHARE_MAX_MAPS} maps"));
        }
        shares.insert(key, PluginMapShare { owner: Arc::downgrade(owner), plugins });
        Ok(())
    }

    fn allows(&self, key: &SharedMapKey, plugin: &str) -> bool {
        self.shares.lock().get(key).is_some_and(|share| share.owner.strong_count() > 0 && share.plugins.contains(plugin))
    }
}

impl PluginControlHost {
    /// `ebpf.mapShare(object, map, {plugins})`: the plugins that may open
    /// this map with `ebpf.mapOpen(object, map, {plugin})`, to read and to
    /// write it. The list replaces the former one; an empty list ends the
    /// grant (descriptors already handed out stay open). The map has to be
    /// loaded; the result is its shape.
    pub fn ebpf_map_share(&self, call: &FunctionCall) -> HostResult<Value> {
        const API: &str = "ebpf.mapShare";
        self.require_permission("ebpf.map_read")?;
        self.require_permission("ebpf.map_write")?;
        if self.worker_vm {
            throwf!("{API} is not available in worker instances");
        }
        let object_id = self.required_token_arg(call, 0, "object")?;
        let map_name = self.required_map_name_arg(call, 1, "map")?;
        self.require_plugin_object_id(&object_id, API)?;
        self.require_plugin_map(&map_name, API)?;
        let own = self.plugin().id().to_string();
        let options = call.argument(2).to_object().map_err(|_| hv::Exception::new(format!("{API} options must be an object")))?;
        let GoValue::Array(items) = options.get("plugins").unwrap_or(Value::Undefined).export() else { throwf!("{API}: plugins must be an array of plugin IDs") };
        if items.len() > PLUGIN_MAP_SHARE_MAX_PLUGINS {
            throwf!("{API}: a map is shared with at most {PLUGIN_MAP_SHARE_MAX_PLUGINS} plugins");
        }
        let mut plugins = BTreeSet::new();
        for item in &items {
            let GoValue::String(text) = item else { throwf!("{API}: plugins must be an array of plugin IDs") };
            match pending::plugin_path_token(text) {
                Ok(id) if id == own => throwf!("{API}: plugins must name other plugins"),
                Ok(id) => plugins.insert(id),
                Err(err) => throwf!("{API}: plugins: {err:#}"),
            };
        }
        let handle = self.open_map_of(&own, &object_id, &map_name, API)?;
        let Some(runtime) = self.runtime() else { throwf!("{API}: plugin runtime is unavailable") };
        if let Err(err) = runtime.ext.map_shares.set(&self.arc(), (own, object_id.clone(), map_name.clone()), plugins) {
            throwf!("{API}: {err}");
        }
        Ok(map_shape(&object_id, &map_name, &handle))
    }

    /// The map `ebpf.mapOpen(object, map, {plugin})` names: one of `owner`
    /// that it shares with this plugin.
    pub(crate) fn shared_map(&self, owner: &str, object_id: &str, map_name: &str, api: &str) -> HostResult<PluginEBPFMapHandle> {
        self.require_permission("ebpf.map_write")?;
        self.require_plugin_map(map_name, api)?;
        let key = (owner.to_string(), object_id.to_string(), map_name.to_string());
        if !self.runtime().is_some_and(|runtime| runtime.ext.map_shares.allows(&key, self.plugin().id())) {
            throwf!("{api}: plugin {owner} does not share map {object_id}/{map_name} with this plugin");
        }
        self.require_target_plugin_enabled(owner)?;
        self.open_map_of(owner, object_id, map_name, api)
    }

    pub(crate) fn open_map_of(&self, plugin_id: &str, object_id: &str, map_name: &str, api: &str) -> HostResult<PluginEBPFMapHandle> {
        let Some(controller) = self.state.lock().controllers.open.clone() else { throwf!("{api}: eBPF map controller is unavailable") };
        match controller.open_plugin_map(plugin_id, object_id, map_name) {
            Ok(handle) => Ok(handle),
            Err(err) => throwf!("{api}: {err:#}"),
        }
    }
}

/// What `ebpf.mapOpen` and `ebpf.mapShare` answer.
pub(crate) fn map_shape(object_id: &str, map_name: &str, handle: &PluginEBPFMapHandle) -> Value {
    let info: BTreeMap<String, GoValue> = [
        ("object".to_string(), GoValue::String(object_id.to_string())),
        ("map".to_string(), GoValue::String(map_name.to_string())),
        ("id".to_string(), GoValue::Uint(handle.id as u64)),
        ("type".to_string(), GoValue::Uint(handle.map_type as u64)),
        ("key_size".to_string(), GoValue::Uint(handle.key_size as u64)),
        ("value_size".to_string(), GoValue::Uint(handle.value_size as u64)),
        ("max_entries".to_string(), GoValue::Uint(handle.max_entries as u64)),
        ("per_cpu".to_string(), GoValue::Bool(handle.per_cpu)),
    ]
    .into_iter()
    .collect();
    hv::to_value(GoValue::Object(info))
}

#[cfg(all(test, unix))]
mod tests;
