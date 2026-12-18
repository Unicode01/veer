//! Not in Go: the host side of what a native plugin's worker serves itself
//! (sdk/native/worker/src/local): `ebpf.mapOpen`, which hands the worker a
//! descriptor of one of the plugin's maps with the reply, and the
//! `timer.local.*` methods, which only the worker implements.

use veer_gocompat::hostvalue::{FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::plugin_control_map_share::map_shape;
use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

impl PluginControlHost {
    /// `ebpf.mapOpen([object,] map)`: a descriptor of one of the plugin's
    /// maps for its native worker, which reads the map with it in
    /// onLocalTimer (`ebpf.mapGet` and `ebpf.mapGetPerCPU` there). The
    /// checks are those of `ebpf.mapGet`; the result is the map's shape.
    ///
    /// `ebpf.mapOpen(object, map, {plugin})`: the same for a map that plugin
    /// shares with this one (`ebpf.mapShare`), to read and write it from any
    /// of its threads.
    pub fn ebpf_map_open(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        const API: &str = "ebpf.mapOpen";
        let mut owner = None;
        let (object_id, map_name) = if call.arguments.len() == 3 {
            let options = call.argument(2).to_object().map_err(|_| veer_gocompat::hostvalue::Exception::new(format!("{API} options must be an object")))?;
            let GoValue::String(plugin) = options.get("plugin").unwrap_or(Value::Undefined).export() else { throwf!("{API}: plugin must name the plugin that shares the map") };
            match crate::plugin_control_runtime::pending::plugin_path_token(&plugin) {
                Ok(id) => owner = Some(id),
                Err(err) => throwf!("{API}: plugin: {err:#}"),
            }
            (self.required_token_arg(call, 0, "object")?, self.required_map_name_arg(call, 1, "map")?)
        } else {
            let (object_id, map_name) = self.ebpf_map_clear_args(call)?;
            self.require_plugin_object_id(&object_id, API)?;
            self.require_plugin_map(&map_name, API)?;
            (object_id, map_name)
        };
        let handle = match owner {
            Some(owner) => self.shared_map(&owner, &object_id, &map_name, API)?,
            None => self.open_map_of(self.plugin().id(), &object_id, &map_name, API)?,
        };
        if !crate::plugin_native_instance::native_call_reply_can_attach() {
            throwf!("{API}: only a native plugin worker can hold map handles");
        }
        let shape = map_shape(&object_id, &map_name, &handle);
        #[cfg(unix)]
        crate::plugin_native_instance::attach_to_native_call_reply(handle.fd);
        Ok(shape)
    }

    /// `timer.local.*` reached the host: only the worker keeps those timers.
    pub fn timer_local_unavailable(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        throwf!("timer.local is served by the native plugin worker; this host call did not reach one")
    }
}
