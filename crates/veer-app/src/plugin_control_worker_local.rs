//! Not in Go: the host side of what a native plugin's worker serves itself
//! (sdk/native/worker/src/local): `ebpf.mapOpen`, which hands the worker a
//! descriptor of one of the plugin's maps with the reply, and the
//! `timer.local.*` methods, which only the worker implements.

use std::collections::BTreeMap;

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::plugin_control_runtime::{throwf, HostResult, PluginControlHost};

impl PluginControlHost {
    /// `ebpf.mapOpen([object,] map)`: a descriptor of one of the plugin's
    /// maps for its native worker, which reads the map with it in
    /// onLocalTimer (`ebpf.mapGet` and `ebpf.mapGetPerCPU` there). The
    /// checks are those of `ebpf.mapGet`; the result is the map's shape.
    pub fn ebpf_map_open(&self, call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("ebpf.map_read")?;
        let Some(controller) = self.state.lock().controllers.open.clone() else { throwf!("ebpf.mapOpen: eBPF map controller is unavailable") };
        let (object_id, map_name) = self.ebpf_map_clear_args(call)?;
        self.require_plugin_object_id(&object_id, "ebpf.mapOpen")?;
        self.require_plugin_map(&map_name, "ebpf.mapOpen")?;
        if !crate::plugin_native_instance::native_call_reply_can_attach() {
            throwf!("ebpf.mapOpen: only a native plugin worker can hold map handles");
        }
        let handle = match controller.open_plugin_map(self.plugin().id(), &object_id, &map_name) {
            Ok(handle) => handle,
            Err(err) => throwf!("ebpf.mapOpen: {err:#}"),
        };
        let info: BTreeMap<String, GoValue> = [
            ("object".to_string(), GoValue::String(object_id)),
            ("map".to_string(), GoValue::String(map_name)),
            ("type".to_string(), GoValue::Uint(handle.map_type as u64)),
            ("key_size".to_string(), GoValue::Uint(handle.key_size as u64)),
            ("value_size".to_string(), GoValue::Uint(handle.value_size as u64)),
            ("max_entries".to_string(), GoValue::Uint(handle.max_entries as u64)),
            ("per_cpu".to_string(), GoValue::Bool(handle.per_cpu)),
        ]
        .into_iter()
        .collect();
        #[cfg(unix)]
        crate::plugin_native_instance::attach_to_native_call_reply(handle.fd);
        Ok(hv::to_value(GoValue::Object(info)))
    }

    /// `timer.local.*` reached the host: only the worker keeps those timers.
    pub fn timer_local_unavailable(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_permission("timer")?;
        throwf!("timer.local is served by the native plugin worker; this host call did not reach one")
    }
}
