//! Port of internal/app/plugin_native_engine.go: native plugins as the
//! engine of a plugin control VM. Registration comes from the manifest and
//! runs in the host; the plugin's library is loaded in a worker when its
//! first handler runs. Each handler goes through the VM's queue, deadlines
//! and the host's `run_remote_event` (phases, timers, nesting), and the
//! plugin's host calls through `call_plugin_host_method`, with the same
//! permission checks and validation as every other plugin.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_gocompat::json::{self, GoValue, RawJson};
use veer_gocompat::log;

use crate::config::go_trim_space;
use crate::gosync::Mutex;
use crate::model::{LoadedPlugin, PluginLogEntry};
use crate::plugin_control_runtime::{
    wrap_target_not_loaded, PluginControlEvent, PluginControlHost, PluginControlManager, PluginControlRequest, PluginControlResult, PluginControlVM,
};
use crate::plugin_host_preflight::current_plugin_host_feature_availability;
use crate::plugin_host_protocol::{plugin_host_method_allowed, validate_plugin_host_json_value, PluginHostEventRequest, PluginHostEventResponse};
use crate::plugin_host_runtime::{bounded_plugin_host_error, plugin_host_fatal_error, plugin_host_process_error};
use crate::plugin_native_instance::PluginNativeInstance;
use crate::plugin_native_manifest::{plugin_native_declarative_only, plugin_native_register_calls};
use crate::plugin_native_protocol::*;
use crate::plugin_native_worker::{is_plugin_native_unsupported, PluginNativeInstanceHooks};

/// The native side of a VM (Go `native` and `nativeDeferred`): the
/// plugin's instance in a worker and the plugin's own resource applies
/// that run after the current handler. Only the VM's thread uses them.
#[derive(Default)]
pub struct PluginControlVmNative {
    instance: Mutex<Option<Arc<PluginNativeInstance>>>,
    deferred: Mutex<Vec<PluginControlEvent>>,
}

impl PluginControlVmNative {
    /// The current instance (tests).
    pub fn instance(&self) -> Option<Arc<PluginNativeInstance>> {
        self.instance.lock().clone()
    }
}

/// What the runtime keeps for native plugins (Go's `nativePool` and
/// `nativeHostCalls` fields of `pluginControlManager`).
#[derive(Default)]
pub struct PluginNativeRuntimeState {
    /// Go `nativeHostCalls`: host calls of native plugins, by
    /// `plugin:method` (the calls the worker served are not counted).
    pub host_calls: Mutex<HashMap<String, u64>>,
}

/// Go `initNative`: a host for the plugin with its registration from the
/// manifest made in the host. A plugin's own runtime_apply resource changes
/// made inside a handler are applied after that handler returns: a native
/// instance never runs two handlers at once.
pub fn init_native(vm: &Arc<PluginControlVM>, rt: &PluginControlManager, plugin: &LoadedPlugin) -> Result<Arc<PluginControlHost>> {
    let host = PluginControlHost::new_for_vm(vm, rt, plugin)?;
    let calls = plugin_native_register_calls(plugin, &current_plugin_host_feature_availability().available)
        .map_err(|err| anyhow!("native plugin registration: {err:#}"))?;
    for call in calls {
        if let Err(err) = host.call_plugin_host_method(&call.method, call.args) {
            return Err(anyhow!("native plugin registration {}: {err:#}", call.method));
        }
    }
    host.set_registration_phase(false);
    let weak_vm: Weak<PluginControlVM> = Arc::downgrade(vm);
    let weak_host: Weak<PluginControlHost> = Arc::downgrade(&host);
    host.set_remote_event_invoker(Some(Arc::new(move |event: PluginControlEvent, _optional: bool| {
        if let Some(vm) = weak_vm.upgrade() {
            vm.native.deferred.lock().push(event);
        }
        let surface = weak_host.upgrade().map(|host| host.surface()).unwrap_or_default();
        Ok((surface, GoValue::Nil, true))
    })));
    Ok(host)
}

/// Go `runNativeWithTimeout`.
pub fn run_native_with_timeout(vm: &Arc<PluginControlVM>, rt: &PluginControlManager, host: &Arc<PluginControlHost>, req: &PluginControlRequest) -> PluginControlResult {
    if req.event.kind == "register" {
        return PluginControlResult { surface: host.surface(), ..Default::default() };
    }
    let mut deadline = Instant::now() + rt.handler_timeout();
    if let Some(state) = &req.state {
        if state.deadline < deadline {
            deadline = state.deadline;
        }
    }
    host.set_execution_deadline(Some(deadline));
    vm.set_executing(true);
    let mut result = run_native_event(vm, host, &req.plugin, req.event.clone(), req.optional_handler, deadline);
    loop {
        if result.err.as_ref().is_some_and(plugin_host_fatal_error) {
            break;
        }
        let next = {
            let mut deferred = vm.native.deferred.lock();
            if deferred.is_empty() {
                break;
            }
            deferred.remove(0)
        };
        let deferred_result = run_native_event(vm, host, &req.plugin, next.clone(), false, deadline);
        let fatal = deferred_result.err.as_ref().is_some_and(plugin_host_fatal_error);
        finish_deferred_native_event(vm, &req.plugin, &next, deferred_result.err.as_ref());
        if fatal && result.err.is_none() {
            result.err = deferred_result.err;
        }
    }
    vm.native.deferred.lock().clear();
    host.set_execution_deadline(None);
    vm.set_executing(false);
    result
}

/// Go `finishDeferredNativeEvent`.
fn finish_deferred_native_event(vm: &PluginControlVM, plugin: &LoadedPlugin, event: &PluginControlEvent, err: Option<&anyhow::Error>) {
    let rt = vm.rt.upgrade();
    let db = rt.as_ref().and_then(|rt| rt.db.clone());
    let (Some(resource), Some(db)) = (event.resource.as_ref().filter(|_| event.kind == "resource_apply"), db) else {
        if let Some(err) = err {
            log::printf!("plugin {} deferred {} failed: {:#}", plugin.id(), event.kind, err);
        }
        return;
    };
    match err {
        None => {
            let _ = crate::plugin_runtime_update::mark_plugin_runtime_applied_to_current_revision(&db, plugin.id(), "resource", &resource.id);
        }
        Some(err) => {
            log::printf!("plugin {} apply of its own resource {} failed: {:#}", plugin.id(), resource.id, err);
            let _ = crate::plugin_runtime_update::mark_plugin_runtime_error(&db, plugin.id(), "resource", &resource.id, err);
        }
    }
}

/// Go `runNativeEvent`: one handler on the plugin's instance.
pub fn run_native_event(
    vm: &Arc<PluginControlVM>,
    host: &Arc<PluginControlHost>,
    plugin: &LoadedPlugin,
    event: PluginControlEvent,
    optional_handler: bool,
    deadline: Instant,
) -> PluginControlResult {
    let kind = plugin_native_message_kind(&event.kind);
    host.run_remote_event(event, optional_handler, &mut |request: PluginHostEventRequest| -> (PluginHostEventResponse, Option<anyhow::Error>) {
        match native_handler(vm, host, plugin, kind, &request, deadline) {
            Ok(response) => (response, None),
            Err((handled, err)) => (PluginHostEventResponse { handled, ..Default::default() }, Some(err)),
        }
    })
}

/// The body of Go's `runNativeEvent` invoker: Err carries whether the
/// handler counts as handled.
fn native_handler(
    vm: &Arc<PluginControlVM>,
    host: &Arc<PluginControlHost>,
    plugin: &LoadedPlugin,
    kind: u32,
    request: &PluginHostEventRequest,
    deadline: Instant,
) -> std::result::Result<PluginHostEventResponse, (bool, anyhow::Error)> {
    if request.probe {
        return Ok(PluginHostEventResponse { handled: plugin.control().is_some_and(|control| control.upgrade_state), ..Default::default() });
    }
    if plugin_native_declarative_only(plugin) {
        if request.optional {
            return Ok(PluginHostEventResponse::default());
        }
        return Err((false, wrap_target_not_loaded(&format!("plugin {} declares no control library to handle {}", plugin.id(), request.handler))));
    }
    let instance = native_instance_for(vm, plugin, deadline).map_err(|err| (false, err))?;
    let payload = json::marshal(&request.context).map_err(|err| (false, anyhow!("encode handler context: {err}")))?;
    let mut calls = native_call_handler(host);
    let (status, reply) = instance.exchange(kind, &request.handler, &payload, &mut calls, Some(deadline)).map_err(|err| (false, err))?;
    match status {
        PLUGIN_NATIVE_STATUS_OK => {
            if go_trim_space(&String::from_utf8_lossy(&reply)).is_empty() {
                return Ok(PluginHostEventResponse { handled: true, undefined: true, ..Default::default() });
            }
            Ok(PluginHostEventResponse { handled: true, value: RawJson::new(reply), ..Default::default() })
        }
        PLUGIN_NATIVE_STATUS_UNHANDLED => {
            if request.optional {
                return Ok(PluginHostEventResponse::default());
            }
            Err((false, wrap_target_not_loaded(&format!("native plugin {} does not handle {}", plugin.id(), request.handler))))
        }
        PLUGIN_NATIVE_STATUS_SHUTDOWN => {
            // The instance is unusable (it panicked, or its worker is going
            // away): drop it so the next message starts a fresh one.
            drop_native_instance(vm);
            let message = bounded_plugin_host_error(&String::from_utf8_lossy(&reply));
            Err((true, plugin_host_process_error(Some(anyhow!("native plugin {}: {message}", plugin.id())))))
        }
        status => {
            let mut message = go_trim_space(&String::from_utf8_lossy(&reply)).to_string();
            if message.is_empty() {
                message = format!("status {status}");
            }
            Err((true, anyhow!("control handler {} failed: {}", request.handler, bounded_plugin_host_error(&message))))
        }
    }
}

/// Go `nativeInstanceFor`: the VM's instance, or a new one in the plugin's
/// worker after the restart backoff.
pub fn native_instance_for(vm: &Arc<PluginControlVM>, plugin: &LoadedPlugin, deadline: Instant) -> Result<Arc<PluginNativeInstance>> {
    if let Some(instance) = vm.native.instance.lock().clone() {
        if !instance.closed.load(std::sync::atomic::Ordering::SeqCst) && instance.worker_alive() {
            return Ok(instance);
        }
    }
    drop_native_instance(vm);
    let Some(rt) = vm.rt.upgrade() else { return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded()) };
    let Some(pool) = rt.ext.native_pool.clone() else { return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded()) };
    vm.plugin_host_restart_allowed(Instant::now())?;
    let plugin_id = plugin.id().to_string();
    let post_rt = rt.weak();
    let post_id = plugin_id.clone();
    let log_rt = rt.weak();
    let log_id = plugin_id.clone();
    let hooks = PluginNativeInstanceHooks {
        post: Some(Arc::new(move |payload: Vec<u8>| {
            if let Some(rt) = post_rt.upgrade() {
                rt.dispatch_native_wake(&post_id, &payload);
            }
        })),
        log: Some(Arc::new(move |level: i32, message: String| {
            if let Some(rt) = log_rt.upgrade() {
                rt.append_native_plugin_log(&log_id, level, &message);
            }
        })),
        local_methods: Some(rt.native_worker_local_methods()),
    };
    let instance = match pool.load(plugin, hooks, deadline) {
        Ok(instance) => instance,
        Err(err) => {
            vm.note_plugin_host_failure(Some(&err));
            if is_plugin_native_unsupported(&err) {
                return Err(wrap_target_not_loaded(&format!("{err:#}")));
            }
            return Err(err);
        }
    };
    vm.note_plugin_host_started();
    *vm.native.instance.lock() = Some(instance.clone());
    Ok(instance)
}

/// Go `dropNativeInstance`.
pub fn drop_native_instance(vm: &PluginControlVM) {
    let instance = vm.native.instance.lock().take();
    if let Some(instance) = instance {
        instance.unload(Instant::now() + Duration::from_secs(2));
    }
}

/// Go `pluginHostFatalError` (re-exported where the VM loop calls it).
pub use crate::plugin_host_runtime::plugin_host_fatal_error as plugin_native_fatal_error;

/// The text of Go's `json.UnmarshalTypeError` for a host call's arguments
/// that are JSON but not an array.
fn not_an_array(value: &GoValue) -> Option<&'static str> {
    match value {
        GoValue::Nil | GoValue::Array(_) => None,
        GoValue::Object(_) => Some("object"),
        GoValue::String(_) => Some("string"),
        GoValue::Bool(_) => Some("bool"),
        _ => Some("number"),
    }
}

/// Go `nativeCallHandler`: serves the plugin's host API calls through the
/// same method dispatch, permission checks and validation as every other
/// plugin.
pub fn native_call_handler(host: &Arc<PluginControlHost>) -> impl FnMut(&str, &[u8]) -> (i32, Vec<u8>) + '_ {
    move |method: &str, arguments: &[u8]| {
        if let Some(rt) = host.runtime() {
            rt.count_native_host_call(host.plugin().id(), method);
        }
        if !plugin_host_method_allowed(method) {
            return (PLUGIN_NATIVE_STATUS_INVALID, format!("unknown host method {}", veer_gocompat::fmt::quote(method)).into_bytes());
        }
        let mut args: Vec<GoValue> = Vec::new();
        if arguments.iter().any(|b| !b.is_ascii_whitespace()) {
            let mut decoder = json::Decoder::new(arguments);
            let mut value = GoValue::Nil;
            if let Err(err) = decoder.decode(&mut value) {
                return (PLUGIN_NATIVE_STATUS_INVALID, format!("{method}: arguments must be a JSON array: {err}").into_bytes());
            }
            if let Some(kind) = not_an_array(&value) {
                return (
                    PLUGIN_NATIVE_STATUS_INVALID,
                    format!("{method}: arguments must be a JSON array: json: cannot unmarshal {kind} into Go value of type []interface {{}}").into_bytes(),
                );
            }
            if let GoValue::Array(items) = value {
                args = items;
            }
        }
        if let Err(err) = validate_plugin_host_json_value(&GoValue::Array(args.clone()), 0) {
            return (PLUGIN_NATIVE_STATUS_INVALID, format!("{err:#}").into_bytes());
        }
        match host.call_plugin_host_method(method, args) {
            Err(err) => (PLUGIN_NATIVE_STATUS_ERROR, bounded_plugin_host_error(&format!("{err:#}")).into_bytes()),
            Ok((_, true)) | Ok((GoValue::Nil, _)) => (PLUGIN_NATIVE_STATUS_OK, b"null".to_vec()),
            Ok((value, false)) => match json::marshal(&value) {
                Ok(data) => (PLUGIN_NATIVE_STATUS_OK, data),
                Err(err) => (PLUGIN_NATIVE_STATUS_ERROR, format!("encode {method} result: {err}").into_bytes()),
            },
        }
    }
}

impl PluginControlManager {
    /// Go `countNativeHostCall`.
    pub fn count_native_host_call(&self, plugin_id: &str, method: &str) {
        *self.ext.native.host_calls.lock().entry(format!("{plugin_id}:{method}")).or_insert(0) += 1;
    }

    /// Go `nativeHostCallCount`: how often a native plugin called `method`
    /// on the host (not counting the calls its worker served).
    pub fn native_host_call_count(&self, plugin_id: &str, method: &str) -> u64 {
        self.ext.native.host_calls.lock().get(&format!("{plugin_id}:{method}")).copied().unwrap_or(0)
    }

    /// Go `dispatchNativeWake`: a POST from the plugin becomes a `wake`
    /// event on its queue (invalid JSON becomes `null`).
    pub fn dispatch_native_wake(&self, plugin_id: &str, payload: &[u8]) {
        let (vm, plugin) = {
            let st = self.mu.lock();
            let vm = st.control_vms.as_ref().and_then(|vms| vms.get(plugin_id)).cloned();
            let plugin = st.plugins.as_ref().and_then(|plugins| plugins.get(plugin_id)).cloned();
            (vm, plugin)
        };
        let (Some(vm), Some(plugin)) = (vm, plugin) else { return };
        let payload = if json::valid(payload) { payload.to_vec() } else { b"null".to_vec() };
        let event = PluginControlEvent { kind: "wake".to_string(), payload, ..Default::default() };
        if let Err(err) = vm.dispatch(&plugin, event, true) {
            log::printf!("plugin {} wake message dropped: {:#}", plugin_id, err);
        }
    }

    /// Go `appendNativePluginLog`.
    pub fn append_native_plugin_log(&self, plugin_id: &str, level: i32, message: &str) {
        let level_name = match level {
            0 => "debug",
            2 => "warn",
            3 => "error",
            _ => "info",
        };
        let message = crate::plugin_control_health::bounded_plugin_control_health_error(message);
        crate::plugin_control_runtime::pending::append_plugin_log(
            self,
            PluginLogEntry { plugin_id: plugin_id.to_string(), level: level_name.to_string(), message: message.clone(), ..Default::default() },
        );
        log::printf!("plugin {} {}: {}", plugin_id, level_name, message);
    }
}

#[cfg(test)]
mod tests;
