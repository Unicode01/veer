//! Port of internal/app/plugin_native_engine.go: native plugins as the
//! engine of a plugin control VM. Registration comes from the manifest and
//! runs in the host; the plugin's library is loaded in a worker when its
//! first handler runs. Each handler goes through the VM's queue, deadlines
//! and the host's `run_remote_event` (phases, timers, nesting), and the
//! plugin's host calls through `call_plugin_host_method`, with the same
//! permission checks and validation as every other plugin.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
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
    /// Set while a thread brings the plugin back after its dedicated worker
    /// exited or a handler was cut off (see [`bring_plugin_back`]).
    restarting: AtomicBool,
    /// A handler was running when its instance ended: the worker exited, or
    /// the handler timed out or panicked.
    cut_off: AtomicBool,
    /// When the plugin's dedicated worker last ended and the wait that
    /// followed (see [`PluginControlVmNative::restart_wait_after_exit`]).
    last_exit: Mutex<Option<(Instant, Duration)>>,
}

/// How long after one end of a plugin's dedicated worker the next one still
/// counts as following it. Longer than the longest wait plus the time a
/// plugin needs to start, so a plugin that keeps dying stays at that wait.
pub const PLUGIN_NATIVE_EXIT_STREAK: Duration = Duration::from_secs(120);

impl PluginControlVmNative {
    /// The least wait before the restart that follows the end of the
    /// plugin's dedicated worker at `now`: 250 ms, doubling up to 30 s for
    /// each end that follows the one before within
    /// [`PLUGIN_NATIVE_EXIT_STREAK`]. The restart backoff of the VM alone
    /// does not slow such a plugin down: a reconcile that succeeds clears
    /// it, so a worker that dies soon after every start would be started
    /// four times a second.
    pub fn restart_wait_after_exit(&self, now: Instant) -> Duration {
        use crate::plugin_host_runtime::{PLUGIN_HOST_RESTART_MAX_BACKOFF, PLUGIN_HOST_RESTART_MIN_BACKOFF};
        let mut last = self.last_exit.lock();
        let wait = match *last {
            Some((at, wait)) if now.saturating_duration_since(at) < PLUGIN_NATIVE_EXIT_STREAK => (wait * 2).min(PLUGIN_HOST_RESTART_MAX_BACKOFF),
            _ => PLUGIN_HOST_RESTART_MIN_BACKOFF,
        };
        *last = Some((now, wait));
        wait
    }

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
    let cut_off = vm.native.cut_off.swap(false, Ordering::SeqCst);
    if let Some(err) = result.err.as_ref().filter(|_| cut_off && vm.mode == "control" && reconciled_after_cut_off(&req.event.kind)) {
        bring_plugin_back(vm, &format!("{} handler was cut off, reconciling the plugin", req.event.kind), &format!("{err:#}"));
    }
    result
}

/// Whether a handler of `event_kind` that was cut off is followed by the
/// plugin's reconcile, whatever worker it ran in: what the handler had
/// stored stays, the timers it set are lost with it, and nothing else would
/// finish or undo the rest. A reconcile pass runs again by itself, and an
/// upgrade or a migration is taken back by the host.
pub fn reconciled_after_cut_off(event_kind: &str) -> bool {
    matches!(event_kind, "action" | "timer" | "event" | "socket" | "wake" | "resource_apply")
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
    let instance = native_instance_for(vm, plugin, kind, deadline).map_err(|err| (false, err))?;
    let payload = json::marshal(&request.context).map_err(|err| (false, anyhow!("encode handler context: {err}")))?;
    let mut calls = native_call_handler(host);
    let (status, reply) = instance.exchange(kind, &request.handler, &payload, &mut calls, Some(deadline)).map_err(|err| {
        vm.native.cut_off.store(plugin_host_fatal_error(&err), Ordering::SeqCst);
        (false, err)
    })?;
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
            vm.native.cut_off.store(true, Ordering::SeqCst);
            let message = bounded_plugin_host_error(&String::from_utf8_lossy(&reply));
            Err((true, plugin_host_process_error(Some(anyhow!("native plugin {}: {message}", plugin.id())))))
        }
        status => {
            let mut message = go_trim_space(&String::from_utf8_lossy(&reply)).to_string();
            if message.is_empty() {
                message = format!("status {status}");
            }
            // The handler ran and refused or failed on its own: not a
            // runtime fault (plugin_control_health.rs).
            Err((
                true,
                anyhow::Error::new(crate::plugin_control_health::PluginControlHandlerError(format!(
                    "control handler {} failed: {}",
                    request.handler,
                    bounded_plugin_host_error(&message)
                ))),
            ))
        }
    }
}

/// Go `nativeInstanceFor`: the VM's instance, or a new one in the plugin's
/// worker after the restart backoff. A plugin that is deactivated gets one at
/// once: nothing tries that handler again, and a plugin that keeps failing
/// is just the one that gets disabled.
pub fn native_instance_for(vm: &Arc<PluginControlVM>, plugin: &LoadedPlugin, kind: u32, deadline: Instant) -> Result<Arc<PluginNativeInstance>> {
    if let Some(instance) = vm.native.instance.lock().clone() {
        if !instance.closed.load(std::sync::atomic::Ordering::SeqCst) && instance.worker_alive() {
            return Ok(instance);
        }
    }
    drop_native_instance(vm);
    let Some(rt) = vm.rt.upgrade() else { return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded()) };
    let Some(pool) = rt.ext.native_pool.clone() else { return Err(crate::plugin_control_runtime::err_plugin_runtime_target_not_loaded()) };
    if kind != PLUGIN_NATIVE_MSG_DEACTIVATE {
        vm.plugin_host_restart_allowed(Instant::now())?;
    }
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
        // The plugin's control instance brings it back when its dedicated
        // worker exits; the instances of worker.dispatch come back with
        // their next handler.
        exit: (vm.mode == "control").then(|| {
            let exit_vm = Arc::downgrade(vm);
            Arc::new(move |reason: String| {
                if let Some(vm) = exit_vm.upgrade() {
                    restart_plugin_after_worker_exit(&vm, &reason);
                }
            }) as Arc<dyn Fn(String) + Send + Sync>
        }),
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

/// Brings a plugin back after its dedicated worker ended without the host
/// retiring it: it exited or was killed, or the host stopped it because the
/// plugin misbehaved. A plugin that works on threads of its own (a DNS
/// server) has no next handler to start a new instance, so a thread does
/// it ([`bring_plugin_back`]).
pub fn restart_plugin_after_worker_exit(vm: &Arc<PluginControlVM>, reason: &str) {
    bring_plugin_back(vm, WORKER_EXITED, reason);
}

const WORKER_EXITED: &str = "worker exited unexpectedly, restarting the plugin";

/// [`note_plugin_end`], then [`restart_plugin_until_reconciled`] on a thread.
/// While one thread does that for the VM, later ends (a new worker dying
/// while it starts) are left to that thread.
fn bring_plugin_back(vm: &Arc<PluginControlVM>, what: &str, reason: &str) {
    if vm.stopped() || vm.native.restarting.swap(true, Ordering::SeqCst) {
        return;
    }
    let mut wait = note_plugin_end(vm, what, reason);
    let runner = vm.clone();
    let spawned = std::thread::Builder::new().name(format!("plugin-restart-{}", vm.plugin_id)).spawn(move || loop {
        restart_plugin_until_reconciled(&runner, wait);
        runner.native.restarting.store(false, Ordering::SeqCst);
        // A worker that ended before the flag was cleared found it set and
        // left the restart to this thread.
        let ended = runner.native.instance().and_then(|instance| instance.worker.clone()).filter(|worker| worker.done.is_set() && worker.restarts_plugins_on_exit());
        let Some(worker) = ended else { return };
        if runner.stopped() || runner.native.restarting.swap(true, Ordering::SeqCst) {
            return;
        }
        wait = note_plugin_end(&runner, WORKER_EXITED, &format!("{:#}", worker.failure()));
    });
    if let Err(err) = spawned {
        log::printf!("plugin {} could not be restarted: {}", vm.plugin_id, err);
        vm.native.restarting.store(false, Ordering::SeqCst);
    }
}

/// Logs the end of a plugin's dedicated worker or of a handler (`what`),
/// counts it as a failure for the restart backoff, and returns the least
/// wait before the restart.
fn note_plugin_end(vm: &PluginControlVM, what: &str, reason: &str) -> Duration {
    log::printf!("plugin {} {}: {}", vm.plugin_id, what, reason);
    vm.note_plugin_host_failure(Some(&anyhow!("{reason}")));
    vm.native.restart_wait_after_exit(Instant::now())
}

/// Runs the plugin's reconcile once the restart backoff allows a new
/// instance and at least `first_wait` passed, which starts a new worker and
/// instance for it; tries again after a failure, once the backoff allows
/// and a wait that doubles from `first_wait` up to 30 s passed, so a plugin
/// that keeps failing does not spin. Ends when the reconcile succeeds or
/// the VM is no longer the plugin's (disabled, unloaded, replaced, or the
/// runtime closed).
fn restart_plugin_until_reconciled(vm: &Arc<PluginControlVM>, first_wait: Duration) {
    use crate::plugin_host_runtime::{PLUGIN_HOST_RESTART_MAX_BACKOFF, PLUGIN_HOST_RESTART_MIN_BACKOFF};
    let mut retry_delay = first_wait;
    loop {
        let wait = vm.plugin_host_restart_wait(Instant::now()).max(retry_delay);
        if vm.done.wait_timeout(wait) || vm.stopped() {
            return;
        }
        let Some(rt) = vm.rt.upgrade() else { return };
        let Some(result) = reconcile_restarted_plugin(vm, &rt) else { return };
        match result {
            Ok(()) => return,
            Err(err) => {
                retry_delay = (retry_delay * 2).clamp(PLUGIN_HOST_RESTART_MIN_BACKOFF, PLUGIN_HOST_RESTART_MAX_BACKOFF);
                log::printf!("plugin {} restart failed, trying again: {:#}", vm.plugin_id, err);
            }
        }
    }
}

/// The plugin's part of a reconcile pass, as activation runs it: its
/// reconcile handler, then its runtime_apply resources when it loads no
/// eBPF objects. It takes the plugin mutation gate and the reconcile lock
/// of the process manager, as a pass does, so it does not run inside an API
/// change or another pass. None when the VM is no longer the plugin's.
fn reconcile_restarted_plugin(vm: &Arc<PluginControlVM>, rt: &PluginControlManager) -> Option<Result<()>> {
    let pm = crate::plugin_control_runtime::plugin_control_process_manager(Some(rt));
    let _change = pm.as_deref().map(|pm| pm.enter_plugin_change());
    let _reconcile = pm.as_deref().map(|pm| pm.plugin_reconcile_mu.lock());
    let plugin = {
        let st = rt.mu.lock();
        let current = st.control_vms.as_ref().and_then(|vms| vms.get(&vm.plugin_id)).is_some_and(|current| Arc::ptr_eq(current, vm));
        if st.closed || !current || vm.stopped() {
            return None;
        }
        st.plugins.as_ref().and_then(|plugins| plugins.get(&vm.plugin_id)).cloned()?
    };
    let result = rt.run_plugin_control(&plugin, PluginControlEvent::kind("reconcile"), true);
    Some(result.and_then(|()| if plugin.objects.is_empty() { rt.apply_runtime_resources_for_reconcile(&plugin) } else { Ok(()) }))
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
        if !plugin_host_method_allowed(method) {
            return (PLUGIN_NATIVE_STATUS_INVALID, format!("unknown host method {}", veer_gocompat::fmt::quote(method)).into_bytes());
        }
        // Known methods only: the counters stay for good.
        if let Some(rt) = host.runtime() {
            rt.count_native_host_call(host.plugin().id(), method);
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
