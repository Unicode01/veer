//! Port of internal/app/plugin_host_broker.go: the host method dispatch
//! every plugin handler's host calls go through (`callPluginHostMethod`),
//! one handler invocation with its phase, timer journal and nesting rules
//! (`runRemoteEvent`), and the exports of captured handler results.

use std::panic::{catch_unwind, AssertUnwindSafe};

use anyhow::{anyhow, Result};
use veer_gocompat::hostvalue::{self as hv, Value};
use veer_gocompat::json::{self, GoValue};

use crate::plugin_control_runtime::pending::{self, plugin_control_event_key};
use crate::plugin_control_runtime::{
    plugin_control_decode_json, plugin_control_decode_upgrade_state, plugin_control_handler_name, plugin_control_raw_context, PluginControlEvent,
    PluginControlHost, PluginControlResult, PLUGIN_CONTROL_MAX_NESTED_EVENTS, PLUGIN_CONTROL_QUERY_MAX_RESULT_BYTES, PLUGIN_CONTROL_TIMEOUT,
    PLUGIN_CONTROL_UPGRADE_MAX_STATE_BYTES, PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES,
};
use crate::plugin_host_protocol::{
    decode_plugin_host_json_value, plugin_host_method_allowed, validate_plugin_host_json_value, PluginHostEventRequest, PluginHostEventResponse,
};

/// The text of a panic payload (Go's `%v` of the recovered value).
fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        return text.to_string();
    }
    if let Some(text) = payload.downcast_ref::<String>() {
        return text.clone();
    }
    "panic".to_string()
}

impl PluginControlHost {
    /// Go `callPluginHostMethod`: runs one host method by its dotted name.
    /// The result is the exported value and whether it was undefined.
    /// A method that panics (a part another group has not ported yet) fails
    /// the call with Go's recover text instead of the process.
    pub fn call_plugin_host_method(&self, method: &str, arguments: Vec<GoValue>) -> Result<(GoValue, bool)> {
        if !plugin_host_method_allowed(method) {
            return Err(anyhow!("plugin host method {} is not allowed", veer_gocompat::fmt::quote(method)));
        }
        match catch_unwind(AssertUnwindSafe(|| self.call_plugin_host_method_inner(method, arguments))) {
            Ok(result) => result,
            Err(payload) => Err(anyhow!("plugin host method {method} panicked: {}", panic_text(payload.as_ref()))),
        }
    }

    fn call_plugin_host_method_inner(&self, method: &str, arguments: Vec<GoValue>) -> Result<(GoValue, bool)> {
        let parts: Vec<&str> = method.split('.').collect();
        if parts.len() < 2 {
            return Err(anyhow!("invalid plugin host method {}", veer_gocompat::fmt::quote(method)));
        }
        let root = self.vm().get(parts[0]);
        let mut current = match root {
            Some(value) if !value.is_undefined() && !value.is_null() => value,
            _ => return Err(anyhow!("plugin host API {} is unavailable", parts[0])),
        };
        for part in &parts[1..parts.len() - 1] {
            let next = current.to_object().map_err(|err| anyhow!("{err}"))?.get(part);
            current = match next {
                Some(value) if !value.is_undefined() && !value.is_null() => value,
                _ => return Err(anyhow!("plugin host API {method} is unavailable")),
            };
        }
        let function_value = current.to_object().map_err(|err| anyhow!("{err}"))?.get(parts[parts.len() - 1]).unwrap_or_default();
        if function_value.as_function().is_none() {
            return Err(anyhow!("plugin host API {method} is not callable"));
        }
        let values: Vec<Value> = arguments.into_iter().map(hv::to_value).collect();
        let result = match function_value.call(None, values).expect("checked callable") {
            Ok(result) => result,
            Err(exception) => return Err(anyhow!("{}", exception.message())),
        };
        if result.is_undefined() {
            return Ok((GoValue::Nil, true));
        }
        let exported = result.export();
        validate_plugin_host_json_value(&exported, 0)?;
        Ok((exported, false))
    }

    /// Go `runRemoteEvent`: one handler invocation through `invoke` (a
    /// script engine or a native instance), with the event nesting rules,
    /// the phase of the event, the timer journal applied after the handler,
    /// and the captured result exported.
    pub fn run_remote_event(
        &self,
        event: PluginControlEvent,
        optional_handler: bool,
        invoke: &mut dyn FnMut(PluginHostEventRequest) -> (PluginHostEventResponse, Option<anyhow::Error>),
    ) -> PluginControlResult {
        let surface = || self.surface();
        let Some(rt) = self.runtime() else {
            return PluginControlResult::with_err(anyhow!("plugin runtime is unavailable"));
        };
        let event_key = plugin_control_event_key(&event);
        {
            let mut st = self.state.lock();
            if st.event_stack.len() >= PLUGIN_CONTROL_MAX_NESTED_EVENTS {
                drop(st);
                return PluginControlResult {
                    surface: surface(),
                    err: Some(anyhow!("plugin control nested event limit reached: {PLUGIN_CONTROL_MAX_NESTED_EVENTS}")),
                    ..Default::default()
                };
            }
            if st.event_stack.iter().any(|active| *active == event_key) {
                drop(st);
                return PluginControlResult {
                    surface: surface(),
                    err: Some(anyhow!("plugin control recursive event rejected: {event_key}")),
                    ..Default::default()
                };
            }
            st.event_stack.push(event_key);
        }

        /// Restores what Go's defers restored.
        struct Restore<'a> {
            host: &'a PluginControlHost,
            timer_event: Option<crate::plugin_control_runtime::PluginControlTimerSpec>,
            timer_ops: Vec<crate::plugin_control_runtime::PluginControlTimerOperation>,
            phases: Option<(bool, bool, bool, String)>,
        }
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                let mut st = self.host.state.lock();
                if let Some((upgrade, migration, ebpf, transaction)) = self.phases.take() {
                    st.upgrade_phase = upgrade;
                    st.migration_phase = migration;
                    st.ebpf_migration_phase = ebpf;
                    st.resource_mutation_transaction = transaction;
                }
                st.timer_event = self.timer_event.take();
                st.timer_ops = std::mem::take(&mut self.timer_ops);
                st.event_stack.pop();
            }
        }
        let mut restore = {
            let mut st = self.state.lock();
            let previous_event = std::mem::replace(&mut st.timer_event, event.timer.clone());
            let previous_ops = std::mem::take(&mut st.timer_ops);
            Restore { host: self, timer_event: previous_event, timer_ops: previous_ops, phases: None }
        };

        let handler_name = plugin_control_handler_name(&event);
        if handler_name.is_empty() {
            return PluginControlResult { surface: surface(), ..Default::default() };
        }
        {
            let mut st = self.state.lock();
            restore.phases = Some((st.upgrade_phase, st.migration_phase, st.ebpf_migration_phase, st.resource_mutation_transaction.clone()));
            st.upgrade_phase = event.kind == "upgrade_snapshot" || event.kind == "upgrade_restore";
            st.migration_phase = event.kind == "resource_migrate";
            st.ebpf_migration_phase = event.kind == "ebpf_state_migrate";
            st.resource_mutation_transaction = event.resource_mutation_transaction.clone();
        }
        if event.kind == "reconcile" && self.resource_mutation_transaction().is_empty() {
            let transaction = rt.current_plugin_resource_migration_transaction();
            self.state.lock().resource_mutation_transaction = transaction;
        }

        let plugin = self.plugin();
        let capture_result = plugin_host_event_needs_result(&event);
        let request = PluginHostEventRequest {
            handler: handler_name,
            optional: optional_handler,
            probe: event.kind == "upgrade_probe",
            capture_result,
            timeout_ms: PLUGIN_CONTROL_TIMEOUT.as_millis() as i64,
            context: plugin_control_raw_context(&plugin, &event).into(),
        };
        let (response, handler_err) = invoke(request);
        let timer_ops = self.state.lock().timer_ops.clone();
        if handler_err.as_ref().is_some_and(pending::plugin_host_fatal_error) {
            return PluginControlResult { surface: surface(), handled: response.handled, err: handler_err, ..Default::default() };
        }
        if let Err(timer_err) = rt.apply_timer_operations(&plugin, &timer_ops) {
            let err = match handler_err {
                Some(handler_err) => anyhow!("{handler_err:#}; apply timer operations: {timer_err:#}"),
                None => timer_err,
            };
            return PluginControlResult { surface: surface(), handled: response.handled, err: Some(err), ..Default::default() };
        }
        if let Some(err) = handler_err {
            return PluginControlResult { surface: surface(), handled: response.handled, err: Some(err), ..Default::default() };
        }
        if !response.handled {
            return PluginControlResult { surface: surface(), ..Default::default() };
        }
        if !capture_result {
            return PluginControlResult { surface: surface(), handled: true, ..Default::default() };
        }
        let mut value = Value::Undefined;
        if !response.undefined && !response.value.is_empty() {
            match decode_plugin_host_json_value(response.value.as_bytes()) {
                Ok(exported) => value = hv::to_value(exported),
                Err(err) => {
                    return PluginControlResult { surface: surface(), handled: true, err: Some(anyhow!("decode handler result: {err:#}")), ..Default::default() }
                }
            }
        }
        let exported = match event.kind.as_str() {
            "upgrade_snapshot" => self.export_upgrade_state(&value),
            "resource_migrate" => crate::plugin_resource_migration::export_resource_migration_result(&value, event.resource.as_ref())
                .map(|result| crate::plugin_resource_migration::plugin_resource_migration_result_value(&result)),
            "ebpf_state_migrate" => self.export_ebpf_state_migration_result(&value),
            "worker" => self.export_worker_result(&value),
            "action" if event.action.as_ref().is_some_and(|action| action.runtime_update == "runtime_query") => self.export_query_result(&value),
            _ => Ok(GoValue::Nil),
        };
        match exported {
            Ok(value) => PluginControlResult { surface: surface(), value, handled: true, err: None },
            Err(err) => PluginControlResult { surface: surface(), handled: true, err: Some(err), ..Default::default() },
        }
    }

    /// Go `exportUpgradeState`.
    pub fn export_upgrade_state(&self, value: &Value) -> Result<GoValue> {
        if value.is_undefined() {
            return Ok(GoValue::Nil);
        }
        let data = json::marshal(&value.export()).map_err(|err| anyhow!("upgrade snapshot is not JSON serializable: {err}"))?;
        if data.len() > PLUGIN_CONTROL_UPGRADE_MAX_STATE_BYTES {
            return Err(anyhow!("upgrade snapshot exceeds {PLUGIN_CONTROL_UPGRADE_MAX_STATE_BYTES} bytes"));
        }
        plugin_control_decode_upgrade_state(&data)
    }

    /// Go `exportEBPFStateMigrationResult`.
    pub fn export_ebpf_state_migration_result(&self, value: &Value) -> Result<GoValue> {
        if value.is_undefined() || value.is_null() {
            return Err(anyhow!("eBPF state migration handler must return progress"));
        }
        let data = json::marshal(&value.export()).map_err(|err| anyhow!("eBPF state migration result is not JSON serializable: {err}"))?;
        let result = crate::plugin_state_map_migration::decode_plugin_ebpf_state_migration_result(&data)?;
        Ok(GoValue::dynamic(result))
    }

    /// Go `exportWorkerResult`.
    pub fn export_worker_result(&self, value: &Value) -> Result<GoValue> {
        export_plugin_handler_result(value, "worker result", PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES)
    }

    /// Go `exportQueryResult`.
    pub fn export_query_result(&self, value: &Value) -> Result<GoValue> {
        export_plugin_handler_result(value, "runtime query result", PLUGIN_CONTROL_QUERY_MAX_RESULT_BYTES)
    }
}

/// Go `pluginHostEventNeedsResult`.
pub fn plugin_host_event_needs_result(event: &PluginControlEvent) -> bool {
    if matches!(event.kind.as_str(), "upgrade_snapshot" | "resource_migrate" | "ebpf_state_migrate" | "worker") {
        return true;
    }
    event.kind == "action" && event.action.as_ref().is_some_and(|action| action.runtime_update == "runtime_query")
}

/// Go `exportPluginHandlerResult`. A result the host cannot take (too large,
/// not JSON) is the handler's own failure: the runtime ran it, so it does
/// not count toward the handler's circuit (plugin_control_health.rs).
pub fn export_plugin_handler_result(value: &Value, label: &str, limit: usize) -> Result<GoValue> {
    use crate::plugin_control_health::PluginControlHandlerError;
    if value.is_undefined() {
        return Ok(GoValue::Nil);
    }
    let data = json::marshal(&value.export()).map_err(|err| anyhow::Error::new(PluginControlHandlerError(format!("{label} is not JSON serializable: {err}"))))?;
    if data.len() > limit {
        return Err(anyhow::Error::new(PluginControlHandlerError(format!("{label} exceeds {limit} bytes"))));
    }
    Ok(plugin_control_decode_json(&data))
}
