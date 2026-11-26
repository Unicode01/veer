//! Port of internal/app/plugin_control_script.go: the control-script seam.
//!
//! Plugins are native: their control code is a library run by a plugin
//! worker. The host's own tests also use small JavaScript plugins to drive
//! the host API; they register an engine for those here (the test engine,
//! `test_engine`, is compiled into the crate's tests only). Such a script
//! calls the host through `call_plugin_host_method`, the dispatch native
//! plugins use. Production builds have no engine, so a control script is
//! refused.

use std::sync::{Arc, Weak};
use std::time::Instant;

use anyhow::{anyhow, Result};

use crate::model::LoadedPlugin;
use crate::plugin_control_runtime::{
    err_plugin_runtime_target_not_loaded, read_plugin_control_script, PluginControlEvent, PluginControlHost, PluginControlManager, PluginControlRequest,
    PluginControlResult, PluginControlVM, PLUGIN_CONTROL_TIMEOUT,
};
use crate::plugin_host_protocol::{PluginHostEventRequest, PluginHostEventResponse};

#[cfg(test)]
pub(crate) mod test_engine;
#[cfg(test)]
pub(crate) mod test_modules;
#[cfg(test)]
mod tests;

/// Go `pluginControlScript`: one loaded control script.
pub trait PluginControlScript: Send + Sync {
    /// Calls the handler a request names; a handler may call the host,
    /// which may run a nested handler of the same script.
    /// Go returns the response and the error together (a failed handler
    /// still reports whether it was handled).
    fn run(&self, request: PluginHostEventRequest, deadline: Instant) -> (PluginHostEventResponse, Option<anyhow::Error>);
    /// Stops the running handler.
    fn interrupt(&self, reason: &str);
    fn close(&self);
}

/// Go `pluginControlScriptEngine`'s type: loads a script for a host and runs
/// its top level (the registration calls) before `deadline`.
pub type PluginControlScriptEngine = fn(host: &Arc<PluginControlHost>, plugin: &LoadedPlugin, source: &str, deadline: Instant) -> Result<Arc<dyn PluginControlScript>>;

/// Go `pluginControlScriptEngine`: the test engine in the crate's tests,
/// none in production builds.
pub fn plugin_control_script_engine() -> Option<PluginControlScriptEngine> {
    #[cfg(test)]
    {
        Some(test_engine::new_test_control_script)
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// Go `errPluginControlScriptUnsupported`.
pub const ERR_PLUGIN_CONTROL_SCRIPT_UNSUPPORTED: &str = "control scripts are not supported: control must name a native library";

impl PluginControlVM {
    /// Go `initScript`: a host in the registration phase, the script loaded
    /// with it, then the runtime phase and the remote event invoker that
    /// runs nested handlers on this script.
    pub fn init_script(self: &Arc<Self>, rt: &PluginControlManager, plugin: &LoadedPlugin) -> Result<Arc<PluginControlHost>> {
        let Some(engine) = plugin_control_script_engine() else {
            return Err(anyhow!("plugin {}: {}", plugin.id(), ERR_PLUGIN_CONTROL_SCRIPT_UNSUPPORTED));
        };
        let source = read_plugin_control_script(plugin)?;
        let host = PluginControlHost::new_for_vm(self, rt, plugin)?;
        let script = engine(&host, plugin, &source, Instant::now() + PLUGIN_CONTROL_TIMEOUT);
        host.set_registration_phase(false);
        let script = script.map_err(|err| anyhow!("run control script {}: {err:#}", plugin.control().map(|c| c.main.as_str()).unwrap_or("")))?;
        self.set_script(Some(script));
        let vm: Weak<PluginControlVM> = Arc::downgrade(self);
        let weak_host: Weak<PluginControlHost> = Arc::downgrade(&host);
        host.set_remote_event_invoker(Some(Arc::new(move |event: PluginControlEvent, optional: bool| {
            let (Some(vm), Some(host)) = (vm.upgrade(), weak_host.upgrade()) else {
                return Err(err_plugin_runtime_target_not_loaded());
            };
            let result = vm.run_script_event(&host, event, optional);
            match result.err {
                Some(err) => Err(err),
                None => Ok((result.surface, result.value, result.handled)),
            }
        })));
        Ok(host)
    }

    /// Go `setScript`: the previous script is closed.
    pub fn set_script(&self, script: Option<Arc<dyn PluginControlScript>>) {
        let previous = {
            let mut current = self.current.lock();
            std::mem::replace(&mut current.script, script.clone())
        };
        if let Some(previous) = previous {
            if !script.as_ref().is_some_and(|script| Arc::ptr_eq(script, &previous)) {
                previous.close();
            }
        }
    }

    /// Go `currentScript`.
    pub fn current_script(&self) -> Option<Arc<dyn PluginControlScript>> {
        self.current.lock().script.clone()
    }

    /// Go `runScriptWithTimeout`.
    pub fn run_script_with_timeout(&self, rt: &PluginControlManager, host: &Arc<PluginControlHost>, req: &PluginControlRequest) -> PluginControlResult {
        let mut deadline = Instant::now() + rt.handler_timeout();
        if let Some(state) = &req.state {
            if state.deadline < deadline {
                deadline = state.deadline;
            }
        }
        host.set_execution_deadline(Some(deadline));
        self.set_executing(true);
        let result = self.run_script_event(host, req.event.clone(), req.optional_handler);
        host.set_execution_deadline(None);
        self.set_executing(false);
        result
    }

    /// Go `runScriptEvent`.
    pub fn run_script_event(&self, host: &PluginControlHost, event: PluginControlEvent, optional_handler: bool) -> PluginControlResult {
        let Some(script) = self.current_script() else {
            return PluginControlResult { surface: host.surface(), err: Some(err_plugin_runtime_target_not_loaded()), ..Default::default() };
        };
        let deadline = match host.execution_deadline() {
            Some(deadline) => deadline,
            None => Instant::now() + self.rt.upgrade().map(|rt| rt.handler_timeout()).unwrap_or(PLUGIN_CONTROL_TIMEOUT),
        };
        host.run_remote_event(event, optional_handler, &mut |request| {
            if Instant::now() >= deadline {
                return (PluginHostEventResponse::default(), Some(anyhow!("plugin handler deadline exceeded")));
            }
            script.run(request, deadline)
        })
    }
}
