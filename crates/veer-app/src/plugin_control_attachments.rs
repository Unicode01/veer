//! Port of internal/app/plugin_control_attachments.go: `plugin.attachments()`
//! (the calling plugin's own dataplane attachment state, never another
//! plugin's) and the attachment status the process manager offers the
//! host (the combined TC/XDP/Netfilter state of one plugin, whether plugin
//! hooks pin the core to TC).

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use veer_gocompat::hostvalue::{self as hv, FunctionCall, Value};
use veer_gocompat::json::GoValue;

use crate::model::{Config, PluginRuntimeState};
use crate::plugin_control_runtime::{HostResult, PluginControlHost};
use crate::plugin_runtime::{PLUGIN_ENGINE_NETFILTER, PLUGIN_RUNTIME_MODE_REGISTERED};
use crate::procmgr::ProcessManager;

#[cfg(test)]
mod tests;

/// Go `pluginAttachmentStatusProvider`: the dataplane state the host keeps
/// for plugins. The process manager implements it; the plugin control host
/// reaches it through its controllers, so validation runtimes without a
/// dataplane report nothing attached.
pub trait PluginAttachmentStatusProvider: Send + Sync {
    /// Go `PluginAttachmentRuntimeState`: the combined TC/XDP/Netfilter
    /// dataplane state of one plugin. It never reconciles.
    fn plugin_attachment_runtime_state(&self, plugin_id: &str) -> PluginRuntimeState;
    /// Go `PluginCoreEnginePinnedToTC`: whether active plugin hooks
    /// currently restrict the core forwarding rules to the TC engine. It
    /// must not block on dataplane locks.
    fn plugin_core_engine_pinned_to_tc(&self) -> bool;
}

impl ProcessManager {
    /// Go `PluginAttachmentRuntimeState`.
    pub fn plugin_attachment_runtime_state(&self, plugin_id: &str) -> PluginRuntimeState {
        if plugin_id.is_empty() {
            return PluginRuntimeState::default();
        }
        let mut state = PluginRuntimeState::default();
        for snapshot in pending::process_manager_plugin_snapshots(self) {
            if let Some(next) = snapshot.state_for(plugin_id) {
                state = pending::combine_plugin_runtime_states(state, next);
            }
        }
        state
    }

    /// Go `PluginCoreEnginePinnedToTC`.
    pub fn plugin_core_engine_pinned_to_tc(&self) -> bool {
        pending::kernel_core_engine_pinned_to_tc(self)
    }
}

/// The process manager as the host's attachment status provider (held
/// weakly: the manager owns the control runtime).
pub struct ProcessManagerAttachmentStatus(pub Weak<ProcessManager>);

impl PluginAttachmentStatusProvider for ProcessManagerAttachmentStatus {
    fn plugin_attachment_runtime_state(&self, plugin_id: &str) -> PluginRuntimeState {
        self.0.upgrade().map(|pm| pm.plugin_attachment_runtime_state(plugin_id)).unwrap_or_default()
    }

    fn plugin_core_engine_pinned_to_tc(&self) -> bool {
        self.0.upgrade().is_some_and(|pm| pm.plugin_core_engine_pinned_to_tc())
    }
}

impl PluginControlHost {
    /// Go `attachmentStatusProvider`.
    pub fn attachment_status_provider(&self) -> Option<Arc<dyn PluginAttachmentStatusProvider>> {
        self.state.lock().controllers.attachment_status.clone()
    }

    /// Go `coreEnginePinnedToTC`.
    pub fn core_engine_pinned_to_tc(&self) -> bool {
        self.attachment_status_provider().is_some_and(|provider| provider.plugin_core_engine_pinned_to_tc())
    }

    /// Go `kernelEngineOrder`.
    pub fn kernel_engine_order(&self) -> Vec<String> {
        host_kernel_engine_order(self.cfg().as_deref())
    }

    /// Go `pluginAttachments`: `plugin.attachments()`.
    pub fn plugin_attachments(&self, _call: &FunctionCall) -> HostResult<Value> {
        self.require_runtime_handler_phase("plugin.attachments")?;
        let state = match self.attachment_status_provider() {
            Some(provider) => provider.plugin_attachment_runtime_state(self.plugin().id()),
            None => PluginRuntimeState::default(),
        };
        Ok(hv::to_value(plugin_attachment_status_map(&state)))
    }

    /// Go `requireRuntimeHandlerPhase`.
    pub fn require_runtime_handler_phase(&self, api: &str) -> HostResult<()> {
        let st = self.state.lock();
        if st.registration_phase {
            crate::plugin_control_runtime::throwf!("{api} is unavailable during plugin registration");
        }
        if st.migration_phase {
            crate::plugin_control_runtime::throwf!("{api} is unavailable during plugin resource migration");
        }
        if st.upgrade_phase {
            crate::plugin_control_runtime::throwf!("{api} is unavailable during plugin upgrade snapshot/restore");
        }
        if st.ebpf_migration_phase {
            crate::plugin_control_runtime::throwf!("{api} is unavailable during eBPF state migration");
        }
        Ok(())
    }
}

/// Go `kernelEngineOrder` of the host for a config (Go's nil host config is
/// the default order).
pub fn host_kernel_engine_order(cfg: Option<&Config>) -> Vec<String> {
    match cfg {
        None => crate::kernel_runtime::default_kernel_engine_order().to_vec(),
        Some(cfg) => crate::kernel_runtime::normalize_kernel_engine_order(&cfg.kernel_engine_order).to_vec(),
    }
}

/// Go `coreEnginePinnedToTC` of a host.
pub fn host_core_engine_pinned_to_tc(host: &PluginControlHost) -> bool {
    host.core_engine_pinned_to_tc()
}

/// Go `pluginAttachmentStatusMap`: what `plugin.attachments()` returns.
pub fn plugin_attachment_status_map(state: &PluginRuntimeState) -> GoValue {
    let s = |value: &str| GoValue::String(value.to_string());
    let attachments: Vec<GoValue> = state
        .attachments
        .iter()
        .map(|attachment| {
            let mut item: BTreeMap<String, GoValue> = BTreeMap::new();
            item.insert("hook_id".into(), s(&attachment.hook_id));
            item.insert("engine".into(), s(&attachment.engine));
            item.insert("attach".into(), s(&attachment.attach));
            item.insert("stage".into(), s(&attachment.stage));
            item.insert("interface".into(), s(&attachment.interface));
            item.insert("program".into(), s(&attachment.program));
            item.insert("status".into(), s(&attachment.status));
            item.insert("error".into(), s(&attachment.error));
            item.insert("xdp_mode".into(), s(&attachment.xdp_mode));
            if attachment.engine == PLUGIN_ENGINE_NETFILTER {
                item.insert("namespace".into(), s(&attachment.namespace));
                item.insert("family".into(), s(&attachment.family));
                item.insert("netfilter_hook".into(), s(&attachment.netfilter_hook));
                item.insert("phase".into(), s(&attachment.phase));
            }
            GoValue::Object(item)
        })
        .collect();
    let mode = if state.mode.is_empty() { PLUGIN_RUNTIME_MODE_REGISTERED } else { state.mode.as_str() };
    let mut out: BTreeMap<String, GoValue> = BTreeMap::new();
    out.insert("mode".into(), s(mode));
    out.insert("attached".into(), GoValue::Bool(state.attached || !state.attachments.is_empty()));
    out.insert("reason".into(), s(&state.reason));
    out.insert("error".into(), s(&state.error));
    out.insert("attachments".into(), GoValue::Array(attachments));
    GoValue::Object(out)
}

/// Items of other groups' Go files the attachment status needs.
pub mod pending {
    use super::*;
    use crate::plugin_control_runtime::PluginRuntimeSnapshot;

    /// Go's `pm.kernelRuntime.(pluginPipelineRuntime).PluginSnapshot()` and
    /// `pm.pluginRuntime.Snapshot()`. The kernel side is the TC plugin
    /// pipeline (3c-9); the plugin dataplane runtime's snapshot is
    /// RIIR-NEEDS(3c-10) (faithful without one).
    pub fn process_manager_plugin_snapshots(pm: &ProcessManager) -> Vec<PluginRuntimeSnapshot> {
        let mut snapshots = Vec::with_capacity(2);
        #[cfg(target_os = "linux")]
        if let Some(runtime) = pm.kernel_runtime.as_ref().and_then(|rt| rt.as_plugin_pipeline()) {
            snapshots.push(runtime.plugin_snapshot());
        }
        if pm.plugin_runtime().is_some() {
            todo!("RIIR-NEEDS(3c-10): the plugin dataplane runtime's plugin snapshot")
        }
        snapshots
    }

    /// Go `combinePluginRuntimeStates` (plugin_dataplane.go, RIIR-NEEDS(3c-10)).
    pub fn combine_plugin_runtime_states(_current: PluginRuntimeState, _next: PluginRuntimeState) -> PluginRuntimeState {
        todo!("RIIR-NEEDS(3c-10): combine_plugin_runtime_states")
    }

    /// Go `pm.kernelRuntime.(kernelCoreEnginePinReporter)` (the ordered
    /// kernel runtime, kernel_runtime_chain_linux.go).
    pub fn kernel_core_engine_pinned_to_tc(pm: &ProcessManager) -> bool {
        pm.kernel_runtime.as_ref().and_then(|rt| rt.as_core_engine_pin_reporter()).is_some_and(|reporter| reporter.core_engine_pinned_to_tc())
    }
}
