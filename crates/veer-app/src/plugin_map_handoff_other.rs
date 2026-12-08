//! Port of internal/app/plugin_map_handoff_other.go: off Linux there are no
//! plugin state maps to hand over.

/// Go `handOffPluginStateMapsForHotRestart`.
pub fn hand_off_plugin_state_maps_for_hot_restart(
    _kernel: Option<&dyn crate::kernel_runtime::KernelRuleRuntime>,
    _plugin: Option<&dyn crate::plugin_dataplane::PluginDataplaneRuntime>,
) -> anyhow::Result<()> {
    Ok(())
}

/// Go `releasePluginMapHandoff`.
pub fn release_plugin_map_handoff() {}
