//! Port of internal/app/plugin_dataplane_other.go: off Linux the external
//! dataplane plugins are reported, not attached.

use std::sync::Arc;

use anyhow::Result;

use crate::model::{Config, PluginCatalog};
use crate::plugin_dataplane::{DisabledPluginDataplaneRuntime, PluginDataplaneRuntime, PluginRuntimeSnapshot};
use crate::plugin_runtime::PLUGIN_STATUS_ACTIVE;

/// Go `newPluginDataplaneRuntime`.
pub fn new_plugin_dataplane_runtime(cfg: Option<Arc<Config>>) -> Arc<dyn PluginDataplaneRuntime> {
    match cfg {
        Some(cfg) if cfg.plugins_enabled() => Arc::new(UnsupportedPluginDataplaneRuntime { cfg }),
        _ => Arc::new(DisabledPluginDataplaneRuntime),
    }
}

/// Go `unsupportedPluginDataplaneRuntime`.
#[derive(Debug)]
pub struct UnsupportedPluginDataplaneRuntime {
    cfg: Arc<Config>,
}

impl PluginDataplaneRuntime for UnsupportedPluginDataplaneRuntime {
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let mut states = std::collections::BTreeMap::new();
        for plugin in catalog.plugins.iter().filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE) {
            let mut state = crate::plugin_runtime::external_plugin_runtime_state();
            if self.cfg.plugins_dataplane_enabled() {
                state.reason = "external dataplane plugins are not supported on this platform".to_string();
            }
            states.insert(plugin.id().to_string(), state);
        }
        PluginRuntimeSnapshot { plugins: Some(states), surfaces: None }
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}
