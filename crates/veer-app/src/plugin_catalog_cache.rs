//! Port of internal/app/plugin_catalog_cache.go: the catalog read from the
//! applied plugin snapshot, kept so plugin API requests, dataplane
//! reconciles and netlink recovery do not walk and hash every plugin file
//! again (native libraries are megabytes each).
//!
//! Two layers, as in Go: the directory scan, which changes only when the
//! snapshot or the plugin settings do (key: directory, external plugins
//! enabled, resource limits), and the scan with the stored enabled states
//! applied, read again when `store.PluginStateGeneration` changes or after
//! [`PLUGIN_CATALOG_STATE_TTL`]. Applying a new snapshot invalidates both.
//! Callers get copies; Go's reflective deep copy (`clonePluginCatalog`) is
//! Rust's `Clone`, which shares nothing.

use std::time::{Duration, Instant};

use veer_gocompat::json;
use veer_store::RuleStore;

use crate::config::normalize_plugins_dir;
use crate::gosync::Mutex;
use crate::model::{Config, PluginCatalog, PluginRuntimeCapabilities};
use crate::plugin_resource_limits::plugin_resource_limits_from_config;
use crate::procmgr::ProcessManager;

pub use pending::{applied_plugin_catalog_source, PluginCatalogSource};

/// How long cached enabled states are trusted without a write through the
/// store.
pub const PLUGIN_CATALOG_STATE_TTL: Duration = Duration::from_secs(60);

/// Go `pluginCatalogScanKey`: everything loadPluginCatalog reads besides
/// the directory contents. The limits are compared by their JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginCatalogScanKey {
    pub dir: String,
    pub external_enabled: bool,
    pub limits: String,
}

/// Go `newPluginCatalogScanKey`.
pub fn new_plugin_catalog_scan_key(source: &PluginCatalogSource) -> PluginCatalogScanKey {
    PluginCatalogScanKey {
        dir: normalize_plugins_dir(&source.cfg.plugins_dir),
        external_enabled: source.cfg.plugins_enabled(),
        limits: json::marshal_string(&plugin_resource_limits_from_config(Some(&source.cfg))).unwrap_or_default(),
    }
}

#[derive(Default)]
struct CacheState {
    scan_key: PluginCatalogScanKey,
    scanned: Option<PluginCatalog>,
    state_generation: u64,
    state_read_at: Option<Instant>,
    stated: Option<PluginCatalog>,
}

/// Go `pluginCatalogCache` (locks itself).
#[derive(Default)]
pub struct PluginCatalogCache {
    state: Mutex<CacheState>,
}

impl std::fmt::Debug for PluginCatalogCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginCatalogCache").finish_non_exhaustive()
    }
}

/// What the cache reads through (Go calls these functions directly; tests
/// count the calls).
pub trait PluginCatalogLoader {
    /// Go `loadPluginCatalog`.
    fn load(&self, cfg: &Config) -> PluginCatalog;
    /// Go `applyPluginEnabledStatesFromDB`.
    fn apply_enabled_states(&self, catalog: PluginCatalog, db: Option<&dyn RuleStore>) -> PluginCatalog;
    /// Go `pluginRuntimeCapabilities`.
    fn runtime_capabilities(&self, cfg: &Config) -> PluginRuntimeCapabilities;
    /// Go `store.PluginStateGeneration`.
    fn state_generation(&self) -> u64;
}

/// The loader the daemon uses.
pub struct DefaultPluginCatalogLoader;

impl PluginCatalogLoader for DefaultPluginCatalogLoader {
    fn load(&self, cfg: &Config) -> PluginCatalog {
        pending::load_plugin_catalog(Some(cfg))
    }

    fn apply_enabled_states(&self, catalog: PluginCatalog, db: Option<&dyn RuleStore>) -> PluginCatalog {
        pending::apply_plugin_enabled_states_from_db(catalog, db)
    }

    fn runtime_capabilities(&self, cfg: &Config) -> PluginRuntimeCapabilities {
        pending::plugin_runtime_capabilities(Some(cfg))
    }

    fn state_generation(&self) -> u64 {
        veer_store::plugin_state_generation()
    }
}

impl PluginCatalogCache {
    /// Go `invalidate`: the next read scans again.
    pub fn invalidate(&self) {
        let mut state = self.state.lock();
        state.scanned = None;
        state.stated = None;
    }

    /// Go `catalog`: the catalog for `source` with the enabled states in
    /// `db` applied, without database usage.
    pub fn catalog(&self, source: &PluginCatalogSource, db: Option<&dyn RuleStore>) -> PluginCatalog {
        self.catalog_with(source, db, &DefaultPluginCatalogLoader, Instant::now())
    }

    /// [`Self::catalog`] through `loader` at time `now`.
    pub fn catalog_with(&self, source: &PluginCatalogSource, db: Option<&dyn RuleStore>, loader: &dyn PluginCatalogLoader, now: Instant) -> PluginCatalog {
        if !source.fixed {
            return loader.apply_enabled_states(loader.load(&source.cfg), db);
        }
        let key = new_plugin_catalog_scan_key(source);
        // Read before the states it guards: a write after this read makes
        // the states read below stale, and the next call reads them again.
        let generation = loader.state_generation();
        let mut state = self.state.lock();
        if state.scanned.is_none() || state.scan_key != key {
            state.scanned = Some(loader.load(&source.cfg));
            state.scan_key = key;
            state.stated = None;
        }
        let stale = match (&state.stated, state.state_read_at) {
            (Some(_), Some(read_at)) => state.state_generation != generation || now.saturating_duration_since(read_at) >= PLUGIN_CATALOG_STATE_TTL,
            _ => true,
        };
        if stale {
            let scanned = state.scanned.clone().unwrap_or_default();
            state.stated = Some(loader.apply_enabled_states(scanned, db));
            state.state_generation = generation;
            state.state_read_at = Some(now);
        }
        let mut out = state.stated.clone().unwrap_or_default();
        drop(state);
        // Feature availability follows the host (an optional kernel module
        // can be loaded later); nothing in the scan reads it.
        out.runtime = loader.runtime_capabilities(&source.cfg);
        out
    }
}

impl ProcessManager {
    /// Go `pluginCatalogWithState`: loadPluginCatalogWithState for the
    /// running process: the applied snapshot's catalog with the stored
    /// enabled states, from the cache, without database usage. Returns the
    /// catalog, the config it was read with and the configured directory.
    pub fn plugin_catalog_with_state(&self, fallback: Option<&Config>) -> (PluginCatalog, Config, String) {
        let source = applied_plugin_catalog_source(Some(self), fallback);
        let db = self.db.as_ref().map(|db| db as &dyn RuleStore);
        let catalog = self.plugin_catalog_cache.catalog(&source, db);
        (catalog, source.cfg, source.source_dir)
    }

    /// Go `invalidatePluginCatalogCache`: the next catalog read scans the
    /// applied snapshot again.
    pub fn invalidate_plugin_catalog_cache(&self) {
        self.plugin_catalog_cache.invalidate();
    }
}

/// Go `clonePluginCatalog` (a deep copy).
pub fn clone_plugin_catalog(catalog: &PluginCatalog) -> PluginCatalog {
    catalog.clone()
}

/// Items of plugin_runtime.go and plugin_hot_reload.go (group 3c-3) the
/// catalog modules use.
pub mod pending {
    use super::*;
    use crate::plugin_manifest::pending::DEFAULT_PLUGINS_DIR;

    /// Go `pluginCatalogHotReloadResultError`.
    pub const PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR: &str = "error";

    /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `pluginCatalogSource`
    /// (faithful): where the running catalog is read from.
    #[derive(Debug, Clone, Default)]
    pub struct PluginCatalogSource {
        /// The configuration with plugins_dir pointing at the applied
        /// snapshot, when there is one.
        pub cfg: Config,
        /// The configured plugins directory the catalog reports.
        pub source_dir: String,
        /// Nothing changes cfg's plugin directory under the process: it is
        /// the applied snapshot, or external plugins are off.
        pub fixed: bool,
    }

    /// RIIR-NEEDS(3c-3): plugin_hot_reload.go `appliedPluginCatalogSource`
    /// (faithful; `pm` is Go's possibly nil receiver).
    pub fn applied_plugin_catalog_source(pm: Option<&ProcessManager>, fallback: Option<&Config>) -> PluginCatalogSource {
        let base = pm.and_then(|pm| pm.cfg.as_deref()).or(fallback);
        let mut out = base.cloned().unwrap_or_default();
        let mut source = PluginCatalogSource { source_dir: normalize_plugins_dir(&out.plugins_dir), ..Default::default() };
        let mut disable_external_plugins = false;
        if let Some(pm) = pm {
            let guard = pm.state.lock();
            let state = &guard.plugin_catalog;
            if !state.plugin_catalog_source_dir.is_empty() {
                source.source_dir = state.plugin_catalog_source_dir.clone();
            }
            if !state.plugin_catalog_applied_dir.is_empty() {
                out.plugins_dir = state.plugin_catalog_applied_dir.clone();
                source.fixed = true;
            } else if out.plugins_enabled()
                && state.plugin_catalog_last_check_result == PLUGIN_CATALOG_HOT_RELOAD_RESULT_ERROR
                && !state.plugin_catalog_last_check_error.is_empty()
            {
                disable_external_plugins = true;
            }
        }
        if disable_external_plugins {
            out.plugins_enabled_setting = Some(Box::new(false));
            out.plugins_dataplane_setting = Some(Box::new(false));
        }
        if !out.plugins_enabled() {
            source.fixed = true;
        }
        source.cfg = out;
        source
    }

    /// RIIR-NEEDS(3c-3): plugin_runtime.go `loadPluginCatalog`.
    pub fn load_plugin_catalog(cfg: Option<&Config>) -> PluginCatalog {
        let _ = DEFAULT_PLUGINS_DIR;
        let _ = cfg;
        todo!("RIIR-NEEDS(3c-3): load_plugin_catalog")
    }

    /// RIIR-NEEDS(3c-3): plugin_runtime.go `applyPluginEnabledStatesFromDB`.
    pub fn apply_plugin_enabled_states_from_db(_catalog: PluginCatalog, _db: Option<&dyn RuleStore>) -> PluginCatalog {
        todo!("RIIR-NEEDS(3c-3): apply_plugin_enabled_states_from_db")
    }

    /// RIIR-NEEDS(3c-3): plugin_runtime.go `pluginRuntimeCapabilities`.
    pub fn plugin_runtime_capabilities(_cfg: Option<&Config>) -> PluginRuntimeCapabilities {
        todo!("RIIR-NEEDS(3c-3): plugin_runtime_capabilities")
    }
}

#[cfg(test)]
mod tests;
