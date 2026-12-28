//! The invalidation rules of plugin_catalog_cache_test.go, through a
//! counting loader (the Go tests read real plugin directories through
//! loadPluginCatalog and the applied snapshot, which are 3c-3's; those
//! cases wait for it). TestClonePluginCatalogSharesNothing and
//! TestPluginCatalogTypesCloneDeeply hold by construction: `Clone` of the
//! generated types copies everything.

use std::cell::Cell;

use super::*;
use crate::model::{LoadedPlugin, PluginManifest};

struct CountingLoader {
    loads: Cell<usize>,
    applies: Cell<usize>,
    generation: Cell<u64>,
    version: std::cell::RefCell<String>,
    enabled: Cell<bool>,
    unreadable: Cell<bool>,
}

impl CountingLoader {
    fn new() -> CountingLoader {
        CountingLoader {
            loads: Cell::new(0),
            applies: Cell::new(0),
            generation: Cell::new(1),
            version: "1.0.0".to_string().into(),
            enabled: Cell::new(true),
            unreadable: Cell::new(false),
        }
    }
}

impl PluginCatalogLoader for CountingLoader {
    fn load(&self, cfg: &Config) -> PluginCatalog {
        self.loads.set(self.loads.get() + 1);
        let plugin = LoadedPlugin::from_manifest(PluginManifest {
            id: "cached_plugin".into(),
            name: "Cached Plugin".into(),
            version: self.version.borrow().clone(),
            ..Default::default()
        });
        PluginCatalog { directory: cfg.plugins_dir.clone(), plugins: vec![plugin].into(), ..Default::default() }
    }

    fn enabled_states(&self, _db: Option<&dyn RuleStore>) -> Result<Vec<PluginState>> {
        self.applies.set(self.applies.get() + 1);
        if self.unreadable.get() {
            return Err(anyhow::anyhow!("states unreadable"));
        }
        Ok(vec![PluginState { plugin_id: "cached_plugin".into(), enabled: self.enabled.get(), ..Default::default() }])
    }

    fn runtime_capabilities(&self, _cfg: &Config) -> PluginRuntimeCapabilities {
        PluginRuntimeCapabilities { runtime_version: "live".into(), ..Default::default() }
    }

    fn state_generation(&self) -> u64 {
        self.generation.get()
    }
}

fn fixed_source(dir: &str) -> PluginCatalogSource {
    let cfg = Config { plugins_dir: dir.into(), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() };
    PluginCatalogSource { cfg, source_dir: dir.into(), fixed: true }
}

#[test]
fn cache_reads_a_fixed_source_once_until_invalidated() {
    let cache = PluginCatalogCache::default();
    let loader = CountingLoader::new();
    let now = Instant::now();
    let source = fixed_source("/applied/a");
    let first = cache.catalog_with(&source, None, &loader, now);
    assert_eq!(first.plugins[0].plugin_manifest__version, "1.0.0");
    assert_eq!(first.runtime.runtime_version, "live");
    *loader.version.borrow_mut() = "9.9.9".into();
    let second = cache.catalog_with(&source, None, &loader, now + Duration::from_secs(1));
    assert_eq!(second.plugins[0].plugin_manifest__version, "1.0.0", "a cached read went back to disk");
    assert_eq!((loader.loads.get(), loader.applies.get()), (1, 1));
    cache.invalidate();
    assert_eq!(cache.catalog_with(&source, None, &loader, now).plugins[0].plugin_manifest__version, "9.9.9");
    assert_eq!(loader.loads.get(), 2);
    // A new snapshot directory (or settings) is a new key.
    cache.catalog_with(&fixed_source("/applied/b"), None, &loader, now);
    assert_eq!(loader.loads.get(), 3);
}

#[test]
fn cache_follows_enabled_state_generation_and_ttl() {
    let cache = PluginCatalogCache::default();
    let loader = CountingLoader::new();
    let now = Instant::now();
    let source = fixed_source("/applied");
    assert!(cache.catalog_with(&source, None, &loader, now).plugins[0].enabled);
    loader.enabled.set(false);
    assert!(cache.catalog_with(&source, None, &loader, now).plugins[0].enabled, "states read again without a write");
    loader.generation.set(2);
    assert!(!cache.catalog_with(&source, None, &loader, now).plugins[0].enabled, "a state write was not seen");
    loader.enabled.set(true);
    assert!(!cache.catalog_with(&source, None, &loader, now + PLUGIN_CATALOG_STATE_TTL - Duration::from_millis(1)).plugins[0].enabled);
    assert!(cache.catalog_with(&source, None, &loader, now + PLUGIN_CATALOG_STATE_TTL).plugins[0].enabled, "states outlived the TTL");
    assert_eq!(loader.loads.get(), 1, "only the states were read again");
}

/// States that could not be read count as enabled for the one who asked, and
/// are read again for the next.
#[test]
fn cache_does_not_keep_a_failed_read_of_the_states() {
    let cache = PluginCatalogCache::default();
    let loader = CountingLoader::new();
    let now = Instant::now();
    let source = fixed_source("/applied");
    loader.enabled.set(false);
    loader.unreadable.set(true);
    assert!(cache.catalog_with(&source, None, &loader, now).plugins[0].enabled);
    loader.unreadable.set(false);
    assert!(!cache.catalog_with(&source, None, &loader, now).plugins[0].enabled, "the failed read was kept");
    cache.catalog_with(&source, None, &loader, now);
    assert_eq!((loader.loads.get(), loader.applies.get()), (1, 2), "a read that worked was not kept");
}

#[test]
fn cache_copies_are_independent_and_unfixed_sources_are_read_each_time() {
    let cache = PluginCatalogCache::default();
    let loader = CountingLoader::new();
    let now = Instant::now();
    let source = fixed_source("/applied");
    let mut catalog = cache.catalog_with(&source, None, &loader, now);
    catalog.plugins[0].plugin_manifest__name = "changed".into();
    catalog.plugins.truncate(0);
    assert_eq!(cache.catalog_with(&source, None, &loader, now).plugins[0].plugin_manifest__name, "Cached Plugin");

    let mut live = fixed_source("/configured");
    live.fixed = false;
    cache.catalog_with(&live, None, &loader, now);
    cache.catalog_with(&live, None, &loader, now);
    assert_eq!(loader.loads.get(), 3);
}

#[test]
fn applied_source_points_at_the_snapshot() {
    let cfg = Config { plugins_dir: "/etc/veer/plugins".into(), plugins_enabled_setting: Some(Box::new(true)), ..Default::default() };
    let pm = ProcessManager { cfg: Some(std::sync::Arc::new(cfg.clone())), ..ProcessManager::bare() };
    let source = applied_plugin_catalog_source(Some(&pm), None);
    assert!(!source.fixed && source.cfg.plugins_dir == "/etc/veer/plugins");
    pm.state.lock().plugin_catalog.plugin_catalog_applied_dir = "/tmp/veer-plugin-catalog-1".into();
    pm.state.lock().plugin_catalog.plugin_catalog_source_dir = "/etc/veer/plugins".into();
    let source = applied_plugin_catalog_source(Some(&pm), None);
    assert!(source.fixed && source.cfg.plugins_dir == "/tmp/veer-plugin-catalog-1" && source.source_dir == "/etc/veer/plugins");

    let failed = ProcessManager { cfg: Some(std::sync::Arc::new(cfg)), ..ProcessManager::bare() };
    {
        let mut state = failed.state.lock();
        state.plugin_catalog.plugin_catalog_last_check_result = "error".into();
        state.plugin_catalog.plugin_catalog_last_check_error = "snapshot failed".into();
    }
    let source = applied_plugin_catalog_source(Some(&failed), None);
    assert!(source.fixed && !source.cfg.plugins_enabled() && !source.cfg.plugins_dataplane_enabled());
    let fallback = applied_plugin_catalog_source(None, None);
    assert!(fallback.fixed && fallback.source_dir == "plugins");
}

// ---- Go TestPluginCatalogCache* over real plugin directories (through
// `plugin_catalog_with_state`, the cache read Go's pluginCatalogWithControlSurface
// and pluginCatalogWithConfig make; those two are 3c-10's/3d's).
// TestPluginCatalogCacheFollowsAppliedUpdate applies an update, which runs
// a reconcile pass (3c-10's).

fn cached_manifest(version: &str) -> String {
    format!(r#"{{"api_version":"v1","id":"cached_plugin","name":"Cached Plugin","version":"{version}","kind":"pipeline"}}"#)
}

struct CachedManager {
    dir: crate::plugin_control_runtime::test_support::TempDir,
    _db: crate::plugin_control_runtime::test_support::TestDb,
    pm: ProcessManager,
}

impl Drop for CachedManager {
    fn drop(&mut self) {
        self.pm.cleanup_plugin_catalog_snapshot();
    }
}

fn cached_manager(snapshot: bool) -> CachedManager {
    use crate::plugin_control_runtime::test_support::{open_test_db, plugins_enabled_test_config, write_test_plugin, TempDir};
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "cached_plugin", &cached_manifest("1.0.0"));
    let db = open_test_db();
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let pm = ProcessManager { db: Some(db.db.clone()), cfg: Some(std::sync::Arc::new(cfg)), ..ProcessManager::bare() };
    if snapshot {
        pm.initialize_plugin_catalog_snapshot();
        assert!(!pm.state.lock().plugin_catalog.plugin_catalog_applied_dir.is_empty(), "initializePluginCatalogSnapshot() left no applied snapshot");
    }
    CachedManager { dir, _db: db, pm }
}

fn cached_plugin(pm: &ProcessManager) -> LoadedPlugin {
    let (catalog, _, _) = pm.plugin_catalog_with_state(pm.cfg.as_deref());
    catalog.plugins.iter().find(|plugin| plugin.id() == "cached_plugin").cloned().expect("catalog has no cached_plugin")
}

/// Go TestPluginCatalogCacheReadsAppliedSnapshotOnce.
#[test]
fn plugin_catalog_cache_reads_applied_snapshot_once() {
    let fx = cached_manager(true);
    let first = cached_plugin(&fx.pm);
    assert!(first.plugin_manifest__version == "1.0.0" && first.status == "active", "first read = {} {}", first.plugin_manifest__version, first.status);
    // The applied snapshot is private and never edited in place; editing it
    // here shows whether a read goes back to disk.
    let applied = fx.pm.state.lock().plugin_catalog.plugin_catalog_applied_dir.clone();
    crate::plugin_control_runtime::test_support::write_test_plugin(std::path::Path::new(&applied), "cached_plugin", &cached_manifest("9.9.9"));
    assert_eq!(cached_plugin(&fx.pm).plugin_manifest__version, "1.0.0", "a cached read went back to disk");
    fx.pm.invalidate_plugin_catalog_cache();
    assert_eq!(cached_plugin(&fx.pm).plugin_manifest__version, "9.9.9");
}

/// Go TestPluginCatalogCacheFollowsEnabledState.
#[test]
fn plugin_catalog_cache_follows_enabled_state() {
    let fx = cached_manager(true);
    assert!(cached_plugin(&fx.pm).enabled);
    let db = fx.pm.db.clone().unwrap();
    veer_store::set_plugin_enabled(&db, "cached_plugin", false).unwrap();
    let plugin = cached_plugin(&fx.pm);
    assert!(!plugin.enabled && plugin.status == "disabled", "after disable = {} {}", plugin.enabled, plugin.status);
    veer_store::set_plugin_enabled(&db, "cached_plugin", true).unwrap();
    let plugin = cached_plugin(&fx.pm);
    assert!(plugin.enabled && plugin.status == "active", "after enable = {} {}", plugin.enabled, plugin.status);
}

/// Go TestPluginCatalogCacheCopiesAreIndependent.
#[test]
fn plugin_catalog_cache_copies_are_independent() {
    let fx = cached_manager(true);
    let (mut catalog, _, _) = fx.pm.plugin_catalog_with_state(fx.pm.cfg.as_deref());
    for plugin in catalog.plugins.iter_mut() {
        plugin.plugin_manifest__name = "changed".into();
        plugin.capabilities = vec!["changed".to_string()].into();
        if let Some(hook) = plugin.hooks.first_mut() {
            hook.id = "changed".into();
        }
    }
    let (next, _, _) = fx.pm.plugin_catalog_with_state(fx.pm.cfg.as_deref());
    assert_eq!(cached_plugin(&fx.pm).plugin_manifest__name, "Cached Plugin");
    assert_ne!(next.plugins[0].hooks[0].id, "changed", "built-in hook changed in the cache through a caller's copy");
}

/// Go TestPluginCatalogCacheReadsConfiguredDirectoryWithoutSnapshot.
#[test]
fn plugin_catalog_cache_reads_configured_directory_without_snapshot() {
    let fx = cached_manager(false);
    assert_eq!(cached_plugin(&fx.pm).plugin_manifest__version, "1.0.0");
    crate::plugin_control_runtime::test_support::write_test_plugin(&fx.dir.0, "cached_plugin", &cached_manifest("1.1.0"));
    assert_eq!(cached_plugin(&fx.pm).plugin_manifest__version, "1.1.0", "an edit was not read from the configured directory");
}
