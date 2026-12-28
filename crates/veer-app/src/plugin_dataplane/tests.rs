//! plugin_dataplane_snapshot_test.go.

use std::sync::Arc;

use veer_gocompat::json::GoValue;

use super::*;
use crate::gosync::Mutex;
use crate::kernel_runtime::{KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP};
use crate::model::{PluginAction, PluginManifest, PluginResourceRecord};
use crate::plugin_control_runtime::test_support::{plugins_enabled_test_config, write_test_plugin};
use crate::plugin_control_runtime::{PluginControlPostDataplaneReconciler, PluginControlRuntime, PluginRuntimeDataApplier};
use crate::plugin_runtime::{PLUGIN_ENGINE_NETFILTER, PLUGIN_RUNTIME_MODE_CONTROL};

fn plugin(id: &str, name: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin { status: PLUGIN_STATUS_ACTIVE.into(), ..Default::default() };
    plugin.set_manifest(PluginManifest { id: id.into(), name: name.into(), version: "1.0.0".into(), kind: "pipeline".into(), ..Default::default() });
    plugin
}

fn catalog(plugins: Vec<LoadedPlugin>) -> PluginCatalog {
    PluginCatalog { plugins: plugins.into(), ..Default::default() }
}

fn snapshot(states: Vec<(&str, PluginRuntimeState)>) -> PluginRuntimeSnapshot {
    PluginRuntimeSnapshot { plugins: Some(states.into_iter().map(|(id, state)| (id.to_string(), state)).collect()), surfaces: None }
}

fn attached(attachments: Vec<PluginAttachmentState>) -> PluginRuntimeState {
    PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DATAPLANE.into(), attachable: true, attached: true, attachments: attachments.into(), ..Default::default() }
}

fn attachment(hook: &str, engine: &str, interface: &str, program: &str) -> PluginAttachmentState {
    PluginAttachmentState {
        hook_id: hook.into(),
        engine: engine.into(),
        interface: interface.into(),
        program: program.into(),
        status: "attached".into(),
        ..Default::default()
    }
}

// TestCombinePluginDataplaneSnapshotsMergesTCXDPAndNetfilterAttachments.
#[test]
fn combine_plugin_dataplane_snapshots_merges_tc_xdp_and_netfilter_attachments() {
    let catalog = catalog(vec![plugin("dual_engine", "Dual Engine")]);
    let netfilter = PluginAttachmentState {
        attach: "forward".into(),
        stage: "filter".into(),
        family: "ipv4".into(),
        netfilter_hook: "forward".into(),
        phase: "filter".into(),
        namespace: "host".into(),
        ..attachment("netfilter", PLUGIN_ENGINE_NETFILTER, "host", "netfilter:main")
    };
    let combined = combine_plugin_dataplane_snapshots(
        &catalog,
        &[
            snapshot(vec![("dual_engine", attached(vec![attachment("tc", KERNEL_ENGINE_TC, "eth0", "tc:main")]))]),
            snapshot(vec![("dual_engine", attached(vec![attachment("xdp", KERNEL_ENGINE_XDP, "eth0", "xdp:main")]))]),
            snapshot(vec![("dual_engine", attached(vec![netfilter]))]),
        ],
    );
    let state = combined.state_for("dual_engine").unwrap();
    assert!(state.mode == PLUGIN_RUNTIME_MODE_DATAPLANE && state.attached && state.attachment_count == 3 && state.attachments.len() == 3, "combined state = {state:?}");
    let engines: Vec<&str> = state.attachments.iter().map(|a| a.engine.as_str()).collect();
    assert_eq!(engines, [KERNEL_ENGINE_TC, KERNEL_ENGINE_XDP, PLUGIN_ENGINE_NETFILTER], "combined attachment order");
}

// TestPluginCatalogWithHookEnginesDoesNotMutateSource.
#[test]
fn plugin_catalog_with_hook_engines_does_not_mutate_source() {
    let mut multi = plugin("multi_engine", "Multi Engine");
    multi.status.clear();
    multi.hooks = vec![
        PluginHook { id: "tc".into(), engine: KERNEL_ENGINE_TC.into(), before: vec!["peer/tc".to_string()].into(), ..Default::default() },
        PluginHook { id: "xdp".into(), engine: KERNEL_ENGINE_XDP.into(), ..Default::default() },
        PluginHook { id: "netfilter".into(), engine: PLUGIN_ENGINE_NETFILTER.into(), before: vec!["peer/netfilter".to_string()].into(), ..Default::default() },
    ]
    .into();
    let source = catalog(vec![multi]);
    let mut filtered = plugin_catalog_with_hook_engines(&source, &[PLUGIN_ENGINE_NETFILTER]);
    assert!(filtered.plugins.len() == 1 && filtered.plugins[0].hooks.len() == 1 && filtered.plugins[0].hooks[0].engine == PLUGIN_ENGINE_NETFILTER);
    filtered.plugins[0].hooks[0].before[0] = "changed/netfilter".into();
    assert!(source.plugins[0].hooks.len() == 3 && source.plugins[0].hooks[2].before[0] == "peer/netfilter", "source catalog was mutated");
}

// TestCombinePluginDataplaneSnapshotsKeepsAttachmentWithPeerError.
#[test]
fn combine_plugin_dataplane_snapshots_keeps_attachment_with_peer_error() {
    let catalog = catalog(vec![plugin("partial", "Partial")]);
    let tc = PluginRuntimeState { attachable: false, ..attached(vec![attachment("tc", KERNEL_ENGINE_TC, "eth0", "")]) };
    let combined = combine_plugin_dataplane_snapshots(&catalog, &[snapshot(vec![("partial", tc)]), snapshot(vec![("partial", plugin_runtime_error_state("xdp conflict"))])]);
    let state = combined.state_for("partial").unwrap();
    assert!(
        state.mode == PLUGIN_RUNTIME_MODE_ERROR && state.attached && state.attachments.len() == 1 && state.error == "xdp conflict",
        "combined partial failure state = {state:?}"
    );
}

// TestCombinePluginDataplaneSnapshotsKeepsNetfilterFamiliesDistinct.
#[test]
fn combine_plugin_dataplane_snapshots_keeps_netfilter_families_distinct() {
    let catalog = catalog(vec![plugin("dual_stack", "Dual Stack")]);
    let base = PluginAttachmentState {
        attach: "output".into(),
        stage: "filter".into(),
        netfilter_hook: "output".into(),
        phase: "filter".into(),
        namespace: "host".into(),
        ..attachment("filter", PLUGIN_ENGINE_NETFILTER, "host", "filter:main")
    };
    let ipv4 = PluginAttachmentState { family: "ipv4".into(), ..base.clone() };
    let ipv6 = PluginAttachmentState { family: "ipv6".into(), ..base };
    let combined = combine_plugin_dataplane_snapshots(&catalog, &[snapshot(vec![("dual_stack", attached(vec![ipv6, ipv4]))])]);
    let state = combined.state_for("dual_stack").unwrap();
    assert!(state.attachment_count == 2 && state.attachments.len() == 2, "combined dual-stack state = {state:?}");
    assert_eq!((state.attachments[0].family.as_str(), state.attachments[1].family.as_str()), ("ipv4", "ipv6"));
}

/// Go `pluginDataplaneRuntimeTest`.
struct FixedDataplaneRuntime(PluginRuntimeSnapshot);

impl PluginDataplaneRuntime for FixedDataplaneRuntime {
    fn reconcile(&self, _catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        self.0.clone()
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        self.0.clone()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// Go `pluginPostReplayFilterRuntimeTest`.
struct PostReplayFilterRuntime {
    control_snapshot: PluginRuntimeSnapshot,
    replayed: Mutex<Vec<String>>,
}

impl PluginRuntimeDataApplier for PostReplayFilterRuntime {
    fn apply_plugin_resource_data(&self, _: &LoadedPlugin, _: &PluginResource, _: &[PluginResourceRecord]) -> Result<()> {
        Ok(())
    }
    fn apply_plugin_action(&self, _: &LoadedPlugin, _: &PluginAction, _: &[u8]) -> Result<()> {
        Ok(())
    }
}

impl PluginControlRuntime for PostReplayFilterRuntime {
    fn reconcile(&self, _: &PluginCatalog) -> PluginRuntimeSnapshot {
        self.control_snapshot.clone()
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        self.control_snapshot.clone()
    }
    fn query_plugin_action(&self, _: &LoadedPlugin, _: &PluginAction, _: &[u8]) -> Result<GoValue> {
        Ok(GoValue::Nil)
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
    fn as_post_dataplane_reconciler(&self) -> Option<&dyn PluginControlPostDataplaneReconciler> {
        Some(self)
    }
}

impl PluginControlPostDataplaneReconciler for PostReplayFilterRuntime {
    fn reapply_plugin_runtime_resources_after_dataplane(&self, catalog: &PluginCatalog, _: &PluginRuntimeSnapshot) -> Option<BTreeMap<String, anyhow::Error>> {
        self.replayed.lock().extend(catalog.plugins.iter().map(|plugin| plugin.id().to_string()));
        None
    }
}

// TestProcessManagerSkipsRuntimeReplayAfterPluginControlFailure.
#[test]
fn process_manager_skips_runtime_replay_after_plugin_control_failure() {
    let catalog = catalog(vec![plugin("broken", "Broken"), plugin("healthy", "Healthy")]);
    let control = Arc::new(PostReplayFilterRuntime {
        control_snapshot: snapshot(vec![
            ("broken", plugin_runtime_error_state("control failed")),
            ("healthy", PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_CONTROL.into(), ..Default::default() }),
        ]),
        replayed: Mutex::new(Vec::new()),
    });
    let pm = ProcessManager { cfg: Some(Arc::new(plugins_enabled_test_config(Config::default()))), ..ProcessManager::bare() };
    let _ = pm.plugin_control_runtime.set(control.clone());
    let _ = pm.plugin_runtime.set(Arc::new(FixedDataplaneRuntime(snapshot(vec![
        ("broken", plugin_runtime_error_state("attach failed")),
        ("healthy", PluginRuntimeState { mode: PLUGIN_RUNTIME_MODE_DATAPLANE.into(), attachable: true, attached: true, ..Default::default() }),
    ]))));
    let (_, result) = pm.reconcile_plugin_catalog_for_runtime(catalog);
    let err = format!("{:#}", result.unwrap_err());
    assert!(err.contains("control failed") && err.contains("attach failed"), "reconcile error = {err}, want retained control and dataplane failures");
    assert_eq!(*control.replayed.lock(), ["healthy"], "runtime replay plugins");
}

/// Go `pluginRetryRuntimeTest`.
struct RetryRuntime {
    fail: std::sync::atomic::AtomicBool,
}

impl PluginDataplaneRuntime for RetryRuntime {
    fn reconcile(&self, catalog: &PluginCatalog) -> PluginRuntimeSnapshot {
        let fail = self.fail.load(std::sync::atomic::Ordering::SeqCst);
        let states = catalog
            .plugins
            .iter()
            .filter(|plugin| !plugin.builtin && plugin.status == PLUGIN_STATUS_ACTIVE)
            .map(|plugin| {
                let state = if fail { plugin_runtime_error_state("temporary failure") } else { crate::plugin_runtime::external_plugin_runtime_state() };
                (plugin.id().to_string(), state)
            })
            .collect();
        PluginRuntimeSnapshot { plugins: Some(states), surfaces: None }
    }
    fn snapshot(&self) -> PluginRuntimeSnapshot {
        PluginRuntimeSnapshot::default()
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

// TestPluginReconcileStatusClearsAfterSuccessfulRetry.
#[test]
fn plugin_reconcile_status_clears_after_successful_retry() {
    let dir = crate::db::test_support::TempDir::new();
    write_test_plugin(
        &dir.0,
        "retry_plugin",
        r#"{
  "api_version": "v1",
  "id": "retry_plugin",
  "name": "Retry Plugin",
  "version": "0.1.0",
  "kind": "pipeline"
}"#,
    );
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let pm = ProcessManager { cfg: Some(Arc::new(cfg)), ..ProcessManager::bare() };
    let runtime = Arc::new(RetryRuntime { fail: true.into() });
    let _ = pm.plugin_runtime.set(runtime.clone());

    assert!(pm.reconcile_plugins_for_runtime_with_error().1.is_err(), "initial reconcile error = nil, want plugin failure");
    let failed = pm.plugin_reconcile_status();
    assert!(failed.status == "error" && failed.retry_count == 1 && failed.last_error.contains("temporary failure"), "failed plugin reconcile status");

    runtime.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    if let (_, Err(err)) = pm.reconcile_plugins_for_runtime_with_error() {
        panic!("retry reconcile error = {err:#}");
    }
    let recovered = pm.plugin_reconcile_status();
    assert!(
        recovered.status == "applied" && recovered.retry_count == 0 && recovered.last_error.is_empty() && !recovered.last_applied_at.is_empty(),
        "recovered plugin reconcile status"
    );
}

/// A reconcile that cannot read which plugins are disabled does nothing and
/// is tried again: it would take them all for enabled, start the disabled ones
/// and keep the one it was to stop.
#[test]
fn a_reconcile_without_the_plugin_states_changes_nothing() {
    use crate::plugin_control_runtime::test_support::{kv_data, new_test_runtime, open_test_db, test_config, write_plugin_control_script};

    let dir = crate::db::test_support::TempDir::new();
    for id in ["runs", "off"] {
        let manifest = format!(
            r#"{{"api_version":"v1","id":"{id}","name":"{id}","version":"1.0.0","kind":"control","control":{{"main":"control.js","permissions":["kv"]}}}}"#
        );
        write_test_plugin(&dir.0, id, &manifest);
        write_plugin_control_script(
            &dir.0,
            id,
            "exports.onReconcile = function () { kv.set('reconciled', {value: true}); };\nexports.onDeactivate = function () { kv.set('deactivated', {value: true}); };\n",
        );
    }
    let db = open_test_db();
    let cfg = test_config(&dir.0);
    let control = new_test_runtime(&db, &cfg);
    let pm = Arc::new(ProcessManager { db: Some(db.db.clone()), cfg: Some(cfg.clone()), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(control.clone());
    let ran = |id: &str, handler: &str| kv_data(&db, id, handler).is_some();
    let readable = |readable: bool| {
        let enabled = if readable { "1" } else { "'unreadable'" };
        RuleStore::exec(&db.db, &format!("UPDATE plugin_states SET enabled = {enabled} WHERE plugin_id = 'other'"), &[]).unwrap();
    };
    veer_store::set_plugin_enabled(&db.db, "other", true).unwrap();
    veer_store::set_plugin_enabled(&db.db, "off", false).unwrap();
    pm.reconcile_plugins_for_runtime_with_error().1.expect("first reconcile");
    assert!(ran("runs", "reconciled") && !ran("off", "reconciled"), "only the enabled plugin runs");

    veer_store::set_plugin_enabled(&db.db, "runs", false).unwrap();
    readable(false);
    let err = pm.reconcile_plugins_for_runtime_with_error().1.expect_err("reconcile without the plugin states");
    assert!(format!("{err:#}").contains("read plugin states"), "error = {err:#}");
    assert!(!ran("off", "reconciled"), "a disabled plugin was started");
    assert!(!ran("runs", "deactivated"), "deactivated by a reconcile that does not know the states");
    let status = pm.plugin_reconcile_status();
    assert!(status.status == "error" && status.retry_count == 1, "reconcile status = {status:?}");

    readable(true);
    pm.reconcile_plugins_for_runtime_with_error().1.expect("the retry");
    assert!(ran("runs", "deactivated") && !ran("off", "reconciled"), "after the retry");
    let _ = control.close_runtime();
}

/// Looks at the catalog whenever a plugin writes a map, as the dataplane pass
/// does that a handler's write starts.
#[derive(Default)]
struct CatalogAtWrite {
    pm: Mutex<std::sync::Weak<ProcessManager>>,
    seen: Mutex<Vec<String>>,
}

impl crate::plugin_control_runtime::PluginEBPFMapController for CatalogAtWrite {
    fn get_plugin_map_value(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn put_plugin_map_value(&self, plugin_id: &str, _: &str, _: &str, _: &[u8], _: &[u8]) -> Result<()> {
        let pm = self.pm.lock().upgrade();
        if let Some(pm) = pm {
            self.seen.lock().push(format!("{plugin_id}: {}", running_versions(&pm)));
        }
        Ok(())
    }
    fn delete_plugin_map_value(&self, _: &str, _: &str, _: &str, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn clear_plugin_map(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

/// Every plugin of the running catalog: its version and what is wrong with it.
fn running_versions(pm: &ProcessManager) -> String {
    let catalog = pm.plugin_catalog_with_control_surface(None);
    let plugins = catalog.plugins.iter().filter(|plugin| !plugin.builtin);
    plugins.map(|plugin| format!("{} {}{}", plugin.id(), plugin.manifest().version, plugin.error)).collect::<Vec<_>>().join(", ")
}

// Not in Go: an update puts new files in place before the new versions have
// registered. Every dataplane pass in between, the ones the plugins' own
// handlers start included, needs a catalog whose surfaces fit its files.
#[test]
fn the_catalog_fits_its_files_all_through_an_update() {
    use crate::plugin_control_runtime::test_support::{open_test_db, test_elf, write_plugin_control_script, TempDir};
    let write = "ebpf.mapPut('observer', 'counters', '00', '01');";
    let versions = |plugins: &[(&str, &str)]| {
        let dir = TempDir::new();
        for (id, version) in plugins {
            let manifest = format!(
                r#"{{"api_version":"v1","id":"{id}","name":"{id}","version":"{version}","kind":"pipeline",
  "control":{{"main":"control.js","permissions":["ebpf.load","ebpf.map_write"]}}}}"#
            );
            write_test_plugin(&dir.0, id, &manifest);
            let object = test_elf(247, &[("license", b"GPL\0".as_slice()), ("release", version.as_bytes())]);
            std::fs::write(dir.0.join(id).join("observer.o"), &object).unwrap();
            let script = format!(
                "ebpf.loadObject({{id: 'observer', path: 'observer.o', sha256: '{}'}});\nexports.onReconcile = function () {{ {write} }};\nexports.onDeactivate = function () {{ {write} }};\n",
                crate::plugin_object::sha256_hex(&object)
            );
            write_plugin_control_script(&dir.0, id, &script);
        }
        dir
    };
    let old = versions(&[("alpha", "1.0.0"), ("beta", "1.0.0"), ("gamma", "1.0.0")]);
    let new = versions(&[("alpha", "2.0.0"), ("beta", "1.0.0")]);
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: old.0.to_string_lossy().into_owned(), ..Default::default() }));
    let db = open_test_db();
    let writes = Arc::new(CatalogAtWrite::default());
    let control = crate::plugin_control_runtime::new_plugin_control_manager(
        Some(db.db.clone()),
        Some(cfg.clone()),
        crate::plugin_control_runtime::PluginControlControllers { map: Some(writes.clone()), ..Default::default() },
    )
    .unwrap();
    let pm = Arc::new(ProcessManager { cfg: Some(cfg), ..ProcessManager::bare() });
    let _ = pm.plugin_control_runtime.set(control.clone());
    *writes.pm.lock() = Arc::downgrade(&pm);
    let switch = |dir: &TempDir| pm.state.lock().plugin_catalog.plugin_catalog_applied_dir = dir.0.to_string_lossy().into_owned();
    let reconcile = || {
        let snapshot = control.reconcile_catalog(&pm.plugin_catalog_with_state(None).0);
        let errors: Vec<String> = snapshot.plugins.iter().flatten().filter(|(_, state)| !state.error.is_empty()).map(|(id, state)| format!("{id}: {}", state.error)).collect();
        assert!(errors.is_empty(), "{errors:?}");
        std::mem::take(&mut *writes.seen.lock())
    };
    switch(&old);
    let (before, after) = ("alpha 1.0.0, beta 1.0.0, gamma 1.0.0", "alpha 2.0.0, beta 1.0.0");
    assert_eq!(reconcile(), ["alpha", "beta", "gamma"].map(|id| format!("{id}: {before}")));

    // An update that drops gamma: it leaves once the others have registered.
    switch(&new);
    let still = "alpha 1.0.0, beta 1.0.0";
    assert_eq!(running_versions(&pm), still, "the files changed, the plugins have not registered yet");
    assert_eq!(
        reconcile(),
        [format!("gamma: {still}"), format!("alpha: {after}"), format!("beta: {after}")],
        "between the registration of the new versions and their handlers, and in these"
    );
    assert_eq!(running_versions(&pm), after);

    // And back.
    switch(&old);
    assert_eq!(running_versions(&pm), "alpha 2.0.0, beta 1.0.0, gamma 1.0.0");
    assert_eq!(reconcile(), ["alpha", "beta", "gamma"].map(|id| format!("{id}: {before}")));
    assert_eq!(running_versions(&pm), before);
    control.close_runtime().unwrap();
}

fn registered_catalog(name: &str, manifest: &str, script: &str) -> PluginCatalog {
    let dir = crate::db::test_support::TempDir::new();
    write_test_plugin(&dir.0, name, manifest);
    crate::plugin_control_runtime::test_support::write_plugin_control_script(&dir.0, name, script);
    let cfg = plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() });
    let catalog = load_plugin_catalog_with_control_registration(Some(&cfg));
    drop(dir);
    catalog
}

// TestPluginControlNetfilterHookRequiresNamespacePermission (plugin_netfilter_test.go).
#[test]
fn plugin_control_netfilter_hook_requires_namespace_permission() {
    let catalog = registered_catalog(
        "nf_namespace_denied",
        r#"{
  "api_version":"v1","id":"nf_namespace_denied","name":"NF Namespace Denied","version":"1.0.0","kind":"pipeline",
  "control":{"main":"control.js","permissions":["hook.attach"]}
}"#,
        r#"
hooks.attach({id:"filter",engine:"netfilter",family:"ipv4",hook:"output",namespace:"veer-denied",program:"filter:nf_filter"});
"#,
    );
    let plugin = &catalog.plugins[1];
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("permission net.namespace is required"), "plugin error = {}", plugin.error);
}

// TestPluginControlNetfilterHookEnforcesNamespaceAccess (plugin_netfilter_test.go).
#[test]
fn plugin_control_netfilter_hook_enforces_namespace_access() {
    let catalog = registered_catalog(
        "nf_namespace_scope",
        r#"{
  "api_version":"v1","id":"nf_namespace_scope","name":"NF Namespace Scope","version":"1.0.0","kind":"pipeline",
  "control":{"main":"control.js","permissions":["hook.attach","net.namespace"],"namespace_access":["veer-ok"]}
}"#,
        r#"
hooks.attach({id:"filter",engine:"netfilter",family:"ipv4",hook:"output",namespace:"veer-denied",program:"filter:nf_filter"});
"#,
    );
    let plugin = &catalog.plugins[1];
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("namespace_access"), "plugin error = {}", plugin.error);
}
