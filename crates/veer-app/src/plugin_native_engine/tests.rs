//! Ports of plugin_native_test.go, plugin_native_feature_key_test.go,
//! plugin_native_linux_test.go and plugin_native_service_linux_test.go.
//!
//! The Linux tests run the real worker and the echo example plugin; like
//! Go's they skip unless VEER_PLUGIN_WORKER and VEER_TEST_NATIVE_ECHO name
//! them (scripts/build-native-plugins.sh builds both). The worker serves
//! the L2 and UDP calls while the host has its real transports (3c-7's):
//! their parts of TestNativePluginLocalCallsMatchHost compare the worker's
//! answers with the host's; TestNativePluginLocalL2FramesMatchHost needs
//! root (the test box's namespace wrapper).

use std::sync::Arc;


use super::*;
use crate::model::Config;
use crate::plugin_control_runtime::test_support::{load_test_plugin_by_id, open_test_db, plugins_enabled_test_config, TempDir};
use crate::plugin_manifest::pending::{PLUGIN_MANIFEST_FILE, PLUGIN_STATUS_ERROR};
use crate::plugin_native_manifest::plugin_uses_native_control;

/// Go `writeNativeManifestOnlyPlugin`.
fn write_native_manifest_only_plugin(plugins_dir: &std::path::Path, id: &str, control: &str) {
    let plugin_dir = plugins_dir.join(id);
    std::fs::create_dir_all(plugin_dir.join("lib")).unwrap();
    std::fs::write(plugin_dir.join("lib").join(format!("lib{id}.so")), "not a real library").unwrap();
    let manifest = format!(
        r#"{{
  "api_version": "v1",
  "id": "{id}",
  "name": "Native Test",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {control}
}}"#
    );
    std::fs::write(plugin_dir.join(PLUGIN_MANIFEST_FILE), manifest).unwrap();
}

/// Go `loadTestPluginByID` (its reconcile runs the first resource schema
/// migration in the throwaway database).
fn load_seeded_plugin(cfg: &Arc<Config>, id: &str, _resources: &[&str]) -> LoadedPlugin {
    let mut catalog = crate::plugin_runtime::load_plugin_catalog(Some(cfg));
    let db = open_test_db();
    let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, cfg);
    let snapshot = rt.reconcile_catalog(&catalog);
    let _ = rt.close_runtime();
    crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == id).cloned().unwrap_or_else(|| panic!("plugin {id} not found in catalog"));
    assert_eq!(plugin.status, "active", "plugin {id} status = {} error={}", plugin.status, plugin.error);
    plugin
}

fn cfg_for(dir: &TempDir) -> Arc<Config> {
    Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }))
}

/// Go TestNativePluginManifestRegistersSurface: registration from the
/// manifest runs in the host, with the `when` conditions applied.
#[test]
fn native_plugin_manifest_registers_surface() {
    let dir = TempDir::new();
    write_native_manifest_only_plugin(
        &dir.0,
        "native_surface",
        r#"{
    "library": {"x86_64-linux-gnu": {"path": "lib/libnative_surface.so"}},
    "permissions": ["kv", "plugin.register", "resource", "event"],
    "register": {
      "capabilities": ["wan"],
      "resources": [{"id": "sessions", "methods": ["list", "get"], "control_methods": ["list", "get", "create", "update", "delete"]}],
      "actions": [
        {"id": "apply", "runtime_update": "runtime_apply"},
        {"id": "status", "runtime_update": "runtime_query", "when": {"feature": "no.such.feature"}},
        {"id": "fallback", "runtime_update": "runtime_query", "when": {"not_feature": "no.such.feature"}},
        {"id": "both", "runtime_update": "runtime_query", "when": {"feature": "control.native.v1", "not_feature": "no.such.feature"}},
        {"id": "neither", "runtime_update": "runtime_query", "when": {"feature": "control.native.v1", "not_feature": "control.native.v1"}}
      ]
    }
  }"#,
    );
    let plugin = load_seeded_plugin(&cfg_for(&dir), "native_surface", &["sessions"]);
    assert!(plugin_uses_native_control(&plugin));
    let ids: Vec<&str> = plugin.actions.iter().map(|action| action.id.as_str()).collect();
    assert_eq!(ids.join(","), "apply,fallback,both", "runtime {:?}", plugin.runtime);
    assert!(plugin.resources.len() == 1 && plugin.resources[0].id == "sessions", "{:?}", plugin.resources);
    assert_eq!(plugin.capabilities.join(","), "wan");
}

/// Go TestNativePluginLibraryHashIsVerified.
#[test]
fn native_plugin_library_hash_is_verified() {
    let dir = TempDir::new();
    write_native_manifest_only_plugin(
        &dir.0,
        "native_hash",
        &format!(r#"{{"library": {{"x86_64-linux-gnu": {{"path": "lib/libnative_hash.so", "sha256": "{}"}}}}, "permissions": ["kv"]}}"#, "0".repeat(64)),
    );
    let catalog = crate::plugin_runtime::load_plugin_catalog(Some(&cfg_for(&dir)));
    let plugin = catalog.plugins.iter().find(|plugin| plugin.id() == "native_hash").expect("native_hash not in catalog");
    assert!(plugin.status == PLUGIN_STATUS_ERROR && plugin.error.contains("sha256 mismatch"), "status = {} error = {}", plugin.status, plugin.error);
}

/// Go TestNativeRegistrationFollowsChangingHostFeatures, the bundled
/// manifests (embedded at build time; Go read them from the checkout).
#[test]
fn bundled_plugins_follow_changing_host_features() {
    for (id, data, want) in [
        ("pppoe_client", include_str!("../../../../plugins/pppoe_client/plugin.json"), true),
        ("vpn_core", include_str!("../../../../plugins/vpn_core/plugin.json"), true),
        ("firewall", include_str!("../../../../plugins/firewall/plugin.json"), false),
        ("wan_core", include_str!("../../../../plugins/wan_core/plugin.json"), false),
        ("lan_core", include_str!("../../../../plugins/lan_core/plugin.json"), false),
    ] {
        let manifest = crate::plugin_manifest::unmarshal_plugin_manifest(data.as_bytes()).unwrap_or_else(|err| panic!("decode {id} manifest: {err:#}"));
        let control = manifest.control.as_deref().unwrap_or_else(|| panic!("{id} manifest has no control section"));
        assert_eq!(crate::plugin_native_manifest::plugin_native_registration_follows_changing_features(control.register.as_deref()), want, "{id}");
    }
}

/// Go TestPluginControlVMKeyNamesTheKernelModuleFeaturesItWasRegisteredFor.
#[test]
fn plugin_control_vm_key_names_the_kernel_module_features() {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "pppoe_client".into();
    plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl { resolved_sha256: "abc".into(), ..Default::default() }));
    plugin.control_main_path = "plugin.json".into();
    plugin.control_digest = "digest".into();
    let plain = crate::plugin_control_runtime::plugin_control_vm_key(&plugin, "control", "").unwrap();
    assert!(!plain.contains("kfuncs="), "{plain:?}");
    plugin.native_follows_host_features = true;
    let following = crate::plugin_control_runtime::plugin_control_vm_key(&plugin, "control", "").unwrap();
    let suffix = format!("\x00{}", crate::plugin_native_manifest::plugin_changing_host_features_key());
    assert!(following.ends_with(&suffix) && following.starts_with(&plain), "{following:?} vs {plain:?}");
}

/// Go `nativeCallHandler`: method names, argument decoding and limits,
/// method errors and results, as the worker receives them.
#[test]
fn native_call_handler_answers_like_go() {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "calls".into();
    plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl { permissions: vec!["crypto".to_string()].into(), ..Default::default() }));
    let host = PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    let mut calls = native_call_handler(&host);
    let mut call = |method: &str, args: &str| {
        let (status, reply) = calls(method, args.as_bytes());
        (status, String::from_utf8(reply).unwrap())
    };
    assert_eq!(call("no.such.method", "[]"), (PLUGIN_NATIVE_STATUS_INVALID, "unknown host method \"no.such.method\"".to_string()));
    assert_eq!(
        call("crypto.md5", "{}"),
        (PLUGIN_NATIVE_STATUS_INVALID, "crypto.md5: arguments must be a JSON array: json: cannot unmarshal object into Go value of type []interface {}".to_string())
    );
    assert_eq!(call("crypto.md5", "[1,"), (PLUGIN_NATIVE_STATUS_INVALID, "crypto.md5: arguments must be a JSON array: unexpected EOF".to_string()));
    let deep = format!("[{}{}]", "[".repeat(70), "]".repeat(70));
    assert_eq!(call("crypto.md5", &deep), (PLUGIN_NATIVE_STATUS_INVALID, "plugin host JSON nesting exceeds 64".to_string()));
    assert_eq!(call("crypto.md5", r#"["abc"]"#), (PLUGIN_NATIVE_STATUS_OK, "\"900150983cd24fb0d6963f7d28e17f72\"".to_string()));
    // Blank arguments are no arguments.
    assert_eq!(call("crypto.md5", "  "), (PLUGIN_NATIVE_STATUS_ERROR, "crypto.md5: at least one value is required".to_string()));
    assert_eq!(call("log.info", r#"["hello"]"#), (PLUGIN_NATIVE_STATUS_OK, "null".to_string()));
    let (status, reply) = call("kv.get", r#"["x"]"#);
    assert_eq!((status, reply.as_str()), (PLUGIN_NATIVE_STATUS_ERROR, "permission kv is required"));
}

/// Without a native library the plugin's handlers fail as Go's did; the
/// probe of an upgrade answers from the manifest.
#[test]
fn declarative_only_plugins_have_no_handlers() {
    let dir = TempDir::new();
    write_native_manifest_only_plugin(&dir.0, "decl", r#"{"permissions": ["plugin.register"], "register": {"actions": [{"id": "go", "runtime_update": "runtime_apply"}]}}"#);
    let cfg = cfg_for(&dir);
    let plugin = load_test_plugin_by_id(&cfg, "decl");
    let db = open_test_db();
    let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
    let err = rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
    assert_eq!(format!("{err:#}"), "plugin runtime target is not loaded: plugin decl declares no control library to handle onAction");
    rt.close_runtime().unwrap();
}

/// Only a dedicated worker that the host did not retire brings its plugins
/// back by itself.
#[test]
fn only_an_unrequested_exit_of_a_dedicated_worker_restarts_its_plugins() {
    use crate::plugin_native_instance::plugin_native_exit_restarts_plugins;
    assert!(plugin_native_exit_restarts_plugins("dedicated:dns_core", false));
    assert!(!plugin_native_exit_restarts_plugins("dedicated:dns_core", true));
    assert!(!plugin_native_exit_restarts_plugins("shared", false));
    assert!(!plugin_native_exit_restarts_plugins("group:net", false));
}

/// Worker exits that follow one another within two minutes are restarted
/// after waits that double up to 30 s; after a quiet time the wait is the
/// shortest again.
#[test]
fn restart_waits_grow_while_worker_exits_follow_one_another() {
    let native = PluginControlVmNative::default();
    let mut now = Instant::now();
    let mut waits = Vec::new();
    for _ in 0..9 {
        waits.push(native.restart_wait_after_exit(now).as_millis());
        // Each exit comes after the wait and a plugin that lived for a while.
        now += Duration::from_secs(90);
    }
    assert_eq!(waits, [250, 500, 1000, 2000, 4000, 8000, 16000, 30000, 30000]);
    now += PLUGIN_NATIVE_EXIT_STREAK;
    assert_eq!(native.restart_wait_after_exit(now), Duration::from_millis(250));
    assert_eq!(native.restart_wait_after_exit(now + Duration::from_secs(1)), Duration::from_millis(500));
}

/// What a cut-off handler leaves half done is reconciled; a reconcile, an
/// upgrade and a migration have their own way back.
#[test]
fn only_handlers_nothing_else_repairs_are_followed_by_a_reconcile() {
    for kind in ["action", "timer", "event", "socket", "wake", "resource_apply"] {
        assert!(reconciled_after_cut_off(kind), "{kind}");
    }
    for kind in ["reconcile", "deactivate", "worker", "upgrade_snapshot", "upgrade_restore", "resource_migrate", "ebpf_state_migrate"] {
        assert!(!reconciled_after_cut_off(kind), "{kind}");
    }
}

/// A plugin for the restart thread (a JS one, so the test runs anywhere):
/// its reconcile counts its runs in kv key `runs` and fails on purpose when
/// `fail` is true. Returns the runtime with the plugin reconciled once.
struct RestartedPlugin {
    rt: Arc<PluginControlManager>,
    db: crate::plugin_control_runtime::test_support::TestDb,
    _dir: TempDir,
}

impl RestartedPlugin {
    fn new(fail: bool) -> RestartedPlugin {
        use crate::plugin_control_runtime::test_support::{new_test_runtime, write_plugin_control_script, write_test_plugin};
        let dir = TempDir::new();
        write_test_plugin(
            &dir.0,
            "restarted",
            r#"{
  "api_version": "v1",
  "id": "restarted",
  "name": "Restarted",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "apply", "runtime_update": "runtime_apply"}],
  "control": {"main": "control.js", "permissions": ["kv"]}
}"#,
        );
        write_plugin_control_script(
            &dir.0,
            "restarted",
            &format!("var runs = 0;\nexports.onReconcile = function () {{\n  runs++;\n  kv.set('runs', runs);\n  if ({fail}) throw new Error('reconcile failed on purpose');\n}};\n"),
        );
        let cfg = cfg_for(&dir);
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        rt.reconcile_catalog(&crate::plugin_runtime::load_plugin_catalog(Some(&cfg)));
        let plugin = RestartedPlugin { rt, db, _dir: dir };
        if !fail {
            assert_eq!(plugin.runs(), 1, "the activation reconcile did not run");
        }
        plugin
    }

    fn disable(&self) {
        self.rt.reconcile_catalog(&crate::model::PluginCatalog::default());
    }

    fn runs(&self) -> u64 {
        crate::plugin_control_runtime::test_support::kv_data(&self.db, "restarted", "runs").and_then(|runs| runs.parse().ok()).unwrap_or(0)
    }

    fn vm(&self) -> Arc<PluginControlVM> {
        self.rt.mu.lock().control_vms.as_ref().and_then(|vms| vms.get("restarted")).cloned().expect("the plugin has a control VM")
    }
}

impl Drop for RestartedPlugin {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

/// After its worker exited the plugin's reconcile runs again once the
/// restart backoff (250 ms after one failure) passed, once however many
/// exits are reported while the restart runs; the exit is the plugin's
/// last error.
#[test]
fn a_restart_after_a_worker_exit_runs_the_reconcile_once_after_the_backoff() {
    let plugin = RestartedPlugin::new(false);
    let vm = plugin.vm();
    let started = Instant::now();
    restart_plugin_after_worker_exit(&vm, "plugin process exited: worker gone");
    restart_plugin_after_worker_exit(&vm, "plugin process exited: worker gone again");
    crate::plugin_control_runtime::test_support::wait_until("the reconcile after the restart", Duration::from_secs(5), || plugin.runs() >= 2);
    assert!(started.elapsed() >= Duration::from_millis(200), "reconciled after {:?}, before the restart backoff ended", started.elapsed());
    crate::plugin_control_runtime::test_support::wait_until("the restart to end", Duration::from_secs(5), || !vm.native.restarting.load(Ordering::SeqCst));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(plugin.runs(), 2, "the reconcile ran more than once for one restart");
    let isolation = plugin.rt.plugin_host_isolation_snapshot("restarted");
    assert!(isolation.last_error.contains("worker gone"), "{isolation:?}");
}

/// A reconcile that keeps failing is tried again with growing gaps, and
/// not at all once the plugin is disabled.
#[test]
fn a_failing_restart_is_retried_with_growing_gaps_until_the_plugin_is_disabled() {
    let plugin = RestartedPlugin::new(true);
    let vm = plugin.vm();
    restart_plugin_after_worker_exit(&vm, "plugin process exited: worker gone");
    // Attempts at about 0.25, 0.75 and 1.75 s.
    std::thread::sleep(Duration::from_millis(2600));
    // The script's own count is 1 after the activation pass, whether or not
    // that failed pass kept its kv write.
    let attempts = plugin.runs() - 1;
    assert!((2..=4).contains(&attempts), "{attempts} reconcile attempts in 2.6 s, want 2 to 4");
    plugin.disable();
    crate::plugin_control_runtime::test_support::wait_until("the restart to end", Duration::from_secs(5), || !vm.native.restarting.load(Ordering::SeqCst));
    let after_disable = plugin.runs();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(plugin.runs(), after_disable, "the plugin was reconciled after it was disabled");
}

/// A plugin disabled before its restart is not brought back.
#[test]
fn a_disabled_plugin_is_not_restarted() {
    let plugin = RestartedPlugin::new(false);
    let vm = plugin.vm();
    plugin.disable();
    restart_plugin_after_worker_exit(&vm, "plugin process exited: worker gone");
    crate::plugin_control_runtime::test_support::wait_until("the restart to end", Duration::from_secs(5), || !vm.native.restarting.load(Ordering::SeqCst));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(plugin.runs(), 1, "a disabled plugin was reconciled");
}

// ---------------- the real worker (Linux) ----------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::plugin_control_runtime::test_support::{kv_data, TestDb};
    use crate::model::PluginAction;
    use crate::plugin_control_runtime::PluginControlManager;
    use std::time::Duration;
    use crate::plugin_native_manifest::plugin_native_host_triple;
    use crate::plugin_native_worker::{PluginNativeInstanceHooks, PLUGIN_NATIVE_WORKER_ENV};
    use veer_gocompat::json;

    /// Go `nativeEchoLibraryForTest`.
    fn native_echo_library() -> Option<String> {
        let library = std::env::var("VEER_TEST_NATIVE_ECHO").unwrap_or_default();
        if library.is_empty() || std::env::var(PLUGIN_NATIVE_WORKER_ENV).unwrap_or_default().is_empty() {
            eprintln!("skip: VEER_TEST_NATIVE_ECHO and VEER_PLUGIN_WORKER are required for native plugin tests");
            return None;
        }
        if plugin_native_host_triple().is_empty() {
            eprintln!("skip: native plugins are not supported on this host");
            return None;
        }
        Some(library)
    }

    const NATIVE_ECHO_ACTIONS: &str = r#"[
  {"id": "echo", "runtime_update": "runtime_query"},
  {"id": "count", "runtime_update": "runtime_query"},
  {"id": "kv", "runtime_update": "runtime_query"},
  {"id": "call_from_thread", "runtime_update": "runtime_query"},
  {"id": "fail", "runtime_update": "runtime_apply"},
  {"id": "host_error", "runtime_update": "runtime_apply"},
  {"id": "panic", "runtime_update": "runtime_apply"},
  {"id": "crash", "runtime_update": "runtime_apply"},
  {"id": "sleep", "runtime_update": "runtime_apply"},
  {"id": "post", "runtime_update": "runtime_apply"},
  {"id": "timer", "runtime_update": "runtime_apply"},
  {"id": "dispatch", "runtime_update": "runtime_apply"},
  {"id": "host_call", "runtime_update": "runtime_query"}
]"#;

    /// Go `writeNativeEchoPlugin`.
    fn write_native_echo_plugin(plugins_dir: &std::path::Path, library: &str, worker: &str) {
        let lib_dir = plugins_dir.join("native_echo").join("lib");
        std::fs::create_dir_all(&lib_dir).unwrap();
        std::fs::copy(library, lib_dir.join("libnative_echo.so")).expect("copy echo library");
        let manifest = format!(
            r#"{{
  "api_version": "v1",
  "id": "native_echo",
  "name": "Native Echo",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {{
    "library": {{"{triple}": {{"path": "lib/libnative_echo.so"}}}},
    "worker": "{worker}",
    "permissions": ["crypto", "event", "kv", "net.admin", "net.l2", "net.udp", "plugin.register", "resource", "timer", "worker"],
    "net_access": [
      {{"interfaces": ["*"], "operations": ["link.read", "l2"]}},
      {{"interfaces": ["lo"], "operations": ["udp"], "remote_cidrs": ["127.0.0.0/8"]}}
    ],
    "register": {{
      "actions": {NATIVE_ECHO_ACTIONS},
      "resources": [{{"id": "items", "methods": ["list", "get"]}}],
      "subscriptions": [{{"id": "items_changed", "topic": "resource.changed", "handler": "onCount", "queue_size": 256}}]
    }}
  }}
}}"#,
            triple = plugin_native_host_triple()
        );
        std::fs::write(plugins_dir.join("native_echo").join(PLUGIN_MANIFEST_FILE), manifest).unwrap();
    }

    pub struct EchoHarness {
        pub rt: Arc<PluginControlManager>,
        pub plugin: LoadedPlugin,
        pub db: TestDb,
        _dir: TempDir,
    }

    impl EchoHarness {
        pub fn kv(&self, key: &str) -> String {
            kv_data(&self.db, "native_echo", key).unwrap_or_default()
        }

        pub fn action(&self, id: &str) -> PluginAction {
            self.plugin.actions.iter().find(|action| action.id == id).cloned().unwrap_or_else(|| panic!("action {id} is not registered; actions = {:?}", self.plugin.actions))
        }

        pub fn query(&self, id: &str, payload: &str) -> Result<String> {
            let value = self.rt.query_action(&self.plugin, &self.action(id), payload.as_bytes())?;
            Ok(String::from_utf8(json::marshal(&value).unwrap()).unwrap())
        }

        pub fn apply(&self, id: &str, payload: &str) -> Result<()> {
            self.rt.apply_action(&self.plugin, &self.action(id), payload.as_bytes())
        }
    }

    impl Drop for EchoHarness {
        fn drop(&mut self) {
            let _ = self.rt.close_runtime();
        }
    }

    /// Go `newNativeEchoHarness`.
    pub fn new_native_echo_harness(worker: &str) -> Option<EchoHarness> {
        let library = native_echo_library()?;
        let dir = TempDir::new();
        write_native_echo_plugin(&dir.0, &library, worker);
        let cfg = cfg_for(&dir);
        let plugin = load_seeded_plugin(&cfg, "native_echo", &["items"]);
        let db = open_test_db();
        let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
        let mut catalog = crate::plugin_runtime::load_plugin_catalog(Some(&cfg));
        let snapshot = rt.reconcile_catalog(&catalog);
        crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
        Some(EchoHarness { rt, plugin, db, _dir: dir })
    }

    /// Go `waitForNativeEcho`.
    fn wait_for(what: &str, mut check: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if check() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("timed out waiting for {what}");
    }

    /// Go TestNativePluginRegistersSurfaceFromManifest.
    #[test]
    fn native_plugin_registers_surface_from_manifest() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        assert_eq!(h.plugin.actions.len(), 13, "actions {:?} (runtime {:?})", h.plugin.actions, h.plugin.runtime);
    }

    /// The crypto part of Go TestNativePluginLocalCallsMatchHost: the worker
    /// answers these itself, exactly as the host does.
    #[test]
    fn native_plugin_local_crypto_calls_match_host() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let host = PluginControlHost::new_unbound(h.plugin.clone());
        host.install().unwrap();
        for (method, args) in [
            ("crypto.md5", r#"["abc", {"hex": "01:02"}, [3, 4]]"#),
            ("crypto.md5", "[]"),
            ("crypto.randomBytes", "[0]"),
        ] {
            let payload = format!(r#"{{"method": "{method}", "args": {args}}}"#);
            let worker = h.query("host_call", &payload).unwrap_or_else(|err| panic!("{method}{args} through the worker: {err:#}"));
            let arguments: Vec<GoValue> = json::from_slice(args.as_bytes()).unwrap();
            let want = match host.call_plugin_host_method(method, arguments) {
                Ok((value, _)) => json::marshal(&GoValue::Object([("value".to_string(), value)].into_iter().collect())).unwrap(),
                Err(err) => json::marshal(&GoValue::Object(
                    [("error".to_string(), GoValue::String(crate::plugin_host_runtime::bounded_plugin_host_error(&format!("{err:#}"))))].into_iter().collect(),
                ))
                .unwrap(),
            };
            assert_eq!(worker, String::from_utf8(want).unwrap(), "{method}{args}");
        }
        for method in ["crypto.md5", "crypto.randomBytes"] {
            assert_eq!(h.rt.native_host_call_count("native_echo", method), 0, "{method} reached the host; the worker should serve it");
        }
        h.query("kv", r#"{"counted":true}"#).unwrap();
        assert!(h.rt.native_host_call_count("native_echo", "kv.set") > 0, "kv.set is not counted: the host call counter is not wired");
        // A name the plugin made up is not kept.
        let bound = crate::plugin_control_runtime::test_support::runtime_test_host(&h.rt, &h.plugin, false);
        assert_eq!(native_call_handler(&bound)("kv.made_up", b"[]").0, PLUGIN_NATIVE_STATUS_INVALID);
        assert_eq!(h.rt.native_host_call_count("native_echo", "kv.made_up"), 0);
    }

    /// The link part of Go TestNativePluginLocalCallsMatchHost: with the
    /// host's own net admin the worker serves net.link.get, list and
    /// getOffloads itself, with the host's result shape and error texts
    /// (counters, which move between two reads, left out).
    #[test]
    fn native_plugin_local_link_calls_match_host() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let host = crate::plugin_control_runtime::test_support::runtime_test_host(&h.rt, &h.plugin, false);
        fn scrub(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    map.remove("statistics");
                    map.values_mut().for_each(scrub);
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(scrub),
                _ => {}
            }
        }
        for (method, args) in [
            ("net.link.get", r#"["lo"]"#),
            ("net.link.get", r#"["lo", "host"]"#),
            ("net.link.get", r#"["veer-nosuch0"]"#),
            ("net.link.get", "[]"),
            ("net.link.get", r#"["bad/name"]"#),
            ("net.link.list", "[]"),
            ("net.link.getOffloads", r#"["lo"]"#),
            ("net.link.getOffloads", r#"["veer-nosuch0"]"#),
        ] {
            let payload = format!(r#"{{"method": "{method}", "args": {args}}}"#);
            let worker = h.query("host_call", &payload).unwrap_or_else(|err| panic!("{method}{args} through the worker: {err:#}"));
            let arguments: Vec<GoValue> = json::from_slice(args.as_bytes()).unwrap();
            let want = match host.call_plugin_host_method(method, arguments) {
                Ok((value, _)) => json::marshal(&GoValue::Object([("value".to_string(), value)].into_iter().collect())).unwrap(),
                Err(err) => json::marshal(&GoValue::Object(
                    [("error".to_string(), GoValue::String(crate::plugin_host_runtime::bounded_plugin_host_error(&format!("{err:#}"))))].into_iter().collect(),
                ))
                .unwrap(),
            };
            let mut got: serde_json::Value = serde_json::from_str(&worker).unwrap();
            let mut expected: serde_json::Value = serde_json::from_slice(&want).unwrap();
            scrub(&mut got);
            scrub(&mut expected);
            assert_eq!(got, expected, "{method}{args}:
 worker {worker}
 host   {}", String::from_utf8_lossy(&want));
        }
        for method in ["net.link.get", "net.link.list", "net.link.getOffloads"] {
            assert_eq!(h.rt.native_host_call_count("native_echo", method), 0, "{method} reached the host; the worker should serve it");
        }
    }

    /// The L2 and UDP part of Go TestNativePluginLocalCallsMatchHost: with
    /// the host's own transports the worker serves net.l2.* and net.udp.*
    /// itself, with the host's argument checks, error texts and results.
    #[test]
    fn native_plugin_local_l2_udp_calls_match_host() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let host = crate::plugin_control_runtime::test_support::runtime_test_host(&h.rt, &h.plugin, false);
        for (method, args) in [
            ("net.l2.send", r#"[{}]"#),
            ("net.l2.send", r#"["text"]"#),
            ("net.l2.send", r#"[{"interface": "veer-nosuch0", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff"}]"#),
            ("net.l2.send", r#"[{"interface": "lo", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff"}]"#),
            ("net.l2.send", r#"[{"interface": "lo", "ethertype": 0, "dst_mac": "ff:ff:ff:ff:ff:ff"}]"#),
            ("net.l2.send", r#"[{"interface": "lo", "ethertype": "0x88b5", "dst_mac": "zz"}]"#),
            ("net.l2.send", r#"[{"interface": "lo", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff", "payload": "abc"}]"#),
            ("net.l2.recv", r#"[{"interface": "lo", "ethertype": "0x88b5", "timeout_ms": 20}]"#),
            ("net.l2.recv", r#"[{"interface": "lo", "ethertype": "0x88b5", "timeout_ms": 0}]"#),
            ("net.l2.recv", r#"[{"interface": "lo", "ethertype": "0x8863", "pppoe_code": 300}]"#),
            ("net.l2.recvMany", r#"[{"interface": "lo", "ethertype": "0x88b5", "timeout_ms": 20}]"#),
            ("net.l2.recvMany", r#"[{"interface": "lo", "ethertype": "0x88b5", "max_frames": 65}]"#),
            ("net.l2.exchange", r#"[{"interface": "lo", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff", "src_mac": "02:00:00:00:00:01", "recv_ethertype": "x"}]"#),
            ("net.l2.exchangeMany", r#"[{"interface": "veer-nosuch0", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff"}]"#),
            ("net.udp.send", r#"[{"interface": "lo", "remote_port": 9}]"#),
            ("net.udp.send", r#"[{"interface": "lo", "remote_ip": "10.0.0.1", "remote_port": 9}]"#),
            ("net.udp.send", r#"[{"interface": "eth9", "remote_ip": "127.0.0.1", "remote_port": 9}]"#),
            ("net.udp.send", r#"[{"interface": "lo", "remote_ip": "127.0.0.1", "remote_port": 70000}]"#),
            ("net.udp.send", r#"[{"interface": "lo", "remote_ip": "127.0.0.1", "remote_port": 9, "timeout_ms": 0}]"#),
            ("net.udp.recv", r#"[{"interface": "lo"}]"#),
            ("net.udp.recv", r#"[{"interface": "lo", "local_port": 40391, "timeout_ms": 20}]"#),
            ("net.udp.recv", r#"[{"interface": "lo", "local_port": 40391, "max_bytes": 0}]"#),
            ("net.udp.exchange", r#"[{"interface": "lo", "remote_ip": "127.0.0.1", "remote_port": 9, "timeout_ms": 20}]"#),
        ] {
            let payload = format!(r#"{{"method": "{method}", "args": {args}}}"#);
            let worker = h.query("host_call", &payload).unwrap_or_else(|err| panic!("{method}{args} through the worker: {err:#}"));
            let arguments: Vec<GoValue> = json::from_slice(args.as_bytes()).unwrap();
            let want = match host.call_plugin_host_method(method, arguments) {
                Ok((value, _)) => json::marshal(&GoValue::Object([("value".to_string(), value)].into_iter().collect())).unwrap(),
                Err(err) => json::marshal(&GoValue::Object(
                    [("error".to_string(), GoValue::String(crate::plugin_host_runtime::bounded_plugin_host_error(&format!("{err:#}"))))].into_iter().collect(),
                ))
                .unwrap(),
            };
            let got: serde_json::Value = serde_json::from_str(&worker).unwrap();
            let expected: serde_json::Value = serde_json::from_slice(&want).unwrap();
            assert_eq!(got, expected, "{method}{args}:\n worker {worker}\n host   {}", String::from_utf8_lossy(&want));
        }
        for method in ["net.l2.send", "net.l2.recv", "net.l2.recvMany", "net.l2.exchange", "net.l2.exchangeMany", "net.udp.send", "net.udp.recv", "net.udp.exchange"] {
            assert_eq!(h.rt.native_host_call_count("native_echo", method), 0, "{method} reached the host; the worker should serve it");
        }
    }

    /// Go TestNativePluginLocalL2FramesMatchHost: frames over a veth pair;
    /// the worker's net.l2.recv reports a frame exactly as the host's does,
    /// and the host receives what the worker's net.l2.send puts on the
    /// wire.
    #[test]
    #[ignore = "root: a veth pair and raw frames (run in the test box's namespace wrapper)"]
    fn root_native_plugin_local_l2_frames_match_host() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let host = crate::plugin_control_runtime::test_support::runtime_test_host(&h.rt, &h.plugin, false);
        let (a, b) = (format!("veerl2a{}", std::process::id() % 1000), format!("veerl2b{}", std::process::id() % 1000));
        let ip = |args: &[&str]| {
            let out = std::process::Command::new("ip").args(args).output().unwrap();
            assert!(out.status.success(), "ip {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        let _ = std::process::Command::new("ip").args(["link", "del", &a]).output();
        ip(&["link", "add", &a, "type", "veth", "peer", "name", &b]);
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::process::Command::new("ip").args(["link", "del", &self.0]).output();
            }
        }
        let _cleanup = Cleanup(a.clone());
        for name in [&a, &b] {
            ip(&["link", "set", name, "up"]);
        }
        let transport = crate::plugin_control_l2::new_plugin_control_l2_transport();
        let send_later = |payload: u8| {
            let transport = transport.clone();
            let a = a.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                let _ = transport.send(&crate::plugin_control_l2::PluginControlL2SendRequest {
                    interface: a,
                    ether_type: 0x88b5,
                    dst_mac: [0xff; 6],
                    payload: vec![payload, 2, 3],
                    ..Default::default()
                });
            })
        };
        let recv_request = format!(r#"{{"interface": "{b}", "ethertype": "0x88b5", "timeout_ms": 2000}}"#);
        let sender = send_later(1);
        let worker = h.query("host_call", &format!(r#"{{"method": "net.l2.recv", "args": [{recv_request}]}}"#)).unwrap();
        sender.join().unwrap();
        let sender = send_later(1);
        let arguments: Vec<GoValue> = json::from_slice(format!("[{recv_request}]").as_bytes()).unwrap();
        let (value, _) = host.call_plugin_host_method("net.l2.recv", arguments).unwrap();
        sender.join().unwrap();
        let host_json = String::from_utf8(json::marshal(&GoValue::Object([("value".to_string(), value)].into_iter().collect())).unwrap()).unwrap();
        assert!(worker == host_json && worker.contains(r#""payload_hex":"010203""#), "net.l2.recv:\n worker {worker}\n host   {host_json}");

        let receiver = {
            let transport = transport.clone();
            let a = a.clone();
            std::thread::spawn(move || {
                transport.recv(&crate::plugin_control_l2::PluginControlL2RecvRequest { interface: a, ether_type: 0x88b5, timeout: Duration::from_secs(2), max_bytes: 2048, ..Default::default() })
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        h.query("host_call", &format!(r#"{{"method": "net.l2.send", "args": [{{"interface": "{b}", "ethertype": "0x88b5", "dst_mac": "ff:ff:ff:ff:ff:ff", "payload": "0a0b"}}]}}"#)).unwrap();
        let frame = receiver.join().unwrap().expect("the host did not receive the worker's frame");
        assert_eq!(frame.payload, [0x0a, 0x0b]);
    }

    /// Go TestNativePluginLocalUDPMatchesHost: one datagram on the loopback
    /// through the worker and one through the host read the same.
    #[test]
    fn native_plugin_local_udp_matches_host() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let host = crate::plugin_control_runtime::test_support::runtime_test_host(&h.rt, &h.plugin, false);
        let sender = std::net::UdpSocket::bind("127.0.0.1:40392").unwrap();
        let send_later = || {
            let sender = sender.try_clone().unwrap();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                let _ = sender.send_to(&[1, 2, 3], "127.0.0.1:40393");
            })
        };
        let request = r#"{"interface": "lo", "local_ip": "127.0.0.1", "local_port": 40393, "timeout_ms": 2000}"#;
        let later = send_later();
        let worker = h.query("host_call", &format!(r#"{{"method": "net.udp.recv", "args": [{request}]}}"#)).unwrap();
        later.join().unwrap();
        let later = send_later();
        let arguments: Vec<GoValue> = json::from_slice(format!("[{request}]").as_bytes()).unwrap();
        let (value, _) = host.call_plugin_host_method("net.udp.recv", arguments).unwrap();
        later.join().unwrap();
        let host_json = String::from_utf8(json::marshal(&GoValue::Object([("value".to_string(), value)].into_iter().collect())).unwrap()).unwrap();
        assert!(worker == host_json && worker.contains(r#""remote_addr":"127.0.0.1:40392""#), "net.udp.recv:\n worker {worker}\n host   {host_json}");
        // A send reports the same shape, apart from the kernel's source port.
        let worker = h.query("host_call", r#"{"method": "net.udp.send", "args": [{"interface": "lo", "remote_ip": "127.0.0.1", "remote_port": 40392, "payload": "0a"}]}"#).unwrap();
        assert!(worker.contains(r#""bytes":1"#) && worker.contains(r#""remote_addr":"127.0.0.1:40392""#) && worker.contains(r#""local_ip":"0.0.0.0""#), "net.udp.send through the worker = {worker}");
        sender.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = sender.recv_from(&mut buf).expect("the worker's datagram did not arrive");
        assert!(n == 1 && buf[0] == 0x0a);
    }

    /// Go TestNativePluginQueryAndHostCalls.
    #[test]
    fn native_plugin_query_and_host_calls() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let echo = h.query("echo", r#"{"x":1}"#).unwrap_or_else(|err| panic!("echo query error = {err:#}"));
        assert!(echo.contains(r#""echo":{"x":1}"#) && echo.contains(r#""handler":"onAction""#), "echo result = {echo}");
        let kv = h.query("kv", r#"{"stored":true}"#).unwrap_or_else(|err| panic!("kv query error = {err:#}"));
        assert!(kv.contains(r#""data":{"stored":true}"#), "kv round trip = {kv}");
        assert_eq!(h.kv("value"), r#"{"stored":true}"#);
    }

    /// Go TestNativePluginReconcileReachesInstance.
    #[test]
    fn native_plugin_reconcile_reaches_instance() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        wait_for("reconcile", || !h.kv("reconciles").is_empty());
    }

    /// Go TestNativePluginHandlerErrors.
    #[test]
    fn native_plugin_handler_errors() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let err = h.apply("fail", "{}").unwrap_err();
        assert!(format!("{err:#}").contains("on purpose"), "fail action error = {err:#}");
        let err = h.apply("host_error", "{}").unwrap_err();
        assert!(format!("{err:#}").contains("no.such.method"), "host_error action error = {err:#}");
        let value = h.query("call_from_thread", "{}").unwrap();
        assert!(value.contains("dispatch thread"), "call_from_thread result = {value}");
    }

    /// Go TestNativePluginPanicRestartsInstance.
    #[test]
    fn native_plugin_panic_restarts_instance() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let err = h.apply("panic", "{}").unwrap_err();
        assert!(format!("{err:#}").contains("panicked"), "panic action error = {err:#}");
        wait_for("instance restart", || h.query("echo", "{}").is_ok());
    }

    /// Go TestNativePluginCrashDemotesSharedPlugin.
    #[test]
    fn native_plugin_crash_demotes_shared_plugin() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.query("echo", "{}").unwrap_or_else(|err| panic!("echo before crash error = {err:#}"));
        let err = h.apply("crash", "{}").unwrap_err();
        assert!(crate::plugin_host_runtime::plugin_host_fatal_error(&err), "crash action error = {err:#}, want a worker exit");
        let pool = h.rt.ext.native_pool.clone().unwrap();
        assert!(!pool.demotion_reason("native_echo").is_empty(), "crashing plugin was not demoted");
        wait_for("dedicated worker", || h.query("echo", "{}").is_ok());
        let states = pool.snapshot();
        assert!(states.len() == 1 && states[0].group == "dedicated:native_echo", "workers after demotion = {states:?}");
        let isolation = h.rt.plugin_host_isolation_snapshot("native_echo");
        assert!(isolation.enabled && isolation.process_count == 1 && isolation.restart_count >= 1 && isolation.pids.len() == 1, "{isolation:?}");
    }

    /// Go TestNativePluginTimeoutKillsWorker.
    #[test]
    fn native_plugin_timeout_kills_worker() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        h.rt.set_execution_timeout(Duration::from_millis(300));
        let started = Instant::now();
        let err = h.apply("sleep", r#"{"ms":5000}"#).unwrap_err();
        assert!(format!("{err:#}").contains("timed out"), "sleep action error = {err:#}, want a timeout");
        assert!(started.elapsed() < Duration::from_secs(3), "timeout took {:?}", started.elapsed());
        wait_for("worker restart", || h.query("echo", "{}").is_ok());
    }

    /// Go TestNativePluginPostDeliversWake.
    #[test]
    fn native_plugin_post_delivers_wake() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.apply("post", r#"{"n":7}"#).unwrap_or_else(|err| panic!("post action error = {err:#}"));
        wait_for("wake", || h.kv("woke") == r#"{"n":7}"#);
    }

    /// Go TestNativePluginDispatchRunsOnItsOwnInstance: worker.dispatch work
    /// runs on an instance of its own, so the plugin's queue keeps serving.
    #[test]
    fn native_plugin_dispatch_runs_on_its_own_instance() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.apply("dispatch", r#"{"ms":1500}"#).unwrap_or_else(|err| panic!("dispatch action error = {err:#}"));
        let started = Instant::now();
        h.query("echo", "{}").unwrap_or_else(|err| panic!("echo during dispatched work: {err:#}"));
        assert!(started.elapsed() < Duration::from_secs(1), "echo waited {:?} behind the dispatched work", started.elapsed());
        assert!(h.kv("slow_done").is_empty(), "dispatched work finished before it could have");
        wait_for("dispatched work", || h.kv("slow_done") == "true");
    }

    /// Go TestNativePluginTimerFires.
    #[test]
    fn native_plugin_timer_fires() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.apply("timer", r#"{"ms":20}"#).unwrap_or_else(|err| panic!("timer action error = {err:#}"));
        wait_for("timer", || h.kv("timer") == r#""echo_timer""#);
    }

    /// A worker timer (timer.local) fires onLocalTimer in the worker, which
    /// refuses host methods there and hands work to the host with a wake.
    #[test]
    fn native_plugin_worker_timer_fires_in_the_worker() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let set = h.query("host_call", r#"{"method": "timer.local.setTimeout", "args": ["echo_local", 20, {"n": 3}]}"#).unwrap();
        assert!(!set.contains("error"), "timer.local.setTimeout = {set}");
        wait_for("local timer wake", || h.kv("woke").contains("echo_local"));
        let woke: serde_json::Value = serde_json::from_str(&h.kv("woke")).unwrap();
        assert_eq!(woke["local"], true, "{woke}");
        assert_eq!(woke["payload"], serde_json::json!({"n": 3}), "{woke}");
        let denied = woke["denied"].as_str().unwrap_or_default();
        assert!(denied.contains("onLocalTimer"), "kv.set in onLocalTimer = {denied:?}, want a refusal");
        assert!(h.kv("timer").is_empty(), "kv.set ran in onLocalTimer");
        // An interval keeps firing until it is cleared; the host knows
        // nothing of it.
        h.query("host_call", r#"{"method": "timer.local.setInterval", "args": ["echo_every", 1000, {}]}"#).unwrap();
        let listed = h.query("host_call", r#"{"method": "timer.local.list", "args": []}"#).unwrap();
        assert!(listed.contains("echo_every") && !listed.contains("echo_local"), "timer.local.list = {listed}");
        let host_list = h.query("host_call", r#"{"method": "timer.list", "args": []}"#).unwrap();
        assert!(!host_list.contains("echo_every"), "timer.list = {host_list}");
        h.query("host_call", r#"{"method": "timer.local.clear", "args": ["echo_every"]}"#).unwrap();
        let listed = h.query("host_call", r#"{"method": "timer.local.list", "args": []}"#).unwrap();
        assert!(!listed.contains("echo_every"), "after clear: {listed}");
    }

    /// A worker timer that takes longer than its interval (a keepalive that
    /// waits for an answer) is due again at once: the host is served in
    /// between, and so is the timer while the host has one message after
    /// another.
    #[test]
    fn a_worker_timer_that_is_always_due_leaves_the_host_its_turn() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.rt.set_execution_timeout(Duration::from_secs(5));
        h.query("host_call", r#"{"method": "timer.local.setInterval", "args": ["echo_slow", 10, {"ms": 40}]}"#).unwrap();
        wait_for("the first tick", || h.kv("woke").contains("echo_slow"));
        for round in 0..5 {
            h.query("echo", "{}").unwrap_or_else(|err| panic!("echo {round} behind the worker timer: {err:#}"));
        }
        h.query("host_call", r#"{"method": "timer.local.clear", "args": ["echo_slow"]}"#).unwrap();
        h.query("host_call", r#"{"method": "timer.local.setInterval", "args": ["echo_busy", 10, {"ms": 40}]}"#).unwrap();
        let started = Instant::now();
        while !h.kv("woke").contains("echo_busy") {
            assert!(started.elapsed() < Duration::from_secs(5), "no tick while the host has messages");
            h.query("echo", "{}").unwrap_or_else(|err| panic!("echo between the ticks: {err:#}"));
        }
        h.query("host_call", r#"{"method": "timer.local.clear", "args": ["echo_busy"]}"#).unwrap();
    }

    /// Several worker timers that are due at the same time do not run one
    /// after the other while the host waits.
    #[test]
    fn the_host_gets_its_turn_between_two_worker_timers() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        h.query("echo", "{}").unwrap();
        h.rt.set_execution_timeout(Duration::from_secs(2));
        for n in 0..8 {
            let args = format!(r#"{{"method": "timer.local.setTimeout", "args": ["echo_{n}", 300, {{"ms": 500}}]}}"#);
            h.query("host_call", &args).unwrap();
        }
        wait_for("the first timer", || h.kv("woke").contains("echo_0"));
        h.query("echo", "{}").unwrap_or_else(|err| panic!("echo behind eight worker timers: {err:#}"));
        assert!(!h.kv("woke").contains("echo_7"), "the timers ran before the host's message");
    }

    /// The PID of the worker that runs the echo plugin (0 when none does).
    fn echo_worker_pid(h: &EchoHarness) -> i64 {
        let pool = h.rt.ext.native_pool.clone().unwrap();
        pool.snapshot().into_iter().find(|state| state.plugins.iter().any(|plugin| plugin == "native_echo")).map(|state| state.pid).unwrap_or(0)
    }

    fn kill_worker(pid: i64) {
        assert!(pid > 0, "no worker to kill");
        let status = std::process::Command::new("kill").args(["-9", &pid.to_string()]).status().expect("run kill");
        assert!(status.success(), "kill -9 {pid}: {status}");
    }

    /// The start times the echo plugin recorded in its directory.
    fn echo_starts(h: &EchoHarness) -> Vec<u64> {
        let data = std::fs::read_to_string(std::path::Path::new(&h.plugin.root_dir).join("starts")).unwrap_or_default();
        data.lines().filter_map(|line| line.trim().parse().ok()).collect()
    }

    /// Waits for the activation reconcile; the PID of the worker it ran in.
    fn wait_for_reconcile(h: &EchoHarness) -> i64 {
        wait_for("reconcile", || !h.kv("reconcile_pid").is_empty());
        let pid = echo_worker_pid(h);
        assert_eq!(h.kv("reconcile_pid"), pid.to_string(), "the reconcile ran outside the plugin's worker");
        pid
    }

    /// A dedicated worker killed from outside while the plugin is idle comes
    /// back by itself: a new worker, the plugin's reconcile run in it, the
    /// restart counted, and no handler asked for any of it.
    #[test]
    fn native_plugin_dedicated_worker_killed_while_idle_comes_back_by_itself() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let killed_pid = wait_for_reconcile(&h);
        let restarts = h.rt.plugin_host_isolation_snapshot("native_echo").restart_count;
        let killed = Instant::now();
        kill_worker(killed_pid);
        wait_for("the reconcile in a new worker", || {
            let pid = h.kv("reconcile_pid");
            !pid.is_empty() && pid != killed_pid.to_string()
        });
        eprintln!("plugin reconciled in a new worker {:?} after the kill", killed.elapsed());
        let states = h.rt.ext.native_pool.clone().unwrap().snapshot();
        assert!(
            states.len() == 1 && states[0].group == "dedicated:native_echo" && states[0].pid.to_string() == h.kv("reconcile_pid"),
            "workers after the restart = {states:?}, reconcile_pid = {}",
            h.kv("reconcile_pid")
        );
        let isolation = h.rt.plugin_host_isolation_snapshot("native_echo");
        assert_eq!(isolation.restart_count, restarts + 1, "{isolation:?}");
        assert!(isolation.last_error.contains("plugin worker dedicated:native_echo"), "{isolation:?}");
        h.query("echo", "{}").unwrap_or_else(|err| panic!("echo after the restart: {err:#}"));
    }

    /// A dedicated worker killed again each time the plugin is back is
    /// started after a longer wait each time (0.25, 0.5 and 1 s): the
    /// reconcile that succeeds in between does not make the restarts fast
    /// again.
    #[test]
    fn native_plugin_dedicated_worker_killed_again_and_again_comes_back_more_slowly() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let mut pid = wait_for_reconcile(&h).to_string();
        let mut took = Vec::new();
        for _ in 0..3 {
            let killed = Instant::now();
            kill_worker(pid.parse().unwrap());
            wait_for("the reconcile in a new worker", || {
                let now = h.kv("reconcile_pid");
                !now.is_empty() && now != pid
            });
            took.push(killed.elapsed());
            pid = h.kv("reconcile_pid");
        }
        eprintln!("plugin reconciled in a new worker {took:?} after each kill");
        assert!(took[0] < Duration::from_millis(480), "first restart took {:?}", took[0]);
        assert!(took[1] >= Duration::from_millis(480) && took[1] < Duration::from_millis(980), "second restart took {:?}", took[1]);
        assert!(took[2] >= Duration::from_millis(980), "third restart took {:?}", took[2]);
        assert_eq!(h.rt.plugin_host_isolation_snapshot("native_echo").restart_count, 3);
    }

    /// A dedicated worker the host stopped because a handler of the plugin
    /// timed out comes back by itself as well: a new worker and the
    /// plugin's reconcile in it, with no handler asking for it.
    #[test]
    fn native_plugin_dedicated_worker_stopped_for_a_timeout_comes_back_by_itself() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let stopped_pid = wait_for_reconcile(&h).to_string();
        h.rt.set_execution_timeout(Duration::from_millis(300));
        let err = h.apply("sleep", r#"{"ms":5000}"#).unwrap_err();
        assert!(format!("{err:#}").contains("timed out"), "sleep action error = {err:#}, want a timeout");
        h.rt.set_execution_timeout(Duration::from_secs(30));
        wait_for("the reconcile in a new worker", || {
            let pid = h.kv("reconcile_pid");
            !pid.is_empty() && pid != stopped_pid
        });
        let states = h.rt.ext.native_pool.clone().unwrap().snapshot();
        assert!(
            states.len() == 1 && states[0].group == "dedicated:native_echo" && states[0].pid.to_string() == h.kv("reconcile_pid"),
            "workers after the restart = {states:?}, reconcile_pid = {}",
            h.kv("reconcile_pid")
        );
    }

    /// The same kill on a shared worker starts nothing by itself; the next
    /// handler starts a new worker.
    #[test]
    fn native_plugin_shared_worker_killed_while_idle_waits_for_the_next_handler() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let killed_pid = wait_for_reconcile(&h);
        let starts = echo_starts(&h).len();
        kill_worker(killed_pid);
        std::thread::sleep(Duration::from_millis(1500));
        let pool = h.rt.ext.native_pool.clone().unwrap();
        assert!(pool.snapshot().is_empty(), "workers without a handler = {:?}", pool.snapshot());
        assert_eq!(echo_starts(&h).len(), starts, "the plugin was started again without a handler");
        assert_eq!(h.kv("reconcile_pid"), killed_pid.to_string());
        assert_eq!(h.rt.plugin_host_isolation_snapshot("native_echo").restart_count, 0);
        wait_for("a worker for the next handler", || h.query("echo", "{}").is_ok());
    }

    /// A handler cut off half way, by the end of the shared worker or by a
    /// panic, is followed by the plugin's reconcile without another handler
    /// asking for it, once.
    #[test]
    fn native_plugin_handler_cut_off_in_a_shared_worker_is_followed_by_a_reconcile() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let first_pid = wait_for_reconcile(&h).to_string();
        // The first action may load the plugin anew, for the whole catalog.
        h.query("echo", "{}").unwrap();
        let starts = echo_starts(&h).len();
        h.apply("panic", "{}").unwrap_err();
        wait_for("an instance after the panic", || echo_starts(&h).len() > starts);
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(echo_starts(&h).len(), starts + 1);
        assert_eq!(h.kv("reconcile_pid"), first_pid, "a panic ends the instance, not the worker");

        h.apply("crash", "{}").unwrap_err();
        wait_for("the reconcile in a new worker", || h.kv("reconcile_pid") != first_pid);
        assert_eq!(h.kv("reconcile_pid"), echo_worker_pid(&h).to_string());
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(echo_starts(&h).len(), starts + 2);
        h.query("echo", "{}").unwrap_or_else(|err| panic!("echo after the restart: {err:#}"));
    }

    /// A dedicated plugin disabled while its restart waits, as one that keeps
    /// crashing is, runs its deactivate handler all the same, in an instance
    /// started for that alone, and stays down.
    #[test]
    fn native_plugin_disabled_after_its_dedicated_worker_died_is_deactivated_and_stays_down() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let killed_pid = wait_for_reconcile(&h);
        let starts = echo_starts(&h).len();
        let vm = h.rt.mu.lock().control_vms.as_ref().and_then(|vms| vms.get("native_echo")).cloned().expect("the plugin has a control VM");
        for _ in 0..6 {
            vm.note_plugin_host_failure(Some(&anyhow!("failed before")));
        }
        kill_worker(killed_pid);
        let pool = h.rt.ext.native_pool.clone().unwrap();
        wait_for("the end of the worker", || pool.snapshot().is_empty());
        assert!(vm.plugin_host_restart_wait(Instant::now()) > Duration::from_secs(5), "the restart does not wait");
        h.rt.reconcile_catalog(&crate::model::PluginCatalog::default());
        assert_eq!(h.kv("deactivated"), "true");
        std::thread::sleep(Duration::from_millis(1500));
        assert!(pool.snapshot().iter().all(|worker| worker.plugins.is_empty()), "workers after the disable = {:?}", pool.snapshot());
        assert_eq!(echo_starts(&h).len(), starts + 1, "the disabled plugin was started again");
        assert_eq!(h.kv("reconcile_pid"), killed_pid.to_string());
    }

    /// Page queries that arrive while the plugin is being disabled do not
    /// take its deactivate handler away.
    #[test]
    fn native_plugin_disabled_under_page_queries_is_deactivated() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        wait_for_reconcile(&h);
        veer_store::set_plugin_enabled(&h.db.db, "native_echo", false).unwrap();
        let err = h.query("echo", "{}").expect_err("a query of a disabled plugin");
        assert!(crate::plugin_control_runtime::is_plugin_control_disabled_by_state(&err), "{err:#}");
        assert_eq!(h.kv("deactivated"), "");
        h.rt.reconcile_catalog(&crate::model::PluginCatalog::default());
        assert_eq!(h.kv("deactivated"), "true");
        let pool = h.rt.ext.native_pool.clone().unwrap();
        assert!(pool.snapshot().iter().all(|worker| worker.plugins.is_empty()), "workers after the disable = {:?}", pool.snapshot());
    }

    /// An unloaded dedicated plugin is not brought back when its worker,
    /// which stays up with no plugin in it, exits.
    #[test]
    fn native_plugin_unloaded_from_its_dedicated_worker_is_not_brought_back() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let pid = wait_for_reconcile(&h);
        h.rt.reconcile_catalog(&crate::model::PluginCatalog::default());
        wait_for("the deactivate handler", || h.kv("deactivated") == "true");
        let pool = h.rt.ext.native_pool.clone().unwrap();
        let workers = pool.snapshot();
        assert!(workers.len() == 1 && workers[0].pid == pid && workers[0].plugins.is_empty(), "workers after the unload = {workers:?}");
        let starts = echo_starts(&h).len();
        kill_worker(pid);
        std::thread::sleep(Duration::from_millis(1500));
        assert!(pool.snapshot().is_empty(), "workers after the kill = {:?}", pool.snapshot());
        assert_eq!(echo_starts(&h).len(), starts, "the unloaded plugin was started again");
        assert_eq!(h.kv("reconcile_pid"), pid.to_string());
    }

    /// A dedicated plugin whose worker dies on every start is retried with
    /// growing gaps (the restart backoff), not in a loop.
    #[test]
    fn native_plugin_dedicated_worker_dying_on_every_start_is_retried_with_growing_gaps() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let killed_pid = wait_for_reconcile(&h);
        let before = echo_starts(&h).len();
        std::fs::write(std::path::Path::new(&h.plugin.root_dir).join("crash_on_start"), "").unwrap();
        kill_worker(killed_pid);
        // Attempts at about 0.25, 1.25 and 5.25 s (the backoff counts both
        // the failed start and the failed reconcile), the next at about 21 s.
        std::thread::sleep(Duration::from_secs(7));
        let attempts: Vec<u64> = echo_starts(&h)[before..].to_vec();
        assert!((2..=4).contains(&attempts.len()), "{} start attempts in 7 s: {attempts:?}", attempts.len());
        let gaps: Vec<u64> = attempts.windows(2).map(|pair| pair[1].saturating_sub(pair[0])).collect();
        assert!(gaps[0] >= 500, "attempts {gaps:?} ms apart");
        if gaps.len() > 1 {
            assert!(gaps[1] > gaps[0], "attempts {gaps:?} ms apart, want growing gaps");
        }
        assert_eq!(h.kv("reconcile_pid"), killed_pid.to_string(), "a crashing start reconciled");
        let isolation = h.rt.plugin_host_isolation_snapshot("native_echo");
        assert!(!isolation.restart_backoff_until.is_empty(), "{isolation:?}");
    }

    /// Go TestNativePluginMessageLatency.
    #[test]
    fn native_plugin_message_latency() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        for _ in 0..50 {
            h.query("echo", "{}").unwrap();
        }
        const ROUNDS: u32 = 2000;
        let started = Instant::now();
        for _ in 0..ROUNDS {
            h.query("echo", r#"{"i":1}"#).unwrap();
        }
        let per_message = started.elapsed() / ROUNDS;
        let started = Instant::now();
        for _ in 0..ROUNDS / 4 {
            h.query("kv", r#"{"i":1}"#).unwrap();
        }
        let per_kv = started.elapsed() / (ROUNDS / 4);
        eprintln!("native message round trip: {per_message:?}; with kv.set+kv.get: {per_kv:?}");
    }

    /// Go TestNativePluginEventLatency: `resource.changed` events reach the
    /// echo plugin's `onCount` one at a time and in bursts (a burst goes
    /// out in batches of up to 64 per message).
    #[test]
    fn native_plugin_event_latency() {
        let Some(h) = new_native_echo_harness("shared") else { return };
        let count = || -> u64 {
            let value = h.query("count", "{}").unwrap_or_else(|err| panic!("count: {err:#}"));
            value.parse::<f64>().unwrap_or_else(|_| panic!("count result {value}")) as u64
        };
        let resource = h.plugin.resources[0].clone();
        let sub = || h.rt.plugin_event_subscriptions("native_echo").into_iter().next();
        wait_for("subscription", || sub().is_some());
        let _ = count();
        let sub = sub().unwrap();
        let delivered = || sub.delivered.load(std::sync::atomic::Ordering::SeqCst);
        let worker_pid = h.rt.ext.native_pool.as_ref().unwrap().snapshot().last().map(|state| state.pid).unwrap_or(0);
        let cpu = || -> Duration {
            let ticks = |path: String| -> u64 {
                let Ok(data) = std::fs::read_to_string(path) else { return 0 };
                let Some(end) = data.rfind(')') else { return 0 };
                let fields: Vec<&str> = data[end + 2..].split_whitespace().collect();
                if fields.len() > 12 {
                    fields[11].parse::<u64>().unwrap_or(0) + fields[12].parse::<u64>().unwrap_or(0)
                } else {
                    0
                }
            };
            Duration::from_millis((ticks("/proc/self/stat".to_string()) + ticks(format!("/proc/{worker_pid}/stat"))) * 10)
        };
        let base = delivered();
        const SINGLE: u64 = 2000;
        let cpu_before = cpu();
        let started = Instant::now();
        for i in 0..SINGLE {
            let target = base + i + 1;
            crate::plugin_control_events::publish_plugin_resource_changed(Some(&h.rt), "native_echo", &h.plugin, &resource, "update", "k");
            let deadline = Instant::now() + Duration::from_secs(5);
            while delivered() < target {
                assert!(Instant::now() < deadline, "event {i} was not delivered; errors={}", sub.errors.load(std::sync::atomic::Ordering::SeqCst));
                std::thread::sleep(Duration::from_micros(5));
            }
        }
        let per_event = started.elapsed() / SINGLE as u32;
        let cpu_single = (cpu() - cpu_before) / SINGLE as u32;
        const ROUNDS: u64 = 20;
        const BURST: u64 = 200;
        let cpu_before = cpu();
        let started = Instant::now();
        for _ in 0..ROUNDS {
            let base = delivered();
            for _ in 0..BURST {
                crate::plugin_control_events::publish_plugin_resource_changed(Some(&h.rt), "native_echo", &h.plugin, &resource, "update", "k");
            }
            wait_for("burst", || delivered() >= base + BURST);
        }
        let per_burst_event = started.elapsed() / (ROUNDS * BURST) as u32;
        let cpu_burst = (cpu() - cpu_before) / (ROUNDS * BURST) as u32;
        let got = count();
        assert!(got >= SINGLE + ROUNDS * BURST, "plugin counted {got} events, want at least {}", SINGLE + ROUNDS * BURST);
        eprintln!("native event delivery: one at a time {per_event:?} (CPU {cpu_single:?}); in bursts of {BURST} {per_burst_event:?} (CPU {cpu_burst:?}) per event");
    }

    /// Go TestNativePluginRawExchangeLatency.
    #[test]
    fn native_plugin_raw_exchange_latency() {
        let Some(h) = new_native_echo_harness("dedicated") else { return };
        let pool = h.rt.ext.native_pool.clone().unwrap();
        let instance = pool.load(&h.plugin, PluginNativeInstanceHooks::default(), Instant::now() + Duration::from_secs(10)).unwrap_or_else(|err| panic!("load: {err:#}"));
        let payload = br#"{"kind":"action","action":{"id":"echo"},"payload":{}}"#;
        let mut no_calls = |_: &str, _: &[u8]| (PLUGIN_NATIVE_STATUS_PERM, Vec::new());
        for _ in 0..100 {
            instance.exchange(PLUGIN_NATIVE_MSG_ACTION, "onAction", payload, &mut no_calls, Some(Instant::now() + Duration::from_secs(1))).unwrap();
        }
        const ROUNDS: u32 = 5000;
        let started = Instant::now();
        for _ in 0..ROUNDS {
            let (status, _) = instance.exchange(PLUGIN_NATIVE_MSG_ACTION, "onAction", payload, &mut no_calls, Some(Instant::now() + Duration::from_secs(1))).unwrap();
            assert_eq!(status, PLUGIN_NATIVE_STATUS_OK);
        }
        eprintln!("raw worker round trip: {:?}", started.elapsed() / ROUNDS);
        instance.unload(Instant::now() + Duration::from_secs(1));
    }

    /// Go TestPluginNativeWorkerServiceLaunch: the worker built into this
    /// binary, started the way the daemon does (from a memory file where
    /// the kernel allows it), its handshake, its name and command line, its
    /// cgroup and limits, and the cgroup removed after it stopped.
    #[test]
    #[ignore = "root: attaches the plugin worker cgroup"]
    fn root_plugin_native_worker_service_launch() {
        if !std::env::var(PLUGIN_NATIVE_WORKER_ENV).unwrap_or_default().is_empty() {
            eprintln!("skip: VEER_PLUGIN_WORKER replaces the embedded worker");
            return;
        }
        let executable = match crate::plugin_native_worker_embed::extract_embedded_plugin_native_worker() {
            Ok(path) => path,
            Err(err) => {
                eprintln!("skip: this binary carries no plugin worker for {:?}: {err:?}", plugin_native_host_triple());
                return;
            }
        };
        let cfg = Arc::new(Config::default());
        let pool = crate::plugin_native_worker::new_plugin_native_worker_pool(Some(cfg.clone()));
        let worker = pool.worker("shared", Instant::now() + crate::plugin_native_worker::PLUGIN_NATIVE_WORKER_START_TIMEOUT).unwrap_or_else(|err| panic!("start plugin worker from {executable}: {err:#}"));
        let pid = worker.pid();
        eprintln!("plugin worker {pid} started from {executable}");
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        assert_eq!(comm.trim(), "veer-plugins");
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        assert_eq!(cmdline, b"veer-plugin-worker\0shared\0");
        let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let member = format!("/veer-plugins-{}/worker-shared", std::process::id());
        if !cgroup.contains(&member) {
            if pool.limit_warned.load(std::sync::atomic::Ordering::SeqCst) {
                eprintln!("skip: cgroup controllers are not delegated to this environment; worker cgroup {:?}", cgroup.trim());
                pool.close();
                return;
            }
            panic!("plugin worker cgroup = {:?}, want {member}", cgroup.trim());
        }
        let root = crate::plugin_host_sandbox::plugin_host_cgroup_root_path().unwrap();
        let group = format!("{root}/veer-plugins-{}/worker-shared", std::process::id());
        let limits = crate::plugin_host_sandbox::plugin_host_resource_limits_from_config(Some(&cfg));
        for (file, want) in [
            ("memory.max", limits.memory_bytes.to_string()),
            ("pids.max", limits.pids.to_string()),
            ("cpu.max", format!("{} 100000", limits.cpu_percent * 1000)),
        ] {
            assert_eq!(std::fs::read_to_string(format!("{group}/{file}")).unwrap().trim(), want, "{file}");
        }
        pool.close();
        assert!(worker.done.wait_timeout(Duration::from_secs(3)), "plugin worker did not stop");
        wait_for("worker cgroup removal", || std::fs::metadata(&group).is_err());
    }
}
