//! Port of plugin_native_worker_methods_test.go and the pool's grouping
//! and worker-method gate.

use super::*;

/// The worker's method table, embedded at build time (the Go test read the
/// file from the checkout).
const WORKER_LOCAL_TABLE: &str = include_str!("../../../../sdk/native/worker/src/local/mod.rs");

/// Go TestPluginNativeWorkerMethodsMatchWorkerTable: the worker's method
/// table and PLUGIN_NATIVE_WORKER_METHODS describe the same set, and each
/// is a host control method.
#[test]
fn plugin_native_worker_methods_match_worker_table() {
    let pattern = regex::Regex::new(r#"(?m)^\s*"([a-zA-Z0-9.]+)" =>"#).unwrap();
    let mut table: Vec<String> = pattern.captures_iter(WORKER_LOCAL_TABLE).map(|captures| captures[1].to_string()).collect();
    table.sort();
    let mut want: Vec<String> = PLUGIN_NATIVE_WORKER_METHODS.iter().map(|method| method.to_string()).collect();
    want.sort();
    assert_eq!(table, want);
    for method in &want {
        assert!(crate::plugin_host_protocol::plugin_host_method_allowed(method), "{method} is served by the worker but is not a host control method");
    }
    assert_eq!(crate::plugin_sdk_contract::pending::PLUGIN_NATIVE_WORKER_METHODS, PLUGIN_NATIVE_WORKER_METHODS);
}

fn plugin(id: &str, worker: &str) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl { worker: worker.to_string(), ..Default::default() }));
    plugin
}

#[test]
fn worker_groups_and_demotion() {
    let pool = new_plugin_native_worker_pool(None);
    assert_eq!(pool.group_for(&plugin("a", "")), "shared");
    assert_eq!(pool.group_for(&plugin("a", "shared")), "shared");
    assert_eq!(pool.group_for(&plugin("a", "dedicated")), "dedicated:a");
    assert_eq!(pool.group_for(&plugin("a", "wan")), "group:wan");
    assert_eq!(pool.demotion_reason("a"), "");
    pool.demote("a", "its onAction handler timed out");
    pool.demote("a", "second reason is ignored");
    assert_eq!(pool.demotion_reason("a"), "its onAction handler timed out");
    assert_eq!(pool.group_for(&plugin("a", "wan")), "dedicated:a");
    assert!(pool.snapshot().is_empty());
}

#[test]
fn pool_load_without_a_library() {
    let pool = new_plugin_native_worker_pool(None);
    let err = pool.load(&plugin("nolib", ""), PluginNativeInstanceHooks::default(), Instant::now() + Duration::from_secs(1)).unwrap_err();
    if crate::plugin_native_manifest::plugin_native_host_triple().is_empty() {
        assert!(is_plugin_native_unsupported(&err), "{err:#}");
        assert_eq!(format!("{err:#}"), "native plugins are not supported on this platform");
    } else {
        assert_eq!(format!("{err:#}"), format!("plugin nolib has no native library for {}", crate::plugin_native_manifest::plugin_native_host_triple()));
    }
    pool.close();
    let mut with_library = plugin("lib", "");
    with_library.native_library_path = "/x/lib.so".into();
    let err = pool.load(&with_library, PluginNativeInstanceHooks::default(), Instant::now() + Duration::from_secs(1)).unwrap_err();
    assert!(crate::plugin_control_runtime::is_plugin_runtime_target_not_loaded(&err), "{err:#}");
}

/// A transport whose methods the worker may serve (Go's
/// `pluginWorkerReplaceable`) or not.
struct Udp(bool);

impl crate::plugin_control_runtime::pending::PluginControlUDPTransport for Udp {
    fn send(&self, _: &crate::plugin_control_runtime::pending::PluginControlUDPSendRequest) -> Result<crate::plugin_control_runtime::pending::PluginControlUDPResult> {
        unreachable!()
    }
    fn recv(&self, _: &crate::plugin_control_runtime::pending::PluginControlUDPRecvRequest) -> Result<crate::plugin_control_runtime::pending::PluginControlUDPDatagram> {
        unreachable!()
    }
    fn exchange(&self, _: &crate::plugin_control_runtime::pending::PluginControlUDPExchangeRequest) -> Result<crate::plugin_control_runtime::pending::PluginControlUDPDatagram> {
        unreachable!()
    }
    fn worker_can_replace(&self) -> bool {
        self.0
    }
}

/// Go `nativeWorkerLocalMethods`: test doubles keep their methods on the
/// host; the plain system transports let the worker serve them.
#[test]
fn worker_local_methods_follow_the_host_implementations() {
    let db = crate::plugin_control_runtime::test_support::open_test_db();
    let cfg = Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config::default()));
    let rt = crate::plugin_control_runtime::test_support::new_test_runtime(&db, &cfg);
    let names = |items: &[&str]| -> Vec<String> {
        let mut out: Vec<String> = items.iter().map(|item| item.to_string()).collect();
        out.sort();
        out
    };
    // Crypto, worker timers and handle map reads have no host state behind
    // them and are always the worker's.
    let crypto = [
        "crypto.md5",
        "crypto.randomBytes",
        "ebpf.mapGet",
        "ebpf.mapGetPerCPU",
        "timer.local.clear",
        "timer.local.list",
        "timer.local.setInterval",
        "timer.local.setTimeout",
    ];
    // The host's own net admin and its L2 and UDP transports let the worker
    // serve the link reads, L2 and UDP (on Linux; elsewhere they refuse
    // everything and the methods stay here).
    let linux = cfg!(target_os = "linux");
    let link_reads: &[&str] = if linux { &["net.link.get", "net.link.getOffloads", "net.link.list"] } else { &[] };
    let l2: &[&str] = if linux { &["net.l2.exchange", "net.l2.exchangeMany", "net.l2.recv", "net.l2.recvMany", "net.l2.send"] } else { &[] };
    let udp = ["net.udp.exchange", "net.udp.recv", "net.udp.send"];
    let system_udp: &[&str] = if linux { &udp } else { &[] };
    // The system ICMP transport's probes are socket calls (Linux only).
    let icmp: &[&str] = if linux { &["net.icmp.ping"] } else { &[] };
    assert_eq!(rt.native_worker_local_methods(), names(&[&crypto[..], link_reads, l2, system_udp, icmp].concat()));
    // A recording admin (a test double) keeps them on the host.
    *rt.ext.net_admin.lock() = Some(Arc::new(crate::plugin_control_net::test_support::PluginControlNetAdminTest::default()));
    assert_eq!(rt.native_worker_local_methods(), names(&[&crypto[..], l2, system_udp, icmp].concat()));
    *rt.ext.udp_transport.lock() = Some(Arc::new(Udp(false)));
    assert_eq!(rt.native_worker_local_methods(), names(&[&crypto[..], l2, icmp].concat()));
    *rt.ext.udp_transport.lock() = Some(Arc::new(Udp(true)));
    assert_eq!(rt.native_worker_local_methods(), names(&[&crypto[..], l2, &udp, icmp].concat()));
    // Without the system ICMP transport net.icmp.ping stays on the host.
    *rt.ext.icmp_transport.lock() = None;
    assert_eq!(rt.native_worker_local_methods(), names(&[&crypto[..], l2, &udp].concat()));
    rt.close_runtime().unwrap();
}

/// The worker arms PR_SET_PDEATHSIG(SIGKILL), which fires when the
/// *thread* that forked it ends (prctl(2)), not the process. A worker a
/// short-lived thread started (a plugin VM thread that stops, a blocking
/// pool thread) must outlive that thread. Needs VEER_PLUGIN_WORKER.
#[cfg(target_os = "linux")]
#[test]
fn worker_outlives_the_thread_that_started_it() {
    if std::env::var(PLUGIN_NATIVE_WORKER_ENV).unwrap_or_default().is_empty() {
        eprintln!("skip: VEER_PLUGIN_WORKER is required");
        return;
    }
    let pool = new_plugin_native_worker_pool(None);
    let starter = pool.clone();
    let worker = std::thread::spawn(move || starter.worker("dedicated:pdeathsig", Instant::now() + Duration::from_secs(10)))
        .join()
        .unwrap()
        .unwrap_or_else(|err| panic!("start worker: {err:#}"));
    std::thread::sleep(Duration::from_millis(500));
    assert!(worker.alive(), "the worker died with the thread that started it: {:#}", worker.failure());
    pool.close();
}
