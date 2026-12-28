//! Ports of plugin_control_test.go, plugin_host_capability_enforcement_test.go
//! and the runtime cases of plugin_runtime_test.go and plugin_host_test.go
//! that need only this group's code (JS test plugins through the test
//! engine, kv, timers, workers, crypto, logs, the eBPF map methods with a
//! fake controller, the phase and permission gates).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use veer_gocompat::json::{GoSlice, GoValue};

use super::pending::*;
use super::test_support::*;
use super::*;
use crate::model::{PluginControl, PluginNetAccess};
use crate::plugin_control_script::test_engine::run_test_js;
use crate::plugin_host_capabilities::{plugin_host_control_capability_table, PLUGIN_HOST_PHASE_REGISTRATION, PLUGIN_HOST_PHASE_RUNTIME};
use crate::plugin_manifest::pending::{PLUGIN_STABILITY_DEPRECATED, PLUGIN_STABILITY_LAB, PLUGIN_STABILITY_STABLE};

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn control_plugin(id: &str, permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.to_string();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: strings(permissions), ..Default::default() }));
    plugin
}

fn err_text(err: &anyhow::Error) -> String {
    format!("{err:#}")
}

// ---- plugin_control_test.go ----

/// Go TestPluginInterfacePatternMatches.
#[test]
fn plugin_interface_pattern_matches_cases() {
    let cases = [
        ("*", "eth0", true),
        ("eth0", "eth0", true),
        ("eth0", "eth1", false),
        ("eth*", "eth0", true),
        ("eth*", "xeth0", false),
        ("*0", "eth0", true),
        ("*0", "eth0x", false),
        ("veth*wan", "veth123wan", true),
        ("veth*wan", "veth123wan0", false),
        ("veth*wan", "xveth123wan", false),
        ("veer*wan*", "veer0wan1", true),
        ("veer*wan*", "wanveer0", false),
        ("br*lan*", "br0lan1", true),
        ("br*lan*", "br0", false),
    ];
    for (pattern, iface, want) in cases {
        assert_eq!(plugin_interface_pattern_matches(pattern, iface), want, "pluginInterfacePatternMatches({pattern:?}, {iface:?})");
    }
}

/// Go TestPluginControlHasNetAccessRequiresOperationAndPattern.
#[test]
fn plugin_control_has_net_access_requires_operation_and_pattern() {
    let mut plugin = control_plugin("", &[]);
    plugin.plugin_manifest__control.as_mut().unwrap().net_access = vec![
        PluginNetAccess { interfaces: strings(&["veer*", "wan*"]), operations: strings(&["link.create", "addr.write"]), ..Default::default() },
        PluginNetAccess { interfaces: strings(&["eth*"]), operations: strings(&["link.read"]), ..Default::default() },
    ]
    .into();
    assert!(plugin_control_has_net_access(&plugin, "link.create", "veerwan0"));
    assert!(plugin_control_has_net_access(&plugin, "addr.write", "wan0"));
    assert!(!plugin_control_has_net_access(&plugin, "link.delete", "veerwan0"));
    assert!(!plugin_control_has_net_access(&plugin, "link.create", "eth0"));
    assert!(plugin_control_has_any_net_access(&plugin, "link.read"));
    assert!(!plugin_control_has_any_net_access(&plugin, "route.write"));
}

/// Go TestPluginControlStabilityGate{AllowsSafeLabControl,AllowsPrivilegedLabByDefault,BlocksDeprecated}.
#[test]
fn plugin_control_stability_gate() {
    let cfg = plugins_enabled_test_config(Config::default());
    let mut safe = control_plugin("safe_lab", &["kv"]);
    safe.plugin_manifest__stability = PLUGIN_STABILITY_LAB.to_string();
    assert_eq!(plugin_control_stability_allowed(&safe, Some(&cfg)), (true, String::new()));
    let mut privileged = control_plugin("privileged_lab", &["net.l2"]);
    privileged.plugin_manifest__stability = PLUGIN_STABILITY_LAB.to_string();
    assert_eq!(plugin_control_stability_allowed(&privileged, Some(&cfg)), (true, String::new()));
    let mut old = control_plugin("old_control", &["kv"]);
    old.plugin_manifest__stability = PLUGIN_STABILITY_DEPRECATED.to_string();
    let (ok, reason) = plugin_control_stability_allowed(&old, Some(&cfg));
    assert!(!ok && !reason.is_empty());
}

/// Go TestPluginControlReconcileAllowsPrivilegedLabByDefault.
#[test]
fn plugin_control_reconcile_allows_privileged_lab_by_default() {
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config::default()));
    let rt = new_test_runtime(&db, &cfg);
    let dir = TempDir::new();
    let control_path = dir.join("control.js");
    std::fs::write(&control_path, "").unwrap();
    let mut plugin = control_plugin("privileged_l2_lab", &["net.l2"]);
    plugin.plugin_manifest__name = "Privileged L2 Lab".to_string();
    plugin.plugin_manifest__version = "0.1.0".to_string();
    plugin.plugin_manifest__stability = PLUGIN_STABILITY_LAB.to_string();
    plugin.status = "active".to_string();
    plugin.control_main_path = control_path;
    let snapshot = rt.reconcile_catalog(&PluginCatalog { plugins: vec![plugin].into(), ..Default::default() });
    let state = snapshot.state_for("privileged_l2_lab").expect("privileged_l2_lab state");
    assert_eq!(state.mode, "control");
    assert!(!state.attachable && !state.attached);
    assert_eq!(state.reason, "plugin control loaded");
    assert!(rt.plugins().contains_key("privileged_l2_lab"), "privileged lab plugin was not registered for control events");
    rt.close_runtime().unwrap();
}

#[derive(Default)]
struct UdpTestTransport {
    exchanges: StdMutex<Vec<PluginControlUDPExchangeRequest>>,
}

impl PluginControlUDPTransport for UdpTestTransport {
    fn send(&self, req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult> {
        Ok(PluginControlUDPResult { interface: req.interface.clone(), bytes: req.payload.len() as i64, ..Default::default() })
    }
    fn recv(&self, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram> {
        Ok(PluginControlUDPDatagram { interface: req.interface.clone(), payload: vec![0xaa], ..Default::default() })
    }
    fn exchange(&self, req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram> {
        self.exchanges.lock().unwrap().push(req.clone());
        let remote = std::net::SocketAddr::new(req.send.remote_ip.unwrap(), req.send.remote_port as u16);
        Ok(PluginControlUDPDatagram {
            interface: req.send.interface.clone(),
            local_addr: Some("192.0.2.10:40000".parse::<std::net::SocketAddr>().unwrap().into()),
            remote_addr: Some(remote.into()),
            payload: vec![0xaa],
            ..Default::default()
        })
    }
}

fn udp_probe_plugin(dir: &Path, id: &str, operations: &[&str]) -> LoadedPlugin {
    let mut plugin = control_plugin(id, &["net.udp"]);
    plugin.plugin_manifest__name = "UDP Probe".to_string();
    plugin.plugin_manifest__version = "0.1.0".to_string();
    plugin.plugin_manifest__stability = PLUGIN_STABILITY_STABLE.to_string();
    let control = plugin.plugin_manifest__control.as_mut().unwrap();
    control.main = "control.js".to_string();
    control.net_access = vec![PluginNetAccess { interfaces: strings(&["eth*"]), operations: strings(operations), ..Default::default() }].into();
    plugin.status = "active".to_string();
    plugin.control_main_path = dir.join(id).join("control.js").to_string_lossy().into_owned();
    plugin
}

/// Go TestPluginControlUDPAPIUsesNetAccess.
#[test]
fn plugin_control_udp_api_uses_net_access() {
    let db = open_test_db();
    let dir = TempDir::new();
    write_plugin_control_script(
        &dir.0,
        "udp_probe",
        r#"
exports.onAction = function () {
  net.udp.exchange({
    interface: "eth0",
    remote_ip: "198.51.100.10",
    port: 51820,
    payload_hex: "010203",
    timeout_ms: 50
  });
};
"#,
    );
    let transport = Arc::new(UdpTestTransport::default());
    let rt = new_test_runtime(&db, &Arc::new(plugins_enabled_test_config(Config::default())));
    *rt.ext.udp_transport.lock() = Some(transport.clone());
    let plugin = udp_probe_plugin(&dir.0, "udp_probe", &["udp"]);
    rt.apply_action(&plugin, &PluginAction { id: "probe".to_string(), ..Default::default() }, b"{}").unwrap();
    let exchanges = transport.exchanges.lock().unwrap();
    assert_eq!(exchanges.len(), 1);
    let req = &exchanges[0];
    assert_eq!(req.send.interface, "eth0");
    assert_eq!(req.send.remote_ip, Some("198.51.100.10".parse().unwrap()));
    assert_eq!(req.send.remote_port, 51820);
    assert_eq!(req.send.payload, vec![1, 2, 3]);
    assert!(req.recv.local_port == 0 && req.recv.has_remote_filter && req.recv.remote_port == 51820, "recv request = {:?}", req.recv);
    drop(exchanges);
    rt.close_runtime().unwrap();
}

/// Go TestPluginControlUDPAPIRejectsMissingNetAccess.
#[test]
fn plugin_control_udp_api_rejects_missing_net_access() {
    let db = open_test_db();
    let dir = TempDir::new();
    write_plugin_control_script(
        &dir.0,
        "udp_probe_denied",
        r#"
exports.onAction = function () {
  net.udp.send({
    interface: "eth0",
    remote_ip: "198.51.100.10",
    remote_port: 51820,
    payload: "01"
  });
};
"#,
    );
    let rt = new_test_runtime(&db, &Arc::new(plugins_enabled_test_config(Config::default())));
    *rt.ext.udp_transport.lock() = Some(Arc::new(UdpTestTransport::default()));
    let plugin = udp_probe_plugin(&dir.0, "udp_probe_denied", &["link.read"]);
    let err = rt.apply_action(&plugin, &PluginAction { id: "probe".to_string(), ..Default::default() }, b"{}").unwrap_err();
    assert!(err_text(&err).contains("net_access operation udp on interface eth0 is not declared"), "error = {err:#}");
    rt.close_runtime().unwrap();
}

// ---- plugin_host_capability_enforcement_test.go ----

fn probe_args(method: &str) -> String {
    let table: &[(&str, &str)] = &[
        ("kv.get", r#""k""#),
        ("kv.set", r#""k", 1"#),
        ("kv.delete", r#""k""#),
        ("kv.list", ""),
        ("resources.get", r#""r", "k""#),
        ("resources.list", r#""r""#),
        ("resources.set", r#""r", "k", {}"#),
        ("resources.delete", r#""r", "k""#),
        ("resources.transaction", "[]"),
        ("secret.get", r#""k""#),
        ("secret.set", r#""k", "v""#),
        ("secret.delete", r#""k""#),
        ("timer.setTimeout", r#""t", 1000"#),
        ("timer.setInterval", r#""t", 1000"#),
        ("timer.clear", r#""t""#),
        ("timer.list", ""),
        ("events.publish", r#""plugin.probe.x", {}"#),
        ("events.deadLetters", ""),
        ("events.stats", ""),
        ("events.retry", r#""00000000000000000000000000000000""#),
        ("events.discard", r#""00000000000000000000000000000000""#),
        ("worker.list", ""),
        ("worker.stats", ""),
        ("worker.call", r#""w", "h", {}"#),
        ("worker.dispatch", r#""w", "h", {}"#),
        ("metrics.counter", r#""m", 1"#),
        ("metrics.gauge", r#""m", 1"#),
        ("metrics.list", ""),
        ("metrics.delete", r#""m""#),
        ("metrics.clear", ""),
        ("crypto.md5", r#""x""#),
        ("crypto.randomBytes", "4"),
        ("crypto.sha256File", r#""control.js""#),
        ("ebpf.monotonicMs", ""),
        ("plugin.host", ""),
        ("plugin.attachments", ""),
        ("log.debug", r#""x""#),
        ("log.info", r#""x""#),
        ("log.warn", r#""x""#),
        ("log.error", r#""x""#),
        ("net.link.setARP", r#""veer0", true"#),
        ("net.link.setPromiscuous", r#""veer0", true"#),
        ("net.link.setMTU", r#""veer0", 1500"#),
        ("net.link.setGSO", r#""veer0", {"max_size": 65536, "max_segs": 64}"#),
        ("net.link.setOffloads", r#""veer0", {"gro": true}"#),
        ("net.rule.replace", r#"{"family": "ipv4", "priority": 100, "table": 100}"#),
        ("net.rule.delete", r#"{"family": "ipv4", "priority": 100, "table": 100}"#),
        ("net.qdisc.replace", r#"{"interface": "veer0", "kind": "cake"}"#),
        ("net.icmp.ping", r#"{"interface": "veer0", "remote_ip": "192.0.2.1"}"#),
    ];
    if let Some((_, args)) = table.iter().find(|(name, _)| *name == method) {
        return args.to_string();
    }
    let transaction = method.ends_with(".transaction");
    if method.starts_with("net.link.") {
        r#""veer0""#.to_string()
    } else if method.starts_with("net.addr.") {
        r#"{"interface": "veer0", "cidr": "192.0.2.1/24"}"#.to_string()
    } else if method.starts_with("net.route.") && !transaction {
        r#"{"dst": "192.0.2.0/24", "dev": "veer0"}"#.to_string()
    } else if method.starts_with("net.rule.") && !transaction {
        r#"{"priority": 100, "table": 100}"#.to_string()
    } else if method.starts_with("net.neigh.") && !transaction {
        r#"{"interface": "veer0", "ip": "192.0.2.2", "mac": "02:00:00:00:00:01"}"#.to_string()
    } else if transaction && method.starts_with("net.") {
        r#"[{"op": "replace", "request": {"interface": "veer0", "ip": "192.0.2.2", "mac": "02:00:00:00:00:01", "dst": "192.0.2.0/24", "dev": "veer0", "priority": 100, "table": 100}}]"#.to_string()
    } else if method.starts_with("net.") {
        r#"{"interface": "veer0", "name": "veer0"}"#.to_string()
    } else {
        "{}".to_string()
    }
}

struct ProbeResult {
    message: String,
}

fn probe_plugin_host_capability(db: &veer_store::Db, permissions: &[&str], registration: bool, method: &str) -> ProbeResult {
    let mut plugin = control_plugin("probe", permissions);
    let control = plugin.plugin_manifest__control.as_mut().unwrap();
    control.main = "control.js".to_string();
    // Every net_access operation is granted, so only the phase and
    // permission gates can turn a call down.
    control.net_access = vec![PluginNetAccess {
        interfaces: strings(&["*"]),
        operations: strings(&[
            "addr.write", "bridge.fdb.read", "dns", "http", "icmp", "l2", "link.create", "link.delete", "link.master", "link.offload", "link.read",
            "link.state", "neigh.read", "neigh.write", "qdisc.read", "qdisc.write", "route.write", "rule.write", "tcp", "tuntap", "udp",
        ]),
        remote_cidrs: strings(&["0.0.0.0/0", "::/0"]),
        ..Default::default()
    }]
    .into();
    let host = PluginControlHost::new_unbound(plugin);
    host.install().unwrap();
    host.set_db(Some(db.clone()));
    host.set_registration_phase(registration);
    let args = probe_args(method);
    let parts: Vec<&str> = method.split('.').collect();
    let owner = parts[..parts.len() - 1].join(".");
    let call_args = if args.is_empty() { String::new() } else { format!(", {args}") };
    let script = format!(
        r#"(function(){{ try {{ {owner}.{}.call({owner}{call_args}); return "ok"; }} catch (error) {{ return String(error && error.message || error); }} }})()"#,
        parts[parts.len() - 1]
    );
    match run_test_js(&host, &script) {
        Ok(value) => ProbeResult { message: value.string },
        Err(err) => ProbeResult { message: err },
    }
}

fn probe_unavailable(result: &ProbeResult) -> bool {
    ["registry is unavailable", "store is unavailable", "controller is unavailable", "runtime error", "panicked"]
        .iter()
        .any(|missing| result.message.contains(missing))
}

/// Go TestPluginHostCapabilityTableMatchesGojaEnforcement: the declared
/// capability table matches the gates the host really performs.
#[test]
fn plugin_host_capability_table_matches_enforcement() {
    let all = [
        "blob", "crypto", "ebpf.load", "ebpf.map_read", "ebpf.map_write", "event", "exec", "hook.attach", "kv", "metrics", "net.admin", "net.dns",
        "net.http", "net.icmp", "net.l2", "net.namespace", "net.tcp", "net.tuntap", "net.udp", "operation", "plugin.action", "plugin.event", "plugin.register",
        "plugin.resource", "resource", "secret", "timer", "ui", "worker",
    ];
    let db = open_test_db();
    let mut inconclusive: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    for capability in plugin_host_control_capability_table() {
        let registration_allowed = capability.phases.iter().any(|phase| phase == PLUGIN_HOST_PHASE_REGISTRATION);
        let runtime_allowed = capability.phases.iter().any(|phase| phase == PLUGIN_HOST_PHASE_RUNTIME);
        if !registration_allowed {
            let got = probe_plugin_host_capability(&db, &all, true, &capability.method);
            if probe_unavailable(&got) {
                inconclusive.push(format!("{}: {}", capability.method, got.message));
            } else if !got.message.contains("registration") {
                failures.push(format!("{} registration phase: contract forbids it, host returned {:?}", capability.method, got.message));
            }
        }
        let needs_permission = !capability.permissions.is_empty() || !capability.any_permissions.is_empty();
        if needs_permission {
            let got = probe_plugin_host_capability(&db, &[], !runtime_allowed, &capability.method);
            if probe_unavailable(&got) {
                inconclusive.push(format!("{}: {}", capability.method, got.message));
            } else if !got.message.contains("permission") && !got.message.contains("requires one of") {
                failures.push(format!(
                    "{} no permissions: contract needs {:?}{:?}, host returned {:?}",
                    capability.method, capability.permissions, capability.any_permissions, got.message
                ));
            }
        }
    }
    assert!(failures.is_empty(), "gate mismatches:\n{}", failures.join("\n"));
    assert!(inconclusive.len() <= 24, "{} probe calls were inconclusive: {}", inconclusive.len(), inconclusive.join("; "));
    eprintln!("{} inconclusive probe calls: {}", inconclusive.len(), inconclusive.join("; "));
}

// ---- plugin_runtime_test.go / plugin_host_test.go: JS plugins ----

const CONTROL_PLUGIN_KV: &str = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "actions": [{
    "id": "apply",
    "runtime_update": "runtime_apply"
  }],
  "control": {
    "main": "control.js",
    "permissions": ["kv"]
  }
}"#;

fn control_plugin_manifest(permissions: &str) -> String {
    CONTROL_PLUGIN_KV.replace(r#""permissions": ["kv"]"#, &format!(r#""permissions": {permissions}"#))
}

struct JsPlugin {
    _dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    plugin: LoadedPlugin,
}

impl JsPlugin {
    fn new(manifest: &str, source: &str) -> JsPlugin {
        let dir = TempDir::new();
        write_test_plugin(&dir.0, "control_plugin", manifest);
        write_plugin_control_script(&dir.0, "control_plugin", source);
        let cfg = test_config(&dir.0);
        let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
        let db = open_test_db();
        let rt = new_test_runtime(&db, &cfg);
        JsPlugin { _dir: dir, db, rt, plugin }
    }

    fn apply(&self) -> Result<()> {
        self.rt.apply_action(&self.plugin, &self.plugin.actions[0], b"{}")
    }

    fn kv(&self, key: &str) -> Option<String> {
        kv_data(&self.db, "control_plugin", key)
    }
}

impl Drop for JsPlugin {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
    }
}

fn assert_contains_all(data: &str, wants: &[&str]) {
    for want in wants {
        assert!(data.contains(want), "data = {data}, want {want}");
    }
}

/// Go TestPluginGojaControlKeepsPersistentStateAcrossActions.
#[test]
fn control_keeps_persistent_state_across_actions() {
    let js = JsPlugin::new(
        CONTROL_PLUGIN_KV,
        r#"
var topLevelRuns = 0;
topLevelRuns++;
var actionCount = 0;
exports.onAction = function () {
  actionCount++;
  kv.set('state', {top_level_runs: topLevelRuns, action_count: actionCount});
};
"#,
    );
    for _ in 0..2 {
        js.apply().unwrap();
    }
    assert_contains_all(&js.kv("state").unwrap(), &[r#""top_level_runs":1"#, r#""action_count":2"#]);
}

/// Go TestPluginHostIsolationPreservesNumericByteArrays.
#[test]
fn host_isolation_preserves_numeric_byte_arrays() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["crypto","kv"]"#),
        r#"
exports.onAction = function () {
  var digest = crypto.md5([0, 7, 127, 255], 'password', {hex:'01020304'});
  kv.set('result', {digest:digest, length:digest.length});
};
"#,
    );
    js.apply().unwrap();
    assert_contains_all(&js.kv("result").unwrap(), &[r#""length":32"#]);
}

/// Go TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker.
#[test]
fn host_isolation_loads_relative_control_modules_in_main_and_worker() {
    let dir = TempDir::new();
    // Go's manifest: a lab plugin named isolated_modules.
    write_test_plugin(
        &dir.0,
        "isolated_modules",
        r#"{
  "api_version":"v1",
  "id":"isolated_modules",
  "name":"Isolated Modules",
  "version":"1.0.0",
  "kind":"control",
  "stability":"lab",
  "actions":[{"id":"apply","runtime_update":"runtime_apply"}],
  "control":{"main":"control.js","permissions":["kv","worker"]}
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "isolated_modules",
        r#"
var counter = require('./lib/counter');
exports.onAction = function () {
  var main = counter.next();
  var child = worker.call('jobs', 'onWork', {});
  kv.set('state', {main: main, worker: child.value});
};
exports.onWork = function () { return {value: counter.next()}; };
"#,
    );
    let module_dir = dir.0.join("isolated_modules").join("lib");
    std::fs::create_dir_all(&module_dir).unwrap();
    std::fs::write(module_dir.join("counter.js"), "\nvar value = 0;\nmodule.exports.next = function () { value++; return value; };\n").unwrap();
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "isolated_modules");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    for _ in 0..2 {
        rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    }
    assert_contains_all(&kv_data(&db, "isolated_modules", "state").unwrap(), &[r#""main":2"#, r#""worker":2"#]);
    rt.close_runtime().unwrap();
}

/// Go TestPluginGojaWorkerKeepsPersistentStateAcrossCalls.
#[test]
fn worker_keeps_persistent_state_across_calls() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "worker"]"#),
        r#"
var mainCount = 0;
var workerCount = 0;
var workerGlobalAvailable = worker && typeof worker.list === 'function';
exports.onAction = function () {
  mainCount++;
  var queueStats = worker.stats();
  var first = worker.call('bg', 'onWorker', {step: 1});
  var second = worker.call('bg', 'onWorker', {step: 2});
  var workers = worker.list();
  kv.set('worker_result', {
    main_count: mainCount,
    first_count: first.count,
    second_count: second.count,
    worker_name: second.worker,
    worker_total: workers.length,
    worker_queue_capacity: workers[0].queue_capacity,
    worker_request_limit: queueStats.request_limit,
    worker_byte_limit: queueStats.byte_limit
  });
};
exports.onWorker = function (ctx) {
  workerCount++;
  return {count: workerCount, worker: ctx.worker.name, step: ctx.payload.step, worker_global: workerGlobalAvailable};
};
"#,
    );
    for _ in 0..2 {
        js.apply().unwrap();
    }
    assert_contains_all(
        &js.kv("worker_result").unwrap(),
        &[
            r#""main_count":2"#,
            r#""first_count":3"#,
            r#""second_count":4"#,
            r#""worker_name":"bg""#,
            r#""worker_total":1"#,
            r#""worker_queue_capacity":64"#,
            r#""worker_request_limit":256"#,
            r#""worker_byte_limit":16777216"#,
        ],
    );
}

/// Go TestPluginGojaWorkerRejectsMissingPermission.
#[test]
fn worker_rejects_missing_permission() {
    let js = JsPlugin::new(CONTROL_PLUGIN_KV, "exports.onAction = function () { worker.call('bg', 'onWorker', {}); };\nexports.onWorker = function () { return {}; };\n");
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("permission worker is required"), "error = {err:#}");
}

/// Go TestPluginGojaWorkerRejectsOversizedPayload.
#[test]
fn worker_rejects_oversized_payload() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["worker"]"#),
        &format!(
            "exports.onAction = function () {{ worker.call('bg', 'onWorker', {{value: new Array({}).join('x')}}); }};\nexports.onWorker = function () {{ return {{}}; }};\n",
            PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES + 10
        ),
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("worker.call payload exceeds"), "error = {err:#}");
}

/// Go TestPluginGojaWorkerQueueEnforcesPerPluginByteBudget.
#[test]
fn worker_queue_enforces_per_plugin_byte_budget() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), Default::default()).unwrap();
    let mut reservations = Vec::new();
    while (reservations.len() * PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES) < PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES as usize {
        reservations.push(rt.reserve_plugin_control_worker_queue("budget_plugin", PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES as i64).unwrap());
    }
    let vm = PluginControlVM::new(&rt, "budget_plugin", "test", "worker", "blocked");
    let event = PluginControlEvent {
        payload: b"{}".to_vec(),
        worker: Some(PluginControlWorkerEvent { name: "blocked".into(), handler: "onWorker".into() }),
        ..PluginControlEvent::kind("worker")
    };
    let err = vm.dispatch(&LoadedPlugin::default(), event, false).unwrap_err();
    assert!(err_text(&err).contains("payload budget exceeded"), "error = {err:#}");
    vm.stop_vm();
    let snapshot = rt.plugin_control_worker_queue_snapshot("budget_plugin");
    assert_eq!(snapshot.pending_requests, reservations.len() as i64);
    assert_eq!(snapshot.pending_bytes, PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES);
    assert_eq!(snapshot.rejected_requests, 1);
    {
        let mut st = rt.mu.lock();
        st.plugins = Some(BTreeMap::from([("budget_plugin".to_string(), control_plugin("budget_plugin", &["worker"]))]));
        st.snapshot = PluginRuntimeSnapshot {
            plugins: Some(BTreeMap::from([("budget_plugin".to_string(), PluginRuntimeState { mode: "control".into(), ..Default::default() })])),
            surfaces: None,
        };
    }
    let state = rt.snapshot_state().state_for("budget_plugin").unwrap();
    let queue = state.worker_queue.expect("worker queue state");
    assert_eq!((queue.pending_requests, queue.pending_bytes, queue.rejected_requests), (snapshot.pending_requests, snapshot.pending_bytes, 1));
    reservations[0].release();
    reservations[0].release();
    let replacement = rt.reserve_plugin_control_worker_queue("budget_plugin", PLUGIN_CONTROL_WORKER_MAX_PAYLOAD_BYTES as i64).unwrap();
    for reservation in &reservations[1..] {
        reservation.release();
    }
    replacement.release();
    let snapshot = rt.plugin_control_worker_queue_snapshot("budget_plugin");
    assert_eq!((snapshot.pending_requests, snapshot.pending_bytes), (0, 0));
    assert_eq!(snapshot.peak_pending_requests, reservations.len() as i64);
    assert_eq!(snapshot.peak_pending_bytes, PLUGIN_CONTROL_WORKER_MAX_PENDING_BYTES);
    rt.close_runtime().unwrap();
}

/// Go TestPluginGojaWorkerQueueEnforcesPerPluginRequestBudget.
#[test]
fn worker_queue_enforces_per_plugin_request_budget() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), Default::default()).unwrap();
    let reservations: Vec<_> = (0..PLUGIN_CONTROL_WORKER_MAX_PENDING).map(|_| rt.reserve_plugin_control_worker_queue("count_plugin", 0).unwrap()).collect();
    let err = rt.reserve_plugin_control_worker_queue("count_plugin", 0).unwrap_err();
    assert!(err_text(&err).contains("pending request limit reached"), "error = {err:#}");
    let snapshot = rt.plugin_control_worker_queue_snapshot("count_plugin");
    assert_eq!((snapshot.pending_requests, snapshot.rejected_requests), (PLUGIN_CONTROL_WORKER_MAX_PENDING, 1));
    for reservation in &reservations {
        reservation.release();
    }
    let snapshot = rt.plugin_control_worker_queue_snapshot("count_plugin");
    assert_eq!((snapshot.pending_requests, snapshot.pending_bytes), (0, 0));
    rt.close_runtime().unwrap();
}

/// Go TestPluginGojaWorkerRejectsRegistrationAPIAfterInit.
#[test]
fn worker_rejects_registration_api_after_init() {
    let manifest = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["plugin.register", "worker"]
  }
}"#;
    let js = JsPlugin::new(
        manifest,
        r#"
plugin.action({id: 'apply', runtime_update: 'runtime_apply'});
exports.onAction = function () {
  worker.call('bg', 'onWorker', {});
};
exports.onWorker = function () {
  plugin.resource({id: 'late', methods: ['list']});
  return {};
};
"#,
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("plugin.resource is only available during plugin registration"), "error = {err:#}");
}

/// Go TestPluginGojaControlRejectsRegistrationAPIAfterInit.
#[test]
fn control_rejects_registration_api_after_init() {
    let manifest = r#"{
  "api_version": "v1",
  "id": "control_plugin",
  "name": "Control Plugin",
  "version": "0.1.0",
  "kind": "control",
  "control": {
    "main": "control.js",
    "permissions": ["plugin.register"]
  }
}"#;
    let js = JsPlugin::new(
        manifest,
        "plugin.action({id: 'apply', runtime_update: 'runtime_apply'});\nexports.onAction = function () {\n  plugin.resource({id: 'late', methods: ['list']});\n};\n",
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("plugin.resource is only available during plugin registration"), "error = {err:#}");
}

/// Go TestPluginGojaControlKVSetHonorsMaxRecordBytes.
#[test]
fn control_kv_set_honors_max_record_bytes() {
    let js = JsPlugin::new(
        CONTROL_PLUGIN_KV,
        &format!("exports.onAction = function () {{ kv.set('large', {{value: new Array({}).join('x')}}); }};\n", PLUGIN_CONTROL_MAX_KV_RECORD_BYTES + 10),
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("kv.set: value exceeds"), "error = {err:#}");
}

/// Go TestPluginGojaControlCryptoAPI.
#[test]
fn control_crypto_api() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["crypto", "kv"]"#),
        r#"
exports.onAction = function () {
  var random = crypto.randomBytes(4);
  var chap = crypto.md5([7], 'password', {hex: '01020304'});
  kv.set('crypto_result', {
    md5: crypto.md5('abc'),
    control_sha256: crypto.sha256File('control.js'),
    chap_len: chap.length,
    random_len: random.length,
    random_hex: /^[0-9a-f]+$/.test(random)
  });
};
"#,
    );
    let control_sha = crate::plugin_object::sha256_file(&js.plugin.control_main_path).unwrap();
    js.apply().unwrap();
    assert_contains_all(
        &js.kv("crypto_result").unwrap(),
        &[
            r#""md5":"900150983cd24fb0d6963f7d28e17f72""#,
            &format!(r#""control_sha256":"{control_sha}""#),
            r#""chap_len":32"#,
            r#""random_len":8"#,
            r#""random_hex":true"#,
        ],
    );
}

/// Go TestPluginGojaControlCryptoSHA256FileRejectsPathEscape.
#[test]
fn control_crypto_sha256_file_rejects_path_escape() {
    let js = JsPlugin::new(&control_plugin_manifest(r#"["crypto"]"#), "exports.onAction = function () {\n  crypto.sha256File('../outside.txt');\n};\n");
    std::fs::write(js._dir.0.join("outside.txt"), "outside").unwrap();
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("crypto.sha256File: path escapes plugin root"), "error = {err:#}");
}

/// Go TestPluginGojaControlRejectsMissingCryptoPermission.
#[test]
fn control_rejects_missing_crypto_permission() {
    let js = JsPlugin::new(CONTROL_PLUGIN_KV, "exports.onAction = function () {\n  crypto.md5('abc');\n};\n");
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("permission crypto is required"), "error = {err:#}");
}

/// Go TestPluginGojaControlTimerTimeoutFiresOnTimer.
#[test]
fn control_timer_timeout_fires_on_timer() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        r#"
exports.onAction = function () {
  timer.setTimeout('dial_retry', 20, {attempt: 3});
};
exports.onTimer = function (ctx) {
  kv.set('timer_result', {
    name: ctx.timer.name,
    kind: ctx.timer.kind,
    attempt: ctx.timer.payload.attempt
  });
};
"#,
    );
    js.apply().unwrap();
    let record = wait_for_plugin_record_for_test(&js.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "timer_result", Duration::from_secs(5));
    assert_contains_all(&record.data_json, &[r#""name":"dial_retry""#, r#""kind":"timeout""#, r#""attempt":3"#]);
}

fn wait_for_kv_containing(db: &veer_store::Db, key: &str, want: &str, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(data) = kv_data(db, "control_plugin", key) {
            if data.contains(want) {
                return data;
            }
        }
        assert!(Instant::now() < deadline, "kv {key} did not reach {want}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go TestPluginGojaControlTimerIntervalCanClearItself.
#[test]
fn control_timer_interval_can_clear_itself() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        r#"
exports.onAction = function () {
  kv.set('tick_count', {value: 0});
  timer.setInterval('heartbeat', 20, {kind: 'echo'});
};
exports.onTimer = function () {
  var record = kv.get('tick_count');
  var value = record ? record.data.value : 0;
  value++;
  kv.set('tick_count', {value: value});
  if (value >= 2) {
    timer.clear('heartbeat');
  }
};
"#,
    );
    js.apply().unwrap();
    wait_for_kv_containing(&js.db, "tick_count", r#""value":2"#, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(100));
    assert!(js.kv("tick_count").unwrap().contains(r#""value":2"#));
}

/// Go TestPluginGojaControlTimerStatusClearsAfterRecovery.
#[test]
fn control_timer_status_clears_after_recovery() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        r#"
exports.onAction = function () {
  kv.set('timer_should_fail', {value: true});
  timer.setInterval('recovering_timer', 50, {});
};
exports.onTimer = function () {
  var record = kv.get('timer_should_fail');
  if (record && record.data.value) {
    kv.set('timer_failed', {value: true});
    kv.set('timer_should_fail', {value: false});
    throw new Error('temporary timer failure');
  }
  kv.set('timer_recovered', {value: true});
  timer.clear('recovering_timer');
};
"#,
    );
    js.apply().unwrap();
    wait_for_plugin_record_for_test(&js.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "timer_failed", Duration::from_secs(5));
    let status = |want: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(status)) = veer_store::plugin_runtime_status_or_nil(&js.db.db, "control_plugin", PLUGIN_CONTROL_TIMER_RUNTIME_TARGET, "recovering_timer") {
                if status.status == want {
                    return status;
                }
            }
            assert!(Instant::now() < deadline, "timer status {want} not reached");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let failed = status(PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR);
    assert!(failed.last_error.contains("temporary timer failure"), "failed status = {failed:?}");
    wait_for_plugin_record_for_test(&js.db, "control_plugin", PLUGIN_CONTROL_KV_RESOURCE_ID, "timer_recovered", Duration::from_secs(5));
    let recovered = status(PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK);
    assert!(recovered.last_error.is_empty(), "recovered status = {recovered:?}");
    assert!(recovered.revision > failed.revision);
}

/// Go TestPluginGojaControlRejectsTooManyTimers.
#[test]
fn control_rejects_too_many_timers() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["timer"]"#),
        &format!(
            "exports.onAction = function () {{\n  for (var i = 0; i < {}; i++) {{\n    timer.setTimeout('retry_' + i, 1000, {{}});\n  }}\n}};\n",
            PLUGIN_CONTROL_MAX_TIMERS_PER_PLUGIN + 1
        ),
    );
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("plugin timer limit reached"), "error = {err:#}");
    assert_eq!(js.rt.plugin_timer_list("control_plugin"), GoValue::Array(Vec::new()), "no partial timer apply on limit error");
}

/// What `timer.list` gives a plugin, as docs/PLUGIN-AI.md says it: these
/// fields, and a change of the running handler only after it.
#[test]
fn timer_list_shows_what_was_set_before_the_handler() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        "exports.onAction = function () {\n  timer.setInterval('check', 60000, {n: 1});\n  kv.set('listed', {timers: timer.list()});\n};\n",
    );
    let listed = |js: &JsPlugin| -> serde_json::Value { serde_json::from_str(&js.kv("listed").expect("the list")).expect("JSON") };
    js.apply().unwrap();
    assert_eq!(listed(&js)["timers"], serde_json::json!([]), "the handler that sets it");
    js.apply().unwrap();
    let mut timer = listed(&js)["timers"][0].take();
    let next_fire = timer["next_fire"].take();
    assert!(next_fire.as_str().is_some_and(|at| at.starts_with("20") && at.ends_with('Z')), "next_fire = {next_fire}");
    assert_eq!(timer, serde_json::json!({"name": "check", "kind": "interval", "delay_ms": 60000, "next_fire": null}));
    assert!(include_str!("../../../../docs/PLUGIN-AI.md").contains("array of `{name, kind, delay_ms, next_fire}`"), "timer.list in docs/PLUGIN-AI.md");
}

/// An interval set by the onTimer of its own name fires once per period,
/// whether a one-shot timer ran under the name or an interval that the
/// handler cleared first.
#[test]
fn an_interval_set_by_its_own_timer_fires_once_per_period() {
    for (first, again) in [("timer.setTimeout('x', 20)", ""), ("timer.setInterval('x', 20)", "timer.clear('x'); ")] {
        let js = JsPlugin::new(
            &control_plugin_manifest(r#"["kv", "timer"]"#),
            &format!(
                r#"
exports.onAction = function () {{ {first}; }};
exports.onTimer = function () {{
  var record = kv.get('fires');
  var fires = record ? record.data.value + 1 : 1;
  if (fires === 1) {{ {again}timer.setInterval('x', 100); }}
  if (fires === 5) {{ timer.clear('x'); }}
  kv.set('fires', {{value: fires}});
}};
"#
            ),
        );
        let start = Instant::now();
        js.apply().unwrap();
        wait_for_kv_containing(&js.db, "fires", r#""value":5"#, Duration::from_secs(10));
        // The first, then four periods; a slow machine only takes longer.
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(400), "{first}: five fires in {took:?}");
    }
}

/// What came due for a timer that was cleared or set anew meanwhile is not
/// taken for the one that has its name now.
#[test]
fn a_late_fire_does_not_reach_the_next_timer_of_its_name() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        "exports.onAction = function () {\n  timer.clear('x');\n  timer.setInterval('x', 60000);\n};\nexports.onTimer = function () {\n  kv.set('fired', {value: true});\n};\n",
    );
    let key = PluginControlTimerKey { plugin_id: "control_plugin".into(), name: "x".into() };
    let generation = || js.rt.mu.lock().timers[&key].generation;
    js.apply().unwrap();
    let old = generation();
    js.apply().unwrap();
    assert_ne!(generation(), old);
    js.rt.fire_plugin_timer(&key, old);
    assert!(js.kv("fired").is_none(), "the old timer reached the new one");
    js.rt.fire_plugin_timer(&key, generation());
    assert!(js.kv("fired").is_some());
}

/// Whether the database can say that control_plugin is enabled. The write for
/// another plugin ends the answer that is kept.
fn set_plugin_state_readable(js: &JsPlugin, readable: bool) {
    let enabled = if readable { "1" } else { "'unreadable'" };
    veer_store::RuleStore::exec(&js.db.db, &format!("UPDATE plugin_states SET enabled = {enabled} WHERE plugin_id = 'control_plugin'"), &[]).unwrap();
    veer_store::set_plugin_enabled(&js.db.db, "other_plugin", true).unwrap();
}

/// A timer that comes due while the database does not say whether its plugin
/// is enabled is not used up: an interval waits for its next period, a
/// one-shot timer only for a moment.
#[test]
fn a_timer_outlives_a_failed_look_at_the_plugin_state() {
    a_refused_timer_waits(set_plugin_state_readable, Some(PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR));
}

/// Nor is one that comes due while its plugin is disabled. The reconcile that
/// follows takes it away, unless the plugin is enabled again before.
#[test]
fn a_timer_outlives_a_plugin_disabled_for_a_moment() {
    a_refused_timer_waits(|js, enabled| veer_store::set_plugin_enabled(&js.db.db, "control_plugin", enabled).unwrap(), None);
}

/// Two timers come due while `allow` keeps them from running, which leaves
/// `refused` as their status, and once more when it no longer does.
fn a_refused_timer_waits(allow: impl Fn(&JsPlugin, bool), refused: Option<&str>) {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        r#"
exports.onAction = function () {
  timer.setInterval('interval', 60000, {});
  timer.setTimeout('once', 60000, {});
};
exports.onTimer = function (ctx) { kv.set('fired_' + ctx.timer.name, {value: true}); };
"#,
    );
    veer_store::set_plugin_enabled(&js.db.db, "control_plugin", true).unwrap();
    js.apply().unwrap();
    let key = |name: &str| PluginControlTimerKey { plugin_id: "control_plugin".into(), name: name.into() };
    // Lets a timer come due, and says how long until it is due again, None
    // when it was not armed again. The new one is stopped: only the test fires.
    let fire = |name: &str| {
        let (generation, before) = {
            let st = js.rt.mu.lock();
            (st.timers[&key(name)].generation, st.timers[&key(name)].spec.next_fire_at)
        };
        js.rt.fire_plugin_timer(&key(name), generation);
        let st = js.rt.mu.lock();
        let state = st.timers.get(&key(name)).filter(|state| state.spec.next_fire_at != before)?;
        state.timer.as_ref()?.stop();
        state.spec.next_fire_at.map(|at| at.saturating_duration_since(Instant::now()))
    };
    let status = |name: &str| veer_store::plugin_runtime_status_or_nil(&js.db.db, "control_plugin", PLUGIN_CONTROL_TIMER_RUNTIME_TARGET, name).unwrap().map(|status| status.status);

    allow(&js, false);
    let (interval, once) = (fire("interval").expect("the interval ended"), fire("once").expect("the one-shot timer was lost"));
    assert!(interval > Duration::from_secs(30) && interval <= Duration::from_secs(60), "the interval waits {interval:?}");
    assert!(once <= PLUGIN_CONTROL_TIMER_RETRY_DELAY, "the one-shot timer waits {once:?}");
    for name in ["interval", "once"] {
        assert!(js.kv(&format!("fired_{name}")).is_none(), "{name} ran");
        assert_eq!(status(name).as_deref(), refused, "{name}");
    }

    allow(&js, true);
    assert!(fire("interval").is_some(), "the interval ended");
    assert!(fire("once").is_none(), "the one-shot timer waits again");
    for name in ["interval", "once"] {
        assert!(js.kv(&format!("fired_{name}")).is_some(), "{name} did not run");
        assert_eq!(status(name).as_deref(), refused.map(|_| PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK), "{name}");
    }
}

/// The same without a hand on the timers: the interval goes on by itself.
#[test]
fn an_interval_goes_on_after_a_failed_look_at_the_plugin_state() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        "exports.onAction = function () {\n  timer.setInterval('x', 20, {});\n};\nexports.onTimer = function () {\n  kv.set('fired', {value: true});\n};\n",
    );
    veer_store::set_plugin_enabled(&js.db.db, "control_plugin", true).unwrap();
    js.apply().unwrap();
    let status = || veer_store::plugin_runtime_status_or_nil(&js.db.db, "control_plugin", PLUGIN_CONTROL_TIMER_RUNTIME_TARGET, "x").unwrap();
    let wait_for_status = |want: &str| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while status().is_none_or(|status| status.status != want) {
            assert!(Instant::now() < deadline, "timer status {want} not reached");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    set_plugin_state_readable(&js, false);
    wait_for_status(PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_ERR);
    set_plugin_state_readable(&js, true);
    wait_for_status(PLUGIN_CONTROL_TIMER_RUNTIME_STATUS_OK);
}

/// Go TestPluginGojaControlRejectsMissingTimerPermission.
#[test]
fn control_rejects_missing_timer_permission() {
    let js = JsPlugin::new(CONTROL_PLUGIN_KV, "exports.onAction = function () {\n  timer.setTimeout('retry', 20);\n};\n");
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("permission timer is required"), "error = {err:#}");
}

/// Go TestPluginGojaControlCloseStopsTimers.
#[test]
fn control_close_stops_timers() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        "exports.onAction = function () {\n  timer.setTimeout('should_not_fire', 100, {});\n};\nexports.onTimer = function () {\n  kv.set('closed_timer_fired', {value: true});\n};\n",
    );
    js.apply().unwrap();
    js.rt.close_runtime().unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert!(js.kv("closed_timer_fired").is_none(), "no timer fire after Close");
}

/// Go TestPluginGojaControlReconcileCancelsInactivePluginTimers.
#[test]
fn control_reconcile_cancels_inactive_plugin_timers() {
    let js = JsPlugin::new(
        &control_plugin_manifest(r#"["kv", "timer"]"#),
        "exports.onAction = function () {\n  timer.setTimeout('should_not_fire_after_remove', 40, {});\n};\nexports.onTimer = function () {\n  kv.set('inactive_timer_fired', {value: true});\n};\n",
    );
    js.apply().unwrap();
    assert_eq!(js.rt.plugin_timer_list("control_plugin").as_array().map(Vec::len), Some(1));
    let snapshot = js.rt.reconcile_catalog(&PluginCatalog::default());
    assert!(snapshot.plugins.as_ref().is_none_or(|plugins| plugins.is_empty()));
    assert_eq!(js.rt.plugin_timer_list("control_plugin").as_array().map(Vec::len), Some(0));
    std::thread::sleep(Duration::from_millis(100));
    assert!(js.kv("inactive_timer_fired").is_none());
}

/// Go TestPluginGojaControlTimeout.
#[test]
fn control_timeout() {
    let js = JsPlugin::new(CONTROL_PLUGIN_KV, "exports.onAction = function () {\n  while (true) {}\n};\n");
    js.rt.set_execution_timeout(Duration::from_millis(100));
    let started = Instant::now();
    let err = js.apply().unwrap_err();
    assert!(err_text(&err).contains("timed out"), "error = {err:#}");
    assert!(started.elapsed() <= Duration::from_millis(1100), "timeout elapsed = {:?}", started.elapsed());
}

/// Go TestPluginGojaControlDiscardsCanceledQueuedRequest.
#[test]
fn control_discards_canceled_queued_request() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), Default::default()).unwrap();
    let vm = PluginControlVM::new(&rt, "expired_plugin", "test", "control", "");
    let state = new_plugin_control_request_state(Duration::from_secs(1));
    state.cancel();
    let reply = Arc::new(vm::ReplySlot::default());
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "expired_plugin".to_string();
    let request = PluginControlRequest {
        plugin,
        event: PluginControlEvent::kind("action"),
        optional_handler: false,
        reply: Some(reply.clone()),
        state: Some(state),
        reservation: None,
        upgrade_lease: None,
    };
    assert!(vm.send_request(request, None).is_ok());
    let result = reply.wait(Instant::now() + Duration::from_secs(1), &vm.done).expect("canceled queued request was not discarded promptly");
    let err = result.err.expect("discarded request error");
    assert!(err_text(&err).contains("discarded before execution"), "error = {err:#}");
    vm.stop_vm();
    rt.close_runtime().unwrap();
}

/// Go TestPluginGojaControlQueuedRequestUsesOriginalDeadline.
#[test]
fn control_queued_request_uses_original_deadline() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "control_plugin", CONTROL_PLUGIN_KV);
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        "exports.onAction = function () {\n  var started = Date.now();\n  while (Date.now() - started < 500) {}\n  kv.set('late_side_effect', {value: true});\n};\n",
    );
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let rt = new_test_runtime(&db, &cfg);
    let vm = rt.get_plugin_control_vm(&plugin, "", "").unwrap();
    let state = new_plugin_control_request_state(Duration::from_millis(50));
    let reply = Arc::new(vm::ReplySlot::default());
    let request = PluginControlRequest {
        plugin: plugin.clone(),
        event: PluginControlEvent { action: Some(plugin.actions[0].clone()), ..PluginControlEvent::kind("action") },
        optional_handler: false,
        reply: Some(reply.clone()),
        state: Some(state),
        reservation: None,
        upgrade_lease: None,
    };
    assert!(vm.send_request(request, None).is_ok());
    let result = reply.wait(Instant::now() + Duration::from_secs(1), &vm.done).expect("deadline request did not return promptly");
    let err = result.err.expect("deadline error");
    assert!(err_text(&err).contains("timed out"), "error = {err:#}");
    std::thread::sleep(Duration::from_millis(100));
    assert!(kv_data(&db, "control_plugin", "late_side_effect").is_none(), "no late side effect");
    rt.close_runtime().unwrap();
}

#[derive(Default)]
struct MapControllerTest {
    calls: StdMutex<Vec<String>>,
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

impl PluginEBPFMapController for MapControllerTest {
    fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        self.calls.lock().unwrap().push(format!("get:{plugin_id}:{object_id}:{map_name}:{}", hex(key)));
        Ok(vec![0; 8])
    }
    fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("put:{plugin_id}:{object_id}:{map_name}:{}:{}", hex(key), hex(value)));
        Ok(())
    }
    fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(format!("delete:{plugin_id}:{object_id}:{map_name}:{}", hex(key)));
        Ok(())
    }
    fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
        self.calls.lock().unwrap().push(format!("clear:{plugin_id}:{object_id}:{map_name}"));
        Ok(())
    }
}

/// Go TestPluginGojaControlEBPFMapAPILegacyCallAllowsEmptyObject and the
/// reserved-map and undeclared-object checks.
#[test]
fn control_ebpf_map_api_legacy_and_reserved_maps() {
    let dir = TempDir::new();
    write_test_plugin(&dir.0, "control_plugin", &control_plugin_manifest(r#"["ebpf.map_read", "ebpf.map_write", "kv"]"#));
    write_plugin_control_script(
        &dir.0,
        "control_plugin",
        r#"
exports.onAction = function (ctx) {
  if (ctx.payload.mode === 'legacy') {
    ebpf.mapPut('counters', '0102', '0a0b');
    kv.set('value', {hex: ebpf.mapGet('counters', '0102')});
    ebpf.mapDelete('counters', '0102');
    ebpf.mapClear('counters');
  } else if (ctx.payload.mode === 'reserved') {
    ebpf.mapPut('tc_prog_chain_v4', '00', '00');
  } else {
    ebpf.mapPut('missing_object', 'counters', '00', '00');
  }
};
"#,
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "control_plugin");
    let db = open_test_db();
    let controller = Arc::new(MapControllerTest::default());
    let rt = new_plugin_control_manager(
        Some(db.db.clone()),
        Some(cfg.clone()),
        PluginControlControllers { map: Some(controller.clone()), ..Default::default() },
    )
    .unwrap();
    rt.apply_action(&plugin, &plugin.actions[0], br#"{"mode":"legacy"}"#).unwrap();
    assert_eq!(
        *controller.calls.lock().unwrap(),
        vec![
            "put:control_plugin::counters:0102:0a0b".to_string(),
            "get:control_plugin::counters:0102".to_string(),
            "delete:control_plugin::counters:0102".to_string(),
            "clear:control_plugin::counters".to_string(),
        ]
    );
    assert_contains_all(&kv_data(&db, "control_plugin", "value").unwrap(), &[r#""hex":"0000000000000000""#]);
    let err = rt.apply_action(&plugin, &plugin.actions[0], br#"{"mode":"reserved"}"#).unwrap_err();
    assert!(err_text(&err).contains("ebpf.mapPut: map tc_prog_chain_v4 is reserved for shared Veer TC tail-call chain"), "error = {err:#}");
    let err = rt.apply_action(&plugin, &plugin.actions[0], br#"{"mode":"undeclared"}"#).unwrap_err();
    assert!(err_text(&err).contains("ebpf.mapPut: object missing_object is not declared"), "error = {err:#}");
    rt.close_runtime().unwrap();
}

/// Go's log host methods: entries reach the plugin's log buffer with the
/// event of the handler.
#[test]
fn control_log_methods_record_entries() {
    let js = JsPlugin::new(
        CONTROL_PLUGIN_KV,
        "exports.onAction = function () {\n  log.info('hello', 'world', {token: 'x', count: 2});\n  log.warn('careful');\n};\n",
    );
    js.apply().unwrap();
    let (entries, _) = plugin_log_entries(&js.rt, "control_plugin", "", 10);
    let info = entries.iter().find(|entry| entry.level == "info").expect("info entry");
    assert_eq!(info.message, "hello world");
    assert_eq!(info.event, "action:apply");
    assert_eq!(info.fields.get("token"), Some(&GoValue::String("__redacted__".into())));
    assert!(entries.iter().any(|entry| entry.level == "warn" && entry.message == "careful"));
}

/// Go's `plugin.host()` through a handler: the runtime facts and limits.
#[test]
fn control_plugin_host_info() {
    let js = JsPlugin::new(
        CONTROL_PLUGIN_KV,
        "exports.onAction = function () {\n  var host = plugin.host();\n  kv.set('host', {abi: host.control_api_abi, core: host.core_priority, features: host.features.length > 0, order: host.kernel_engine_order});\n};\n",
    );
    js.apply().unwrap();
    assert_contains_all(&js.kv("host").unwrap(), &[r#""abi":1"#, r#""core":1000"#, r#""features":true"#]);
}

/// A handler's nested handler of the same plugin runs on the VM's thread
/// through the remote event invoker (Go's re-entrancy): nested events are
/// bounded and a recursive event key is rejected.
#[test]
fn nested_event_rules() {
    let rt = new_plugin_control_manager(None, Some(Arc::new(plugins_enabled_test_config(Config::default()))), Default::default()).unwrap();
    let host = PluginControlHost::new_unbound(control_plugin("nested", &[]));
    let host = {
        // A host bound to the runtime, as the VM builds it.
        let vm = PluginControlVM::new(&rt, "nested", "k", "control", "");
        let mut plugin = control_plugin("nested", &[]);
        plugin.control_main_path = "unused".into();
        plugin.plugin_manifest__control.as_mut().unwrap().resolved_sha256 = "0".repeat(64);
        let bound = PluginControlHost::new_for_vm(&vm, &rt, &plugin).unwrap();
        vm.stop_vm();
        drop(host);
        bound
    };
    let depth = Arc::new(AtomicUsize::new(0));
    let observed = depth.clone();
    let host_for_invoke = host.clone();
    let mut invoke = move |request: crate::plugin_host_protocol::PluginHostEventRequest| {
        observed.fetch_add(1, Ordering::SeqCst);
        // Run the same event again from inside the handler.
        let nested = host_for_invoke.run_remote_event(
            PluginControlEvent { action: Some(PluginAction { id: "a".into(), ..Default::default() }), ..PluginControlEvent::kind("action") },
            false,
            &mut |_| (crate::plugin_host_protocol::PluginHostEventResponse { handled: true, ..Default::default() }, None),
        );
        let _ = request;
        (crate::plugin_host_protocol::PluginHostEventResponse { handled: true, ..Default::default() }, nested.err)
    };
    let result = host.run_remote_event(
        PluginControlEvent { action: Some(PluginAction { id: "a".into(), ..Default::default() }), ..PluginControlEvent::kind("action") },
        false,
        &mut invoke,
    );
    let err = result.err.expect("recursive event must be rejected");
    assert_eq!(err_text(&err), "plugin control recursive event rejected: action:a");
    assert_eq!(depth.load(Ordering::SeqCst), 1);
    assert!(host.state.lock().event_stack.is_empty(), "the event stack unwinds");
    rt.close_runtime().unwrap();
}
