//! Ports of plugin_control_socket_test.go and plugin_control_socket_linux_test.go
//! (the manifest case is in plugin_control_netns/tests.rs). JS test plugins
//! run through the test engine; the test transport of test_support.rs
//! stands in for the network.

use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use veer_gocompat::json::{self, GoSlice, GoValue};

use super::test_support::*;
use super::*;
use crate::model::{Config, LoadedPlugin, PluginAction, PluginControl, PluginNetAccess};
use crate::plugin_control_runtime::test_support::*;
use crate::plugin_control_runtime::{plugin_control_vm_key, PluginControlManager};
use crate::plugin_control_socket_events::{PluginControlSocketEventRejected, PluginControlSocketWatchSpec};

fn strings(values: &[&str]) -> GoSlice<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

/// Go `testPersistentSocketPlugin`.
fn test_persistent_socket_plugin(dir: &Path, id: &str, permissions: &[&str], operations: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_api_version = "v1".into();
    plugin.plugin_manifest_id = id.into();
    plugin.plugin_manifest__name = "Socket Test".into();
    plugin.plugin_manifest__version = "0.1.0".into();
    plugin.plugin_manifest__kind = "control".into();
    plugin.plugin_manifest__stability = crate::plugin_runtime::PLUGIN_STABILITY_STABLE.into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        main: "control.js".into(),
        permissions: strings(permissions),
        net_access: vec![PluginNetAccess { interfaces: strings(&["eth*"]), operations: strings(operations), ..Default::default() }].into(),
        ..Default::default()
    }));
    plugin.status = "active".into();
    plugin.control_main_path = dir.join(id).join("control.js").to_string_lossy().into_owned();
    plugin
}

/// Go `pluginControlGenerationForTest`.
fn generation_for_test(plugin: &LoadedPlugin) -> String {
    plugin_control_vm_key(plugin, "control", "").unwrap()
}

/// Go `pluginControlKVDataForTest`.
fn kv(db: &TestDb, plugin_id: &str, key: &str) -> serde_json::Value {
    let raw = kv_data(&db.db, plugin_id, key).unwrap_or_else(|| panic!("plugin KV {plugin_id}/{key} was not written"));
    serde_json::from_str(&raw).unwrap()
}

/// Go `waitPluginControlKVDataForTest`.
fn wait_kv(db: &TestDb, plugin_id: &str, key: &str) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(raw) = kv_data(&db.db, plugin_id, key) {
            return serde_json::from_str(&raw).unwrap();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("plugin KV {plugin_id}/{key} was not written");
}

/// A runtime whose socket registry uses the test transport.
struct SocketRuntime {
    dir: TempDir,
    db: TestDb,
    rt: Arc<PluginControlManager>,
    transport: Arc<PluginControlSocketTestTransport>,
    registry: Arc<PluginControlSocketRegistry>,
}

impl SocketRuntime {
    fn new() -> SocketRuntime {
        let dir = TempDir::new();
        let db = open_test_db();
        let rt = new_test_runtime(&db, &Arc::new(plugins_enabled_test_config(Config::default())));
        let transport = PluginControlSocketTestTransport::new();
        let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
        *rt.ext.socket_registry.lock() = Some(registry.clone());
        SocketRuntime { dir, db, rt, transport, registry }
    }

    fn plugin(&self, id: &str, script: &str, permissions: &[&str], operations: &[&str]) -> LoadedPlugin {
        write_plugin_control_script(&self.dir.0, id, script);
        test_persistent_socket_plugin(&self.dir.0, id, permissions, operations)
    }

    fn apply(&self, plugin: &LoadedPlugin, action: &str, payload: &str) -> anyhow::Result<()> {
        self.rt.apply_action(plugin, &PluginAction { id: action.into(), ..Default::default() }, payload.as_bytes())
    }
}

impl Drop for SocketRuntime {
    fn drop(&mut self) {
        let _ = self.rt.close_runtime();
        self.transport.close_peers();
    }
}

/// Go TestPluginControlPersistentTCPSocketSurvivesHandlers.
#[test]
fn persistent_tcp_socket_survives_handlers() {
    let run = SocketRuntime::new();
    let plugin = run.plugin(
        "socket_plugin",
        r#"
var socketHandle = '';
exports.onAction = function (ctx) {
  var op = ctx.payload.op;
  if (op === 'open') {
    var opened = net.socket.open({
      network: 'tcp4',
      interface: 'eth0',
      remote_ip: '198.51.100.10',
      remote_port: 179,
      timeout_ms: 100
    });
    socketHandle = opened.handle;
    kv.set('opened', {handle: socketHandle, state: opened.state});
    return;
  }
  if (op === 'exchange') {
    var written = net.socket.write({handle: socketHandle, payload_hex: '010203', timeout_ms: 100});
    var reply = net.socket.read({handle: socketHandle, max_bytes: 64, timeout_ms: 100});
    var status = net.socket.status({handle: socketHandle});
    kv.set('exchange', {written: written.bytes, reply: reply.payload_hex, read: status.bytes_read, sent: status.bytes_written});
    return;
  }
  if (op === 'timeout') {
    kv.set('timeout', net.socket.read({handle: socketHandle, max_bytes: 64, timeout_ms: 10}));
    return;
  }
  if (op === 'close') {
    kv.set('closed', net.socket.close({handle: socketHandle}));
    socketHandle = '';
  }
};
"#,
        &["net.tcp", "kv"],
        &["tcp"],
    );
    run.apply(&plugin, "socket", r#"{"op":"open"}"#).unwrap();
    let mut peer = run.transport.next_peer();
    let opened = kv(&run.db, plugin.id(), "opened");
    assert!(opened["state"] == "open" && opened["handle"].as_str().is_some_and(|handle| handle.starts_with("sock_")), "opened = {opened}");

    let server = std::thread::spawn(move || {
        let request = read_full(&mut peer, 3, Duration::from_secs(3)).unwrap();
        assert_eq!(request, [1, 2, 3], "unexpected request payload");
        peer.write_all(&[0xaa, 0xbb]).unwrap();
        peer
    });
    run.apply(&plugin, "socket", r#"{"op":"exchange"}"#).unwrap();
    let _peer = server.join().unwrap();
    let exchange = kv(&run.db, plugin.id(), "exchange");
    assert!(exchange["written"] == 3 && exchange["reply"] == "aabb" && exchange["read"] == 2 && exchange["sent"] == 3, "exchange = {exchange}");

    run.apply(&plugin, "socket", r#"{"op":"timeout"}"#).unwrap();
    let timeout = kv(&run.db, plugin.id(), "timeout");
    assert!(timeout["timeout"] == true && timeout["eof"] == false, "timeout result = {timeout}");
    assert_eq!(run.registry.list(plugin.id(), &generation_for_test(&plugin)).len(), 1, "persistent socket count after timeout");

    run.apply(&plugin, "socket", r#"{"op":"close"}"#).unwrap();
    assert_eq!(kv(&run.db, plugin.id(), "closed")["closed"], true);
}

/// Go TestPluginControlPersistentSocketRequiresTCPNetAccess.
#[test]
fn persistent_socket_requires_tcp_net_access() {
    let run = SocketRuntime::new();
    let plugin = run.plugin(
        "socket_denied",
        "exports.onAction = function () {\n  net.socket.open({network: 'tcp4', interface: 'eth0', remote_ip: '198.51.100.10', remote_port: 179});\n};\n",
        &["net.tcp"],
        &["udp"],
    );
    let err = run.apply(&plugin, "socket", "{}").unwrap_err();
    assert!(format!("{err:#}").contains("net_access operation tcp on interface eth0 is not declared"), "{err:#}");
    assert_eq!(run.transport.dial_count(), 0, "dialled before the access check");
}

/// Go TestPluginControlPersistentSocketClosesOnDeactivate.
#[test]
fn persistent_socket_closes_on_deactivate() {
    let run = SocketRuntime::new();
    let plugin = run.plugin(
        "socket_cleanup",
        "exports.onAction = function () {\n  net.socket.open({network: 'tcp4', interface: 'eth0', remote_ip: '198.51.100.10', remote_port: 179});\n};\n",
        &["net.tcp"],
        &["tcp"],
    );
    run.apply(&plugin, "socket", "{}").unwrap();
    let mut peer = run.transport.next_peer();
    run.rt.reconcile_catalog(&crate::model::PluginCatalog::default());
    assert!(run.registry.list(plugin.id(), &generation_for_test(&plugin)).is_empty(), "sockets after deactivate");
    let result = read_full(&mut peer, 1, Duration::from_secs(1));
    assert!(result.as_ref().is_err_and(|err| err.kind() != std::io::ErrorKind::WouldBlock && err.kind() != std::io::ErrorKind::TimedOut), "peer read after deactivate = {result:?}, want a closed connection");
}

/// Go TestPluginControlSocketWatchDeliversTCPDataToPersistentWorker.
#[test]
fn socket_watch_delivers_tcp_data_to_persistent_worker() {
    let run = SocketRuntime::new();
    let plugin = run.plugin(
        "socket_watch",
        r#"
var socketHandle = '';
exports.onAction = function () {
  var opened = net.socket.open({network: 'tcp4', interface: 'eth0', remote_ip: '198.51.100.10', remote_port: 179});
  socketHandle = opened.handle;
  net.socket.watch({handle: socketHandle, worker: 'wire', handler: 'onWireData', max_bytes: 4096});
};
exports.onWireData = function (ctx) {
  kv.set('wire', {type: ctx.socket.type, payload: ctx.socket.payload_hex, worker: ctx.worker.name});
  net.socket.write({handle: ctx.socket.socket.handle, payload_hex: 'cc'});
};
"#,
        &["net.tcp", "kv", "worker"],
        &["tcp"],
    );
    run.apply(&plugin, "watch", "{}").unwrap();
    let mut peer = run.transport.next_peer();
    peer.write_all(&[0xaa, 0xbb]).unwrap();
    let reply = read_full(&mut peer, 1, Duration::from_secs(3)).expect("peer reply");
    assert_eq!(reply, [0xcc]);
    let wire = wait_kv(&run.db, plugin.id(), "wire");
    assert!(wire["type"] == "data" && wire["payload"] == "aabb" && wire["worker"] == "wire", "wire event = {wire}");
    let generation = generation_for_test(&plugin);
    let deadline = Instant::now() + Duration::from_secs(3);
    let infos = loop {
        let infos = run.registry.list(plugin.id(), &generation);
        if infos.len() == 1 && infos[0].watch.as_ref().is_some_and(|watch| watch.events == 1) {
            break infos;
        }
        assert!(Instant::now() < deadline, "watched socket info = {infos:?}");
        std::thread::sleep(Duration::from_millis(10));
    };
    let err = run.registry.read(plugin.id(), &generation, &infos[0].handle, 1, Duration::from_millis(1)).unwrap_err();
    assert!(format!("{err:#}").contains("is watched"), "manual read while watched: {err:#}");
}

/// Go TestPluginControlSocketWatchAcceptsAndWatchesChildConnection.
#[test]
fn socket_watch_accepts_and_watches_child_connection() {
    let run = SocketRuntime::new();
    let plugin = run.plugin(
        "socket_service",
        r#"
exports.onAction = function () {
  var listener = net.socket.listen({network: 'tcp4', interface: 'eth0', local_ip: '127.0.0.1', local_port: 179});
  kv.set('listener', {addr: listener.local_addr});
  net.socket.watch({handle: listener.handle, worker: 'service', handler: 'onAccept'});
};
exports.onAccept = function (ctx) {
  kv.set('accepted', {parent: ctx.socket.socket.handle, child: ctx.socket.accepted.handle});
  net.socket.watch({handle: ctx.socket.accepted.handle, worker: 'service', handler: 'onClientData'});
};
exports.onClientData = function (ctx) {
  kv.set('client', {payload: ctx.socket.payload_hex, parent: ctx.socket.socket.parent_handle});
};
"#,
        &["net.tcp", "kv", "worker"],
        &["tcp"],
    );
    run.apply(&plugin, "listen", "{}").unwrap();
    let listener = kv(&run.db, plugin.id(), "listener");
    let mut client = TcpStream::connect_timeout(&listener["addr"].as_str().unwrap().parse().unwrap(), Duration::from_secs(1)).unwrap();
    wait_kv(&run.db, plugin.id(), "accepted");
    client.write_all(&[0x10, 0x20]).unwrap();
    let data = wait_kv(&run.db, plugin.id(), "client");
    assert!(data["payload"] == "1020" && data["parent"].as_str().is_some_and(|parent| !parent.trim().is_empty()), "client event = {data}");
}

/// Go TestPluginControlSocketWatchRejectsDatagramWithoutClosingListener.
#[test]
fn socket_watch_rejects_datagram_without_closing_listener() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let listener = registry
        .listen("udp_watch", "generation-a", &PluginControlSocketListenRequest { network: "udp4".into(), interface: "eth0".into(), local_ip: ip("127.0.0.1"), local_port: 5353, ..Default::default() })
        .unwrap();
    let (delivered_tx, delivered_rx) = channel::<PluginControlSocketEvent>();
    let delivered_tx = Mutex::new(delivered_tx);
    let attempts = Arc::new(AtomicUsize::new(0));
    let handler_attempts = attempts.clone();
    registry
        .watch(
            "udp_watch",
            "generation-a",
            &listener.handle,
            PluginControlSocketWatchSpec { worker: "udp".into(), handler: "onDatagram".into(), max_bytes: 128 },
            Some(Arc::new(move |_owner, _spec, event| {
                if handler_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(anyhow::Error::new(PluginControlSocketEventRejected("denied test peer".into())));
                }
                delivered_tx.lock().unwrap().send(event.clone()).unwrap();
                Ok(())
            })),
        )
        .unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(&listener.local_addr).unwrap();
    client.send(&[0x01]).unwrap();
    client.send(&[0x02]).unwrap();
    let event = delivered_rx.recv_timeout(Duration::from_secs(3)).expect("the allowed datagram was not delivered");
    assert_eq!(event.payload.as_deref(), Some(&[0x02][..]));
    let info = registry.info("udp_watch", "generation-a", &listener.handle).unwrap();
    assert_eq!(info.watch.map(|watch| watch.rejected), Some(1), "listener after the rejection");
    registry.close_all();
}

/// Go TestPluginControlSocketWatchTransfersWithGeneration.
#[test]
fn socket_watch_transfers_with_generation() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let info = registry
        .open(
            "watch_upgrade",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() },
        )
        .unwrap();
    let mut peer = transport.next_peer();
    let (owners_tx, owners_rx) = channel::<PluginControlSocketOwner>();
    let owners_tx = Mutex::new(owners_tx);
    registry
        .watch(
            "watch_upgrade",
            "generation-a",
            &info.handle,
            PluginControlSocketWatchSpec { worker: "wire".into(), handler: "onWire".into(), max_bytes: 64 },
            Some(Arc::new(move |owner, _spec, _event| {
                owners_tx.lock().unwrap().send(owner.clone()).unwrap();
                Ok(())
            })),
        )
        .unwrap();
    let plugin = test_persistent_socket_plugin(Path::new("."), "watch_upgrade", &["net.tcp", "worker"], &["tcp"]);
    let plugin = LoadedPlugin {
        plugin_manifest__control: Some(Box::new(PluginControl {
            permissions: strings(&["net.tcp", "worker"]),
            net_access: vec![PluginNetAccess { interfaces: strings(&["eth0"]), operations: strings(&["tcp"]), ..Default::default() }].into(),
            ..Default::default()
        })),
        ..plugin
    };
    assert_eq!(registry.transfer_plugin_generation(&plugin, "generation-a", "generation-b").unwrap(), 1);
    peer.write_all(&[0x42]).unwrap();
    let owner = owners_rx.recv_timeout(Duration::from_secs(3)).expect("the transferred watcher did not deliver data");
    assert_eq!(owner.generation, "generation-b");
    let transferred = registry.info("watch_upgrade", "generation-b", &info.handle).unwrap();
    assert!(transferred.watch.is_some(), "transferred socket = {transferred:?}");
    registry.close_all();
}

/// Go TestPluginControlPersistentUDPRegistryAndTimeout.
#[test]
fn persistent_udp_registry_and_timeout() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let info = registry
        .open(
            "udp_plugin",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "udp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.53"), remote_port: 53, timeout: Duration::from_millis(100), ..Default::default() },
        )
        .unwrap();
    assert_eq!(info.kind, "datagram");
    assert_eq!(info.remote_addr, "198.51.100.53:53");
    let mut peer = transport.next_peer();
    let read = registry.read("udp_plugin", "generation-a", &info.handle, 64, Duration::from_millis(10)).unwrap();
    assert!(read.timeout, "Read(timeout) = {read:?}");
    let reader = std::thread::spawn(move || read_full(&mut peer, 2, Duration::from_secs(3)));
    registry.write("udp_plugin", "generation-a", &info.handle, &PluginControlSocketWriteRequest { payload: vec![0x10, 0x20], timeout: Duration::from_secs(1), ..Default::default() }).unwrap();
    assert_eq!(reader.join().unwrap().unwrap(), [0x10, 0x20]);
    registry.close_all();
}

/// Go TestPluginControlPersistentSocketListenAcceptAndDatagramReply.
#[test]
fn persistent_socket_listen_accept_and_datagram_reply() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let listener = registry
        .listen(
            "server_plugin",
            "generation-a",
            &PluginControlSocketListenRequest { network: "tcp4".into(), interface: "eth0".into(), local_ip: ip("127.0.0.1"), local_port: 179, no_delay: true, ..Default::default() },
        )
        .unwrap();
    let mut client = TcpStream::connect_timeout(&listener.local_addr.parse().unwrap(), Duration::from_secs(1)).unwrap();
    let (accepted, timed_out) = registry.accept("server_plugin", "generation-a", &listener.handle, Duration::from_secs(1)).unwrap();
    assert!(!timed_out && accepted.parent_handle == listener.handle && accepted.kind == "connection", "accepted = {accepted:?}");
    client.write_all(&[0x04, 0x05]).unwrap();
    let read = registry.read("server_plugin", "generation-a", &accepted.handle, 64, Duration::from_secs(1)).unwrap();
    assert_eq!(read.payload, [0x04, 0x05]);

    let packet = registry
        .listen("server_plugin", "generation-a", &PluginControlSocketListenRequest { network: "udp4".into(), interface: "eth0".into(), local_ip: ip("127.0.0.1"), local_port: 5353, ..Default::default() })
        .unwrap();
    let udp_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp_client.connect(&packet.local_addr).unwrap();
    udp_client.send(&[0x10]).unwrap();
    let datagram = registry.read("server_plugin", "generation-a", &packet.handle, 64, Duration::from_secs(1)).unwrap();
    assert!(datagram.payload == [0x10] && datagram.remote_addr.is_some(), "datagram = {datagram:?}");
    registry
        .write("server_plugin", "generation-a", &packet.handle, &PluginControlSocketWriteRequest { payload: vec![0x20], remote_addr: datagram.remote_addr.clone(), timeout: Duration::from_secs(1) })
        .unwrap();
    udp_client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut buf = [0u8; 1];
    udp_client.recv(&mut buf).unwrap();
    assert_eq!(buf, [0x20]);
    registry.close_all();
    transport.close_peers();
}

/// Go TestPluginControlPersistentSocketRejectsLateDialAfterGenerationClose.
#[test]
fn persistent_socket_rejects_late_dial_after_generation_close() {
    let transport = PluginControlSocketTestTransport::new();
    let (started_tx, started_rx) = channel::<()>();
    let (release_tx, release_rx) = channel::<()>();
    let (peer_tx, peer_rx) = channel::<TcpStream>();
    let started_tx = Mutex::new(started_tx);
    let release_rx = Mutex::new(release_rx);
    let peer_tx = Mutex::new(peer_tx);
    *transport.dial_func.lock().unwrap() = Some(Box::new(move |_req| {
        started_tx.lock().unwrap().send(()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
        pipe_conn(&peer_tx.lock().unwrap())
    }));
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let opener = registry.clone();
    let result = std::thread::spawn(move || {
        opener.open(
            "reload_plugin",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() },
        )
    });
    started_rx.recv_timeout(Duration::from_secs(1)).expect("dial did not start");
    registry.close_plugin_generation("reload_plugin", "generation-a");
    release_tx.send(()).unwrap();
    let err = result.join().unwrap().unwrap_err();
    assert!(crate::plugin_control_runtime::is_plugin_runtime_target_not_loaded(&err), "late Open() error = {err:#}, want stale generation rejection");
    let mut peer = peer_rx.recv().unwrap();
    let read = read_full(&mut peer, 1, Duration::from_secs(1));
    assert!(read.as_ref().is_err_and(|err| err.kind() != std::io::ErrorKind::WouldBlock && err.kind() != std::io::ErrorKind::TimedOut), "late dial peer read = {read:?}, want a closed connection");
    assert!(registry.list("reload_plugin", "generation-a").is_empty(), "stale generation sockets");
    registry.close_all();
}

/// Go TestPluginControlPersistentSocketLimitAndPluginIsolation.
#[test]
fn persistent_socket_limit_and_plugin_isolation() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let req = PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() };
    let mut first = None;
    for i in 0..PLUGIN_CONTROL_SOCKET_MAX_PER_PLUGIN {
        let info = registry.open("limited_plugin", "generation-a", &req).unwrap_or_else(|err| panic!("Open({i}): {err:#}"));
        first.get_or_insert(info);
    }
    let err = registry.open("limited_plugin", "generation-a", &req).unwrap_err();
    assert!(format!("{err:#}").contains("socket limit reached"), "Open(over limit) = {err:#}");
    let first = first.unwrap();
    assert!(is_plugin_control_socket_not_found(&registry.info("other_plugin", "generation-a", &first.handle).unwrap_err()), "cross-plugin Info");
    assert!(!registry.close("other_plugin", "generation-a", &first.handle).unwrap(), "cross-plugin Close");
    registry.close_all();
    transport.close_peers();
}

fn transfer_plugin(id: &str, permissions: &[&str]) -> LoadedPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = id.into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl {
        permissions: strings(permissions),
        net_access: vec![PluginNetAccess { interfaces: strings(&["eth0"]), operations: strings(&["tcp"]), ..Default::default() }].into(),
        ..Default::default()
    }));
    plugin
}

/// Go TestPluginControlSocketGenerationTransferIsAtomicAndPermissionChecked.
#[test]
fn generation_transfer_is_atomic_and_permission_checked() {
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let info = registry
        .open(
            "upgrade_plugin",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() },
        )
        .unwrap();
    let allowed = transfer_plugin("upgrade_plugin", &["net.tcp"]);
    let mut denied = allowed.clone();
    denied.plugin_manifest__control = Some(Box::new(PluginControl::default()));
    let err = registry.transfer_plugin_generation(&denied, "generation-a", "generation-b").unwrap_err();
    assert!(format!("{err:#}").contains("net.tcp"), "TransferPluginGeneration(denied) = {err:#}");
    registry.info("upgrade_plugin", "generation-a", &info.handle).expect("the old generation lost its socket after a rejected transfer");
    assert_eq!(registry.transfer_plugin_generation(&allowed, "generation-a", "generation-b").unwrap(), 1);
    assert!(is_plugin_control_socket_not_found(&registry.info("upgrade_plugin", "generation-a", &info.handle).unwrap_err()));
    assert_eq!(registry.info("upgrade_plugin", "generation-b", &info.handle).unwrap().handle, info.handle);
    registry.close_all();
    transport.close_peers();
}

/// Go TestPluginControlSocketGenerationTransferRejectsPendingOpenWithoutInvalidation.
#[test]
fn generation_transfer_rejects_pending_open_without_invalidation() {
    let transport = PluginControlSocketTestTransport::new();
    let (started_tx, started_rx) = channel::<()>();
    let (release_tx, release_rx) = channel::<()>();
    let (peer_tx, peer_rx) = channel::<TcpStream>();
    let started_tx = Mutex::new(started_tx);
    let release_rx = Mutex::new(release_rx);
    let peer_tx = Mutex::new(peer_tx);
    *transport.dial_func.lock().unwrap() = Some(Box::new(move |_req| {
        started_tx.lock().unwrap().send(()).unwrap();
        release_rx.lock().unwrap().recv().unwrap();
        pipe_conn(&peer_tx.lock().unwrap())
    }));
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    let opener = registry.clone();
    let result = std::thread::spawn(move || {
        opener.open(
            "upgrade_plugin",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() },
        )
    });
    started_rx.recv_timeout(Duration::from_secs(1)).expect("dial did not start");
    let err = registry.transfer_plugin_generation(&transfer_plugin("upgrade_plugin", &["net.tcp"]), "generation-a", "generation-b").unwrap_err();
    assert!(format!("{err:#}").contains("pending socket"), "TransferPluginGeneration(pending) = {err:#}");
    release_tx.send(()).unwrap();
    result.join().unwrap().expect("Open() after the rejected transfer");
    let _peer = peer_rx.recv().unwrap();
    assert_eq!(registry.list("upgrade_plugin", "generation-a").len(), 1, "old generation sockets");
    registry.close_all();
}

/// Go TestPluginControlSocketRejectsMalformedRuntimeRemoteEndpoints.
#[test]
fn rejects_malformed_runtime_remote_endpoints() {
    // accept
    {
        let (client, _peer) = loopback_pair();
        let conn = RemoteAddrConn {
            inner: Box::new(PluginControlTcpConn::new(client, "tcp").unwrap()),
            remote: Arc::new(Mutex::new(Some(PluginControlSocketAddr::Other("not-an-ip-endpoint".into())))),
        };
        let transport = EndpointTestTransport::default();
        *transport.listener.lock().unwrap() = Some(Box::new(TestListener { conn: Mutex::new(Some(Box::new(conn))), closed: AtomicBool::new(false) }));
        let registry = PluginControlSocketRegistry::new(Some(Arc::new(transport)));
        let opened = registry
            .listen("endpoint_plugin", "generation-a", &PluginControlSocketListenRequest { network: "tcp4".into(), interface: "eth0".into(), local_ip: ip("127.0.0.1"), local_port: 179, ..Default::default() })
            .unwrap();
        let err = registry.accept("endpoint_plugin", "generation-a", &opened.handle, Duration::from_secs(1)).unwrap_err();
        assert!(format!("{err:#}").contains("invalid remote endpoint"), "Accept() = {err:#}");
        let sockets = registry.list("endpoint_plugin", "generation-a");
        assert!(sockets.len() == 1 && sockets[0].handle == opened.handle, "sockets after the rejected accept = {sockets:?}");
        registry.close_all();
    }
    // datagram read
    {
        let closed = Arc::new(AtomicBool::new(false));
        let transport = EndpointTestTransport::default();
        *transport.packet.lock().unwrap() = Some(Box::new(TestPacketConn { remote: PluginControlSocketAddr::Other("bad-peer".into()), closed: closed.clone() }));
        let registry = PluginControlSocketRegistry::new(Some(Arc::new(transport)));
        let opened = registry
            .listen("endpoint_plugin", "generation-a", &PluginControlSocketListenRequest { network: "udp4".into(), interface: "eth0".into(), local_ip: ip("127.0.0.1"), local_port: 5353, ..Default::default() })
            .unwrap();
        let err = registry.read("endpoint_plugin", "generation-a", &opened.handle, 64, Duration::from_secs(1)).unwrap_err();
        assert!(format!("{err:#}").contains("invalid remote endpoint"), "Read() = {err:#}");
        assert!(registry.list("endpoint_plugin", "generation-a").is_empty(), "sockets after the rejected datagram");
        assert!(closed.load(Ordering::Acquire), "the malformed datagram socket was not closed");
        registry.close_all();
    }
    // generation transfer
    {
        let (client, _peer) = loopback_pair();
        let remote = Arc::new(Mutex::new(Some(PluginControlSocketAddr::Tcp("198.51.100.1:179".parse().unwrap()))));
        let conn = RemoteAddrConn { inner: Box::new(PluginControlTcpConn::new(client, "tcp").unwrap()), remote: remote.clone() };
        let transport = EndpointTestTransport::default();
        *transport.dial.lock().unwrap() = Some(Box::new(conn));
        let registry = PluginControlSocketRegistry::new(Some(Arc::new(transport)));
        let opened = registry
            .open(
                "endpoint_plugin",
                "generation-a",
                &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "eth0".into(), remote_ip: ip("198.51.100.1"), remote_port: 179, timeout: Duration::from_secs(1), ..Default::default() },
            )
            .unwrap();
        *remote.lock().unwrap() = Some(PluginControlSocketAddr::Other("corrupt-endpoint".into()));
        let err = registry.transfer_plugin_generation(&transfer_plugin("endpoint_plugin", &["net.tcp"]), "generation-a", "generation-b").unwrap_err();
        assert!(format!("{err:#}").contains("invalid remote endpoint"), "TransferPluginGeneration() = {err:#}");
        registry.info("endpoint_plugin", "generation-a", &opened.handle).expect("the old generation lost its socket after the rejected transfer");
        assert!(is_plugin_control_socket_not_found(&registry.info("endpoint_plugin", "generation-b", &opened.handle).unwrap_err()));
        registry.close_all();
    }
}

/// Go TestPluginGojaControlTransactionalUpgradeTransfersPersistentSocket.
#[test]
fn goja_control_transactional_upgrade_transfers_persistent_socket() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "socket_upgrade",
        r#"{
  "api_version": "v1",
  "id": "socket_upgrade",
  "name": "Socket Upgrade",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "apply", "runtime_update": "runtime_apply"}],
  "control": {
    "main": "control.js",
    "permissions": ["kv", "net.tcp"],
    "net_access": [{"interfaces": ["eth0"], "operations": ["tcp"]}]
  }
}"#,
    );
    let write_version = |version: i64| {
        write_plugin_control_script(
            &dir.0,
            "socket_upgrade",
            &format!(
                r#"
var buildVersion = {version};
var socketHandle = '';
exports.onAction = function (ctx) {{
  if (ctx.payload && ctx.payload.open) {{
    socketHandle = net.socket.open({{network: 'tcp4', interface: 'eth0', remote_ip: '198.51.100.1', remote_port: 179}}).handle;
  }}
  var status = net.socket.status({{handle: socketHandle}});
  kv.set('status', {{build: buildVersion, handle: socketHandle, state: status.state}});
}};
exports.onUpgradeSnapshot = function () {{ return {{handle: socketHandle}}; }};
exports.onUpgradeRestore = function (ctx) {{ socketHandle = (ctx.upgrade.state || {{}}).handle || ''; }};
"#
            ),
        );
    };
    write_version(1);
    let cfg = test_config(&dir.0);
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    let transport = PluginControlSocketTestTransport::new();
    let registry = PluginControlSocketRegistry::new(Some(transport.clone()));
    *rt.ext.socket_registry.lock() = Some(registry.clone());
    let reconcile = || {
        let mut catalog = crate::plugin_runtime::load_plugin_catalog_with_state(Some(&cfg), Some(&db.db));
        let snapshot = rt.reconcile_catalog(&catalog);
        crate::plugin_control_runtime::pending::apply_plugin_runtime_snapshot(&mut catalog, &snapshot);
        (catalog, snapshot)
    };
    let (catalog, _) = reconcile();
    let plugin = plugin_by_id_for_test(&catalog, "socket_upgrade");
    let action = plugin_action_by_id_for_test(&plugin, "apply");
    rt.apply_action(&plugin, &action, br#"{"open":true}"#).unwrap();
    transport.next_peer();
    let vm_key = || rt.mu.lock().control_vms.as_ref().and_then(|vms| vms.get("socket_upgrade")).map(|vm| vm.key.clone()).unwrap();
    let old_generation = vm_key();
    let old_sockets = registry.list(plugin.id(), &old_generation);
    assert_eq!(old_sockets.len(), 1, "old generation sockets");

    write_version(2);
    let (catalog, snapshot) = reconcile();
    let state = snapshot.state_for(plugin.id()).expect("socket upgrade state");
    assert!(state.error.is_empty(), "socket upgrade state = {state:?}");
    let plugin = plugin_by_id_for_test(&catalog, "socket_upgrade");
    let action = plugin_action_by_id_for_test(&plugin, "apply");
    let new_generation = vm_key();
    assert_ne!(old_generation, new_generation, "the control generation did not change");
    assert!(registry.list(plugin.id(), &old_generation).is_empty(), "old generation sockets after the upgrade");
    let new_sockets = registry.list(plugin.id(), &new_generation);
    assert!(new_sockets.len() == 1 && new_sockets[0].handle == old_sockets[0].handle, "new generation sockets = {new_sockets:?}");
    rt.apply_action(&plugin, &action, b"{}").unwrap();
    let status: serde_json::Value = serde_json::from_str(&kv_data(&db.db, plugin.id(), "status").unwrap()).unwrap();
    assert!(status["build"] == 2 && status["handle"] == old_sockets[0].handle.as_str(), "inherited socket status = {status}");
    let _ = rt.close_runtime();
    transport.close_peers();
}

/// The socket info and watch objects (the JSON the plugin receives).
#[test]
fn socket_objects_follow_go() {
    let mut info = PluginControlSocketInfo {
        handle: "sock_00".into(),
        network: "udp6".into(),
        kind: "datagram".into(),
        namespace: "".into(),
        interface: "eth0".into(),
        local_addr: "[::1]:5353".into(),
        state: "open".into(),
        created_at: veer_gocompat::time::GoTime::unix(1_700_000_000, 5),
        bytes_read: 3,
        ..Default::default()
    };
    let json_of = |info: &PluginControlSocketInfo| String::from_utf8(json::marshal(&crate::plugin_control_socket_api::plugin_control_socket_info_object(info)).unwrap()).unwrap();
    assert_eq!(
        json_of(&info),
        r#"{"bytes_read":3,"bytes_written":0,"created_at":"2023-11-14T22:13:20.000000005Z","handle":"sock_00","interface":"eth0","kind":"datagram","local_addr":"[::1]:5353","local_ip":"::1","local_port":5353,"namespace":"host","network":"udp6","state":"open"}"#
    );
    info.watch = Some(PluginControlSocketWatchInfo { worker: "w".into(), handler: "h".into(), max_bytes: 10, events: 1, ..Default::default() });
    info.parent_handle = "sock_01".into();
    info.last_error = "boom".into();
    info.remote_addr = "bad".into();
    let text = json_of(&info);
    assert!(text.contains(r#""watch":{"events":1,"handler":"h","max_bytes":10,"rejected":0,"worker":"w"}"#), "{text}");
    assert!(text.contains(r#""remote_addr":"bad""#) && !text.contains("remote_ip"), "{text}");
    assert!(text.contains(r#""parent_handle":"sock_01""#) && text.contains(r#""last_error":"boom""#), "{text}");
    let event = PluginControlSocketEvent { r#type: "data".into(), socket: info.clone(), payload: Some(vec![]), remote_addr: Some(PluginControlSocketAddr::Udp("[2001:db8::1]:53".parse().unwrap())), ..Default::default() };
    let GoValue::Object(object) = crate::plugin_control_socket_events::plugin_control_socket_event_object(&event) else { panic!("not an object") };
    assert_eq!(object["payload_hex"].as_str(), Some(""));
    assert_eq!(object["remote_ip"].as_str(), Some("2001:db8::1"));
    assert!(matches!(object["remote_port"], GoValue::Int(53)));
}

#[test]
fn network_helpers_follow_go() {
    assert_eq!(plugin_control_socket_resolve_network("TCP", None, ip("2001:db8::1")).unwrap(), "tcp6");
    assert_eq!(plugin_control_socket_resolve_network("udp", ip("10.0.0.1"), None).unwrap(), "udp4");
    assert_eq!(format!("{:#}", plugin_control_socket_resolve_network("tcp4", None, ip("::1")).unwrap_err()), "network tcp4 does not accept IPv6 addresses");
    assert_eq!(format!("{:#}", plugin_control_socket_resolve_network("udp6", ip("10.0.0.1"), None).unwrap_err()), "network udp6 does not accept IPv4 addresses");
    assert_eq!(format!("{:#}", normalize_plugin_control_socket_network("sctp").unwrap_err()), "network must be one of tcp, tcp4, tcp6, udp, udp4, udp6");
    assert_eq!(plugin_control_socket_remote_endpoint("[::1]:53"), Some((ip("::1").unwrap(), 53)));
    assert_eq!(plugin_control_socket_remote_endpoint(" 10.0.0.1:0 "), None);
    assert_eq!(plugin_control_socket_remote_endpoint("host:53"), None);
    assert_eq!(plugin_control_socket_address(None, 9), ":9");
    assert_eq!(plugin_control_socket_address(ip("::1").as_ref(), 9), "[::1]:9");
    assert_eq!(plugin_control_socket_permission("udp6"), ("net.udp", "udp"));
    let handle = new_plugin_control_socket_handle().unwrap();
    assert!(handle.starts_with("sock_") && handle.len() == 37, "{handle}");
}

/// Go TestPluginControlSocketLinuxLoopback.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "root: SO_BINDTODEVICE (run in the test box's namespace wrapper)"]
fn root_plugin_control_socket_linux_loopback() {
    let registry = PluginControlSocketRegistry::new(Some(new_plugin_control_socket_transport()));
    let tcp_listener = registry
        .listen("linux_socket", "generation-a", &PluginControlSocketListenRequest { network: "tcp4".into(), interface: "lo".into(), local_ip: ip("127.0.0.1"), no_delay: true, ..Default::default() })
        .expect("TCP Listen(lo)");
    let (tcp_ip, tcp_port) = plugin_control_socket_remote_endpoint(&tcp_listener.local_addr).expect("listener address");
    let tcp_client = registry
        .open(
            "linux_socket",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "lo".into(), remote_ip: Some(tcp_ip), remote_port: tcp_port, timeout: Duration::from_secs(1), no_delay: true, ..Default::default() },
        )
        .expect("TCP Open(lo)");
    let (tcp_server, timed_out) = registry.accept("linux_socket", "generation-a", &tcp_listener.handle, Duration::from_secs(1)).expect("TCP Accept(lo)");
    assert!(!timed_out);
    registry.write("linux_socket", "generation-a", &tcp_client.handle, &PluginControlSocketWriteRequest { payload: vec![1, 2], timeout: Duration::from_secs(1), ..Default::default() }).unwrap();
    assert_eq!(registry.read("linux_socket", "generation-a", &tcp_server.handle, 64, Duration::from_secs(1)).unwrap().payload, [1, 2]);

    let udp_listener = registry
        .listen("linux_socket", "generation-a", &PluginControlSocketListenRequest { network: "udp4".into(), interface: "lo".into(), local_ip: ip("127.0.0.1"), ..Default::default() })
        .expect("UDP Listen(lo)");
    let (udp_ip, udp_port) = plugin_control_socket_remote_endpoint(&udp_listener.local_addr).expect("udp address");
    let udp_client = registry
        .open(
            "linux_socket",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "udp4".into(), interface: "lo".into(), remote_ip: Some(udp_ip), remote_port: udp_port, timeout: Duration::from_secs(1), ..Default::default() },
        )
        .expect("UDP Open(lo)");
    registry.write("linux_socket", "generation-a", &udp_client.handle, &PluginControlSocketWriteRequest { payload: vec![3], timeout: Duration::from_secs(1), ..Default::default() }).unwrap();
    let udp_read = registry.read("linux_socket", "generation-a", &udp_listener.handle, 64, Duration::from_secs(1)).unwrap();
    assert!(udp_read.payload == [3] && udp_read.remote_addr.is_some(), "UDP Read(lo) = {udp_read:?}");
    registry
        .write("linux_socket", "generation-a", &udp_listener.handle, &PluginControlSocketWriteRequest { payload: vec![4], remote_addr: udp_read.remote_addr.clone(), timeout: Duration::from_secs(1) })
        .unwrap();
    assert_eq!(registry.read("linux_socket", "generation-a", &udp_client.handle, 64, Duration::from_secs(1)).unwrap().payload, [4]);
    // Go's error texts of a refused dial and a busy port.
    let err = registry
        .open(
            "linux_socket",
            "generation-a",
            &PluginControlSocketOpenRequest { network: "tcp4".into(), interface: "lo".into(), remote_ip: ip("127.0.0.1"), remote_port: 1, timeout: Duration::from_secs(1), ..Default::default() },
        )
        .unwrap_err();
    assert_eq!(format!("{err:#}"), "dial tcp4 127.0.0.1:1: connect: connection refused");
    let err = registry
        .listen(
            "linux_socket",
            "generation-a",
            &PluginControlSocketListenRequest { network: "udp4".into(), interface: "lo".into(), local_ip: Some(udp_ip), local_port: udp_port, ..Default::default() },
        )
        .unwrap_err();
    assert_eq!(format!("{err:#}"), format!("listen udp4 {}: bind: address already in use", udp_listener.local_addr));
    registry.close_all();
}
