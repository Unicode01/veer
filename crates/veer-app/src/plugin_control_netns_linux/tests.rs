//! Port of plugin_control_netns_linux_test.go. The TUN/TAP handle tests run
//! on pipes; the namespace-scoped test needs root and a private /run/netns
//! (the test box's unshare wrapper).

use std::time::{Duration, Instant};

use super::*;
use crate::model::{PluginControlNetAddrRequest, PluginControlNetNeighRequest, PluginControlNetRouteRequest, PluginControlNetRuleRequest};
use crate::plugin_control_l2::{PluginControlL2RecvRequest, PluginControlL2SendRequest};
use crate::plugin_control_net::{
    plugin_control_net_link_has_address, PluginControlNetAdmin, PluginControlNetBridgeRequest, PluginControlNetDummyRequest, PluginControlNetMasterRequest,
    PluginControlNetReadRequest, PluginControlNetVethRequest,
};
use crate::plugin_control_socket::{PluginControlSocketListenRequest, PluginControlSocketOpenRequest, PluginControlSocketRegistry, PluginControlSocketWriteRequest};

fn pipe() -> (OwnedFd, OwnedFd) {
    rustix::pipe::pipe_with(rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC).unwrap()
}

/// Go TestLinuxPluginTunTapCloseWakesBlockedRead.
#[test]
fn tuntap_close_wakes_blocked_read() {
    let (data_read, _data_write) = pipe();
    let (wake_read, wake_write) = pipe();
    let handle = Arc::new(LinuxPluginTunTapHandle::new("", data_read, wake_read, wake_write, PluginControlNetTunTapInfo::default()));
    let reader = handle.clone();
    let result = std::thread::spawn(move || reader.read(128, Duration::from_secs(15)));
    std::thread::sleep(Duration::from_millis(25));
    let started = Instant::now();
    handle.close().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1), "close waited {:?} for a blocked read", started.elapsed());
    let err = result.join().unwrap().unwrap_err();
    assert!(format!("{err:#}").contains("closing"), "blocked read error = {err:#}");
    assert!(format!("{:#}", handle.read(1, Duration::ZERO).unwrap_err()).contains("device is closed"));
}

static INTERRUPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn interrupting_poll(fds: &mut [PollFd<'_>], timeout_ms: i32) -> rustix::io::Result<usize> {
    if INTERRUPTS.load(Ordering::SeqCst) < 2 {
        INTERRUPTS.fetch_add(1, Ordering::SeqCst);
        return Err(Errno::INTR);
    }
    linux_plugin_tuntap_poll(fds, timeout_ms)
}

/// Go TestLinuxPluginTunTapReadRetriesInterruptedPoll: a signal
/// interrupting the poll is no device error.
#[test]
fn tuntap_read_retries_interrupted_poll() {
    let (data_read, data_write) = pipe();
    let (wake_read, wake_write) = pipe();
    let handle = LinuxPluginTunTapHandle::new("", data_read, wake_read, wake_write, PluginControlNetTunTapInfo::default()).with_poll(interrupting_poll);
    INTERRUPTS.store(0, Ordering::SeqCst);
    rustix::io::write(&data_write, b"pkt").unwrap();
    let packet = handle.read(128, Duration::from_secs(1)).unwrap();
    assert!(packet.packet == b"pkt" && !packet.timed_out, "read = {packet:?}");
    assert_eq!(INTERRUPTS.load(Ordering::SeqCst), 2);
    assert_eq!(handle.read_errors(), 0);
    // Interrupted while waiting for nothing: still a timeout.
    INTERRUPTS.store(0, Ordering::SeqCst);
    let packet = handle.read(128, Duration::from_millis(20)).unwrap();
    assert!(packet.timed_out, "idle read = {packet:?}");
    let snapshot = handle.snapshot();
    assert_eq!((snapshot.reads, snapshot.read_bytes), (1, 3));
}

/// A TUN/TAP write goes through the handle's descriptor and counts.
#[test]
fn tuntap_write_counts() {
    let (data_read, data_write) = pipe();
    let (wake_read, wake_write) = pipe();
    let handle = LinuxPluginTunTapHandle::new("", data_write, wake_read, wake_write, PluginControlNetTunTapInfo::default());
    assert_eq!(handle.write(b"abc").unwrap(), 3);
    let mut buf = [0u8; 8];
    assert_eq!(rustix::io::read(&data_read, &mut buf[..]).unwrap(), 3);
    assert_eq!((handle.snapshot().writes, handle.snapshot().write_bytes), (1, 3));
    handle.close().unwrap();
    assert!(format!("{:#}", handle.write(b"x").unwrap_err()).contains("device is closed"));
}

/// The provider without a TUN device: a missing namespace, an empty list.
#[test]
fn provider_reports_missing_namespaces() {
    let admin = LinuxPluginControlNetAdmin::new();
    assert!(!admin.namespace_lookup("veer-test-nosuch-ns").unwrap().1);
    assert!(admin.tuntap_list("probe").is_empty());
    let zero = LinuxPluginControlNetAdmin::default();
    assert_eq!(format!("{:#}", zero.namespace_lookup("x").unwrap_err()), "network provider is not initialized");
}

/// Go TestLinuxPluginScopedNamespaceNetworkAPIs.
#[test]
#[ignore = "root: a named network namespace (run in the test box's namespace wrapper with a private /run/netns)"]
fn root_linux_plugin_scoped_namespace_network_apis() {
    let base = Arc::new(LinuxPluginControlNetAdmin::new());
    let namespace = format!("veer-ns-{:x}", std::process::id() as u32 ^ Instant::now().elapsed().subsec_nanos());
    let created = base.namespace_ensure(&PluginControlNetNamespaceRequest { name: namespace.clone(), loopback_up: true }).expect("create named network namespace");
    assert!(created.created);
    struct Cleanup(Arc<LinuxPluginControlNetAdmin>, String, PluginControlNetNamespaceIdentity);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.namespace_delete(&self.1, &self.2);
        }
    }
    let _cleanup = Cleanup(base.clone(), namespace.clone(), created.info.identity.clone());
    let (again, present) = base.namespace_lookup(&namespace).unwrap();
    assert!(present && plugin_control_namespace_identity_equal(&again.identity, &created.info.identity));
    assert!(base.namespace_list().unwrap().iter().any(|info| info.name == namespace));

    let admin = crate::plugin_control_net_scope::plugin_control_net_admin_in_namespace(base.clone(), &namespace).unwrap();
    let dummy_name = "vnsdummy0";
    let dummy = admin.link_ensure_dummy(&PluginControlNetDummyRequest { namespace: namespace.clone(), name: dummy_name.into(), mtu: 1400, up: true }).unwrap();
    assert!(dummy.link.namespace == namespace && dummy.created, "scoped dummy result = {dummy:?}");
    assert!(!base.link_lookup(dummy_name).unwrap().1, "the scoped dummy leaked into the host namespace");

    let addr = PluginControlNetAddrRequest { namespace: namespace.clone(), interface: dummy_name.into(), cidr: "192.0.2.1/24".into(), ..Default::default() };
    admin.addr_replace(&addr).unwrap();
    let link = admin.link_get(dummy_name).unwrap();
    assert!(plugin_control_net_link_has_address(&link, "192.0.2.1/24"), "scoped address was not applied: {link:?}");
    let route = PluginControlNetRouteRequest { namespace: namespace.clone(), dst: "198.51.100.0/24".into(), dev: dummy_name.into(), table: 100, ..Default::default() };
    admin.route_replace(&route).unwrap();
    let states = admin.route_snapshot(&route).unwrap();
    assert!(states.len() == 1 && states[0].namespace == namespace, "scoped route snapshot = {states:?}");
    let rule = PluginControlNetRuleRequest { namespace: namespace.clone(), family: "ipv4".into(), priority: 30001, table: 100, iif: dummy_name.into(), ..Default::default() };
    admin.rule_replace(&rule).unwrap();
    assert_eq!(admin.rule_snapshot(&rule).unwrap().len(), 1);
    let neighbor = PluginControlNetNeighRequest { namespace: namespace.clone(), interface: dummy_name.into(), ip: "192.0.2.2".into(), mac: "02:00:00:00:00:02".into(), state: "permanent".into(), ..Default::default() };
    admin.neigh_replace(&neighbor).unwrap();
    assert_eq!(admin.neigh_snapshot(&neighbor).unwrap().len(), 1);
    let reader = admin.read_admin().expect("the scoped admin exposes the read-only inventory");
    let neighbors = reader.neigh_list(&PluginControlNetReadRequest { namespace: namespace.clone(), interface: dummy_name.into(), family: "ipv4".into() }).unwrap();
    assert!(
        neighbors.iter().any(|item| item.namespace == namespace && item.interface == dummy_name && item.ip == neighbor.ip && item.mac.eq_ignore_ascii_case(&neighbor.mac) && item.family == "ipv4"),
        "scoped neighbor inventory = {neighbors:?}"
    );

    let registry = PluginControlSocketRegistry::new(Some(crate::plugin_control_socket::new_plugin_control_socket_transport()));
    let listener = registry
        .listen("netns_test", "generation", &PluginControlSocketListenRequest { network: "udp4".into(), namespace: namespace.clone(), interface: "lo".into(), local_ip: Some("127.0.0.1".parse().unwrap()), ..Default::default() })
        .unwrap();
    let (_, port) = crate::plugin_control_socket::plugin_control_socket_remote_endpoint(&listener.local_addr).unwrap();
    let client = registry
        .open(
            "netns_test",
            "generation",
            &PluginControlSocketOpenRequest {
                network: "udp4".into(),
                namespace: namespace.clone(),
                interface: "lo".into(),
                remote_ip: Some("127.0.0.1".parse().unwrap()),
                remote_port: port,
                timeout: Duration::from_secs(1),
                ..Default::default()
            },
        )
        .unwrap();
    registry.write("netns_test", "generation", &client.handle, &PluginControlSocketWriteRequest { payload: b"veer-netns-udp".to_vec(), timeout: Duration::from_secs(1), ..Default::default() }).unwrap();
    let read = registry.read("netns_test", "generation", &listener.handle, 2048, Duration::from_secs(1)).unwrap();
    assert_eq!(read.payload, b"veer-netns-udp");
    assert!(listener.namespace == namespace && client.namespace == namespace, "socket namespaces = {} / {}", listener.namespace, client.namespace);
    registry.close_all();

    let veth = admin.link_ensure_veth(&PluginControlNetVethRequest { namespace: namespace.clone(), host: "vnsa0".into(), peer: "vnsb0".into(), mtu: 1500, up: true }).unwrap();
    let dst = crate::plugin_control_runtime::parse_plugin_control_mac(&veth.peer.mac).unwrap();
    let l2 = crate::plugin_control_l2::new_plugin_control_l2_transport();
    let receiver = {
        let namespace = namespace.clone();
        let l2 = l2.clone();
        std::thread::spawn(move || {
            l2.recv(&PluginControlL2RecvRequest { namespace, interface: "vnsb0".into(), ether_type: 0x88b5, timeout: Duration::from_secs(2), max_bytes: 2048, ..Default::default() })
        })
    };
    std::thread::sleep(Duration::from_millis(75));
    l2.send(&PluginControlL2SendRequest { namespace: namespace.clone(), interface: "vnsa0".into(), ether_type: 0x88b5, dst_mac: dst, payload: b"veer-netns-l2".to_vec(), ..Default::default() }).unwrap();
    let frame = receiver.join().unwrap().expect("scoped L2 frame");
    assert!(frame.namespace == namespace && frame.payload == b"veer-netns-l2", "scoped L2 frame = {frame:?}");

    let bridge_name = "vnsbr0";
    let bridge = admin.link_ensure_bridge(&PluginControlNetBridgeRequest { namespace: namespace.clone(), name: bridge_name.into(), mtu: 1500, up: true }).unwrap();
    assert_eq!(bridge.namespace, namespace);
    admin.link_set_master(&PluginControlNetMasterRequest { namespace: namespace.clone(), link: "vnsb0".into(), master: bridge_name.into(), up: true }).unwrap();
    l2.send(&PluginControlL2SendRequest { namespace: namespace.clone(), interface: "vnsa0".into(), ether_type: 0x88b5, dst_mac: [0xff; 6], payload: b"veer-netns-fdb".to_vec(), ..Default::default() }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let entries = reader.bridge_fdb_list(&PluginControlNetReadRequest { namespace: namespace.clone(), interface: bridge_name.into(), ..Default::default() }).unwrap();
        if entries.iter().any(|item| item.namespace == namespace && item.interface == "vnsb0" && item.bridge == bridge_name && item.mac.eq_ignore_ascii_case(&veth.host.mac)) {
            break;
        }
        assert!(Instant::now() < deadline, "scoped bridge FDB inventory = {entries:?}, want learned {} on vnsb0", veth.host.mac);
        std::thread::sleep(Duration::from_millis(25));
    }

    admin.neigh_delete(&neighbor).unwrap();
    admin.rule_delete(&rule).unwrap();
    admin.route_delete(&route).unwrap();
    admin.addr_delete(&addr).unwrap();
    admin.link_delete("vnsa0").unwrap();
    admin.link_delete(bridge_name).unwrap();
    admin.link_delete(dummy_name).unwrap();
}

/// Go TestPluginHostMountNamespaceServiceLifecycle
/// (plugin_control_mountns_linux_test.go): run inside the deployment
/// service unit with VEER_RUN_SERVICE_PLATFORM_TEST=1, phases create,
/// reuse and delete across service restarts.
#[test]
fn plugin_host_mount_namespace_service_lifecycle() {
    if std::env::var("VEER_RUN_SERVICE_PLATFORM_TEST").as_deref() != Ok("1") {
        eprintln!("skip: set VEER_RUN_SERVICE_PLATFORM_TEST=1 inside the deployment service unit");
        return;
    }
    let before: Vec<_> = ["mnt", "net"].iter().map(|kind| std::fs::read_link(format!("/proc/thread-self/ns/{kind}")).unwrap()).collect();
    let name = std::env::var("VEER_SERVICE_TEST_NAMESPACE").unwrap_or_default();
    validate_plugin_control_namespace_name(&name, false).unwrap();
    let state_path = std::env::var("VEER_SERVICE_TEST_IDENTITY_FILE").unwrap_or_default();
    let admin = LinuxPluginControlNetAdmin::new();
    let phase = std::env::var("VEER_SERVICE_TEST_PHASE").unwrap_or_default();
    match phase.as_str() {
        "create" => {
            let created = admin.namespace_ensure(&PluginControlNetNamespaceRequest { name: name.clone(), loopback_up: true }).unwrap();
            assert!(created.created, "create = {created:?}");
            std::fs::write(&state_path, veer_gocompat::json::marshal(&created.info.identity).unwrap()).unwrap();
        }
        "reuse" | "delete" => {
            let identity: PluginControlNetNamespaceIdentity = veer_gocompat::json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            if phase == "reuse" {
                let result = admin.namespace_ensure(&PluginControlNetNamespaceRequest { name: name.clone(), loopback_up: true }).unwrap();
                assert!(!result.created && plugin_control_namespace_identity_equal(&result.info.identity, &identity), "namespace changed across a service restart: {result:?}");
                let wrong = PluginControlNetNamespaceIdentity { inode: identity.inode + 1, ..identity.clone() };
                assert!(admin.namespace_delete(&name, &wrong).is_err(), "namespace deletion accepted a stale identity");
            } else {
                admin.namespace_delete(&name, &identity).unwrap();
            }
        }
        other => panic!("unknown lifecycle phase {other:?}"),
    }
    if phase != "delete" {
        let link = std::fs::read_link(format!("/proc/1/root/run/netns/{name}"));
        let fd = rustix::fs::open(format!("/proc/1/root/run/netns/{name}").as_str(), OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).expect("the namespace is mounted in the host");
        assert_eq!(rustix::fs::fstatfs(&fd).unwrap().f_type as i64, NSFS_MAGIC, "not a namespace file: {link:?}");
    }
    let after: Vec<_> = ["mnt", "net"].iter().map(|kind| std::fs::read_link(format!("/proc/thread-self/ns/{kind}")).unwrap()).collect();
    assert_eq!(before, after, "the broker changed the caller's namespaces");
}

/// Not in Go's tests: a TUN and a TAP device made through the real
/// provider (TUNSETIFF) in the current network namespace. They live as
/// long as their descriptor, so closing the handle removes them.
#[test]
#[ignore = "root: creates TUN/TAP devices (run in the test box's namespace wrapper)"]
fn root_linux_plugin_tuntap_ensure_creates_devices() {
    let admin = LinuxPluginControlNetAdmin::new();
    for (mode, name) in [("tun", "vtuntest0"), ("tap", "vtaptest0")] {
        let req = PluginControlNetTunTapRequest { name: name.into(), namespace: "host".into(), mode: mode.into(), mtu: 1400, up: true };
        let made = admin.tuntap_ensure("probe", &req).unwrap_or_else(|err| panic!("{mode} ensure: {err:#}"));
        assert!(made.created && made.info.if_index > 0 && made.info.mtu == 1400 && made.info.up && made.info.mode == mode, "{mode}: {made:?}");
        let again = admin.tuntap_ensure("probe", &req).unwrap();
        assert!(!again.created && again.info.if_index == made.info.if_index, "{mode} again: {again:?}");
        assert!(admin.tuntap_ensure("other", &req).is_err(), "another plugin must not take {name}");
        assert!(admin.link_lookup(name).unwrap().1, "{name} is missing after ensure");
        admin.tuntap_close("probe", &PluginControlNetTunTapCloseRequest { name: name.into(), namespace: "host".into(), if_index: made.info.if_index }).unwrap();
        assert!(!admin.link_lookup(name).unwrap().1, "closing the descriptor did not remove {name}");
    }
}

// ---- plugin_integration_linux_test.go: namespaces and TUN/TAP ----

use crate::plugin_integration_test_support as itest;

/// Go TestPluginNamespaceTunTapLinuxIntegration: a named namespace, a TUN
/// in it that reads a packet the namespace sends and writes it back; the
/// namespace cannot be deleted while the TUN is open, and can once it is
/// closed.
#[test]
#[ignore = "root: a named network namespace and a TUN device (run in the test box's namespace wrapper with a private /run/netns)"]
fn root_plugin_namespace_tuntap_linux_integration() {
    let admin = Arc::new(LinuxPluginControlNetAdmin::new());
    let namespace = itest::integration_link_name("fwns");
    struct Cleanup(Arc<LinuxPluginControlNetAdmin>, String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.0.tuntap_close_all("integration");
            let _ = self.0.namespace_delete(&self.1, &PluginControlNetNamespaceIdentity::default());
        }
    }
    let _cleanup = Cleanup(admin.clone(), namespace.clone());

    let ns_result = admin.namespace_ensure(&PluginControlNetNamespaceRequest { name: namespace.clone(), loopback_up: true });
    let ns_result = match ns_result {
        Ok(result) if result.created && result.info.identity.inode != 0 => result,
        other => panic!("ensure namespace = {other:?}"),
    };
    let lookup = admin.namespace_lookup(&namespace);
    assert!(
        lookup.as_ref().is_ok_and(|(current, present)| *present && plugin_control_namespace_identity_equal(&current.identity, &ns_result.info.identity)),
        "namespace lookup = {lookup:?}"
    );

    let device = admin.tuntap_ensure("integration", &PluginControlNetTunTapRequest { name: "fwtun0".into(), namespace: namespace.clone(), mode: "tun".into(), mtu: 1400, up: true });
    let device = match device {
        Ok(device) if device.created && device.info.if_index >= 1 && device.info.mtu == 1400 => device,
        other => panic!("ensure TUN = {other:?}"),
    };
    linux_plugin_run_in_namespace(&namespace, &mut || {
        let link = netlink::link_by_name("fwtun0")?;
        let mut addr = netlink::parse_addr("198.18.0.1/24")?;
        netlink::addr_replace(Some(&link), &mut addr)?;
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.connect("198.18.0.2:19000")?;
        socket.send(b"veer-tuntap-probe")?;
        Ok(())
    })
    .unwrap_or_else(|err| panic!("generate namespace packet: {err:#}"));
    let mut packet = PluginControlNetTunTapPacket::default();
    let mut result: Result<()> = Ok(());
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut attempts = 0;
    while attempts < 16 && Instant::now() < deadline {
        attempts += 1;
        match admin.tuntap_read(
            "integration",
            &PluginControlNetTunTapReadRequest {
                name: "fwtun0".into(),
                namespace: namespace.clone(),
                max_bytes: crate::plugin_control_netns::PLUGIN_CONTROL_TUNTAP_MAX_PACKET_BYTES,
                timeout: Duration::from_millis(200),
            },
        ) {
            Ok(read) => {
                packet = read;
                if packet.packet.len() >= 20 && packet.packet[0] >> 4 == 4 {
                    break;
                }
            }
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }
    assert!(
        result.is_ok() && packet.packet.len() >= 20 && packet.packet[0] >> 4 == 4,
        "read IPv4 TUN packet: bytes={} timed_out={} err={:?}",
        packet.packet.len(),
        packet.timed_out,
        result.err().map(|err| format!("{err:#}"))
    );
    let written = admin.tuntap_write("integration", &PluginControlNetTunTapWriteRequest { name: "fwtun0".into(), namespace: namespace.clone(), packet: packet.packet.clone() });
    assert!(written.as_ref().is_ok_and(|n| *n == packet.packet.len() as i64), "write TUN packet: {written:?}");
    let busy = admin.namespace_delete(&namespace, &ns_result.info.identity);
    assert!(
        busy.as_ref().is_err_and(|err| format!("{err:#}").contains("open managed TUN/TAP")),
        "namespace deletion with open TUN error = {:?}",
        busy.map_err(|err| format!("{err:#}"))
    );
    admin
        .tuntap_close("integration", &PluginControlNetTunTapCloseRequest { name: "fwtun0".into(), namespace: namespace.clone(), if_index: device.info.if_index })
        .unwrap_or_else(|err| panic!("close TUN: {err:#}"));
    admin.namespace_delete(&namespace, &ns_result.info.identity).unwrap_or_else(|err| panic!("delete namespace: {err:#}"));
    let gone = admin.namespace_lookup(&namespace);
    assert!(gone.as_ref().is_ok_and(|(_, present)| !present), "namespace still present: {gone:?}");
}

const NETNS_CRASH_PLUGIN: &str = "netns_crash_linux";
const NETNS_CRASH_HELPER: &str = "plugin_control_netns_linux::tests::helper_plugin_namespace_tuntap_crash_recovery_process";

/// Go TestPluginNamespaceTunTapCrashRecoveryLinuxIntegration: a helper
/// process creates a namespace and a TUN in it, records both as owned
/// resources and is killed (SIGKILL). The TUN dies with its descriptor,
/// the namespace and the two leases stay, and the ownership cleanup removes
/// the namespace and the leases.
#[test]
#[ignore = "root: a named network namespace and a TUN device in a helper process (run in the test box's namespace wrapper)"]
fn root_plugin_namespace_tuntap_crash_recovery_linux_integration() {
    let namespace = itest::integration_link_name("fwnc");
    let base: Arc<dyn crate::plugin_control_net::PluginControlNetAdmin> = Arc::new(LinuxPluginControlNetAdmin::new());
    let provider = base.network_provider().expect("the Linux admin is a provider");
    struct Cleanup(Arc<dyn crate::plugin_control_net::PluginControlNetAdmin>, String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            if let Some(provider) = self.0.network_provider() {
                let _ = provider.namespace_delete(&self.1, &PluginControlNetNamespaceIdentity::default());
            }
        }
    }
    let _cleanup = Cleanup(base.clone(), namespace.clone());

    let test_dir = crate::db::test_support::TempDir::new();
    let db_path = test_dir.join("netns-crash.db");
    crate::db::init_db(&db_path).unwrap().close().unwrap();
    let ready_path = test_dir.join("ready");
    let output_path = test_dir.join("helper.log");
    let output = std::fs::File::create(&output_path).unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NETNS_CRASH_HELPER, "--ignored", "--nocapture", "--test-threads=1"])
        .env("VEER_PLUGIN_NETNS_CRASH_HELPER", "1")
        .env("VEER_PLUGIN_NETNS_CRASH_DB", &db_path)
        .env("VEER_PLUGIN_NETNS_CRASH_NAME", &namespace)
        .env("VEER_PLUGIN_NETNS_CRASH_READY", &ready_path)
        .stdin(std::process::Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::fs::metadata(&ready_path).is_err() {
        if Instant::now() > deadline || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("netns crash helper did not become ready: {}", std::fs::read_to_string(&output_path).unwrap_or_default());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    let _ = child.wait();

    let lookup = provider.namespace_lookup(&namespace);
    assert!(lookup.as_ref().is_ok_and(|(_, present)| *present), "namespace after SIGKILL: {lookup:?}");
    linux_plugin_run_in_namespace(&namespace, &mut || match netlink::link_by_name("fwtun0") {
        Ok(_) => Err(anyhow!("TUN survived owner process SIGKILL")),
        Err(_) => Ok(()),
    })
    .unwrap_or_else(|err| panic!("{err:#}"));

    let db = crate::db::init_db(&db_path).unwrap();
    let owned = veer_store::get_plugin_owned_resources(&db, NETNS_CRASH_PLUGIN);
    assert!(owned.as_ref().is_ok_and(|owned| owned.len() == 2), "owned resources after SIGKILL = {owned:?}");
    crate::plugin_resource_ownership::cleanup_plugin_owned_resources(Some(&db), Some(&base), NETNS_CRASH_PLUGIN)
        .unwrap_or_else(|err| panic!("recover namespace ownership: {err:#}"));
    let lookup = provider.namespace_lookup(&namespace);
    assert!(lookup.as_ref().is_ok_and(|(_, present)| !present), "namespace after recovery: {lookup:?}");
    let owned = veer_store::get_plugin_owned_resources(&db, NETNS_CRASH_PLUGIN);
    assert!(owned.as_ref().is_ok_and(|owned| owned.is_empty()), "owned resources after recovery = {owned:?}");
    let _ = db.close();
}

/// The helper process of [`root_plugin_namespace_tuntap_crash_recovery_linux_integration`]
/// (Go TestPluginNamespaceTunTapCrashRecoveryHelperProcess): does nothing
/// unless VEER_PLUGIN_NETNS_CRASH_HELPER=1; then sets up, signals ready and
/// waits to be killed.
#[test]
#[ignore = "helper process of root_plugin_namespace_tuntap_crash_recovery_linux_integration"]
fn helper_plugin_namespace_tuntap_crash_recovery_process() {
    if std::env::var("VEER_PLUGIN_NETNS_CRASH_HELPER").as_deref() != Ok("1") {
        return;
    }
    // The admin holds the TUN's descriptor: it must outlive the setup.
    let _held = run_plugin_namespace_tuntap_crash_recovery_helper().unwrap_or_else(|err| panic!("{err:#}"));
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Go `runPluginNamespaceTunTapCrashRecoveryHelper`.
fn run_plugin_namespace_tuntap_crash_recovery_helper() -> Result<(Arc<LinuxPluginControlNetAdmin>, veer_store::Db)> {
    let db = crate::db::init_db(&std::env::var("VEER_PLUGIN_NETNS_CRASH_DB").unwrap_or_default())?;
    let admin = Arc::new(LinuxPluginControlNetAdmin::new());
    let namespace = std::env::var("VEER_PLUGIN_NETNS_CRASH_NAME").unwrap_or_default();
    let ns_result = admin.namespace_ensure(&PluginControlNetNamespaceRequest { name: namespace.clone(), loopback_up: true })?;
    let boot_id = crate::plugin_resource_ownership::plugin_ownership_boot_id();
    crate::plugin_control_netns::add_plugin_owned_network_resource(
        &db,
        NETNS_CRASH_PLUGIN,
        crate::plugin_resource_ownership::PLUGIN_OWNED_RESOURCE_TYPE_NAMESPACE,
        &namespace,
        &crate::model::PluginOwnedNamespaceClaim { name: namespace.clone(), identity: ns_result.info.identity.clone(), boot_id: boot_id.clone(), ..Default::default() },
    )?;
    let device = admin.tuntap_ensure(NETNS_CRASH_PLUGIN, &PluginControlNetTunTapRequest { name: "fwtun0".into(), namespace: namespace.clone(), mode: "tun".into(), mtu: 0, up: true })?;
    let key = plugin_control_tuntap_resource_key(&namespace, "fwtun0");
    crate::plugin_control_netns::add_plugin_owned_network_resource(
        &db,
        NETNS_CRASH_PLUGIN,
        crate::plugin_resource_ownership::PLUGIN_OWNED_RESOURCE_TYPE_TUN_TAP,
        &key,
        &crate::model::PluginOwnedTunTapClaim {
            name: "fwtun0".into(),
            namespace: namespace.clone(),
            mode: "tun".into(),
            if_index: device.info.if_index,
            namespace_identity: ns_result.info.identity.clone(),
            boot_id,
            ..Default::default()
        },
    )?;
    std::fs::write(std::env::var("VEER_PLUGIN_NETNS_CRASH_READY").unwrap_or_default(), "ready")?;
    Ok((admin, db))
}
