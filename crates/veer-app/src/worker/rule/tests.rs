//! worker_hot_reload_test.go (diffs and retries) and the worker processes
//! driven through a fake daemon on the control connection (the IPC is the
//! contract between the Go and the Rust daemon and workers).

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::engine::{run_userspace_worker_with, CancelOnDrain, RangeWorkerKind, RuleWorkerKind, UserspaceWorker};
use super::*;
use crate::model::PortRange;
use crate::range_worker::{diff_range_configs, retry_unavailable_range_bindings, RangeBinding};
use crate::worker::drain_ticker;
use crate::worker::test_support::{free_port, port_guard, FakeDaemon, TcpDialerForTests};

fn rule(id: i64, iface: &str, ip: &str, port: i64, out_iface: &str, out_ip: &str, out_source: &str, out_port: i64, transparent: bool) -> Rule {
    Rule {
        id,
        in_interface: iface.into(),
        in_ip: ip.into(),
        in_port: port,
        out_interface: out_iface.into(),
        out_ip: out_ip.into(),
        out_source_ip: out_source.into(),
        out_port,
        protocol: "tcp".into(),
        transparent,
        ..Default::default()
    }
}

// TestDiffRuleConfigsKeepsOnlyDataplaneEquivalentRules.
#[test]
fn diff_rule_configs_keeps_only_dataplane_equivalent_rules() {
    let current = BTreeMap::from([
        (1, Rule { remark: "before".into(), tag: "before".into(), engine_preference: "auto".into(), ..rule(1, "vmbr0", "198.51.100.10", 20022, "vmbr1", "192.0.2.6", "198.51.100.10", 22, false) }),
        (2, rule(2, "vmbr0", "0.0.0.0", 30022, "vmbr1", "192.0.2.7", "", 22, true)),
    ]);
    let desired = vec![
        Rule { remark: "after".into(), tag: "after".into(), engine_preference: "kernel".into(), ..rule(1, "vmbr0", "198.51.100.10", 20022, "vmbr1", "192.0.2.6", "198.51.100.10", 22, false) },
        rule(2, "vmbr0", "0.0.0.0", 30022, "vmbr1", "192.0.2.8", "", 22, true),
        rule(3, "vmbr0", "0.0.0.0", 40022, "vmbr1", "192.0.2.9", "", 22, true),
    ];
    let diff = diff_rule_configs(Some(&current), &desired);
    assert_eq!(diff.keep_ids, BTreeSet::from([1]));
    assert_eq!(diff.start.iter().map(|r| r.id).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(diff.stop_ids, [2]);
    assert_eq!(diff.desired.len(), 3);
}

// TestRetryMissingRuleBindingsRestartsUnboundUnchangedRule.
#[test]
fn retry_missing_rule_bindings_restarts_unbound_unchanged_rule() {
    let r = Rule { id: 7, in_ip: "127.0.0.1".into(), in_port: 10007, out_ip: "127.0.0.1".into(), out_port: 22, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let mut keep = BTreeSet::from([7]);
    let (start, stop) = retry_unavailable_rule_bindings(&mut keep, Vec::new(), Vec::new(), &[r], &BTreeMap::new());
    assert_eq!(start.iter().map(|r| r.id).collect::<Vec<_>>(), [7]);
    assert!(stop.is_empty());
    assert!(!keep.contains(&7));
}

// TestRetryRuleBindingWithoutGroupRestarts.
#[test]
fn retry_rule_binding_without_group_restarts() {
    let r = Rule { id: 8, protocol: "tcp+udp".into(), ..Default::default() };
    let mut keep = BTreeSet::from([8]);
    let bindings = BTreeMap::from([(8, Arc::new(RuleBinding::default()))]);
    let (start, stop) = retry_unavailable_rule_bindings(&mut keep, Vec::new(), Vec::new(), &[r], &bindings);
    assert_eq!(start.iter().map(|r| r.id).collect::<Vec<_>>(), [8]);
    assert_eq!(stop, [8]);
}

fn pr(id: i64, iface: &str, ip: &str, start: i64, end: i64, out_ip: &str, out_source: &str, out_start: i64, protocol: &str, transparent: bool) -> PortRange {
    PortRange {
        id,
        in_interface: iface.into(),
        in_ip: ip.into(),
        start_port: start,
        end_port: end,
        out_interface: "vmbr1".into(),
        out_ip: out_ip.into(),
        out_source_ip: out_source.into(),
        out_start_port: out_start,
        protocol: protocol.into(),
        transparent,
        ..Default::default()
    }
}

// TestDiffRangeConfigsKeepsOnlyDataplaneEquivalentRanges.
#[test]
fn diff_range_configs_keeps_only_dataplane_equivalent_ranges() {
    let current = BTreeMap::from([
        (1, PortRange { remark: "before".into(), ..pr(1, "vmbr0", "198.51.100.10", 10000, 10010, "192.0.2.6", "198.51.100.10", 20000, "tcp", false) }),
        (2, pr(2, "vmbr0", "0.0.0.0", 20000, 20010, "192.0.2.7", "", 30000, "udp", true)),
    ]);
    let desired = vec![
        PortRange { remark: "after".into(), tag: "after".into(), ..pr(1, "vmbr0", "198.51.100.10", 10000, 10010, "192.0.2.6", "198.51.100.10", 20000, "tcp", false) },
        pr(2, "vmbr0", "0.0.0.0", 20000, 20010, "192.0.2.8", "", 30000, "udp", true),
        pr(3, "vmbr0", "0.0.0.0", 30000, 30010, "192.0.2.9", "", 40000, "tcp", true),
    ];
    let diff = diff_range_configs(Some(&current), &desired);
    assert_eq!(diff.keep_ids, BTreeSet::from([1]));
    assert_eq!(diff.start.iter().map(|r| r.id).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(diff.stop_ids, [2]);
    assert_eq!(diff.desired.len(), 3);
}

// TestRetryMissingRangeBindingsRestartsUnboundUnchangedRange and
// TestRetryRangeBindingWithoutGroupRestarts.
#[test]
fn retry_range_bindings() {
    let p = PortRange { id: 9, in_ip: "127.0.0.1".into(), start_port: 10009, end_port: 10010, out_ip: "127.0.0.1".into(), out_start_port: 22, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let mut keep = BTreeSet::from([9]);
    let (start, stop) = retry_unavailable_range_bindings(&mut keep, Vec::new(), Vec::new(), &[p], &BTreeMap::new());
    assert_eq!((start.len(), stop.len(), keep.contains(&9)), (1, 0, false));
    let p = PortRange { id: 10, protocol: "tcp".into(), ..Default::default() };
    let mut keep = BTreeSet::from([10]);
    let bindings = BTreeMap::from([(10, Arc::new(RangeBinding::default()))]);
    let (start, stop) = retry_unavailable_range_bindings(&mut keep, Vec::new(), Vec::new(), &[p], &bindings);
    assert_eq!((start.len(), stop), (1, vec![10]));
}

#[test]
fn stats_reports_and_speeds() {
    let st = RuleStats::default();
    st.bytes_in.store(100, Ordering::Relaxed);
    st.update_speed();
    st.bytes_in.store(150, Ordering::Relaxed);
    st.update_speed();
    let snap = st.snapshot(4);
    assert_eq!((snap.rule_id, snap.bytes_in, snap.speed_in), (4, 150, 50));
    let map = reuse_live_rule_stats(None, &[1, 2]);
    let again = reuse_live_rule_stats(Some(&map), &[2, 3]);
    assert!(Arc::ptr_eq(&map[&2], &again[&2]));
    assert!(build_rule_stats_reports(None).is_empty());
    assert_eq!(build_range_stats_reports(Some(&again)).iter().map(|r| r.range_id).collect::<Vec<_>>(), [2, 3]);
    again[&3].nat_table_size.store(1, Ordering::Relaxed);
    assert_eq!(sorted_rule_active_ids(Some(&again)), [3]);
    assert!(rule_stats_map_has_activity(Some(&again)));
}

// ---- the processes against a fake daemon ----

async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf).await {
                    if n == 0 || conn.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn udp_echo_server() -> u16 {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_worker_speaks_the_daemon_protocol() {
    let _ports = port_guard().await;
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
    let ctx = Ctx::background();
    let worker = Arc::new(UserspaceWorker::<RuleWorkerKind>::new(3, "hash-a".into()));
    let task = {
        let (ctx, worker) = (ctx.clone(), worker.clone());
        tokio::spawn(async move { run_userspace_worker_with(ctx, worker, &dialer, Arc::new(CancelOnDrain)).await })
    };
    let mut d = FakeDaemon::accept(&daemon).await;
    assert_eq!(d.line().await, r#"{"type":"register","worker_index":3,"binary_hash":"hash-a"}"#);

    let backend = echo_server().await as i64;
    let udp_backend = udp_echo_server().await as i64;
    let port = free_port();
    let tcp_rule = Rule { id: 1, in_ip: "127.0.0.1".into(), in_port: port, out_ip: "127.0.0.1".into(), out_port: backend, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let udp_rule = Rule { id: 2, in_ip: "127.0.0.1".into(), in_port: port, out_ip: "127.0.0.1".into(), out_port: udp_backend, protocol: "udp".into(), enabled: true, ..Default::default() };
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port() as i64;
    let failing = Rule { id: 5, in_ip: "127.0.0.1".into(), in_port: busy_port, out_ip: "127.0.0.1".into(), out_port: backend, protocol: "tcp".into(), ..Default::default() };
    d.send(&IPCMessage { r#type: "config".into(), generation: 7, rules: vec![tcp_rule.clone(), udp_rule.clone(), failing].into(), binary_hash: "hash-a".into(), ..Default::default() }).await;
    let status = d.expect_type("status").await;
    assert!(
        status.starts_with(r#"{"type":"status","generation":7,"status":"running","failed_rule_ids":[5],"rule_errors":{"5":"all bindings failed: 1/1 listeners unavailable: tcp listen 127.0.0.1:"#),
        "{status}"
    );
    let stats = d.expect_type("stats").await;
    assert!(stats.contains(r#"{"rule_id":1,"active_conns":0,"total_conns":0,"rejected_conns":0,"bytes_in":0,"bytes_out":0,"speed_in":0,"speed_out":0,"nat_table_size":0}"#), "{stats}");

    // TCP relay.
    let mut client = TcpStream::connect(("127.0.0.1", port as u16)).await.unwrap();
    client.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    // UDP relay.
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(b"datagram", ("127.0.0.1", port as u16)).await.unwrap();
    let mut ubuf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut ubuf)).await.unwrap().unwrap();
    assert_eq!((&ubuf[..n], from.port() as i64), (&b"datagram"[..], port));
    let st = worker.stats_snapshot().unwrap();
    assert_eq!(st[&1].active_conns.load(Ordering::Relaxed), 1);
    assert_eq!(st[&1].bytes_in.load(Ordering::Relaxed), 5);
    assert_eq!((st[&2].total_conns.load(Ordering::Relaxed), st[&2].nat_table_size.load(Ordering::Relaxed)), (1, 1));
    assert_eq!((st[&2].bytes_in.load(Ordering::Relaxed), st[&2].bytes_out.load(Ordering::Relaxed)), (8, 8));

    // A remark change keeps the listener and the counters.
    let renamed = Rule { remark: "renamed".into(), ..tcp_rule.clone() };
    d.send(&IPCMessage { r#type: "config".into(), generation: 8, rules: vec![renamed, udp_rule.clone()].into(), binary_hash: "hash-a".into(), ..Default::default() }).await;
    assert_eq!(d.expect_type("status").await, r#"{"type":"status","generation":8,"status":"running"}"#);
    assert!(Arc::ptr_eq(&worker.stats_snapshot().unwrap()[&1], &st[&1]));

    // A new binary: listeners close, live sessions drain.
    d.send(&IPCMessage { r#type: "config".into(), generation: 9, rules: vec![tcp_rule.clone()].into(), binary_hash: "hash-b".into(), ..Default::default() }).await;
    assert_eq!(d.expect_type("status").await, r#"{"type":"status","generation":9,"status":"draining","active_rule_ids":[1]}"#);
    assert!(worker.pending_upgrade());
    assert!(TcpStream::connect(("127.0.0.1", port as u16)).await.is_err(), "listener closed for the new worker");
    client.write_all(b"still").await.unwrap();
    let mut buf = [0u8; 5];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"still");
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), task).await.expect("drained worker exits").unwrap();
}

#[tokio::test]
async fn rule_worker_idles_stops_and_reconnects() {
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
    let ctx = Ctx::background();
    let worker = Arc::new(UserspaceWorker::<RuleWorkerKind>::new(0, String::new()));
    let task = {
        let (ctx, worker) = (ctx.clone(), worker.clone());
        tokio::spawn(async move { run_userspace_worker_with(ctx, worker, &dialer, Arc::new(CancelOnDrain)).await })
    };
    let mut d = FakeDaemon::accept(&daemon).await;
    // worker_index 0 and an empty hash are omitted.
    assert_eq!(d.line().await, r#"{"type":"register"}"#);
    d.send(&IPCMessage { r#type: "config".into(), generation: 2, ..Default::default() }).await;
    assert_eq!(d.line().await, r#"{"type":"status","generation":2,"status":"idle"}"#);
    // Garbage and unknown types are skipped.
    d.writer.write_all(b"not json\n{\"type\":\"bogus\"}\n").await.unwrap();
    // Disconnect: the worker dials again after 2 s.
    drop(d);
    let mut d = FakeDaemon::accept(&daemon).await;
    assert_eq!(d.line().await, r#"{"type":"register"}"#);
    d.send(&IPCMessage { r#type: "stop".into(), ..Default::default() }).await;
    tokio::time::timeout(Duration::from_secs(5), task).await.expect("stop ends the worker").unwrap();
}

#[tokio::test]
async fn range_worker_speaks_the_daemon_protocol() {
    let _ports = port_guard().await;
    let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
    let ctx = Ctx::background();
    let worker = Arc::new(UserspaceWorker::<RangeWorkerKind>::new(1, "h".into()));
    let task = {
        let (ctx, worker) = (ctx.clone(), worker.clone());
        tokio::spawn(async move { run_userspace_worker_with(ctx, worker, &dialer, Arc::new(CancelOnDrain)).await })
    };
    let mut d = FakeDaemon::accept(&daemon).await;
    assert_eq!(d.line().await, r#"{"type":"register_range","worker_index":1,"binary_hash":"h"}"#);
    let backend = echo_server().await as i64;
    let bad = PortRange { id: 6, start_port: 10, end_port: 5, out_start_port: 1, protocol: "tcp".into(), ..Default::default() };
    // When a test running in parallel took a reserved port before the
    // worker bound it, range 4 reports it: reserve another pair and send
    // the config again under the next generation (the worker reconciles
    // on every config).
    let mut generation = 3;
    let (end, status) = loop {
        let (occupied, start, end) = crate::userspace_binding::tests::reserve_adjacent_tcp_ports();
        drop(occupied);
        let range = PortRange { id: 4, in_ip: "127.0.0.1".into(), start_port: start, end_port: end, out_ip: "127.0.0.1".into(), out_start_port: backend - (end - start), protocol: "tcp".into(), ..Default::default() };
        d.send(&IPCMessage { r#type: "range_config".into(), generation, port_ranges: vec![range, bad.clone()].into(), ..Default::default() }).await;
        let status = loop {
            let status = d.expect_type("status").await;
            if status.starts_with(&format!(r#"{{"type":"status","generation":{generation},"#)) {
                break status;
            }
        };
        let taken = serde_json::from_str::<serde_json::Value>(&status).unwrap()["range_errors"]["4"]
            .as_str()
            .is_some_and(|err| crate::userspace_binding::tests::adjacent_port_taken(err, start, end));
        if !taken || generation == 12 {
            break (end, status);
        }
        generation += 1;
    };
    assert_eq!(
        status,
        format!("{{\"type\":\"status\",\"generation\":{generation},\"status\":\"running\",\"failed_range_ids\":[6],\"range_errors\":{{\"6\":\"invalid port range: start_port must be \\u003c= end_port\"}}}}")
    );
    assert!(d.expect_type("range_stats").await.starts_with(r#"{"type":"range_stats","range_stats":[{"range_id":4,"#));
    // The last port of the range maps to the backend.
    let mut client = TcpStream::connect(("127.0.0.1", end as u16)).await.unwrap();
    client.write_all(b"x").await.unwrap();
    let mut buf = [0u8; 1];
    client.read_exact(&mut buf).await.unwrap();
    drop(client);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while worker.stats_snapshot().unwrap()[&4].active_conns.load(Ordering::Relaxed) != 0 {
        assert!(std::time::Instant::now() < deadline, "session did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let generation = generation + 1;
    d.send(&IPCMessage { r#type: "range_config".into(), generation, port_ranges: vec![PortRange { id: 6, ..Default::default() }].into(), binary_hash: "other".into(), ..Default::default() }).await;
    assert_eq!(d.expect_type("status").await, format!(r#"{{"type":"status","generation":{generation},"status":"draining"}}"#));
    tokio::time::timeout(Duration::from_secs(10), task).await.expect("drained").unwrap();
    let _ = ctx;
}

/// Root tests: run them in a private network namespace (the test box runs
/// `./bin --ignored root_ --test-threads=1` under `unshare --net --mount`).
#[cfg(target_os = "linux")]
mod root {
    use std::io::{Read, Write};
    use std::net::{TcpStream as StdTcpStream, UdpSocket as StdUdpSocket};

    use socket2::{SockRef, Type};
    use veer_sys::netlink::netns;
    use veer_sys::socketio::Dialer;

    use super::*;
    use crate::runtime_support::control_transparent;
    use crate::worker::gonet::go_dial_udp;

    fn sh(cmd: &str) {
        let out = std::process::Command::new("sh").arg("-c").arg(cmd).output().expect("sh");
        assert!(out.status.success(), "{cmd}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }

    fn sh_quiet(cmd: &str) {
        let _ = std::process::Command::new("sh").arg("-c").arg(cmd).output();
    }

    // Listeners keep SO_BINDTODEVICE of their inbound interface; a missing
    // interface fails the endpoint with Go's text.
    #[test]
    #[ignore = "needs root and a private network namespace"]
    fn root_listeners_bind_to_device() {
        sh_quiet("ip link del rdev0");
        sh("ip link add rdev0 type dummy && ip addr add 10.97.0.1/24 dev rdev0 && ip link set rdev0 up");
        let port = free_port();
        let rule = Rule { in_interface: "rdev0".into(), in_ip: "0.0.0.0".into(), in_port: port, protocol: "tcp".into(), ..Default::default() };
        let ln = listen_tcp(&rule).unwrap();
        assert_eq!(SockRef::from(&ln).device().unwrap().as_deref(), Some(&b"rdev0"[..]));
        let udp = listen_udp(&rule).unwrap();
        assert_eq!(SockRef::from(&udp.socket).device().unwrap().as_deref(), Some(&b"rdev0"[..]));
        let unbound = listen_tcp(&Rule { in_interface: String::new(), in_port: free_port(), ..rule.clone() }).unwrap();
        assert_eq!(SockRef::from(&unbound).device().unwrap(), None);
        let missing = Rule { in_interface: "nosuch0".into(), in_port: free_port(), ..rule };
        assert_eq!(format!("{:#}", listen_tcp(&missing).unwrap_err()), format!("tcp listen 0.0.0.0:{0}: listen tcp4 0.0.0.0:{0}: no such device", missing.in_port));
        sh_quiet("ip link del rdev0");
    }

    // Transparent dials set IP_TRANSPARENT before they bind the client's
    // (non-local) address; SO_BINDTODEVICE only where the plan asks.
    #[test]
    #[ignore = "needs root and a private network namespace"]
    fn root_transparent_sockets_set_ip_transparent() {
        sh_quiet("ip link del rdev1");
        sh("ip link add rdev1 type dummy && ip addr add 10.96.0.1/24 dev rdev1 && ip link set rdev1 up");
        let target: SocketAddr = "10.96.0.2:9".parse().unwrap();
        let dialer = Dialer { local_addr: Some("203.0.113.9:0".parse().unwrap()), control: control_transparent(None, "rdev1") };
        let socket = dialer.prepare(&target, Type::STREAM).expect("transparent bind of a foreign address");
        assert!(SockRef::from(&socket).ip_transparent_v4().unwrap());
        assert_eq!(SockRef::from(&socket).device().unwrap().as_deref(), Some(&b"rdev1"[..]));
        let udp = go_dial_udp(&Dialer { local_addr: Some("203.0.113.9:0".parse().unwrap()), control: control_transparent(None, "") }, "udp4", &target).unwrap();
        assert!(SockRef::from(&udp).ip_transparent_v4().unwrap());
        assert_eq!(udp.local_addr().unwrap().ip().to_string(), "203.0.113.9");
        // Without IP_TRANSPARENT the same bind is refused.
        assert!(Dialer { local_addr: Some("203.0.113.9:0".parse().unwrap()), control: None }.prepare(&target, Type::STREAM).is_err());
        sh_quiet("ip link del rdev1");
    }

    /// A thread that stays in network namespace `name` and runs `f`.
    fn in_netns<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> std::thread::JoinHandle<T> {
        let ns = netns::get_from_name(name).expect("netns");
        std::thread::spawn(move || {
            netns::set(&ns).expect("setns");
            f()
        })
    }

    // The worker entry (its engine, in process) against a fake daemon,
    // forwarding TCP and UDP from a client namespace across veth pairs to a
    // backend namespace, plain and transparent (the backend sees the
    // client's address; replies come back through veer's tproxy routing).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs root and a private network namespace"]
    async fn root_worker_relays_across_veth_pairs() {
        let (cli, back) = (format!("r3b8c{}", std::process::id()), format!("r3b8b{}", std::process::id()));
        sh_quiet(&format!("ip netns del {cli}; ip netns del {back}; ip link del rva; ip link del rwa"));
        sh(&format!("ip netns add {cli} && ip netns add {back}"));
        sh(&format!("ip link add rva type veth peer name rvb && ip link set rvb netns {cli} && ip addr add 10.98.1.1/24 dev rva && ip link set rva up"));
        sh(&format!("ip link add rwa type veth peer name rwb && ip link set rwb netns {back} && ip addr add 10.98.2.1/24 dev rwa && ip link set rwa up"));
        sh(&format!("ip -n {cli} addr add 10.98.1.2/24 dev rvb && ip -n {cli} link set rvb up && ip -n {cli} link set lo up && ip -n {cli} route add default via 10.98.1.1"));
        sh(&format!("ip -n {back} addr add 10.98.2.2/24 dev rwb && ip -n {back} link set rwb up && ip -n {back} link set lo up && ip -n {back} route add default via 10.98.2.1"));
        sh("sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.rva.rp_filter=0 net.ipv4.conf.rwa.rp_filter=0");
        veer_sys::tproxysetup::ensure_routing().expect("tproxy routing");

        // Backends: TCP answers with the peer address it saw, UDP echoes.
        let _tcp_backend = in_netns(&back, || {
            let ln = std::net::TcpListener::bind("10.98.2.2:7000").unwrap();
            for conn in ln.incoming() {
                let Ok(mut conn) = conn else { continue };
                std::thread::spawn(move || {
                    let peer = conn.peer_addr().unwrap().ip().to_string();
                    let mut buf = [0u8; 64];
                    let n = conn.read(&mut buf).unwrap_or(0);
                    let _ = conn.write_all(format!("{}|{peer}", String::from_utf8_lossy(&buf[..n])).as_bytes());
                });
            }
        });
        let _udp_backend = in_netns(&back, || {
            let socket = StdUdpSocket::bind("10.98.2.2:7001").unwrap();
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let _ = socket.send_to(&buf[..n], from);
            }
        });
        std::thread::sleep(Duration::from_millis(200));

        let daemon = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dialer = TcpDialerForTests(daemon.local_addr().unwrap());
        let ctx = Ctx::background();
        let worker = Arc::new(UserspaceWorker::<RuleWorkerKind>::new(0, "h".into()));
        let task = {
            let (ctx, worker) = (ctx.clone(), worker.clone());
            tokio::spawn(async move { run_userspace_worker_with(ctx, worker, &dialer, Arc::new(CancelOnDrain)).await })
        };
        let mut d = FakeDaemon::accept(&daemon).await;
        d.line().await;
        let r = |id: i64, port: i64, out_port: i64, protocol: &str, transparent: bool| Rule {
            id,
            in_ip: "10.98.1.1".into(),
            in_port: port,
            out_ip: "10.98.2.2".into(),
            out_port,
            protocol: protocol.into(),
            transparent,
            enabled: true,
            ..Default::default()
        };
        let rules = vec![r(1, 6000, 7000, "tcp", false), r(2, 6001, 7001, "udp", false), r(3, 6002, 7000, "tcp", true), r(4, 6003, 7001, "udp", true)];
        d.send(&IPCMessage { r#type: "config".into(), generation: 1, rules: rules.into(), binary_hash: "h".into(), ..Default::default() }).await;
        assert_eq!(d.expect_type("status").await, r#"{"type":"status","generation":1,"status":"running"}"#);

        let results = tokio::task::spawn_blocking({
            let cli = cli.clone();
            move || {
                in_netns(&cli, || {
                    let tcp = |port: u16| {
                        let mut conn = StdTcpStream::connect(("10.98.1.1", port)).unwrap();
                        conn.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                        conn.write_all(b"hi").unwrap();
                        let mut out = String::new();
                        conn.read_to_string(&mut out).unwrap();
                        out
                    };
                    let udp = |port: u16| {
                        let socket = StdUdpSocket::bind("10.98.1.2:0").unwrap();
                        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                        socket.send_to(b"dgram", ("10.98.1.1", port)).unwrap();
                        let mut buf = [0u8; 64];
                        let (n, from) = socket.recv_from(&mut buf).unwrap();
                        (String::from_utf8_lossy(&buf[..n]).into_owned(), from.to_string())
                    };
                    (tcp(6000), udp(6001), tcp(6002), udp(6003))
                })
                .join()
                .unwrap()
            }
        })
        .await
        .unwrap();
        assert_eq!(results.0, "hi|10.98.2.1", "full NAT: the backend sees the proxy");
        assert_eq!(results.1, ("dgram".to_string(), "10.98.1.1:6001".to_string()));
        assert_eq!(results.2, "hi|10.98.1.2", "transparent: the backend sees the client");
        assert_eq!(results.3, ("dgram".to_string(), "10.98.1.1:6003".to_string()));
        let stats = worker.stats_snapshot().unwrap();
        assert_eq!(stats[&1].total_conns.load(Ordering::Relaxed), 1);
        assert_eq!(stats[&3].total_conns.load(Ordering::Relaxed), 1);
        assert_eq!(stats[&2].bytes_in.load(Ordering::Relaxed), 5);
        assert_eq!(stats[&4].bytes_out.load(Ordering::Relaxed), 5);

        d.send(&IPCMessage { r#type: "stop".into(), ..Default::default() }).await;
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        let _ = veer_sys::tproxysetup::cleanup_routing();
        sh_quiet(&format!("ip netns del {cli}; ip netns del {back}; ip link del rva; ip link del rwa"));
    }
}

#[tokio::test]
async fn drain_ticker_waits_for_the_upgrade_and_keeps_the_grid() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let ctx = Ctx::background();
    let pending = Arc::new(AtomicBool::new(false));
    let started = Arc::new(tokio::sync::Notify::new());
    let start = tokio::time::Instant::now();
    let waiter = {
        let (ctx, pending, started) = (ctx.clone(), pending.clone(), started.clone());
        tokio::spawn(async move { drain_ticker(&ctx, &pending, &started).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "no ticker before an upgrade");
    pending.store(true, Ordering::SeqCst);
    started.notify_one();
    let mut ticker = tokio::time::timeout(Duration::from_secs(1), waiter).await.expect("ticker once pending").unwrap().expect("a ticker");
    ticker.tick().await;
    let first = start.elapsed();
    assert!(first >= Duration::from_millis(1900) && first < Duration::from_millis(2900), "first tick on the 2 s grid: {first:?}");

    // A cancelled context ends the wait without a ticker.
    let ctx = Ctx::background();
    let idle = {
        let (ctx, pending, started) = (ctx.clone(), Arc::new(AtomicBool::new(false)), started.clone());
        tokio::spawn(async move { drain_ticker(&ctx, &pending, &started).await.is_none() })
    };
    ctx.cancel();
    assert!(tokio::time::timeout(Duration::from_secs(1), idle).await.expect("ends on cancel").unwrap());
}

/// Whoever sends one datagram from many addresses, forged or not, does not
/// lock the others out: their sessions make room, a session in use stays.
#[tokio::test]
async fn one_datagram_sessions_make_room_for_others() {
    let sessions: &'static UdpSessions = Box::leak(Box::new(UdpSessions::new(3)));
    // A backend that answers those who ask it to.
    let backend = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rule = Rule { id: 1, in_ip: "127.0.0.1".into(), in_port: 0, out_ip: "127.0.0.1".into(), out_port: backend.local_addr().unwrap().port() as i64, ..Default::default() };
    let listener = listen_udp(&rule).unwrap();
    let proxy = listener.socket.local_addr().unwrap();
    let stats = Arc::new(RuleStats::default());
    let ctx = Ctx::background();
    let serve = {
        let (ctx, stats) = (ctx.clone(), stats.clone());
        tokio::spawn(async move { serve_udp_within(sessions, &ctx, &Ctx::background(), listener, Arc::new(rule), Some(stats)).await })
    };
    let mut buf = [0u8; 64];
    let mut ask = async |client: &tokio::net::UdpSocket, text: &str| {
        client.send_to(text.as_bytes(), proxy).await.unwrap();
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), backend.recv_from(&mut buf)).await.expect(text).unwrap();
        assert_eq!(&buf[..n], text.as_bytes());
        if text.starts_with("answer") {
            backend.send_to(b"yes", from).await.unwrap();
            assert_eq!(tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await.expect("answer").unwrap(), 3);
        }
        from
    };
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = ask(&client, "answer 1").await;
    // The relay notes the answer once it has passed it on.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ask(&client, "answer 2").await, from);
    let mut silent = Vec::new();
    for i in 0..10 {
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ask(&other, &format!("silent {i}")).await;
        silent.push(other);
    }
    assert_eq!((stats.nat_table_size.load(Ordering::Relaxed), stats.rejected_conns.load(Ordering::Relaxed)), (3, 0));
    assert_eq!(ask(&client, "answer 3").await, from, "the session in use was ended");

    // One that asked once and is sent a stream since is in use too.
    let viewer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let from = ask(&viewer, "answer viewer").await;
    let mut part = [0u8; 8];
    for round in 0..4 {
        tokio::time::sleep(UDP_SESSION_MOVE_INTERVAL + Duration::from_millis(20)).await;
        backend.send_to(b"part", from).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), viewer.recv(&mut part)).await;
        assert_eq!(read.unwrap_or_else(|_| panic!("the stream has ended in round {round}")).unwrap(), 4);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        ask(&other, "silent").await;
    }
    ctx.cancel();
    serve.await.unwrap().unwrap();
    assert!(sessions.try_acquire() && sessions.try_acquire() && sessions.try_acquire(), "every session gives its place back");
}

#[tokio::test]
async fn sessions_without_an_answer_end_sooner() {
    let conn = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let now = Instant::now();
    let entry = |id, answered| NatEntry { id, conn: conn.clone(), last_active: now, answered, confirmed: false, place: (id, now), closed: Ctx::background() };
    let entries = [("asked".to_string(), entry(1, false)), ("answered".to_string(), entry(2, true))].into();
    let table = NatTable { entries: Mutex::new(entries), sessions: Box::leak(Box::new(UdpSessions::new(2))), stats: None };
    let left = |after| {
        table.cleanup(now + Duration::from_secs(after));
        table.entries.lock().keys().cloned().collect::<Vec<_>>().join(" ")
    };
    assert_eq!(left(29).len(), "asked answered".len());
    assert_eq!(left(31), "answered");
    assert_eq!(left(119), "answered");
    assert_eq!(left(121), "");
}
