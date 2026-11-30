//! userspace_binding_test.go and the binding parts of
//! worker_hot_reload_test.go.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::gocontext::ContextCanceled;
use crate::model::PortRange;
use crate::range_worker::start_range_binding_with_degraded_state;
use crate::worker::{retry_unavailable_rule_bindings, start_rule_binding_with_degraded_state, RuleBinding};

/// Serializes the tests that pick free ports and bind them later (a test
/// running in parallel could take the port in between).
pub(crate) async fn port_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    PORTS.lock().await
}

/// Go `waitUserspaceBindingStatus`.
pub(crate) async fn wait_status(group: &UserspaceBindingGroup, bound: i64, degraded: bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let (got, err) = group.status();
        if got == bound && err.is_some() == degraded {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "binding status=({got}, {err:?}), want ({bound}, degraded={degraded})");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Repairs until `bound` endpoints serve. A socket a test has just closed
/// can stay bound for a moment when another test of this process forks a
/// child in between (the child holds a copy of every descriptor until it
/// execs; Go runs these tests one at a time, the Rust harness in parallel).
/// The worker repairs on every config, so retrying is what it would do.
pub(crate) async fn repair_until_bound(group: &UserspaceBindingGroup, bound: i64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        group.repair();
        let (got, err) = group.status();
        if got == bound && err.is_none() {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "binding status after repair=({got}, {err:?}), want ({bound}, healthy)");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Go `reserveUDPWithFreeTCPForTest`: a bound UDP port whose TCP port is
/// free.
pub(crate) fn reserve_udp_with_free_tcp() -> std::net::UdpSocket {
    for _ in 0..100 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind(("127.0.0.1", port));
        drop(tcp);
        if let Ok(udp) = udp {
            return udp;
        }
    }
    panic!("could not reserve a UDP port with the same TCP port available");
}

/// Go `reserveAdjacentTCPPortsForTest`: an occupied TCP port and a free
/// neighbour (start, end).
pub(crate) fn reserve_adjacent_tcp_ports() -> (std::net::TcpListener, i64, i64) {
    for _ in 0..32 {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = occupied.local_addr().unwrap().port() as i64;
        for adjacent in [port - 1, port + 1] {
            if !(1..=65535).contains(&adjacent) {
                continue;
            }
            if std::net::TcpListener::bind(("127.0.0.1", adjacent as u16)).is_err() {
                continue;
            }
            return if adjacent < port { (occupied, adjacent, port) } else { (occupied, port, adjacent) };
        }
    }
    panic!("could not reserve adjacent TCP ports for range test");
}

/// Whether `err`, a range binding's degradation, says it could not bind a
/// port of the pair [`reserve_adjacent_tcp_ports`] returned. Both ports are
/// free again before the range binds them, and a test running in parallel
/// (port_guard serializes only the tests that take it) can take one as an
/// ephemeral port in between; reserve another pair then.
pub(crate) fn adjacent_port_taken(err: &str, start: i64, end: i64) -> bool {
    let Some(first) = err.strip_prefix("1/2 listeners unavailable: ").or_else(|| err.strip_prefix("2/2 listeners unavailable: ")) else {
        return false;
    };
    [start, end].iter().any(|p| first.starts_with(&format!("tcp listen 127.0.0.1:{p}: listen tcp4 127.0.0.1:{p}: bind: ")))
}

async fn echo_backend() -> (u16, tokio::task::JoinHandle<()>) {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = backend.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let Ok((mut conn, _)) = backend.accept().await else { return };
        let mut buf = [0u8; 4096];
        loop {
            let n = match conn.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if conn.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });
    (port, task)
}

async fn echo(conn: &mut TcpStream) {
    conn.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut buf)).await.unwrap().unwrap();
    assert_eq!(&buf, b"ping");
}

// TestUserspaceBindingCanceledIsNotHealthy.
#[tokio::test]
async fn canceled_binding_is_not_healthy() {
    let rule = Rule { in_ip: "127.0.0.1".into(), in_port: 0, protocol: "tcp".into(), ..Default::default() };
    let group = new_userspace_binding_group(vec![rule], Some(Default::default())).unwrap();
    wait_status(&group, 1, false).await;
    group.cancel();
    let (bound, err) = group.status();
    assert_eq!(bound, 0);
    assert!(err.as_ref().is_some_and(|e| e.downcast_ref::<ContextCanceled>().is_some()), "{err:?}");
    group.stop().await;
}

// TestUserspaceRepairPreservesHealthyProtocolAndTCPConnection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_preserves_healthy_protocol_and_tcp_connection() {
    let _ports = port_guard().await;
    let (backend_port, _backend) = echo_backend().await;
    let occupied = reserve_udp_with_free_tcp();
    let port = occupied.local_addr().unwrap().port() as i64;
    let rule = Rule { id: 1, in_ip: "127.0.0.1".into(), in_port: port, out_ip: "127.0.0.1".into(), out_port: backend_port as i64, protocol: "tcp+udp".into(), ..Default::default() };
    let (binding, degraded) = start_rule_binding_with_degraded_state(0, &rule, Some(Default::default())).await.unwrap();
    assert!(degraded.is_some(), "want the occupied UDP port reported");
    let group = binding.group.clone().unwrap();
    let mut conn = TcpStream::connect(("127.0.0.1", port as u16)).await.unwrap();
    echo(&mut conn).await;
    let tcp = group.endpoint_listener_id(0);
    drop(occupied);
    let mut keep = BTreeSet::from([1]);
    let bindings = BTreeMap::from([(1, binding.clone())]);
    let (start, stop) = retry_unavailable_rule_bindings(&mut keep, Vec::new(), Vec::new(), &[rule.clone()], &bindings);
    assert!(start.is_empty() && stop.is_empty());
    assert_eq!(group.endpoint_listener_id(0), tcp, "healthy TCP listener replaced");
    repair_until_bound(&group, 2).await;
    echo(&mut conn).await;
    group.close_endpoint(1);
    wait_status(&group, 1, true).await;
    repair_until_bound(&group, 2).await;
    assert_eq!(group.endpoint_listener_id(0), tcp, "runtime UDP failure replaced healthy TCP");
    echo(&mut conn).await;
    binding.stop().await;
}

// TestUserspaceRangeRepairsOnlyDeadEndpoint.
#[tokio::test]
async fn range_repairs_only_dead_endpoint() {
    let _ports = port_guard().await;
    let mut attempt = 0;
    let (start, binding) = loop {
        attempt += 1;
        let (occupied, start, end) = reserve_adjacent_tcp_ports();
        drop(occupied);
        let pr = PortRange { id: 1, in_ip: "127.0.0.1".into(), start_port: start, end_port: end, out_ip: "127.0.0.1".into(), out_start_port: 9, protocol: "tcp".into(), ..Default::default() };
        let degraded = match start_range_binding_with_degraded_state(0, &pr, Some(Default::default())).await {
            Ok((binding, None)) => break (start, binding),
            Ok((binding, Some(err))) => {
                binding.stop().await;
                err
            }
            Err(err) => err,
        };
        assert!(attempt < 20 && adjacent_port_taken(&format!("{degraded:#}"), start, end), "startRangeBindingWithDegradedState() = {degraded:#}");
    };
    let group = binding.group.clone().unwrap();
    let (first, second) = (group.endpoint_listener_id(0), group.endpoint_listener_id(1));
    group.close_endpoint(0);
    wait_status(&group, 1, true).await;
    let (_, err) = group.status();
    assert_eq!(format!("{:#}", err.unwrap()), format!("1/2 listeners unavailable: accept tcp4 127.0.0.1:{start}: use of closed network connection"));
    repair_until_bound(&group, 2).await;
    assert_ne!(group.endpoint_listener_id(0), first, "dead endpoint not replaced");
    assert_eq!(group.endpoint_listener_id(1), second, "healthy endpoint replaced");
    group.close_endpoint(0);
    group.close_endpoint(1);
    wait_status(&group, 0, true).await;
    repair_until_bound(&group, 2).await;
    binding.stop().await;
}

// TestUserspaceListenerBudgetIsAtomicAndRejectsHugeFallback.
#[tokio::test]
async fn listener_budget_is_atomic_and_rejects_huge_fallback() {
    let budget = Arc::new(UdpNatEntryBudget::new(16));
    let mut threads = Vec::new();
    for _ in 0..100 {
        let budget = budget.clone();
        threads.push(std::thread::spawn(move || {
            if budget.try_acquire_n(3) {
                budget.release_n(3);
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(budget.active_entries(), 0);
    assert!(!budget.try_acquire_n(17) && !budget.try_acquire_n(-1));
    let pr = PortRange { in_ip: "127.0.0.1".into(), start_port: 1, end_port: 65535, out_ip: "127.0.0.1".into(), out_start_port: 1, protocol: "tcp+udp".into(), ..Default::default() };
    let err = start_range_binding_with_degraded_state(0, &pr, Some(Default::default())).await.unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        format!("userspace listener budget exceeded: requested 131070, process limit {}; use the kernel dataplane or a smaller range", userspace_listener_budget_limit())
    );
}

// worker_hot_reload_test.go TestRuleBindingReportsDegradedTCPUDPListener.
#[tokio::test]
async fn rule_binding_reports_degraded_tcp_udp_listener() {
    let _ports = port_guard().await;
    // The TCP port is free when reserved, but another test of this process
    // can hold it a moment later: a child it forks keeps a copy of the
    // reserving socket until it execs, or it takes the port as an
    // ephemeral one (Go runs these tests one at a time). Then both
    // listeners fail; reserve another port.
    let mut attempt = 0;
    let (_udp, port, binding, degraded) = loop {
        attempt += 1;
        let udp = reserve_udp_with_free_tcp();
        let port = udp.local_addr().unwrap().port() as i64;
        let rule = Rule { id: 11, in_ip: "127.0.0.1".into(), in_port: port, out_ip: "127.0.0.1".into(), out_port: 9, protocol: "tcp+udp".into(), ..Default::default() };
        match start_rule_binding_with_degraded_state(0, &rule, Some(Default::default())).await {
            Ok((binding, degraded)) => break (udp, port, binding, degraded),
            Err(err) if attempt < 20 && format!("{err:#}").contains(&format!("tcp listen 127.0.0.1:{port}: listen tcp4 127.0.0.1:{port}: bind: ")) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => panic!("startRuleBindingWithDegradedState() error = {err:#}"),
        }
    };
    let text = format!("{:#}", degraded.expect("occupied UDP listener failure"));
    assert!(text.starts_with(&format!("1/2 listeners unavailable: udp listen 127.0.0.1:{port}: listen udp4 127.0.0.1:{port}: bind: ")), "{text}");
    if cfg!(target_os = "linux") {
        assert!(text.ends_with("bind: address already in use"), "{text}");
    }
    binding.stop().await;
}

// worker_hot_reload_test.go TestRangeBindingReportsDegradedPortListener.
#[tokio::test]
async fn range_binding_reports_degraded_port_listener() {
    let _ports = port_guard().await;
    let (occupied, start, end) = reserve_adjacent_tcp_ports();
    let pr = PortRange { id: 12, in_ip: "127.0.0.1".into(), start_port: start, end_port: end, out_ip: "127.0.0.1".into(), out_start_port: 9, protocol: "tcp".into(), ..Default::default() };
    let (binding, degraded) = start_range_binding_with_degraded_state(0, &pr, Some(Default::default())).await.unwrap();
    assert!(degraded.is_some(), "want the occupied range port reported");
    binding.stop().await;
    drop(occupied);
}

#[tokio::test]
async fn rule_binding_fails_when_nothing_binds() {
    let _ports = port_guard().await;
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port() as i64;
    let rule = Rule { id: 3, in_ip: "127.0.0.1".into(), in_port: port, out_ip: "127.0.0.1".into(), out_port: 9, protocol: "tcp".into(), ..Default::default() };
    let err = start_rule_binding_with_degraded_state(0, &rule, None).await.unwrap_err();
    assert!(format!("{err:#}").starts_with(&format!("all bindings failed: 1/1 listeners unavailable: tcp listen 127.0.0.1:{port}: listen tcp4 127.0.0.1:{port}: bind: ")), "{err:#}");
    let rule = Rule { protocol: "sctp".into(), in_port: 1, out_port: 1, ..rule };
    assert_eq!(format!("{:#}", start_rule_binding_with_degraded_state(0, &rule, None).await.unwrap_err()), "all bindings failed: 1/1 listeners unavailable: unsupported userspace protocol \"sctp\"");
    let rule = Rule { in_port: 0, ..rule };
    assert_eq!(format!("{:#}", start_rule_binding_with_degraded_state(0, &rule, None).await.unwrap_err()), "ports must be between 1 and 65535");
    assert!(userspace_binding_status(None).1.is_some());
    let _ = RuleBinding::default();
}
