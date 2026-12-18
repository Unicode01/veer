//! The control socket of procmgr.go: the IPC write and registration tests
//! of controlplane_reconcile_test.go (TestWriteIPCCompletesShortWrites,
//! TestWriteIPCReportsZeroLengthWrite, TestWorkerConfigACKTimeoutSchedulesRetryOnce,
//! TestRegisterIPCConnection*), procmgr_worker_recovery_test.go's handler
//! tests, the connection tests of userspace_hotrestart_test.go
//! (TestReplacedRuleConnection*, TestDetachWorkerInfoUnblocksControlWrite,
//! TestKillWorkerInfo*) and ipc_security_linux_test.go's
//! TestHandleWorkerConn*PeerPID. Go's `net.Pipe` is [`test_pipe::pipe`].

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use super::test_pipe::{pipe, PipeEnd};
use super::*;
use crate::model::{PortRange, Rule, RuleStatsReport, Site, UserspaceWorkerHandoffRecord};
use crate::procmgr_workers::{detach_worker_info, kill_worker_info};

/// Go `shortWriteConn`.
#[derive(Default)]
struct ShortWriteStream {
    buf: Mutex<Vec<u8>>,
    max_write: usize,
    write_calls: AtomicUsize,
    zero_write: bool,
}

impl IpcStream for ShortWriteStream {
    fn read(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        if self.zero_write {
            return Ok(0);
        }
        let limit = if self.max_write > 0 { buf.len().min(self.max_write) } else { buf.len() };
        self.buf.lock().extend_from_slice(&buf[..limit]);
        Ok(limit)
    }
    fn set_write_deadline(&self, _deadline: Option<Instant>) -> io::Result<()> {
        Ok(())
    }
    fn shutdown(&self) {}
    fn validate_peer_process(&self, _expected_pid: i64) -> Result<()> {
        Err(anyhow!("unexpected connection type"))
    }
}

fn decode(line: &[u8]) -> IPCMessage {
    let mut msg = IPCMessage::default();
    veer_gocompat::json::unmarshal(line.trim_ascii(), &mut msg).expect("an IPC message");
    msg
}

fn read_message(end: &PipeEnd) -> IPCMessage {
    decode(end.read_line().expect("an IPC message").as_bytes())
}

// TestWriteIPCCompletesShortWrites.
#[test]
fn write_ipc_completes_short_writes() {
    let stream = Arc::new(ShortWriteStream { max_write: 3, ..Default::default() });
    let conn = WorkerConn::new(stream.clone());
    let want = IPCMessage { r#type: "config".into(), generation: 42, rules: vec![Rule { id: 7, ..Default::default() }].into(), ..Default::default() };
    write_ipc_with_timeout(Some(&conn), &want, GoDuration(0)).unwrap();
    assert!(stream.write_calls.load(Ordering::SeqCst) >= 2, "multiple short writes");
    let got = decode(&stream.buf.lock());
    assert!(got.r#type == "config" && got.generation == 42 && got.rules.len() == 1 && got.rules[0].id == 7, "{got:?}");
}

// TestWriteIPCReportsZeroLengthWrite.
#[test]
fn write_ipc_reports_zero_length_write() {
    let conn = WorkerConn::new(Arc::new(ShortWriteStream { zero_write: true, ..Default::default() }));
    let err = write_ipc_with_timeout(Some(&conn), &IPCMessage { r#type: "config".into(), ..Default::default() }, GoDuration(0)).unwrap_err();
    assert!(is_short_write(&err), "{err:#}");
    assert_eq!(format!("{:#}", write_ipc(None, &IPCMessage::default()).unwrap_err()), "control connection is unavailable");
}

// TestRegisterIPCConnectionPublishesOnlyAfterRegistrationWrite.
#[test]
fn register_ipc_connection_publishes_only_after_the_write() {
    let stream = Arc::new(ShortWriteStream { max_write: 2, ..Default::default() });
    let conn = WorkerConn::new(stream.clone());
    let published: Mutex<Option<Arc<WorkerConn>>> = Mutex::new(None);
    register_ipc_connection(&conn, &IPCMessage { r#type: "register".into(), worker_index: 3, ..Default::default() }, &published).unwrap();
    assert!(published.lock().as_ref().is_some_and(|p| WorkerConn::same(p, &conn)));
    let got = decode(&stream.buf.lock());
    assert!(got.r#type == "register" && got.worker_index == 3);
}

// TestRegisterIPCConnectionDoesNotPublishFailedWrite.
#[test]
fn register_ipc_connection_does_not_publish_a_failed_write() {
    let conn = WorkerConn::new(Arc::new(ShortWriteStream { zero_write: true, ..Default::default() }));
    let published: Mutex<Option<Arc<WorkerConn>>> = Mutex::new(None);
    let err = register_ipc_connection(&conn, &IPCMessage { r#type: "register".into(), ..Default::default() }, &published).unwrap_err();
    assert!(is_short_write(&err));
    assert!(published.lock().is_none());
}

// TestWorkerConfigACKTimeoutSchedulesRetryOnce.
#[test]
fn worker_config_ack_timeout_schedules_retry_once() {
    let now = GoTime::unix(1_700_000_000, 0);
    let mut wi = WorkerInfo {
        conn: Some(Arc::new(WorkerConn::default())),
        desired_generation: 9,
        applied_generation: 8,
        config_sent_at: now.add(-WORKER_CONFIG_ACK_TIMEOUT),
        ..Default::default()
    };
    assert!(mark_worker_config_ack_timeout(&mut wi, &now));
    assert!(wi.errored && wi.retry_count == 1 && !wi.next_retry.is_zero() && wi.last_error.contains("generation 9"), "{wi:?}");
    assert!(!mark_worker_config_ack_timeout(&mut wi, &now.add(GoDuration::SECOND)), "repeated without another send");
}

#[test]
fn lines_read_like_go_scanner() {
    let (a, b) = pipe();
    let writer = std::thread::spawn(move || {
        for chunk in [&b"one\r\ntw"[..], b"o\n\n", b"last"] {
            let mut rest = chunk;
            while !rest.is_empty() {
                let n = a.write(rest).unwrap();
                rest = &rest[n..];
            }
        }
        a.shutdown();
    });
    let mut lines = IpcLineReader::new(b);
    let mut got = Vec::new();
    while let Some(line) = lines.next_line() {
        got.push(String::from_utf8(line).unwrap());
    }
    writer.join().unwrap();
    assert_eq!(got, ["one", "two", "", "last"]);
}

/// Go `waitForDrainingWorker`.
fn wait_for_draining_worker(pm: &ProcessManager, kind: &str) -> WorkerInfo {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(wi) = pm.state.lock().workers.draining_workers.iter().find(|wi| wi.kind == kind) {
            return wi.clone();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for a draining {kind} worker");
}

fn join_within(handle: std::thread::JoinHandle<()>, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !handle.is_finished() {
        assert!(Instant::now() < deadline, "{what} did not exit");
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.join().unwrap();
}

fn serve<F>(pm: &Arc<ProcessManager>, server: &Arc<PipeEnd>, handler: F) -> (Arc<WorkerConn>, std::thread::JoinHandle<()>)
where
    F: FnOnce(&Arc<ProcessManager>, Arc<WorkerConn>, IpcLineReader) + Send + 'static,
{
    let conn = WorkerConn::new(server.clone());
    let lines = IpcLineReader::new(server.clone());
    let (pm, handler_conn) = (pm.clone(), conn.clone());
    (conn, std::thread::spawn(move || handler(&pm, handler_conn, lines)))
}

// TestHandleRuleWorkerConnDrainingUsesLatestRuleSnapshot.
#[test]
fn rule_worker_draining_uses_latest_rule_snapshot() {
    let initial = Rule { id: 1, in_ip: "198.51.100.10".into(), in_port: 10000, out_ip: "203.0.113.10".into(), out_port: 20000, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let current = Rule { id: 2, in_ip: "198.51.100.11".into(), in_port: 10001, out_ip: "203.0.113.11".into(), out_port: 20001, protocol: "tcp".into(), enabled: true, ..Default::default() };
    let pm = Arc::new(ProcessManager { binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
    {
        let mut st = pm.state.lock();
        st.shutting_down = true;
        st.workers.rule_workers.insert(0, WorkerInfo { worker_index: 0, kind: WORKER_KIND_RULE.into(), rules: vec![initial.clone()], ..Default::default() });
    }
    let (server, client) = pipe();
    let (_conn, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_rule_worker_conn(conn, lines, 0, "worker-hash"));
    let msg = read_message(&client);
    assert!(msg.r#type == "config" && msg.rules.len() == 1 && msg.rules[0].id == initial.id && msg.binary_hash == "manager-hash", "{msg:?}");

    pm.state.lock().workers.rule_workers.get_mut(&0).unwrap().rules = vec![current.clone()];
    client.write_message(&IPCMessage { r#type: "status".into(), status: "draining".into(), active_rule_ids: vec![current.id].into(), ..Default::default() });
    let dw = wait_for_draining_worker(&pm, WORKER_KIND_RULE);
    assert_eq!(dw.rules[0].id, current.id, "the current rule first");
    assert!(dw.rules.iter().any(|r| r.id == initial.id), "the initial rule kept as fallback snapshot");
    assert!(dw.draining && dw.binary_hash == "worker-hash" && dw.active_rule_ids == [current.id]);
    assert!(pm.state.lock().workers.rule_workers[&0].conn.is_none(), "the slot gave up its connection");

    // Stats now go to the draining entry.
    client.write_message(&IPCMessage {
        r#type: "stats".into(),
        stats: vec![RuleStatsReport { rule_id: 2, active_conns: 5, ..Default::default() }].into(),
        ..Default::default()
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    while pm.collect_rule_stats().get(&2).map(|s| s.active_conns) != Some(5) {
        assert!(Instant::now() < deadline, "draining stats not collected");
        std::thread::sleep(Duration::from_millis(10));
    }
    client.shutdown();
    join_within(done, "handle_rule_worker_conn");
    assert!(pm.state.lock().workers.draining_workers.is_empty(), "the draining entry leaves with its connection");
}

// TestHandleRangeWorkerConnDrainingUsesLatestRangeSnapshot.
#[test]
fn range_worker_draining_uses_latest_range_snapshot() {
    let range = |id: i64, port: i64| PortRange {
        id,
        in_ip: format!("198.51.100.{}", 9 + id),
        start_port: port,
        end_port: port,
        out_ip: format!("203.0.113.{}", 9 + id),
        out_start_port: port + 10000,
        protocol: "tcp".into(),
        enabled: true,
        ..Default::default()
    };
    let (initial, current) = (range(1, 10000), range(2, 10001));
    let pm = Arc::new(ProcessManager { binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
    {
        let mut st = pm.state.lock();
        st.shutting_down = true;
        st.workers.range_workers.insert(0, WorkerInfo { worker_index: 0, kind: WORKER_KIND_RANGE.into(), ranges: vec![initial.clone()], ..Default::default() });
    }
    let (server, client) = pipe();
    let (_conn, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_range_worker_conn(conn, lines, 0, "worker-hash"));
    let msg = read_message(&client);
    assert!(msg.r#type == "range_config" && msg.port_ranges.len() == 1 && msg.port_ranges[0].id == initial.id, "{msg:?}");
    pm.state.lock().workers.range_workers.get_mut(&0).unwrap().ranges = vec![current.clone()];
    client.write_message(&IPCMessage { r#type: "status".into(), status: "draining".into(), active_range_ids: vec![current.id].into(), ..Default::default() });
    let dw = wait_for_draining_worker(&pm, WORKER_KIND_RANGE);
    assert_eq!(dw.ranges[0].id, current.id);
    assert!(dw.ranges.iter().any(|r| r.id == initial.id));
    client.shutdown();
    join_within(done, "handle_range_worker_conn");
}

// TestHandleRangeWorkerConnErrorSchedulesRetry.
#[test]
fn range_worker_error_schedules_retry() {
    let pm = Arc::new(ProcessManager { binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
    pm.state.lock().workers.range_workers.insert(
        0,
        WorkerInfo {
            worker_index: 0,
            kind: WORKER_KIND_RANGE.into(),
            ranges: vec![PortRange {
                id: 7,
                in_ip: "198.51.100.10".into(),
                start_port: 10000,
                end_port: 10000,
                out_ip: "203.0.113.10".into(),
                out_start_port: 20000,
                protocol: "tcp".into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    let (server, client) = pipe();
    let (_conn, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_range_worker_conn(conn, lines, 0, "worker-hash"));
    let msg = read_message(&client);
    assert!(msg.r#type == "range_config" && msg.port_ranges.len() == 1 && msg.port_ranges[0].id == 7);
    client.write_message(&IPCMessage {
        r#type: "status".into(),
        status: "error".into(),
        error: "all 1 port range bindings failed".into(),
        failed_range_ids: vec![7].into(),
        ..Default::default()
    });
    client.shutdown();
    join_within(done, "handle_range_worker_conn");
    let st = pm.state.lock();
    let wi = &st.workers.range_workers[&0];
    assert!(wi.errored && wi.retry_count == 1 && !wi.next_retry.is_zero());
    assert!(wi.failed_ranges.get(&7).copied().unwrap_or(false));
    assert_eq!(wi.binary_hash, "worker-hash");
    assert!(!wi.last_message_at.is_zero());
    assert_eq!(wi.last_error, "all 1 port range bindings failed");
    assert!(wi.conn.is_none() && !wi.running, "the ended connection left the slot");
}

// TestHandleSharedProxyConnDegradedStatusSchedulesRetry.
#[test]
fn shared_proxy_degraded_status_schedules_retry() {
    let site_id = 3;
    let pm = Arc::new(ProcessManager { binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
    pm.state.lock().workers.shared_proxy = Some(WorkerInfo { kind: WORKER_KIND_SHARED.into(), sites: vec![Site { id: site_id, ..Default::default() }], ..Default::default() });
    let (server, client) = pipe();
    let (_conn, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_shared_proxy_conn(conn, lines, "proxy-hash"));
    let msg = read_message(&client);
    assert!(msg.r#type == "sites_config" && msg.sites.len() == 1 && msg.sites[0].id == site_id, "{msg:?}");
    client.write_message(&IPCMessage {
        r#type: "status".into(),
        status: "running".into(),
        error: "listener unavailable: 0.0.0.0:80".into(),
        failed_site_ids: vec![site_id].into(),
        ..Default::default()
    });
    client.shutdown();
    join_within(done, "handle_shared_proxy_conn");
    let st = pm.state.lock();
    let proxy = st.workers.shared_proxy.as_ref().expect("the shared proxy");
    assert!(proxy.errored && proxy.retry_count == 1 && !proxy.next_retry.is_zero());
    assert!(proxy.failed_sites.get(&site_id).copied().unwrap_or(false));
    assert_eq!(proxy.binary_hash, "proxy-hash");
    assert_eq!(proxy.last_error, "listener unavailable: 0.0.0.0:80");
}

#[test]
fn unknown_slot_gets_stop() {
    let pm = Arc::new(ProcessManager::bare());
    let (server, client) = pipe();
    let (conn, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_rule_worker_conn(conn, lines, 4, "x"));
    assert_eq!(client.read_line().as_deref(), Some(r#"{"type":"stop"}"#));
    join_within(done, "handle_rule_worker_conn");
    assert!(conn.is_closed());
    let (server, client) = pipe();
    let (_, done) = serve(&pm, &server, |pm, conn, lines| pm.handle_shared_proxy_conn(conn, lines, "x"));
    assert_eq!(client.read_line().as_deref(), Some(r#"{"type":"stop"}"#));
    join_within(done, "handle_shared_proxy_conn");
}

/// Go `writeObservedConn`: signals its second write.
struct WriteObserved {
    inner: Arc<PipeEnd>,
    writes: AtomicUsize,
    second_write_hit: Latch,
}

impl IpcStream for WriteObserved {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if self.writes.fetch_add(1, Ordering::SeqCst) == 1 {
            self.second_write_hit.close();
        }
        self.inner.write(buf)
    }
    fn set_write_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.inner.set_write_deadline(deadline)
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
    fn validate_peer_process(&self, expected_pid: i64) -> Result<()> {
        self.inner.validate_peer_process(expected_pid)
    }
}

use crate::procmgr::Latch;

// TestReplacedRuleConnectionCannotClearCurrentConnection.
#[test]
fn replaced_rule_connection_cannot_clear_current_connection() {
    let pm = Arc::new(ProcessManager::bare());
    let id;
    {
        let mut st = pm.state.lock();
        let wi = WorkerInfo { worker_index: 1, kind: WORKER_KIND_RULE.into(), ..Default::default() };
        id = wi.id;
        st.workers.rule_workers.insert(1, wi);
    }
    let (old_pipe, old_client) = pipe();
    let old_server = Arc::new(WriteObserved { inner: old_pipe, writes: AtomicUsize::new(0), second_write_hit: Latch::new() });
    let old_conn = WorkerConn::new(old_server.clone());
    let old_done = {
        let (pm, conn, lines) = (pm.clone(), old_conn.clone(), IpcLineReader::new(old_server.clone()));
        std::thread::spawn(move || pm.handle_rule_worker_conn(conn, lines, 1, "old"))
    };
    assert!(old_client.read_line().is_some(), "the old connection got its config");
    let blocked_write = {
        let pm = pm.clone();
        std::thread::spawn(move || {
            let _ = pm.send_rule_config(id);
        })
    };
    assert!(old_server.second_write_hit.wait_blocking_timeout(Duration::from_secs(1)), "the old connection did not begin its blocked write");

    let (new_server, new_client) = pipe();
    let (new_conn, new_done) = serve(&pm, &new_server, |pm, conn, lines| pm.handle_rule_worker_conn(conn, lines, 1, "new"));
    assert!(new_client.read_line().is_some(), "the new connection got its config");
    join_within(blocked_write, "the writer of the replaced connection");
    join_within(old_done, "the replaced connection's handler");
    assert!(conn_is(&pm.state.lock().workers.rule_workers[&1].conn, &new_conn), "the replacement stays current");
    new_client.shutdown();
    join_within(new_done, "the current connection's handler");
    drop(old_conn);
}

// TestReplacedRuleConnectionIgnoresBufferedStatus.
#[test]
fn replaced_rule_connection_ignores_buffered_status() {
    let pm = Arc::new(ProcessManager::bare());
    pm.state.lock().workers.rule_workers.insert(1, WorkerInfo { worker_index: 1, kind: WORKER_KIND_RULE.into(), ..Default::default() });
    let (old_server, old_client) = pipe();
    let (old_conn, old_done) = serve(&pm, &old_server, |pm, conn, lines| pm.handle_rule_worker_conn(conn, lines, 1, "old"));
    assert!(old_client.read_line().is_some());
    let (replacement_end, _replacement_peer) = pipe();
    let replacement = WorkerConn::new(replacement_end);
    {
        let mut st = pm.state.lock();
        // The handler reads the status while the lock is held.
        let writer = {
            let client = old_client.clone();
            std::thread::spawn(move || client.write_message(&IPCMessage { r#type: "status".into(), status: "draining".into(), ..Default::default() }))
        };
        join_within(writer, "the buffered status write");
        st.workers.rule_workers.get_mut(&1).unwrap().conn = Some(replacement.clone());
    }
    close_replaced_worker_connection(Some(&old_conn), &replacement);
    join_within(old_done, "the replaced handler");
    let st = pm.state.lock();
    assert!(conn_is(&st.workers.rule_workers[&1].conn, &replacement));
    assert!(st.workers.draining_workers.is_empty(), "a buffered old status changed the replacement slot");
}

fn blocked_writer(conn: &Arc<WorkerConn>, clear: Option<Arc<Mutex<WorkerInfo>>>) -> (Arc<Latch>, std::thread::JoinHandle<()>) {
    let started = Arc::new(Latch::new());
    let handle = {
        let (conn, started) = (conn.clone(), started.clone());
        std::thread::spawn(move || {
            let guard = conn.lock_writes();
            started.close();
            let _ = conn.stream().write(b"blocked");
            if let Some(wi) = clear {
                wi.lock().conn = None;
            }
            drop(guard);
        })
    };
    assert!(started.wait_blocking_timeout(Duration::from_secs(1)));
    (started, handle)
}

// TestDetachWorkerInfoUnblocksControlWrite.
#[test]
fn detach_worker_info_unblocks_control_write() {
    let (server, _client) = pipe();
    let conn = WorkerConn::new(server);
    let wi = WorkerInfo { conn: Some(conn.clone()), ..Default::default() };
    let (_, writer) = blocked_writer(&conn, None);
    let detach = std::thread::spawn(move || detach_worker_info(&wi));
    join_within(detach, "detach");
    join_within(writer, "the writer");
}

// TestKillWorkerInfoBoundsBlockedControlWrite.
#[test]
fn kill_worker_info_bounds_blocked_control_write() {
    let (server, _client) = pipe();
    let conn = WorkerConn::new(server);
    let wi = WorkerInfo { conn: Some(conn.clone()), ..Default::default() };
    let (_, writer) = blocked_writer(&conn, None);
    let kill = std::thread::spawn(move || kill_worker_info(&wi));
    join_within(kill, "kill");
    join_within(writer, "the writer");
}

// TestKillWorkerInfoUsesConnectionSnapshotWhenBlockedWriteClearsField.
#[test]
fn kill_worker_info_uses_connection_snapshot() {
    let (server, _client) = pipe();
    let conn = WorkerConn::new(server);
    let shared = Arc::new(Mutex::new(WorkerInfo { conn: Some(conn.clone()), ..Default::default() }));
    let snapshot = shared.lock().clone();
    let (_, writer) = blocked_writer(&conn, Some(shared.clone()));
    let kill = std::thread::spawn(move || kill_worker_info(&snapshot));
    join_within(kill, "kill");
    join_within(writer, "the writer");
    assert!(conn.is_closed() && shared.lock().conn.is_none());
}

#[test]
fn registration_needs_an_expected_process() {
    let pm = ProcessManager::bare();
    let msg = |kind: &str, idx: i64| IPCMessage { r#type: kind.into(), worker_index: idx, ..Default::default() };
    let err = |m: IPCMessage| format!("{:#}", pm.expected_ipc_process(&m).unwrap_err());
    assert_eq!(err(msg("register", 2)), "unknown rule worker[2]");
    assert_eq!(err(msg("register_range", 1)), "unknown range worker[1]");
    assert_eq!(err(msg("register_proxy", 0)), "shared proxy not expected");
    assert_eq!(err(msg(" bogus ", 0)), r#"unsupported registration type "bogus""#);
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(2, WorkerInfo::default());
        st.workers.shared_proxy = Some(WorkerInfo { process: Some(crate::procmgr::WorkerProcess { pid: 42 }), process_start_ticks: 7, ..Default::default() });
    }
    assert_eq!(err(msg("register", 2)), "rule worker[2] process not running");
    let expected = pm.expected_ipc_process(&msg("register_proxy", 0)).unwrap();
    assert_eq!(expected, IpcProcessExpectation { pid: 42, start_ticks: 7, desc: "shared proxy".into() });
    // A pipe carries no peer credentials: the registration fails, and the
    // failure keeps the daemon unready for a while.
    let conn = WorkerConn::default();
    let err = pm.authorize_ipc_registration(&conn, &msg("register_proxy", 0)).unwrap_err();
    assert_eq!(format!("{err:#}"), "shared proxy peer validation failed: unexpected connection type");
    assert!(!pm.state.lock().workers.last_worker_registration_failure_at.is_zero());
}

#[test]
fn orphan_workers_are_older_than_the_daemon_and_unknown() {
    let pm = ProcessManager::bare();
    let msg = |kind: &str, idx: i64| IPCMessage { r#type: kind.into(), worker_index: idx, binary_hash: "old".into(), ..Default::default() };
    let process = |pid: i64| Some(crate::procmgr::WorkerProcess { pid });
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(1, WorkerInfo { worker_index: 1, process: process(101), ..Default::default() });
        st.workers.range_workers.insert(0, WorkerInfo { kind: WORKER_KIND_RANGE.into(), process: process(102), ..Default::default() });
        st.workers.shared_proxy = Some(WorkerInfo { kind: WORKER_KIND_SHARED.into(), process: process(103), ..Default::default() });
        st.workers.draining_workers.push(WorkerInfo { kind: WORKER_KIND_SHARED.into(), draining: true, process: process(104), ..Default::default() });
        st.workers.preserved_workers.insert(
            crate::userspace_hotrestart::userspace_worker_key(WORKER_KIND_RULE, 5).unwrap(),
            UserspaceWorkerHandoffRecord { kind: WORKER_KIND_RULE.into(), index: 5, pid: 105, start_ticks: 50, ..Default::default() },
        );
    }
    let orphan = |m: IPCMessage, pid: i64, started: u64| pm.orphan_worker_peer_at(&m, pid, started, 1000);
    // Started before the daemon and known nowhere: left by a dead daemon.
    let record = orphan(msg("register_proxy", 0), 200, 999).expect("orphan proxy");
    assert_eq!((record.kind.as_str(), record.index, record.pid, record.start_ticks, record.binary_hash.as_str()), (WORKER_KIND_SHARED, 0, 200, 999, "old"));
    let record = orphan(msg("register", 3), 201, 10).expect("orphan rule worker");
    assert_eq!((record.kind.as_str(), record.index), (WORKER_KIND_RULE, 3));
    assert_eq!(orphan(msg("register_range", 2), 202, 10).expect("orphan range worker").kind, WORKER_KIND_RANGE);
    // The daemon's own processes, handed over or not.
    for pid in [101, 102, 103, 104, 105] {
        assert!(orphan(msg("register", 1), pid, 10).is_none(), "pid {pid} is known");
    }
    // A worker that started with or after the daemon is its own, even
    // before the daemon recorded its pid.
    assert!(orphan(msg("register_proxy", 0), 200, 1000).is_none());
    assert!(orphan(msg("register_proxy", 0), 200, 1001).is_none());
    // Not a worker registration, no identity, or the daemon itself.
    assert!(orphan(msg("bogus", 0), 200, 10).is_none());
    assert!(orphan(msg("register", 0), 0, 10).is_none());
    assert!(orphan(msg("register", 0), 200, 0).is_none());
    assert!(orphan(msg("register", 0), std::process::id() as i64, 10).is_none());
    // A pipe has no peer, so no check on it stops anything.
    assert!(pm.orphan_worker_peer(&WorkerConn::default(), &msg("register_proxy", 0)).is_none());
    assert!(pm.state.lock().workers.last_worker_registration_failure_at.is_zero());
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::runtime_support::{cleanup_secure_ipc_listener, prepare_secure_ipc_listener};

    /// A private directory with a short name (a socket path must fit
    /// SUN_LEN with any TMPDIR), removed when the guard drops.
    fn short_tempdir() -> crate::db::test_support::TempDir {
        crate::db::test_support::TempDir(veer_gocompat::os::mkdir_temp("", "veer-ipc-*").unwrap().into())
    }

    fn listener_in(dir: &std::path::Path) -> (crate::runtime_support::IpcListener, String) {
        prepare_secure_ipc_listener(&dir.join("forward").to_string_lossy()).expect("control socket")
    }

    fn register_line(idx: i64) -> Vec<u8> {
        let mut data = veer_gocompat::json::marshal(&IPCMessage { r#type: "register".into(), worker_index: idx, binary_hash: "worker-hash".into(), ..Default::default() }).unwrap();
        data.push(b'\n');
        data
    }

    // TestHandleWorkerConnRejectsUnexpectedPeerPID.
    #[test]
    fn handle_worker_conn_rejects_unexpected_peer_pid() {
        let dir = short_tempdir();
        let (ln, sock_path) = listener_in(&dir.0);
        let mut sleeper = std::process::Command::new("sleep").arg("30").spawn().expect("sleep");
        let pm = Arc::new(ProcessManager { sock_path: sock_path.clone(), binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
        pm.state.lock().workers.rule_workers.insert(7, WorkerInfo { worker_index: 7, process: Some(crate::procmgr::WorkerProcess { pid: sleeper.id() as i64 }), ..Default::default() });
        let server = {
            let pm = pm.clone();
            std::thread::spawn(move || {
                let (stream, _) = ln.accept().unwrap();
                pm.handle_worker_conn(WorkerConn::new(Arc::new(UnixIpcStream::new(stream).unwrap())));
            })
        };
        let mut client = UnixStream::connect(&sock_path).unwrap();
        client.write_all(&register_line(7)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 1];
        assert!(matches!(client.read(&mut buf), Ok(0)), "the connection was not closed");
        join_within(server, "handle_worker_conn");
        assert!(pm.state.lock().workers.rule_workers[&7].conn.is_none(), "registered an unexpected peer");
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        cleanup_secure_ipc_listener(&sock_path);
    }

    // TestHandleWorkerConnAcceptsExpectedPeerPID.
    #[cfg_attr(not(any(feature = "userspace-forward", feature = "sites")), ignore = "a build without worker processes takes no connection")]
    #[test]
    fn handle_worker_conn_accepts_expected_peer_pid() {
        let dir = short_tempdir();
        let (ln, sock_path) = listener_in(&dir.0);
        let pm = Arc::new(ProcessManager { sock_path: sock_path.clone(), binary_hash: "manager-hash".into(), ..ProcessManager::bare() });
        pm.state.lock().workers.rule_workers.insert(
            3,
            WorkerInfo {
                worker_index: 3,
                process: Some(crate::procmgr::WorkerProcess { pid: std::process::id() as i64 }),
                rules: vec![Rule { id: 12, in_ip: "127.0.0.1".into(), in_port: 80, out_ip: "127.0.0.1".into(), out_port: 8080, protocol: "tcp".into(), ..Default::default() }],
                ..Default::default()
            },
        );
        let server = {
            let pm = pm.clone();
            std::thread::spawn(move || {
                let (stream, _) = ln.accept().unwrap();
                pm.handle_worker_conn(WorkerConn::new(Arc::new(UnixIpcStream::new(stream).unwrap())));
            })
        };
        let mut client = UnixStream::connect(&sock_path).unwrap();
        client.write_all(&register_line(3)).unwrap();
        let mut reader = IpcLineReader::new(Arc::new(UnixIpcStream::new(client.try_clone().unwrap()).unwrap()));
        let msg = decode(&reader.next_line().expect("config"));
        assert!(msg.r#type == "config" && msg.rules.len() == 1 && msg.rules[0].id == 12, "{msg:?}");
        drop(reader);
        client.shutdown(std::net::Shutdown::Both).unwrap();
        join_within(server, "handle_worker_conn");
        cleanup_secure_ipc_listener(&sock_path);
    }
}
