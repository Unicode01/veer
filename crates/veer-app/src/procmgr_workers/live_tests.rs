//! Live tests of the process manager with real worker processes (Linux,
//! root, a private network namespace: the `root_*` tests are ignored and
//! run on the test box inside the unshare wrapper).
//!
//! The lib test binary is not the daemon, so it starts its workers through
//! [`worker_helper_process`]: the binary runs again with `--exact` on that
//! ignored test, which reads the worker arguments Go's daemon would pass
//! (`--worker --id N --sock PATH`, `--range-worker ...`, `--shared-proxy
//! --sock PATH`) from VEER_TEST_PM_WORKER_ARGS and calls the real entry
//! functions (run_worker, run_range_worker, run_shared_proxy).
//!
//! Also the port of procmgr_shutdown_linux_test.go
//! (TestStopAllPreservesActiveUserspaceWorkersDuringHotRestart, with Go's
//! helper processes as plain children).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::db::{db_add_range, db_add_rule, db_add_site, db_delete_rule, init_db};
use crate::model::{Config, PortRange, Rule, Site, UserspaceWorkerHandoffState};
use crate::procmgr::{new_process_manager, ProcessManager, WorkerInfo, WorkerProcess, WORKER_KIND_RULE, WORKER_KIND_SHARED};
use crate::procmgr_workers::{set_worker_command_builder, WorkerCommandBuilder};
use crate::userspace_hotrestart::{userspace_worker_handoff_path, userspace_worker_process_identity_alive};

/// The worker arguments of a helper process, `\x1f`-separated.
pub const WORKER_ARGS_ENV: &str = "VEER_TEST_PM_WORKER_ARGS";
const HELPER_TEST: &str = "procmgr_workers::live_tests::worker_helper_process";

/// Runs as a worker process when VEER_TEST_PM_WORKER_ARGS is set (see the
/// module docs); a no-op otherwise.
#[test]
#[ignore = "helper: a worker process of the live tests"]
fn worker_helper_process() {
    let Ok(raw) = std::env::var(WORKER_ARGS_ENV) else { return };
    let args: Vec<&str> = raw.split('\x1f').collect();
    let value = |flag: &str| args.iter().position(|a| *a == flag).and_then(|i| args.get(i + 1)).map(|s| s.to_string());
    let sock = value("--sock").expect("worker mode requires --sock");
    let id = value("--id").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    if args.contains(&"--worker") {
        crate::worker::run_worker(id, &sock);
    } else if args.contains(&"--range-worker") {
        crate::range_worker::run_range_worker(id, &sock);
    } else if args.contains(&"--shared-proxy") {
        crate::shared_proxy::run_shared_proxy(&sock);
    }
    std::process::exit(0);
}

/// The worker command of the live tests: this binary in helper mode.
pub fn helper_worker_command() -> WorkerCommandBuilder {
    Arc::new(|args: &[String]| {
        let mut cmd = Command::new(std::env::current_exe().expect("test binary"));
        cmd.args(["--exact", HELPER_TEST, "--ignored", "--nocapture", "--test-threads=1", "-q"]);
        cmd.env(WORKER_ARGS_ENV, args.join("\x1f"));
        cmd
    })
}

pub fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A TCP echo server; returns its port.
pub fn tcp_echo_server() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in ln.incoming().flatten() {
            std::thread::spawn(move || {
                let mut conn = conn;
                let mut buf = [0u8; 4096];
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if conn.write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// A UDP echo server; returns its port.
pub fn udp_echo_server() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    });
    port
}

/// An HTTP backend answering every request with `marker`.
pub fn http_backend(marker: &'static str) -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = ln.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in ln.incoming().flatten() {
            std::thread::spawn(move || {
                let mut conn = conn;
                let mut buf = [0u8; 4096];
                let mut req = Vec::new();
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let body = marker.as_bytes();
                let _ = write!(conn, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = conn.write_all(body);
            });
        }
    });
    port
}

pub fn tcp_echo_ok(port: u16, payload: &str) -> bool {
    let Ok(mut conn) = TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(1)) else { return false };
    tcp_roundtrip(&mut conn, payload)
}

pub fn tcp_roundtrip(conn: &mut TcpStream, payload: &str) -> bool {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    if conn.write_all(payload.as_bytes()).is_err() {
        return false;
    }
    let mut got = vec![0u8; payload.len()];
    conn.read_exact(&mut got).is_ok() && got == payload.as_bytes()
}

pub fn udp_echo_ok(port: u16, payload: &str) -> bool {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    for _ in 0..3 {
        if sock.send_to(payload.as_bytes(), ("127.0.0.1", port)).is_err() {
            return false;
        }
        let mut buf = [0u8; 2048];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            return &buf[..n] == payload.as_bytes();
        }
    }
    false
}

pub fn http_get_ok(host: &str, marker: &str) -> bool {
    let Ok(mut conn) = TcpStream::connect_timeout(&"127.0.0.1:80".parse().unwrap(), Duration::from_secs(1)) else { return false };
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    if write!(conn, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").is_err() {
        return false;
    }
    let mut resp = String::new();
    let _ = conn.read_to_string(&mut resp);
    resp.starts_with("HTTP/1.1 200") && resp.ends_with(marker)
}

/// The worker processes of a manager: (kind, index) -> (pid, adopted).
pub fn worker_pids(pm: &ProcessManager) -> Vec<(String, i64, i64, bool)> {
    let st = pm.state.lock();
    let mut out = Vec::new();
    let mut add = |wi: &WorkerInfo| {
        if let Some(WorkerProcess { pid }) = wi.process {
            out.push((wi.kind.clone(), wi.worker_index, pid, wi.adopted_process));
        }
    };
    st.workers.rule_workers.values().for_each(&mut add);
    st.workers.range_workers.values().for_each(&mut add);
    st.workers.shared_proxy.iter().for_each(&mut add);
    out
}

pub fn workers_running(pm: &ProcessManager) -> bool {
    let st = pm.state.lock();
    let w = &st.workers;
    let all: Vec<&WorkerInfo> = w.rule_workers.values().chain(w.range_workers.values()).chain(w.shared_proxy.iter()).collect();
    !all.is_empty() && all.iter().all(|wi| wi.running && wi.conn.is_some() && !wi.errored)
}

pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("veer-pm-live-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The private state directories of a live run (the hot restart marker is
/// set, the file only exists while a hand-off is wanted).
pub fn private_state_env(dir: &Path) -> PathBuf {
    let marker = dir.join("hot-restart.marker");
    std::env::set_var("VEER_HOT_RESTART_MARKER", &marker);
    std::env::set_var("VEER_RUNTIME_STATE_DIR", dir.join("state"));
    let bpffs = std::env::var("VEER_TEST_BPFFS").unwrap_or_else(|_| dir.join("bpf").to_string_lossy().into_owned());
    std::env::set_var("VEER_BPF_STATE_DIR", Path::new(&bpffs).join("forward-pm-live"));
    marker
}

pub fn clear_private_state_env() {
    for name in ["VEER_HOT_RESTART_MARKER", "VEER_RUNTIME_STATE_DIR", "VEER_BPF_STATE_DIR"] {
        std::env::remove_var(name);
    }
}

/// Starts a manager the way the daemon does: construct, initial reconcile,
/// accept, ready.
pub fn start_manager(runtime: &tokio::runtime::Runtime, db: &veer_store::Db, cfg: &Arc<Config>, hash: &str) -> Arc<ProcessManager> {
    let _guard = runtime.enter();
    let pm = new_process_manager(db.clone(), cfg.clone(), hash).expect("new_process_manager");
    pm.redistribute_workers();
    pm.start_accepting();
    pm.set_ready(true);
    pm
}

fn rule(in_port: u16, out_port: u16, protocol: &str) -> Rule {
    Rule {
        in_ip: "127.0.0.1".into(),
        in_port: in_port as i64,
        out_ip: "127.0.0.1".into(),
        out_port: out_port as i64,
        protocol: protocol.into(),
        enabled: true,
        engine_preference: "userspace".into(),
        ..Default::default()
    }
}

// The Rust manager with Rust worker processes forwarding real traffic: TCP
// and UDP rule workers, a range worker and a shared proxy site; a config
// change, a worker killed and recovered, stopAll with the userspace worker
// hand-off, and a second manager adopting the workers without dropping a
// live TCP connection.
#[test]
#[ignore = "needs root and a private network namespace (live worker processes)"]
fn root_live_userspace_workers_reconcile_recover_and_hand_off() {
    let dir = temp_dir("rust");
    let marker = private_state_env(&dir);
    set_worker_command_builder(Some(helper_worker_command()));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let db = init_db(&dir.join("forward.db").to_string_lossy()).unwrap();
    let cfg = Arc::new(Config { default_engine: "userspace".into(), max_workers: 3, ..Default::default() });
    let hash = crate::worker::compute_binary_hash();

    let (tcp_backend, udp_backend, range_backend, http) = (tcp_echo_server(), udp_echo_server(), tcp_echo_server(), http_backend("site-backend"));
    let (tcp_port, udp_port, range_start) = (free_port(), free_port(), free_port());
    let tcp_rule = db_add_rule(&db, &rule(tcp_port, tcp_backend, "tcp")).unwrap();
    db_add_rule(&db, &rule(udp_port, udp_backend, "udp")).unwrap();
    db_add_range(
        &db,
        &PortRange {
            in_ip: "127.0.0.1".into(),
            start_port: range_start as i64,
            end_port: range_start as i64,
            out_ip: "127.0.0.1".into(),
            out_start_port: range_backend as i64,
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    db_add_site(&db, &Site { domain: "site.example".into(), listen_ip: "127.0.0.1".into(), backend_ip: "127.0.0.1".into(), backend_http: http as i64, enabled: true, ..Default::default() })
        .unwrap();

    // Start: workers come up 3-5 s after ready (the reconnect grace).
    let pm1 = start_manager(&runtime, &db, &cfg, &hash);
    wait_until("the first workers", Duration::from_secs(20), || workers_running(&pm1) && pm1.is_ready());
    assert!(tcp_echo_ok(tcp_port, "tcp-1"), "TCP rule");
    assert!(udp_echo_ok(udp_port, "udp-1"), "UDP rule");
    assert!(tcp_echo_ok(range_start, "range-1"), "range");
    wait_until("the shared proxy site", Duration::from_secs(10), || http_get_ok("site.example", "site-backend"));
    {
        let kinds: Vec<String> = worker_pids(&pm1).into_iter().map(|(kind, idx, _, _)| format!("{kind}[{idx}]")).collect();
        assert_eq!(kinds, ["rule[0]", "range[0]", "shared[0]"], "one rule worker, one range worker, the proxy");
    }

    // A config change reaches the running worker without a restart.
    let rule_pid = worker_pids(&pm1).into_iter().find(|w| w.0 == WORKER_KIND_RULE).unwrap().2;
    let extra_backend = tcp_echo_server();
    let extra_port = free_port();
    db_add_rule(&db, &rule(extra_port, extra_backend, "tcp")).unwrap();
    pm1.redistribute_workers();
    wait_until("the added rule", Duration::from_secs(10), || tcp_echo_ok(extra_port, "extra"));
    db_delete_rule(&db, tcp_rule).unwrap();
    pm1.redistribute_workers();
    wait_until("the removed rule to close", Duration::from_secs(10), || !tcp_echo_ok(tcp_port, "gone"));
    assert_eq!(worker_pids(&pm1).into_iter().find(|w| w.0 == WORKER_KIND_RULE).unwrap().2, rule_pid, "the worker kept running");
    let tcp_port = extra_port;

    // A killed worker is restarted by the monitor.
    let pid = rustix::process::Pid::from_raw(rule_pid as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    wait_until("the restarted rule worker", Duration::from_secs(20), || {
        worker_pids(&pm1).iter().any(|w| w.0 == WORKER_KIND_RULE && w.2 != rule_pid) && workers_running(&pm1) && tcp_echo_ok(tcp_port, "after-kill")
    });

    // Hot restart: the active workers are handed off and keep serving.
    let mut live = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
    assert!(tcp_roundtrip(&mut live, "live-1"));
    let before = worker_pids(&pm1);
    std::fs::write(&marker, b"1").unwrap();
    pm1.stop_all();
    let data = std::fs::read(userspace_worker_handoff_path(&pm1.sock_path)).expect("userspace-workers.json");
    let mut state = UserspaceWorkerHandoffState::default();
    veer_gocompat::json::unmarshal(&data, &mut state).unwrap();
    let recorded: Vec<(String, i64, i64)> = state.workers.iter().map(|r| (r.kind.clone(), r.index, r.pid)).collect();
    let expected: Vec<(String, i64, i64)> = {
        let mut v: Vec<_> = before.iter().map(|(kind, idx, pid, _)| (kind.clone(), *idx, *pid)).collect();
        v.sort();
        v
    };
    assert_eq!(recorded, expected, "every active worker recorded, sorted by kind and index");
    assert!(state.workers.iter().all(|r| r.start_ticks != 0 && r.binary_hash == hash));
    assert!(tcp_roundtrip(&mut live, "live-2"), "the live connection survived the predecessor's stop");
    for (_, _, pid, _) in &before {
        assert!(userspace_worker_process_identity_alive(*pid, state.workers.iter().find(|r| r.pid == *pid).unwrap().start_ticks));
    }

    // The successor adopts them: same processes, reconnected, applied.
    let pm2 = start_manager(&runtime, &db, &cfg, &hash);
    wait_until("the adopted workers", Duration::from_secs(20), || workers_running(&pm2) && pm2.is_ready());
    let after = worker_pids(&pm2);
    assert_eq!(after.len(), before.len());
    for (kind, idx, pid, adopted) in &after {
        assert!(*adopted, "{kind}[{idx}] was not adopted");
        assert!(before.iter().any(|b| b.0 == *kind && b.1 == *idx && b.2 == *pid), "{kind}[{idx}] pid changed");
    }
    assert!(tcp_roundtrip(&mut live, "live-3"), "the live connection survived the adoption");
    assert!(tcp_echo_ok(tcp_port, "after-adopt") && udp_echo_ok(udp_port, "udp-2") && tcp_echo_ok(range_start, "range-2"));
    assert!(http_get_ok("site.example", "site-backend"));
    let status = pm2.dataplane_reconcile_status();
    assert_eq!(status.status, "applied", "{status:?}");

    // A plain stop ends every worker.
    std::fs::remove_file(&marker).unwrap();
    drop(live);
    pm2.stop_all();
    assert!(!userspace_worker_handoff_path(&pm2.sock_path).is_empty() && !Path::new(&userspace_worker_handoff_path(&pm2.sock_path)).exists());
    for record in state.workers.iter() {
        wait_until("the stopped worker", Duration::from_secs(5), || !userspace_worker_process_identity_alive(record.pid, record.start_ticks));
    }
    set_worker_command_builder(None);
    clear_private_state_env();
    let _ = std::fs::remove_dir_all(&dir);
}

// TestStopAllPreservesActiveUserspaceWorkersDuringHotRestart: the active
// rule worker and the shared proxy are recorded and detached (EOF, no
// stop), the draining worker gets stop and is stopped.
#[test]
#[ignore = "needs a hot restart marker in a private state directory (run on the test box)"]
fn root_stop_all_preserves_active_userspace_workers_during_hot_restart() {
    use crate::procmgr::Latch;
    use crate::procmgr_ipc::test_pipe::pipe;
    use crate::procmgr_ipc::WorkerConn;

    let dir = temp_dir("handoff");
    let marker = private_state_env(&dir);
    std::fs::write(&marker, b"1").unwrap();
    // Go's helper processes: plain children that wait for a signal.
    let spawn = || {
        let child = Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i64;
        let child = Arc::new(crate::gosync::Mutex::new(child));
        let done = Arc::new(Latch::new());
        {
            let (child, done) = (child.clone(), done.clone());
            std::thread::spawn(move || {
                let _ = child.lock().wait();
                done.close();
            });
        }
        (pid, done)
    };
    let (rule_pid, rule_done) = spawn();
    let (proxy_pid, proxy_done) = spawn();
    let (draining_pid, draining_done) = spawn();
    let (rule_server, rule_client) = pipe();
    let (proxy_server, proxy_client) = pipe();
    let (draining_server, draining_client) = pipe();
    let read = |client: Arc<crate::procmgr_ipc::test_pipe::PipeEnd>| std::thread::spawn(move || client.read_line());
    let (rule_read, proxy_read) = (read(rule_client), read(proxy_client));
    let draining_read = std::thread::spawn(move || {
        let line = draining_client.read_line();
        if line.is_some() {
            let pid = rustix::process::Pid::from_raw(draining_pid as i32).unwrap();
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        line
    });

    let pm = ProcessManager { sock_path: dir.join("control.sock").to_string_lossy().into_owned(), ..ProcessManager::bare() };
    for latch in [&pm.monitor_done, &pm.managed_runtime_reload_done, &pm.redistribute_done, &pm.plugin_repository_refresh_done] {
        latch.close();
    }
    {
        let mut st = pm.state.lock();
        st.workers.rule_workers.insert(
            1,
            WorkerInfo {
                worker_index: 1,
                kind: WORKER_KIND_RULE.into(),
                process: Some(WorkerProcess { pid: rule_pid }),
                wait: Some(rule_done.clone()),
                conn: Some(WorkerConn::new(rule_server)),
                binary_hash: "rule-hash".into(),
                ..Default::default()
            },
        );
        st.workers.draining_workers.push(WorkerInfo {
            worker_index: 2,
            kind: WORKER_KIND_RULE.into(),
            process: Some(WorkerProcess { pid: draining_pid }),
            wait: Some(draining_done.clone()),
            conn: Some(WorkerConn::new(draining_server)),
            draining: true,
            ..Default::default()
        });
        st.workers.shared_proxy = Some(WorkerInfo {
            kind: WORKER_KIND_SHARED.into(),
            process: Some(WorkerProcess { pid: proxy_pid }),
            wait: Some(proxy_done.clone()),
            conn: Some(WorkerConn::new(proxy_server)),
            binary_hash: "proxy-hash".into(),
            ..Default::default()
        });
    }
    pm.stop_all();

    assert_eq!(rule_read.join().unwrap(), None, "the active rule worker was detached without a stop");
    assert_eq!(proxy_read.join().unwrap(), None, "the shared proxy was detached without a stop");
    let line = draining_read.join().unwrap().unwrap_or_default();
    assert!(line.contains(r#""type":"stop""#), "draining line = {line:?}");
    assert!(draining_done.wait_blocking_timeout(Duration::from_secs(2)), "the draining worker remained alive");

    let data = std::fs::read(userspace_worker_handoff_path(&pm.sock_path)).unwrap();
    let mut state = UserspaceWorkerHandoffState::default();
    veer_gocompat::json::unmarshal(&data, &mut state).unwrap();
    assert_eq!(state.format_version, crate::userspace_hotrestart::USERSPACE_WORKER_HANDOFF_FORMAT_VERSION);
    assert_eq!(state.owner_pid, std::process::id() as i64);
    let records: Vec<(String, i64, i64, String)> = state.workers.iter().map(|r| (r.kind.clone(), r.index, r.pid, r.binary_hash.clone())).collect();
    assert_eq!(records, [(WORKER_KIND_RULE.into(), 1, rule_pid, "rule-hash".into()), (WORKER_KIND_SHARED.into(), 0, proxy_pid, "proxy-hash".into())]);
    for r in state.workers.iter() {
        assert!(r.start_ticks != 0 && userspace_worker_process_identity_alive(r.pid, r.start_ticks));
    }
    assert!(!rule_done.is_closed() && !proxy_done.is_closed(), "a preserved process exited");
    for pid in [rule_pid, proxy_pid] {
        let _ = rustix::process::kill_process(rustix::process::Pid::from_raw(pid as i32).unwrap(), rustix::process::Signal::TERM);
    }
    assert!(rule_done.wait_blocking_timeout(Duration::from_secs(2)) && proxy_done.wait_blocking_timeout(Duration::from_secs(2)));
    clear_private_state_env();
    let _ = std::fs::remove_dir_all(&dir);
}

veer_gocompat::go_json_struct! {
    /// The worker summary the Go side writes (tests/gocompat/procmgr_live_test.go.txt).
    #[derive(Debug, Clone, Default)]
    pub struct GoLiveWorker ["app.riirPMLiveWorker"] {
        pub kind: String => "kind",
        pub index: i64 => "index" as "int",
        pub pid: i64 => "pid" as "int",
        pub adopted: bool => "adopted",
        pub running: bool => "running",
        pub connected: bool => "connected",
        pub draining: bool => "draining",
        pub binary_hash: String => "binary_hash",
    }
}

veer_gocompat::go_json_struct! {
    /// The Go manager's status file.
    #[derive(Debug, Clone, Default)]
    pub struct GoLiveStatus ["app.riirPMLiveStatus"] {
        pub binary_hash: String => "binary_hash",
        pub ready: bool => "ready",
        pub reconcile: crate::model::DataplaneReconcileStatus => "reconcile",
        pub workers: veer_gocompat::json::GoSlice<GoLiveWorker> => "workers",
        pub draining: veer_gocompat::json::GoSlice<GoLiveWorker> => "draining",
    }
}

/// The same summary of a Rust manager.
pub fn rust_live_status(pm: &ProcessManager, hash: &str) -> GoLiveStatus {
    let ready = pm.is_ready();
    let st = pm.state.lock();
    let of = |wi: &WorkerInfo| GoLiveWorker {
        kind: wi.kind.clone(),
        index: wi.worker_index,
        pid: wi.process.map(|p| p.pid).unwrap_or(0),
        adopted: wi.adopted_process,
        running: wi.running,
        connected: wi.conn.is_some(),
        draining: wi.draining,
        binary_hash: wi.binary_hash.clone(),
    };
    let w = &st.workers;
    let mut workers: Vec<GoLiveWorker> = w.rule_workers.values().chain(w.range_workers.values()).chain(w.shared_proxy.iter()).map(of).collect();
    let mut draining: Vec<GoLiveWorker> = w.draining_workers.iter().map(of).collect();
    for list in [&mut workers, &mut draining] {
        list.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.index.cmp(&b.index)));
    }
    GoLiveStatus { binary_hash: hash.into(), ready, reconcile: st.dataplane_reconcile_status_locked(), workers: workers.into(), draining: draining.into() }
}

fn read_go_status(dir: &Path) -> GoLiveStatus {
    let data = std::fs::read(dir.join("status.json")).expect("the Go status file");
    let mut status = GoLiveStatus::default();
    veer_gocompat::json::unmarshal(&data, &mut status).expect("decode the Go status");
    status
}

fn read_handoff(sock_path: &str) -> UserspaceWorkerHandoffState {
    let data = std::fs::read(userspace_worker_handoff_path(sock_path)).expect("userspace-workers.json");
    let mut state = UserspaceWorkerHandoffState::default();
    veer_gocompat::json::unmarshal(&data, &mut state).unwrap();
    state
}

/// What must match between the implementations: the reconcile status
/// without its times, and the slots without pids.
fn comparable(status: &GoLiveStatus) -> String {
    let r = &status.reconcile;
    let worker = |w: &GoLiveWorker| format!("{}[{}] adopted={} running={} connected={} draining={}", w.kind, w.index, w.adopted, w.running, w.connected, w.draining);
    format!(
        "ready={} reconcile={} desired={} applied={} pending={} retries={} error={:?} slots=[{}]",
        status.ready,
        r.status,
        r.desired_generation,
        r.applied_generation,
        r.pending_generations,
        r.retry_count,
        r.last_error,
        status.workers.iter().map(worker).collect::<Vec<_>>().join(", ")
    )
}

fn spawn_go(go_bin: &str, db: &Path, dir: &Path) -> std::process::Child {
    std::fs::create_dir_all(dir).unwrap();
    Command::new(go_bin)
        .args(["-test.run", "^TestRIIRPMLiveGo$", "-test.count=1", "-test.v"])
        .env("RIIR_PM_DB", db)
        .env("RIIR_PM_DIR", dir)
        .spawn()
        .expect("start the Go manager")
}

fn wait_child(child: &mut std::process::Child, what: &str) {
    wait_until(what, Duration::from_secs(30), || matches!(child.try_wait(), Ok(Some(_))));
}

// The hand-off across implementations: a Go manager with Go workers hands
// them to a Rust manager, which hands its own to a Go manager again. The
// successor adopts the predecessor's workers by (kind, index), sends its
// binary hash, the predecessor's workers drain (closing their listeners,
// keeping live connections) and the successor starts its own; a live TCP
// connection survives each step. Both sides write the same
// userspace-workers.json and report the same status.
#[test]
#[ignore = "needs root, a private network namespace and RIIR_PM_GO_BINARY (the Go harness tests/gocompat/procmgr_live_test.go.txt)"]
fn root_live_go_rust_userspace_hand_off() {
    let Ok(go_bin) = std::env::var("RIIR_PM_GO_BINARY") else {
        eprintln!("RIIR_PM_GO_BINARY is not set: skipped");
        return;
    };
    let exe = std::env::current_exe().unwrap();
    assert_eq!(
        Path::new(&go_bin).canonicalize().unwrap().parent(),
        exe.canonicalize().unwrap().parent(),
        "the Go binary must sit next to this one (shared control socket)"
    );
    let dir = temp_dir("gorust");
    let marker = private_state_env(&dir);
    set_worker_command_builder(Some(helper_worker_command()));
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let db_path = dir.join("forward.db");
    let db = init_db(&db_path.to_string_lossy()).unwrap();
    let cfg = Arc::new(Config { default_engine: "userspace".into(), max_workers: 3, ..Default::default() });
    let rust_hash = crate::worker::compute_binary_hash();
    let (tcp_backend, udp_backend, range_backend, http) = (tcp_echo_server(), udp_echo_server(), tcp_echo_server(), http_backend("site-backend"));
    let (tcp_port, udp_port, range_port) = (free_port(), free_port(), free_port());
    db_add_rule(&db, &rule(tcp_port, tcp_backend, "tcp")).unwrap();
    db_add_rule(&db, &rule(udp_port, udp_backend, "udp")).unwrap();
    db_add_range(
        &db,
        &PortRange {
            in_ip: "127.0.0.1".into(),
            start_port: range_port as i64,
            end_port: range_port as i64,
            out_ip: "127.0.0.1".into(),
            out_start_port: range_backend as i64,
            protocol: "tcp".into(),
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    db_add_site(&db, &Site { domain: "site.example".into(), listen_ip: "127.0.0.1".into(), backend_ip: "127.0.0.1".into(), backend_http: http as i64, enabled: true, ..Default::default() })
        .unwrap();
    let traffic = |label: &str| {
        assert!(tcp_echo_ok(tcp_port, label), "TCP rule {label}");
        assert!(udp_echo_ok(udp_port, label), "UDP rule {label}");
        assert!(tcp_echo_ok(range_port, label), "range {label}");
        wait_until("the site", Duration::from_secs(10), || http_get_ok("site.example", "site-backend"));
    };
    let sock_path = format!("{}/.forward-run/forward-ctl.sock", exe.canonicalize().unwrap().parent().unwrap().to_string_lossy());

    // ---- Go -> Rust ----
    std::fs::write(&marker, b"1").unwrap();
    let go1 = dir.join("go1");
    let mut go = spawn_go(&go_bin, &db_path, &go1);
    wait_until("the Go manager", Duration::from_secs(60), || go1.join("ready").exists());
    let go_status = read_go_status(&go1);
    assert!(go_status.workers.len() == 3 && go_status.workers.iter().all(|w| w.pid > 0 && !w.adopted && w.binary_hash == go_status.binary_hash), "{go_status:?}");
    assert_ne!(go_status.binary_hash, rust_hash);
    traffic("go");
    let mut live = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
    assert!(tcp_roundtrip(&mut live, "go-live-1"));
    std::fs::write(go1.join("stop"), b"1").unwrap();
    wait_until("the Go stopAll", Duration::from_secs(30), || go1.join("done").exists());
    wait_child(&mut go, "the Go manager to exit");
    let go_handoff = read_handoff(&sock_path);
    let go_records: Vec<(String, i64, i64, String)> = go_handoff.workers.iter().map(|r| (r.kind.clone(), r.index, r.pid, r.binary_hash.clone())).collect();
    let want: Vec<(String, i64, i64, String)> = go_status.workers.iter().map(|w| (w.kind.clone(), w.index, w.pid, go_status.binary_hash.clone())).collect();
    assert_eq!(go_records, want, "the Go hand-off records its active workers");
    assert!(tcp_roundtrip(&mut live, "go-live-2"), "the live connection survived the Go stop");

    let pm = start_manager(&runtime, &db, &cfg, &rust_hash);
    wait_until("the Rust replacements", Duration::from_secs(30), || workers_running(&pm) && pm.is_ready());
    let rust_status = rust_live_status(&pm, &rust_hash);
    for w in rust_status.workers.iter() {
        assert!(!go_status.workers.iter().any(|g| g.pid == w.pid) && w.binary_hash == rust_hash, "{w:?} is not a Rust replacement");
    }
    assert!(tcp_roundtrip(&mut live, "go-live-3"), "the live connection survived on the draining Go worker");
    let go_rule_pid = go_status.workers.iter().find(|w| w.kind == WORKER_KIND_RULE).unwrap().pid;
    assert!(rust_status.draining.iter().any(|d| d.pid == go_rule_pid && d.binary_hash == go_status.binary_hash), "{rust_status:?}");
    traffic("rust-after-go");
    drop(live);
    wait_until("the drained Go workers", Duration::from_secs(20), || pm.state.lock().workers.draining_workers.is_empty());
    for w in go_status.workers.iter() {
        let ticks = go_handoff.workers.iter().find(|r| r.pid == w.pid).unwrap().start_ticks;
        wait_until("a drained Go worker to exit", Duration::from_secs(10), || !userspace_worker_process_identity_alive(w.pid, ticks));
    }
    let rust_after_go = comparable(&rust_live_status(&pm, &rust_hash));

    // ---- Rust -> Go ----
    let mut live = TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
    assert!(tcp_roundtrip(&mut live, "rust-live-1"));
    let rust_pids = worker_pids(&pm);
    pm.stop_all();
    let rust_handoff = read_handoff(&sock_path);
    let shape = |state: &UserspaceWorkerHandoffState| (state.format_version, state.workers.iter().map(|r| (r.kind.clone(), r.index)).collect::<Vec<_>>());
    assert_eq!(shape(&rust_handoff), shape(&go_handoff), "both write the same hand-off");
    assert!(rust_handoff.workers.iter().all(|r| r.binary_hash == rust_hash && r.start_ticks != 0));
    assert!(tcp_roundtrip(&mut live, "rust-live-2"));
    let go2 = dir.join("go2");
    let mut go = spawn_go(&go_bin, &db_path, &go2);
    wait_until("the Go successor", Duration::from_secs(60), || go2.join("ready").exists());
    let go_status2 = read_go_status(&go2);
    for w in go_status2.workers.iter() {
        assert!(!rust_pids.iter().any(|r| r.2 == w.pid) && w.binary_hash == go_status2.binary_hash, "{w:?} is not a Go replacement");
    }
    assert!(tcp_roundtrip(&mut live, "rust-live-3"), "the live connection survived on the draining Rust worker");
    traffic("go-after-rust");
    drop(live);
    let rust_rule = rust_handoff.workers.iter().find(|r| r.kind == WORKER_KIND_RULE).unwrap().clone();
    wait_until("the drained Rust rule worker to exit", Duration::from_secs(20), || !userspace_worker_process_identity_alive(rust_rule.pid, rust_rule.start_ticks));
    // Both successors end in the same state once the predecessor drained.
    wait_until("the Go successor to settle", Duration::from_secs(20), || read_go_status(&go2).draining.is_empty());
    assert_eq!(comparable(&read_go_status(&go2)), rust_after_go, "the Go and Rust successors report the same status");

    std::fs::remove_file(&marker).unwrap();
    std::fs::write(go2.join("stop"), b"1").unwrap();
    wait_until("the Go stop", Duration::from_secs(30), || go2.join("done").exists());
    wait_child(&mut go, "the Go successor to exit");
    assert!(!Path::new(&userspace_worker_handoff_path(&sock_path)).exists(), "a plain stop leaves no hand-off");
    assert!(!tcp_echo_ok(tcp_port, "after-stop"), "a worker survived the plain stop");
    set_worker_command_builder(None);
    clear_private_state_env();
    let _ = std::fs::remove_dir_all(&dir);
}
