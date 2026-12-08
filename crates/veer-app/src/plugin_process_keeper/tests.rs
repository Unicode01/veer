//! Ports of the keeper tests of plugin_process_keeper_linux_test.go (the
//! hand-over tests are in plugin_process_handoff_linux).

use std::os::unix::process::CommandExt;

use command_fds::{CommandFdExt, FdMapping};

use super::*;
use crate::plugin_control_process::tests::{managed_test_request, process_test_lock, require_keeper, wait_managed_process_gone};
use crate::plugin_control_process::PluginProcessLog;

const LEGACY_TEST_ENV: &str = "VEER_PLUGIN_PROCESS_KEEPER_TEST";

/// Go `requireWorkerKeeper`: `pid` runs the worker binary as the keeper.
pub(crate) fn require_worker_keeper(pid: i64) {
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
    assert!(comm.trim() == "veer-keeper" && cmdline == format!("{PLUGIN_PROCESS_KEEPER_ARGV0}\0").as_bytes(), "keeper {pid} runs as {comm:?} with command line {cmdline:?}");
}

/// Go TestPluginProcessKeeperLegacyEntrypoint: plays
/// `veer --plugin-process-keeper` for the next test.
#[test]
fn legacy_entrypoint() {
    if std::env::var(LEGACY_TEST_ENV).as_deref() != Ok("1") {
        return;
    }
    let err = run_plugin_process_keeper().unwrap_err();
    eprintln!("plugin process keeper: {err:#}");
    std::process::exit(2);
}

/// Go TestPluginProcessKeeperLegacyCommandBecomesTheWorkerKeeper: a
/// daemon from before the worker keeper starts keepers as
/// `veer --plugin-process-keeper`; that process becomes the worker keeper
/// under the same PID and serves the old daemon.
#[test]
fn legacy_command_becomes_the_worker_keeper() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let executable = std::env::current_exe().unwrap();
    let (local, remote) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut keeper = std::process::Command::new(executable);
    keeper
        .args(["--exact", "plugin_process_keeper::tests::legacy_entrypoint", "--test-threads=1"])
        .env(LEGACY_TEST_ENV, "1")
        .stdout(std::process::Stdio::null())
        .process_group(0);
    keeper.fd_mappings(vec![FdMapping { parent_fd: remote.into(), child_fd: 3 }]).unwrap();
    let child = keeper.spawn().unwrap();
    drop(keeper);
    let keeper_pid = i64::from(child.id());
    struct Reap(std::process::Child, i64);
    impl Drop for Reap {
        fn drop(&mut self) {
            kill_group(self.1);
            let _ = self.0.wait();
        }
    }
    let read_conn = local.try_clone().unwrap();
    let run = PluginKeeperRun::new(Some(local), keeper_pid, 0, None);
    let _reap = Reap(child, keeper_pid);
    let logs = Arc::new((PluginProcessLog::default(), PluginProcessLog::default()));
    {
        let run = run.clone();
        let logs = logs.clone();
        std::thread::spawn(move || run.read(BufReader::new(read_conn), &logs.0, &logs.1));
    }
    let req = managed_test_request("graceful");
    let dir = crate::db::test_support::TempDir::new();
    run.send(PluginKeeperMessage {
        op: "start".into(),
        command: req.command.clone(),
        args: req.args.clone(),
        env: crate::plugin_control_exec::plugin_exec_environment().into_iter().map(|(key, value)| format!("{key}={value}")).collect::<Vec<_>>().into(),
        dir: dir.0.to_string_lossy().into_owned(),
        ..Default::default()
    })
    .unwrap();
    run.await_start().unwrap();
    require_worker_keeper(keeper_pid);
    let deadline = Instant::now() + Duration::from_secs(6);
    while !logs.0.snapshot().0.contains("ready") {
        assert!(Instant::now() < deadline, "output {:?}", logs.0.snapshot().0);
        std::thread::sleep(Duration::from_millis(10));
    }
    run.stop(Duration::from_secs(2));
    assert_eq!(run.code(), 0, "exit code");
    assert!(logs.0.snapshot().0.contains("terminated"), "output {:?}", logs.0.snapshot().0);
    let (core_pid, _) = run.core();
    wait_managed_process_gone(core_pid);
}

/// Go TestPluginKeeperRunLeavesAReusedPIDAlone.
#[test]
fn keeper_run_leaves_a_reused_pid_alone() {
    let pid = i64::from(std::process::id());
    let ticks = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(pid).unwrap();
    let run = PluginKeeperRun::detached_handle(0, 0, pid, 0);
    run.note_core_start();
    assert_eq!(run.core_ticks(), ticks, "recorded start ticks");
    assert_eq!(run.core_group(), pid, "group of the live executable");
    run.set_core_ticks_for_test(ticks + 1); // as if this PID had been handed out again
    assert_eq!(run.core_group(), 0, "group of a reused PID");
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let child_pid = i64::from(child.id());
    child.wait().unwrap();
    if plugin_pid_in_use(child_pid) {
        eprintln!("skip: the reaped child's PID was handed out again at once");
        return;
    }
    let gone = PluginKeeperRun::detached_handle(0, 0, child_pid, ticks);
    assert_eq!(gone.core_group(), child_pid, "group of an executable that is gone: its children may live on");
}

/// Go TestPluginPIDInUse.
#[test]
fn pid_in_use() {
    assert!(plugin_pid_in_use(i64::from(std::process::id())), "this process is not in use");
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let child_pid = i64::from(child.id());
    child.wait().unwrap();
    if plugin_pid_in_use(child_pid) {
        eprintln!("skip: the reaped child's PID was handed out again at once");
    }
}

/// Keeper lines: one JSON message each, a too long one ends the stream.
#[test]
fn keeper_lines_are_bounded() {
    let mut data = b"{\"event\":\"output\"}\r\n{\"a\":1}".to_vec();
    let mut reader = BufReader::new(&data[..]);
    assert_eq!(read_keeper_line(&mut reader).unwrap(), b"{\"event\":\"output\"}");
    assert_eq!(read_keeper_line(&mut reader).unwrap(), b"{\"a\":1}");
    assert!(read_keeper_line(&mut reader).is_none());
    data = vec![b'x'; PLUGIN_KEEPER_MESSAGE_LIMIT + 1];
    data.push(b'\n');
    assert!(read_keeper_line(&mut BufReader::new(&data[..])).is_none());
    // The messages Go's encoder writes (byte fields in base64).
    let msg = PluginKeeperMessage { version: 1, event: "output".into(), stream: "stderr".into(), data: b"hi".to_vec().into(), ..Default::default() };
    assert_eq!(String::from_utf8(json::marshal(&msg).unwrap()).unwrap(), r#"{"version":1,"event":"output","code":0,"stream":"stderr","data":"aGk="}"#);
}
