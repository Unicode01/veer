//! Ports of the hand-over tests of plugin_process_keeper_linux_test.go.
//! Each points the metadata root at a temporary directory (Go's
//! `t.Setenv("VEER_RUNTIME_STATE_DIR", ...)`).

use std::time::Instant;

use super::*;
use crate::plugin_control_process::tests::{managed_test_request, process_test_lock, require_keeper, wait_managed_output, wait_managed_process_gone, managed_process_alive};
use crate::plugin_process_keeper::tests::require_worker_keeper;

/// The metadata root of one test (restored on drop). Fields drop in
/// declaration order: the environment is put back before the lock is
/// released, or the next test's roots would be reset under it.
struct StateDir {
    _env: crate::kernel_runtime_hotrestart_linux::tests::HotRestartTestEnv,
    _guard: std::sync::MutexGuard<'static, ()>,
}

fn state_dir(test: &str) -> StateDir {
    let guard = crate::kernel_runtime_hotrestart_linux::tests::ENV_LOCK.lock();
    let runtime = crate::kernel_runtime_hotrestart_linux::tests::temp_dir(&format!("processes-{test}"));
    let bpf = crate::kernel_runtime_hotrestart_linux::tests::temp_dir(&format!("processes-bpf-{test}"));
    StateDir { _guard: guard, _env: crate::kernel_runtime_hotrestart_linux::tests::HotRestartTestEnv::new(&bpf, &runtime) }
}

/// Go `handOffManagedForTest`: the old daemon's side of a hot restart.
fn hand_off_managed_for_test(registry: &PluginProcessRegistry) -> Vec<PluginProcessHandoffRecord> {
    let records = registry.hand_off(Duration::from_secs(5));
    assert!(!records.is_empty(), "nothing was handed off");
    write_plugin_process_handoff(&records).unwrap();
    registry.close_all();
    records
}

/// The new daemon's side (Go `newPluginProcessRegistry`).
fn successor_registry(cfg: Option<Arc<Config>>) -> Arc<PluginProcessRegistry> {
    let registry = PluginProcessRegistry::empty(cfg);
    registry.adopt_handed_off_processes();
    registry
}

/// Go TestPluginManagedProcessSurvivesHandOffAndIsClaimedWithoutRestart.
#[test]
fn survives_hand_off_and_is_claimed_without_restart() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let _state = state_dir("claimed");
    let mut req = managed_test_request("graceful");
    req.stop_timeout_ms = 2500;
    let old = PluginProcessRegistry::empty(None);
    old.start("one", "v1", req.clone(), None).unwrap();
    wait_managed_output(&old.get("one", "core").unwrap(), "ready");
    let before = old.get("one", "core").unwrap().snapshot();
    // Restarts used in the current crash streak travel with the process.
    old.get("one", "core").unwrap().st.lock().restarts = 2;
    let records = hand_off_managed_for_test(&old);
    assert_eq!(records[0].restarts, 2, "handoff record restarts");
    assert!(managed_process_alive(before.pid), "closing the old registry stopped a handed-off process");
    assert!(
        crate::plugin_process_keeper::dial_plugin_keeper(&records[0].socket, &"0".repeat(64), records[0].keeper_pid, records[0].keeper_start_ticks).is_err(),
        "keeper accepted a wrong token"
    );
    // A catalog that is loaded meanwhile, by the old daemon for one that still
    // works on something, registers its plugins in a runtime of its own.
    let enabled = crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config::default());
    let passing = crate::plugin_control_runtime::new_plugin_control_manager(None, Some(Arc::new(enabled)), Default::default()).unwrap();
    passing.close_runtime().unwrap();
    assert!(std::fs::metadata(plugin_process_handoff_path()).is_ok(), "a passing runtime took the handoff");
    assert!(managed_process_alive(before.pid), "a passing runtime stopped a handed-off process");

    let successor = successor_registry(None);
    let process = successor.get("one", "core").expect("process was not adopted");
    assert!(std::fs::metadata(plugin_process_handoff_path()).is_err(), "handoff file was not consumed");
    let adopted = process.snapshot();
    assert!(
        adopted.state == "running" && adopted.pid == before.pid && adopted.started_at == before.started_at && adopted.starts == before.starts,
        "adopted status {adopted:?}, want {before:?}"
    );
    assert_eq!(process.st.lock().restarts, 2, "adopted restarts");
    assert!(process.request_restart().is_err(), "an unclaimed process accepted a restart");
    let claimed = successor.start("one", "v2", req.clone(), None).unwrap();
    assert!(claimed.pid == before.pid && claimed.started_at == before.started_at, "claim restarted the process: {claimed:?}");
    let again = successor.start("one", "v2", req.clone(), None).unwrap();
    assert_eq!(again.pid, before.pid, "repeated start by the claiming generation");
    assert!(successor.start("one", "v3", req, None).is_err(), "another generation took over a claimed process");
    let status = successor.stop("one", "core");
    assert!(status.state == "stopped" && status.exit_code == 0, "stop after adoption: {status:?}");
    wait_managed_process_gone(before.pid);
    // Output from before the hand-over and after the adoption reaches the successor.
    let (out, _) = process.stdout.snapshot();
    assert!(out.contains("ready") && out.contains("terminated"), "logs across the handoff: {out:?}");
    successor.close_all();
}

/// Go TestPluginManagedProcessAdoptedWithAnotherSpecificationIsReplaced.
#[test]
fn adopted_with_another_specification_is_replaced() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let _state = state_dir("replaced");
    let old = PluginProcessRegistry::empty(None);
    old.start("one", "v1", managed_test_request("sleep"), None).unwrap();
    let before = old.get("one", "core").unwrap().snapshot();
    hand_off_managed_for_test(&old);
    let successor = successor_registry(None);
    let status = successor.start("one", "v2", managed_test_request("graceful"), None).unwrap();
    assert!(status.pid != before.pid && status.starts == 1, "changed specification: {status:?}");
    wait_managed_process_gone(before.pid);
    successor.close_all();
}

/// Go TestPluginManagedProcessUnclaimedAdoptionIsStopped.
#[test]
fn unclaimed_adoption_is_stopped() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let _state = state_dir("unclaimed");
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            PLUGIN_PROCESS_CLAIM_DEADLINE_MS.store(self.0, Ordering::SeqCst);
        }
    }
    let _restore = Restore(PLUGIN_PROCESS_CLAIM_DEADLINE_MS.swap(200, Ordering::SeqCst));
    let old = PluginProcessRegistry::empty(None);
    old.start("one", "v1", managed_test_request("sleep"), None).unwrap();
    let before = old.get("one", "core").unwrap().snapshot();
    hand_off_managed_for_test(&old);
    let successor = successor_registry(None);
    assert!(successor.get("one", "core").is_some(), "process was not adopted");
    wait_managed_process_gone(before.pid);
    let deadline = Instant::now() + Duration::from_secs(3);
    while successor.get("one", "core").is_some() {
        assert!(Instant::now() < deadline, "expired adoption remains registered");
        std::thread::sleep(Duration::from_millis(10));
    }
    successor.close_all();
}

/// Go TestPluginManagedProcessKeeperStopsWhenTheDaemonVanishes.
#[test]
fn keeper_stops_when_the_daemon_vanishes() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    registry.start("one", "v1", managed_test_request("ignore"), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_managed_output(&process, "ready");
    let pid = process.snapshot().pid;
    let run = process.run().unwrap();
    require_worker_keeper(run.keeper_pid);
    // A crashed daemon closes its end without arming a handoff.
    run.close_connection_for_test();
    wait_managed_process_gone(pid);
    wait_managed_process_gone(run.keeper_pid);
    registry.close_all();
}

/// Go TestPluginManagedProcessHandOffIsCancelledWhenTheFileCannotBeWritten.
#[test]
fn hand_off_is_cancelled_when_the_file_cannot_be_written() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    registry.start("one", "v1", managed_test_request("sleep"), None).unwrap();
    let pid = registry.get("one", "core").unwrap().snapshot().pid;
    let records = registry.hand_off(Duration::from_secs(5));
    assert_eq!(records.len(), 1, "{records:?}");
    registry.cancel_hand_off(&records);
    registry.close_all();
    wait_managed_process_gone(pid);
    wait_managed_process_gone(records[0].keeper_pid);
}

/// Go TestPluginManagedProcessHandOffReleasesDelegatedControllers (a
/// delegated cgroup that holds only the test process).
#[test]
fn hand_off_releases_delegated_controllers() {
    if std::env::var("VEER_RUN_VPN_PROCESS_LIMITS_TEST").as_deref() != Ok("1") {
        eprintln!("skip: VEER_RUN_VPN_PROCESS_LIMITS_TEST (requires a delegated cgroup containing only this test process)");
        return;
    }
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let _state = state_dir("delegated");
    let cfg = Arc::new(Config { plugins_min_sandbox_level: crate::plugin_runtime::PLUGIN_SANDBOX_LEVEL_FULL.into(), ..Default::default() });
    let old = PluginProcessRegistry::empty(Some(cfg.clone()));
    old.start("one", "v1", managed_test_request("sleep"), None).unwrap();
    let before = old.get("one", "core").unwrap().snapshot();
    let limit_owner = old.get("one", "core").unwrap().limit_owner.clone();
    let root = crate::plugin_host_sandbox_linux::plugin_host_cgroup_root_path().unwrap();
    let records = hand_off_managed_for_test(&old);
    PluginProcessHandoff { registry: old.clone(), records: records.clone() }.finalize().unwrap();
    let enabled = std::fs::read_to_string(format!("{root}/cgroup.subtree_control")).unwrap();
    assert!(enabled.trim().is_empty(), "delegated controllers after handoff: {enabled:?}");
    let leaf = format!("{root}/{PLUGIN_PROCESS_HANDOFF_LEAF}/{limit_owner}");
    for pid in [records[0].keeper_pid, before.pid] {
        assert_eq!(plugin_process_cgroup_path(pid).unwrap(), leaf, "process {pid}");
    }
    assert!(managed_process_alive(before.pid), "handoff stopped the process");
    let successor = successor_registry(Some(cfg));
    assert!(successor.get("one", "core").is_some(), "process was not adopted");
    let group = format!("{root}/veer-plugins-{}/{limit_owner}", std::process::id());
    for pid in [records[0].keeper_pid, before.pid] {
        assert_eq!(plugin_process_cgroup_path(pid).unwrap(), group, "adopted process {pid}");
    }
    assert!(std::fs::metadata(format!("{root}/{PLUGIN_PROCESS_HANDOFF_LEAF}")).is_err(), "handoff cgroup remains");
    let memory = std::fs::read_to_string(format!("{group}/memory.max")).unwrap();
    assert_ne!(memory.trim(), "max", "adopted process has no memory limit");
    let status = successor.start("one", "v2", managed_test_request("sleep"), None).unwrap();
    assert_eq!(status.pid, before.pid, "claim");
    successor.stop("one", "core");
    wait_managed_process_gone(before.pid);
    assert!(std::fs::metadata(&group).is_err(), "managed cgroup remains");
    successor.close_all();
}

/// The hand-over file: Go's format, private, and refused otherwise.
#[test]
fn handoff_file_follows_go() {
    use std::os::unix::fs::PermissionsExt;
    let _state = state_dir("file");
    let record = PluginProcessHandoffRecord {
        owner: "one".into(),
        id: "core".into(),
        fingerprint: "00".repeat(32),
        socket: "veer-keeper-x".into(),
        token: "ab".repeat(16),
        keeper_pid: 1,
        limit_owner: plugin_managed_process_limit_owner("one/core"),
        ..Default::default()
    };
    write_plugin_process_handoff(std::slice::from_ref(&record)).unwrap();
    let path = plugin_process_handoff_path();
    let data = std::fs::read_to_string(&path).unwrap();
    assert!(data.starts_with(r#"{"format_version":1,"owner_pid":"#) && data.contains(r#""processes":[{"owner":"one","id":"core","#), "{data}");
    let state = read_plugin_process_handoff(&path).unwrap().unwrap();
    assert_eq!(state.processes.len(), 1);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_plugin_process_handoff(&path).is_err(), "a readable handoff file was accepted");
    std::fs::remove_file(&path).unwrap();
    assert!(read_plugin_process_handoff(&path).unwrap().is_none());
    // A record of another owner, a forged limit owner or an invalid token is refused.
    let registry = PluginProcessRegistry::empty(None);
    for mutate in [
        Box::new(|r: &mut PluginProcessHandoffRecord| r.limit_owner = "managed-0".into()) as Box<dyn Fn(&mut PluginProcessHandoffRecord)>,
        Box::new(|r: &mut PluginProcessHandoffRecord| r.token = "XYZ".into()),
        Box::new(|r: &mut PluginProcessHandoffRecord| r.socket = "other".into()),
        Box::new(|r: &mut PluginProcessHandoffRecord| r.fingerprint = "00".into()),
    ] {
        let mut bad = record.clone();
        mutate(&mut bad);
        assert!(registry.adopt_handed_off_process(&bad).is_err());
    }
    assert!(plugin_cgroup_within("/sys/fs/cgroup/a", "/sys/fs/cgroup/a/b") && !plugin_cgroup_within("/sys/fs/cgroup/a", "/sys/fs/cgroup/a") && !plugin_cgroup_within("/sys/fs/cgroup/a", "/sys/fs/cgroup/ab"));
}

/// Go `riirProcRequest` of TestRIIRPluginProcessHandoffInterop.
fn interop_request() -> crate::plugin_control_process::PluginProcessRequest {
    crate::plugin_control_process::PluginProcessRequest {
        id: "core".into(),
        command: "/bin/sh".into(),
        stop_timeout_ms: 2500,
        restart: "on-failure".into(),
        max_restarts: 3,
        args: vec!["-c".to_string(), "trap 'echo terminated; exit 0' TERM; echo ready; while :; do sleep 0.05; done".to_string(), "veer-process-test".to_string()].into(),
        config: "riir config <x>".into(),
        ..Default::default()
    }
}

fn interop_object(entries: Vec<(&str, veer_gocompat::json::GoValue)>) -> veer_gocompat::json::GoValue {
    veer_gocompat::json::GoValue::Object(entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect())
}

/// The Rust side of TestRIIRPluginProcessHandoffInterop
/// (tests/gocompat/plugin_process_handoff_interop_test.go.txt): a managed
/// process handed over between Go and Rust daemons. Ignored; run with
/// VEER_PLUGIN_WORKER, VEER_RUNTIME_STATE_DIR, RIIR_PROC_MODE=handoff|adopt
/// and RIIR_PROC_OUT.
#[test]
#[ignore = "interop: run with RIIR_PROC_MODE and RIIR_PROC_OUT against the Go side"]
fn process_handoff_interop() {
    use veer_gocompat::json::GoValue;
    let mode = std::env::var("RIIR_PROC_MODE").expect("RIIR_PROC_MODE");
    let out_path = std::env::var("RIIR_PROC_OUT").expect("RIIR_PROC_OUT");
    let mut out = vec![("mode", GoValue::String(mode.clone()))];
    match mode.as_str() {
        "handoff" => {
            let registry = PluginProcessRegistry::empty(None);
            let status = registry.start("riir_plugin", "v1", interop_request(), None).unwrap();
            let process = registry.get("riir_plugin", "core").unwrap();
            wait_managed_output(&process, "ready");
            process.st.lock().restarts = 1;
            let records = registry.hand_off(Duration::from_secs(30));
            assert_eq!(records.len(), 1, "handed off {} processes", records.len());
            write_plugin_process_handoff(&records).unwrap();
            registry.close_all();
            let record = &records[0];
            out.push(("pid", GoValue::Int(status.pid)));
            out.push(("started_at", GoValue::Int(status.started_at)));
            out.push(("starts", GoValue::Int(status.starts)));
            out.push(("fingerprint", GoValue::String(record.fingerprint.clone())));
            out.push((
                "record",
                interop_object(vec![
                    ("restart", GoValue::String(record.restart.clone())),
                    ("max_restarts", GoValue::Int(record.max_restarts)),
                    ("stop_timeout_ms", GoValue::Int(record.stop_timeout_ms)),
                    ("restarts", GoValue::Int(record.restarts)),
                    ("limit_owner", GoValue::String(record.limit_owner.clone())),
                ]),
            ));
        }
        "adopt" => {
            let registry = successor_registry(None);
            let process = registry.get("riir_plugin", "core").expect("process was not adopted");
            let adopted = process.snapshot();
            let restarts = process.st.lock().restarts;
            let fingerprint = crate::plugin_control_process::plugin_process_fingerprint(&interop_request());
            let claimed = registry.start("riir_plugin", "v2", interop_request(), None);
            let (claimed_pid, claimed_started_at) = claimed.as_ref().map(|status| (status.pid, status.started_at)).unwrap_or_default();
            out.push((
                "adopted",
                interop_object(vec![
                    ("state", GoValue::String(adopted.state.clone())),
                    ("pid", GoValue::Int(adopted.pid)),
                    ("started_at", GoValue::Int(adopted.started_at)),
                    ("starts", GoValue::Int(adopted.starts)),
                    ("restarts", GoValue::Int(restarts)),
                ]),
            ));
            out.push(("fingerprint", GoValue::String(hex(&fingerprint))));
            out.push((
                "claimed",
                interop_object(vec![
                    ("pid", GoValue::Int(claimed_pid)),
                    ("started_at", GoValue::Int(claimed_started_at)),
                    ("error", GoValue::String(claimed.as_ref().err().map(|err| format!("{err:#}")).unwrap_or_default())),
                ]),
            ));
            let stopped = registry.stop("riir_plugin", "core");
            let (logs, _) = process.stdout.snapshot();
            out.push(("stopped", interop_object(vec![("state", GoValue::String(stopped.state)), ("exit_code", GoValue::Int(stopped.exit_code)), ("logs", GoValue::String(logs))])));
            registry.close_all();
        }
        other => panic!("unknown RIIR_PROC_MODE {other:?}"),
    }
    let data = veer_gocompat::json::marshal_indent(&interop_object(out), "", "  ").unwrap();
    std::fs::write(out_path, data).unwrap();
}
