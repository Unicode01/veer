//! userspace_hotrestart_test.go (TestShouldStartMissingUserspaceWorker;
//! the rest of that file tests procmgr.go's connection handling and is in
//! procmgr_ipc/tests.rs and procmgr_workers/tests.rs) and
//! userspace_hotrestart_linux_test.go.

use std::sync::Arc;

use veer_gocompat::time::{GoDuration, GoTime};

use super::*;
use crate::procmgr::pending::WorkerConn;
use crate::procmgr::{WorkerInfo, WorkerProcess, USERSPACE_WORKER_RECONNECT_GRACE};

// TestShouldStartMissingUserspaceWorker.
#[test]
fn should_start_missing_userspace_worker_matches_go() {
    let now = GoTime::now();
    let ago = |d: GoDuration| now.add(GoDuration(-d.0));
    let hour = GoDuration::from_secs(3600);
    let cases: Vec<(&str, bool, Option<WorkerInfo>, bool)> = vec![
        ("nil", true, None, false),
        ("not-ready", false, Some(WorkerInfo { last_start: ago(hour), ..Default::default() }), false),
        ("reconnect-grace", true, Some(WorkerInfo { last_start: now.clone(), ..Default::default() }), false),
        ("missing", true, Some(WorkerInfo { last_start: ago(GoDuration(USERSPACE_WORKER_RECONNECT_GRACE.0 + 1_000_000)), ..Default::default() }), true),
        ("starting", true, Some(WorkerInfo { starting: true, last_start: ago(hour), ..Default::default() }), false),
        ("process", true, Some(WorkerInfo { process: Some(WorkerProcess { pid: 1 }), last_start: ago(hour), ..Default::default() }), false),
        ("connection", true, Some(WorkerInfo { conn: Some(Arc::new(WorkerConn::default())), last_start: ago(hour), ..Default::default() }), false),
    ];
    for (name, ready, wi, want) in cases {
        assert_eq!(should_start_missing_userspace_worker(wi.as_ref(), &now, ready), want, "{name}");
    }
}

#[test]
fn handoff_keys_and_paths_follow_go() {
    assert_eq!(userspace_worker_handoff_path("/opt/veer/.forward-run/forward-ctl.sock"), "/opt/veer/.forward-run/userspace-workers.json");
    assert_eq!(userspace_worker_handoff_path(""), "");
    assert_eq!(userspace_worker_key("shared", 5).unwrap(), UserspaceWorkerHandoffKey { kind: "shared".into(), index: 0 });
    assert_eq!(format!("{:#}", userspace_worker_key("rule", -1).unwrap_err()), "invalid rule worker index -1");
    assert_eq!(format!("{:#}", userspace_worker_key("bogus", 0).unwrap_err()), "unsupported worker kind \"bogus\"");
    assert_eq!(go_octal(0o644), "0644");
    assert_eq!(go_octal(0), "0");
}

// TestRestorePreservedWorkerClaimsOnlyMatchingSlot (without /proc: the
// claim itself does not look at the process).
#[test]
fn restore_preserved_worker_claims_only_matching_slot() {
    let key = UserspaceWorkerHandoffKey { kind: "rule".into(), index: 6 };
    let mut state = PmState::default();
    state.workers.preserved_workers.insert(
        key.clone(),
        UserspaceWorkerHandoffRecord { kind: key.kind.clone(), index: key.index, pid: 4242, start_ticks: 99, binary_hash: "preserved-hash".into() },
    );
    assert!(!state.restore_preserved_worker_locked(&mut WorkerInfo { kind: "range".into(), worker_index: 6, ..Default::default() }));
    let mut worker = WorkerInfo { kind: "rule".into(), worker_index: 6, ..Default::default() };
    assert!(state.restore_preserved_worker_locked(&mut worker));
    assert_eq!(worker.process, Some(WorkerProcess { pid: 4242 }));
    assert_eq!((worker.process_start_ticks, worker.adopted_process, worker.binary_hash.as_str()), (99, true, "preserved-hash"));
    assert!(!worker.last_start.is_zero());
    assert!(state.workers.preserved_workers.is_empty());
}

#[test]
fn refresh_drops_adopted_processes_that_are_gone() {
    let mut wi = WorkerInfo { process: Some(WorkerProcess { pid: i32::MAX as i64 - 7 }), process_start_ticks: 5, adopted_process: true, running: true, ..Default::default() };
    refresh_adopted_worker_process(&mut wi);
    assert!(wi.process.is_none() && !wi.adopted_process && !wi.running);
    let mut own = WorkerInfo { process: Some(WorkerProcess { pid: 1 }), ..Default::default() };
    refresh_adopted_worker_process(&mut own);
    assert!(own.process.is_some(), "only adopted processes are checked");
    assert!(!userspace_worker_control_ready(Some(&own)) && !userspace_worker_control_ready(None));
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks;
    use crate::model::UserspaceWorkerHandoffState;

    /// The control socket path in a directory removed when the guard drops
    /// (Go's t.TempDir()).
    fn temp_sock() -> (crate::db::test_support::TempDir, String) {
        // A private (0700) directory as Go's, removed with the guard.
        let dir = crate::db::test_support::TempDir(veer_gocompat::os::mkdir_temp("", "veer-handoff-test-*").unwrap().into());
        let sock = format!("{}/control.sock", dir.0.display());
        (dir, sock)
    }

    /// Go `writeUserspaceWorkerHandoffStateForTest`.
    fn write_state(sock: &str, state: &UserspaceWorkerHandoffState, mode: u32) {
        let path = userspace_worker_handoff_path(sock);
        std::fs::write(&path, veer_gocompat::json::marshal(state).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep").arg("30").spawn().expect("sleep")
    }

    // TestLoadUserspaceWorkerHandoffValidatesProcessIdentity.
    #[test]
    fn load_validates_process_identity() {
        let mut child = sleeper();
        let pid = child.id() as i64;
        let ticks = kernel_process_start_ticks(pid).unwrap();
        let (_dir, sock) = temp_sock();
        let mut state = UserspaceWorkerHandoffState {
            format_version: 1,
            owner_pid: std::process::id() as i64,
            created_at: GoTime::now().utc(),
            workers: vec![UserspaceWorkerHandoffRecord { kind: "rule".into(), index: 3, pid, start_ticks: ticks, binary_hash: "worker-hash".into() }].into(),
        };
        write_state(&sock, &state, 0o600);
        let loaded = load_userspace_worker_handoff(&sock, true).unwrap();
        let record = &loaded[&UserspaceWorkerHandoffKey { kind: "rule".into(), index: 3 }];
        assert_eq!((record.pid, record.start_ticks), (pid, ticks));
        state.workers.as_vec_mut()[0].start_ticks += 1;
        write_state(&sock, &state, 0o600);
        assert!(load_userspace_worker_handoff(&sock, true).unwrap().is_empty());
        // Without the marker the file goes away.
        assert!(load_userspace_worker_handoff(&sock, false).unwrap().is_empty());
        assert!(!std::path::Path::new(&userspace_worker_handoff_path(&sock)).exists());
        let _ = child.kill();
        let _ = child.wait();
    }

    // TestLoadUserspaceWorkerHandoffRejectsInsecurePermissions.
    #[test]
    fn load_rejects_insecure_permissions() {
        let (_dir, sock) = temp_sock();
        write_state(&sock, &UserspaceWorkerHandoffState { format_version: 1, ..Default::default() }, 0o644);
        assert_eq!(format!("{:#}", load_userspace_worker_handoff(&sock, true).unwrap_err()), "userspace worker handoff permissions are 0644, want no group or other access");
    }

    // TestPrepareUserspaceWorkerHandoffRejectsReusedPID.
    #[test]
    fn prepare_rejects_reused_pid() {
        let mut child = sleeper();
        let pid = child.id() as i64;
        let ticks = kernel_process_start_ticks(pid).unwrap();
        let worker = WorkerInfo { worker_index: 4, kind: "range".into(), process: Some(WorkerProcess { pid }), process_start_ticks: ticks + 1, adopted_process: true, ..Default::default() };
        let err = prepare_userspace_worker_handoff(&temp_sock().1, &[&worker]).unwrap_err();
        assert_eq!(format!("{err:#}"), format!("range worker[4] pid {pid} was reused"));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn prepare_publishes_a_private_file_that_loads_back() {
        let mut child = sleeper();
        let pid = child.id() as i64;
        let (_dir, sock) = temp_sock();
        let rule = WorkerInfo { worker_index: 1, kind: "rule".into(), process: Some(WorkerProcess { pid }), binary_hash: "h".into(), ..Default::default() };
        let idle = WorkerInfo { worker_index: 2, kind: "rule".into(), ..Default::default() };
        let preserved = prepare_userspace_worker_handoff(&sock, &[&rule, &idle]).unwrap();
        assert_eq!(preserved, vec![rule.id]);
        let path = userspace_worker_handoff_path(&sock);
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(&format!("{{\"format_version\":1,\"owner_pid\":{},\"created_at\":\"", std::process::id())), "{text}");
        assert!(text.ends_with(&format!("\"workers\":[{{\"kind\":\"rule\",\"index\":1,\"pid\":{pid},\"start_ticks\":{},\"binary_hash\":\"h\"}}]}}", kernel_process_start_ticks(pid).unwrap())), "{text}");
        assert_eq!(load_userspace_worker_handoff(&sock, true).unwrap().len(), 1);
        // No workers: no file.
        assert!(prepare_userspace_worker_handoff(&sock, &[&idle]).unwrap().is_empty());
        assert!(!std::path::Path::new(&path).exists());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn stop_handoff_process_terminates_it() {
        let mut child = sleeper();
        let pid = child.id() as i64;
        let ticks = kernel_process_start_ticks(pid).unwrap();
        let record = UserspaceWorkerHandoffRecord { kind: "rule".into(), index: 0, pid, start_ticks: ticks, binary_hash: String::new() };
        let waiter = std::thread::spawn(move || child.wait());
        stop_userspace_handoff_process(&record, std::time::Duration::from_secs(3));
        waiter.join().unwrap().unwrap();
        assert!(!userspace_worker_process_identity_alive(pid, ticks));
    }
}
