//! Ports of plugin_control_process_linux_test.go. Go re-ran its test
//! binary as the managed executable; libtest prints its own header on
//! stdout, so the helpers here are `/bin/sh` scripts. The keeper is the
//! plugin worker (`VEER_PLUGIN_WORKER`): tests that start processes skip
//! without it unless `VEER_REQUIRE_NATIVE_PLUGINS=1`. They run one at a
//! time (the stable run and the claim deadline are process-wide).

use super::*;
use crate::db::test_support::TempDir;

/// Serializes the managed process tests (Go's package-level variables
/// they shorten).
pub(crate) static PROCESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn process_test_lock() -> ProcessTestGuard {
    ProcessTestGuard(Some(PROCESS_TEST_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())))
}

/// [`process_test_lock`]'s guard. Every test that starts managed processes
/// holds it; on release the shared root of their private directories
/// (`$TMPDIR/veer-plugin-processes-<euid>`, which the daemon keeps) goes if
/// nothing is left in it, so the tests leave nothing under TMPDIR.
pub(crate) struct ProcessTestGuard(Option<std::sync::MutexGuard<'static, ()>>);

impl Drop for ProcessTestGuard {
    fn drop(&mut self) {
        // A supervisor removes its process's directory when the process has
        // ended, which can be just after the test returns, and a hand-over
        // test's old registry leaves the directories of the processes it
        // handed over (a successor daemon removes them once their owner PID
        // is gone, which this test process is not). With the lock held no
        // other test uses them: this process's directories go now.
        let root = std::env::temp_dir().join(format!("veer-plugin-processes-{}", rustix::process::geteuid().as_raw()));
        let own = format!("{}-", std::process::id());
        for entry in std::fs::read_dir(&root).into_iter().flatten().flatten() {
            if entry.file_name().to_string_lossy().starts_with(&own) {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
        let _ = std::fs::remove_dir(&root);
        self.0.take();
    }
}

/// Go `requirePluginProcessKeeper`: false skips the test.
pub(crate) fn require_keeper() -> bool {
    match crate::plugin_process_keeper::plugin_process_keeper_executable() {
        Ok(path) if std::fs::metadata(&path).is_ok() => true,
        result => {
            if std::env::var("VEER_REQUIRE_NATIVE_PLUGINS").as_deref() == Ok("1") {
                panic!("process keeper unavailable: {result:?}");
            }
            eprintln!("skip: VEER_PLUGIN_WORKER (process keeper unavailable)");
            false
        }
    }
}

/// The Go helper's modes as shell scripts.
pub(crate) fn helper_script(mode: &str) -> &'static str {
    match mode {
        "config" => r#"printf '%s|%s|%s|%s' "$(cat "$1")" "$1" "$(stat -c %a "$1")" "${VEER_PROCESS_SECRET-unset}""#,
        "output" => "yes x | head -c 200000",
        "fail" => "exit 9",
        "fail-later" => "sleep 0.6; exit 9",
        "tree" => "sleep 60 & echo $!; sleep 60",
        "graceful" => "trap 'echo terminated; exit 0' TERM; echo ready; while :; do sleep 0.05; done",
        "ignore" => "trap '' TERM; echo ready; sleep 60",
        _ => "sleep 60",
    }
}

/// Go `managedTestRequest`.
pub(crate) fn managed_test_request(mode: &str) -> PluginProcessRequest {
    PluginProcessRequest {
        id: "core".into(),
        command: "/bin/sh".into(),
        args: vec!["-c".to_string(), helper_script(mode).to_string(), "veer-process-test".to_string()].into(),
        stop_timeout_ms: 100,
        ..Default::default()
    }
}

/// Go `waitManaged`.
pub(crate) fn wait_managed(process: &PluginManagedProcess, predicate: impl Fn(&PluginProcessStatus) -> bool) -> PluginProcessStatus {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let status = process.snapshot();
        if predicate(&status) {
            return status;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("process status: {:?}", process.snapshot());
}

/// Go `<-p.done` (bounded).
pub(crate) fn wait_done(process: &PluginManagedProcess) {
    assert!(process.done.wait_timeout(Duration::from_secs(15)), "process did not finish: {:?}", process.snapshot());
}

/// Go `managedProcessAlive`: exists and is not a zombie.
pub(crate) fn managed_process_alive(pid: i64) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { return false };
    match stat.rfind(") ") {
        Some(i) if i + 3 <= stat.len() => !matches!(&stat[i + 2..i + 3], "Z" | "X"),
        _ => true,
    }
}

/// Go `waitManagedProcessGone`.
pub(crate) fn wait_managed_process_gone(pid: i64) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while managed_process_alive(pid) {
        assert!(Instant::now() < deadline, "process {pid} is still alive");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go `waitManagedOutput`.
pub(crate) fn wait_managed_output(process: &PluginManagedProcess, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let (out, _) = process.stdout.snapshot();
        if out.contains(text) {
            return;
        }
        assert!(Instant::now() < deadline, "output {out:?} never contained {text:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn kill_0(pid: i64) -> bool {
    rustix::process::Pid::from_raw(pid as i32).is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
}

/// Go TestPluginManagedProcessConfigOwnershipAndCleanup.
#[test]
fn config_ownership_and_cleanup() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    std::env::set_var("VEER_PROCESS_SECRET", "not-inherited");
    let registry = PluginProcessRegistry::empty(None);
    let mut req = managed_test_request("config");
    req.args.as_vec_mut().push("{config}".into());
    req.config = "private\nconfig".into();
    registry.start("one", "generation", req.clone(), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    let (output, _) = process.stdout.snapshot();
    let parts: Vec<&str> = output.split('|').collect();
    assert_eq!(parts.len(), 4, "config transport output {output:?}");
    assert_eq!((parts[0], parts[2], parts[3]), (req.config.as_str(), "600", "unset"), "config transport: {output:?}");
    let dir = Path::new(parts[1]).parent().unwrap().to_path_buf();
    assert!(std::fs::metadata(&dir).is_err(), "private directory remains: {}", dir.display());
    assert!(registry.get("two", "core").is_none(), "cross-plugin ownership leak");
    assert!(registry.start("one", "different", req, None).is_err(), "generation collision accepted");
    registry.close_all();
}

use std::path::Path;

/// `{config.json}` names the same private file config.json, for programs
/// that take the format from the file name.
#[test]
fn config_json_placeholder_names_the_file_config_json() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    let mut req = managed_test_request("config");
    req.args.as_vec_mut().push("{config.json}".into());
    req.config = "{\"log\":{}}".into();
    registry.start("one", "generation", req.clone(), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    let (output, _) = process.stdout.snapshot();
    let parts: Vec<&str> = output.split('|').collect();
    assert_eq!(parts.len(), 4, "config transport output {output:?}");
    assert_eq!((parts[0], parts[2]), (req.config.as_str(), "600"), "config transport: {output:?}");
    assert!(parts[1].ends_with("/config.json"), "config path {:?}", parts[1]);
    registry.close_all();
}

#[test]
fn config_placeholders_need_a_config_and_only_one_name() {
    let mut req = managed_test_request("config");
    req.args.as_vec_mut().push("{config.json}".into());
    assert!(validate_plugin_process_request(&mut req.clone()).unwrap_err().to_string().contains("requires nonempty config"));
    req.config = "{}".into();
    validate_plugin_process_request(&mut req.clone()).unwrap();
    req.args.as_vec_mut().push("{config}".into());
    assert!(validate_plugin_process_request(&mut req).unwrap_err().to_string().contains("not both"));
    let args: Vec<String> = vec!["-c".into(), "{config.json}".into(), "x{config}".into()];
    assert_eq!(plugin_process_config_name(args.iter()), "config.json");
    assert_eq!(plugin_process_config_args(args.iter(), "/d", None), ["-c", "/d/config.json", "x/d/config"]);
    assert_eq!(plugin_process_config_name(args[2..].iter()), "config");
}

/// Go TestPluginManagedProcessOrphanDirectoryCleanup.
#[test]
fn orphan_directory_cleanup() {
    use std::os::unix::fs::DirBuilderExt;
    let temp = TempDir::new();
    let root = temp.join("processes");
    std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut dead = std::process::Command::new("/bin/true").spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    let orphan = format!("{root}/{dead_pid}-old");
    let live = format!("{root}/{}-live", std::process::id());
    for dir in [&orphan, &live] {
        std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    std::fs::write(format!("{orphan}/config"), b"secret").unwrap();
    let outside = TempDir::new();
    let link = format!("{root}/{dead_pid}-link");
    std::os::unix::fs::symlink(&outside.0, &link).unwrap();
    platform::cleanup_plugin_managed_process_directories(&root).unwrap();
    assert!(std::fs::symlink_metadata(&orphan).is_err(), "orphan remains");
    for dir in [live.clone(), outside.0.to_string_lossy().into_owned(), link.clone()] {
        assert!(std::fs::symlink_metadata(&dir).is_ok(), "live or unrelated path removed: {dir}");
    }
    let alias_dir = TempDir::new();
    let alias = alias_dir.join("alias");
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    assert!(platform::cleanup_plugin_managed_process_directories(&alias).is_err(), "symlink root accepted");
}

/// Go TestPluginManagedProcessIdempotenceStopAndOwnerShutdown.
#[test]
fn idempotence_stop_and_owner_shutdown() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    let stop = Arc::new(Latch::default());
    let owner_stop: OwnerStop = Some(stop.clone());
    let req = managed_test_request("sleep");
    let a = registry.start("one", "v1", req.clone(), owner_stop.clone()).unwrap();
    let b = registry.start("one", "v1", req.clone(), owner_stop.clone()).unwrap();
    assert_eq!(a.pid, b.pid, "duplicate process");
    let mut changed = req.clone();
    changed.stdin = "changed".into();
    assert!(registry.start("one", "v1", changed, owner_stop.clone()).is_err(), "changed process replaced silently");
    stop.set();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    assert_eq!(process.snapshot().state, "stopped");
    registry.stop("one", "core");
    assert!(!kill_0(a.pid), "leader remains alive");
    registry.close_all();
}

/// Go TestPluginManagedProcessRestartBudgetAndBoundedLogs.
#[test]
fn restart_budget_and_bounded_logs() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    let mut req = managed_test_request("fail");
    req.restart = "on-failure".into();
    req.max_restarts = 1;
    registry.start("one", "v1", req.clone(), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    let status = process.snapshot();
    assert!(status.starts == 2 && status.exit_code == 9 && status.state == "exited", "{status:?}");
    // Reconciling an identical specification cannot bypass its budget.
    let status = registry.start("one", "v1", req, None).unwrap();
    assert_eq!(status.starts, 2, "{status:?}");
    registry.stop("one", "core");
    registry.start("one", "v1", managed_test_request("output"), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    let (output, truncated) = process.stdout.snapshot();
    assert!(truncated && output.len() == PLUGIN_EXEC_MAX_OUTPUT_BYTES, "unbounded logs: {} {truncated}", output.len());
    registry.close_all();
}

/// Go TestPluginManagedProcessStableRunRefillsRestartBudget.
#[test]
fn stable_run_refills_restart_budget() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            PLUGIN_PROCESS_STABLE_RUN_MS.store(self.0, Ordering::SeqCst);
        }
    }
    let _restore = Restore(PLUGIN_PROCESS_STABLE_RUN_MS.swap(300, Ordering::SeqCst));
    let registry = PluginProcessRegistry::empty(None);
    let mut req = managed_test_request("fail-later");
    req.restart = "on-failure".into();
    req.max_restarts = 1;
    registry.start("one", "v1", req, None).unwrap();
    let process = registry.get("one", "core").unwrap();
    // Every run outlasts the stable run, so every failure starts a new
    // streak and is restarted after the first backoff step.
    wait_managed(&process, |status| status.starts >= 3);
    assert_eq!(registry.stop("one", "core").state, "stopped");

    let mut req = managed_test_request("sleep");
    req.max_restarts = 1;
    registry.start("one", "v1", req, None).unwrap();
    let process = registry.get("one", "core").unwrap();
    process.request_restart().unwrap();
    wait_managed(&process, |status| status.state == "running" && status.starts == 2);
    assert!(process.request_restart().is_err(), "a short run refilled the restart budget");
    std::thread::sleep(Duration::from_millis(400));
    process.request_restart().unwrap_or_else(|err| panic!("a stable run did not refill the restart budget: {err:#}"));
    wait_managed(&process, |status| status.state == "running" && status.starts == 3);
    registry.close_all();
}

/// Go TestPluginManagedProcessStopKillsDescendants.
#[test]
fn stop_kills_descendants() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    registry.start("one", "v1", managed_test_request("tree"), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut child = 0i64;
    while child == 0 && Instant::now() < deadline {
        child = process.stdout.snapshot().0.split_whitespace().next().and_then(|pid| pid.parse().ok()).unwrap_or(0);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(child > 0, "child did not start");
    registry.stop("one", "core");
    // Stop returns once the descendant has exited (a zombie until PID 1
    // reaps it counts as gone).
    assert!(!managed_process_alive(child), "descendant still alive: {:?}", std::fs::read_to_string(format!("/proc/{child}/stat")));
    registry.close_all();
}

/// Go TestPluginManagedProcessGroupRunningIgnoresZombies.
#[test]
fn group_running_ignores_zombies() {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("/bin/sleep").arg("60").process_group(0).spawn().unwrap();
    let pgid = i64::from(cmd.id());
    assert!(crate::plugin_process_keeper::plugin_process_group_running(pgid), "running group reported as gone");
    cmd.kill().unwrap();
    // Not reaped yet: the member stays a zombie of this test.
    let deadline = Instant::now() + Duration::from_secs(3);
    while crate::plugin_process_keeper::plugin_process_group_running(pgid) {
        assert!(Instant::now() < deadline, "killed group still reported as running");
        std::thread::sleep(Duration::from_millis(10));
    }
    let group = rustix::process::Pid::from_raw(pgid as i32).unwrap();
    assert!(rustix::process::test_kill_process_group(group).is_ok(), "expected the zombie to keep the group");
    cmd.wait().unwrap();
    assert!(!crate::plugin_process_keeper::plugin_process_group_running(pgid), "reaped group reported as running");
}

/// Go TestPluginManagedProcessBrokerPolicy.
#[test]
fn broker_policy() {
    use crate::plugin_control_runtime::test_support::*;
    for mode in ["remote", "permission", "registration", "worker", "upgrade"] {
        let db = open_test_db();
        let dir = TempDir::new();
        let cfg = test_config(&dir.0);
        let rt = new_test_runtime(&db, &cfg);
        let mut plugin = crate::model::LoadedPlugin::default();
        plugin.plugin_manifest_id = "one".into();
        let permissions = if mode == "permission" { vec![] } else { vec!["exec".to_string()] };
        plugin.plugin_manifest__control = Some(Box::new(crate::model::PluginControl { permissions: permissions.into(), ..Default::default() }));
        let host = runtime_test_host(&rt, &plugin, mode == "worker");
        match mode {
            "remote" => host.set_cfg(Some(Arc::new(Config { plugins_remote_install_enabled: true, ..(*cfg).clone() }))),
            "registration" => host.state.lock().registration_phase = true,
            "upgrade" => host.state.lock().upgrade_phase = true,
            _ => {}
        }
        let argument = GoValue::Object([("id".to_string(), GoValue::String("core".into())), ("command".to_string(), GoValue::String("/bin/sleep".into()))].into_iter().collect());
        for method in [
            "process.start",
            "process.status",
            "process.stop",
            "process.restart",
            "process.list",
            "process.logs",
            "process.binaryInstall",
            "process.binaryStatus",
            "process.binarySelect",
            "process.binaryRemove",
        ] {
            assert!(host.call_plugin_host_method(method, vec![argument.clone()]).is_err(), "{method} accepted in mode {mode}");
        }
        rt.close_runtime().unwrap();
    }
}

/// Go TestPluginManagedProcessGracefulAndForcedStop.
#[test]
fn graceful_and_forced_stop() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    for mode in ["graceful", "ignore"] {
        let registry = PluginProcessRegistry::empty(None);
        let mut req = managed_test_request(mode);
        let mut stop_bound = Duration::from_secs(2);
        if mode == "graceful" {
            req.stop_timeout_ms = 2500;
            stop_bound = Duration::from_secs(4);
        }
        registry.start("one", "v1", req, None).unwrap();
        let process = registry.get("one", "core").unwrap();
        wait_managed_output(&process, "ready");
        let start = Instant::now();
        let status = registry.stop("one", "core");
        assert!(status.state == "stopped" && start.elapsed() <= stop_bound, "{mode}: {status:?} after {:?}", start.elapsed());
        let (out, _) = process.stdout.snapshot();
        if mode == "graceful" {
            assert!(out.contains("terminated") && status.exit_code == 0, "{mode}: {status:?} {out:?}");
        } else {
            assert_eq!(status.exit_code, -1, "TERM-resistant process not killed: {status:?}");
        }
        registry.close_all();
    }
}

/// Go TestPluginManagedProcessHealthRestartSharesBudget.
#[test]
fn health_restart_shares_budget() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    let mut req = managed_test_request("sleep");
    req.max_restarts = 1;
    let first = registry.start("one", "v1", req, None).unwrap();
    let process = registry.get("one", "core").unwrap();
    process.request_restart().unwrap();
    let next = wait_managed(&process, |status| status.state == "running" && status.starts == 2);
    assert_ne!(first.pid, next.pid, "leader not replaced");
    assert!(process.request_restart().is_err(), "health recovery bypassed budget");
    registry.stop("one", "core");
    // Cancellation during backoff must not launch a new run.
    let mut req = managed_test_request("fail");
    req.restart = "on-failure".into();
    req.max_restarts = 10;
    registry.start("one", "v1", req, None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_managed(&process, |status| status.state == "backoff");
    let status = registry.stop("one", "core");
    assert!(status.starts == 1 && status.state == "stopped", "{status:?}");
    registry.close_all();
}

/// Go TestPluginManagedProcessRegistryLimitsAndShutdown.
#[test]
fn registry_limits_and_shutdown() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let registry = PluginProcessRegistry::empty(None);
    for i in 0..8 {
        let mut req = managed_test_request("sleep");
        req.id = format!("core{i}");
        registry.start("one", "v1", req, None).unwrap();
    }
    let mut req = managed_test_request("sleep");
    req.id = "ninth".into();
    assert!(registry.start("one", "v1", req.clone(), None).is_err(), "per-plugin limit bypassed");
    registry.close_plugin("one");
    assert_eq!(registry.entry_count(), 0, "owner entries remain");
    registry.close_all();
    assert!(registry.start("two", "v1", req, None).is_err(), "closed registry restarted");
}

/// Go TestPluginManagedProcessThroughIsolatedAndInProcessRuntime (the
/// in-process runtime).
#[test]
fn through_runtime() {
    use crate::plugin_control_runtime::test_support::*;
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "process_runtime",
        r#"{"api_version":"v1","id":"process_runtime","name":"Process Runtime","version":"1.0.0","kind":"control","stability":"lab","actions":[{"id":"run","runtime_update":"runtime_apply"}],"control":{"main":"control.js","permissions":["exec","kv"]}}"#,
    );
    let data = String::from_utf8(json::marshal(&managed_test_request("sleep")).unwrap()).unwrap();
    write_plugin_control_script(
        &dir.0,
        "process_runtime",
        &format!(r#"exports.onAction=function(){{ var first=process.start({data}); var again=process.start({data}); if(first.pid!==again.pid) throw new Error('duplicate'); kv.set('result',process.status('core')); }};"#),
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "process_runtime");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    let record = kv_data(&db, "process_runtime", "result").expect("result");
    let mut status = PluginProcessStatus::default();
    json::unmarshal(record.as_bytes(), &mut status).unwrap();
    assert!(status.state == "running" && status.pid != 0, "{record}");
    rt.close_runtime().unwrap();
    assert!(!kill_0(status.pid), "core survived runtime close: {status:?}");
}

/// Go TestPluginManagedProcessFullResourceLimits (a delegated cgroup that
/// holds only the test process).
#[test]
fn full_resource_limits() {
    if std::env::var("VEER_RUN_VPN_PROCESS_LIMITS_TEST").as_deref() != Ok("1") {
        eprintln!("skip: VEER_RUN_VPN_PROCESS_LIMITS_TEST (requires a delegated cgroup containing only this test process)");
        return;
    }
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let cfg = Config { plugins_min_sandbox_level: crate::plugin_runtime::PLUGIN_SANDBOX_LEVEL_FULL.into(), ..Default::default() };
    let registry = PluginProcessRegistry::empty(Some(Arc::new(cfg)));
    let status = registry.start("one", "v1", managed_test_request("sleep"), None).unwrap();
    let process = registry.get("one", "core").unwrap();
    let root = crate::plugin_host_sandbox_linux::plugin_host_cgroup_root_path().unwrap();
    let group = format!("{root}/veer-plugins-{}/{}", std::process::id(), process.limit_owner);
    for name in ["memory.max", "pids.max", "cpu.max"] {
        let value = std::fs::read_to_string(format!("{group}/{name}")).unwrap();
        assert_ne!(value.trim(), "max", "{name}");
    }
    let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", status.pid)).unwrap();
    assert!(cgroup.contains(&process.limit_owner), "core is not in its cgroup: {cgroup}");
    registry.stop("one", "core");
    assert!(std::fs::metadata(&group).is_err(), "managed cgroup remains");
    registry.close_all();
}

/// `{work_dir}` needs `work_dir`, and a request without it marshals (and
/// so fingerprints) as before the field existed: a hot restart from an
/// older daemon still hands its process over.
#[test]
fn work_dir_placeholder_and_fingerprint() {
    let mut req = managed_test_request("sleep");
    assert!(!String::from_utf8(json::marshal(&req).unwrap()).unwrap().contains("work_dir"));
    req.args.as_vec_mut().push("{work_dir}/cache.db".into());
    assert_eq!(validate_plugin_process_request(&mut req.clone()).unwrap_err().to_string(), "{work_dir} requires work_dir");
    req.work_dir = true;
    validate_plugin_process_request(&mut req.clone()).unwrap();
    assert!(String::from_utf8(json::marshal(&req).unwrap()).unwrap().contains(r#""work_dir":true"#));
    let args: Vec<String> = vec!["-d".into(), "{work_dir}".into(), "-f".into(), "{config}".into()];
    assert_eq!(plugin_process_config_args(args.iter(), "/p", Some("/w/core")), ["-d", "/w/core", "-f", "/p/config"]);
    assert_eq!(plugin_process_config_args(args.iter(), "/p", None), ["-d", "{work_dir}", "-f", "/p/config"]);
}

/// The layout under the state root, its modes, the per-plugin limit, and
/// the purge of an uninstall.
#[test]
fn work_dir_layout_limit_and_purge() {
    use std::os::unix::fs::PermissionsExt;
    let temp = TempDir::new();
    let state = temp.join("plugins.veer-state");
    let dir = prepare_plugin_process_work_dir(&state, "one", "core").unwrap();
    assert_eq!(dir, format!("{state}/processes/one/core"));
    assert_eq!(dir, plugin_process_work_dir(&state, "one", "core"));
    for path in [state.clone(), format!("{state}/processes"), format!("{state}/processes/one"), dir.clone()] {
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o700, "{path}");
    }
    std::fs::write(format!("{dir}/cache.db"), b"12345").unwrap();
    std::fs::create_dir(format!("{dir}/rules")).unwrap();
    std::fs::write(format!("{dir}/rules/geo.srs"), b"123").unwrap();
    std::os::unix::fs::symlink("/etc/hostname", format!("{dir}/link")).unwrap();
    assert_eq!(prepare_plugin_process_work_dir(&state, "one", "core").unwrap(), dir, "not idempotent");
    assert_eq!(plugin_process_work_dir_bytes(&format!("{state}/processes/one")).unwrap(), 8);
    assert_eq!(plugin_process_work_dir_bytes(&format!("{state}/processes/none")).unwrap(), 0);

    for (plugin, id) in [("../one", "core"), ("one", "../core"), ("One", "core"), ("one", "")] {
        assert!(prepare_plugin_process_work_dir(&state, plugin, id).is_err(), "{plugin}/{id} accepted");
    }
    let outside = TempDir::new();
    std::os::unix::fs::symlink(&outside.0, format!("{state}/processes/two")).unwrap();
    let err = prepare_plugin_process_work_dir(&state, "two", "core").unwrap_err();
    assert!(format!("{err:#}").contains("is not a regular directory"), "{err:#}");
    assert!(std::fs::read_dir(&outside.0).unwrap().next().is_none(), "created through a symlink");

    // Over 1 GiB together (a sparse file): no process of the plugin starts.
    let big = std::fs::File::create(format!("{dir}/big")).unwrap();
    big.set_len(PLUGIN_PROCESS_WORK_DIR_PLUGIN_BYTES).unwrap();
    let err = prepare_plugin_process_work_dir(&state, "one", "other").unwrap_err();
    assert_eq!(format!("{err:#}"), "the work directories of the plugin hold 1025 MiB, more than 1024 MiB; clear them with process.clearWorkDir");
    prepare_plugin_process_work_dir(&state, "three", "core").unwrap();

    purge_plugin_process_work_dirs(&state, "one").unwrap();
    assert!(std::fs::symlink_metadata(format!("{state}/processes/one")).is_err());
    purge_plugin_process_work_dirs(&state, "one").unwrap();
    purge_plugin_process_work_dirs(&state, "two").unwrap();
    assert!(std::fs::symlink_metadata(format!("{state}/processes/two")).is_err() && outside.0.exists());
    assert!(std::fs::metadata(format!("{state}/processes/three/core")).is_ok());
    assert!(purge_plugin_process_work_dirs(&state, "..").is_err());
    assert!(crate::plugin_state_backup::plugin_state_backup_skip_volatile("processes/three/core/cache.db", false));
    assert!(crate::plugin_state_backup::plugin_state_backup_skip_volatile("processes", true));
    assert!(!crate::plugin_state_backup::plugin_state_backup_skip_volatile("processesx", true));
}

/// A process in its work directory: the directory outlives a restart,
/// clearWorkDir is refused while it runs, and a restart over the limit
/// fails with the reason in its stderr.
#[test]
fn work_dir_persists_across_restarts_and_clears() {
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let temp = TempDir::new();
    // Sandbox level "none": no cgroup is required of the runs (the config
    // is here for its plugins_dir).
    let cfg = Arc::new(Config {
        plugins_dir: temp.0.to_string_lossy().into_owned(),
        plugins_min_sandbox_level: crate::plugin_runtime::PLUGIN_SANDBOX_LEVEL_NONE.into(),
        ..Default::default()
    });
    let state = plugin_process_state_root(Some(&cfg)).unwrap();
    let registry = PluginProcessRegistry::empty(Some(cfg));
    let script = |body: &str| PluginProcessRequest {
        id: "core".into(),
        command: "/bin/sh".into(),
        args: vec!["-c".to_string(), body.to_string(), "veer-process-test".to_string(), "{work_dir}".to_string()].into(),
        restart: "on-failure".into(),
        max_restarts: 1,
        stop_timeout_ms: 100,
        work_dir: true,
        ..Default::default()
    };
    let req = script(r#"echo "cwd=$(pwd) arg=$1"; echo run >> state.txt; echo "runs=$(wc -l < state.txt)"; exit 9"#);
    registry.start("one", "v1", req, None).unwrap();
    let process = registry.get("one", "core").unwrap();
    wait_done(&process);
    let dir = plugin_process_work_dir(&state, "one", "core");
    let (out, _) = process.stdout.snapshot();
    assert!(out.contains(&format!("cwd={dir} arg={dir}\n")), "{out:?}");
    assert!(out.contains("runs=1\n") && out.contains("runs=2\n"), "the directory did not outlive the restart: {out:?}");
    assert_eq!(process.snapshot().starts, 2);

    let mut sleeper = script("sleep 60");
    sleeper.id = "sleeper".into();
    sleeper.restart = "never".into();
    registry.start("one", "v1", sleeper, None).unwrap();
    let err = registry.clear_work_dir("one", "sleeper").unwrap_err();
    assert_eq!(format!("{err:#}"), "the process is running; stop it first");
    registry.stop("one", "sleeper");
    assert_eq!(registry.clear_work_dir("one", "sleeper").unwrap(), 0);
    assert_eq!(registry.clear_work_dir("one", "core").unwrap(), 8);
    assert!(std::fs::symlink_metadata(&dir).is_err(), "work directory remains");
    assert_eq!(registry.clear_work_dir("one", "never-started").unwrap(), 0);

    // The first run grows the directories past the limit: the restart fails.
    let mut grow = script("truncate -s 1073741825 big; exit 9");
    grow.id = "grow".into();
    registry.start("one", "v1", grow, None).unwrap();
    let process = registry.get("one", "grow").unwrap();
    wait_done(&process);
    assert_eq!(process.snapshot().state, "failed");
    let (err, _) = process.stderr.snapshot();
    assert!(err.contains("veer: restart failed: the work directories of the plugin hold 1025 MiB, more than 1024 MiB"), "{err:?}");
    let mut other = script("exit 0");
    other.id = "other".into();
    let err = registry.start("one", "v1", other.clone(), None).unwrap_err();
    assert!(format!("{err:#}").contains("clear them with process.clearWorkDir"), "{err:#}");
    assert_eq!(registry.clear_work_dir("one", "grow").unwrap(), 1073741825);
    registry.start("one", "v1", other, None).unwrap();
    registry.close_all();
}

/// `process.start` again with the specification that runs: the changed
/// files of the area replace those in the work directory, the process goes
/// on. What it has open keeps its bytes, so it never reads half a file.
#[test]
fn start_again_replaces_changed_files_of_the_running_process() {
    use crate::plugin_control_runtime::test_support::*;
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "process_files",
        r#"{"api_version":"v1","id":"process_files","name":"Process Files","version":"1.0.0","kind":"control","stability":"lab","actions":[{"id":"run","runtime_update":"runtime_apply"}],"control":{"main":"control.js","permissions":["exec","files","kv"],"files":[{"area":"rulesets","max_bytes":65536,"max_files":4}]}}"#,
    );
    let mut req = managed_test_request("sleep");
    // Says each content of a.srs as it changes, and then what the first one
    // it opened holds.
    let script = r#"cd veer-rulesets; exec 3< a.srs; echo "new=$(cat a.srs)"
while [ "$(cat a.srs)" = one ]; do sleep 0.02; done
echo "new=$(cat a.srs) old=$(cat <&3) b=$(cat b.srs)"; exec sleep 60"#;
    req.args.as_vec_mut()[1] = script.into();
    req.work_dir = true;
    req.files = vec![
        PluginProcessFile { name: "veer-rulesets/a.srs".into(), file: "rulesets/a.srs".into() },
        PluginProcessFile { name: "veer-rulesets/b.srs".into(), file: "rulesets/b.srs".into() },
    ]
    .into();
    let data = String::from_utf8(json::marshal(&req).unwrap()).unwrap();
    write_plugin_control_script(
        &dir.0,
        "process_files",
        &format!(
            r#"exports.onAction=function(){{
  var until=function(text){{ var t=Date.now(), out; do {{ out=process.logs('core').stdout; }} while(out.indexOf(text)<0 && Date.now()-t<5000); return out; }};
  files.put({{area:'rulesets',name:'a.srs',text:'one'}});
  files.put({{area:'rulesets',name:'b.srs',text:'b'}});
  var first=process.start({data});
  until('new=one');
  files.put({{area:'rulesets',name:'a.srs',text:'two'}});
  var again=process.start({data});
  kv.set('result',{{first:first,again:again,now:process.status('core'),out:until('old=')}});
}};"#
        ),
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "process_files");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    let record = kv_data(&db, "process_files", "result").expect("result");
    let value: serde_json::Value = serde_json::from_str(&record).unwrap();
    assert_eq!(value["out"], "new=one\nnew=two old=one b=b\n", "{record}");
    for call in ["again", "now"] {
        assert_eq!((&value[call]["pid"], &value[call]["started_at"], &value[call]["starts"]), (&value["now"]["pid"], &value["now"]["started_at"], &serde_json::json!(1)), "{record}");
        assert_eq!(value[call]["state"], "running", "{record}");
    }
    let dir = plugin_process_work_dir(&plugin_process_state_root(Some(&cfg)).unwrap(), "process_files", "core");
    let mut names: Vec<String> = std::fs::read_dir(format!("{dir}/veer-rulesets")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["a.srs", "b.srs"], "no temporary file stays");
    rt.close_runtime().unwrap();
}

/// `process.logs(id, {since})` from a plugin: only what came after the
/// cursor, nothing twice, a foreign cursor starts over, a bad one throws.
#[test]
fn logs_since_a_cursor_through_runtime() {
    use crate::plugin_control_runtime::test_support::*;
    let _lock = process_test_lock();
    if !require_keeper() {
        return;
    }
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "process_logs",
        r#"{"api_version":"v1","id":"process_logs","name":"Process Logs","version":"1.0.0","kind":"control","stability":"lab","actions":[{"id":"run","runtime_update":"runtime_apply"}],"control":{"main":"control.js","permissions":["exec","kv"]}}"#,
    );
    let mut req = managed_test_request("sleep");
    req.args.as_vec_mut()[1] = "echo one; echo err >&2; sleep 0.3; echo two; sleep 60".into();
    let data = String::from_utf8(json::marshal(&req).unwrap()).unwrap();
    write_plugin_control_script(
        &dir.0,
        "process_logs",
        &format!(
            r#"exports.onAction=function(){{
  process.start({data});
  var t=Date.now(), a;
  do {{ a=process.logs('core'); }} while((a.stdout.indexOf('one')<0 || a.stderr.indexOf('err')<0) && Date.now()-t<5000);
  var b; t=Date.now();
  do {{ b=process.logs('core',{{since:a.next}}); }} while(b.stdout.indexOf('two')<0 && Date.now()-t<5000);
  var c=process.logs('core',{{since:b.next}});
  var plain=process.logs('core',{{}});
  var other=process.logs('core',{{since:'0000000000000000.0.0'}});
  var bad=''; try {{ process.logs('core',{{since:'x'}}); }} catch(e) {{ bad=String(e); }}
  kv.set('result',{{a:a,b:b,c:c,plain:plain,other:other,bad:bad}});
}};"#
        ),
    );
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "process_logs");
    let db = open_test_db();
    let rt = new_test_runtime(&db, &cfg);
    rt.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    let record = kv_data(&db, "process_logs", "result").expect("result");
    let value: GoValue = json::from_slice(record.as_bytes()).unwrap();
    let get = |call: &str, key: &str| match &value {
        GoValue::Object(map) => match map.get(call) {
            Some(GoValue::Object(result)) => result.get(key).cloned().unwrap_or(GoValue::Nil),
            other => panic!("{call}: {other:?}"),
        },
        _ => panic!("{record}"),
    };
    let text = |call: &str, key: &str| get(call, key).sprint();
    assert_eq!((text("a", "stdout"), text("a", "stderr"), text("a", "reset")), ("one\n".into(), "err\n".into(), "false".into()), "{record}");
    assert_eq!((text("b", "stdout"), text("b", "stderr"), text("b", "truncated")), ("two\n".into(), String::new(), "false".into()), "{record}");
    assert_eq!((text("c", "stdout"), text("c", "stderr"), text("c", "next")), (String::new(), String::new(), text("b", "next")), "{record}");
    assert!(text("b", "next").ends_with(".8.4"), "{record}");
    assert_eq!((text("plain", "stdout"), text("plain", "next")), ("one\ntwo\n".into(), text("b", "next")), "{record}");
    assert_eq!((text("other", "stdout"), text("other", "reset")), ("one\ntwo\n".into(), "true".into()), "{record}");
    match &value {
        GoValue::Object(map) => assert!(map.get("bad").map(GoValue::sprint).unwrap_or_default().contains("since is not a cursor from process.logs"), "{record}"),
        _ => unreachable!(),
    }
    rt.close_runtime().unwrap();
}
