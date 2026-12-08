//! Ports of plugin_host_sandbox_linux_test.go.

use super::*;

/// Go TestPluginHostCgroupControllerChanges.
#[test]
fn plugin_host_cgroup_controller_changes_like_go() {
    let required = ["memory", "pids", "cpu"];
    let cases: [(&str, &str, &str, Result<Vec<&str>, &str>); 4] = [
        ("all disabled", "cpu io memory pids", "", Ok(vec!["+memory", "+pids", "+cpu"])),
        ("partially enabled", "cpu memory pids", "cpu memory", Ok(vec!["+pids"])),
        ("all enabled", "cpu memory pids", "cpu memory pids", Ok(vec![])),
        ("controller unavailable", "cpu pids", "", Err("controller memory is unavailable")),
    ];
    for (name, available, enabled, want) in cases {
        let got = plugin_host_cgroup_controller_changes(available.as_bytes(), enabled.as_bytes(), &required);
        match want {
            Ok(want) => assert_eq!(got.unwrap(), want, "{name}"),
            Err(text) => assert!(format!("{:#}", got.unwrap_err()).contains(text), "{name}"),
        }
    }
}

/// Go TestResolvePluginHostCgroupRoot.
#[test]
fn resolve_plugin_host_cgroup_root_like_go() {
    let cases: [(&str, &str, Result<&str, &str>); 5] = [
        ("host root", "0::/\n", Ok("/sys/fs/cgroup")),
        ("systemd delegated unit", "0::/system.slice/veer.service\n", Ok("/sys/fs/cgroup/system.slice/veer.service")),
        ("mixed hierarchy", "2:cpu:/legacy\n0::/system.slice/veer.service\n", Ok("/sys/fs/cgroup/system.slice/veer.service")),
        ("missing unified hierarchy", "2:cpu:/legacy\n", Err("unified hierarchy is unavailable")),
        ("relative unified path", "0::relative\n", Err("must be absolute")),
    ];
    for (name, data, want) in cases {
        let got = resolve_plugin_host_cgroup_root("/sys/fs/cgroup", data.as_bytes());
        match want {
            Ok(want) => assert_eq!(got.unwrap(), want, "{name}"),
            Err(text) => assert!(format!("{:#}", got.unwrap_err()).contains(text), "{name}"),
        }
    }
    assert_eq!(resolve_plugin_host_cgroup_root("/sys/fs/cgroup", b"0::/../../etc\n").unwrap(), "/sys/fs/cgroup/etc");
}

/// Go TestPluginHostProcessParent.
#[test]
fn plugin_host_process_parent_like_go() {
    let cases: [(&str, &str, Result<i64, &str>); 4] = [
        ("valid", "Name:\tveer\nPPid:\t42\n", Ok(42)),
        ("init", "PPid:\t0\n", Ok(0)),
        ("missing", "Name:\tveer\n", Err("PPid is unavailable")),
        ("invalid", "PPid:\tunknown\n", Err("invalid PPid value")),
    ];
    for (name, status, want) in cases {
        let got = plugin_host_process_parent(status.as_bytes());
        match want {
            Ok(want) => assert_eq!(got.unwrap(), want, "{name}"),
            Err(text) => assert!(format!("{:#}", got.unwrap_err()).contains(text), "{name}"),
        }
    }
    assert_eq!(format!("{:#}", plugin_host_process_parent(b"PPid:\tunknown\n").unwrap_err()), "invalid PPid value \"unknown\"");
}

/// Go TestPluginHostProcessUnavailable.
#[test]
fn plugin_host_process_unavailable_like_go() {
    let not_exist = anyhow::Error::new(PathError::new("open", "/proc/1/status", io::Error::from(io::ErrorKind::NotFound)));
    let esrch = anyhow::Error::new(io::Error::from(rustix::io::Errno::SRCH)).context("wrapped");
    assert!(plugin_host_process_unavailable(&not_exist));
    assert!(plugin_host_process_unavailable(&esrch));
    let eperm = anyhow::Error::new(io::Error::from(rustix::io::Errno::PERM));
    assert!(!plugin_host_process_unavailable(&eperm), "permission errors must not be ignored");
}

#[test]
fn process_rss_and_ancestry_of_this_process() {
    let pid = std::process::id() as i64;
    assert!(plugin_host_process_rss(pid).unwrap() > 0);
    assert!(plugin_host_process_descends_from(pid, pid).unwrap());
    assert!(!plugin_host_process_descends_from(1, pid).unwrap() || pid == 1);
    let missing = plugin_host_process_rss(i32::MAX as i64).unwrap_err();
    assert_eq!(format!("{missing:#}"), format!("open /proc/{}/status: no such file or directory", i32::MAX));
}

/// Go TestCleanupOrphanPluginHostCgroups (root: a cgroup fixture).
#[test]
#[ignore = "root: creates a cgroup fixture"]
fn root_cleanup_orphan_plugin_host_cgroups() {
    let pid = 2_000_000_000 + std::process::id() % 1_000_000;
    let cgroup_root = match plugin_host_cgroup_root_path() {
        Ok(root) => root,
        Err(err) => {
            eprintln!("skip: cgroup v2 root is unavailable in this test environment: {err:#}");
            return;
        }
    };
    let base = format!("{cgroup_root}/veer-plugins-{pid}");
    let group = format!("{base}/orphan_test");
    assert!(std::fs::metadata(format!("/proc/{pid}")).is_err(), "fixture pid {pid} unexpectedly exists");
    if let Err(err) = std::fs::create_dir_all(&group) {
        eprintln!("skip: cgroup root is not writable in this test environment: {err}");
        return;
    }
    let result = cleanup_orphan_plugin_host_cgroups();
    let left = std::fs::metadata(&base).is_ok();
    let _ = std::fs::remove_dir(&group);
    let _ = std::fs::remove_dir(&base);
    result.unwrap();
    assert!(!left, "orphan cgroup still exists");
}

/// A hot restart leaves userspace workers in the delegated cgroup: in the
/// previous daemon's main leaf, or in the root if it had no limits. The
/// limits apply next to both, and the root gives its controllers back for
/// the next restart. Moves the test process into a leaf of its cgroup, so
/// only in a delegated cgroup of its own (`systemd-run --scope -p
/// Delegate=yes`).
#[test]
#[ignore = "root: needs a delegated cgroup that holds only this test process (VEER_RUN_PLUGIN_CGROUP_HANDOVER_TEST=1)"]
fn root_delegated_cgroup_with_handed_over_workers() {
    if std::env::var("VEER_RUN_PLUGIN_CGROUP_HANDOVER_TEST").as_deref() != Ok("1") {
        eprintln!("skip: VEER_RUN_PLUGIN_CGROUP_HANDOVER_TEST (moves the test process between cgroups)");
        return;
    }
    let root = current_plugin_host_cgroup_root_path().unwrap();
    // Orphans: in this process's cgroup, not in its tree.
    let orphan = || -> i64 {
        let out = std::process::Command::new("sh").args(["-c", "sleep 60 >/dev/null 2>&1 & echo $!"]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    };
    let procs = |leaf: &str| std::fs::read_to_string(format!("{root}/{leaf}/cgroup.procs")).unwrap();
    let in_leaf = orphan();
    let gone = 2_000_000_000 + std::process::id() % 1_000_000;
    let old_leaf = format!("veer-main-{gone}");
    std::fs::create_dir(format!("{root}/{old_leaf}")).unwrap();
    std::fs::write(format!("{root}/{old_leaf}/cgroup.procs"), in_leaf.to_string()).unwrap();
    let in_root = orphan();

    // Foreign until it is handed over.
    let err = prepare_plugin_host_resource_limit_root().unwrap_err();
    assert_eq!(format!("{err:#}"), "delegated cgroup contains a process outside the Veer process tree; cannot enable plugin controllers");
    *plugin_host_cgroup_preparation() = PluginHostCgroupPreparation::default();
    let ticks = crate::kernel_runtime_hotrestart_linux::kernel_process_start_ticks(in_root).unwrap();
    add_plugin_host_adopted_process(in_root, ticks + 1);
    assert!(prepare_plugin_host_resource_limit_root().is_err(), "a reused pid was taken for the handed-over process");
    *plugin_host_cgroup_preparation() = PluginHostCgroupPreparation::default();
    add_plugin_host_adopted_process(in_root, ticks);
    prepare_plugin_host_resource_limit_root().unwrap();

    let held = procs(&format!("veer-main-{}", std::process::id()));
    assert!(held.lines().any(|pid| pid == in_root.to_string()), "{held}");
    assert_eq!(procs(&old_leaf).trim(), in_leaf.to_string());
    let mut worker = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    let limits = crate::plugin_host_sandbox::plugin_host_resource_limits_from_config(None);
    let (cleanup, _) = attach_plugin_host_resource_limits(i64::from(worker.id()), "worker-test", &limits).unwrap();
    let group = format!("{root}/veer-plugins-{}/worker-test", std::process::id());
    assert_eq!(std::fs::read_to_string(format!("{group}/cgroup.procs")).unwrap().trim(), worker.id().to_string());
    assert_eq!(std::fs::read_to_string(format!("{group}/memory.max")).unwrap().trim(), limits.memory_bytes.to_string());

    // What the shutdown of a hot restart does: without controllers, the
    // root takes processes again. The worker's leaf is still there.
    crate::plugin_process_handoff_linux::release_plugin_host_cgroup_controllers().unwrap();
    assert_eq!(std::fs::read_to_string(format!("{root}/cgroup.subtree_control")).unwrap().trim(), "");
    std::fs::write(format!("{root}/cgroup.procs"), std::process::id().to_string()).unwrap();
    worker.kill().unwrap();
    worker.wait().unwrap();
    cleanup.run();
    for pid in [in_leaf, in_root] {
        rustix::process::kill_process(rustix::process::Pid::from_raw(pid as i32).unwrap(), rustix::process::Signal::KILL).unwrap();
    }
    for leaf in [old_leaf, format!("veer-main-{}", std::process::id())] {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::fs::remove_dir(format!("{root}/{leaf}")).is_err() {
            assert!(std::time::Instant::now() < deadline, "{leaf} still has processes");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}
