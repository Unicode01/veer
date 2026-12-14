//! Port of kernel_module_linux_test.go, kernel_module_source_linux_test.go
//! and kernel_module_wan_linux_test.go (Linux with the `veer_kfuncs`
//! feature). TestOptionalKernelModuleActualAPI and
//! TestOptionalKernelModuleWANRecovery need root, VEER_RUN_KFUNCS_TESTS=1
//! and the matching module loaded, as in Go (scripts/verify-kernel-module.sh
//! runs them in its `module` phase); without the variable they print a
//! `skip:` line, which that gate rejects.

use std::sync::{Arc, Mutex as StdMutex};

use super::*;
use crate::db::test_support::TempDir;
use crate::kernel_module_install::extract_kernel_helper_source;

/// Go `fakeKernelModule`.
#[derive(Default)]
struct FakeKernelModule {
    present: bool,
    id: KernelModuleIdentity,
    loads: i64,
    unloads: i64,
    probes: i64,
    probe_err: Option<String>,
    busy: i64,
}

fn system(f: &Arc<StdMutex<FakeKernelModule>>) -> KernelModuleSystem {
    let (a, b, c, d) = (f.clone(), f.clone(), f.clone(), f.clone());
    KernelModuleSystem {
        identity: Arc::new(move || {
            let f = a.lock().unwrap();
            if !f.present {
                return Err(anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound)));
            }
            Ok(f.id.clone())
        }),
        load: Arc::new(move || {
            let mut f = b.lock().unwrap();
            f.present = true;
            f.loads += 1;
            Ok(())
        }),
        unload: Arc::new(move || {
            let mut f = c.lock().unwrap();
            f.unloads += 1;
            if f.busy > 0 {
                f.busy -= 1;
                return Err(anyhow::Error::new(Errno(rustix::io::Errno::BUSY.raw_os_error())));
            }
            f.present = false;
            Ok(())
        }),
        probe: Arc::new(move || {
            let mut f = d.lock().unwrap();
            f.probes += 1;
            match &f.probe_err {
                Some(err) => Err(anyhow!("{err}")),
                None => Ok(()),
            }
        }),
    }
}

fn module(f: FakeKernelModule) -> Arc<StdMutex<FakeKernelModule>> {
    Arc::new(StdMutex::new(f))
}

fn id(instance: u64) -> KernelModuleIdentity {
    KernelModuleIdentity { boot: "boot".into(), instance }
}

fn preserve(value: bool) -> Arc<dyn Fn() -> bool + Send + Sync> {
    Arc::new(move || value)
}

fn dir_of(tmp: &TempDir) -> String {
    tmp.0.to_string_lossy().into_owned()
}

// TestOptionalKernelModuleLifecycle "owned normal stop and idempotence".
#[test]
fn lifecycle_owned_normal_stop_and_idempotence() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { id: id(1), busy: 1, ..Default::default() });
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    {
        let f = f.lock().unwrap();
        assert!(f.loads == 1 && f.probes == 1, "load/probe: {} {}", f.loads, f.probes);
    }
    // owner.json is Go's json.Marshal of the identity.
    assert_eq!(std::fs::read_to_string(format!("{}/owner.json", dir_of(&tmp))).unwrap(), r#"{"boot":"boot","instance":1}"#);
    close.release();
    close.release();
    let f = f.lock().unwrap();
    assert!(!f.present && f.unloads == 2, "cleanup: present={} unloads={}", f.present, f.unloads);
    assert!(std::fs::metadata(format!("{}/owner.json", dir_of(&tmp))).is_err(), "the marker outlived the unload");
}

// "hot restart successor and crash recovery ownership".
#[test]
fn lifecycle_hot_restart_successor_and_crash_recovery_ownership() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { id: id(2), ..Default::default() });
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(true));
    err.unwrap();
    close.release();
    {
        let f = f.lock().unwrap();
        assert!(f.present && f.unloads == 0, "a hot restart unloaded the module");
    }
    let (successor, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    successor.release();
    let f = f.lock().unwrap();
    assert!(!f.present && f.loads == 1 && f.unloads == 1, "successor: present={} loads={} unloads={}", f.present, f.loads, f.unloads);
}

// "simultaneous daemon leases".
#[test]
fn lifecycle_simultaneous_daemon_leases() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { id: id(3), ..Default::default() });
    let (first, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    let (second, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    first.release();
    {
        let f = f.lock().unwrap();
        assert!(f.present && f.unloads == 0, "the active successor lost the module");
    }
    second.release();
    let f = f.lock().unwrap();
    assert!(!f.present && f.unloads == 1, "final lease: present={} unloads={}", f.present, f.unloads);
}

// "externally loaded module".
#[test]
fn lifecycle_externally_loaded_module() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { present: true, id: id(4), ..Default::default() });
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    close.release();
    let f = f.lock().unwrap();
    assert!(f.present && f.loads == 0 && f.unloads == 0, "claimed an external module");
}

// "replaced module incarnation".
#[test]
fn lifecycle_replaced_module_incarnation() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { id: id(5), ..Default::default() });
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    err.unwrap();
    f.lock().unwrap().id.instance += 1;
    close.release();
    let f = f.lock().unwrap();
    assert!(f.present && f.unloads == 0, "unloaded the replacement");
}

// "failed ABI probe remains unavailable and cleans owned module".
#[test]
fn lifecycle_failed_abi_probe_cleans_owned_module() {
    let tmp = TempDir::new();
    let f = module(FakeKernelModule { id: id(6), probe_err: Some("bad ABI".into()), ..Default::default() });
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    assert_eq!(format!("{:#}", err.unwrap_err()), "bad ABI");
    close.release();
    let f = f.lock().unwrap();
    assert!(!f.present && f.unloads == 1, "failed probe cleanup: present={} unloads={}", f.present, f.unloads);
}

// "lock symlink is rejected".
#[test]
fn lifecycle_lock_symlink_is_rejected() {
    let tmp = TempDir::new();
    let target = tmp.join("other");
    std::fs::write(&target, b"unchanged").unwrap();
    std::os::unix::fs::symlink(&target, tmp.join("lock")).unwrap();
    let f = module(FakeKernelModule::default());
    let (close, err) = manage_optional_kernel_module(&dir_of(&tmp), system(&f), preserve(false));
    close.release();
    assert!(err.is_err() && f.lock().unwrap().loads == 0, "accepted a symlinked lock");
    assert_eq!(std::fs::read(&target).unwrap(), b"unchanged");
}

// TestOptionalKernelModuleActualAPI.
#[test]
#[ignore = "needs veer_kfuncs headers (root, the matching module loaded, VEER_RUN_KFUNCS_TESTS=1)"]
fn kfuncs_optional_kernel_module_actual_api() {
    if std::env::var("VEER_RUN_KFUNCS_TESTS").as_deref() != Ok("1") {
        eprintln!("skip: set VEER_RUN_KFUNCS_TESTS=1 with the matching module loaded");
        return;
    }
    probe_optional_kernel_module().unwrap();
    let identity = real_kernel_module_identity().unwrap();
    assert!(identity.instance != 0 && identity.boot.ends_with('\n'), "{identity:?}");
    assert!(optional_kernel_module_feature_status().available);
    assert!(optional_kernel_module_ingress_feature_status().available);
    assert!(optional_kernel_module_wan_feature_status().available);
    assert!(optional_kernel_module_bridge_feature_status().available);
}

// kernel_module_wan_linux_test.go TestOptionalKernelModuleWANRecovery:
// two wan_core sessions on helper-owned veerwan boundaries (the module's
// link kind); ten times over, wan0's link is deleted and a foreign dummy of
// the same name put in its place, which the repair timer must leave alone
// and never publish as usable; once that one is deleted too, the repair
// makes a new veerwan link with the session's address, a prepared L2
// redirect and a fresh ownership record, while wan1 stays untouched. The
// teardowns remove both links. Like Go it runs in a network namespace of
// its own (the test binary re-run under `unshare`).
#[test]
#[ignore = "root: the matching veer_kfuncs module loaded (VEER_RUN_KFUNCS_TESTS=1); wan_core in a network namespace of its own"]
fn root_optional_kernel_module_wan_recovery() {
    use veer_gocompat::json;

    use crate::model::PluginOwnedLinkClaim;
    use crate::plugin_control_net::PluginControlNetDummyRequest;
    use crate::plugin_control_runtime::test_support::plugin_action_by_id_for_test;
    use crate::plugin_integration_test_support as itest;
    use crate::plugin_resource_ownership::{plugin_owned_link_identity_matches, PLUGIN_OWNED_RESOURCE_TYPE_LINK};

    if std::env::var("VEER_RUN_KFUNCS_TESTS").as_deref() != Ok("1") {
        eprintln!("skip: requires the matching optional module on an isolated test host (VEER_RUN_KFUNCS_TESTS=1)");
        return;
    }
    if itest::run_in_isolated_netns(module_path!(), "root_optional_kernel_module_wan_recovery") {
        return;
    }
    let h = itest::load_plugin_integration_control_runtime_for_test("wan_core");
    let (plugin, db, rt) = (&h.plugin, &h.db.db, &h.rt);
    let apply = plugin_action_by_id_for_test(plugin, "apply_session");
    for i in 0..2 {
        let payload = format!(
            r#"{{"key":"wan{i}","driver":"pppoe","state":"up","usable":true,"handoff_mode":"direct_gro","local_interface":"veerwan{i}","ipv4":"169.254.241.{}","mtu":1492,"interface_preparation":{{"local_gso":{{"max_size":65536,"max_segs":65535}},"local_offloads":{{"gro":true,"sg":true,"gso":true,"tso":true}}}}}}"#,
            i + 1
        );
        rt.apply_action(plugin, &apply, payload.as_bytes()).unwrap_or_else(|err| panic!("apply_session wan{i}: {err:#}"));
    }
    let net_admin = rt.ext.net_admin.lock().clone().expect("the runtime has a net admin");
    let other = net_admin.link_get("veerwan1").unwrap_or_else(|err| panic!("veerwan1: {err:#}"));
    for round in 0..10 {
        let previous = net_admin.link_get("veerwan0").unwrap_or_else(|err| panic!("round {round}: veerwan0: {err:#}"));
        net_admin.link_delete("veerwan0").unwrap_or_else(|err| panic!("round {round}: delete veerwan0: {err:#}"));
        // A same-name foreign device must be preserved, never adopted as a
        // usable WAN or deleted by this profile's failed reconciliation.
        let foreign = net_admin
            .link_ensure_dummy(&PluginControlNetDummyRequest { name: "veerwan0".into(), mtu: 1400, up: true, ..Default::default() })
            .unwrap_or_else(|err| panic!("round {round}: foreign dummy: {err:#}"));
        itest::fire_plugin_timer_for_test(rt, "wan_core", "wan_repair");
        let current = net_admin.link_get("veerwan0");
        assert!(
            current.as_ref().is_ok_and(|current| current.kind == "dummy" && current.if_index == foreign.link.if_index && current.mtu == 1400),
            "round {round}: foreign device changed: {current:?}"
        );
        let status = veer_store::get_plugin_record(db, "wan_core", "status", "wan0");
        assert!(status.as_ref().is_ok_and(|status| !status.enabled), "round {round}: foreign boundary published usable: {status:?}");
        net_admin.link_delete("veerwan0").unwrap_or_else(|err| panic!("round {round}: delete the foreign dummy: {err:#}"));
        itest::fire_plugin_timer_for_test(rt, "wan_core", "wan_repair");
        let current = match net_admin.link_get("veerwan0") {
            Ok(current) if current.kind == "veerwan" && current.if_index != previous.if_index => current,
            other => panic!("round {round}: repair failed: {other:?}"),
        };
        itest::assert_link_has_cidr("veerwan0", "169.254.241.1/32");
        let link = veer_sys::netlink::link_by_name("veerwan0").unwrap_or_else(|err| panic!("round {round}: veerwan0: {err:#}"));
        let prepared = crate::kernel_egress_nat_redirect_linux::resolve_kernel_egress_nat_prepared_l2_redirect(&link);
        assert!(prepared.as_ref().is_ok_and(|(src, dst)| src == dst && *src != [0u8; 6]), "round {round}: prepared L2: {prepared:?}");
        let owned = match veer_store::plugin_owned_resource_or_nil(db, PLUGIN_OWNED_RESOURCE_TYPE_LINK, "veerwan0") {
            Ok(Some(owned)) => owned,
            other => panic!("round {round}: ownership: {other:?}"),
        };
        let claim: PluginOwnedLinkClaim =
            json::from_slice(owned.metadata_json.as_bytes()).unwrap_or_else(|err| panic!("round {round}: ownership claim: {err:#}"));
        assert!(
            plugin_owned_link_identity_matches(&current, claim.if_index, &claim.kind, &claim.mac),
            "round {round}: stale ownership: {current:?} {claim:?}"
        );
        let stable = net_admin.link_get("veerwan1");
        assert!(
            stable.as_ref().is_ok_and(|stable| stable.if_index == other.if_index && stable.mac == other.mac),
            "round {round}: unrelated WAN changed: {stable:?}"
        );
    }
    let teardown = plugin_action_by_id_for_test(plugin, "teardown");
    for i in 0..2 {
        rt.apply_action(plugin, &teardown, format!(r#"{{"key":"wan{i}","forget":true}}"#).as_bytes())
            .unwrap_or_else(|err| panic!("teardown wan{i}: {err:#}"));
        itest::assert_link_absent(&format!("veerwan{i}"));
    }
}

// End to end on a host with the running kernel's headers (not in Go, whose
// build tests use fakes): `veer kfuncs build` compiles the embedded source
// into <dir(exe)>/kernel/<release>/, the daemon's start path loads that
// file, the module API answers, `kfuncs status` sees the installed file
// loaded, and releasing the last lease unloads it.
#[test]
#[ignore = "needs root"]
fn root_kfuncs_build_load_and_probe() {
    if std::env::var("VEER_RUN_KFUNCS_TESTS").as_deref() != Ok("1") {
        eprintln!("set VEER_RUN_KFUNCS_TESTS=1 on a host with the running kernel's headers");
        return;
    }
    assert!(std::fs::metadata("/sys/module/veer_kfuncs").is_err(), "a veer_kfuncs module is already loaded");
    // The build installs next to the test binary; a module this test put
    // there is removed again (later tests of the same directory, such as
    // the API corpus's kernel runtime view, read whether one is installed).
    struct RemoveInstalled(Option<std::path::PathBuf>);
    impl Drop for RemoveInstalled {
        fn drop(&mut self) {
            if let Some(module) = self.0.take() {
                let _ = std::fs::remove_file(&module);
                if let Some(release_dir) = module.parent() {
                    let _ = std::fs::remove_dir(release_dir);
                    if let Some(kernel_dir) = release_dir.parent() {
                        let _ = std::fs::remove_dir(kernel_dir);
                    }
                }
            }
        }
    }
    let (_, before) = crate::kernel_module_install::current_kernel_helper_install().unwrap();
    let _remove = RemoveInstalled((!before.module_installed).then(|| before.module_path.clone().into()));
    let cli = |items: &[&str]| -> String {
        let args: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (handled, result) = crate::kernel_module_cli::run_kernel_helper_cli(&args, &mut out, &mut err);
        assert!(handled);
        let (out, err) = (String::from_utf8_lossy(&out).into_owned(), String::from_utf8_lossy(&err).into_owned());
        result.unwrap_or_else(|e| panic!("{items:?}: {e:#}\nstdout:\n{out}\nstderr:\n{err}"));
        out
    };
    cli(&["kfuncs", "build", "--force"]);
    let (_, install) = crate::kernel_module_install::current_kernel_helper_install().unwrap();
    assert!(install.module_installed, "{install:?}");

    // Releases the lease on a failed assertion too, so the module does not
    // stay loaded.
    struct Lease(KernelModuleRelease);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.release();
        }
    }
    let (release, result) = start_optional_kernel_module();
    let lease = Lease(release);
    result.unwrap();
    let identity = real_kernel_module_identity().unwrap();
    assert!(identity.instance != 0 && identity.boot.ends_with('\n'), "{identity:?}");
    for status in [optional_kernel_module_feature_status(), optional_kernel_module_ingress_feature_status(), optional_kernel_module_wan_feature_status()] {
        assert!(status.available, "{status:?}");
    }
    let status: String = cli(&["kfuncs", "status", "--json"]).chars().filter(|c| !c.is_whitespace()).collect();
    assert!(status.contains(r#""loaded":true"#) && status.contains(r#""loaded_matches_installed":true"#), "{status}");

    drop(lease);
    assert!(std::fs::metadata("/sys/module/veer_kfuncs").is_err(), "the last lease did not unload the module");
}

// TestOptionalKernelModuleEmbeddedSourceExtracts.
#[test]
fn optional_kernel_module_embedded_source_extracts() {
    let source = kernel_helper_embedded_source().expect("veer_kfuncs builds must embed the module source");
    let tmp = TempDir::new();
    extract_kernel_helper_source(source, &dir_of(&tmp)).unwrap();
    for name in ["Kbuild", "Makefile", "build.sh", "veer_kfuncs.c"] {
        let info = std::fs::metadata(tmp.join(name)).unwrap_or_else(|err| panic!("extracted {name}: {err}"));
        assert!(info.len() > 0, "extracted {name} is empty");
    }
    // The bytes are the checkout's kernel/veer_kfuncs files.
    let manifest = env!("CARGO_MANIFEST_DIR");
    for (name, data) in source {
        if let Ok(want) = std::fs::read(format!("{manifest}/../../kernel/veer_kfuncs/{name}")) {
            assert_eq!(*data, want.as_slice(), "{name}");
        }
    }
}

// Without a loaded module the feature status names the missing identity.
#[test]
fn feature_status_without_module_is_unavailable() {
    if std::fs::metadata("/sys/module/veer_kfuncs").is_ok() {
        return;
    }
    let status = optional_kernel_module_feature_status();
    assert!(!status.available);
    assert_eq!(status.reason, "optional kernel module unavailable: open /sys/module/veer_kfuncs/parameters/instance: no such file or directory");
    let wan = optional_kernel_module_wan_feature_status();
    assert!(!wan.available && wan.reason == status.reason);
}
