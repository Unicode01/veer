//! Port of internal/app/kernel_module_status.go: the optional kernel
//! module's status in GET /api/kernel/runtime (`kernel_helper_module`),
//! and the build-dependent half of the module support, which is
//! kernel_module_linux.go (Linux with the `veer_kfuncs` feature, Go's
//! `linux && veer_kfuncs` build tag) or kernel_module_disabled.go
//! (everything else), re-exported here so callers need not know which.

use std::sync::Mutex;

use veer_gocompat::json::GoSlice;

use crate::kernel_module_install::{
    current_kernel_helper_install, kernel_helper_build_command, kernel_helper_loaded_matches, kernel_helper_stale_detail,
    loaded_kernel_helper_module_build, read_kernel_helper_module_build, KernelHelperInstall, KernelHelperModuleBuild,
    KERNEL_HELPER_NOT_INSTALLED_REASON, KERNEL_HELPER_SYS_MODULE_DIR,
};
use crate::model::KernelHelperModuleStatus;

#[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
pub use crate::kernel_module_disabled::*;
#[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
pub use crate::kernel_module_linux::*;

/// Go `optionalKernelModuleName`.
pub const OPTIONAL_KERNEL_MODULE_NAME: &str = "veer_kfuncs";

/// What Go's `startOptionalKernelModule` returns besides the error: the
/// function that gives the module lease back at shutdown. Calling it more
/// than once does nothing more (Go's `sync.Once`).
pub struct KernelModuleRelease {
    release: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl KernelModuleRelease {
    /// Go's `func() {}`.
    pub fn noop() -> KernelModuleRelease {
        KernelModuleRelease { release: Mutex::new(None) }
    }

    pub fn new(release: impl FnOnce() + Send + 'static) -> KernelModuleRelease {
        KernelModuleRelease { release: Mutex::new(Some(Box::new(release))) }
    }

    /// Runs the release once.
    pub fn release(&self) {
        let release = self.release.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(release) = release {
            release();
        }
    }
}

/// Go `optionalKernelModuleRuntimeStatus`. It reads sysfs, procfs and the
/// installed module file.
pub fn optional_kernel_module_runtime_status() -> KernelHelperModuleStatus {
    let feature = optional_kernel_module_feature_status();
    let mut status = KernelHelperModuleStatus {
        name: OPTIONAL_KERNEL_MODULE_NAME.to_string(),
        compiled: OPTIONAL_KERNEL_MODULE_COMPILED,
        available: feature.available,
        reason: feature.reason,
        ..Default::default()
    };
    if !cfg!(target_os = "linux") {
        return status;
    }
    let loaded = loaded_kernel_helper_module_build(KERNEL_HELPER_SYS_MODULE_DIR);
    status.loaded = loaded.is_some();
    let Some((executable, install)) = current_kernel_helper_install() else {
        return status;
    };
    status = with_kernel_helper_install(status, &executable, &install);
    if let Some(loaded) = &loaded {
        if install.module_installed {
            if let Ok(installed) = read_kernel_helper_module_build(&install.module_path) {
                status = with_kernel_helper_builds(status, loaded, &installed, &install.module_path);
            }
        }
    }
    status
}

/// Go `withKernelHelperBuilds`.
pub fn with_kernel_helper_builds(
    mut status: KernelHelperModuleStatus,
    loaded: &KernelHelperModuleBuild,
    installed: &KernelHelperModuleBuild,
    path: &str,
) -> KernelHelperModuleStatus {
    status.loaded_src_version = loaded.src_version.clone();
    status.installed_src_version = installed.src_version.clone();
    let (matches, known) = kernel_helper_loaded_matches(loaded, installed);
    if known {
        status.loaded_matches_installed = Some(Box::new(matches));
    }
    status.reload_hint = kernel_helper_stale_detail(loaded, installed, path);
    status
}

/// Go `withKernelHelperInstall`.
pub fn with_kernel_helper_install(mut status: KernelHelperModuleStatus, executable: &str, install: &KernelHelperInstall) -> KernelHelperModuleStatus {
    status.kernel_release = install.kernel_release.clone();
    status.module_path = install.module_path.clone();
    status.module_installed = install.module_installed;
    status.other_module_releases = GoSlice::appended(install.other_releases.clone());
    status.dkms_version = install.dkms.as_ref().map(|reg| reg.version.clone()).unwrap_or_default();
    status.auto_build = install.auto_build.clone().map(Box::new);
    if status.compiled && !status.available && !status.loaded && !install.module_installed {
        // The probe's own reason only says /sys/module is absent. Only a
        // host that installed a module for another kernel, or registered it
        // with DKMS, gets the rebuild command.
        if !install.opted_in() {
            status.reason = KERNEL_HELPER_NOT_INSTALLED_REASON.to_string();
            return status;
        }
        status.reason = install.missing_reason() + &kernel_helper_auto_build_detail(install);
        status.rebuild_command = kernel_helper_build_command(executable, "");
    }
    status
}

/// What the reason for a missing module adds about the automatic build.
pub fn kernel_helper_auto_build_detail(install: &KernelHelperInstall) -> String {
    use crate::kernel_module_install::{AUTO_BUILD_BUILDING, AUTO_BUILD_FAILED, AUTO_BUILD_ORIGIN_BOOT, AUTO_BUILD_QUEUED};
    let Some(build) = install.auto_build.as_ref().filter(|build| build.origin == AUTO_BUILD_ORIGIN_BOOT) else {
        return String::new();
    };
    match build.state.as_str() {
        AUTO_BUILD_QUEUED | AUTO_BUILD_BUILDING => "; Veer is building it in the background".to_string(),
        AUTO_BUILD_FAILED => format!("; the automatic build failed: {}", build.reason),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    //! The portable status tests of kernel_module_install_test.go
    //! (TestKernelHelperStatusOffersRebuildOnlyAfterOptIn and the status
    //! half of TestKernelHelperModuleBuildComparesLoadedWithInstalled).
    use super::*;

    #[test]
    fn kernel_helper_status_offers_rebuild_only_after_opt_in() {
        const EXECUTABLE: &str = "/opt/veer/veer";
        let base = KernelHelperModuleStatus {
            name: OPTIONAL_KERNEL_MODULE_NAME.into(),
            compiled: true,
            reason: "module is not loaded".into(),
            ..Default::default()
        };
        let install = |others: &[&str], installed: bool| KernelHelperInstall {
            kernel_release: "6.12.74".into(),
            module_installed: installed,
            other_releases: others.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };

        let dormant = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(&[], false));
        assert!(dormant.reason == KERNEL_HELPER_NOT_INSTALLED_REASON && dormant.rebuild_command.is_empty() && !dormant.module_installed, "{dormant:?}");

        let upgraded = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(&["6.12.73"], false));
        assert!(upgraded.reason.contains("running kernel 6.12.74"), "{upgraded:?}");
        assert_eq!(upgraded.rebuild_command, format!("{EXECUTABLE} kfuncs build"));

        let installed = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(&[], true));
        assert!(installed.reason == base.reason && installed.rebuild_command.is_empty(), "{installed:?}");

        let unsupported = with_kernel_helper_install(
            KernelHelperModuleStatus { name: OPTIONAL_KERNEL_MODULE_NAME.into(), ..Default::default() },
            EXECUTABLE,
            &install(&["6.12.73"], false),
        );
        assert!(unsupported.rebuild_command.is_empty(), "{unsupported:?}");
    }

    // A DKMS registration opts the host in on its own, and the reason says
    // what the automatic build is doing.
    #[test]
    fn kernel_helper_status_reports_dkms_and_the_automatic_build() {
        use crate::model::{KernelHelperAutoBuildStatus, KernelHelperDkmsRegistration};
        const EXECUTABLE: &str = "/opt/veer/veer";
        let base = KernelHelperModuleStatus { name: OPTIONAL_KERNEL_MODULE_NAME.into(), compiled: true, reason: "module is not loaded".into(), ..Default::default() };
        let build = |origin: &str, state: &str| KernelHelperAutoBuildStatus {
            kernel_release: "6.12.80".into(),
            origin: origin.into(),
            state: state.into(),
            reason: "kernel headers for 6.12.80 not found".into(),
            ..Default::default()
        };
        let install = |auto: Option<KernelHelperAutoBuildStatus>| KernelHelperInstall {
            kernel_release: "6.12.80".into(),
            dkms: Some(KernelHelperDkmsRegistration { package: "veer_kfuncs".into(), version: "1.3.0-0123abcd".into(), source_dir: "/usr/src/x".into() }),
            auto_build: auto,
            ..Default::default()
        };
        let status = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(None));
        assert!(status.reason == "no veer_kfuncs.ko for running kernel 6.12.80" && status.rebuild_command == "/opt/veer/veer kfuncs build", "{status:?}");
        assert!(status.dkms_version == "1.3.0-0123abcd" && status.auto_build.is_none());
        let status = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(Some(build("boot", "building"))));
        assert!(status.reason.ends_with("; Veer is building it in the background"), "{}", status.reason);
        assert_eq!(status.auto_build.as_deref().map(|b| b.state.as_str()), Some("building"));
        let status = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(Some(build("boot", "failed"))));
        assert!(status.reason.ends_with("; the automatic build failed: kernel headers for 6.12.80 not found"), "{}", status.reason);
        // A DKMS record adds nothing to the reason (the boot build follows).
        let status = with_kernel_helper_install(base.clone(), EXECUTABLE, &install(Some(build("dkms", "checked"))));
        assert_eq!(status.reason, "no veer_kfuncs.ko for running kernel 6.12.80");
        let json = veer_gocompat::json::marshal_string(&status).unwrap();
        assert!(json.contains(r#""dkms_version":"1.3.0-0123abcd","auto_build":{"kernel_release":"6.12.80","origin":"dkms","state":"checked","reason":"#), "{json}");
    }

    #[test]
    fn with_kernel_helper_builds_compares_srcversions() {
        let loaded = KernelHelperModuleBuild { version: "1.2.0".into(), src_version: "0123456789ABCDEF0123456".into() };
        let installed = KernelHelperModuleBuild { version: "1.2.0".into(), src_version: "BCDDF444E260D9124A2007C".into() };
        let path = "/opt/veer/kernel/6.12.74/veer_kfuncs.ko";
        let status = with_kernel_helper_builds(
            KernelHelperModuleStatus { name: OPTIONAL_KERNEL_MODULE_NAME.into(), loaded: true, module_installed: true, ..Default::default() },
            &loaded,
            &installed,
            path,
        );
        assert_eq!(status.loaded_matches_installed.as_deref(), Some(&false));
        assert!(!status.reload_hint.is_empty());
        assert_eq!((status.loaded_src_version.as_str(), status.installed_src_version.as_str()), (loaded.src_version.as_str(), installed.src_version.as_str()));
        let same = with_kernel_helper_builds(KernelHelperModuleStatus::default(), &installed, &installed, path);
        assert_eq!(same.loaded_matches_installed.as_deref(), Some(&true));
        assert!(same.reload_hint.is_empty());
    }

    #[test]
    fn status_json_matches_go() {
        let status = KernelHelperModuleStatus {
            name: OPTIONAL_KERNEL_MODULE_NAME.into(),
            reason: "host was built without Linux veer_kfuncs support".into(),
            ..Default::default()
        };
        assert_eq!(
            veer_gocompat::json::marshal_string(&status).unwrap(),
            r#"{"name":"veer_kfuncs","compiled":false,"loaded":false,"available":false,"reason":"host was built without Linux veer_kfuncs support","module_installed":false}"#
        );
    }

    #[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
    #[test]
    fn disabled_build_reports_no_support() {
        assert!(!OPTIONAL_KERNEL_MODULE_COMPILED);
        assert!(kernel_helper_embedded_source().is_none());
        for status in [
            optional_kernel_module_feature_status(),
            optional_kernel_module_ingress_feature_status(),
            optional_kernel_module_wan_feature_status(),
            optional_kernel_module_bridge_feature_status(),
        ] {
            assert!(!status.available);
            assert_eq!(status.reason, "host was built without Linux veer_kfuncs support");
        }
        let (release, err) = start_optional_kernel_module();
        assert!(err.is_ok());
        release.release();
        let status = optional_kernel_module_runtime_status();
        assert!(!status.compiled && !status.available);
    }
}
