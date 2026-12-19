//! The daemon's build of the optional module after a kernel upgrade
//! (docs/KERNEL.md "Rebuilding automatically after a kernel upgrade").
//! On a host that ran `veer kfuncs dkms install`, a daemon that is ready on
//! a kernel without a module, and with none loaded, builds one in the
//! background at nice 19 and installs it beside the binary. Then it writes
//! the hot restart marker and exits; the service manager starts it again,
//! and the new process loads the module with the kernel state kept and
//! removes the marker once it is ready.
//!
//! Networking never waits for the build: the daemon runs the base dataplane
//! until the module is there.

use std::cell::RefCell;
use std::io::Write;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::kernel_module_install::{
    valid_kernel_release, KernelHelperInstall, AUTO_BUILD_FAILED, AUTO_BUILD_ORIGIN_BOOT,
};

/// How long after the daemon is ready the build starts.
pub const AUTO_BUILD_DELAY: Duration = Duration::from_secs(10);
/// Appended to the hot restart marker's path: an automatic build wrote the
/// marker, so the next daemon removes both once it is ready.
pub const AUTO_BUILD_RESTART_SUFFIX: &str = ".kfuncs-build";
/// The exit status of a daemon that stops to load the module it built:
/// not 0, so a unit that restarts only on failure brings it back too.
pub const AUTO_BUILD_RESTART_EXIT_CODE: i32 = 75;
/// How much of a failed build's output the record keeps.
pub const AUTO_BUILD_OUTPUT_TAIL: usize = 4096;

static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Whether the daemon is stopping to load the module it built.
pub fn restart_requested() -> bool {
    RESTART_REQUESTED.load(Ordering::SeqCst)
}

/// What the daemon does about the module once it is ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoBuildPlan {
    Nothing,
    /// No build, with the line the log gets.
    Skip(String),
    Build,
}

/// The decision: `source` is the short digest of the embedded module source
/// (None without one), `loaded` whether a veer_kfuncs module is loaded,
/// `headers_present` whether the running kernel's build tree is there.
///
/// A boot build that failed for this source on this kernel is not tried at
/// every start again, unless it failed for want of headers that are there
/// now. DKMS records (built without BTF, or failed while the kernel was
/// being installed) never hold it back.
pub fn plan_auto_build(source: Option<&str>, install: &KernelHelperInstall, loaded: bool, headers_present: bool) -> AutoBuildPlan {
    let Some(source) = source else { return AutoBuildPlan::Nothing };
    if install.dkms.is_none() || install.module_installed || loaded || !valid_kernel_release(&install.kernel_release) {
        return AutoBuildPlan::Nothing;
    }
    if let Some(previous) = &install.auto_build {
        if previous.origin == AUTO_BUILD_ORIGIN_BOOT
            && previous.state == AUTO_BUILD_FAILED
            && previous.source == source
            && !(previous.headers_missing && headers_present)
        {
            return AutoBuildPlan::Skip(format!(
                "the automatic build for kernel {} failed before: {}; `veer kfuncs build` tries again",
                install.kernel_release, previous.reason
            ));
        }
    }
    AutoBuildPlan::Build
}

/// Collects a build's stdout and stderr in arrival order.
#[derive(Clone, Default)]
pub struct BuildOutput(Rc<RefCell<Vec<u8>>>);

impl Write for BuildOutput {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut buf = self.0.borrow_mut();
        buf.extend_from_slice(data);
        // Keep it bounded: only the end is ever shown.
        if buf.len() > 4 * AUTO_BUILD_OUTPUT_TAIL {
            let cut = buf.len() - AUTO_BUILD_OUTPUT_TAIL;
            buf.drain(..cut);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl BuildOutput {
    /// The last [`AUTO_BUILD_OUTPUT_TAIL`] bytes, from a line start when
    /// cut, trimmed.
    pub fn tail(&self) -> String {
        let buf = self.0.borrow();
        let mut start = buf.len().saturating_sub(AUTO_BUILD_OUTPUT_TAIL);
        if start > 0 {
            if let Some(newline) = buf[start..].iter().position(|&b| b == b'\n') {
                start += newline + 1;
            }
        }
        String::from_utf8_lossy(&buf[start..]).trim().to_string()
    }
}

#[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
mod linux {
    use super::*;
    use veer_gocompat::{filepath, log};

    use crate::kernel_module_install::{
        build_kernel_helper_module, current_kernel_helper_install, default_kernel_helper_build_system, kernel_helper_default_kdir,
        kernel_helper_module_path, kernel_helper_record_time, kernel_helper_regular_file, kernel_helper_source_short_digest,
        loaded_kernel_helper_module_build, write_kernel_helper_auto_build, KernelHelperBuildOptions, AUTO_BUILD_BUILDING, AUTO_BUILD_BUILT,
        AUTO_BUILD_QUEUED, KERNEL_HELPER_SYS_MODULE_DIR,
    };
    use crate::kernel_runtime_hotrestart_linux::kernel_hot_restart_marker_path;
    use crate::model::KernelHelperAutoBuildStatus;

    fn headers_present(release: &str) -> bool {
        std::fs::metadata(filepath::join(&[&kernel_helper_default_kdir(release), "Makefile"])).is_ok()
    }

    fn record(install_dir: &str, status: &KernelHelperAutoBuildStatus) {
        if let Err(err) = write_kernel_helper_auto_build(install_dir, status) {
            log::printf!("optional kernel module: record the automatic build: {err:#}");
        }
    }

    /// Called once the daemon is ready.
    pub fn start_after_ready() {
        finish_auto_build_restart();
        let Some(source) = crate::kernel_module_status::kernel_helper_embedded_source() else { return };
        let Some((executable, install)) = current_kernel_helper_install() else { return };
        let loaded = loaded_kernel_helper_module_build(KERNEL_HELPER_SYS_MODULE_DIR).is_some();
        let release = install.kernel_release.clone();
        let short = kernel_helper_source_short_digest(source);
        match plan_auto_build(Some(&short), &install, loaded, headers_present(&release)) {
            AutoBuildPlan::Nothing => {}
            AutoBuildPlan::Skip(line) => log::printf!("optional kernel module: {line}"),
            AutoBuildPlan::Build => {
                let install_dir = filepath::dir(&executable);
                record(
                    &install_dir,
                    &KernelHelperAutoBuildStatus {
                        kernel_release: release.clone(),
                        origin: AUTO_BUILD_ORIGIN_BOOT.to_string(),
                        state: AUTO_BUILD_QUEUED.to_string(),
                        source: short.clone(),
                        ..Default::default()
                    },
                );
                log::printf!(
                    "optional kernel module: no module for kernel {release}; building it in the background in {} s",
                    AUTO_BUILD_DELAY.as_secs()
                );
                let spawned = std::thread::Builder::new().name("veer-kfuncs-build".to_string()).spawn(move || run_auto_build(install_dir, release, short));
                if let Err(err) = spawned {
                    log::printf!("optional kernel module: start the automatic build: {err}");
                }
            }
        }
    }

    fn run_auto_build(install_dir: String, release: String, source: String) {
        std::thread::sleep(AUTO_BUILD_DELAY);
        // Per thread on Linux; the build's processes inherit it.
        let _ = rustix::process::setpriority_process(Some(rustix::thread::gettid()), 19);
        let mut status = KernelHelperAutoBuildStatus {
            kernel_release: release.clone(),
            origin: AUTO_BUILD_ORIGIN_BOOT.to_string(),
            state: AUTO_BUILD_BUILDING.to_string(),
            source,
            started_at: kernel_helper_record_time(),
            ..Default::default()
        };
        record(&install_dir, &status);
        let began = std::time::Instant::now();
        let output = BuildOutput::default();
        let result = build_kernel_helper_module(
            &KernelHelperBuildOptions { install_dir: install_dir.clone(), ..Default::default() },
            &default_kernel_helper_build_system(),
            &mut output.clone(),
            &mut output.clone(),
        );
        let seconds = began.elapsed().as_secs_f64();
        status.finished_at = kernel_helper_record_time();
        if let Err(err) = result {
            status.state = AUTO_BUILD_FAILED.to_string();
            status.reason = format!("{err:#}");
            status.headers_missing = !headers_present(&release);
            status.output = output.tail();
            record(&install_dir, &status);
            log::printf!("optional kernel module: the automatic build for kernel {release} failed after {seconds:.1} s: {err:#}");
            return;
        }
        if !kernel_helper_regular_file(&kernel_helper_module_path(&install_dir, &release)) {
            status.state = AUTO_BUILD_FAILED.to_string();
            status.reason = "the build left no module".to_string();
            status.output = output.tail();
            record(&install_dir, &status);
            log::printf!("optional kernel module: the automatic build for kernel {release} left no module");
            return;
        }
        status.state = AUTO_BUILD_BUILT.to_string();
        record(&install_dir, &status);
        log::printf!("optional kernel module: built for kernel {release} in {seconds:.1} s");
        request_hot_restart();
    }

    /// Writes the marker (and the note that this build wrote it) and stops
    /// the daemon the way SIGTERM does; the service manager starts it again.
    fn request_hot_restart() {
        let marker = kernel_hot_restart_marker_path();
        if marker.is_empty() {
            log::printf!("optional kernel module: no hot restart marker is configured (VEER_HOT_RESTART_MARKER); restart Veer to load the module");
            return;
        }
        // A service deployed before any module was installed lacks the
        // capability (deploy.sh grants it): a restart would not load it.
        let can_load = rustix::thread::capabilities(None)
            .map(|caps| caps.effective.contains(rustix::thread::CapabilitySet::SYS_MODULE))
            .unwrap_or(true);
        if !can_load {
            log::printf!(
                "optional kernel module: this service may not load modules (no CAP_SYS_MODULE); deploy Veer again (deploy.sh) to grant it, and the module loads at the next start"
            );
            return;
        }
        let companion = format!("{marker}{AUTO_BUILD_RESTART_SUFFIX}");
        if let Err(err) = std::fs::write(&companion, b"").and_then(|()| std::fs::write(&marker, b"")) {
            let _ = std::fs::remove_file(&companion);
            log::printf!("optional kernel module: write the hot restart marker {marker}: {err}; restart Veer to load the module");
            return;
        }
        RESTART_REQUESTED.store(true, Ordering::SeqCst);
        log::printf!(
            "optional kernel module: hot restart to load it (exit status {AUTO_BUILD_RESTART_EXIT_CODE}, the service manager starts Veer again)"
        );
        let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM);
    }

    /// The daemon an automatic build restarted: the marker was for this
    /// start only.
    fn finish_auto_build_restart() {
        let marker = kernel_hot_restart_marker_path();
        if marker.is_empty() {
            return;
        }
        let companion = format!("{marker}{AUTO_BUILD_RESTART_SUFFIX}");
        if std::fs::symlink_metadata(&companion).is_err() {
            return;
        }
        let _ = std::fs::remove_file(&marker);
        let _ = std::fs::remove_file(&companion);
        let feature = crate::kernel_module_status::optional_kernel_module_feature_status();
        if feature.available {
            log::printf!("optional kernel module: loaded by the hot restart after the automatic build");
        } else {
            log::printf!("optional kernel module: still unavailable after the hot restart for the automatic build: {}", feature.reason);
        }
    }
}

/// Called once the daemon is ready: finishes the hot restart an automatic
/// build asked for, and starts one when the running kernel needs it.
#[cfg(all(target_os = "linux", feature = "veer_kfuncs"))]
pub fn start_after_ready() {
    linux::start_after_ready();
}

/// Without the embedded module source there is nothing to build.
#[cfg(not(all(target_os = "linux", feature = "veer_kfuncs")))]
pub fn start_after_ready() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel_module_install::{AUTO_BUILD_CHECKED, AUTO_BUILD_ORIGIN_DKMS};
    use crate::model::{KernelHelperAutoBuildStatus, KernelHelperDkmsRegistration};

    fn install(dkms: bool, installed: bool, previous: Option<KernelHelperAutoBuildStatus>) -> KernelHelperInstall {
        KernelHelperInstall {
            kernel_release: "6.12.80".into(),
            module_installed: installed,
            dkms: dkms.then(|| KernelHelperDkmsRegistration { package: "veer_kfuncs".into(), version: "1.3.0-0123abcd".into(), source_dir: "/usr/src/x".into() }),
            auto_build: previous,
            ..Default::default()
        }
    }

    fn failed(source: &str, headers_missing: bool) -> KernelHelperAutoBuildStatus {
        KernelHelperAutoBuildStatus {
            kernel_release: "6.12.80".into(),
            origin: AUTO_BUILD_ORIGIN_BOOT.into(),
            state: AUTO_BUILD_FAILED.into(),
            reason: "build module: exit status 2".into(),
            source: source.into(),
            headers_missing,
            ..Default::default()
        }
    }

    #[test]
    fn builds_only_when_turned_on_and_missing() {
        let src = Some("0123abcd");
        assert_eq!(plan_auto_build(src, &install(true, false, None), false, true), AutoBuildPlan::Build);
        assert_eq!(plan_auto_build(None, &install(true, false, None), false, true), AutoBuildPlan::Nothing, "no embedded source");
        assert_eq!(plan_auto_build(src, &install(false, false, None), false, true), AutoBuildPlan::Nothing, "not turned on");
        assert_eq!(plan_auto_build(src, &install(true, true, None), false, true), AutoBuildPlan::Nothing, "installed");
        assert_eq!(plan_auto_build(src, &install(true, false, None), true, true), AutoBuildPlan::Nothing, "a module is loaded");
        let mut bad = install(true, false, None);
        bad.kernel_release = "../x".into();
        assert_eq!(plan_auto_build(src, &bad, false, true), AutoBuildPlan::Nothing);
        // No headers now: still a build, whose failure says so.
        assert_eq!(plan_auto_build(src, &install(true, false, None), false, false), AutoBuildPlan::Build);
    }

    #[test]
    fn a_failed_boot_build_is_not_repeated_at_every_start() {
        let src = Some("0123abcd");
        let plan = plan_auto_build(src, &install(true, false, Some(failed("0123abcd", false))), false, true);
        let AutoBuildPlan::Skip(line) = plan else { panic!("{plan:?}") };
        assert!(line.contains("6.12.80") && line.contains("exit status 2") && line.contains("veer kfuncs build"), "{line}");
        // Other source (Veer updated), or headers installed since: again.
        assert_eq!(plan_auto_build(src, &install(true, false, Some(failed("ffffffff", false))), false, true), AutoBuildPlan::Build);
        assert_eq!(plan_auto_build(src, &install(true, false, Some(failed("0123abcd", true))), false, true), AutoBuildPlan::Build);
        assert!(matches!(plan_auto_build(src, &install(true, false, Some(failed("0123abcd", true))), false, false), AutoBuildPlan::Skip(_)));
        // A build interrupted (queued, building) or a DKMS record: again.
        for (origin, state) in [(AUTO_BUILD_ORIGIN_BOOT, "queued"), (AUTO_BUILD_ORIGIN_BOOT, "building"), (AUTO_BUILD_ORIGIN_DKMS, AUTO_BUILD_FAILED), (AUTO_BUILD_ORIGIN_DKMS, AUTO_BUILD_CHECKED)] {
            let mut previous = failed("0123abcd", false);
            previous.origin = origin.into();
            previous.state = state.into();
            assert_eq!(plan_auto_build(src, &install(true, false, Some(previous)), false, true), AutoBuildPlan::Build, "{origin} {state}");
        }
    }

    #[test]
    fn the_output_keeps_its_end() {
        let out = BuildOutput::default();
        let (mut a, mut b) = (out.clone(), out.clone());
        a.write_all(b"building\n").unwrap();
        b.write_all(b"error: one\n").unwrap();
        assert_eq!(out.tail(), "building\nerror: one");
        for i in 0..2000 {
            writeln!(a, "line {i}").unwrap();
        }
        let tail = out.tail();
        assert!(tail.len() <= AUTO_BUILD_OUTPUT_TAIL && tail.starts_with("line ") && tail.ends_with("line 1999"), "{}", &tail[..40]);
        assert!(out.0.borrow().len() <= 4 * AUTO_BUILD_OUTPUT_TAIL);
    }
}
