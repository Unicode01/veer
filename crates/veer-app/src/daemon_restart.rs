//! The daemon stopping so that its service manager starts it again (not in
//! Go): after a full restore was staged, which the next start applies
//! before anything is open (no hot restart marker is written, so the next
//! start takes over no kernel state), and when the Settings page asks for
//! it after a change of config.json (a hot restart where deploy.sh set one
//! up: the dataplane forwards through it).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static REQUESTED: AtomicBool = AtomicBool::new(false);
static HOT: AtomicBool = AtomicBool::new(false);

/// Beside the hot restart marker: the Settings page wrote the marker, and
/// the start it was for removes both ([`finish_settings_restart`]).
pub const SETTINGS_RESTART_SUFFIX: &str = ".settings";

/// The hot restart marker of this service ("" without one).
fn marker_path() -> String {
    #[cfg(target_os = "linux")]
    return crate::kernel_runtime_hotrestart_linux::kernel_hot_restart_marker_path();
    #[cfg(not(target_os = "linux"))]
    String::new()
}

/// Whether the daemon is stopping to be started again.
pub fn restart_requested() -> bool {
    REQUESTED.load(Ordering::SeqCst)
}

/// The service manager that brings this process back when it exits:
/// `systemd` or `openrc`, None without one (started by hand).
pub fn service_manager() -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    {
        let set = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let parent = rustix::process::getppid().map_or(0, |pid| pid.as_raw_nonzero().get());
        if set("SYSTEMD_EXEC_PID").is_some_and(|pid| pid == std::process::id().to_string()) || (set("INVOCATION_ID").is_some() && parent == 1) {
            return Some("systemd");
        }
        // The kernel keeps 15 bytes of a process name.
        let supervised = || std::fs::read_to_string(format!("/proc/{parent}/comm")).is_ok_and(|comm| comm.trim_end() == "supervise-daemo");
        if set("RC_SVCNAME").is_some() && supervised() {
            return Some("openrc");
        }
    }
    None
}

/// Ends the daemon after `delay` (the answer to the request that asked for
/// it still goes out). False, and nothing happens, without a service
/// manager.
pub fn request_restart(delay: Duration) -> bool {
    if service_manager().is_none() {
        return false;
    }
    stop_after(delay);
    true
}

/// Whether a restart can keep the dataplane forwarding: the service has a
/// hot restart marker (deploy.sh sets VEER_HOT_RESTART_MARKER).
pub fn hot_restart_available() -> bool {
    !marker_path().is_empty()
}

/// Ends the daemon after `delay` to start it again, as a hot restart when
/// `hot` and the service has a marker. "hot" or "cold", None (and nothing
/// happens) without a service manager.
pub fn request_settings_restart(delay: Duration, hot: bool) -> Option<&'static str> {
    service_manager()?;
    let mut kind = "cold";
    if hot && hot_restart_available() && !REQUESTED.load(Ordering::SeqCst) {
        let marker = marker_path();
        let companion = format!("{marker}{SETTINGS_RESTART_SUFFIX}");
        match std::fs::write(&companion, b"").and_then(|()| std::fs::write(&marker, b"")) {
            Ok(()) => {
                HOT.store(true, Ordering::SeqCst);
                kind = "hot";
            }
            Err(err) => {
                let _ = std::fs::remove_file(&companion);
                veer_gocompat::log::printf!("settings: write the hot restart marker {marker}: {err}; restarting without it");
            }
        }
    }
    stop_after(delay);
    Some(kind)
}

/// Whether the restart under way is a hot one.
pub fn hot_restart_requested() -> bool {
    HOT.load(Ordering::SeqCst)
}

/// Called once the daemon is ready: the hot restart the Settings page asked
/// for is done, so its marker goes (a later stop takes the dataplane down
/// as usual).
pub fn finish_settings_restart() {
    let marker = marker_path();
    if marker.is_empty() {
        return;
    }
    let companion = format!("{marker}{SETTINGS_RESTART_SUFFIX}");
    if std::fs::symlink_metadata(&companion).is_err() {
        return;
    }
    let _ = std::fs::remove_file(&marker);
    let _ = std::fs::remove_file(&companion);
    veer_gocompat::log::printf!("settings: hot restart done");
}

fn stop_after(delay: Duration) {
    if !REQUESTED.swap(true, Ordering::SeqCst) {
        #[cfg(unix)]
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM);
        });
        #[cfg(not(unix))]
        let _ = delay;
    }
}
