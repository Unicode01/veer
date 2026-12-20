//! The daemon stopping so that its service manager starts it again (not in
//! Go): after a full restore was staged, which the next start applies
//! before anything is open. No hot restart marker is written, so the next
//! start takes over no kernel state.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static REQUESTED: AtomicBool = AtomicBool::new(false);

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
    if !REQUESTED.swap(true, Ordering::SeqCst) {
        #[cfg(unix)]
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM);
        });
        #[cfg(not(unix))]
        let _ = delay;
    }
    true
}
