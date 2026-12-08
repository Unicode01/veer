//! Port of internal/procrun (procattr_linux.go, procattr_other.go).

use std::process::Command;

/// Go `SetSysProcAttr`: on Linux the child starts in a process group of its
/// own (Setpgid), so signals sent to the daemon's group (a terminal's
/// Ctrl-C, systemd's KillMode) do not reach it. For a tokio command pass
/// `cmd.as_std_mut()`.
#[cfg(target_os = "linux")]
pub fn set_sys_proc_attr(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

/// Go `SetSysProcAttr` on other systems: nothing.
#[cfg(not(target_os = "linux"))]
pub fn set_sys_proc_attr(_cmd: &mut Command) {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn child_leads_its_own_process_group() {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("5");
        set_sys_proc_attr(&mut cmd);
        let mut child = cmd.spawn().expect("spawn sleep");
        let pid = child.id() as libc::pid_t;
        // SAFETY: getpgid of our own child.
        let pgid = unsafe { libc::getpgid(pid) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(pgid, pid);
        // SAFETY: getpgrp has no arguments.
        assert_ne!(pgid, unsafe { libc::getpgrp() });
    }
}
