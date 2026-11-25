//! Port of internal/app/process_security_linux.go and
//! process_security_other.go.

/// Go `applySecureProcessUmask`: files the daemon creates are private to
/// its user (umask 077). Process-wide.
#[cfg(target_os = "linux")]
pub fn apply_secure_process_umask() {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

/// Go `applySecureProcessUmask` on other systems: nothing.
#[cfg(not(target_os = "linux"))]
pub fn apply_secure_process_umask() {}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn umask_becomes_077() {
        let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        apply_secure_process_umask();
        let applied = rustix::process::umask(previous);
        assert_eq!(applied.as_raw_mode() & 0o777, 0o077);
    }
}
