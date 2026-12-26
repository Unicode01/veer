//! Port of internal/app/userspace_limits_linux.go and
//! userspace_limits_other.go: the per-process listener and TCP budget,
//! from the open file limit, which the panel's listener uses too; and the Go runtime's start-up raise of that
//! limit, which the worker processes do themselves here
//! ([`raise_open_file_limit`]).

/// Go `userspaceListenerLimit`: min(1024, RLIMIT_NOFILE soft / 8), at least
/// 1.
#[cfg(target_os = "linux")]
pub fn userspace_listener_limit() -> i64 {
    match rustix::process::getrlimit(rustix::process::Resource::Nofile).current {
        Some(cur) if cur / 8 < 1024 => {
            if cur < 8 {
                1
            } else {
                (cur / 8) as i64
            }
        }
        _ => 1024,
    }
}

/// Go `userspaceListenerLimit` on other systems.
#[cfg(not(target_os = "linux"))]
pub fn userspace_listener_limit() -> i64 {
    1024
}

/// What the Go runtime does at start-up (os package init, Go >= 1.19):
/// raise the RLIMIT_NOFILE soft limit to the hard limit, so the listener
/// and TCP budgets see the hard limit. Errors are ignored, as in Go. Call
/// it before the first budget is read.
#[cfg(target_os = "linux")]
pub fn raise_open_file_limit() {
    use rustix::process::{getrlimit, setrlimit, Resource};
    let mut limit = getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        limit.current = limit.maximum;
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

/// [`raise_open_file_limit`] on other systems: nothing.
#[cfg(not(target_os = "linux"))]
pub fn raise_open_file_limit() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listener_limit_is_bounded() {
        raise_open_file_limit();
        let limit = userspace_listener_limit();
        assert!((1..=1024).contains(&limit), "limit {limit}");
    }
}
