//! Port of internal/app/host_summary.go.

use crate::model::HostSummary;

/// Go `runtime.GOOS` for the build target.
pub const GOOS: &str = if cfg!(target_os = "linux") {
    "linux"
} else if cfg!(target_os = "windows") {
    "windows"
} else if cfg!(target_os = "macos") {
    "darwin"
} else {
    std::env::consts::OS
};

/// Go `runtime.GOARCH` for the build target.
pub const GOARCH: &str = if cfg!(target_arch = "x86_64") {
    "amd64"
} else if cfg!(target_arch = "aarch64") {
    "arm64"
} else if cfg!(target_arch = "x86") {
    "386"
} else if cfg!(target_arch = "arm") {
    "arm"
} else {
    std::env::consts::ARCH
};

/// Go `currentHostSummary`. Host metadata is best effort: unavailable
/// platform fields are omitted.
pub fn current_host_summary() -> HostSummary {
    let mut host = HostSummary { name: hostname(), os: GOOS.to_string(), arch: GOARCH.to_string(), ..Default::default() };
    if GOOS == "linux" {
        if let Ok(data) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            host.kernel_release = crate::config::go_trim_space(&data).to_string();
        }
        if let Ok(data) = std::fs::read_to_string("/proc/uptime") {
            if let Some(first) = data.split_whitespace().next() {
                if let Ok(seconds) = first.parse::<f64>() {
                    if seconds >= 0.0 {
                        host.uptime_seconds = Some(Box::new(seconds));
                    }
                }
            }
        }
    }
    host
}

/// Go `os.Hostname()` with its error dropped (the caller ignores it): on
/// Linux the kernel's hostname as /proc/sys/kernel/hostname shows it.
fn hostname() -> String {
    if cfg!(target_os = "linux") {
        if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
            return name.trim_end_matches('\n').to_string();
        }
    }
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default()
}
