//! Port of internal/app/plugin_host_sandbox_other.go and
//! plugin_host_sandbox_windows.go, with the platform-neutral entry points:
//! on Linux the cgroup v2 limits of plugin_host_sandbox_linux.rs, elsewhere
//! no limits.
//!
//! Go deviation: Go's Windows build put each process in a job object
//! (memory and process-count limits). Native plugin workers and managed
//! processes never start off Linux (their spawn reports the platform as
//! unsupported first), so the Rust build uses the no-limit behaviour of
//! the other platforms there too; only the RSS error names Windows as Go's
//! did.

use crate::model::Config;

#[cfg(target_os = "linux")]
pub use crate::plugin_host_sandbox_linux::{
    attach_plugin_host_resource_limits, cleanup_orphan_plugin_host_cgroups, plugin_host_cgroup_root_path, plugin_host_process_rss,
    prepare_plugin_host_resource_limit_root, PluginHostCgroupCleanup, PLUGIN_HOST_PROCESS_RSS_MAX,
};

#[cfg(not(target_os = "linux"))]
pub use other::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use anyhow::{anyhow, Result};

    use super::PluginHostResourceLimits;

    /// Go `pluginHostProcessRSSMax` (plugin_host_sandbox_windows.go).
    pub const PLUGIN_HOST_PROCESS_RSS_MAX: u64 = 224 << 20;

    /// Nothing to clean up without limits.
    #[derive(Debug, Clone, Default)]
    pub struct PluginHostCgroupCleanup;

    impl PluginHostCgroupCleanup {
        pub fn run(&self) {}
    }

    /// Go `preparePluginHostResourceLimitRoot`: nothing to prepare.
    pub fn prepare_plugin_host_resource_limit_root() -> Result<()> {
        Ok(())
    }

    /// Go `attachPluginHostResourceLimits`: no limits.
    pub fn attach_plugin_host_resource_limits(_pid: i64, _plugin_id: &str, _limits: &PluginHostResourceLimits) -> Result<(PluginHostCgroupCleanup, String)> {
        Ok((PluginHostCgroupCleanup, String::new()))
    }

    /// Go `pluginHostProcessRSS`.
    pub fn plugin_host_process_rss(_pid: i64) -> Result<u64> {
        if cfg!(windows) {
            return Err(anyhow!("plugin host RSS monitoring is unavailable on windows"));
        }
        Err(anyhow!("plugin host RSS monitoring is unavailable"))
    }
}

/// Go `pluginHostResourceLimits` (plugin_resource_limits.go,
/// RIIR-NEEDS(3c-8), faithful): the cgroup limits of one plugin process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginHostResourceLimits {
    pub memory_bytes: i64,
    pub global_memory_bytes: i64,
    pub process_rss_bytes: u64,
    pub pids: i64,
    pub global_pids: i64,
    pub cpu_percent: i64,
}

/// Go `pluginHostResourceLimitsFromConfig` (plugin_resource_limits.go,
/// RIIR-NEEDS(3c-8), faithful).
pub fn plugin_host_resource_limits_from_config(cfg: Option<&Config>) -> PluginHostResourceLimits {
    let limits = crate::plugin_resource_limits::plugin_resource_limits_from_config(cfg);
    PluginHostResourceLimits {
        memory_bytes: limits.control_memory_bytes,
        global_memory_bytes: limits.global_control_memory_bytes,
        process_rss_bytes: limits.control_process_memory_bytes,
        pids: limits.control_pids,
        global_pids: limits.global_control_pids,
        cpu_percent: limits.control_cpu_percent,
    }
}
