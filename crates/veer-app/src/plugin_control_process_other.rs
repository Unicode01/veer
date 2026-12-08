//! Port of internal/app/plugin_control_process_other.go: managed processes
//! are Linux-only (the plugin API refuses them elsewhere); the directory
//! helpers stay usable for the binary store.

use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::plugin_control_process::{PluginManagedProcess, PluginProcessRequest, RunCleanup};
use crate::plugin_process_keeper::PluginKeeperRun;

/// Go `os.MkdirTemp(dir, prefix)`.
pub fn mkdir_temp(dir: &str, prefix: &str) -> Result<String> {
    std::fs::create_dir_all(dir)?;
    for _ in 0..10000 {
        let mut raw = [0u8; 4];
        crate::plugin_control_runtime::pending::fill_random(&mut raw)?;
        let path = std::path::Path::new(dir).join(format!("{prefix}{}", u32::from_le_bytes(raw)));
        match std::fs::create_dir(&path) {
            Ok(()) => return Ok(path.to_string_lossy().into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(anyhow!("mkdirtemp {dir}: too many attempts"))
}

/// Go `os.CreateTemp(dir, prefix + "*")`.
pub fn create_temp_file(dir: &str, prefix: &str) -> Result<String> {
    for _ in 0..10000 {
        let mut raw = [0u8; 4];
        crate::plugin_control_runtime::pending::fill_random(&mut raw)?;
        let path = std::path::Path::new(dir).join(format!("{prefix}{}", u32::from_le_bytes(raw)));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => return Ok(path.to_string_lossy().into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Err(anyhow!("createtemp {dir}: too many attempts"))
}

/// Go `newPluginManagedProcessDirectory`.
pub fn new_plugin_managed_process_directory() -> Result<String> {
    mkdir_temp(&std::env::temp_dir().to_string_lossy(), "veer-plugin-process-")
}

/// Go `cleanupPluginBinaryStages`.
pub fn cleanup_plugin_binary_stages(root: &str) -> Result<()> {
    std::fs::create_dir_all(root)?;
    Ok(())
}

impl PluginManagedProcess {
    /// Go `launch`.
    pub fn launch(self: &Arc<Self>, _req: &PluginProcessRequest, _dir: &str) -> Result<(Arc<PluginKeeperRun>, RunCleanup)> {
        Err(anyhow!("managed processes require Linux"))
    }
}

impl crate::plugin_control_process::PluginProcessRegistry {
    /// Go `adoptHandedOffProcesses` (nothing to adopt off Linux).
    pub fn adopt_handed_off_processes(&self) {}
}

/// Go `pluginProcessHandoff` (none off Linux).
pub struct PluginProcessHandoff;

impl PluginProcessHandoff {
    /// Go `finalize`.
    pub fn finalize(&self) -> Result<()> {
        Ok(())
    }
}

/// No cgroups off Linux.
pub fn release_plugin_host_cgroup_controllers() -> Result<()> {
    Ok(())
}

/// Go `handOffPluginProcesses`.
pub fn hand_off_plugin_processes(_rt: &dyn crate::plugin_control_runtime::PluginControlRuntime) -> Option<PluginProcessHandoff> {
    None
}
