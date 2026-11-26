//! Port of internal/app/plugin_native_worker_embed.go: the plugin worker
//! built into this binary (build.rs embeds
//! internal/app/pluginworker/<triple>/veer-plugin-worker, as Go's
//! `//go:embed pluginworker` did) and how it is made executable: an
//! anonymous sealed memory file where the kernel allows executing one,
//! otherwise a file in the first directory that allows executing programs.

use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};

use crate::gosync::Mutex;
use crate::plugin_native_manifest::plugin_native_host_triple;

#[cfg(target_os = "linux")]
use crate::plugin_native_worker_linux as platform;
#[cfg(not(target_os = "linux"))]
use crate::plugin_native_worker_other as platform;

include!(concat!(env!("OUT_DIR"), "/plugin_native_workers.rs"));

/// The embedded worker for `triple` (Go `fs.ReadFile(embeddedPluginNativeWorkers,
/// "pluginworker/<triple>/veer-plugin-worker")`).
pub fn embedded_plugin_native_worker(triple: &str) -> Option<&'static [u8]> {
    EMBEDDED_PLUGIN_NATIVE_WORKERS.iter().find(|(name, _)| *name == triple).map(|(_, data)| *data)
}

/// Whether this binary carries a worker for `triple` (Go's `fs.Stat` of the
/// embedded file in pluginNativeWorkerShipped).
pub fn plugin_native_embedded_worker_exists(triple: &str) -> bool {
    embedded_plugin_native_worker(triple).is_some()
}

/// Go `embeddedPluginNativeWorkerOnce`: the path of the extracted worker;
/// a memory file's descriptor stays open for the life of the process.
#[derive(Default)]
struct Extracted {
    path: String,
    #[allow(dead_code)]
    memfd: Option<platform::PluginNativeMemfd>,
}

fn extracted() -> &'static Mutex<Extracted> {
    static EXTRACTED: OnceLock<Mutex<Extracted>> = OnceLock::new();
    EXTRACTED.get_or_init(Mutex::default)
}

/// Why the embedded worker could not be extracted: Go's `os.ErrNotExist`
/// (no worker for the host in this binary) or another error.
#[derive(Debug)]
pub enum ExtractError {
    NotExist,
    Failed(anyhow::Error),
}

/// Go `extractEmbeddedPluginNativeWorker`: makes the embedded worker for
/// this host executable once and returns the path to run.
pub fn extract_embedded_plugin_native_worker() -> std::result::Result<String, ExtractError> {
    let triple = plugin_native_host_triple();
    if triple.is_empty() {
        return Err(ExtractError::NotExist);
    }
    let Some(data) = embedded_plugin_native_worker(triple) else { return Err(ExtractError::NotExist) };
    let mut state = extracted().lock();
    if !state.path.is_empty() {
        return Ok(state.path.clone());
    }
    if let Ok((path, fd)) = platform::plugin_native_memfd_executable(data) {
        state.path = path.clone();
        state.memfd = Some(fd);
        return Ok(path);
    }
    let sum: [u8; 32] = Sha256::digest(data).into();
    let mut last: Option<anyhow::Error> = None;
    for dir in plugin_native_worker_file_dirs() {
        match write_plugin_native_worker_file(&dir, data, &sum) {
            Ok(path) => {
                state.path = path.clone();
                return Ok(path);
            }
            Err(err) => last = Some(err),
        }
    }
    let last = last.unwrap_or_else(|| anyhow!("no directory"));
    // Go wrapped the last error with %w: a not-exist cause still reads as
    // os.ErrNotExist to the caller.
    if error_is_not_exist(&last) {
        return Err(ExtractError::NotExist);
    }
    Err(ExtractError::Failed(anyhow!("install plugin worker: {last:#}")))
}

/// Go `errors.Is(err, os.ErrNotExist)` for the errors of this module.
fn error_is_not_exist(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<veer_gocompat::os::PathError>().is_some_and(|path| path.is_not_exist())
            || cause.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Go `writePluginNativeWorkerFile`: `<dir>/veer-plugin-worker-<sha256[:8]>`
/// (rewritten when its content differs), which must be executable.
pub fn write_plugin_native_worker_file(dir: &str, data: &[u8], sum: &[u8; 32]) -> Result<String> {
    veer_gocompat::os::mkdir_all(dir, 0o700)?;
    let hex: String = sum[..8].iter().map(|byte| format!("{byte:02x}")).collect();
    let path = veer_gocompat::filepath::join(&[dir, &format!("veer-plugin-worker-{hex}")]);
    let current = std::fs::read(&path).ok().map(|existing| <[u8; 32]>::from(Sha256::digest(existing)));
    if current.as_ref() != Some(sum) {
        let temporary = format!("{path}.tmp");
        write_executable(&temporary, data).map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("open", &temporary, err)))?;
        if let Err(err) = std::fs::rename(&temporary, &path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(anyhow::Error::new(veer_gocompat::os::LinkError::new("rename", &temporary, &path, err)));
        }
    }
    if !platform::plugin_native_path_executable(&path) {
        return Err(anyhow!("{dir} is on a filesystem that does not allow executing programs"));
    }
    Ok(path)
}

/// Go `os.WriteFile(path, data, 0o700)`.
fn write_executable(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o700);
    }
    let mut file = options.open(path)?;
    file.write_all(data)
}

/// Go `pluginNativeWorkerFileDirs`: next to veer, then the state and the
/// temporary directory.
pub fn plugin_native_worker_file_dirs() -> Vec<String> {
    let mut dirs = Vec::with_capacity(3);
    if let Ok(executable) = std::env::current_exe() {
        let executable = executable.to_string_lossy().into_owned();
        dirs.push(veer_gocompat::filepath::join(&[&veer_gocompat::filepath::dir(&executable), ".veer-plugin-worker"]));
    }
    dirs.push("/var/lib/veer/plugin-worker".to_string());
    dirs.push(veer_gocompat::filepath::join(&[&go_temp_dir(), "veer-plugin-worker"]));
    dirs
}

/// Go `os.TempDir()` on Unix: `$TMPDIR`, else /tmp.
pub fn go_temp_dir() -> String {
    match std::env::var("TMPDIR") {
        Ok(dir) if !dir.is_empty() => dir,
        _ if cfg!(unix) => "/tmp".to_string(),
        _ => std::env::temp_dir().to_string_lossy().into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_files_are_written_once_and_checked() {
        let dir = crate::db::test_support::TempDir::new();
        let root = dir.join("workers");
        let data = b"#!/bin/sh\nexit 0\n";
        let sum: [u8; 32] = Sha256::digest(data).into();
        let result = write_plugin_native_worker_file(&root, data, &sum);
        let name = format!("veer-plugin-worker-{}", sum[..8].iter().map(|b| format!("{b:02x}")).collect::<String>());
        let path = veer_gocompat::filepath::join(&[&root, &name]);
        assert_eq!(std::fs::read(&path).unwrap(), data);
        if cfg!(target_os = "linux") {
            assert_eq!(result.unwrap(), path);
        } else {
            assert_eq!(format!("{:#}", result.unwrap_err()), format!("{root} is on a filesystem that does not allow executing programs"));
        }
        // A stale file of the same name is replaced.
        std::fs::write(&path, b"stale").unwrap();
        let _ = write_plugin_native_worker_file(&root, data, &sum);
        assert_eq!(std::fs::read(&path).unwrap(), data);
    }

    #[test]
    fn embedded_workers_match_the_target() {
        for (triple, data) in EMBEDDED_PLUGIN_NATIVE_WORKERS {
            assert!(cfg!(target_os = "linux") && !data.is_empty(), "{triple}");
            assert!(triple.starts_with(if cfg!(target_arch = "x86_64") { "x86_64-" } else { "aarch64-" }), "{triple}");
        }
        assert!(!plugin_native_embedded_worker_exists(""));
        if !cfg!(target_os = "linux") {
            assert!(matches!(extract_embedded_plugin_native_worker(), Err(ExtractError::NotExist)));
        }
    }

    #[test]
    fn file_dirs_follow_go() {
        let dirs = plugin_native_worker_file_dirs();
        assert_eq!(dirs.len(), 3);
        assert!(dirs[0].ends_with(".veer-plugin-worker"));
        assert_eq!(dirs[1], "/var/lib/veer/plugin-worker");
        assert!(dirs[2].ends_with("veer-plugin-worker"));
    }
}
