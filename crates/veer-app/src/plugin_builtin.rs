//! Plugins linked into this binary (crates/veer-builtin-plugins, the
//! `plugin-<id>` features).
//!
//! They go the way of any other plugin. The daemon runs plugins from a
//! private copy of the plugins directory (plugin_hot_reload.rs); their
//! files (manifest, eBPF objects, page) are written into that copy, where
//! an installed plugin of the same id takes their place. Only the code has
//! no file: such a plugin's library is `builtin:<id>`, and its worker is
//! not a process but threads of the daemon that speak the same protocol on
//! a socket pair. What follows from that:
//!
//! - no worker cgroup and no process to kill: the memory and the CPU time
//!   are the daemon's, and a handler that hangs keeps its thread until it
//!   returns (the plugin is started again without it, as after the end of
//!   a worker process);
//! - a plugin that crashes the process (a panic does not) takes the daemon
//!   with it, so only plugins that are trusted like the daemon belong here.

use std::collections::BTreeSet;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_builtin_plugins::{BuiltinPlugin, PLUGINS};

use crate::plugin_manifest::pending::PLUGIN_MANIFEST_FILE;
use crate::plugin_native_manifest::join_native;

#[cfg(test)]
mod tests;

/// The library of a linked plugin: this and its id.
pub const LINKED_LIBRARY_PREFIX: &str = "builtin:";

/// The worker groups of linked plugins: this and the group's name
/// otherwise.
pub const LINKED_GROUP_PREFIX: &str = "builtin/";

/// The id in a linked plugin's library name.
pub fn linked_library_plugin(library: &str) -> Option<&str> {
    library.strip_prefix(LINKED_LIBRARY_PREFIX)
}

/// Whether a worker group runs in the daemon.
pub fn linked_group(group: &str) -> bool {
    group.starts_with(LINKED_GROUP_PREFIX)
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The library name and digest of the plugin `id` in `root_dir`, when its
/// code is in this binary: the manifest there is the one it was built with.
pub fn linked_library(id: &str, root_dir: &str) -> Option<(String, String)> {
    linked_library_in(PLUGINS, id, root_dir)
}

fn linked_library_in(plugins: &[BuiltinPlugin], id: &str, root_dir: &str) -> Option<(String, String)> {
    let plugin = plugins.iter().find(|plugin| plugin.id == id)?;
    let manifest = std::fs::read(join_native(root_dir, PLUGIN_MANIFEST_FILE)).ok()?;
    (manifest == plugin.manifest()).then(|| (format!("{LINKED_LIBRARY_PREFIX}{id}"), sha256_hex(&manifest)))
}

/// The fingerprint of a plugins directory that only holds the linked
/// plugins.
pub fn linked_plugins_fingerprint() -> String {
    let digests: Vec<String> = PLUGINS.iter().map(|plugin| format!("{} {} {}", plugin.id, plugin.version, sha256_hex(plugin.manifest()))).collect();
    format!("builtin:{}", sha256_hex(digests.join("\n").as_bytes()))
}

/// Writes the files of every linked plugin into the copy of the plugins
/// directory at `dir`, except those of a plugin that is installed there.
pub fn write_linked_plugins(dir: &str) -> Result<()> {
    write_linked_plugins_in(PLUGINS, dir)
}

fn write_linked_plugins_in(plugins: &[BuiltinPlugin], dir: &str) -> Result<()> {
    if plugins.is_empty() {
        return Ok(());
    }
    let installed = installed_plugin_ids(dir);
    for plugin in plugins {
        let root = join_native(dir, plugin.id);
        if installed.contains(plugin.id) || std::fs::symlink_metadata(&root).is_ok() {
            continue;
        }
        for (path, data) in plugin.files {
            let target = join_native(&root, path);
            write_file(&target, data).map_err(|err| anyhow!("write built-in plugin {}: {target}: {}", plugin.id, veer_gocompat::os::io_text(&err)))?;
        }
    }
    Ok(())
}

fn write_file(target: &str, data: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = std::path::Path::new(target).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(target, data)
}

/// The ids in the manifests of the plugins in `dir`.
fn installed_plugin_ids(dir: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(dir) else { return ids };
    for entry in entries.flatten() {
        let Ok(data) = std::fs::read(entry.path().join(PLUGIN_MANIFEST_FILE)) else { continue };
        let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&data) else { continue };
        if let Some(id) = manifest.get("id").and_then(serde_json::Value::as_str) {
            ids.insert(id.trim().to_lowercase());
        }
    }
    ids
}
