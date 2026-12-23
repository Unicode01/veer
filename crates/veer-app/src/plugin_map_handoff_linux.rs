//! Port of internal/app/plugin_map_handoff_linux.go: plugin state maps
//! across a Veer hot restart.
//!
//! A state map an object declares with policy "preserve" (or "migrate")
//! keeps its contents when the object is reloaded within one process: the
//! loaders hand the previous collection's maps to the new one. A hot
//! restart starts a new process, so the predecessor pins those maps under
//! the "plugin-maps" hot-restart directory and records each object's state
//! map contracts. The successor's loaders treat the pinned maps as the
//! previous object when they have none of their own, so the usual contract
//! and map spec checks decide what is kept; when they reject it the object
//! loads with empty maps. Once the startup reconcile has loaded every
//! plugin, the pins are released.
//!
//! The pins and the metadata are the same files Go reads and writes, so a
//! Go predecessor's maps reach a Rust successor and the other way round.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use std::sync::{Arc, LazyLock};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_ebpf::{Collection, Map};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::{self, GoSlice};
use veer_gocompat::log;

use crate::gosync::Mutex;
use crate::kernel_runtime_hotrestart_linux::{
    clear_kernel_hot_restart_state, kernel_hot_restart_engine_dir, kernel_hot_restart_map_descriptor_from_map, kernel_hot_restart_metadata_dir,
    kernel_hot_restart_metadata_path, kernel_hot_restart_requested, load_pinned_kernel_map, populate_kernel_metadata_owner,
};
use crate::model::{KernelHotRestartMapDescriptor, KernelHotRestartMetadata, LoadedPlugin, PluginObjectStateMap};
use crate::plugin_dataplane_linux::{LoadedPluginObject, LoadedPluginObjectRef};
use crate::plugin_repository::compare_versions;
use crate::plugin_runtime::{PLUGIN_OBJECT_MAP_MIGRATE, PLUGIN_OBJECT_MAP_PRESERVE, PLUGIN_OBJECT_MAP_RESET};

/// Go `pluginMapHandoffEngine`.
pub const PLUGIN_MAP_HANDOFF_ENGINE: &str = "plugin-maps";
/// Go `pluginMapHandoffFormatVersion`.
pub const PLUGIN_MAP_HANDOFF_FORMAT_VERSION: i64 = 1;

veer_gocompat::go_json_struct! {
    /// Go `pluginMapHandoffMap`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginMapHandoffMap ["app.pluginMapHandoffMap"] {
        pub name: String => "name",
        pub pin: String => "pin",
        pub descriptor: KernelHotRestartMapDescriptor => "descriptor",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginMapHandoffObject`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginMapHandoffObject ["app.pluginMapHandoffObject"] {
        pub plugin_id: String => "plugin_id",
        /// Not in Go.
        pub plugin_version: String => "plugin_version" [omitempty],
        pub object_id: String => "object_id",
        pub object_sha256: String => "object_sha256" [omitempty],
        pub state_maps: GoSlice<PluginObjectStateMap> => "state_maps",
        /// The maps loaded as placeholders. Not in Go.
        pub idle_maps: Vec<String> => "idle_maps" [omitempty],
        pub maps: GoSlice<PluginMapHandoffMap> => "maps",
    }
}

veer_gocompat::go_json_struct! {
    /// Go `pluginMapHandoffMetadata`.
    #[derive(Debug, Clone, Default)]
    pub struct PluginMapHandoffMetadata ["app.pluginMapHandoffMetadata"] {
        pub format_version: i64 => "format_version" as "int",
        pub owner_pid: i64 => "owner_pid" as "int",
        pub owner_start_ticks: u64 => "owner_start_ticks" [omitempty] as "uint64",
        pub objects: GoSlice<PluginMapHandoffObject> => "objects",
    }
}

/// Go `pluginMapHandoffKey`.
pub fn plugin_map_handoff_key(plugin_id: &str, object_id: &str) -> String {
    format!("{plugin_id}\x00{object_id}")
}

/// Go `pluginMapHandoffPinName`: `map-` and 20 bytes of sha256 of the
/// three names, each ended by a NUL none of them can hold (joining them
/// with a separator would let one plugin's names spell another's).
pub fn plugin_map_handoff_pin_name(plugin_id: &str, object_id: &str, map_name: &str) -> Result<String> {
    if plugin_id.is_empty() || object_id.is_empty() || map_name.is_empty() || [plugin_id, object_id, map_name].iter().any(|name| name.contains('\0')) {
        return Err(anyhow!("plugin {} object {} map {} has no valid pin name", quote(plugin_id), quote(object_id), quote(map_name)));
    }
    let sum = Sha256::digest(format!("{plugin_id}\x00{object_id}\x00{map_name}\x00").as_bytes());
    Ok(format!("map-{}", sum[..20].iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// Go `pluginMapHandoffNamePattern`: `^[A-Za-z0-9_.-]{1,96}$`.
pub fn plugin_map_handoff_name_valid(name: &str) -> bool {
    (1..=96).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Go `pluginMapKeptAcrossRestart`.
pub fn plugin_map_kept_across_restart(policy: &str) -> bool {
    policy == PLUGIN_OBJECT_MAP_PRESERVE || policy == PLUGIN_OBJECT_MAP_MIGRATE
}

/// The model form of a map's kernel descriptor (Go
/// `kernelHotRestartMapDescriptor`).
fn descriptor_of(m: &Map) -> Result<KernelHotRestartMapDescriptor> {
    let descriptor = kernel_hot_restart_map_descriptor_from_map(Some(m))?;
    Ok(KernelHotRestartMapDescriptor {
        r#type: descriptor.map_type.0,
        key_size: descriptor.key_size,
        value_size: descriptor.value_size,
        max_entries: descriptor.max_entries,
        flags: descriptor.flags,
    })
}

fn same_descriptor(a: &KernelHotRestartMapDescriptor, b: &KernelHotRestartMapDescriptor) -> bool {
    (a.r#type, a.key_size, a.value_size, a.max_entries, a.flags) == (b.r#type, b.key_size, b.value_size, b.max_entries, b.flags)
}

/// Go `handOffPluginStateMapsForHotRestart(pm.kernelRuntime, pm.pluginRuntime)`:
/// pins the preserved state maps of every object the runtimes hold, when
/// this process is ending in a hot restart. It must run before the
/// runtimes close.
pub fn hand_off_plugin_state_maps_for_hot_restart(
    kernel: Option<&dyn crate::kernel_runtime::KernelRuleRuntime>,
    plugin: Option<&dyn crate::plugin_dataplane::PluginDataplaneRuntime>,
) -> Result<()> {
    if !kernel_hot_restart_requested() {
        return Ok(());
    }
    let mut refs = kernel.map(|rt| rt.plugin_object_refs_for_handoff()).unwrap_or_default();
    refs.extend(plugin.map(|rt| rt.plugin_object_refs_for_handoff()).unwrap_or_default());
    hand_off_plugin_state_maps(&refs)
}

/// Go `handOffPluginStateMaps`.
pub fn hand_off_plugin_state_maps(refs: &[LoadedPluginObjectRef]) -> Result<()> {
    clear_kernel_hot_restart_state(PLUGIN_MAP_HANDOFF_ENGINE);
    let dir = kernel_hot_restart_engine_dir(PLUGIN_MAP_HANDOFF_ENGINE);
    let mut meta = PluginMapHandoffMetadata { format_version: PLUGIN_MAP_HANDOFF_FORMAT_VERSION, ..Default::default() };
    let mut seen = HashSet::new();
    let mut failures = Vec::new();
    for reference in refs {
        let Some(coll) = reference.coll.as_deref() else { continue };
        if !seen.insert(plugin_map_handoff_key(&reference.plugin_id, &reference.object_id)) {
            continue;
        }
        let mut object = PluginMapHandoffObject {
            plugin_id: reference.plugin_id.clone(),
            plugin_version: reference.plugin_version.clone(),
            object_id: reference.object_id.clone(),
            object_sha256: reference.object_sha256.clone(),
            state_maps: GoSlice::appended(reference.state_maps.clone()),
            idle_maps: reference.idle_maps.clone(),
            maps: GoSlice::nil(),
        };
        for contract in reference.state_maps.iter().filter(|contract| plugin_map_kept_across_restart(&contract.policy)) {
            let Some(m) = coll.maps.get(&contract.name) else { continue };
            let pinned = (|| -> Result<PluginMapHandoffMap> {
                let pin = plugin_map_handoff_pin_name(&reference.plugin_id, &reference.object_id, &contract.name)?;
                std::fs::create_dir_all(&dir)?;
                let descriptor = descriptor_of(m)?;
                let path = dir.join(&pin);
                let _ = std::fs::remove_file(&path);
                m.try_clone()?.pin(&path.to_string_lossy())?;
                Ok(PluginMapHandoffMap { name: contract.name.clone(), pin, descriptor })
            })();
            match pinned {
                Ok(item) => object.maps.push(item),
                Err(err) => failures.push(format!("{}/{} {}: {err:#}", reference.plugin_id, reference.object_id, contract.name)),
            }
        }
        if !object.maps.is_empty() {
            meta.objects.push(object);
        }
    }
    if meta.objects.is_empty() {
        clear_kernel_hot_restart_state(PLUGIN_MAP_HANDOFF_ENGINE);
        if !failures.is_empty() {
            return Err(anyhow!("pin plugin state maps: {}", failures.join("; ")));
        }
        return Ok(());
    }
    if let Err(err) = write_plugin_map_handoff_metadata(&mut meta) {
        clear_kernel_hot_restart_state(PLUGIN_MAP_HANDOFF_ENGINE);
        return Err(err);
    }
    let names: Vec<String> = meta.objects.iter().map(|object| format!("{}/{}({})", object.plugin_id, object.object_id, object.maps.len())).collect();
    log::printf!("plugin hot restart: preserved state maps of {} for successor", names.join(", "));
    if !failures.is_empty() {
        return Err(anyhow!("pin plugin state maps: {}", failures.join("; ")));
    }
    Ok(())
}

/// Go `writePluginMapHandoffMetadata`: with this process as the owner.
pub fn write_plugin_map_handoff_metadata(meta: &mut PluginMapHandoffMetadata) -> Result<()> {
    let dir = kernel_hot_restart_metadata_dir(PLUGIN_MAP_HANDOFF_ENGINE);
    std::fs::create_dir_all(&dir).map_err(|err| anyhow!("create plugin map handoff metadata dir {}: {err}", quote(&dir.to_string_lossy())))?;
    let owner = populate_kernel_metadata_owner(KernelHotRestartMetadata::default());
    meta.owner_pid = owner.owner_pid;
    meta.owner_start_ticks = owner.owner_start_ticks;
    let data = json::marshal(&*meta).map_err(|err| anyhow!("marshal plugin map handoff metadata: {err:#}"))?;
    std::fs::write(kernel_hot_restart_metadata_path(PLUGIN_MAP_HANDOFF_ENGINE), data).map_err(|err| anyhow!("write plugin map handoff metadata: {err}"))?;
    Ok(())
}

/// Go `readPluginMapHandoffMetadata`.
pub fn read_plugin_map_handoff_metadata() -> std::io::Result<Result<PluginMapHandoffMetadata>> {
    let data = std::fs::read(kernel_hot_restart_metadata_path(PLUGIN_MAP_HANDOFF_ENGINE))?;
    let mut meta = PluginMapHandoffMetadata::default();
    Ok(json::unmarshal(&data, &mut meta).map(|()| meta).map_err(|err| anyhow!("{err:#}")))
}

/// Go `pluginMapHandoffEntry`.
struct PluginMapHandoffEntry {
    object: PluginMapHandoffObject,
    maps: BTreeMap<String, Map>,
    adopted: bool,
}

/// Go `pluginMapHandoffRegistry`.
#[derive(Default)]
struct PluginMapHandoffRegistry {
    loaded: bool,
    released: bool,
    entries: BTreeMap<String, PluginMapHandoffEntry>,
}

/// Go `pluginMapHandoff`.
static PLUGIN_MAP_HANDOFF: LazyLock<Mutex<PluginMapHandoffRegistry>> = LazyLock::new(|| Mutex::new(PluginMapHandoffRegistry::default()));

impl PluginMapHandoffRegistry {
    /// Go `loadLocked`: the predecessor's pins whose kernel layout still
    /// matches the metadata.
    fn load_locked(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        self.entries = BTreeMap::new();
        let meta = match read_plugin_map_handoff_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                log::printf!("plugin hot restart: read preserved state map metadata: {err}; plugin maps start empty");
                return;
            }
            Ok(Err(err)) => {
                log::printf!("plugin hot restart: read preserved state map metadata: {err:#}; plugin maps start empty");
                return;
            }
            Ok(Ok(meta)) => meta,
        };
        if meta.format_version != PLUGIN_MAP_HANDOFF_FORMAT_VERSION {
            log::printf!(
                "plugin hot restart: preserved state map metadata format {} is not {PLUGIN_MAP_HANDOFF_FORMAT_VERSION}; plugin maps start empty",
                meta.format_version
            );
            return;
        }
        let dir = kernel_hot_restart_engine_dir(PLUGIN_MAP_HANDOFF_ENGINE);
        for object in meta.objects.iter() {
            let mut maps = BTreeMap::new();
            for item in object.maps.iter().filter(|item| plugin_map_handoff_name_valid(&item.pin)) {
                let m = match load_pinned_kernel_map(&dir.join(&item.pin).to_string_lossy()) {
                    Ok(Some(m)) => m,
                    result => {
                        let err = result.err().map(|err| format!("{err:#}")).unwrap_or_else(|| "<nil>".to_string());
                        log::printf!("plugin hot restart: {}/{} map {} is not pinned ({err}); it starts empty", object.plugin_id, object.object_id, item.name);
                        continue;
                    }
                };
                if !descriptor_of(&m).is_ok_and(|descriptor| same_descriptor(&descriptor, &item.descriptor)) {
                    log::printf!("plugin hot restart: {}/{} map {} does not match its recorded layout; it starts empty", object.plugin_id, object.object_id, item.name);
                    continue;
                }
                maps.insert(item.name.clone(), m);
            }
            if !maps.is_empty() {
                self.entries.insert(plugin_map_handoff_key(&object.plugin_id, &object.object_id), PluginMapHandoffEntry { object: object.clone(), maps, adopted: false });
            }
        }
    }
}

/// Go `pluginMapHandoffPrevious`: what stands in for the previous object of
/// a plugin object a predecessor handed its state maps to. Only the
/// contracts of maps that came across are kept, so a contract whose map
/// did not reaches the loader as absent rather than as a broken promise.
pub fn plugin_map_handoff_previous(plugin_id: &str, object_id: &str) -> Option<LoadedPluginObjectRef> {
    let mut registry = PLUGIN_MAP_HANDOFF.lock();
    if registry.released {
        return None;
    }
    registry.load_locked();
    let entry = registry.entries.get(&plugin_map_handoff_key(plugin_id, object_id))?;
    let state_maps = entry
        .object
        .state_maps
        .iter()
        .filter(|contract| !(plugin_map_kept_across_restart(&contract.policy) && !entry.maps.contains_key(&contract.name)))
        .cloned()
        .collect();
    let mut coll = Collection::default();
    for (name, m) in &entry.maps {
        match m.try_clone() {
            Ok(m) => {
                coll.maps.insert(name.clone(), m);
            }
            Err(err) => log::printf!("plugin hot restart: {plugin_id}/{object_id} map {name}: {err:#}"),
        }
    }
    Some(LoadedPluginObjectRef {
        plugin_id: plugin_id.to_string(),
        plugin_version: entry.object.plugin_version.clone(),
        object_id: object_id.to_string(),
        object_sha256: entry.object.object_sha256.clone(),
        state_maps,
        idle_maps: entry.object.idle_maps.clone(),
        coll: Some(Arc::new(coll)),
        ..Default::default()
    })
}

/// Go `pluginMapHandoffMarkAdopted`: an object loaded with `handoff` as its
/// previous one.
fn plugin_map_handoff_mark_adopted(handoff: &LoadedPluginObjectRef) {
    let LoadedPluginObjectRef { plugin_id, object_id, .. } = handoff;
    let mut registry = PLUGIN_MAP_HANDOFF.lock();
    if let Some(entry) = registry.entries.get_mut(&plugin_map_handoff_key(plugin_id, object_id)).filter(|entry| !entry.adopted) {
        entry.adopted = true;
        let names: Vec<&str> = handoff.state_maps.iter().map(|map| map.name.as_str()).filter(|name| entry.maps.contains_key(*name)).collect();
        log::printf!("plugin hot restart: {plugin_id}/{object_id} kept state maps {} from the previous process", names.join(","));
    }
}

/// Go `releasePluginMapHandoff`: drops the predecessor's pins once the
/// startup reconcile has loaded every plugin. Objects that adopted the maps
/// hold their own references; the rest of the state is gone with the pins.
pub fn release_plugin_map_handoff() {
    let mut registry = PLUGIN_MAP_HANDOFF.lock();
    registry.load_locked();
    registry.released = true;
    let entries = std::mem::take(&mut registry.entries);
    let mut unclaimed: Vec<String> =
        entries.values().filter(|entry| !entry.adopted).map(|entry| format!("{}/{}", entry.object.plugin_id, entry.object.object_id)).collect();
    drop(entries);
    if !unclaimed.is_empty() {
        unclaimed.sort();
        log::printf!("plugin hot restart: no plugin object took the preserved state maps of {}; they are released", unclaimed.join(", "));
    }
    clear_kernel_hot_restart_state(PLUGIN_MAP_HANDOFF_ENGINE);
}

/// The object to load: whose it is, and what its version says about its
/// state maps.
#[derive(Clone, Copy)]
pub struct PluginObjectCandidate<'a> {
    pub plugin_id: &'a str,
    pub object_id: &'a str,
    pub plugin_version: &'a str,
    pub state_maps: &'a [PluginObjectStateMap],
}

/// The version a step back to `version` gives up, for the reference to the
/// object that replaces `previous`: empty for anything but a step back.
pub fn plugin_object_stepped_back_from(version: &str, previous: Option<&LoadedPluginObjectRef>) -> String {
    let Some(previous) = previous.filter(|previous| !previous.plugin_version.is_empty() && !version.is_empty()) else { return String::new() };
    match compare_versions(version, &previous.plugin_version) {
        Ordering::Greater => String::new(),
        Ordering::Less if previous.stepped_back_from.is_empty() => previous.plugin_version.clone(),
        _ => previous.stepped_back_from.clone(),
    }
}

/// The version of each plugin, by ID.
pub fn plugin_versions<'a>(plugins: impl Iterator<Item = &'a LoadedPlugin>) -> BTreeMap<&'a str, &'a str> {
    plugins.map(|plugin| (plugin.id(), plugin.plugin_manifest__version.as_str())).collect()
}

/// Notes the versions of plugins that were updated with the same objects,
/// which stay loaded.
pub fn refresh_plugin_object_versions(loaded: &mut [LoadedPluginObjectRef], versions: &BTreeMap<&str, &str>) {
    for reference in loaded {
        let Some(version) = versions.get(reference.plugin_id.as_str()).filter(|version| **version != reference.plugin_version) else { continue };
        reference.stepped_back_from = plugin_object_stepped_back_from(version, Some(reference));
        reference.plugin_version = version.to_string();
    }
}

/// The loaded object as an older version of its plugin sees it: with the
/// state maps both know in the same schema. The older version was written
/// before the others, so it cannot declare that it lets go of them; and a
/// version that comes back after a step back that failed was never meant to
/// follow the older one. None for any other update.
fn downgraded_plugin_object(previous: &LoadedPluginObjectRef, next: &PluginObjectCandidate<'_>) -> Option<LoadedPluginObjectRef> {
    if previous.plugin_version.is_empty() || next.plugin_version.is_empty() {
        return None;
    }
    let returns = || !previous.stepped_back_from.is_empty() && compare_versions(next.plugin_version, &previous.stepped_back_from) != Ordering::Greater;
    match compare_versions(next.plugin_version, &previous.plugin_version) {
        Ordering::Less => {}
        Ordering::Greater if returns() => {}
        _ => return None,
    }
    let shared = |old: &PluginObjectStateMap| {
        next.state_maps.iter().any(|map| map.name == old.name && (map.policy == PLUGIN_OBJECT_MAP_RESET || map.schema_version == old.schema_version))
    };
    let mut older = previous.clone();
    older.state_maps.retain(|map| map.policy == PLUGIN_OBJECT_MAP_RESET || shared(map));
    Some(older)
}

/// Go `loadPluginObjectWithHandoff`: loads with the previous object of
/// this process when there is one; otherwise with the state maps a
/// predecessor handed off, and with empty maps when those do not fit. Not
/// in Go: neither do a newer version's maps stop a rollback of the plugin.
pub fn load_plugin_object_with_handoff(
    next: &PluginObjectCandidate<'_>,
    previous: Option<&LoadedPluginObjectRef>,
    unchanged: bool,
    load: &mut dyn FnMut(Option<&LoadedPluginObjectRef>, bool) -> Result<LoadedPluginObject>,
) -> Result<LoadedPluginObject> {
    let PluginObjectCandidate { plugin_id, object_id, .. } = *next;
    if let Some(previous) = previous {
        let Some(older) = downgraded_plugin_object(previous, next).filter(|_| !unchanged) else {
            return load(Some(previous), unchanged);
        };
        return load(Some(&older), false).or_else(|err| {
            log::printf!(
                "plugin {plugin_id}/{object_id}: version {} cannot keep the state maps of version {} ({err:#}); they start empty",
                next.plugin_version,
                previous.plugin_version
            );
            load(None, false)
        });
    }
    let Some(handoff) = plugin_map_handoff_previous(plugin_id, object_id) else {
        return load(None, false);
    };
    let handoff = downgraded_plugin_object(&handoff, next).unwrap_or(handoff);
    match load(Some(&handoff), false) {
        Ok(object) => {
            plugin_map_handoff_mark_adopted(&handoff);
            Ok(object)
        }
        Err(err) => {
            log::printf!("plugin hot restart: {plugin_id}/{object_id} cannot keep the previous process's state maps ({err:#}); they start empty");
            load(None, false)
        }
    }
}

/// Resets the registry (tests: Go's tests reset `pluginMapHandoff`).
#[cfg(test)]
pub(crate) fn reset_plugin_map_handoff_for_test() {
    *PLUGIN_MAP_HANDOFF.lock() = PluginMapHandoffRegistry::default();
}

#[cfg(test)]
mod tests;
