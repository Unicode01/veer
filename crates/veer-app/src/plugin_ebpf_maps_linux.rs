//! Port of internal/app/plugin_ebpf_maps_linux.go: the plugin eBPF map
//! controllers of the TC engine, the XDP plugin dispatcher, the plugin
//! dataplane runtime (direct TC and netfilter objects) and the ordered
//! runtime, over the maps of the objects each runtime loaded.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use veer_ebpf::{Map, MapType};

use crate::config::go_trim_space;
use crate::kernel_plugin_xdp_linux::KernelXDPPluginPipelineRuntime;
use crate::kernel_runtime_chain_linux::OrderedKernelRuleRuntime;
use crate::kernel_runtime_linux::LinuxKernelRuleRuntime;
use crate::plugin_control_runtime::wrap_target_not_loaded;
use crate::plugin_dataplane_linux::{LinuxPluginDataplaneRuntime, LoadedPluginObjectRef};
use crate::plugin_ebpf_maps::*;
use crate::plugin_runtime_update::err_plugin_runtime_target_not_loaded;

/// Go `pluginControlMapClearMaxEntries`.
pub const PLUGIN_CONTROL_MAP_CLEAR_MAX_ENTRIES: u32 = 16384;

/// The five controllers of one runtime that implements them all.
macro_rules! all_controllers {
    ($rt:expr) => {
        PluginEBPFMapControllers { map: Some($rt), per_cpu: Some($rt), transaction: Some($rt), scan: Some($rt), ring_read: Some($rt), open: Some($rt) }
    };
}

/// Implements the controllers of a runtime over the refs `$refs(self, plugin_id)` returns.
macro_rules! refs_controllers {
    ($ty:ty, $refs:expr) => {
        impl PluginEBPFMapController for $ty {
            fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
                let refs = ($refs)(self, plugin_id);
                get_plugin_map_value_in_refs(&refs, plugin_id, object_id, map_name, key)
            }
            fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
                let refs = ($refs)(self, plugin_id);
                put_plugin_map_value_in_refs(&refs, plugin_id, object_id, map_name, key, value)
            }
            fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
                let refs = ($refs)(self, plugin_id);
                delete_plugin_map_value_in_refs(&refs, plugin_id, object_id, map_name, key)
            }
            fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
                let refs = ($refs)(self, plugin_id);
                clear_plugin_map_in_refs(&refs, plugin_id, object_id, map_name)
            }
        }
        impl PluginEBPFPerCPUMapController for $ty {
            fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
                let refs = ($refs)(self, plugin_id);
                get_plugin_map_per_cpu_values_in_refs(&refs, plugin_id, object_id, map_name, key)
            }
        }
        impl PluginEBPFMapTransactionController for $ty {
            fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
                let refs = ($refs)(self, plugin_id);
                transact_plugin_maps_in_refs(&refs, plugin_id, request)
            }
        }
        impl PluginEBPFMapScanController for $ty {
            fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
                let refs = ($refs)(self, plugin_id);
                scan_plugin_map_in_refs(&refs, plugin_id, object_id, map_name, request)
            }
        }
        impl PluginEBPFRingReadController for $ty {
            /// The map is cloned under the runtime's lock and read without it.
            fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
                let m = {
                    let refs = ($refs)(self, plugin_id);
                    clone_plugin_map_in_refs(&refs, plugin_id, object_id, map_name)?
                };
                read_plugin_ring_buffer(&m, map_name, request)
            }
        }
        impl PluginEBPFMapOpenController for $ty {
            fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle> {
                let refs = ($refs)(self, plugin_id);
                open_plugin_map_in_refs(&refs, plugin_id, object_id, map_name)
            }
        }
    };
}

// Go holds each runtime's lock for the whole operation; the object refs
// (and their collections) are copied under it and stay loaded while used.
refs_controllers!(LinuxKernelRuleRuntime, |rt: &LinuxKernelRuleRuntime, _: &str| rt.state.lock().plugin_pipeline_loaded.clone());
refs_controllers!(KernelXDPPluginPipelineRuntime, |rt: &KernelXDPPluginPipelineRuntime, _: &str| rt.state.lock().loaded.clone());
refs_controllers!(LinuxPluginDataplaneRuntime, |rt: &LinuxPluginDataplaneRuntime, plugin_id: &str| {
    let _operation = rt.operation_mu.read().unwrap_or_else(|poison| poison.into_inner());
    rt.loaded_plugin_object_refs_locked(plugin_id)
});

impl KernelXDPPluginPipelineRuntime {
    /// The controllers the dispatcher runtime implements.
    pub fn plugin_map_controllers(&self) -> PluginEBPFMapControllers<'_> {
        all_controllers!(self)
    }
}

impl LinuxKernelRuleRuntime {
    /// The controllers the TC engine implements.
    pub fn plugin_map_controllers_of_engine(&self) -> PluginEBPFMapControllers<'_> {
        all_controllers!(self)
    }
}

impl LinuxPluginDataplaneRuntime {
    /// Go `loadedPluginObjectRefsLocked`: the plugin's direct TC objects and
    /// its netfilter objects.
    pub fn loaded_plugin_object_refs_locked(&self, plugin_id: &str) -> Vec<LoadedPluginObjectRef> {
        let mut refs: Vec<LoadedPluginObjectRef> = self.state.lock().loaded.get(plugin_id).map(|loaded| loaded.objects.clone()).unwrap_or_default();
        if let Some(netfilter) = &self.netfilter {
            refs.extend(netfilter.state.lock().loaded.iter().filter(|reference| reference.plugin_id == plugin_id).cloned());
        }
        refs
    }

    /// The controllers the plugin dataplane runtime implements.
    pub fn plugin_map_controllers_of_runtime(&self) -> PluginEBPFMapControllers<'_> {
        all_controllers!(self)
    }
}

impl PluginEBPFMapController for OrderedKernelRuleRuntime {
    fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        OrderedKernelRuleRuntime::get_plugin_map_value(self, plugin_id, object_id, map_name, key)
    }
    fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        OrderedKernelRuleRuntime::put_plugin_map_value(self, plugin_id, object_id, map_name, key, value)
    }
    fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
        OrderedKernelRuleRuntime::delete_plugin_map_value(self, plugin_id, object_id, map_name, key)
    }
    fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
        OrderedKernelRuleRuntime::clear_plugin_map(self, plugin_id, object_id, map_name)
    }
}

impl PluginEBPFPerCPUMapController for OrderedKernelRuleRuntime {
    fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        OrderedKernelRuleRuntime::get_plugin_map_per_cpu_values(self, plugin_id, object_id, map_name, key)
    }
}

impl PluginEBPFMapTransactionController for OrderedKernelRuleRuntime {
    fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
        OrderedKernelRuleRuntime::transaction_plugin_maps(self, plugin_id, request)
    }
}

impl PluginEBPFMapScanController for OrderedKernelRuleRuntime {
    fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        OrderedKernelRuleRuntime::scan_plugin_map(self, plugin_id, object_id, map_name, request)
    }
}

impl PluginEBPFMapOpenController for OrderedKernelRuleRuntime {
    fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle> {
        OrderedKernelRuleRuntime::open_plugin_map(self, plugin_id, object_id, map_name)
    }
}

impl PluginEBPFRingReadController for OrderedKernelRuleRuntime {
    fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        OrderedKernelRuleRuntime::read_plugin_ring_buffer(self, plugin_id, object_id, map_name, request)
    }
}

impl OrderedKernelRuleRuntime {
    /// The controllers the ordered runtime implements.
    pub fn plugin_map_controllers_of_ordered(&self) -> PluginEBPFMapControllers<'_> {
        all_controllers!(self)
    }
}

/// Go `putPluginMapValueInRefs`.
pub fn put_plugin_map_value_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    validate_plugin_map_key_value(m, key, value)?;
    m.put_raw(key, value).map_err(|err| anyhow!("put map {map_name}: {err}"))
}

/// Go `pluginEBPFMapTransactionEntry`.
struct TransactionEntry<'a> {
    mutation: &'a PluginEBPFMapMutation,
    map: &'a Map,
    previous: Option<Vec<u8>>,
}

/// Go `transactPluginMapsInRefs`: every mutation checked and the previous
/// values snapshotted first, then applied in order; a failure rolls the
/// applied ones back, newest first.
pub fn transact_plugin_maps_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
    let mut mutations: Vec<&PluginEBPFMapMutation> = request.operations.iter().collect();
    if let Some(commit) = &request.commit {
        mutations.push(commit);
    }
    if request.operations.is_empty() || request.operations.len() > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS {
        return Err(anyhow!("map transaction operation count must be between 1 and {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS}"));
    }
    if request.commit.as_ref().is_some_and(|commit| commit.operation != PLUGIN_EBPF_MAP_MUTATION_PUT) {
        return Err(anyhow!("map transaction commit must be a put operation"));
    }
    let mut entries: Vec<TransactionEntry<'_>> = Vec::with_capacity(mutations.len());
    let mut seen: HashSet<(i32, Vec<u8>)> = HashSet::new();
    let (mut total_bytes, mut snapshot_bytes) = (0usize, 0usize);
    for (index, mutation) in mutations.iter().enumerate() {
        if mutation.operation != PLUGIN_EBPF_MAP_MUTATION_PUT && mutation.operation != PLUGIN_EBPF_MAP_MUTATION_DELETE {
            return Err(anyhow!("map transaction operation {index} must be put or delete"));
        }
        total_bytes += mutation.key.len() + mutation.value.len();
        if total_bytes > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES {
            return Err(anyhow!("map transaction key/value bytes {total_bytes} exceed limit {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES}"));
        }
        let m = find_plugin_loaded_map(refs, plugin_id, &mutation.object_id, &mutation.map_name)?;
        if !seen.insert((m.fd(), mutation.key.clone())) {
            return Err(anyhow!(
                "map transaction contains duplicate slot object={} map={} key={}",
                mutation.object_id,
                mutation.map_name,
                hex(&mutation.key)
            ));
        }
        if !plugin_map_supports_transaction(m.map_type()) {
            return Err(anyhow!("map {} type {} does not support transactional raw values", mutation.map_name, m.map_type()));
        }
        snapshot_bytes += m.key_size() as usize + m.value_size() as usize;
        if snapshot_bytes > PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES {
            return Err(anyhow!("map transaction snapshot bytes {snapshot_bytes} exceed limit {PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES}"));
        }
        if mutation.operation == PLUGIN_EBPF_MAP_MUTATION_PUT {
            validate_plugin_map_key_value(m, &mutation.key, &mutation.value).map_err(|err| anyhow!("map transaction operation {index}: {err:#}"))?;
        } else {
            if !mutation.value.is_empty() {
                return Err(anyhow!("map transaction operation {index}: delete value must be empty"));
            }
            if m.map_type() == MapType::ARRAY {
                return Err(anyhow!("map transaction operation {index}: array map entries cannot be deleted"));
            }
            if m.key_size() as usize != mutation.key.len() {
                return Err(anyhow!("map transaction operation {index}: map key size = {}, want {}", mutation.key.len(), m.key_size()));
            }
        }
        let previous = m.lookup_bytes(&mutation.key).map_err(|err| anyhow!("snapshot map {} key {}: {err}", mutation.map_name, hex(&mutation.key)))?;
        entries.push(TransactionEntry { mutation, map: m, previous });
    }
    for index in 0..entries.len() {
        if let Err(err) = apply_plugin_map_transaction_entry(&entries[index]) {
            if let Err(rollback_err) = rollback_plugin_map_transaction_entries(&entries[..=index]) {
                return Err(anyhow!("map transaction operation {index} failed: {err:#}; rollback failed: {rollback_err:#}"));
            }
            return Err(anyhow!("map transaction operation {index} failed: {err:#}"));
        }
    }
    Ok(())
}

/// Go `pluginMapSupportsTransaction`: an insertion into an LRU map can evict
/// a key outside the transaction's snapshot, which cannot be rolled back.
pub fn plugin_map_supports_transaction(map_type: MapType) -> bool {
    matches!(map_type, MapType::HASH | MapType::ARRAY | MapType::LPM_TRIE)
}

fn apply_plugin_map_transaction_entry(entry: &TransactionEntry<'_>) -> Result<()> {
    if entry.mutation.operation == PLUGIN_EBPF_MAP_MUTATION_PUT {
        return entry.map.put_raw(&entry.mutation.key, &entry.mutation.value).map_err(|err| anyhow!("put map {}: {err}", entry.mutation.map_name));
    }
    match entry.map.delete_raw(&entry.mutation.key) {
        Err(err) if !err.is_key_not_exist() => Err(anyhow!("delete map {}: {err}", entry.mutation.map_name)),
        _ => Ok(()),
    }
}

fn rollback_plugin_map_transaction_entries(entries: &[TransactionEntry<'_>]) -> Result<()> {
    let mut failures = Vec::new();
    for (index, entry) in entries.iter().enumerate().rev() {
        let result = match &entry.previous {
            Some(previous) => entry.map.put_raw(&entry.mutation.key, previous),
            None => match entry.map.delete_raw(&entry.mutation.key) {
                Err(err) if err.is_key_not_exist() => Ok(()),
                result => result,
            },
        };
        if let Err(err) = result {
            failures.push(format!("operation {index} map {}: {err}", entry.mutation.map_name));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow!("{}", failures.join("; ")))
    }
}

fn check_key_size(m: &Map, map_name: &str, key: &[u8]) -> Result<()> {
    if m.key_size() as usize != key.len() {
        return Err(anyhow!("map {map_name} key size = {}, want {}", key.len(), m.key_size()));
    }
    Ok(())
}

fn is_per_cpu(map_type: MapType) -> bool {
    matches!(map_type, MapType::PER_CPU_ARRAY | MapType::PER_CPU_HASH | MapType::PER_CPU_CGROUP_STORAGE)
}

/// Go `getPluginMapValueInRefs`.
pub fn get_plugin_map_value_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    check_key_size(m, map_name, key)?;
    let mut value = vec![0u8; m.value_size() as usize];
    m.lookup_raw(key, &mut value).map_err(|err| anyhow!("get map {map_name}: {err}"))?;
    Ok(value)
}

/// Go `getPluginMapPerCPUValuesInRefs`: one value per possible CPU.
pub fn get_plugin_map_per_cpu_values_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    check_key_size(m, map_name, key)?;
    if !is_per_cpu(m.map_type()) {
        return Err(anyhow!("map {map_name} type {} is not per-CPU", m.map_type()));
    }
    let raw = m
        .lookup_bytes(key)
        .map_err(|err| anyhow!("get per-CPU map {map_name}: {err}"))?
        .ok_or_else(|| anyhow!("get per-CPU map {map_name}: {}", veer_ebpf::Error::KeyNotExist))?;
    let possible = veer_ebpf::features::possible_cpu().map_err(|err| anyhow!("get possible CPUs: {err}"))?;
    let value_size = m.value_size() as usize;
    let stride = (value_size + 7) & !7;
    if raw.len() != possible * stride {
        return Err(anyhow!("map {map_name} per-CPU value size = {}, want {}", raw.len(), possible * stride));
    }
    Ok((0..possible).map(|cpu| raw[cpu * stride..cpu * stride + value_size].to_vec()).collect())
}

/// Go `scanPluginMapInRefs`: up to `limit` entries and `max_bytes` from
/// after the cursor; `done` when the walk reached the end (no cursor then).
pub fn scan_plugin_map_in_refs(
    refs: &[LoadedPluginObjectRef],
    plugin_id: &str,
    object_id: &str,
    map_name: &str,
    request: &PluginEBPFMapScanRequest,
) -> Result<PluginEBPFMapScanResult> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    if request.limit < 1 || request.limit > PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES {
        return Err(anyhow!("map scan limit must be between 1 and {PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES}"));
    }
    if request.max_bytes < 1 || request.max_bytes > PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES {
        return Err(anyhow!("map scan byte limit must be between 1 and {PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES}"));
    }
    let (key_size, value_size) = (m.key_size() as usize, m.value_size() as usize);
    if key_size == 0 || value_size == 0 {
        return Err(anyhow!("map {map_name} does not support key/value scanning"));
    }
    if !request.cursor.is_empty() && request.cursor.len() != key_size {
        return Err(anyhow!("map {map_name} cursor size = {}, want {key_size}", request.cursor.len()));
    }
    if is_per_cpu(m.map_type()) {
        return Err(anyhow!("map {map_name} type {} requires per-CPU lookup", m.map_type()));
    }
    let limit = request.limit as usize;
    let mut result = PluginEBPFMapScanResult::default();
    let mut cursor = request.cursor.clone();
    let mut used = 0i64;
    let mut seen = HashSet::new();
    while result.entries.len() < limit {
        let current = (!cursor.is_empty()).then_some(cursor.as_slice());
        let Some(next) = m.next_key_bytes(current).map_err(|err| anyhow!("scan map {map_name} next key: {err}"))? else {
            result.done = true;
            break;
        };
        if !seen.insert(next.clone()) {
            break;
        }
        let value = m.lookup_bytes(&next);
        cursor = next.clone();
        let value = match value {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(err) => return Err(anyhow!("scan map {map_name} value: {err}")),
        };
        let entry_bytes = (next.len() + value.len()) as i64;
        if entry_bytes > request.max_bytes - used {
            if result.entries.is_empty() {
                return Err(anyhow!("map {map_name} entry size {entry_bytes} exceeds scan byte limit {}", request.max_bytes));
            }
            break;
        }
        result.entries.push(PluginEBPFMapScanEntry { key: next, value });
        used += entry_bytes;
        result.cursor = cursor.clone();
    }
    if !result.done && !result.cursor.is_empty() && result.entries.len() >= limit {
        let next = m.next_key_bytes(Some(&result.cursor)).map_err(|err| anyhow!("scan map {map_name} completion: {err}"))?;
        result.done = next.is_none();
    }
    if result.done {
        result.cursor = Vec::new();
    }
    Ok(result)
}

/// A descriptor of one plugin map and its shape, for `ebpf.mapOpen`.
pub fn open_plugin_map_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle> {
    use std::os::fd::AsFd;
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    let fd = m.as_fd().try_clone_to_owned().map_err(|err| anyhow!("open map {map_name}: {err}"))?;
    Ok(PluginEBPFMapHandle {
        fd,
        map_type: m.map_type().0,
        key_size: m.key_size(),
        value_size: m.value_size(),
        max_entries: m.max_entries(),
        per_cpu: is_per_cpu(m.map_type()),
        id: m.info().ok().and_then(|info| info.id()).unwrap_or(0),
    })
}

/// Go `clonePluginMapInRefs`.
pub fn clone_plugin_map_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str) -> Result<Map> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    m.try_clone().map_err(|err| anyhow!("clone map {map_name}: {err}"))
}

/// Go `readPluginRingBuffer`: records until the limits, the first wait up
/// to the timeout (or, with a wake latch, until records or the latch), the
/// rest without waiting.
pub fn read_plugin_ring_buffer(m: &Map, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
    if request.max_records < 1 || request.max_records > PLUGIN_CONTROL_RING_MAX_RECORDS {
        return Err(anyhow!("ring read record limit must be between 1 and {PLUGIN_CONTROL_RING_MAX_RECORDS}"));
    }
    if request.max_bytes < 1 || request.max_bytes > PLUGIN_CONTROL_RING_MAX_BYTES {
        return Err(anyhow!("ring read byte limit must be between 1 and {PLUGIN_CONTROL_RING_MAX_BYTES}"));
    }
    if request.timeout_ms < 1 || request.timeout_ms > 15_000 {
        return Err(anyhow!("ring read timeout must be between 1 and 15000 ms"));
    }
    let mut reader = veer_ebpf::ringbuf::Reader::new(m).map_err(|err| anyhow!("open ring buffer map {map_name}: {err}"))?;
    match request.wake.as_ref().and_then(|latch| latch.poll_fd()) {
        Some(fd) => reader.add_wake_fd(fd).map_err(|err| anyhow!("open ring buffer map {map_name}: {err}"))?,
        None => reader.set_deadline(Some(Instant::now() + Duration::from_millis(request.timeout_ms as u64))),
    }
    let mut result = PluginEBPFRingReadResult::default();
    while (result.records.len() as i64) < request.max_records {
        let record = match reader.read() {
            Ok(record) => record,
            Err(veer_ebpf::Error::DeadlineExceeded) => {
                result.timed_out = result.records.is_empty();
                break;
            }
            Err(err) => return Err(anyhow!("read ring buffer map {map_name}: {err}")),
        };
        result.remaining = record.remaining as i64;
        if record.raw_sample.len() as i64 > request.max_bytes - result.bytes {
            result.dropped_records += 1;
            result.limit_reached = true;
            break;
        }
        result.bytes += record.raw_sample.len() as i64;
        result.records.push(PluginEBPFRingRecord { raw_sample: record.raw_sample, remaining: record.remaining as i64 });
        if result.bytes >= request.max_bytes {
            result.limit_reached = record.remaining > 0;
            break;
        }
        reader.set_deadline(Some(Instant::now()));
    }
    if result.records.len() as i64 >= request.max_records && result.remaining > 0 {
        result.limit_reached = true;
    }
    Ok(result)
}

/// Go `deletePluginMapValueInRefs`.
pub fn delete_plugin_map_value_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    check_key_size(m, map_name, key)?;
    match m.delete_raw(key) {
        Err(err) if !err.is_key_not_exist() => Err(anyhow!("delete map {map_name}: {err}")),
        _ => Ok(()),
    }
}

/// Go `clearPluginMapInRefs`: arrays are zeroed, other maps emptied; maps
/// above the clear limit are refused.
pub fn clear_plugin_map_in_refs(refs: &[LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
    let m = find_plugin_loaded_map(refs, plugin_id, object_id, map_name)?;
    let (key_size, value_size) = (m.key_size() as usize, m.value_size() as usize);
    if key_size == 0 || value_size == 0 {
        return Err(anyhow!("map {map_name} has invalid key/value size {key_size}/{value_size}"));
    }
    let max_entries = m.max_entries();
    if max_entries > PLUGIN_CONTROL_MAP_CLEAR_MAX_ENTRIES {
        return Err(anyhow!("map {map_name} max entries = {max_entries} exceeds clear limit {PLUGIN_CONTROL_MAP_CLEAR_MAX_ENTRIES}; delete keys explicitly"));
    }
    if m.map_type() == MapType::ARRAY || m.map_type() == MapType::PER_CPU_ARRAY {
        let per_cpu = if m.map_type() == MapType::PER_CPU_ARRAY {
            let possible = veer_ebpf::features::possible_cpu().map_err(|err| anyhow!("get possible CPUs: {err}"))?;
            Some(vec![vec![0u8; value_size]; possible])
        } else {
            None
        };
        let zero = vec![0u8; value_size];
        for index in 0..max_entries {
            let key = index.to_ne_bytes();
            let result = match &per_cpu {
                Some(values) => m.put_per_cpu_bytes(&key, values),
                None => m.put_raw(&key, &zero),
            };
            result.map_err(|err| anyhow!("zero map {map_name} index {index}: {err}"))?;
        }
        return Ok(());
    }
    let keys = m.keys().map_err(|err| anyhow!("iterate map {map_name}: {err}"))?;
    for key in keys {
        match m.delete_raw(&key) {
            Err(err) if !err.is_key_not_exist() => return Err(anyhow!("clear map {map_name}: {err}")),
            _ => {}
        }
    }
    Ok(())
}

/// Go `findPluginLoadedMap`: the plugin's map by name, in the object (or
/// in any of its objects for an empty object ID).
pub fn find_plugin_loaded_map<'a>(refs: &'a [LoadedPluginObjectRef], plugin_id: &str, object_id: &str, map_name: &str) -> Result<&'a Map> {
    let plugin_id = go_trim_space(&veer_gocompat::strings::to_lower(plugin_id)).to_string();
    let object_id = go_trim_space(&veer_gocompat::strings::to_lower(object_id)).to_string();
    let map_name = go_trim_space(map_name);
    if plugin_id.is_empty() || map_name.is_empty() {
        return Err(err_plugin_runtime_target_not_loaded());
    }
    for reference in refs {
        if reference.plugin_id != plugin_id || reference.coll.is_none() {
            continue;
        }
        if !object_id.is_empty() && reference.object_id != object_id {
            continue;
        }
        if let Some(m) = reference.map(map_name) {
            return Ok(m);
        }
    }
    Err(wrap_target_not_loaded(&format!("plugin {plugin_id} object {object_id} map {map_name}")))
}

/// Go `validatePluginMapKeyValue`.
pub fn validate_plugin_map_key_value(m: &Map, key: &[u8], value: &[u8]) -> Result<()> {
    if m.key_size() as usize != key.len() {
        return Err(anyhow!("map key size = {}, want {}", key.len(), m.key_size()));
    }
    if m.value_size() as usize != value.len() {
        return Err(anyhow!("map value size = {}, want {}", value.len(), m.value_size()));
    }
    Ok(())
}

/// Go's `%x` of a byte slice.
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
