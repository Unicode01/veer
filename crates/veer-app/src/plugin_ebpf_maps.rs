//! Port of internal/app/plugin_ebpf_maps.go: the plugin eBPF map host
//! methods (get, put, delete, clear, per-CPU reads, scans, ring buffer
//! reads, transactions) and their limits. The process manager asks the
//! kernel runtime, then the plugin dataplane runtime: the first that has
//! the plugin's map answers; "not loaded" from every one is the last such
//! error. The Linux controllers are in plugin_ebpf_maps_linux.rs.

use std::sync::{Arc, Weak};

use anyhow::Result;

use crate::plugin_runtime_update::{err_plugin_runtime_target_not_loaded, is_plugin_runtime_target_not_loaded};
use crate::procmgr::ProcessManager;

pub use crate::plugin_control_runtime::{PluginEBPFMapController, PluginEBPFPerCPUMapController};

/// Go `pluginControlMapScanDefaultEntries`.
pub const PLUGIN_CONTROL_MAP_SCAN_DEFAULT_ENTRIES: i64 = 64;
/// Go `pluginControlMapScanMaxEntries`.
pub const PLUGIN_CONTROL_MAP_SCAN_MAX_ENTRIES: i64 = 256;
/// Go `pluginControlMapScanDefaultBytes`.
pub const PLUGIN_CONTROL_MAP_SCAN_DEFAULT_BYTES: i64 = 256 << 10;
/// Go `pluginControlMapScanMaxBytes`.
pub const PLUGIN_CONTROL_MAP_SCAN_MAX_BYTES: i64 = 1 << 20;
/// Go `pluginControlRingDefaultRecords`.
pub const PLUGIN_CONTROL_RING_DEFAULT_RECORDS: i64 = 64;
/// Go `pluginControlRingMaxRecords`.
pub const PLUGIN_CONTROL_RING_MAX_RECORDS: i64 = 256;
/// Go `pluginControlRingDefaultBytes`.
pub const PLUGIN_CONTROL_RING_DEFAULT_BYTES: i64 = 256 << 10;
/// Go `pluginControlRingMaxBytes`.
pub const PLUGIN_CONTROL_RING_MAX_BYTES: i64 = 1 << 20;
/// Go `pluginControlMapTransactionMaxOps`.
pub const PLUGIN_CONTROL_MAP_TRANSACTION_MAX_OPS: usize = 256;
/// Go `pluginControlMapTransactionMaxBytes`.
pub const PLUGIN_CONTROL_MAP_TRANSACTION_MAX_BYTES: usize = 1 << 20;

/// Go `pluginEBPFMapMutationPut`.
pub const PLUGIN_EBPF_MAP_MUTATION_PUT: &str = "put";
/// Go `pluginEBPFMapMutationDelete`.
pub const PLUGIN_EBPF_MAP_MUTATION_DELETE: &str = "delete";

/// Go `pluginEBPFMapMutation`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginEBPFMapMutation {
    pub operation: String,
    pub object_id: String,
    pub map_name: String,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Go `pluginEBPFMapTransactionRequest`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginEBPFMapTransactionRequest {
    pub operations: Vec<PluginEBPFMapMutation>,
    pub commit: Option<PluginEBPFMapMutation>,
}

/// Go `pluginEBPFMapScanRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFMapScanRequest {
    pub cursor: Vec<u8>,
    pub limit: i64,
    pub max_bytes: i64,
}

/// Go `pluginEBPFMapScanEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginEBPFMapScanEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Go `pluginEBPFMapScanResult` (`cursor` empty is Go's nil).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginEBPFMapScanResult {
    pub entries: Vec<PluginEBPFMapScanEntry>,
    pub cursor: Vec<u8>,
    pub done: bool,
}

/// Go `pluginEBPFRingReadRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingReadRequest {
    pub max_records: i64,
    pub max_bytes: i64,
    pub timeout_ms: i64,
    /// A subscription's stop: when set, the first wait lasts until records
    /// come or the latch closes, and `timeout_ms` only applies where the
    /// latch cannot be polled.
    pub wake: Option<std::sync::Arc<crate::procmgr::Latch>>,
}

/// Go `pluginEBPFRingRecord`.
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingRecord {
    pub raw_sample: Vec<u8>,
    pub remaining: i64,
}

/// Go `pluginEBPFRingReadResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginEBPFRingReadResult {
    pub records: Vec<PluginEBPFRingRecord>,
    pub bytes: i64,
    pub dropped_records: u64,
    pub remaining: i64,
    pub timed_out: bool,
    pub limit_reached: bool,
}

/// Go `pluginEBPFMapTransactionController`.
pub trait PluginEBPFMapTransactionController: Send + Sync {
    fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()>;
}

/// Go `pluginEBPFMapScanController`.
pub trait PluginEBPFMapScanController: Send + Sync {
    fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult>;
}

/// Go `pluginEBPFRingReadController`.
pub trait PluginEBPFRingReadController: Send + Sync {
    fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult>;
}

/// A plugin map opened for `ebpf.mapOpen`: a descriptor of its own (the
/// native worker reads the map through it) and the map's shape.
#[derive(Debug)]
pub struct PluginEBPFMapHandle {
    #[cfg(unix)]
    pub fd: std::os::fd::OwnedFd,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub per_cpu: bool,
    /// The kernel's ID of the map; 0 when it does not report one.
    pub id: u32,
}

/// Not in Go: opens one of a plugin's maps for `ebpf.mapOpen`.
pub trait PluginEBPFMapOpenController: Send + Sync {
    fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle>;
}

/// The controllers a runtime implements (Go's interface assertions on the
/// candidate).
#[derive(Clone, Copy, Default)]
pub struct PluginEBPFMapControllers<'a> {
    pub map: Option<&'a dyn PluginEBPFMapController>,
    pub per_cpu: Option<&'a dyn PluginEBPFPerCPUMapController>,
    pub transaction: Option<&'a dyn PluginEBPFMapTransactionController>,
    pub scan: Option<&'a dyn PluginEBPFMapScanController>,
    pub ring_read: Option<&'a dyn PluginEBPFRingReadController>,
    pub open: Option<&'a dyn PluginEBPFMapOpenController>,
}

impl ProcessManager {
    /// Go's `[]any{pm.kernelRuntime, pm.pluginRuntime}` with each one's
    /// controllers.
    fn plugin_map_controller_candidates(&self) -> Vec<PluginEBPFMapControllers<'_>> {
        let mut out = Vec::with_capacity(2);
        if let Some(kernel) = self.kernel_runtime.as_deref() {
            out.push(kernel.plugin_map_controllers());
        }
        if let Some(plugin) = self.plugin_runtime() {
            out.push(plugin.plugin_map_controllers());
        }
        out
    }

    /// The loop of Go's map methods.
    fn first_plugin_map_controller<T>(&self, mut call: impl FnMut(&PluginEBPFMapControllers<'_>) -> Option<Result<T>>) -> Result<T> {
        let mut not_loaded = None;
        for candidate in self.plugin_map_controller_candidates() {
            match call(&candidate) {
                None => continue,
                Some(Ok(value)) => return Ok(value),
                Some(Err(err)) if is_plugin_runtime_target_not_loaded(&err) => not_loaded = Some(err),
                Some(Err(err)) => return Err(err),
            }
        }
        Err(not_loaded.unwrap_or_else(err_plugin_runtime_target_not_loaded))
    }

    /// Go `GetPluginMapValue`.
    pub fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        self.first_plugin_map_controller(|c| c.map.map(|m| m.get_plugin_map_value(plugin_id, object_id, map_name, key)))
    }

    /// Go `GetPluginMapPerCPUValues`.
    pub fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.first_plugin_map_controller(|c| c.per_cpu.map(|m| m.get_plugin_map_per_cpu_values(plugin_id, object_id, map_name, key)))
    }

    /// Go `ScanPluginMap`.
    pub fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        self.first_plugin_map_controller(|c| c.scan.map(|m| m.scan_plugin_map(plugin_id, object_id, map_name, request)))
    }

    /// Go `ReadPluginRingBuffer`.
    pub fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        self.first_plugin_map_controller(|c| c.ring_read.map(|m| m.read_plugin_ring_buffer(plugin_id, object_id, map_name, request)))
    }

    /// Opens a plugin map for `ebpf.mapOpen`.
    pub fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle> {
        self.first_plugin_map_controller(|c| c.open.map(|m| m.open_plugin_map(plugin_id, object_id, map_name)))
    }

    /// Go `PutPluginMapValue`.
    pub fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map.map(|m| m.put_plugin_map_value(plugin_id, object_id, map_name, key, value)))
    }

    /// Go `TransactionPluginMaps`.
    pub fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
        self.first_plugin_map_controller(|c| c.transaction.map(|m| m.transaction_plugin_maps(plugin_id, request)))
    }

    /// Go `DeletePluginMapValue`.
    pub fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map.map(|m| m.delete_plugin_map_value(plugin_id, object_id, map_name, key)))
    }

    /// Go `ClearPluginMap`.
    pub fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
        self.first_plugin_map_controller(|c| c.map.map(|m| m.clear_plugin_map(plugin_id, object_id, map_name)))
    }
}

/// The process manager as the control runtime's map controller and update
/// providers (Go passes `pm` itself); held weakly, as the manager owns the
/// control runtime. A manager that is gone has no plugin maps loaded.
pub struct ProcessManagerController(pub Weak<ProcessManager>);

impl ProcessManagerController {
    fn pm(&self) -> Result<Arc<ProcessManager>> {
        self.0.upgrade().ok_or_else(err_plugin_runtime_target_not_loaded)
    }
}

impl PluginEBPFMapController for ProcessManagerController {
    fn get_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<u8>> {
        self.pm()?.get_plugin_map_value(plugin_id, object_id, map_name, key)
    }
    fn put_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.pm()?.put_plugin_map_value(plugin_id, object_id, map_name, key, value)
    }
    fn delete_plugin_map_value(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<()> {
        self.pm()?.delete_plugin_map_value(plugin_id, object_id, map_name, key)
    }
    fn clear_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<()> {
        self.pm()?.clear_plugin_map(plugin_id, object_id, map_name)
    }
}

impl PluginEBPFPerCPUMapController for ProcessManagerController {
    fn get_plugin_map_per_cpu_values(&self, plugin_id: &str, object_id: &str, map_name: &str, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.pm()?.get_plugin_map_per_cpu_values(plugin_id, object_id, map_name, key)
    }
}

impl PluginEBPFMapTransactionController for ProcessManagerController {
    fn transaction_plugin_maps(&self, plugin_id: &str, request: &PluginEBPFMapTransactionRequest) -> Result<()> {
        self.pm()?.transaction_plugin_maps(plugin_id, request)
    }
}

impl PluginEBPFMapScanController for ProcessManagerController {
    fn scan_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFMapScanRequest) -> Result<PluginEBPFMapScanResult> {
        self.pm()?.scan_plugin_map(plugin_id, object_id, map_name, request)
    }
}

impl PluginEBPFMapOpenController for ProcessManagerController {
    fn open_plugin_map(&self, plugin_id: &str, object_id: &str, map_name: &str) -> Result<PluginEBPFMapHandle> {
        self.pm()?.open_plugin_map(plugin_id, object_id, map_name)
    }
}

impl PluginEBPFRingReadController for ProcessManagerController {
    fn read_plugin_ring_buffer(&self, plugin_id: &str, object_id: &str, map_name: &str, request: &PluginEBPFRingReadRequest) -> Result<PluginEBPFRingReadResult> {
        self.pm()?.read_plugin_ring_buffer(plugin_id, object_id, map_name, request)
    }
}

impl crate::plugin_control_runtime::PluginRuntimeDataApplierProvider for ProcessManagerController {
    fn plugin_runtime_data_appliers(&self) -> Vec<Arc<dyn crate::plugin_control_runtime::PluginRuntimeDataApplier>> {
        self.0.upgrade().map(|pm| pm.plugin_runtime_data_appliers()).unwrap_or_default()
    }
}

impl crate::plugin_control_runtime::PluginResourceRuntimeUpdateProvider for ProcessManagerController {
    fn apply_plugin_resource_runtime_update(&self, plugin: &crate::model::LoadedPlugin, resource: &crate::model::PluginResource) -> Result<()> {
        self.pm()?.apply_plugin_resource_runtime_update(plugin, resource)
    }
}

impl crate::plugin_control_runtime::PluginActionRuntimeUpdateProvider for ProcessManagerController {
    fn apply_plugin_action_runtime_update(&self, plugin: &crate::model::LoadedPlugin, action: &crate::model::PluginAction, payload: &[u8]) -> Result<()> {
        self.pm()?.apply_plugin_action_runtime_update(plugin, action, payload)
    }
}

impl crate::plugin_control_runtime::PluginResourceControlReconcileProvider for ProcessManagerController {
    fn apply_plugin_resource_reconcile_from_control(&self, plugin: &crate::model::LoadedPlugin, resource: &crate::model::PluginResource) -> Result<()> {
        self.pm()?.apply_plugin_resource_reconcile_from_control(plugin, resource)
    }
}
