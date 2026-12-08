//! Port of internal/app/plugin_packet_metadata_linux.go: the packet
//! metadata namespaces TC plugin hooks share. A namespace has one writer
//! plugin with one contract (schema version, size); readers bind it by
//! name. Each namespace gets a host-wide slot, and every loaded object's
//! binding map tells its programs which host slot backs each of its local
//! slots.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use veer_ebpf::{CollectionSpec, Map, MapType};
use veer_gocompat::fmt::quote;
use veer_gocompat::json::GoSlice;

use crate::kernel_plugin_pipeline_linux::KernelPluginPipelineDesiredPlugin;
use crate::kernel_runtime_linux::{
    KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4,
    KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6, KERNEL_TC_PACKET_METADATA_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_MAP_NAME_V6,
};
use crate::model::{PluginPacketMetadataBinding, PluginRuntimeState};
use crate::plugin_dataplane::plugin_runtime_error_state;
use crate::plugin_runtime::{PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE, PLUGIN_PACKET_METADATA_BINDING_LIMIT, PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT};


pub const KERNEL_PLUGIN_PACKET_METADATA_ACCESS_READ: u8 = 1;
pub const KERNEL_PLUGIN_PACKET_METADATA_ACCESS_WRITE: u8 = 2;

veer_gocompat::go_json_struct! {
    /// Go `kernelPluginPacketMetadataBinding`: a hook's binding (the
    /// embedded PluginPacketMetadataBinding's fields) with the host-wide
    /// slot of its namespace (`NamespaceSlot`, no JSON tag).
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct KernelPluginPacketMetadataBinding ["app.kernelPluginPacketMetadataBinding"] {
        pub slot: i64 => "slot" as "int",
        pub namespace: String => "namespace",
        pub schema_version: i64 => "schema_version" as "int",
        pub max_bytes: i64 => "max_bytes" as "int",
        pub access: String => "access",
        pub namespace_slot: u32 => "NamespaceSlot" as "uint32",
    }
}

impl KernelPluginPacketMetadataBinding {
    /// The embedded `PluginPacketMetadataBinding`.
    pub fn binding(&self) -> PluginPacketMetadataBinding {
        PluginPacketMetadataBinding {
            slot: self.slot,
            namespace: self.namespace.clone(),
            schema_version: self.schema_version,
            max_bytes: self.max_bytes,
            access: self.access.clone(),
        }
    }
}

veer_ebpf::pod! {
    /// Go `kernelTCPluginMetadataBindingV1` (12 bytes).
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelTCPluginMetadataBindingV1 {
        pub namespace_slot: u32,
        pub schema_version: u32,
        pub max_bytes: u16,
        pub access: u8,
        pub reserved: u8,
    }
}

/// Go `kernelPluginPacketMetadataBindings`.
pub fn kernel_plugin_packet_metadata_bindings(values: &[PluginPacketMetadataBinding]) -> Vec<KernelPluginPacketMetadataBinding> {
    values
        .iter()
        .map(|value| KernelPluginPacketMetadataBinding {
            slot: value.slot,
            namespace: value.namespace.clone(),
            schema_version: value.schema_version,
            max_bytes: value.max_bytes,
            access: value.access.clone(),
            namespace_slot: 0,
        })
        .collect()
}

/// Go `pluginPacketMetadataBindingsForState` (nil for none).
pub fn plugin_packet_metadata_bindings_for_state(values: &[KernelPluginPacketMetadataBinding]) -> GoSlice<PluginPacketMetadataBinding> {
    if values.is_empty() {
        return GoSlice::nil();
    }
    values.iter().map(KernelPluginPacketMetadataBinding::binding).collect()
}

/// Go `kernelPluginPacketMetadataAccess`.
pub fn kernel_plugin_packet_metadata_access(value: &str) -> u8 {
    let mut access = KERNEL_PLUGIN_PACKET_METADATA_ACCESS_READ;
    if value == PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE {
        access |= KERNEL_PLUGIN_PACKET_METADATA_ACCESS_WRITE;
    }
    access
}

/// Go `applyKernelPluginPacketMetadataBindings`: assigns the namespace
/// slots, or rejects the plugins whose bindings conflict (and checks the
/// rest again).
pub fn apply_kernel_plugin_packet_metadata_bindings(
    mut desired: Vec<KernelPluginPipelineDesiredPlugin>,
    mut states: BTreeMap<String, PluginRuntimeState>,
) -> (Vec<KernelPluginPipelineDesiredPlugin>, BTreeMap<String, PluginRuntimeState>) {
    while !desired.is_empty() {
        match validate_kernel_plugin_packet_metadata_bindings(&desired) {
            Ok(namespace_slots) => {
                for item in desired.iter_mut() {
                    for hook in item.hooks.iter_mut() {
                        for binding in hook.packet_metadata.iter_mut() {
                            binding.namespace_slot = namespace_slots.get(&binding.namespace).copied().unwrap_or(0);
                        }
                    }
                }
                return (desired, states);
            }
            Err(invalid) => {
                let before = desired.len();
                let mut filtered = Vec::with_capacity(desired.len());
                for item in desired {
                    match invalid.get(item.plugin.id()) {
                        Some(message) => {
                            states.insert(item.plugin.id().to_string(), plugin_runtime_error_state(message));
                        }
                        None => filtered.push(item),
                    }
                }
                if filtered.len() == before {
                    return (filtered, states);
                }
                desired = filtered;
            }
        }
    }
    (desired, states)
}

/// Go `validateKernelPluginPacketMetadataBindings`: the slot of every
/// namespace (sorted names), or the problems by plugin.
fn validate_kernel_plugin_packet_metadata_bindings(
    desired: &[KernelPluginPipelineDesiredPlugin],
) -> std::result::Result<BTreeMap<String, u32>, BTreeMap<String, String>> {
    let mut invalid: BTreeMap<String, String> = BTreeMap::new();
    let add_issue = |invalid: &mut BTreeMap<String, String>, plugin_id: &str, message: String| match invalid.get_mut(plugin_id) {
        None => {
            invalid.insert(plugin_id.to_string(), message);
        }
        Some(previous) if previous.is_empty() => *previous = message,
        Some(previous) => {
            if !previous.contains(&message) {
                previous.push_str("; ");
                previous.push_str(&message);
            }
        }
    };
    #[derive(PartialEq, Eq)]
    struct LocalBinding {
        namespace: String,
        schema_version: i64,
        max_bytes: i64,
    }
    #[derive(PartialEq, Eq, Clone)]
    struct Contract {
        schema_version: i64,
        max_bytes: i64,
        writer_plugin: String,
    }
    let mut local_slots: BTreeMap<String, LocalBinding> = BTreeMap::new();
    let mut writers: BTreeMap<String, Contract> = BTreeMap::new();
    let mut namespaces: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for item in desired {
        let plugin_id = item.plugin.id();
        for hook in &item.hooks {
            for binding in &hook.packet_metadata {
                namespaces.insert(binding.namespace.clone());
                let local_key = format!("{plugin_id}\x00{}\x00{}", hook.object_id, binding.slot);
                let current = LocalBinding { namespace: binding.namespace.clone(), schema_version: binding.schema_version, max_bytes: binding.max_bytes };
                match local_slots.get(&local_key) {
                    Some(previous) if *previous != current => add_issue(
                        &mut invalid,
                        plugin_id,
                        format!("object {} packet metadata slot {} has conflicting bindings", hook.object_id, binding.slot),
                    ),
                    Some(_) => {}
                    None => {
                        local_slots.insert(local_key, current);
                    }
                }
                let owner = binding.namespace.split_once('/').map(|(owner, _)| owner).unwrap_or(&binding.namespace);
                if binding.access != PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE {
                    continue;
                }
                if owner != plugin_id {
                    add_issue(
                        &mut invalid,
                        plugin_id,
                        format!("packet metadata namespace {} is owned by plugin {owner} and cannot be opened read_write", binding.namespace),
                    );
                    continue;
                }
                let contract = Contract { schema_version: binding.schema_version, max_bytes: binding.max_bytes, writer_plugin: plugin_id.to_string() };
                match writers.get(&binding.namespace).cloned() {
                    Some(previous) if previous != contract => {
                        add_issue(
                            &mut invalid,
                            plugin_id,
                            format!(
                                "packet metadata writer contract for {} conflicts with schema version {} and max bytes {}",
                                binding.namespace, previous.schema_version, previous.max_bytes
                            ),
                        );
                        add_issue(&mut invalid, &previous.writer_plugin, format!("packet metadata writer contract for {} is inconsistent", binding.namespace));
                    }
                    Some(_) => {}
                    None => {
                        writers.insert(binding.namespace.clone(), contract);
                    }
                }
            }
        }
    }
    for item in desired {
        let plugin_id = item.plugin.id();
        for hook in &item.hooks {
            for binding in &hook.packet_metadata {
                let Some(writer) = writers.get(&binding.namespace) else {
                    add_issue(&mut invalid, plugin_id, format!("packet metadata namespace {} has no active read_write owner", binding.namespace));
                    continue;
                };
                if binding.schema_version != writer.schema_version || binding.max_bytes != writer.max_bytes {
                    add_issue(
                        &mut invalid,
                        plugin_id,
                        format!(
                            "packet metadata namespace {} requires schema version {} and max bytes {}, owner provides version {} and {} bytes",
                            binding.namespace, binding.schema_version, binding.max_bytes, writer.schema_version, writer.max_bytes
                        ),
                    );
                }
            }
        }
    }
    if namespaces.len() as i64 > PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT {
        let message = format!("packet metadata namespace count {} exceeds limit {PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT}", namespaces.len());
        for item in desired {
            if item.hooks.iter().any(|hook| !hook.packet_metadata.is_empty()) {
                add_issue(&mut invalid, item.plugin.id(), message.clone());
            }
        }
    }
    if !invalid.is_empty() {
        return Err(invalid);
    }
    Ok(namespaces.into_iter().enumerate().map(|(index, namespace)| (namespace, index as u32)).collect())
}

/// Go `kernelPluginObjectMetadataBindings`: per plugin object (key
/// `plugin\0object\0path`), its bindings by local slot (a read_write
/// binding of a slot wins).
pub fn kernel_plugin_object_metadata_bindings(desired: &[KernelPluginPipelineDesiredPlugin]) -> BTreeMap<String, Vec<KernelPluginPacketMetadataBinding>> {
    let mut objects: BTreeMap<String, BTreeMap<i64, KernelPluginPacketMetadataBinding>> = BTreeMap::new();
    for item in desired {
        for hook in &item.hooks {
            if hook.packet_metadata.is_empty() {
                continue;
            }
            let object = objects.entry(kernel_plugin_object_metadata_key(item.plugin.id(), &hook.object_id, &hook.object_path)).or_default();
            for binding in &hook.packet_metadata {
                let mut binding = binding.clone();
                if object.get(&binding.slot).is_some_and(|previous| previous.access == PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE) {
                    binding.access = PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE.to_string();
                }
                object.insert(binding.slot, binding);
            }
        }
    }
    objects.into_iter().map(|(key, values)| (key, values.into_values().collect())).collect()
}

/// Go `kernelPluginObjectMetadataKey`.
pub fn kernel_plugin_object_metadata_key(plugin_id: &str, object_id: &str, object_path: &str) -> String {
    format!("{plugin_id}\x00{object_id}\x00{object_path}")
}

/// Go `validateKernelPluginPacketMetadataObjectSpec`.
pub fn validate_kernel_plugin_packet_metadata_object_spec(spec: Option<&CollectionSpec>, object_path: &str) -> Result<()> {
    let Some(spec) = spec else {
        return Err(anyhow!("plugin object {object_path} packet metadata spec is unavailable"));
    };
    let Some(binding_spec) = spec.maps.get(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME) else {
        return Err(anyhow!(
            "plugin object {object_path} must declare host-managed map {} for packet metadata",
            quote(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME)
        ));
    };
    if binding_spec.map_type != MapType::ARRAY
        || binding_spec.key_size != 4
        || binding_spec.value_size != 12
        || (binding_spec.max_entries as i64) < PLUGIN_PACKET_METADATA_BINDING_LIMIT
    {
        return Err(anyhow!(
            "plugin object {object_path} declares incompatible map {}: type={} key_size={} value_size={} max_entries={}",
            quote(KERNEL_TC_PACKET_METADATA_BINDINGS_MAP_NAME),
            binding_spec.map_type,
            binding_spec.key_size,
            binding_spec.value_size,
            binding_spec.max_entries
        ));
    }
    for (names, value_size, min_entries) in [
        ([KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_GENERATION_MAP_NAME_V6], 8u32, 1i64),
        ([KERNEL_TC_PACKET_METADATA_MAP_NAME_V4, KERNEL_TC_PACKET_METADATA_MAP_NAME_V6], 80u32, PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT),
    ] {
        for name in names {
            let Some(map_spec) = spec.maps.get(name) else {
                return Err(anyhow!("plugin object {object_path} must declare shared map {} for packet metadata", quote(name)));
            };
            if map_spec.map_type != MapType::PER_CPU_ARRAY || map_spec.key_size != 4 || map_spec.value_size != value_size || (map_spec.max_entries as i64) < min_entries {
                return Err(anyhow!(
                    "plugin object {object_path} declares incompatible map {}: type={} key_size={} value_size={} max_entries={}",
                    quote(name),
                    map_spec.map_type,
                    map_spec.key_size,
                    map_spec.value_size,
                    map_spec.max_entries
                ));
            }
        }
    }
    Ok(())
}

/// Go `populateKernelPluginPacketMetadataBindings`.
pub fn populate_kernel_plugin_packet_metadata_bindings(binding_map: Option<&Map>, bindings: &[KernelPluginPacketMetadataBinding]) -> Result<()> {
    let Some(binding_map) = binding_map else {
        return Err(anyhow!("packet metadata binding map is unavailable"));
    };
    for binding in bindings {
        if binding.slot < 0 || binding.slot >= PLUGIN_PACKET_METADATA_BINDING_LIMIT || binding.namespace_slot as i64 >= PLUGIN_PACKET_METADATA_NAMESPACE_LIMIT {
            return Err(anyhow!(
                "packet metadata binding {} has invalid slots local={} namespace={}",
                binding.namespace,
                binding.slot,
                binding.namespace_slot
            ));
        }
        let value = KernelTCPluginMetadataBindingV1 {
            namespace_slot: binding.namespace_slot,
            schema_version: binding.schema_version as u32,
            max_bytes: binding.max_bytes as u16,
            access: kernel_plugin_packet_metadata_access(&binding.access),
            reserved: 0,
        };
        binding_map
            .put(&(binding.slot as u32), &value)
            .map_err(|err| anyhow!("put local slot {} namespace {}: {err}", binding.slot, binding.namespace))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
