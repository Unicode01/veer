//! plugin_packet_metadata_linux_test.go (plugin_packet_metadata_test.go
//! tests the manifest normalizer, in plugin_manifest's tests).

use super::*;
use crate::kernel_plugin_pipeline_linux::{KernelPluginPipelineHookPlan, KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD};
use crate::model::{LoadedPlugin, PluginManifest};

/// Go `packetMetadataDesiredPlugin`.
fn desired(plugin_id: &str, object_id: &str, bindings: Vec<KernelPluginPacketMetadataBinding>) -> KernelPluginPipelineDesiredPlugin {
    let mut plugin = LoadedPlugin::default();
    plugin.set_manifest(PluginManifest { id: plugin_id.into(), ..Default::default() });
    KernelPluginPipelineDesiredPlugin {
        plugin,
        hooks: vec![KernelPluginPipelineHookPlan {
            plugin_id: plugin_id.into(),
            hook_id: "hook".into(),
            object_id: object_id.into(),
            object_path: format!("/tmp/{object_id}"),
            stage: KERNEL_PLUGIN_PIPELINE_STAGE_PRE_FORWARD.into(),
            packet_metadata: bindings,
            ..Default::default()
        }],
        warnings: Vec::new(),
    }
}

fn binding(slot: i64, namespace: &str, schema_version: i64, max_bytes: i64, access: &str) -> KernelPluginPacketMetadataBinding {
    KernelPluginPacketMetadataBinding { slot, namespace: namespace.into(), schema_version, max_bytes, access: access.into(), namespace_slot: 0 }
}

const READ: &str = "read";

// TestApplyKernelPluginPacketMetadataBindingsResolvesNamespaces.
#[test]
fn apply_kernel_plugin_packet_metadata_bindings_resolves_namespaces() {
    let (resolved, states) = apply_kernel_plugin_packet_metadata_bindings(
        vec![
            desired("producer", "producer.o", vec![binding(0, "producer/classification", 2, 24, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE)]),
            desired("consumer", "consumer.o", vec![binding(3, "producer/classification", 2, 24, READ)]),
            desired("other", "other.o", vec![binding(0, "other/flags", 1, 8, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE)]),
        ],
        BTreeMap::new(),
    );
    assert!(states.is_empty() && resolved.len() == 3, "resolved={resolved:?} states={states:?}");
    let slots: BTreeMap<String, u32> = resolved.iter().map(|item| (item.plugin.id().to_string(), item.hooks[0].packet_metadata[0].namespace_slot)).collect();
    assert!(slots["other"] == 0 && slots["producer"] == 1 && slots["consumer"] == slots["producer"], "namespace slots = {slots:?}");
}

// TestApplyKernelPluginPacketMetadataBindingsContainsInvalidPlugins.
#[test]
fn apply_kernel_plugin_packet_metadata_bindings_contains_invalid_plugins() {
    let (resolved, states) = apply_kernel_plugin_packet_metadata_bindings(
        vec![
            desired("producer", "producer.o", vec![binding(0, "producer/data", 1, 16, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE)]),
            desired("consumer", "consumer.o", vec![binding(0, "producer/data", 2, 16, READ)]),
            desired("healthy", "healthy.o", Vec::new()),
        ],
        BTreeMap::new(),
    );
    let ids: Vec<&str> = resolved.iter().map(|item| item.plugin.id()).collect();
    assert_eq!(ids, ["producer", "healthy"]);
    assert!(states["consumer"].error.contains("owner provides version 1"), "consumer state = {:?}", states["consumer"]);
}

// TestApplyKernelPluginPacketMetadataBindingsRejectsForeignWriterAndDependents.
#[test]
fn apply_kernel_plugin_packet_metadata_bindings_rejects_foreign_writer_and_dependents() {
    let (resolved, states) = apply_kernel_plugin_packet_metadata_bindings(
        vec![
            desired("intruder", "intruder.o", vec![binding(0, "owner/data", 1, 16, PLUGIN_PACKET_METADATA_ACCESS_READ_WRITE)]),
            desired("reader", "reader.o", vec![binding(0, "owner/data", 1, 16, READ)]),
            desired("healthy", "healthy.o", Vec::new()),
        ],
        BTreeMap::new(),
    );
    let ids: Vec<&str> = resolved.iter().map(|item| item.plugin.id()).collect();
    assert_eq!(ids, ["healthy"]);
    assert!(states["intruder"].error.contains("owned by plugin owner"), "intruder state = {:?}", states["intruder"]);
    assert!(states["reader"].error.contains("no active read_write owner"), "reader state = {:?}", states["reader"]);
}
