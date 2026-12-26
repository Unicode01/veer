//! Items of group 3c-10's Go files (plugin_dataplane.go,
//! plugin_dataplane_linux.go, plugin_map_handoff_linux.go,
//! plugin_packet_metadata_linux.go) the TC pipeline, the XDP dispatcher and
//! the netfilter runtime use, re-exported from their modules.

// ======== plugin_dataplane.go ========

pub use crate::plugin_dataplane::{
    clone_plugin_runtime_snapshot, join_plugin_runtime_text, plugin_dataplane_stability_allowed, plugin_runtime_error_state, snapshot_plugins_mut,
    sorted_plugin_attachment_states, PluginRuntimeSnapshot,
};

// ======== plugin_dataplane_linux.go ========

pub use crate::plugin_dataplane_linux::{
    cleanup_loaded_plugin_object_cache, plugin_program_for_attach, unique_loaded_plugin_object_refs, LoadedPluginObject, LoadedPluginObjectRef,
    PluginProgramHandle,
};

// ======== plugin_map_handoff_linux.go ========

pub use crate::plugin_map_handoff_linux::{
    load_plugin_object_with_handoff, plugin_map_handoff_previous, plugin_object_stepped_back_from, plugin_versions, refresh_plugin_object_versions,
    PluginObjectCandidate,
};

// ======== plugin_packet_metadata_linux.go ========

pub use crate::plugin_packet_metadata_linux::*;
