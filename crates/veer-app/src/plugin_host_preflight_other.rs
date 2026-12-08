//! Port of internal/app/plugin_host_preflight_other.go: the probes off
//! Linux, where none of these features exist.

use crate::model::PluginHostFeatureStatus;

fn unavailable(reason: &str) -> PluginHostFeatureStatus {
    PluginHostFeatureStatus { available: false, reason: reason.to_string() }
}

/// Go `pluginRawL2FeatureStatus`.
pub fn plugin_raw_l2_feature_status() -> PluginHostFeatureStatus {
    unavailable("raw L2 sockets require Linux")
}

/// Go `pluginNetOffloadFeatureStatus`.
pub fn plugin_net_offload_feature_status() -> PluginHostFeatureStatus {
    unavailable("network offload control requires Linux and ethtool")
}

/// Go `pluginNetworkNamespaceFeatureStatus`.
pub fn plugin_network_namespace_feature_status() -> PluginHostFeatureStatus {
    unavailable("network namespaces require Linux")
}

/// Go `pluginTunTapFeatureStatus`.
pub fn plugin_tun_tap_feature_status() -> PluginHostFeatureStatus {
    unavailable("TUN/TAP devices require Linux")
}
