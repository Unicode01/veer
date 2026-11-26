//! Port of internal/app/plugin_host_preflight_linux.go: the probes behind
//! the raw L2, offload, network namespace and TUN/TAP features.

use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use rustix::fs::{Access, Mode, OFlags};
use rustix::thread::CapabilitySet;

use crate::model::PluginHostFeatureStatus;

fn errno_text(err: rustix::io::Errno) -> String {
    veer_gocompat::os::io_text(&std::io::Error::from(err))
}

fn unavailable(reason: String) -> PluginHostFeatureStatus {
    PluginHostFeatureStatus { available: false, reason }
}

fn available() -> PluginHostFeatureStatus {
    PluginHostFeatureStatus { available: true, reason: String::new() }
}

/// Go `pluginRawL2FeatureStatus`: an AF_PACKET socket, probed once.
pub fn plugin_raw_l2_feature_status() -> PluginHostFeatureStatus {
    static PROBE: OnceLock<PluginHostFeatureStatus> = OnceLock::new();
    PROBE
        .get_or_init(|| match socket2::Socket::new(socket2::Domain::PACKET, socket2::Type::RAW, None) {
            Ok(_) => available(),
            Err(err) => unavailable(format!("raw L2 socket unavailable: {}", veer_gocompat::os::io_text(&err))),
        })
        .clone()
}

/// Go `pluginNetOffloadFeatureStatus`: offloads are read and set with
/// ethtool ioctls on an AF_INET socket, so the ethtool tool itself is not
/// needed.
pub fn plugin_net_offload_feature_status() -> PluginHostFeatureStatus {
    match socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None) {
        Ok(_) => available(),
        Err(err) => unavailable(format!("network offload control unavailable: {}", veer_gocompat::os::io_text(&err))),
    }
}

/// Go `pluginControlNamedNetNSDir` (plugin_control_netns_linux.go,
/// RIIR-NEEDS(3c-7), faithful).
pub const PLUGIN_CONTROL_NAMED_NETNS_DIR: &str = "/run/netns";

/// Go `pluginNetworkNamespaceFeatureStatus`.
pub fn plugin_network_namespace_feature_status() -> PluginHostFeatureStatus {
    const PREFIX: &str = "network namespace provider unavailable: ";
    if let Err(err) = plugin_require_effective_capabilities(&[(12, CapabilitySet::NET_ADMIN), (21, CapabilitySet::SYS_ADMIN)]) {
        return unavailable(format!("{PREFIX}{err:#}"));
    }
    match crate::plugin_control_mountns_linux::open_linux_plugin_host_mount_namespace() {
        Ok(fd) => drop(fd),
        Err(err) => return unavailable(format!("{PREFIX}{err:#}")),
    }
    if let Err(err) = rustix::fs::open("/proc/self/ns/net", OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()) {
        return unavailable(format!("{PREFIX}{}", errno_text(err)));
    }
    let mut path = PLUGIN_CONTROL_NAMED_NETNS_DIR;
    match std::fs::metadata(path) {
        Ok(info) => {
            if !info.is_dir() {
                return unavailable(format!("{PREFIX}/run/netns is not a directory"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => path = "/run",
        Err(err) => return unavailable(format!("{PREFIX}{}", veer_gocompat::os::path_error("stat", path, &err))),
    }
    if let Err(err) = rustix::fs::access(path, Access::WRITE_OK | Access::EXEC_OK) {
        return unavailable(format!("{PREFIX}{}", errno_text(err)));
    }
    available()
}

/// Go `pluginTunTapFeatureStatus`.
pub fn plugin_tun_tap_feature_status() -> PluginHostFeatureStatus {
    const PREFIX: &str = "TUN/TAP provider unavailable: ";
    if let Err(err) = plugin_require_effective_capabilities(&[(12, CapabilitySet::NET_ADMIN)]) {
        return unavailable(format!("{PREFIX}{err:#}"));
    }
    match rustix::fs::open("/dev/net/tun", OFlags::RDWR | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(_) => available(),
        Err(err) => unavailable(format!("{PREFIX}{}", errno_text(err))),
    }
}

/// Go `pluginRequireEffectiveCapabilities`: each capability (its number,
/// for Go's message, and its bit) is in the effective set.
pub fn plugin_require_effective_capabilities(capabilities: &[(u32, CapabilitySet)]) -> Result<()> {
    let sets = rustix::thread::capabilities(None).map_err(|err| anyhow!("{}", errno_text(err)))?;
    for (number, capability) in capabilities {
        if !sets.effective.contains(*capability) {
            return Err(anyhow!("effective capability {number} is missing"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Go TestPluginNetOffloadFeatureStatusDoesNotNeedEthtool: offloads go
    /// through ethtool ioctls, so a host without the ethtool tool still
    /// offers them (the Go test hid ethtool from PATH; nothing here looks
    /// for it).
    #[test]
    fn net_offload_feature_status_does_not_need_ethtool() {
        let status = super::plugin_net_offload_feature_status();
        assert!(status.available && status.reason.is_empty(), "{status:?}");
    }

    #[test]
    fn capability_numbers_match_go() {
        use rustix::thread::CapabilitySet;
        assert_eq!(CapabilitySet::NET_ADMIN.bits(), 1 << 12);
        assert_eq!(CapabilitySet::SYS_ADMIN.bits(), 1 << 21);
    }
}
