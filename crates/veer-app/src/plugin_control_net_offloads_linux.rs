//! Port of internal/app/plugin_control_net_offloads_linux.go: the plugin API
//! reads and sets the eight legacy offload groups (rx, tx, sg, tso, ufo,
//! gso, gro, lro). Each group has its own legacy ethtool ioctl, the same
//! ones `ethtool -k` reads the group states with, so one socket and a few
//! ioctls replace an ethtool process per call.
//!
//! The ioctl itself is veer_sys::netlink::ethtool_value.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;

use anyhow::{anyhow, Result};
use veer_sys::netlink::Errno;

const IFNAMSIZ: usize = 16;
const ETHTOOL_GRXCSUM: u32 = 0x14;
const ETHTOOL_SRXCSUM: u32 = 0x15;
const ETHTOOL_GTXCSUM: u32 = 0x16;
const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_GSG: u32 = 0x18;
const ETHTOOL_SSG: u32 = 0x19;
const ETHTOOL_GTSO: u32 = 0x1e;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_GUFO: u32 = 0x21;
const ETHTOOL_SUFO: u32 = 0x22;
const ETHTOOL_GGSO: u32 = 0x23;
const ETHTOOL_SGSO: u32 = 0x24;
const ETHTOOL_GFLAGS: u32 = 0x25;
const ETHTOOL_SFLAGS: u32 = 0x26;
const ETHTOOL_GGRO: u32 = 0x2b;
const ETHTOOL_SGRO: u32 = 0x2c;

/// ETH_FLAG_LRO in linux/ethtool.h; LRO lives in the flags word.
const ETH_FLAG_LRO: u32 = 1 << 15;

/// Go `pluginOffloadIoctls`: name, get and set command of each group but
/// LRO.
const PLUGIN_OFFLOAD_IOCTLS: [(&str, u32, u32); 7] = [
    ("rx", ETHTOOL_GRXCSUM, ETHTOOL_SRXCSUM),
    ("tx", ETHTOOL_GTXCSUM, ETHTOOL_STXCSUM),
    ("sg", ETHTOOL_GSG, ETHTOOL_SSG),
    ("tso", ETHTOOL_GTSO, ETHTOOL_STSO),
    ("ufo", ETHTOOL_GUFO, ETHTOOL_SUFO),
    ("gso", ETHTOOL_GGSO, ETHTOOL_SGSO),
    ("gro", ETHTOOL_GGRO, ETHTOOL_SGRO),
];

/// Go `pluginOffloadDevice`.
pub struct PluginOffloadDevice {
    fd: OwnedFd,
    name: String,
}

/// Go `openPluginOffloadDevice`: the ioctl socket in the calling thread's
/// network namespace, where the interface is looked up.
pub fn open_plugin_offload_device(name: &str) -> Result<PluginOffloadDevice> {
    if name.is_empty() || name.len() >= IFNAMSIZ {
        return Err(anyhow!("invalid interface name {}", veer_gocompat::fmt::quote(name)));
    }
    let fd = rustix::net::socket_with(rustix::net::AddressFamily::INET, rustix::net::SocketType::DGRAM, rustix::net::SocketFlags::CLOEXEC, None)
        .map_err(|err| anyhow!("open ethtool socket: {}", Errno(err.raw_os_error())))?;
    Ok(PluginOffloadDevice { fd, name: name.to_string() })
}

impl PluginOffloadDevice {
    /// One SIOCETHTOOL with an `ethtool_value`; the errno on failure.
    fn ethtool(&self, cmd: u32, data: u32) -> std::result::Result<u32, i32> {
        use std::os::fd::AsFd;
        veer_sys::netlink::ethtool_value(self.fd.as_fd(), &self.name, cmd, data)
    }

    /// Go `read`: the group states as `ethtool -k` reports them. A group the
    /// driver cannot report reads as off, as ethtool prints it; when nothing
    /// can be read the device has no offload information at all.
    pub fn read(&self) -> Result<BTreeMap<String, bool>> {
        let mut out = BTreeMap::new();
        let mut first_err: Option<i32> = None;
        let mut readable = 0;
        for (name, get, _) in PLUGIN_OFFLOAD_IOCTLS {
            match self.ethtool(get, 0) {
                Ok(value) => {
                    out.insert(name.to_string(), value != 0);
                    readable += 1;
                }
                // Linux 4.14 dropped UFO; ethtool skips it the same way.
                Err(code) if get == ETHTOOL_GUFO && code == rustix::io::Errno::OPNOTSUPP.raw_os_error() => {}
                Err(code) => {
                    first_err.get_or_insert(code);
                    out.insert(name.to_string(), false);
                }
            }
        }
        match self.ethtool(ETHTOOL_GFLAGS, 0) {
            Ok(flags) => {
                out.insert("lro".to_string(), flags & ETH_FLAG_LRO != 0);
                readable += 1;
            }
            Err(code) => {
                first_err.get_or_insert(code);
                out.insert("lro".to_string(), false);
            }
        }
        if readable == 0 {
            if first_err == Some(rustix::io::Errno::NODEV.raw_os_error()) {
                return Err(anyhow!("link not found: {}", self.name));
            }
            // Go prints the first error with %v: a nil error reads "<nil>".
            let detail = first_err.map(|code| Errno(code).to_string()).unwrap_or_else(|| "<nil>".to_string());
            return Err(anyhow!("no offload information for {}: {detail}", self.name));
        }
        Ok(out)
    }

    /// Whether the checksum offload finishes any packet, not only plain IPv4
    /// and IPv6 ones; None when the device does not say.
    pub fn tx_generic(&self) -> Option<bool> {
        use std::os::fd::AsFd;
        veer_sys::netlink::ethtool_tx_generic(self.fd.as_fd(), &self.name).ok()
    }

    /// Go `set`: asks for each requested group state, then compares the
    /// result the way `ethtool -K` does: it fails only when a requested
    /// state was not reached and nothing on the device changed; a partly
    /// applied request succeeds. One case differs on purpose: a group the
    /// kernel no longer has (UFO, since 4.14) counts as off, so asking for
    /// it off succeeds where ethtool reports that it could not change the
    /// device.
    pub fn set(&self, want: &BTreeMap<String, bool>) -> Result<()> {
        let before = self.read()?;
        let mut failures: Vec<String> = Vec::new();
        for (name, enabled) in want {
            if let Err(err) = self.set_group(name, *enabled) {
                failures.push(format!("{name}: {err:#}"));
            }
        }
        let after = self.read()?;
        let missed: Vec<&str> = want.iter().filter(|(name, enabled)| after.get(*name).copied().unwrap_or(false) != **enabled).map(|(name, _)| name.as_str()).collect();
        if missed.is_empty() {
            return Ok(());
        }
        if after.iter().any(|(name, state)| before.get(name).copied().unwrap_or(false) != *state) {
            return Ok(());
        }
        let mut detail = format!("cannot change {}", missed.join(", "));
        if !failures.is_empty() {
            detail.push_str(&format!(" ({})", failures.join("; ")));
        }
        Err(anyhow!("could not change any device features on {}: {detail}", self.name))
    }

    /// Go `setGroup`.
    fn set_group(&self, name: &str, enabled: bool) -> Result<()> {
        if name == "lro" {
            let mut flags = self.ethtool(ETHTOOL_GFLAGS, 0).map_err(|code| anyhow::Error::new(Errno(code)))?;
            if enabled {
                flags |= ETH_FLAG_LRO;
            } else {
                flags &= !ETH_FLAG_LRO;
            }
            self.ethtool(ETHTOOL_SFLAGS, flags).map_err(|code| anyhow::Error::new(Errno(code)))?;
            return Ok(());
        }
        match PLUGIN_OFFLOAD_IOCTLS.iter().find(|(group, _, _)| *group == name) {
            Some((_, _, set)) => {
                self.ethtool(*set, enabled as u32).map_err(|code| anyhow::Error::new(Errno(code)))?;
                Ok(())
            }
            None => Err(anyhow!("unsupported offload feature {}", veer_gocompat::fmt::quote(name))),
        }
    }
}
