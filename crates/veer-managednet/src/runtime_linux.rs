//! Port of internal/managednet/runtime_linux.go: the host side of the IPv4
//! runtime (forwarding sysctls, the bridge, the gateway address, the DHCPv4
//! servers).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::equal_fold;
use veer_netservice::DHCPv4Manager;
use veer_sys::goip::{self, IpNet};
use veer_sys::netlink::{self, Addr, Bridge, Link, LinkAttrs, LinkKind};
use veer_sys::nlretry;

use crate::gostd::{filepath, path_error};
use crate::runtime::{DHCPv4Config, DHCPv4LeaseRecord, DHCPv4RuntimeState, IPv4AddressSpec, InterfaceSpec, NetOps};
use crate::types::{normalize_managed_network_bridge_mode, BRIDGE_MODE_CREATE, BRIDGE_MODE_EXISTING};

struct LinuxNetOps {
    dhcpv4: DHCPv4Manager,
}

/// Go `NewLinuxNetOps`: the host operations with their own DHCPv4 manager.
pub fn new_linux_net_ops() -> Arc<dyn NetOps> {
    Arc::new(LinuxNetOps { dhcpv4: DHCPv4Manager::new() })
}

impl NetOps for LinuxNetOps {
    fn ensure_ipv4_forwarding_enabled(&self) -> Result<()> {
        write_linux_ipv4_sysctl("/proc/sys/net/ipv4/ip_forward", "1\n")?;
        write_linux_ipv4_sysctl("/proc/sys/net/ipv4/conf/all/forwarding", "1\n")?;
        write_linux_ipv4_sysctl("/proc/sys/net/ipv4/conf/default/forwarding", "1\n")
    }

    /// Also enables forwarding on the interface's master, if it has one.
    fn ensure_ipv4_forwarding_enabled_on_interface(&self, interface_name: &str) -> Result<()> {
        let interface_name = interface_name.trim();
        if interface_name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf", interface_name, "forwarding"]), "1\n")?;
        let Ok(link) = nlretry::link_by_name(interface_name) else {
            return Ok(());
        };
        if link.attrs.master_index <= 0 {
            return Ok(());
        }
        match netlink::link_by_index(link.attrs.master_index) {
            Ok(master) if !master.attrs.name.trim().is_empty() => {
                write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf", &master.attrs.name, "forwarding"]), "1\n")
            }
            _ => Ok(()),
        }
    }

    fn ensure_managed_network_interface(&self, spec: &InterfaceSpec) -> Result<()> {
        ensure_managed_network_interface_linux(spec)
    }

    fn ensure_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let (link, mut addr) = linux_managed_network_ipv4_address_from_spec(spec)?;
        if linux_has_ipv4_address(&link, &addr)? {
            return Ok(());
        }
        netlink::addr_replace(Some(&link), &mut addr)
    }

    /// A missing link or address counts as deleted.
    fn delete_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let (link, mut addr) = match linux_managed_network_ipv4_address_from_spec(spec) {
            Ok(v) => v,
            Err(err) if netlink::is_link_not_found(&err) => return Ok(()),
            Err(err) => return Err(err),
        };
        match netlink::addr_del(Some(&link), &mut addr) {
            Err(err) if managed_network_ipv4_address_delete_error_is_absent(&err) => Ok(()),
            other => other,
        }
    }

    fn set_managed_network_gateways(&self, gateways: &BTreeMap<String, Ipv4Addr>) -> Result<()> {
        veer_netservice::set_guest_gateways(gateways)
    }

    fn ensure_managed_network_dhcpv4(&self, config: &DHCPv4Config) -> Result<()> {
        self.dhcpv4.ensure(config)
    }

    fn delete_managed_network_dhcpv4(&self, bridge: &str) -> Result<()> {
        self.dhcpv4.delete(bridge)
    }

    fn snapshot_managed_network_dhcpv4_states(&self) -> HashMap<String, DHCPv4RuntimeState> {
        self.dhcpv4.snapshot()
    }

    fn snapshot_managed_network_dhcpv4_leases(&self) -> Vec<DHCPv4LeaseRecord> {
        self.dhcpv4.leases()
    }

    fn restore_managed_network_dhcpv4_leases(&self, records: Vec<DHCPv4LeaseRecord>) {
        self.dhcpv4.restore(records);
    }
}

/// Go `managedNetworkIPv4AddressDeleteErrorIsAbsent`: ESRCH, ENOENT, ENODEV
/// or EADDRNOTAVAIL.
pub(crate) fn managed_network_ipv4_address_delete_error_is_absent(err: &anyhow::Error) -> bool {
    [libc_errno::ESRCH, libc_errno::ENOENT, libc_errno::ENODEV, libc_errno::EADDRNOTAVAIL].iter().any(|code| netlink::errno_is(err, *code))
}

mod libc_errno {
    pub const ENOENT: i32 = 2;
    pub const ESRCH: i32 = 3;
    pub const ENODEV: i32 = 19;
    pub const EADDRNOTAVAIL: i32 = 99;
}

/// Go `ensureManagedNetworkInterface` (repair) and
/// `linuxNetOps.EnsureManagedNetworkInterface`: creates a missing bridge in
/// create mode, fixes the MTU and VLAN filtering of a created bridge and
/// sets the link up. Bridges are never deleted.
pub(crate) fn ensure_managed_network_interface_linux(spec: &InterfaceSpec) -> Result<()> {
    let interface_name = spec.name.trim();
    let mode = normalize_managed_network_bridge_mode(&spec.mode);
    if interface_name.is_empty() {
        return Err(anyhow!("interface is required"));
    }

    let link = match nlretry::link_by_name(interface_name) {
        Ok(link) => link,
        Err(err) if netlink::is_link_not_found(&err) => {
            if mode == BRIDGE_MODE_EXISTING {
                return Err(anyhow!("interface {} does not exist", quote(interface_name)));
            }
            // A literal LinkAttrs, as in Go: TxQLen 0 is sent.
            let attrs = LinkAttrs { name: interface_name.to_string(), mtu: spec.bridge_mtu.max(0) as i32, ..Default::default() };
            let mut bridge = Link::new(attrs, LinkKind::Bridge(Bridge { vlan_filtering: Some(spec.bridge_vlan_aware), ..Default::default() }));
            netlink::link_add(&mut bridge)?;
            nlretry::link_by_name(interface_name)?
        }
        Err(err) => return Err(err),
    };
    if link.attrs.index <= 0 {
        return Err(anyhow!("interface {} is unavailable", quote(interface_name)));
    }
    if mode == BRIDGE_MODE_CREATE && !equal_fold(&link.link_type(), "bridge") {
        return Err(anyhow!("interface {} already exists and is not a bridge", quote(interface_name)));
    }
    if mode == BRIDGE_MODE_CREATE {
        if spec.bridge_mtu > 0 && link.attrs.mtu as i64 != spec.bridge_mtu {
            netlink::link_set_mtu(&link, spec.bridge_mtu as i32)?;
        }
        if let LinkKind::Bridge(bridge) = &link.kind {
            if bridge.vlan_filtering != Some(spec.bridge_vlan_aware) {
                set_bridge_vlan_filtering(&link, spec.bridge_vlan_aware)?;
            }
        }
    }
    if link.attrs.raw_flags & netlink::link::IFF_UP == 0 {
        netlink::link_set_up(&link)?;
    }
    Ok(())
}

/// Turns VLAN filtering of an existing bridge on or off.
///
/// Go deviation: Go's `netlink.BridgeSetVlanFiltering` re-sends the whole
/// link as read before (stale MTU, the MAC, and `IFLA_XDP` with fd 0, which
/// the kernel rejects with EINVAL after applying the rest). This sends only
/// the bridge kind and the one setting.
fn set_bridge_vlan_filtering(link: &Link, on: bool) -> Result<()> {
    let attrs = LinkAttrs { index: link.attrs.index, name: link.attrs.name.clone(), ..LinkAttrs::new() };
    let mut minimal = Link::new(attrs, LinkKind::Bridge(Bridge { vlan_filtering: Some(on), ..Default::default() }));
    netlink::link_modify(&mut minimal)
}

/// Go `linuxManagedNetworkIPv4AddressFromSpec`: the link and the address
/// (host address with the CIDR's prefix).
fn linux_managed_network_ipv4_address_from_spec(spec: &IPv4AddressSpec) -> Result<(Link, Addr)> {
    let iface_name = spec.interface_name.trim();
    if iface_name.is_empty() {
        return Err(anyhow!("interface is required"));
    }
    let link = nlretry::link_by_name(iface_name)?;
    if link.attrs.index <= 0 {
        return Err(anyhow!("interface {} is unavailable", quote(iface_name)));
    }
    Ok((link, ipv4_addr_from_cidr(&spec.cidr)?))
}

/// The netlink address of an IPv4 CIDR text, or `invalid ipv4 cidr "<text>"`.
pub(crate) fn ipv4_addr_from_cidr(cidr: &str) -> Result<Addr> {
    let invalid = || anyhow!("invalid ipv4 cidr {}", quote(cidr));
    let (ip, prefix) = goip::parse_cidr(cidr.trim()).map_err(|_| invalid())?;
    let ip4 = goip::to4(&ip).ok_or_else(invalid)?;
    // An IPv4-mapped IPv6 CIDR keeps its 128-bit mask in Go; the host
    // address is IPv4 either way.
    let prefix_len = match prefix.ip {
        IpAddr::V4(_) => prefix.prefix_len,
        IpAddr::V6(_) => return Err(invalid()),
    };
    Ok(Addr { ipnet: Some(IpNet::new(IpAddr::V4(ip4), prefix_len)), ..Default::default() })
}

/// Go `linuxManagedNetworkHasIPv4Address`: whether the link has the
/// address with the same prefix length.
pub(crate) fn linux_has_ipv4_address(link: &Link, want: &Addr) -> Result<bool> {
    if link.attrs.index <= 0 {
        return Err(anyhow!("interface is unavailable"));
    }
    let Some(want) = want.ipnet.filter(|n| goip::to4(&n.ip).is_some()) else {
        return Err(anyhow!("ipv4 address is required"));
    };
    let want_text = want.to_string();
    let addrs = nlretry::addr_list(Some(link), netlink::FAMILY_V4)?;
    Ok(addrs.iter().filter_map(|addr| addr.ipnet).filter(|n| goip::to4(&n.ip).is_some()).any(|n| n.to_string() == want_text))
}

/// Go `writeLinuxIPv4Sysctl`: writes `value` unless the current value
/// already is it (compared trimmed). Never reverted.
pub(crate) fn write_linux_ipv4_sysctl(path: &str, value: &str) -> Result<()> {
    if std::fs::read_to_string(path).is_ok_and(|current| current.trim() == value.trim()) {
        return Ok(());
    }
    go_write_file(path, value.as_bytes(), 0o644)
}

/// Go `os.WriteFile` with Go's error texts (`open <path>: ...`).
pub(crate) fn go_write_file(path: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(|err| anyhow!("{}", path_error("open", path, &err)))?;
    file.write_all(data).map_err(|err| anyhow!("{}", path_error("write", path, &err)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_network_ipv4_address_delete_absent_errors() {
        for code in [libc_errno::ESRCH, libc_errno::ENOENT, libc_errno::ENODEV, libc_errno::EADDRNOTAVAIL] {
            let err = anyhow::Error::new(netlink::Errno(code)).context("wrapped");
            assert!(managed_network_ipv4_address_delete_error_is_absent(&err), "{code}");
        }
        assert!(!managed_network_ipv4_address_delete_error_is_absent(&anyhow!("permission denied")));
        assert!(!managed_network_ipv4_address_delete_error_is_absent(&anyhow::Error::new(netlink::Errno(1))));
    }

    #[test]
    fn ipv4_addr_from_cidr_keeps_host_address() {
        let addr = ipv4_addr_from_cidr(" 192.0.2.7/24 ").unwrap();
        assert_eq!(addr.ipnet.unwrap().to_string(), "192.0.2.7/24");
        assert_eq!(format!("{:#}", ipv4_addr_from_cidr("2001:db8::1/64").unwrap_err()), "invalid ipv4 cidr \"2001:db8::1/64\"");
    }
}
