//! Port of internal/managednet/runtime_linux.go (the host side of the IPv4
//! runtime: sysctls, bridge, gateway address, DHCPv4 servers).

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Arc;

use anyhow::{anyhow, Result};

use crate::gocompat::{self, filepath, IPNet};
use crate::nl::{self, NlError};
use crate::runtime::{DHCPv4Config, DHCPv4RuntimeState, IPv4AddressSpec, InterfaceSpec, NetOps};
use crate::types::{normalize_managed_network_bridge_mode, BRIDGE_MODE_CREATE, BRIDGE_MODE_EXISTING};

/// The DHCPv4 servers the runtime drives (Go `*netservice.DHCPv4Manager`).
// RIIR-NEEDS: veer_netservice::DHCPv4Manager; new_linux_net_ops should build
// one itself (as Go NewLinuxNetOps does) once veer-netservice has it.
pub trait DHCPv4Manager: Send + Sync {
    fn ensure(&self, config: &DHCPv4Config) -> Result<()>;
    fn delete(&self, bridge: &str) -> Result<()>;
    fn snapshot(&self) -> HashMap<String, DHCPv4RuntimeState>;
}

struct LinuxNetOps {
    dhcpv4: Option<Arc<dyn DHCPv4Manager>>,
}

/// Go `NewLinuxNetOps`.
pub fn new_linux_net_ops(dhcpv4: Option<Arc<dyn DHCPv4Manager>>) -> Arc<dyn NetOps> {
    Arc::new(LinuxNetOps { dhcpv4 })
}

impl NetOps for LinuxNetOps {
    fn ensure_ipv4_forwarding_enabled(&self) -> Result<()> {
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4", "ip_forward"]), "1\n")?;
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf/all", "forwarding"]), "1\n")?;
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf/default", "forwarding"]), "1\n")
    }

    fn ensure_ipv4_forwarding_enabled_on_interface(&self, interface_name: &str) -> Result<()> {
        let interface_name = gocompat::trim_space(interface_name);
        if interface_name.is_empty() {
            return Err(anyhow!("interface is required"));
        }
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf", interface_name, "forwarding"]), "1\n")?;
        let Ok(link) = nl::link_by_name(interface_name) else {
            return Ok(());
        };
        if link.master_index <= 0 {
            return Ok(());
        }
        let Ok(master) = nl::link_by_index(link.master_index) else {
            return Ok(());
        };
        if gocompat::trim_space(&master.name).is_empty() {
            return Ok(());
        }
        write_linux_ipv4_sysctl(&filepath::join(&["/proc/sys/net/ipv4/conf", &master.name, "forwarding"]), "1\n")
    }

    fn ensure_managed_network_interface(&self, spec: &InterfaceSpec) -> Result<()> {
        ensure_managed_network_interface_linux(&spec.name, &spec.mode, spec.bridge_mtu, spec.bridge_vlan_aware)
    }

    fn ensure_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let (link, addr) = linux_managed_network_ipv4_address_from_spec(spec)?;
        if linux_managed_network_has_ipv4_address(&link, &addr)? {
            return Ok(());
        }
        nl::addr_replace(&link, &addr)?;
        Ok(())
    }

    fn delete_managed_network_ipv4_address(&self, spec: &IPv4AddressSpec) -> Result<()> {
        let (link, addr) = match linux_managed_network_ipv4_address_from_spec(spec) {
            Ok(v) => v,
            Err(err) => {
                if err.chain().any(|e| matches!(e.downcast_ref::<NlError>(), Some(NlError::LinkNotFound(_)))) {
                    return Ok(());
                }
                return Err(err);
            }
        };
        if let Err(err) = nl::addr_del(&link, &addr) {
            let err = anyhow::Error::new(err);
            if managed_network_ipv4_address_delete_error_is_absent(&err) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    fn ensure_managed_network_dhcpv4(&self, config: &DHCPv4Config) -> Result<()> {
        match &self.dhcpv4 {
            Some(manager) => manager.ensure(config),
            None => Ok(()),
        }
    }

    fn delete_managed_network_dhcpv4(&self, bridge: &str) -> Result<()> {
        match &self.dhcpv4 {
            Some(manager) => manager.delete(bridge),
            None => Ok(()),
        }
    }

    fn snapshot_managed_network_dhcpv4_states(&self) -> HashMap<String, DHCPv4RuntimeState> {
        match &self.dhcpv4 {
            Some(manager) => manager.snapshot(),
            None => HashMap::new(),
        }
    }
}

/// Go `managedNetworkIPv4AddressDeleteErrorIsAbsent`: ESRCH, ENOENT, ENODEV
/// or EADDRNOTAVAIL anywhere in the chain.
pub(crate) fn managed_network_ipv4_address_delete_error_is_absent(err: &anyhow::Error) -> bool {
    const ABSENT: [i32; 4] = [nl::ESRCH, nl::ENOENT, nl::ENODEV, nl::EADDRNOTAVAIL];
    err.chain().any(|e| {
        if let Some(NlError::Errno(code)) = e.downcast_ref::<NlError>() {
            return ABSENT.contains(code);
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return io.raw_os_error().is_some_and(|code| ABSENT.contains(&code));
        }
        false
    })
}

/// Go `ensureManagedNetworkInterface` / `linuxNetOps.EnsureManagedNetworkInterface`
/// (the same code in Go): creates a missing bridge in create mode, fixes
/// MTU and VLAN filtering of a created bridge, sets the link up. Bridges are
/// never deleted.
pub(crate) fn ensure_managed_network_interface_linux(name: &str, mode: &str, bridge_mtu: i64, bridge_vlan_aware: bool) -> Result<()> {
    let interface_name = gocompat::trim_space(name);
    let mode = normalize_managed_network_bridge_mode(mode);
    if interface_name.is_empty() {
        return Err(anyhow!("interface is required"));
    }

    let link = match nl::link_by_name(interface_name) {
        Ok(link) => link,
        Err(NlError::LinkNotFound(_)) => {
            if mode == BRIDGE_MODE_EXISTING {
                return Err(anyhow!("interface {} does not exist", gocompat::quote(interface_name)));
            }
            nl::link_add_bridge(interface_name, bridge_mtu, bridge_vlan_aware)?;
            nl::link_by_name(interface_name)?
        }
        Err(err) => return Err(err.into()),
    };
    if link.index <= 0 {
        return Err(anyhow!("interface {} is unavailable", gocompat::quote(interface_name)));
    }
    if mode == BRIDGE_MODE_CREATE && !gocompat::equal_fold(gocompat::trim_space(link.link_type()), "bridge") {
        return Err(anyhow!("interface {} already exists and is not a bridge", gocompat::quote(interface_name)));
    }
    if mode == BRIDGE_MODE_CREATE {
        if bridge_mtu > 0 && link.mtu as i64 != bridge_mtu {
            nl::link_set_mtu(&link, bridge_mtu)?;
        }
        if link.kind == "bridge" {
            let current = link.bridge.as_ref().and_then(|b| b.vlan_filtering);
            if current != Some(bridge_vlan_aware) {
                // Go passes the link it read before the MTU change, so the
                // library re-sends the old MTU here.
                nl::bridge_set_vlan_filtering(&link, bridge_vlan_aware)?;
            }
        }
    }
    if link.raw_flags & nl::IFF_UP == 0 {
        nl::link_set_up(&link)?;
    }
    Ok(())
}

/// Go `linuxManagedNetworkIPv4AddressFromSpec`.
fn linux_managed_network_ipv4_address_from_spec(spec: &IPv4AddressSpec) -> Result<(nl::Link, IPNet)> {
    let iface_name = gocompat::trim_space(&spec.interface_name);
    if iface_name.is_empty() {
        return Err(anyhow!("interface is required"));
    }
    let link = nl::link_by_name(iface_name)?;
    if link.index <= 0 {
        return Err(anyhow!("interface {} is unavailable", gocompat::quote(iface_name)));
    }
    ipv4_addr_from_cidr(&spec.cidr).map(|addr| (link, addr))
}

/// `&netlink.Addr{IPNet: &net.IPNet{IP: ip.To4(), Mask: prefix.Mask}}` of a
/// CIDR text, or `invalid ipv4 cidr "<text>"`.
pub(crate) fn ipv4_addr_from_cidr(cidr: &str) -> Result<IPNet> {
    let invalid = || anyhow!("invalid ipv4 cidr {}", gocompat::quote(cidr));
    let (ip, prefix) = gocompat::parse_cidr(gocompat::trim_space(cidr)).ok_or_else(invalid)?;
    let ip4 = ip.to4().ok_or_else(invalid)?;
    Ok(IPNet { ip: ip4, mask: prefix.mask })
}

/// Go `linuxManagedNetworkHasIPv4Address`: compares `ip/prefix` texts.
pub(crate) fn linux_managed_network_has_ipv4_address(link: &nl::Link, want: &IPNet) -> Result<bool> {
    if link.index <= 0 {
        return Err(anyhow!("interface is unavailable"));
    }
    let Some(want_ip4) = want.ip.to4() else {
        return Err(anyhow!("ipv4 address is required"));
    };
    let want_cidr = IPNet { ip: want_ip4, mask: want.mask.clone() }.go_string();
    let addrs = nl::addr_list(link, nl::AF_INET)?;
    for addr in addrs {
        let Some(ipnet) = addr.ipnet else {
            continue;
        };
        let Some(ip4) = ipnet.ip.to4() else {
            continue;
        };
        if (IPNet { ip: ip4, mask: ipnet.mask }).go_string() == want_cidr {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Go `writeLinuxIPv4Sysctl`: writes `value` unless the trimmed current
/// value already equals the trimmed new one. Never reverted.
pub(crate) fn write_linux_ipv4_sysctl(path: &str, value: &str) -> Result<()> {
    if let Ok(current) = std::fs::read(path) {
        if gocompat::trim_space(&String::from_utf8_lossy(&current)) == gocompat::trim_space(value) {
            return Ok(());
        }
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
        .map_err(|err| anyhow!("{}", gocompat::path_error("open", path, &err)))?;
    let write_result = file.write_all(data).map_err(|err| anyhow!("{}", gocompat::path_error("write", path, &err)));
    drop(file);
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_network_ipv4_address_delete_absent_errors() {
        for code in [nl::ESRCH, nl::ENOENT, nl::ENODEV, nl::EADDRNOTAVAIL] {
            let err = anyhow::Error::new(NlError::Errno(code)).context("wrapped");
            assert!(managed_network_ipv4_address_delete_error_is_absent(&err), "managedNetworkIPv4AddressDeleteErrorIsAbsent({code}) = false");
        }
        assert!(!managed_network_ipv4_address_delete_error_is_absent(&anyhow!("permission denied")), "arbitrary address delete error was treated as absent");
    }
}
