//! The bridge behind a guest's port, also through Proxmox VE's firewall.
//!
//! A guest interface with `firewall=1` is no port of the configured bridge.
//! Proxmox VE (PVE::Network::tap_plug) gives it a bridge of its own, where
//! iptables sees its traffic, and joins the two bridges with a veth pair:
//!
//! ```text
//! tap|veth<vmid>i<slot> - fwbr<vmid>i<slot> - fwln<vmid>i<slot> = fwpr<vmid>p<slot> - vmbr0
//! ```
//!
//! It also sets `disable_ipv6` on every link of this chain, the guest's port
//! included, so only the bridge at its end can hold IPv6 routes and has the
//! link-local address a router speaks from.
//!
//! IPv4 stays on, and Linux answers ARP requests for any address of the host
//! on any interface: the firewall bridge, which has no address, answers for
//! the gateway on vmbr0 with a MAC of its own, and before vmbr0 does (not
//! with a reverse path filter, `rp_filter`, which Debian leaves off). The
//! guest then sends its traffic to the firewall bridge, where nothing of
//! Veer's sees it: no NAT, no forward rule's replies. So the firewall
//! bridges of guests whose gateway Veer is are told to answer only for
//! addresses of their own (`arp_ignore`).

use std::net::Ipv4Addr;

/// The `fwpr<vmid>p<slot>` at the far end of the firewall chain a link named
/// name is part of: the guest's port, its firewall bridge or that bridge's
/// side of the veth pair.
pub fn pve_firewall_uplink(name: &str) -> Option<String> {
    let name = name.trim();
    let rest = ["tap", "veth", "fwbr", "fwln"].iter().find_map(|prefix| name.strip_prefix(prefix))?;
    let (vmid, slot) = rest.split_once('i')?;
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    (number(vmid) && number(slot)).then(|| format!("fwpr{vmid}p{slot}"))
}

/// Whether name is a firewall bridge of Proxmox VE (`fwbr<vmid>i<slot>`).
pub fn is_pve_firewall_bridge(name: &str) -> bool {
    name.trim().starts_with("fwbr") && pve_firewall_uplink(name).is_some()
}

/// The firewall bridge behind `fwpr<vmid>p<slot>`.
fn firewall_bridge_behind(uplink: &str) -> Option<String> {
    let name = uplink.trim().strip_prefix("fwpr")?.replacen('p', "i", 1);
    Some(format!("fwbr{name}")).filter(|name| is_pve_firewall_bridge(name))
}

/// The ARP announcement of address at mac, which replaces what the hearers
/// remember for that address.
fn arp_announcement(mac: [u8; 6], address: Ipv4Addr) -> Vec<u8> {
    let mut frame = [&[0xff; 6][..], &mac, &[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]].concat();
    frame.extend([&mac[..], &address.octets(), &[0; 6], &address.octets()].concat());
    frame
}

#[cfg(target_os = "linux")]
pub use self::linux::{bridge_behind_port, note_guest_port, set_guest_gateways};

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::io::ErrorKind;
    use std::net::Ipv4Addr;
    use std::sync::{Mutex, PoisonError};

    use anyhow::{anyhow, Context, Result};
    use veer_sys::netlink::{self, is_link_not_found, Link};
    use veer_sys::nlretry;

    use super::{arp_announcement, firewall_bridge_behind, pve_firewall_uplink};

    /// The bridges whose guests have Veer as their IPv4 gateway, and its
    /// address on each.
    static GUEST_GATEWAYS: Mutex<BTreeMap<String, Ipv4Addr>> = Mutex::new(BTreeMap::new());

    /// Sets the bridges and their gateways, and quiets the firewall bridges
    /// of the guests that are on them now.
    pub fn set_guest_gateways(gateways: &BTreeMap<String, Ipv4Addr>) -> Result<()> {
        *GUEST_GATEWAYS.lock().unwrap_or_else(PoisonError::into_inner) = gateways.clone();
        if gateways.is_empty() {
            return Ok(());
        }
        let links = nlretry::link_list()?;
        let mut failures = Vec::new();
        for bridge in &links {
            let Some(gateway) = gateways.get(&bridge.attrs().name) else { continue };
            for port in links.iter().filter(|port| port.attrs().master_index == bridge.attrs().index) {
                if let Err(err) = quiet_firewall_bridge(port, bridge, *gateway) {
                    failures.push(format!("{err:#}"));
                }
            }
        }
        if failures.is_empty() { Ok(()) } else { Err(anyhow!("{}", failures.join("; "))) }
    }

    /// A link became a port of bridge: what [`set_guest_gateways`] does, at
    /// once. Proxmox VE attaches the guest itself after that, so it never
    /// hears the firewall bridge.
    pub fn note_guest_port(port: &str, bridge: &str) -> Result<()> {
        let gateway = GUEST_GATEWAYS.lock().unwrap_or_else(PoisonError::into_inner).get(bridge).copied();
        match gateway {
            Some(gateway) if firewall_bridge_behind(port).is_some() => quiet_firewall_bridge(&nlretry::link_by_name(port)?, &nlretry::link_by_name(bridge)?, gateway),
            _ => Ok(()),
        }
    }

    /// Stops the firewall bridge behind port from answering for the host's
    /// addresses, and tells the guest the right MAC in case it asked before.
    fn quiet_firewall_bridge(port: &Link, bridge: &Link, gateway: Ipv4Addr) -> Result<()> {
        let Some(name) = firewall_bridge_behind(&port.attrs().name) else { return Ok(()) };
        let path = format!("/proc/sys/net/ipv4/conf/{name}/arp_ignore");
        let set = || -> std::io::Result<bool> {
            if std::fs::read_to_string(&path)?.trim() != "0" {
                return Ok(false);
            }
            std::fs::write(&path, "1\n").map(|()| true)
        };
        match set() {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            // The guest is gone, or was never behind a firewall bridge.
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err).with_context(|| format!("set {path}")),
        }
        if let Some(mac) = bridge.attrs().hardware_addr.as_deref().and_then(|mac| mac.try_into().ok()) {
            // Without it a guest that asked before finds out when its entry
            // expires.
            let _ = crate::sys::send_packet_frame(libc::ETH_P_ARP as u16, port.attrs().index, &[0xff; 6], &arp_announcement(mac, gateway));
        }
        Ok(())
    }

    /// The bridge the traffic of port enters the host by: its master, and
    /// for a guest behind a firewall bridge the bridge at the end of that
    /// chain. `None` for a link that is no port. A guest that is starting
    /// counts as connected once its `fwpr` is: Proxmox VE attaches the
    /// guest's own port last.
    pub fn bridge_behind_port(port: &Link) -> Result<Option<Link>> {
        let attrs = port.attrs();
        let master = if attrs.master_index > 0 { Some(netlink::link_by_index(attrs.master_index)?) } else { None };
        let Some(uplink) = pve_firewall_uplink(master.as_ref().map_or(&attrs.name, |master| &master.attrs().name)) else {
            return Ok(master);
        };
        match nlretry::link_by_name(&uplink) {
            Ok(link) if link.attrs().master_index > 0 => Ok(Some(netlink::link_by_index(link.attrs().master_index)?)),
            Err(err) if !is_link_not_found(&err) => Err(err),
            Err(_) if master.is_none() => Ok(None),
            _ => Err(anyhow!("the firewall bridge of {} is not connected to a bridge yet", attrs.name)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_firewall_chain_of_a_guest_port_is_found_by_name() {
        for name in ["tap202i0", "fwbr202i0", "fwln202i0", " tap202i0 "] {
            assert_eq!(pve_firewall_uplink(name).as_deref(), Some("fwpr202p0"), "{name}");
        }
        assert_eq!(pve_firewall_uplink("veth1001i12").as_deref(), Some("fwpr1001p12"));
        // Its far end, other bridges and links that only look alike.
        for name in ["fwpr202p0", "vmbr0", "vmbr0v20", "eno1", "veth0", "vethab12i0", "tap202", "tapi0", "tap202i", "tap202i0.5", "fwbr", ""] {
            assert_eq!(pve_firewall_uplink(name), None, "{name}");
        }
        assert_eq!(firewall_bridge_behind("fwpr1001p12").as_deref(), Some("fwbr1001i12"));
        for name in ["fwln202i0", "fwpr202", "fwprp0", "fwpr202p", "tap202i0", "vmbr0", ""] {
            assert_eq!(firewall_bridge_behind(name), None, "{name}");
        }
        assert!(is_pve_firewall_bridge("fwbr202i0"));
        for name in ["tap202i0", "fwln202i0", "fwbr0", "vmbr0"] {
            assert!(!is_pve_firewall_bridge(name), "{name}");
        }
    }

    #[test]
    fn the_arp_announcement_names_the_gateway_twice() {
        let frame = arp_announcement([2, 0, 0, 0, 0, 1], Ipv4Addr::new(10, 0, 0, 1));
        let want = "ffffffffffff 020000000001 0806 0001 0800 06 04 0001 020000000001 0a000001 000000000000 0a000001";
        assert_eq!(frame.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), want.replace(' ', ""));
    }
}
