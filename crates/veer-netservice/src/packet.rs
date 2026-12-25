//! Port of internal/netservice/packet_linux.go: the classic BPF filters of
//! the packet sockets, the listener sockets, and the IPv6 control identity
//! (the source MAC and link-local address RA and DHCPv6 send with).
//!
//! The filter builder is portable (pure); the sockets are Linux-only.

pub(crate) const PACKET_SOCKET_ETHER_TYPE_OFFSET: u32 = 12;
pub(crate) const PACKET_SOCKET_IPV6_NEXT_HEADER_OFFSET: u32 = 14 + 6;
pub(crate) const PACKET_SOCKET_IPV6_HOP_LIMIT_OFFSET: u32 = 14 + 7;
pub(crate) const PACKET_SOCKET_IPV6_ICMP_TYPE_OFFSET: u32 = 14 + 40;
pub(crate) const PACKET_SOCKET_IPV6_UDP_SOURCE_PORT_OFFSET: u32 = 14 + 40;
pub(crate) const PACKET_SOCKET_IPV6_UDP_DEST_PORT_OFFSET: u32 = 14 + 42;
pub(crate) const PACKET_SOCKET_ACCEPT_BYTES: u32 = 0xffff;
/// The VLAN tag of a frame, which the kernel takes out of it before a packet
/// socket sees it (`SKF_AD_OFF + SKF_AD_VLAN_TAG`, linux/filter.h).
pub(crate) const PACKET_SOCKET_VLAN_TAG: u32 = 0xffff_f000 + 44;

/// The `golang.org/x/net/bpf` instructions the filters use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfInstruction {
    /// `bpf.LoadAbsolute{Off, Size}`.
    LoadAbsolute { off: u32, size: usize },
    /// `bpf.JumpIf{Cond: bpf.JumpEqual, Val, SkipTrue, SkipFalse}`.
    JumpIfEqual { val: u32, skip_true: u8, skip_false: u8 },
    /// `bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val}`.
    AndConstant { val: u32 },
    /// `bpf.RetConstant{Val}`.
    RetConstant { val: u32 },
}

/// One `struct sock_filter`, as `bpf.Assemble` produces it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// `bpf.Assemble`.
pub fn assemble_filter(insts: &[BpfInstruction]) -> anyhow::Result<Vec<SockFilter>> {
    const LD_ABS: u16 = 0x00 | 0x20; // BPF_LD | BPF_ABS
    insts
        .iter()
        .enumerate()
        .map(|(index, inst)| match *inst {
            BpfInstruction::LoadAbsolute { off, size } => {
                let size_code: u16 = match size {
                    1 => 0x10,
                    2 => 0x08,
                    4 => 0x00,
                    _ => {
                        return Err(anyhow::anyhow!(
                            "assembling instruction {}: invalid load byte length {}",
                            index + 1,
                            size
                        ))
                    }
                };
                Ok(SockFilter { code: LD_ABS | size_code, jt: 0, jf: 0, k: off })
            }
            BpfInstruction::JumpIfEqual { val, skip_true, skip_false } => {
                Ok(SockFilter { code: 0x05 | 0x10, jt: skip_true, jf: skip_false, k: val })
            }
            BpfInstruction::AndConstant { val } => Ok(SockFilter { code: 0x04 | 0x50, jt: 0, jf: 0, k: val }),
            BpfInstruction::RetConstant { val } => Ok(SockFilter { code: 0x06, jt: 0, jf: 0, k: val }),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketSocketEqualityCheck {
    pub offset: u32,
    pub size: usize,
    pub value: u32,
}

/// Go `buildPacketSocketEqualityFilter`: accept (0xffff bytes) when every
/// check matches, else drop.
pub fn build_packet_socket_equality_filter(checks: &[PacketSocketEqualityCheck]) -> Vec<BpfInstruction> {
    if checks.is_empty() {
        return vec![BpfInstruction::RetConstant { val: PACKET_SOCKET_ACCEPT_BYTES }];
    }
    let mut insts = Vec::with_capacity(checks.len() * 2 + 2);
    let reject_index = checks.len() * 2 + 1;
    for check in checks {
        insts.push(BpfInstruction::LoadAbsolute { off: check.offset, size: check.size });
        let jump_index = insts.len();
        insts.push(BpfInstruction::JumpIfEqual {
            val: check.value,
            skip_true: 0,
            skip_false: (reject_index - (jump_index + 1)) as u8,
        });
    }
    insts.push(BpfInstruction::RetConstant { val: PACKET_SOCKET_ACCEPT_BYTES });
    insts.push(BpfInstruction::RetConstant { val: 0 });
    insts
}

/// The same for frames without a VLAN tag, or with priority only (VLAN 0).
/// A frame of another VLAN looks like one of the interface's own network
/// otherwise, although the answer to it would go out untagged.
pub(crate) fn build_untagged_packet_socket_filter(checks: &[PacketSocketEqualityCheck]) -> Vec<BpfInstruction> {
    let rest = build_packet_socket_equality_filter(checks);
    let mut insts = vec![
        BpfInstruction::LoadAbsolute { off: PACKET_SOCKET_VLAN_TAG, size: 4 },
        BpfInstruction::AndConstant { val: 0x0fff },
        BpfInstruction::JumpIfEqual { val: 0, skip_true: 0, skip_false: (rest.len() - 1) as u8 },
    ];
    insts.extend(rest);
    insts
}

/// Runs a filter over an untagged frame as `bpf.VM.Run` does (a load past the
/// end of the frame rejects it). For tests.
pub fn run_filter(insts: &[BpfInstruction], frame: &[u8]) -> u32 {
    run_filter_tagged(insts, 0, frame)
}

/// The same with the VLAN tag that came with the frame.
pub(crate) fn run_filter_tagged(insts: &[BpfInstruction], vlan_tag: u32, frame: &[u8]) -> u32 {
    let mut acc: u32 = 0;
    let mut pc = 0usize;
    while pc < insts.len() {
        match insts[pc] {
            BpfInstruction::LoadAbsolute { off: PACKET_SOCKET_VLAN_TAG, .. } => acc = vlan_tag,
            BpfInstruction::AndConstant { val } => acc &= val,
            BpfInstruction::LoadAbsolute { off, size } => {
                let start = off as usize;
                let Some(bytes) = frame.get(start..start + size) else {
                    return 0;
                };
                acc = bytes.iter().fold(0u32, |a, b| (a << 8) | u32::from(*b));
            }
            BpfInstruction::JumpIfEqual { val, skip_true, skip_false } => {
                pc += usize::from(if acc == val { skip_true } else { skip_false });
            }
            BpfInstruction::RetConstant { val } => return val,
        }
        pc += 1;
    }
    0
}

/// The source of the frames RA and DHCPv6 send on an interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IPv6ControlIdentity {
    pub source_interface: String,
    pub source_mac: Vec<u8>,
    pub source_ip: std::net::Ipv6Addr,
}

#[cfg(target_os = "linux")]
pub use self::linux::open_packet_listener_socket;
#[cfg(target_os = "linux")]
pub(crate) use self::linux::{net_interface_by_name, resolve_ipv6_control_identity};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use self::linux::net_interface_of;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::types::NetInterface;
    use anyhow::anyhow;
    use std::net::IpAddr;
    use std::os::fd::OwnedFd;
    use std::time::Duration;
    use veer_gocompat::fmt::quote;
    use veer_sys::goip;
    use veer_sys::netlink::{self, is_link_not_found, Link, AF_INET6};
    use veer_sys::nlretry;

    /// What Go's `net.Interface` holds for a link: its hardware address
    /// unless all zeros or, on an IP tunnel, the tunnel's IP address.
    pub(crate) fn net_interface_of(link: &Link) -> NetInterface {
        let attrs = link.attrs();
        let mut hardware_addr = attrs.hardware_addr.clone().unwrap_or_default();
        let tunnel = match hardware_addr.len() {
            4 => matches!(attrs.encap_type.as_str(), "ipip" | "gre" | "sit"),
            16 => matches!(attrs.encap_type.as_str(), "tunnel6" | "unknown823"),
            _ => false,
        };
        if tunnel || hardware_addr.iter().all(|b| *b == 0) {
            hardware_addr.clear();
        }
        NetInterface { index: attrs.index, mtu: attrs.mtu, name: attrs.name.clone(), hardware_addr }
    }

    /// Go's error text for a failed `net.InterfaceByName`.
    fn net_interface_error(err: anyhow::Error) -> anyhow::Error {
        if is_link_not_found(&err) {
            return anyhow!("route ip+net: no such network interface");
        }
        anyhow!("route ip+net: {err:#}")
    }

    /// Go `net.InterfaceByName`.
    pub(crate) fn net_interface_by_name(name: &str) -> anyhow::Result<(NetInterface, Link)> {
        if name.is_empty() {
            return Err(anyhow!("route ip+net: no such network interface"));
        }
        let link = nlretry::link_by_name(name).map_err(net_interface_error)?;
        Ok((net_interface_of(&link), link))
    }

    fn resolve_ipv6_control_identity_for_interface(iface: &NetInterface) -> anyhow::Result<IPv6ControlIdentity> {
        if iface.index <= 0 {
            return Err(anyhow!("interface is unavailable"));
        }
        let src_ip = select_ipv6_link_local_address(iface)?;
        if iface.hardware_addr.len() < 6 {
            return Err(anyhow!("interface {} has no usable ethernet address", quote(&iface.name)));
        }
        Ok(IPv6ControlIdentity {
            source_interface: iface.name.clone(),
            source_mac: iface.hardware_addr.clone(),
            source_ip: src_ip,
        })
    }

    /// Go `resolveIPv6ControlIdentity`: a bridge port sends with the MAC and
    /// link-local address of its bridge (for a guest behind Proxmox VE's
    /// firewall the one at the end of that chain, not in Go); anything else
    /// with its own.
    pub(crate) fn resolve_ipv6_control_identity(target_interface: &str) -> anyhow::Result<IPv6ControlIdentity> {
        let (iface, link) = net_interface_by_name(target_interface)?;
        if iface.index <= 0 {
            return Err(anyhow!("interface {} is unavailable", quote(target_interface)));
        }
        if let Ok(Some(bridge)) = crate::guest_port::bridge_behind_port(&link) {
            if let Ok(identity) = resolve_ipv6_control_identity_for_interface(&net_interface_of(&bridge)) {
                return Ok(identity);
            }
        }
        if let Ok(identity) = resolve_ipv6_control_identity_for_interface(&iface) {
            return Ok(identity);
        }
        Err(anyhow!("interface {} has no usable IPv6 link-local source identity", quote(target_interface)))
    }

    /// Go `selectIPv6LinkLocalAddress`: the interface's first IPv6
    /// link-local address in the kernel's order.
    pub(crate) fn select_ipv6_link_local_address(iface: &NetInterface) -> anyhow::Result<std::net::Ipv6Addr> {
        let mut link = Link::new(netlink::LinkAttrs::new(), netlink::LinkKind::Device);
        link.attrs_mut().index = iface.index;
        link.attrs_mut().name = iface.name.clone();
        let addrs = nlretry::addr_list(Some(&link), AF_INET6)?;
        for addr in addrs {
            if let Some(IpAddr::V6(v6)) = addr.ip() {
                let ip = IpAddr::V6(v6);
                if goip::to4(&ip).is_none() && goip::is_link_local_unicast(&ip) {
                    return Ok(v6);
                }
            }
        }
        Err(anyhow!("interface {} has no IPv6 link-local address yet", quote(&iface.name)))
    }

    /// Go `openPacketListenerSocket`: a raw packet socket on the interface
    /// with a receive timeout, ALLMULTI and PROMISC membership and filter.
    pub fn open_packet_listener_socket(
        interface_name: &str,
        timeout: Duration,
        filter: &[BpfInstruction],
    ) -> anyhow::Result<(NetInterface, OwnedFd)> {
        let (iface, _) = net_interface_by_name(interface_name)?;
        if iface.index <= 0 {
            return Err(anyhow!("interface {} is unavailable", quote(interface_name)));
        }
        let raw = if filter.is_empty() { Vec::new() } else { assemble_filter(filter)? };
        let fd = crate::sys::open_packet_listener(iface.index, timeout, &raw)?;
        Ok((iface, fd))
    }
}
