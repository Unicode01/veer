//! Neighbours and bridge FDB entries: github.com/vishvananda/netlink v1.3.1
//! neigh.go and neigh_linux.go. Portable apart from the link lookup that
//! `NeighDeserialize` makes for 16-byte link-layer addresses.

use std::net::IpAddr;

use anyhow::Result;

use super::nl::{self, NetlinkRequest, RequestData, RtAttr};
use super::get_ip_family;
use crate::goip;

pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NDA_CACHEINFO: u16 = 3;
pub const NDA_VLAN: u16 = 5;
pub const NDA_VNI: u16 = 7;
pub const NDA_MASTER: u16 = 9;
pub const NDA_FLAGS_EXT: u16 = 15;

pub const NUD_NONE: i32 = 0x00;
pub const NUD_INCOMPLETE: i32 = 0x01;
pub const NUD_REACHABLE: i32 = 0x02;
pub const NUD_STALE: i32 = 0x04;
pub const NUD_DELAY: i32 = 0x08;
pub const NUD_PROBE: i32 = 0x10;
pub const NUD_FAILED: i32 = 0x20;
pub const NUD_NOARP: i32 = 0x40;
pub const NUD_PERMANENT: i32 = 0x80;

pub const NTF_USE: i32 = 0x01;
pub const NTF_SELF: i32 = 0x02;
pub const NTF_MASTER: i32 = 0x04;
pub const NTF_PROXY: i32 = 0x08;
pub const NTF_EXT_LEARNED: i32 = 0x10;
pub const NTF_OFFLOADED: i32 = 0x20;
pub const NTF_STICKY: i32 = 0x40;
pub const NTF_ROUTER: i32 = 0x80;

pub const NTF_EXT_MANAGED: i32 = 0x0000_0001;

/// Go `netlink.Ndmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ndmsg {
    pub family: u8,
    pub index: u32,
    pub state: u16,
    pub flags: u8,
    pub ty: u8,
}

impl Ndmsg {
    pub fn serialize(&self) -> Vec<u8> {
        let mut b = vec![0u8; nl::SIZEOF_NDMSG];
        b[0] = self.family;
        b[4..8].copy_from_slice(&self.index.to_ne_bytes());
        b[8..10].copy_from_slice(&self.state.to_ne_bytes());
        b[10] = self.flags;
        b[11] = self.ty;
        b
    }

    pub fn deserialize(b: &[u8]) -> Ndmsg {
        let mut a = [0u8; nl::SIZEOF_NDMSG];
        let n = b.len().min(nl::SIZEOF_NDMSG);
        a[..n].copy_from_slice(&b[..n]);
        Ndmsg { family: a[0], index: nl::native_u32(&a[4..8]), state: nl::native_u16(&a[8..10]), flags: a[10], ty: a[11] }
    }
}

/// Go `netlink.Neigh`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Neigh {
    pub link_index: i32,
    pub family: i32,
    pub state: i32,
    pub ty: i32,
    pub flags: i32,
    pub flags_ext: i32,
    pub ip: Option<IpAddr>,
    /// Go `net.HardwareAddr`; `None` is nil.
    pub hardware_addr: Option<Vec<u8>>,
    pub ll_ip_addr: Option<IpAddr>,
    pub vlan: i32,
    pub vni: i32,
    pub master_index: i32,
    pub confirmed: u32,
    pub used: u32,
    pub updated: u32,
}

/// Go `netlink.NeighUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighUpdate {
    pub ty: u16,
    pub neigh: Neigh,
}

/// The request of Go `neighHandle(neigh, req)`: NeighAdd (CREATE|EXCL),
/// NeighSet (CREATE|REPLACE), NeighAppend (CREATE|APPEND), all with ACK,
/// and NeighDel (RTM_DELNEIGH, ACK).
pub fn neigh_request(neigh: &Neigh, ty: u16, flags: u16) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(ty, flags);
    let family = if neigh.family > 0 { neigh.family } else { get_ip_family(neigh.ip.as_ref()) };
    let msg = Ndmsg {
        family: family as u8,
        index: neigh.link_index as u32,
        state: neigh.state as u16,
        ty: neigh.ty as u8,
        flags: neigh.flags as u8,
    };
    req.add_data(RequestData::Raw(msg.serialize()));
    let ip_data = match &neigh.ip {
        Some(ip) => match goip::to4(ip) {
            Some(v4) => v4.octets().to_vec(),
            None => goip::to16(ip).to_vec(),
        },
        None => Vec::new(),
    };
    req.add_attr(RtAttr::new(NDA_DST, ip_data));
    if let Some(ll) = &neigh.ll_ip_addr {
        req.add_attr(RtAttr::new(NDA_LLADDR, goip::to4(ll).map(|v4| v4.octets().to_vec()).unwrap_or_default()));
    } else if let Some(hw) = &neigh.hardware_addr {
        req.add_attr(RtAttr::new(NDA_LLADDR, hw.clone()));
    }
    if neigh.flags_ext != 0 {
        req.add_attr(RtAttr::new(NDA_FLAGS_EXT, nl::put_u32(neigh.flags_ext as u32)));
    }
    if neigh.vlan != 0 {
        req.add_attr(RtAttr::new(NDA_VLAN, nl::put_u16(neigh.vlan as u16)));
    }
    if neigh.vni != 0 {
        req.add_attr(RtAttr::new(NDA_VNI, nl::put_u32(neigh.vni as u32)));
    }
    if neigh.master_index != 0 {
        req.add_attr(RtAttr::new(NDA_MASTER, nl::put_u32(neigh.master_index as u32)));
    }
    req
}

/// The RTM_GETNEIGH dump of Go `NeighListExecute(msg)`.
pub fn neigh_list_request(msg: &Ndmsg) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETNEIGH, nl::NLM_F_DUMP);
    req.add_data(RequestData::Raw(msg.serialize()));
    req
}

/// Go's per-message filter of `NeighListExecute`.
pub fn neigh_list_keep(m: &[u8], msg: &Ndmsg) -> bool {
    let ndm = Ndmsg::deserialize(m);
    !((msg.index != 0 && ndm.index != msg.index)
        || (msg.family != 0 && ndm.family != msg.family)
        || (msg.state != 0 && ndm.state != msg.state)
        || (msg.ty != 0 && ndm.ty != msg.ty)
        || (msg.flags != 0 && ndm.flags != msg.flags))
}

/// Go `NeighDeserialize`. A 16-byte link-layer address is an IP when the
/// link's encapsulation is "tunnel6"; `link_encap_type` looks the link up
/// (Go calls `LinkByIndex`).
pub fn neigh_deserialize(m: &[u8], link_encap_type: &dyn Fn(i32) -> Option<String>) -> Result<Neigh> {
    let msg = Ndmsg::deserialize(m);
    let mut neigh = Neigh {
        link_index: msg.index as i32,
        family: msg.family as i32,
        state: msg.state as i32,
        ty: msg.ty as i32,
        flags: msg.flags as i32,
        ..Default::default()
    };
    let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_NDMSG..).unwrap_or(&[]))
        .map_err(|_| anyhow::Error::new(super::Errno(super::link::libc_einval())))?;
    for attr in &attrs {
        match attr.ty {
            NDA_DST => neigh.ip = goip::ip_from_bytes(&attr.value),
            NDA_LLADDR => {
                let attr_len = attr.len as usize - nl::SIZEOF_RTATTR;
                if attr_len == 4 {
                    neigh.ll_ip_addr = goip::ip_from_bytes(&attr.value);
                } else if attr_len == 16 {
                    if link_encap_type(neigh.link_index).as_deref() == Some("tunnel6") {
                        neigh.ip = goip::ip_from_bytes(&attr.value);
                    } else {
                        neigh.hardware_addr = Some(attr.value.clone());
                    }
                } else {
                    neigh.hardware_addr = Some(attr.value.clone());
                }
            }
            NDA_FLAGS_EXT => neigh.flags_ext = nl::native_u32(&attr.value) as i32,
            NDA_VLAN => neigh.vlan = nl::native_u16(&attr.value) as i32,
            NDA_VNI => neigh.vni = nl::native_u32(&attr.value) as i32,
            NDA_MASTER => neigh.master_index = nl::native_u32(&attr.value) as i32,
            NDA_CACHEINFO => {
                neigh.confirmed = nl::native_u32(&attr.value);
                neigh.used = nl::native_u32(attr.value.get(4..).unwrap_or(&[]));
                neigh.updated = nl::native_u32(attr.value.get(8..).unwrap_or(&[]));
            }
            _ => {}
        }
    }
    Ok(neigh)
}
