//! Addresses: github.com/vishvananda/netlink v1.3.1 addr.go/addr_linux.go
//! (request encoding of AddrAdd/AddrReplace/AddrDel, `parseAddr`), and
//! `ParseAddr`/`ParseIPNet`. Portable.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{anyhow, Result};

use super::nl::{self, IfAddrmsg, NetlinkRequest, RtAttr};
use super::{get_ip_family, FAMILY_V4};
use crate::goip::{self, IpNet};

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;
pub const IFA_CACHEINFO: u16 = 6;
pub const IFA_FLAGS: u16 = 8;

pub const IFA_F_NODAD: i32 = 0x02;
pub const IFA_F_NOPREFIXROUTE: i32 = 0x200;

/// Go `netlink.Addr`. `ipnet` is the embedded `*net.IPNet` (`None` when
/// the kernel sent no address).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Addr {
    pub ipnet: Option<IpNet>,
    pub label: String,
    pub flags: i32,
    pub scope: i32,
    pub peer: Option<IpNet>,
    pub broadcast: Option<IpAddr>,
    pub prefered_lft: i32,
    pub valid_lft: i32,
    pub link_index: i32,
}

impl Addr {
    /// The address (Go `addr.IP`).
    pub fn ip(&self) -> Option<IpAddr> {
        self.ipnet.map(|n| n.ip)
    }

    /// Go `addr.String()`: "<ipnet> <label>" trimmed.
    pub fn go_string(&self) -> String {
        format!("{} {}", goip::ipnet_opt_string(self.ipnet.as_ref()), self.label).trim().to_string()
    }
}

/// Go `netlink.AddrUpdate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddrUpdate {
    pub link_address: IpNet,
    pub link_index: i32,
    pub flags: i32,
    pub scope: i32,
    pub prefered_lft: i32,
    pub valid_lft: i32,
    pub new_addr: bool,
}

/// Go `netlink.ParseIPNet`: `net.ParseCIDR` keeping the address unmasked.
pub fn parse_ipnet(s: &str) -> Result<IpNet> {
    let (ip, net) = goip::parse_cidr(s)?;
    // Go stores the 16-byte form ParseCIDR returns, with the network's mask:
    // for an IPv4 CIDR that is a 4-byte mask on a 16-byte IP, which every
    // reader treats like the 4-byte IP.
    Ok(IpNet::new(ip, net.prefix_len))
}

/// Go `netlink.ParseAddr`: "cidr[ label]".
pub fn parse_addr(s: &str) -> Result<Addr> {
    let parts: Vec<&str> = s.split(' ').collect();
    let (cidr, label) = if parts.len() > 1 { (parts[0], parts[1]) } else { (s, "") };
    let ipnet = parse_ipnet(cidr)?;
    Ok(Addr { ipnet: Some(ipnet), label: label.to_string(), ..Default::default() })
}

/// The request of Go `addrHandle(link, addr, req)`; it sets `addr.broadcast`
/// as Go does. `index` is the link's index (or `addr.link_index` when no
/// link is given).
pub fn addr_request(ty: u16, flags: u16, index: i32, addr: &mut Addr) -> Result<NetlinkRequest> {
    let mut req = NetlinkRequest::new(ty, flags);
    let ip = addr.ip();
    let family = get_ip_family(ip.as_ref());
    let mut msg = IfAddrmsg::new(family as u8);
    msg.scope = addr.scope as u8;
    msg.index = index as u32;
    let mask_net = addr.peer.or(addr.ipnet);
    let (mask, prefixlen, masklen) = match &mask_net {
        Some(net) => {
            let (ones, bits) = net.size();
            (net.mask(), ones, bits)
        }
        None => (Vec::new(), 0, 0),
    };
    msg.prefixlen = prefixlen as u8;

    let local_addr_data = match &ip {
        Some(ip) if family == FAMILY_V4 => goip::to4(ip).map(|v4| v4.octets().to_vec()).unwrap_or_default(),
        Some(ip) => goip::to16(ip).to_vec(),
        None => Vec::new(),
    };
    let mut attrs = vec![RtAttr::new(IFA_LOCAL, local_addr_data.clone())];
    let peer_addr_data = match &addr.peer {
        Some(peer) if family == FAMILY_V4 => goip::to4(&peer.ip).map(|v4| v4.octets().to_vec()).unwrap_or_default(),
        Some(peer) => goip::to16(&peer.ip).to_vec(),
        None => local_addr_data.clone(),
    };
    attrs.push(RtAttr::new(IFA_ADDRESS, peer_addr_data));

    if addr.flags != 0 {
        if addr.flags <= 0xff {
            msg.flags = addr.flags as u8;
        } else {
            attrs.push(RtAttr::new(IFA_FLAGS, nl::put_u32(addr.flags as u32)));
        }
    }

    if family == FAMILY_V4 {
        if addr.broadcast.is_none() && prefixlen < 31 {
            let mut calc = vec![0u8; (masklen / 8) as usize];
            for i in 0..local_addr_data.len().min(calc.len()) {
                calc[i] = local_addr_data[i] | !mask.get(i).copied().unwrap_or(0);
            }
            addr.broadcast = goip::ip_from_bytes(&calc);
            if addr.broadcast.is_none() && calc.is_empty() {
                // Go's empty broadcast slice is not nil and is sent as an
                // empty attribute; it never happens with a valid address.
                return Err(anyhow!("address has no mask"));
            }
        }
        if let Some(b) = &addr.broadcast {
            if goip::ip_equal(b, &IpAddr::V4(Ipv4Addr::UNSPECIFIED)) {
                addr.broadcast = None;
            }
        }
        if let Some(b) = &addr.broadcast {
            attrs.push(RtAttr::new(IFA_BROADCAST, goip::ip_bytes(b)));
        }
        if !addr.label.is_empty() {
            attrs.push(RtAttr::new(IFA_LABEL, nl::zero_terminated(&addr.label)));
        }
    }

    if addr.valid_lft > 0 || addr.prefered_lft > 0 {
        // struct ifa_cacheinfo: prefered, valid, cstamp, tstamp.
        let mut ci = nl::put_u32(addr.prefered_lft as u32);
        ci.extend_from_slice(&nl::put_u32(addr.valid_lft as u32));
        ci.extend_from_slice(&[0u8; 8]);
        attrs.push(RtAttr::new(IFA_CACHEINFO, ci));
    }

    req.add_data(msg.data());
    for attr in attrs {
        req.add_attr(attr);
    }
    Ok(req)
}

/// The RTM_GETADDR dump of Go `AddrList` (every link; filtered after).
pub fn addr_list_request(family: i32) -> NetlinkRequest {
    let mut req = NetlinkRequest::new(nl::RTM_GETADDR, nl::NLM_F_DUMP);
    req.add_data(IfAddrmsg::new(family as u8).data());
    req
}

/// Go `parseAddr`: the address and the message's family.
pub fn parse_addr_message(m: &[u8]) -> Result<(Addr, i32)> {
    let msg = IfAddrmsg::deserialize(m);
    let mut addr = Addr { link_index: -1, ..Default::default() };
    let attrs = nl::parse_route_attr(m.get(nl::SIZEOF_IFADDRMSG..).unwrap_or(&[]))
        .map_err(|_| anyhow::Error::new(super::Errno(super::link::libc_einval())))?;
    let family = msg.family as i32;
    addr.link_index = msg.index as i32;

    let mut local: Option<IpNet> = None;
    let mut dst: Option<IpNet> = None;
    for attr in &attrs {
        match attr.ty {
            IFA_ADDRESS => {
                if let Some(ip) = goip::ip_from_bytes(&attr.value) {
                    let bits = 8 * attr.value.len() as u8;
                    dst = Some(IpNet::new(ip, msg.prefixlen.min(bits)));
                }
            }
            IFA_LOCAL => {
                // A local address next to a peer has no prefix of its own.
                if let Some(ip) = goip::ip_from_bytes(&attr.value) {
                    local = Some(IpNet::new(ip, 8 * attr.value.len() as u8));
                }
            }
            IFA_BROADCAST => addr.broadcast = goip::ip_from_bytes(&attr.value),
            IFA_LABEL => addr.label = nl::string_without_last(&attr.value),
            IFA_FLAGS => addr.flags = nl::native_u32(&attr.value) as i32,
            IFA_CACHEINFO => {
                addr.prefered_lft = nl::native_u32(&attr.value) as i32;
                addr.valid_lft = nl::native_u32(attr.value.get(4..).unwrap_or(&[])) as i32;
            }
            _ => {}
        }
    }
    // IPv4 sends IFA_LOCAL and IFA_ADDRESS, the latter being the peer when
    // they differ; IPv6 sends IFA_ADDRESS alone unless it has a peer.
    match local {
        Some(local) => {
            if family == FAMILY_V4 && dst.is_some_and(|d| goip::ip_equal(&local.ip, &d.ip)) {
                addr.ipnet = dst;
            } else {
                addr.ipnet = Some(local);
                addr.peer = dst;
            }
        }
        None => addr.ipnet = dst,
    }
    addr.scope = msg.scope as i32;
    Ok((addr, family))
}
