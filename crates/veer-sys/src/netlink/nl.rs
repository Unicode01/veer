//! The message layer of github.com/vishvananda/netlink/nl (v1.3.1) that Veer
//! goes through: requests and attributes serialized byte for byte as the Go
//! library does, and the parsers it reads replies with. Portable: nothing
//! here talks to the kernel.

use std::sync::atomic::{AtomicU32, Ordering};

pub const NLMSG_HDRLEN: usize = 16;
pub const SIZEOF_RTATTR: usize = 4;
pub const SIZEOF_IFINFOMSG: usize = 16;
pub const SIZEOF_IFADDRMSG: usize = 8;
pub const SIZEOF_RTMSG: usize = 12;
pub const SIZEOF_RTNEXTHOP: usize = 8;
pub const SIZEOF_NDMSG: usize = 12;
pub const SIZEOF_GENLMSG: usize = 4;
/// `struct tcmsg` (linux/rtnetlink.h): family, two pad fields, ifindex,
/// handle, parent, info.
pub const SIZEOF_TCMSG: usize = 20;

// Netlink protocols.
pub const NETLINK_ROUTE: i32 = 0;
pub const NETLINK_GENERIC: i32 = 16;

// nlmsg flags.
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_MULTI: u16 = 0x2;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_ECHO: u16 = 0x8;
pub const NLM_F_DUMP_INTR: u16 = 0x10;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const NLM_F_ACK_TLVS: u16 = 0x200;

pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;

// rtnetlink message types.
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;
pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;
pub const RTM_NEWQDISC: u16 = 36;
pub const RTM_DELQDISC: u16 = 37;
pub const RTM_GETQDISC: u16 = 38;
pub const RTM_NEWTFILTER: u16 = 44;
pub const RTM_DELTFILTER: u16 = 45;

pub const NLA_F_NESTED: u16 = 0x8000;
pub const NLA_F_NET_BYTEORDER: u16 = 0x4000;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

// Multicast groups (RTNLGRP_*).
pub const RTNLGRP_LINK: u32 = 1;
pub const RTNLGRP_NEIGH: u32 = 3;
/// Qdiscs, classes and filters (`RTM_*QDISC`, `RTM_*TCLASS`, `RTM_*TFILTER`).
pub const RTNLGRP_TC: u32 = 4;
pub const RTNLGRP_IPV4_IFADDR: u32 = 5;
pub const RTNLGRP_IPV4_ROUTE: u32 = 7;
pub const RTNLGRP_IPV4_RULE: u32 = 8;
pub const RTNLGRP_IPV6_IFADDR: u32 = 9;
pub const RTNLGRP_IPV6_ROUTE: u32 = 11;
pub const RTNLGRP_IPV6_RULE: u32 = 19;

/// The kernel's port id.
pub const PID_KERNEL: u32 = 0;
/// Go `RECEIVE_BUFFER_SIZE`.
pub const RECEIVE_BUFFER_SIZE: usize = 65536;

/// Go `nl.nextSeqNr`: one counter for every request of the process.
static NEXT_SEQ_NR: AtomicU32 = AtomicU32::new(0);

pub fn next_seq_nr() -> u32 {
    NEXT_SEQ_NR.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
}

pub fn nlm_align_of(len: usize) -> usize {
    (len + 3) & !3
}

pub fn rta_align_of(len: usize) -> usize {
    (len + 3) & !3
}

pub fn put_u16(v: u16) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

pub fn put_u32(v: u32) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

pub fn put_u64(v: u64) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

/// Reads a native-endian u16 at the start of `b` (zeros when short, where Go
/// would panic; the kernel never sends short values).
pub fn native_u16(b: &[u8]) -> u16 {
    let mut a = [0u8; 2];
    let n = b.len().min(2);
    a[..n].copy_from_slice(&b[..n]);
    u16::from_ne_bytes(a)
}

pub fn native_u32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    let n = b.len().min(4);
    a[..n].copy_from_slice(&b[..n]);
    u32::from_ne_bytes(a)
}

pub fn native_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    let n = b.len().min(8);
    a[..n].copy_from_slice(&b[..n]);
    u64::from_ne_bytes(a)
}

/// Go `nl.ZeroTerminated`.
pub fn zero_terminated(s: &str) -> Vec<u8> {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    b
}

/// Go `string(v[:len(v)-1])` of a NUL-terminated attribute.
pub fn string_without_last(v: &[u8]) -> String {
    if v.is_empty() {
        return String::new();
    }
    String::from_utf8_lossy(&v[..v.len() - 1]).into_owned()
}

/// Go `nl.BytesToString`: up to the first NUL.
pub fn bytes_to_string(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// One element of a request or of an attribute's children: Go's
/// `NetlinkRequestData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestData {
    Attr(RtAttr),
    /// A fixed struct (ifinfomsg, rtmsg, ...) serialized as is.
    Raw(Vec<u8>),
    Nexthop(RtNexthop),
}

impl RequestData {
    pub fn len(&self) -> usize {
        match self {
            RequestData::Attr(a) => a.len(),
            RequestData::Raw(b) => b.len(),
            RequestData::Nexthop(n) => n.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn serialize(&self) -> Vec<u8> {
        match self {
            RequestData::Attr(a) => a.serialize(),
            RequestData::Raw(b) => b.clone(),
            RequestData::Nexthop(n) => n.serialize(),
        }
    }
}

/// Go `nl.RtAttr`: an attribute with data and children.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtAttr {
    pub ty: u16,
    pub data: Vec<u8>,
    pub children: Vec<RequestData>,
}

impl RtAttr {
    pub fn new(ty: u16, data: Vec<u8>) -> RtAttr {
        RtAttr { ty, data, children: Vec::new() }
    }

    /// Go `AddRtAttr`: adds a child and returns it for more children.
    pub fn add_rt_attr(&mut self, ty: u16, data: Vec<u8>) -> &mut RtAttr {
        self.children.push(RequestData::Attr(RtAttr::new(ty, data)));
        match self.children.last_mut() {
            Some(RequestData::Attr(a)) => a,
            _ => unreachable!(),
        }
    }

    pub fn add_child(&mut self, child: RequestData) {
        self.children.push(child);
    }

    /// Go `(*RtAttr).Len`: unpadded without children, padded with them.
    pub fn len(&self) -> usize {
        if self.children.is_empty() {
            return SIZEOF_RTATTR + self.data.len();
        }
        let mut l = 0;
        for child in &self.children {
            l += rta_align_of(child.len());
        }
        l += SIZEOF_RTATTR;
        rta_align_of(l + self.data.len())
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Go `(*RtAttr).Serialize`.
    pub fn serialize(&self) -> Vec<u8> {
        let length = self.len();
        let mut buf = vec![0u8; rta_align_of(length)];
        let mut next = 4;
        if !self.data.is_empty() {
            buf[next..next + self.data.len()].copy_from_slice(&self.data);
            next += rta_align_of(self.data.len());
        }
        for child in &self.children {
            let child_buf = child.serialize();
            let end = (next + child_buf.len()).min(buf.len());
            buf[next..end].copy_from_slice(&child_buf[..end - next]);
            next += rta_align_of(child_buf.len());
        }
        let l = length as u16;
        if l != 0 {
            buf[0..2].copy_from_slice(&l.to_ne_bytes());
        }
        buf[2..4].copy_from_slice(&self.ty.to_ne_bytes());
        buf
    }
}

/// Go `nl.RtNexthop`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtNexthop {
    pub flags: u8,
    pub hops: u8,
    pub ifindex: i32,
    pub children: Vec<RequestData>,
}

impl RtNexthop {
    pub fn len(&self) -> usize {
        if self.children.is_empty() {
            return SIZEOF_RTNEXTHOP;
        }
        let mut l = 0;
        for child in &self.children {
            l += rta_align_of(child.len());
        }
        l += SIZEOF_RTNEXTHOP;
        rta_align_of(l)
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn serialize(&self) -> Vec<u8> {
        let length = self.len();
        let mut buf = vec![0u8; length];
        buf[0..2].copy_from_slice(&(length as u16).to_ne_bytes());
        buf[2] = self.flags;
        buf[3] = self.hops;
        buf[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        let mut next = rta_align_of(SIZEOF_RTNEXTHOP);
        for child in &self.children {
            let child_buf = child.serialize();
            let end = (next + child_buf.len()).min(buf.len());
            buf[next..end].copy_from_slice(&child_buf[..end - next]);
            next += rta_align_of(child_buf.len());
        }
        buf
    }
}

/// Go `nl.NetlinkRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkRequest {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub data: Vec<RequestData>,
    pub raw_data: Vec<u8>,
}

impl NetlinkRequest {
    /// Go `nl.NewNetlinkRequest`: NLM_F_REQUEST is always set and the
    /// sequence number comes from the process-wide counter.
    pub fn new(proto: u16, flags: u16) -> NetlinkRequest {
        NetlinkRequest { ty: proto, flags: NLM_F_REQUEST | flags, seq: next_seq_nr(), pid: 0, data: Vec::new(), raw_data: Vec::new() }
    }

    pub fn add_data(&mut self, data: RequestData) {
        self.data.push(data);
    }

    pub fn add_attr(&mut self, attr: RtAttr) {
        self.data.push(RequestData::Attr(attr));
    }

    pub fn add_raw_data(&mut self, data: &[u8]) {
        self.raw_data.extend_from_slice(data);
    }

    /// Go `(*NetlinkRequest).Serialize`: data items back to back without
    /// padding between them, the length unpadded.
    pub fn serialize(&self) -> Vec<u8> {
        let parts: Vec<Vec<u8>> = self.data.iter().map(RequestData::serialize).collect();
        let length = NLMSG_HDRLEN + parts.iter().map(Vec::len).sum::<usize>() + self.raw_data.len();
        let mut b = Vec::with_capacity(length);
        b.extend_from_slice(&(length as u32).to_ne_bytes());
        b.extend_from_slice(&self.ty.to_ne_bytes());
        b.extend_from_slice(&self.flags.to_ne_bytes());
        b.extend_from_slice(&self.seq.to_ne_bytes());
        b.extend_from_slice(&self.pid.to_ne_bytes());
        for part in parts {
            b.extend_from_slice(&part);
        }
        b.extend_from_slice(&self.raw_data);
        b
    }
}

/// A received netlink message: Go `syscall.NetlinkMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkMessage {
    pub header: NlMsghdr,
    pub data: Vec<u8>,
}

/// Go `syscall.NlMsghdr` / `unix.NlMsghdr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NlMsghdr {
    pub len: u32,
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

/// The error of the parsers: Go returns `syscall.EINVAL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError;

/// Go `syscall.ParseNetlinkMessage`.
pub fn parse_netlink_message(mut b: &[u8]) -> Result<Vec<NetlinkMessage>, ParseError> {
    let mut msgs = Vec::new();
    while b.len() >= NLMSG_HDRLEN {
        let header = NlMsghdr {
            len: native_u32(&b[0..4]),
            ty: native_u16(&b[4..6]),
            flags: native_u16(&b[6..8]),
            seq: native_u32(&b[8..12]),
            pid: native_u32(&b[12..16]),
        };
        let l = header.len as usize;
        if l < NLMSG_HDRLEN || l > b.len() {
            return Err(ParseError);
        }
        msgs.push(NetlinkMessage { header, data: b[NLMSG_HDRLEN..l].to_vec() });
        let next = nlm_align_of(l).min(b.len());
        b = &b[next..];
    }
    Ok(msgs)
}

/// A parsed attribute: Go `syscall.NetlinkRouteAttr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkRouteAttr {
    pub len: u16,
    pub ty: u16,
    pub value: Vec<u8>,
}

/// Go `nl.ParseRouteAttr`.
pub fn parse_route_attr(mut b: &[u8]) -> Result<Vec<NetlinkRouteAttr>, ParseError> {
    let mut attrs = Vec::new();
    while b.len() >= SIZEOF_RTATTR {
        let len = native_u16(&b[0..2]);
        let ty = native_u16(&b[2..4]);
        let l = len as usize;
        if l < SIZEOF_RTATTR || l > b.len() {
            return Err(ParseError);
        }
        attrs.push(NetlinkRouteAttr { len, ty, value: b[SIZEOF_RTATTR..l].to_vec() });
        let next = rta_align_of(l).min(b.len());
        b = &b[next..];
    }
    Ok(attrs)
}

/// Go `nl.IfInfomsg` (`unix.IfInfomsg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IfInfomsg {
    pub family: u8,
    pub ty: u16,
    pub index: i32,
    pub flags: u32,
    pub change: u32,
}

impl IfInfomsg {
    pub fn new(family: u8) -> IfInfomsg {
        IfInfomsg { family, ..Default::default() }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut b = vec![0u8; SIZEOF_IFINFOMSG];
        b[0] = self.family;
        b[2..4].copy_from_slice(&self.ty.to_ne_bytes());
        b[4..8].copy_from_slice(&self.index.to_ne_bytes());
        b[8..12].copy_from_slice(&self.flags.to_ne_bytes());
        b[12..16].copy_from_slice(&self.change.to_ne_bytes());
        b
    }

    pub fn deserialize(b: &[u8]) -> IfInfomsg {
        let mut a = [0u8; SIZEOF_IFINFOMSG];
        let n = b.len().min(SIZEOF_IFINFOMSG);
        a[..n].copy_from_slice(&b[..n]);
        IfInfomsg {
            family: a[0],
            ty: native_u16(&a[2..4]),
            index: native_u32(&a[4..8]) as i32,
            flags: native_u32(&a[8..12]),
            change: native_u32(&a[12..16]),
        }
    }

    pub fn data(&self) -> RequestData {
        RequestData::Raw(self.serialize())
    }
}

/// Go `nl.IfAddrmsg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IfAddrmsg {
    pub family: u8,
    pub prefixlen: u8,
    pub flags: u8,
    pub scope: u8,
    pub index: u32,
}

impl IfAddrmsg {
    pub fn new(family: u8) -> IfAddrmsg {
        IfAddrmsg { family, ..Default::default() }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut b = vec![self.family, self.prefixlen, self.flags, self.scope];
        b.extend_from_slice(&self.index.to_ne_bytes());
        b
    }

    pub fn deserialize(b: &[u8]) -> IfAddrmsg {
        let mut a = [0u8; SIZEOF_IFADDRMSG];
        let n = b.len().min(SIZEOF_IFADDRMSG);
        a[..n].copy_from_slice(&b[..n]);
        IfAddrmsg { family: a[0], prefixlen: a[1], flags: a[2], scope: a[3], index: native_u32(&a[4..8]) }
    }

    pub fn data(&self) -> RequestData {
        RequestData::Raw(self.serialize())
    }
}

/// Go `nl.RtMsg` (`unix.RtMsg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtMsg {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub protocol: u8,
    pub scope: u8,
    pub ty: u8,
    pub flags: u32,
}

pub const RT_TABLE_UNSPEC: u8 = 0;
pub const RT_TABLE_MAIN: u8 = 254;
pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_NOWHERE: u8 = 255;
pub const RTPROT_BOOT: u8 = 3;
pub const RTN_UNSPEC: u8 = 0;
pub const RTN_UNICAST: u8 = 1;

impl RtMsg {
    /// Go `nl.NewRtMsg`.
    pub fn new() -> RtMsg {
        RtMsg { table: RT_TABLE_MAIN, scope: RT_SCOPE_UNIVERSE, protocol: RTPROT_BOOT, ty: RTN_UNICAST, ..Default::default() }
    }

    /// Go `nl.NewRtDelMsg`.
    pub fn new_del() -> RtMsg {
        RtMsg { table: RT_TABLE_MAIN, scope: RT_SCOPE_NOWHERE, ..Default::default() }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut b = vec![self.family, self.dst_len, self.src_len, self.tos, self.table, self.protocol, self.scope, self.ty];
        b.extend_from_slice(&self.flags.to_ne_bytes());
        b
    }

    pub fn deserialize(b: &[u8]) -> RtMsg {
        let mut a = [0u8; SIZEOF_RTMSG];
        let n = b.len().min(SIZEOF_RTMSG);
        a[..n].copy_from_slice(&b[..n]);
        RtMsg {
            family: a[0],
            dst_len: a[1],
            src_len: a[2],
            tos: a[3],
            table: a[4],
            protocol: a[5],
            scope: a[6],
            ty: a[7],
            flags: native_u32(&a[8..12]),
        }
    }

    pub fn data(&self) -> RequestData {
        RequestData::Raw(self.serialize())
    }
}

impl Default for NetlinkRequest {
    fn default() -> Self {
        NetlinkRequest { ty: 0, flags: NLM_F_REQUEST, seq: 0, pid: 0, data: Vec::new(), raw_data: Vec::new() }
    }
}

/// The netlink error code carried by an NLMSG_ERROR or NLMSG_DONE payload:
/// the negated errno, 0 for success.
pub fn message_errno(data: &[u8]) -> i32 {
    native_u32(data) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtattr_lengths_follow_the_go_library() {
        // No children: the length is unpadded, the buffer padded.
        let a = RtAttr::new(3, b"lo\0".to_vec());
        assert_eq!(a.len(), 7);
        assert_eq!(a.serialize(), vec![7, 0, 3, 0, b'l', b'o', 0, 0]);
        // Children: the length counts their padding.
        let mut info = RtAttr::new(18, Vec::new());
        info.add_rt_attr(1, b"veth".to_vec());
        let data = info.add_rt_attr(2, Vec::new());
        data.add_rt_attr(1, 7u16.to_ne_bytes().to_vec());
        let b = info.serialize();
        assert_eq!(info.len(), 4 + 8 + 4 + 8);
        assert_eq!(b.len(), 24);
        assert_eq!(&b[4..12], &[8, 0, 1, 0, b'v', b'e', b't', b'h']);
        assert_eq!(&b[12..16], &[12, 0, 2, 0]);
        // A bare request: no padding after a short last item.
        let mut req = NetlinkRequest::new(RTM_GETLINK, NLM_F_DUMP);
        req.seq = 9;
        req.add_attr(RtAttr::new(3, b"a\0".to_vec()));
        let wire = req.serialize();
        assert_eq!(wire.len(), 16 + 8);
        assert_eq!(native_u32(&wire), 24);
        assert_eq!(native_u16(&wire[6..]), NLM_F_REQUEST | NLM_F_DUMP);
    }

    #[test]
    fn parsers_reject_bad_lengths() {
        assert_eq!(parse_route_attr(&[3, 0, 1, 0]), Err(ParseError));
        assert_eq!(parse_route_attr(&[8, 0, 1, 0, 1, 2]), Err(ParseError));
        let attrs = parse_route_attr(&[5, 0, 1, 0, 9, 0, 0, 0, 4, 0, 2, 0]).unwrap();
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].value, vec![9]);
        assert!(attrs[1].value.is_empty());
    }
}
