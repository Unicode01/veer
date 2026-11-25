//! The rtnetlink calls of github.com/vishvananda/netlink v1.3.1 and
//! internal/nlretry that internal/managednet makes, with the same requests,
//! the same reply handling and the same error texts.
//!
// RIIR-NEEDS: veer-sys (nlretry and the link/address/neighbour calls). This is
// a private copy over netlink-sys (no `unsafe` here); replace it with
// veer-sys once that has the calls listed in this module.

#![allow(dead_code)]


use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

use crate::gocompat::{self, IPMask, IPNet, IP};
pub use crate::nltypes::{Addr, BridgeAttrs, Link, LinkXdp, Neigh, NlError, NlResult};

pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_BRIDGE: u8 = 7;
pub const AF_INET6: u8 = 10;

pub const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_MULTICAST: u32 = 0x1000;

pub const NTF_SELF: u8 = 0x02;

pub const NUD_INCOMPLETE: i32 = 0x01;
pub const NUD_REACHABLE: i32 = 0x02;
pub const NUD_STALE: i32 = 0x04;
pub const NUD_DELAY: i32 = 0x08;
pub const NUD_PROBE: i32 = 0x10;
pub const NUD_FAILED: i32 = 0x20;
pub const NUD_NOARP: i32 = 0x40;
pub const NUD_PERMANENT: i32 = 0x80;

pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const ESRCH: i32 = 3;
pub const ENOENT: i32 = 2;
pub const EADDRNOTAVAIL: i32 = 99;
pub const EOPNOTSUPP: i32 = 95;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;

const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_TXQLEN: u16 = 13;
const IFLA_LINKINFO: u16 = 18;
const IFLA_IFALIAS: u16 = 20;
const IFLA_GROUP: u16 = 27;
const IFLA_EXT_MASK: u16 = 29;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const IFLA_GSO_MAX_SEGS: u16 = 40;
const IFLA_GSO_MAX_SIZE: u16 = 41;
const IFLA_XDP: u16 = 43;
const IFLA_PROP_LIST: u16 = 52;
const IFLA_ALT_IFNAME: u16 = 53;
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const NLA_F_NESTED: u16 = 0x8000;

const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;

const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_ATTACHED: u16 = 2;
const IFLA_XDP_FLAGS: u16 = 3;
const IFLA_XDP_PROG_ID: u16 = 4;

const IFLA_BR_HELLO_TIME: u16 = 2;
const IFLA_BR_AGEING_TIME: u16 = 4;
const IFLA_BR_VLAN_FILTERING: u16 = 7;
const IFLA_BR_GROUP_FWD_MASK: u16 = 9;
const IFLA_BR_MCAST_SNOOPING: u16 = 23;
const IFLA_BR_VLAN_DEFAULT_PVID: u16 = 39;

const RTEXT_FILTER_VF: u32 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_FLAGS: u16 = 8;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_MASTER: u16 = 9;

const ARPHRD_TUNNEL6: u16 = 769;

const RECEIVE_BUFFER_SIZE: usize = 65536;

// ---- request encoding (nl.NetlinkRequest / nl.RtAttr) ----

struct RtAttr {
    kind: u16,
    data: Vec<u8>,
    children: Vec<RtAttr>,
}

impl RtAttr {
    fn new(kind: u16, data: Vec<u8>) -> RtAttr {
        RtAttr { kind, data, children: Vec::new() }
    }

    fn nested(kind: u16) -> RtAttr {
        RtAttr { kind, data: Vec::new(), children: Vec::new() }
    }

    fn add(&mut self, child: RtAttr) -> &mut RtAttr {
        self.children.push(child);
        self.children.last_mut().unwrap()
    }

    /// Go `RtAttr.Len`.
    fn len(&self) -> usize {
        if self.children.is_empty() {
            return 4 + self.data.len();
        }
        let mut l = 0;
        for child in &self.children {
            l += align4(child.len());
        }
        l += 4;
        align4(l + self.data.len())
    }

    /// Go `RtAttr.Serialize`.
    fn serialize(&self) -> Vec<u8> {
        let length = self.len();
        let mut buf = vec![0u8; align4(length)];
        let mut next = 4;
        if !self.data.is_empty() {
            buf[next..next + self.data.len()].copy_from_slice(&self.data);
            next += align4(self.data.len());
        }
        for child in &self.children {
            let child_buf = child.serialize();
            buf[next..next + child_buf.len()].copy_from_slice(&child_buf);
            next += align4(child_buf.len());
        }
        let l = length as u16;
        if l != 0 {
            buf[0..2].copy_from_slice(&l.to_ne_bytes());
        }
        buf[2..4].copy_from_slice(&self.kind.to_ne_bytes());
        buf
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn zero_terminated(s: &str) -> Vec<u8> {
    let mut out = s.as_bytes().to_vec();
    out.push(0);
    out
}

fn u32_attr(v: u32) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

fn u16_attr(v: u16) -> Vec<u8> {
    v.to_ne_bytes().to_vec()
}

/// `nl.IfInfomsg`.
fn ifinfomsg(family: u8, index: i32, flags: u32, change: u32) -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0] = family;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..12].copy_from_slice(&flags.to_ne_bytes());
    b[12..16].copy_from_slice(&change.to_ne_bytes());
    b
}

/// `nl.IfAddrmsg`.
fn ifaddrmsg(family: u8, prefixlen: u8, flags: u8, scope: u8, index: u32) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = family;
    b[1] = prefixlen;
    b[2] = flags;
    b[3] = scope;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b
}

/// `netlink.Ndmsg`.
fn ndmsg(family: u8, index: u32, state: u16, flags: u8, kind: u8) -> Vec<u8> {
    let mut b = vec![0u8; 12];
    b[0] = family;
    b[4..8].copy_from_slice(&index.to_ne_bytes());
    b[8..10].copy_from_slice(&state.to_ne_bytes());
    b[10] = flags;
    b[11] = kind;
    b
}

struct Request {
    kind: u16,
    flags: u16,
    body: Vec<u8>,
    attrs: Vec<RtAttr>,
    strict: bool,
}

impl Request {
    fn new(kind: u16, flags: u16, body: Vec<u8>) -> Request {
        Request { kind, flags: NLM_F_REQUEST | flags, body, attrs: Vec::new(), strict: false }
    }

    fn add(&mut self, attr: RtAttr) {
        self.attrs.push(attr);
    }

    fn serialize(&self, seq: u32) -> Vec<u8> {
        let mut payload = self.body.clone();
        for attr in &self.attrs {
            payload.extend_from_slice(&attr.serialize());
        }
        let len = (NLMSG_HDRLEN + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&self.kind.to_ne_bytes());
        out.extend_from_slice(&self.flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&payload);
        out
    }

    /// Go `NetlinkRequest.Execute`: the payloads of the replies of type
    /// `res_type` (any when 0), and DumpInterrupted alongside them when the
    /// kernel flagged the dump.
    fn execute(&self, res_type: u16) -> (Vec<Vec<u8>>, Option<NlError>) {
        match self.execute_inner(res_type) {
            Ok((msgs, intr)) => {
                if intr {
                    (msgs, Some(NlError::DumpInterrupted))
                } else {
                    (msgs, None)
                }
            }
            Err(err) => (Vec::new(), Some(err)),
        }
    }

    fn execute_inner(&self, res_type: u16) -> NlResult<(Vec<Vec<u8>>, bool)> {
        static NEXT_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = NEXT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed).wrapping_add(1);

        let mut socket = Socket::new(NETLINK_ROUTE).map_err(NlError::from_io)?;
        let local = socket.bind_auto().map_err(NlError::from_io)?;
        if self.strict {
            socket.set_netlink_get_strict_chk(true).map_err(|err| NlError::Other(format!("strict address dump: {}", NlError::from_io(err))))?;
        }
        let kernel = SocketAddr::new(0, 0);
        let request = self.serialize(seq);
        socket.send_to(&request, &kernel, 0).map_err(NlError::from_io)?;
        let pid = local.port_number();

        let mut out = Vec::new();
        let mut dump_intr = false;
        let mut buffer = vec![0u8; RECEIVE_BUFFER_SIZE];
        loop {
            let mut slice: &mut [u8] = &mut buffer[..];
            let (n, from) = socket.recv_from(&mut slice, 0).map_err(NlError::from_io)?;
            if n < NLMSG_HDRLEN {
                return Err(NlError::Other("Got short response from netlink".to_string()));
            }
            if from.port_number() != 0 {
                return Err(NlError::Other(format!("Wrong sender portid {}, expected 0", from.port_number())));
            }
            let mut data = &buffer[..n];
            while data.len() >= NLMSG_HDRLEN {
                let len = u32::from_ne_bytes(data[0..4].try_into().unwrap()) as usize;
                let kind = u16::from_ne_bytes(data[4..6].try_into().unwrap());
                let flags = u16::from_ne_bytes(data[6..8].try_into().unwrap());
                let msg_seq = u32::from_ne_bytes(data[8..12].try_into().unwrap());
                let msg_pid = u32::from_ne_bytes(data[12..16].try_into().unwrap());
                if len < NLMSG_HDRLEN || len > data.len() {
                    return Err(NlError::Errno(EINVAL));
                }
                let payload = &data[NLMSG_HDRLEN..len];
                let advance = align4(len).min(data.len());
                data = &data[advance..];

                if msg_seq != seq {
                    return Err(NlError::Other(format!("Wrong Seq nr {msg_seq}, expected {seq}")));
                }
                if msg_pid != pid {
                    continue;
                }
                if flags & NLM_F_DUMP_INTR != 0 {
                    dump_intr = true;
                }
                if kind == NLMSG_DONE || kind == NLMSG_ERROR {
                    if kind == NLMSG_DONE && payload.is_empty() {
                        return Ok((out, dump_intr));
                    }
                    if payload.len() < 4 {
                        return Err(NlError::Errno(EINVAL));
                    }
                    let errno = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                    if errno == 0 {
                        return Ok((out, dump_intr));
                    }
                    return Err(NlError::Errno(-errno));
                }
                if res_type != 0 && kind != res_type {
                    continue;
                }
                out.push(payload.to_vec());
                if flags & NLM_F_MULTI == 0 {
                    return Ok((out, dump_intr));
                }
            }
        }
    }
}

// ---- reply decoding ----

/// Go `nl.ParseRouteAttr`: (type, value) pairs.
fn parse_route_attr(mut b: &[u8]) -> NlResult<Vec<(u16, &[u8])>> {
    let mut attrs = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let kind = u16::from_ne_bytes([b[2], b[3]]);
        if len < 4 || len > b.len() {
            return Err(NlError::Errno(EINVAL));
        }
        attrs.push((kind, &b[4..len]));
        b = &b[align4(len).min(b.len())..];
    }
    Ok(attrs)
}

fn ne_u32(v: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    let n = v.len().min(4);
    b[..n].copy_from_slice(&v[..n]);
    u32::from_ne_bytes(b)
}

fn ne_u16(v: &[u8]) -> u16 {
    let mut b = [0u8; 2];
    let n = v.len().min(2);
    b[..n].copy_from_slice(&v[..n]);
    u16::from_ne_bytes(b)
}

/// Go `string(v[:len(v)-1])`.
fn chop_string(v: &[u8]) -> String {
    let v = if v.is_empty() { v } else { &v[..v.len() - 1] };
    String::from_utf8_lossy(v).into_owned()
}

/// Go `nl.BytesToString` (up to the first NUL).
fn bytes_to_string(v: &[u8]) -> String {
    let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
    String::from_utf8_lossy(&v[..end]).into_owned()
}

/// Go `netlink.LinkDeserialize` (the fields of `Link`).
fn link_deserialize(m: &[u8]) -> NlResult<Link> {
    if m.len() < 16 {
        return Err(NlError::Errno(EINVAL));
    }
    let mut link = Link {
        encap_type: u16::from_ne_bytes([m[2], m[3]]),
        index: i32::from_ne_bytes(m[4..8].try_into().unwrap()),
        raw_flags: u32::from_ne_bytes(m[8..12].try_into().unwrap()),
        ..Default::default()
    };
    for (kind, value) in parse_route_attr(&m[16..])? {
        match kind {
            IFLA_LINKINFO => {
                let infos = parse_route_attr(value)?;
                let mut link_type = String::new();
                for (info_kind, info_value) in &infos {
                    match *info_kind {
                        IFLA_INFO_KIND => {
                            link_type = chop_string(info_value);
                            if link_type == "bridge" {
                                link.bridge = Some(BridgeAttrs::default());
                            }
                        }
                        IFLA_INFO_DATA => {
                            if link_type == "bridge" {
                                let data = parse_route_attr(info_value)?;
                                let bridge = link.bridge.get_or_insert_with(BridgeAttrs::default);
                                for (datum_kind, datum) in data {
                                    match datum_kind {
                                        IFLA_BR_AGEING_TIME => bridge.ageing_time = Some(ne_u32(datum)),
                                        IFLA_BR_HELLO_TIME => bridge.hello_time = Some(ne_u32(datum)),
                                        IFLA_BR_MCAST_SNOOPING => bridge.multicast_snooping = Some(datum.first() == Some(&1)),
                                        IFLA_BR_VLAN_FILTERING => bridge.vlan_filtering = Some(datum.first() == Some(&1)),
                                        IFLA_BR_VLAN_DEFAULT_PVID => bridge.vlan_default_pvid = Some(ne_u16(datum)),
                                        IFLA_BR_GROUP_FWD_MASK => bridge.group_fwd_mask = Some(ne_u16(datum)),
                                        _ => {}
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
                link.kind = link_type;
            }
            IFLA_ADDRESS => {
                if value.iter().any(|b| *b != 0) {
                    link.hardware_addr = Some(value.to_vec());
                }
            }
            IFLA_IFNAME => link.name = chop_string(value),
            IFLA_MTU => link.mtu = ne_u32(value) as i32,
            IFLA_LINK => link.parent_index = ne_u32(value) as i32,
            IFLA_MASTER => link.master_index = ne_u32(value) as i32,
            IFLA_TXQLEN => link.tx_qlen = ne_u32(value) as i32,
            IFLA_IFALIAS => link.alias = chop_string(value),
            IFLA_XDP => {
                let mut xdp = LinkXdp::default();
                for (xdp_kind, xdp_value) in parse_route_attr(value)? {
                    match xdp_kind {
                        IFLA_XDP_FD => xdp.fd = ne_u32(xdp_value) as i32,
                        IFLA_XDP_ATTACHED => {
                            xdp.attach_mode = xdp_value.first().copied().unwrap_or(0) as u32;
                            xdp.attached = xdp.attach_mode != 0;
                        }
                        IFLA_XDP_FLAGS => xdp.flags = ne_u32(xdp_value),
                        IFLA_XDP_PROG_ID => xdp.prog_id = ne_u32(xdp_value),
                        _ => {}
                    }
                }
                link.xdp = Some(xdp);
            }
            k if k == IFLA_PROP_LIST | NLA_F_NESTED => {
                link.alt_names = parse_route_attr(value)?.into_iter().filter(|(k, _)| *k == IFLA_ALT_IFNAME).map(|(_, v)| bytes_to_string(v)).collect();
            }
            IFLA_GSO_MAX_SEGS => link.gso_max_segs = ne_u32(value),
            IFLA_GSO_MAX_SIZE => link.gso_max_size = ne_u32(value),
            IFLA_GRO_MAX_SIZE => link.gro_max_size = ne_u32(value),
            IFLA_GSO_IPV4_MAX_SIZE => link.gso_ipv4_max_size = ne_u32(value),
            IFLA_GRO_IPV4_MAX_SIZE => link.gro_ipv4_max_size = ne_u32(value),
            IFLA_NUM_TX_QUEUES => link.num_tx_queues = ne_u32(value) as i32,
            IFLA_NUM_RX_QUEUES => link.num_rx_queues = ne_u32(value) as i32,
            IFLA_GROUP => link.group = ne_u32(value),
            _ => {}
        }
    }
    Ok(link)
}

/// Go `parseAddr` (as internal/nlretry copies it): (address, family).
fn parse_addr_message(m: &[u8]) -> NlResult<(Addr, i32)> {
    if m.len() < 8 {
        return Err(NlError::Errno(EINVAL));
    }
    let family = m[0] as i32;
    let prefixlen = m[1] as i64;
    let mut addr = Addr { link_index: u32::from_ne_bytes(m[4..8].try_into().unwrap()) as i32, ..Default::default() };
    let mut local: Option<IPNet> = None;
    let mut dst: Option<IPNet> = None;
    for (kind, value) in parse_route_attr(&m[8..])? {
        match kind {
            IFA_ADDRESS => dst = Some(IPNet { ip: IP(value.to_vec()), mask: gocompat::cidr_mask(prefixlen, 8 * value.len() as i64) }),
            IFA_LOCAL => {
                let n = 8 * value.len() as i64;
                local = Some(IPNet { ip: IP(value.to_vec()), mask: gocompat::cidr_mask(n, n) });
            }
            IFA_BROADCAST => addr.broadcast = IP(value.to_vec()),
            IFA_LABEL => addr.label = chop_string(value),
            IFA_FLAGS => addr.flags = ne_u32(value) as i32,
            _ => {}
        }
    }
    match local {
        Some(local) => {
            if family == AF_INET as i32 && dst.as_ref().is_some_and(|d| local.ip.equal(&d.ip)) {
                addr.ipnet = dst;
            } else {
                addr.ipnet = Some(local);
                addr.peer = dst;
            }
        }
        None => addr.ipnet = dst,
    }
    Ok((addr, family))
}

/// Go `netlink.NeighDeserialize`.
fn neigh_deserialize(m: &[u8]) -> NlResult<Neigh> {
    if m.len() < 12 {
        return Err(NlError::Errno(EINVAL));
    }
    let mut neigh = Neigh {
        family: m[0] as i32,
        link_index: u32::from_ne_bytes(m[4..8].try_into().unwrap()) as i32,
        state: u16::from_ne_bytes([m[8], m[9]]) as i32,
        flags: m[10] as i32,
        neigh_type: m[11] as i32,
        ..Default::default()
    };
    for (kind, value) in parse_route_attr(&m[12..])? {
        match kind {
            NDA_DST => neigh.ip = IP(value.to_vec()),
            NDA_LLADDR => {
                if value.len() == 4 {
                    neigh.ll_ip_addr = IP(value.to_vec());
                } else if value.len() == 16 {
                    // Can be IPv6 or a FireWire hardware address.
                    match link_by_index(neigh.link_index) {
                        Ok(link) if link.encap_type == ARPHRD_TUNNEL6 => neigh.ip = IP(value.to_vec()),
                        _ => neigh.hardware_addr = value.to_vec(),
                    }
                } else {
                    neigh.hardware_addr = value.to_vec();
                }
            }
            NDA_MASTER => neigh.master_index = ne_u32(value) as i32,
            _ => {}
        }
    }
    Ok(neigh)
}

// ---- nlretry ----

const ATTEMPTS: u32 = 8;

/// Go `nlretry.Do`: dumps again (1, 2, 4 ... ms apart, 8 times) while the
/// kernel reports the dump interrupted.
fn retry<T>(mut dump: impl FnMut() -> NlResult<T>) -> NlResult<T> {
    let mut last_err = NlError::DumpInterrupted;
    for attempt in 0..ATTEMPTS {
        match dump() {
            Ok(value) => return Ok(value),
            Err(NlError::DumpInterrupted) => {
                last_err = NlError::DumpInterrupted;
                if attempt + 1 < ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(1 << attempt));
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err)
}

// ---- links ----

fn exec_get_link(req: &Request) -> NlResult<Link> {
    let (msgs, err) = req.execute(0);
    if let Some(err) = err {
        if !matches!(err, NlError::DumpInterrupted) {
            if err.is_errno(ENODEV) {
                return Err(NlError::LinkNotFound("Link not found".to_string()));
            }
            return Err(err);
        }
        // A non-dump request is never interrupted.
        return Err(err);
    }
    match msgs.len() {
        0 => Err(NlError::LinkNotFound("Link not found".to_string())),
        1 => link_deserialize(&msgs[0]),
        _ => Err(NlError::Other("More than one link found".to_string())),
    }
}

static LOOKUP_BY_DUMP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Go `netlink.LinkByName`.
fn link_by_name_once(name: &str) -> NlResult<Link> {
    if LOOKUP_BY_DUMP.load(std::sync::atomic::Ordering::Relaxed) {
        return link_by_name_dump(name);
    }
    let mut req = Request::new(RTM_GETLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, 0, 0, 0));
    req.add(RtAttr::new(IFLA_EXT_MASK, u32_attr(RTEXT_FILTER_VF)));
    if name.len() > 15 {
        req.add(RtAttr::new(IFLA_ALT_IFNAME, zero_terminated(name)));
    } else {
        req.add(RtAttr::new(IFLA_IFNAME, zero_terminated(name)));
    }
    match exec_get_link(&req) {
        Err(NlError::Errno(EINVAL)) => {
            LOOKUP_BY_DUMP.store(true, std::sync::atomic::Ordering::Relaxed);
            link_by_name_dump(name)
        }
        other => other,
    }
}

fn link_by_name_dump(name: &str) -> NlResult<Link> {
    let (links, err) = link_list_once();
    if let Some(err) = &err {
        if !matches!(err, NlError::DumpInterrupted) {
            return Err(err.clone());
        }
    }
    for link in links {
        if link.name == name || link.alt_names.iter().any(|alt| alt == name) {
            return match err {
                Some(err) => Err(err),
                None => Ok(link),
            };
        }
    }
    Err(NlError::LinkNotFound(format!("Link {name} not found")))
}

/// Go `nlretry.LinkByName`.
pub fn link_by_name(name: &str) -> NlResult<Link> {
    retry(|| link_by_name_once(name))
}

/// Go `netlink.LinkByIndex`.
pub fn link_by_index(index: i32) -> NlResult<Link> {
    let mut req = Request::new(RTM_GETLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, index, 0, 0));
    req.add(RtAttr::new(IFLA_EXT_MASK, u32_attr(RTEXT_FILTER_VF)));
    exec_get_link(&req)
}

/// Go `netlink.LinkList`: the links and DumpInterrupted alongside them.
fn link_list_once() -> (Vec<Link>, Option<NlError>) {
    let mut req = Request::new(RTM_GETLINK, NLM_F_DUMP, ifinfomsg(AF_UNSPEC, 0, 0, 0));
    req.add(RtAttr::new(IFLA_EXT_MASK, u32_attr(RTEXT_FILTER_VF)));
    let (msgs, err) = req.execute(RTM_NEWLINK);
    if let Some(err) = &err {
        if !matches!(err, NlError::DumpInterrupted) {
            return (Vec::new(), Some(err.clone()));
        }
    }
    let mut out = Vec::with_capacity(msgs.len());
    for m in &msgs {
        match link_deserialize(m) {
            Ok(link) => out.push(link),
            Err(e) => return (Vec::new(), Some(e)),
        }
    }
    (out, err)
}

/// Go `nlretry.LinkList`.
pub fn link_list() -> NlResult<Vec<Link>> {
    retry(|| {
        let (links, err) = link_list_once();
        match err {
            Some(err) => Err(err),
            None => Ok(links),
        }
    })
}

fn ack(req: &Request) -> NlResult<()> {
    let (_, err) = req.execute(0);
    match err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

/// Go `netlink.LinkSetUp`.
pub fn link_set_up(link: &Link) -> NlResult<()> {
    let index = ensure_index(link)?;
    let req = Request::new(RTM_NEWLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, index, IFF_UP, IFF_UP));
    ack(&req)
}

/// Go `netlink.LinkSetMTU`.
pub fn link_set_mtu(link: &Link, mtu: i64) -> NlResult<()> {
    let index = ensure_index(link)?;
    let mut req = Request::new(RTM_SETLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, index, 0, 0));
    req.add(RtAttr::new(IFLA_MTU, u32_attr(mtu as u32)));
    ack(&req)
}

/// Go `netlink.LinkSetHardwareAddr`.
pub fn link_set_hardware_addr(link: &Link, hw: &[u8]) -> NlResult<()> {
    let index = ensure_index(link)?;
    let mut req = Request::new(RTM_SETLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, index, 0, 0));
    req.add(RtAttr::new(IFLA_ADDRESS, hw.to_vec()));
    ack(&req)
}

fn link_set_master_by_index(link: &Link, master_index: i32) -> NlResult<()> {
    let index = ensure_index(link)?;
    let mut req = Request::new(RTM_SETLINK, NLM_F_ACK, ifinfomsg(AF_UNSPEC, index, 0, 0));
    req.add(RtAttr::new(IFLA_MASTER, u32_attr(master_index as u32)));
    ack(&req)
}

/// Go `netlink.LinkSetMaster`.
pub fn link_set_master(link: &Link, master: &Link) -> NlResult<()> {
    let index = ensure_index(master)?;
    if index <= 0 {
        return Err(NlError::Other("Device does not exist".to_string()));
    }
    link_set_master_by_index(link, index)
}

/// Go `netlink.LinkSetNoMaster`.
pub fn link_set_no_master(link: &Link) -> NlResult<()> {
    link_set_master_by_index(link, 0)
}

/// Go `Handle.ensureIndex`: looks the index up by name when it is 0.
fn ensure_index(link: &Link) -> NlResult<i32> {
    if link.index == 0 && !link.name.is_empty() {
        if let Ok(found) = link_by_name_once(&link.name) {
            return Ok(found.index);
        }
    }
    Ok(link.index)
}

/// Go `netlink.LinkAdd(&netlink.Bridge{LinkAttrs: {Name, MTU}, VlanFiltering: &v})`
/// with a literal `LinkAttrs` (TxQLen 0, so IFLA_TXQLEN 0 is sent).
pub fn link_add_bridge(name: &str, mtu: i64, vlan_filtering: bool) -> NlResult<()> {
    let link = Link {
        name: name.to_string(),
        mtu: if mtu > 0 { mtu as i32 } else { 0 },
        tx_qlen: 0,
        kind: "bridge".to_string(),
        bridge: Some(BridgeAttrs { vlan_filtering: Some(vlan_filtering), ..Default::default() }),
        ..Default::default()
    };
    link_modify(&link, NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK)
}

/// Go `netlink.BridgeSetVlanFiltering`: the library re-sends the whole link
/// (`linkModify` with the attributes it parsed) with the new setting.
pub fn bridge_set_vlan_filtering(link: &Link, on: bool) -> NlResult<()> {
    let mut link = link.clone();
    link.bridge.get_or_insert_with(BridgeAttrs::default).vlan_filtering = Some(on);
    link_modify(&link, NLM_F_ACK)
}

/// Go `Handle.linkModify` for a bridge.
fn link_modify(link: &Link, flags: u16) -> NlResult<()> {
    if link.name.is_empty() {
        return Err(NlError::Other("LinkAttrs.Name cannot be empty".to_string()));
    }
    // net.Flags kept from the raw flags (Go linkFlags), then re-sent.
    let mut msg_flags = 0u32;
    let mut msg_change = 0u32;
    for bit in [IFF_UP, IFF_BROADCAST, IFF_LOOPBACK, IFF_POINTOPOINT, IFF_MULTICAST] {
        if link.raw_flags & bit != 0 {
            msg_change |= bit;
            msg_flags |= bit;
        }
    }
    let mut req = Request::new(RTM_NEWLINK, flags, ifinfomsg(AF_UNSPEC, link.index, msg_flags, msg_change));
    if link.parent_index != 0 {
        req.add(RtAttr::new(IFLA_LINK, u32_attr(link.parent_index as u32)));
    }
    req.add(RtAttr::new(IFLA_IFNAME, zero_terminated(&link.name)));
    if !link.alias.is_empty() {
        req.add(RtAttr::new(IFLA_IFALIAS, link.alias.as_bytes().to_vec()));
    }
    if link.mtu > 0 {
        req.add(RtAttr::new(IFLA_MTU, u32_attr(link.mtu as u32)));
    }
    if link.tx_qlen >= 0 {
        req.add(RtAttr::new(IFLA_TXQLEN, u32_attr(link.tx_qlen as u32)));
    }
    if let Some(hw) = &link.hardware_addr {
        req.add(RtAttr::new(IFLA_ADDRESS, hw.clone()));
    }
    if link.num_tx_queues > 0 {
        req.add(RtAttr::new(IFLA_NUM_TX_QUEUES, u32_attr(link.num_tx_queues as u32)));
    }
    if link.num_rx_queues > 0 {
        req.add(RtAttr::new(IFLA_NUM_RX_QUEUES, u32_attr(link.num_rx_queues as u32)));
    }
    if link.gso_max_segs > 0 {
        req.add(RtAttr::new(IFLA_GSO_MAX_SEGS, u32_attr(link.gso_max_segs)));
    }
    if link.gso_max_size > 0 {
        req.add(RtAttr::new(IFLA_GSO_MAX_SIZE, u32_attr(link.gso_max_size)));
    }
    if link.gro_max_size > 0 {
        req.add(RtAttr::new(IFLA_GRO_MAX_SIZE, u32_attr(link.gro_max_size)));
    }
    if link.gso_ipv4_max_size > 0 {
        req.add(RtAttr::new(IFLA_GSO_IPV4_MAX_SIZE, u32_attr(link.gso_ipv4_max_size)));
    }
    if link.gro_ipv4_max_size > 0 {
        req.add(RtAttr::new(IFLA_GRO_IPV4_MAX_SIZE, u32_attr(link.gro_ipv4_max_size)));
    }
    if link.group > 0 {
        req.add(RtAttr::new(IFLA_GROUP, u32_attr(link.group)));
    }
    if let Some(xdp) = &link.xdp {
        // Go addXdpAttrs: the parsed fd is 0, so this asks for XDP fd 0.
        let mut attrs = RtAttr::nested(IFLA_XDP | NLA_F_NESTED);
        attrs.add(RtAttr::new(IFLA_XDP_FD, u32_attr(xdp.fd as u32)));
        if xdp.flags != 0 {
            attrs.add(RtAttr::new(IFLA_XDP_FLAGS, u32_attr(xdp.flags)));
        }
        req.add(attrs);
    }
    let mut link_info = RtAttr::nested(IFLA_LINKINFO);
    link_info.add(RtAttr::new(IFLA_INFO_KIND, link.link_type().as_bytes().to_vec()));
    if let Some(bridge) = &link.bridge {
        let data = link_info.add(RtAttr::nested(IFLA_INFO_DATA));
        if let Some(v) = bridge.multicast_snooping {
            data.add(RtAttr::new(IFLA_BR_MCAST_SNOOPING, vec![v as u8]));
        }
        if let Some(v) = bridge.ageing_time {
            data.add(RtAttr::new(IFLA_BR_AGEING_TIME, u32_attr(v)));
        }
        if let Some(v) = bridge.hello_time {
            data.add(RtAttr::new(IFLA_BR_HELLO_TIME, u32_attr(v)));
        }
        if let Some(v) = bridge.vlan_filtering {
            data.add(RtAttr::new(IFLA_BR_VLAN_FILTERING, vec![v as u8]));
        }
        if let Some(v) = bridge.vlan_default_pvid {
            data.add(RtAttr::new(IFLA_BR_VLAN_DEFAULT_PVID, u16_attr(v)));
        }
        if let Some(v) = bridge.group_fwd_mask {
            data.add(RtAttr::new(IFLA_BR_GROUP_FWD_MASK, u16_attr(v)));
        }
    }
    req.add(link_info);
    ack(&req)?;
    // Go ensureIndex(base) after a create: a lookup without side effects.
    if link.index == 0 {
        let _ = link_by_name_once(&link.name);
    }
    Ok(())
}

// ---- addresses ----

static STRICT_ADDR_DUMP_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn addr_dump(family: u8, index: u32, strict: bool) -> (Vec<Vec<u8>>, Option<NlError>) {
    let mut req = Request::new(RTM_GETADDR, NLM_F_DUMP, ifaddrmsg(family, 0, 0, 0, index));
    req.strict = strict;
    req.execute(RTM_NEWADDR)
}

/// internal/nlretry `linkAddrList`: a strict dump of one link's addresses.
/// `Err(Ok(err))` marks the kernel refusing the strict dump.
fn link_addr_list(index: i32, family: u8) -> Result<NlResult<Vec<Addr>>, NlError> {
    let (msgs, err) = addr_dump(family, index as u32, true);
    if let Some(err) = &err {
        if !matches!(err, NlError::DumpInterrupted) {
            if let NlError::Other(text) = err {
                if text.starts_with("strict address dump: ") {
                    return Err(err.clone());
                }
            }
            if err.is_errno(ENODEV) {
                return Ok(Ok(Vec::new()));
            }
            if err.is_errno(EINVAL) || err.is_errno(EOPNOTSUPP) {
                return Err(err.clone());
            }
            return Ok(Err(err.clone()));
        }
    }
    let mut res = Vec::new();
    for m in &msgs {
        let (addr, msg_family) = match parse_addr_message(m) {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        if addr.link_index != index {
            continue;
        }
        if family != AF_UNSPEC && msg_family != family as i32 {
            continue;
        }
        res.push(addr);
    }
    match err {
        Some(err) => Ok(Err(err)),
        None => Ok(Ok(res)),
    }
}

/// Go `netlink.AddrList(link, family)` (the library's full dump).
fn library_addr_list(link: Option<&Link>, family: u8) -> NlResult<Vec<Addr>> {
    let mut link_index = 0;
    if let Some(link) = link {
        link_index = ensure_index(link)?;
    }
    let (msgs, err) = addr_dump(family, 0, false);
    if let Some(err) = &err {
        if !matches!(err, NlError::DumpInterrupted) {
            return Err(err.clone());
        }
    }
    let mut res = Vec::new();
    for m in &msgs {
        let (addr, msg_family) = parse_addr_message(m)?;
        if link.is_some() && addr.link_index != link_index {
            continue;
        }
        if family != AF_UNSPEC && msg_family != family as i32 {
            continue;
        }
        res.push(addr);
    }
    match err {
        Some(err) => Err(err),
        None => Ok(res),
    }
}

/// Go `nlretry.AddrList`.
pub fn addr_list(link: &Link, family: u8) -> NlResult<Vec<Addr>> {
    if link.index > 0 && !STRICT_ADDR_DUMP_REFUSED.load(std::sync::atomic::Ordering::Relaxed) {
        let index = link.index;
        let mut refused = false;
        let result = retry(|| match link_addr_list(index, family) {
            Ok(result) => result,
            Err(_) => {
                refused = true;
                Ok(Vec::new())
            }
        });
        if !refused {
            return result;
        }
        STRICT_ADDR_DUMP_REFUSED.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    retry(|| library_addr_list(Some(link), family))
}

/// Go `Handle.addrHandle` for an IPv4 or IPv6 address without peer, label,
/// flags or lifetimes.
fn addr_handle(link: &Link, ipnet: &IPNet, kind: u16, flags: u16) -> NlResult<()> {
    let family = if ipnet.ip.to4().is_some() { AF_INET } else { AF_INET6 };
    let index = ensure_index(link)?;
    let (prefixlen, masklen) = ipnet.mask.size();
    let local: Vec<u8> = if family == AF_INET { ipnet.ip.to4().map(|ip| ip.0).unwrap_or_default() } else { ipnet.ip.to16().map(|ip| ip.0).unwrap_or_default() };
    let mut req = Request::new(kind, flags, ifaddrmsg(family, prefixlen as u8, 0, 0, index as u32));
    req.add(RtAttr::new(IFA_LOCAL, local.clone()));
    req.add(RtAttr::new(IFA_ADDRESS, local.clone()));
    if family == AF_INET && prefixlen < 31 {
        // The library adds a broadcast address for /30 and larger.
        let mask = &ipnet.mask.0;
        let mut broadcast = vec![0u8; (masklen / 8) as usize];
        for i in 0..local.len().min(broadcast.len()).min(mask.len()) {
            broadcast[i] = local[i] | !mask[i];
        }
        req.add(RtAttr::new(IFA_BROADCAST, broadcast));
    }
    ack(&req)
}

/// Go `netlink.AddrReplace`.
pub fn addr_replace(link: &Link, ipnet: &IPNet) -> NlResult<()> {
    addr_handle(link, ipnet, RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK)
}

/// Go `netlink.AddrDel`.
pub fn addr_del(link: &Link, ipnet: &IPNet) -> NlResult<()> {
    addr_handle(link, ipnet, RTM_DELADDR, NLM_F_ACK)
}

// ---- neighbours ----

/// Go `netlink.NeighListExecute`: the entries and DumpInterrupted alongside.
fn neigh_list_execute(family: u8, index: u32) -> (Vec<Neigh>, Option<NlError>) {
    let req = Request::new(RTM_GETNEIGH, NLM_F_DUMP, ndmsg(family, index, 0, 0, 0));
    let (msgs, err) = req.execute(RTM_NEWNEIGH);
    if let Some(err) = &err {
        if !matches!(err, NlError::DumpInterrupted) {
            return (Vec::new(), Some(err.clone()));
        }
    }
    let mut res = Vec::new();
    for m in &msgs {
        if m.len() < 12 {
            continue;
        }
        let ndm_family = m[0];
        let ndm_index = u32::from_ne_bytes(m[4..8].try_into().unwrap());
        if index != 0 && ndm_index != index {
            continue;
        }
        if family != 0 && ndm_family != family {
            continue;
        }
        if let Ok(neigh) = neigh_deserialize(m) {
            res.push(neigh);
        }
    }
    (res, err)
}

/// Go `netlink.NeighListExecute(netlink.Ndmsg{Family: family})` (no retry;
/// an interrupted dump is an error).
pub fn neigh_list_execute_family(family: u8) -> NlResult<Vec<Neigh>> {
    let (res, err) = neigh_list_execute(family, 0);
    match err {
        Some(err) => Err(err),
        None => Ok(res),
    }
}

/// Go `nlretry.NeighList`.
pub fn neigh_list(link_index: i32, family: u8) -> NlResult<Vec<Neigh>> {
    retry(|| {
        let (res, err) = neigh_list_execute(family, link_index as u32);
        match err {
            Some(err) => Err(err),
            None => Ok(res),
        }
    })
}

/// A Go `*net.IPNet` from an address (for comparisons by text).
pub fn ipnet_of(ip: &IP, mask: &IPMask) -> IPNet {
    IPNet { ip: ip.clone(), mask: mask.clone() }
}
