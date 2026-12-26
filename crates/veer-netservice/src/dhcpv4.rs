//! Port of internal/netservice/dhcpv4_linux.go: the DHCPv4 server of a
//! managed bridge.
//!
//! The wire format (parsing, replies, frames), the lease allocation and the
//! choice of listen interfaces are portable; the sockets, the server thread
//! and `DHCPv4Manager` are Linux-only, as in Go.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use veer_gocompat::fmt::quote;
use veer_gocompat::hash::fnv32a;
use veer_gocompat::strings::{equal_fold, to_lower};
use veer_sys::goip;

use crate::dhcpv4_helpers::{
    canonical_ip_literal, collect_managed_network_child_interfaces, is_managed_network_dynamic_guest_link,
    managed_network_ipv4_literal_to_u32, nonzero_ipv4, opt_to4, parse_ip_literal, sort_and_dedupe_strings,
    u32_to_ipv4,
};
use crate::packet::{
    build_untagged_packet_socket_filter, BpfInstruction, PacketSocketEqualityCheck, PACKET_SOCKET_ETHER_TYPE_OFFSET,
};
use crate::types::{
    build_interface_info_map, DHCPv4Config, DHCPv4RuntimeState, InterfaceInfo, NetInterface, MAX_DHCPV4_POOL_ADDRESSES,
};

pub const DHCPV4_CLIENT_PORT: u16 = 68;
pub const DHCPV4_SERVER_PORT: u16 = 67;
pub const DHCPV4_BOOT_REQUEST: u8 = 1;
pub const DHCPV4_BOOT_REPLY: u8 = 2;
pub const DHCPV4_HW_TYPE_ETHERNET: u8 = 1;
pub const DHCPV4_MAGIC_COOKIE: u32 = 0x6382_5363;
pub const DHCPV4_OPTION_SUBNET_MASK: u8 = 1;
pub const DHCPV4_OPTION_ROUTER: u8 = 3;
pub const DHCPV4_OPTION_DNS: u8 = 6;
pub const DHCPV4_OPTION_HOST_NAME: u8 = 12;
pub const DHCPV4_OPTION_REQUESTED_IP: u8 = 50;
pub const DHCPV4_OPTION_LEASE_TIME: u8 = 51;
pub const DHCPV4_OPTION_MESSAGE_TYPE: u8 = 53;
pub const DHCPV4_OPTION_SERVER_ID: u8 = 54;
pub const DHCPV4_OPTION_RENEWAL_TIME: u8 = 58;
pub const DHCPV4_OPTION_REBINDING_TIME: u8 = 59;
pub const DHCPV4_OPTION_CLIENT_ID: u8 = 61;
pub const DHCPV4_OPTION_END: u8 = 255;

pub const DHCPV4_MESSAGE_DISCOVER: u8 = 1;
pub const DHCPV4_MESSAGE_OFFER: u8 = 2;
pub const DHCPV4_MESSAGE_REQUEST: u8 = 3;
pub const DHCPV4_MESSAGE_DECLINE: u8 = 4;
pub const DHCPV4_MESSAGE_ACK: u8 = 5;
pub const DHCPV4_MESSAGE_NAK: u8 = 6;
pub const DHCPV4_MESSAGE_RELEASE: u8 = 7;
pub const DHCPV4_MESSAGE_INFORM: u8 = 8;

pub(crate) const DHCPV4_OFFER_HOLD_TIME: Duration = Duration::from_secs(60);
pub(crate) const DHCPV4_LEASE_TIME: Duration = Duration::from_secs(24 * 3600);
pub(crate) const DHCPV4_RENEW_TIME: Duration = Duration::from_secs(12 * 3600);
pub(crate) const DHCPV4_REBIND_TIME: Duration = Duration::from_secs(21 * 3600);
pub(crate) const DHCPV4_LEASE_CLEANUP_EVERY: Duration = Duration::from_secs(1);
pub(crate) const DHCPV4_TROUBLE_LOG_EVERY: Duration = Duration::from_secs(5 * 60);
pub const DHCPV4_MIN_MESSAGE_SIZE: usize = 300;
pub(crate) const DHCPV4_MAX_MESSAGE_SIZE: usize = 2048;
pub(crate) const DHCPV4_MAX_ACTIVE_LEASES: usize = MAX_DHCPV4_POOL_ADDRESSES;
/// The longest host name (option 12) a lease keeps, in bytes.
pub const DHCPV4_MAX_HOST_NAME_BYTES: usize = 63;
pub const IPV4_PROTOCOL_UDP: u8 = 17;

pub(crate) const DHCPV4_BROADCAST_IP: Ipv4Addr = Ipv4Addr::BROADCAST;
pub(crate) const DHCPV4_BROADCAST_MAC: [u8; 6] = [0xff; 6];

const PACKET_SOCKET_IPV4_PROTOCOL_OFFSET: u32 = 14 + 9;
const PACKET_SOCKET_IPV4_UDP_SOURCE_PORT_OFFSET: u32 = 14 + 20;
const PACKET_SOCKET_IPV4_UDP_DEST_PORT_OFFSET: u32 = 14 + 22;

/// A DHCPv4 request as received (Go `managedNetworkDHCPv4Frame`, exported
/// as `DHCPv4Frame`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DHCPv4Frame {
    pub src_mac: Vec<u8>,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub payload: Vec<u8>,
}

/// A parsed DHCPv4 message (Go `parsedManagedNetworkDHCPv4Message`,
/// exported as `DHCPv4Message`). `None` is Go's nil IP; parsing fills the
/// fixed addresses as 4-byte `V4` values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4Message {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Option<IpAddr>,
    pub yiaddr: Option<IpAddr>,
    pub giaddr: Option<IpAddr>,
    pub chaddr: Vec<u8>,
    pub message_type: u8,
    pub requested_ip: Option<IpAddr>,
    pub server_id: Option<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
    pub client_id: Vec<u8>,
    /// Option 12 as [`parse_dhcpv4_host_name`] accepts it; empty when
    /// absent or not acceptable. Not in Go.
    pub hostname: String,
}

/// The socket a request came in on (Go `managedNetworkDHCPv4State`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DHCPv4State {
    pub if_index: i32,
    pub if_name: String,
    pub bridge_if_index: i32,
    /// The bridge's MAC: replies go out with it.
    pub mac: Vec<u8>,
    pub config: DHCPv4Config,
}

/// A reply ready to send: the frame, where to, and the link-layer
/// destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv4Reply {
    pub if_index: i32,
    pub dst_ip: Ipv4Addr,
    pub dst_mac: Vec<u8>,
    pub frame: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv4Lease {
    pub ip: String,
    pub expires_at: Instant,
    /// The client's `chaddr` (lowercase `aa:bb:cc:dd:ee:ff`): the lease's
    /// key is the client id when there is one, so the MAC is kept apart.
    pub mac: String,
    /// The client's host name (option 12), empty when it never sent one.
    pub hostname: String,
    /// Whether the address was ACKed to the client, not only offered.
    pub acked: bool,
}

/// A lease as the device inventory lists it and the store keeps it across
/// restarts (docs/DEVICES.md 6.5, 6.6). Not in Go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4LeaseRecord {
    pub bridge: String,
    /// The lease's key: `id:` + option 61, else `mac:` + chaddr (bytes).
    pub client_key: Vec<u8>,
    /// Lowercase `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Unix seconds now.
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Go `errDHCPv4NAK`, or another allocation error.
#[derive(Debug)]
pub(crate) enum AllocError {
    Nak,
    Other(anyhow::Error),
}

impl std::fmt::Display for AllocError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AllocError::Nak => f.write_str("dhcpv4 nak"),
            AllocError::Other(err) => write!(f, "{err:#}"),
        }
    }
}

fn other(err: anyhow::Error) -> AllocError {
    AllocError::Other(err)
}

// ---------------------------------------------------------------- wire format

/// Go `parseManagedNetworkDHCPv4Frame`: an IPv4/UDP 68 -> 67 frame holding
/// at least a BOOTP header, or none.
pub fn parse_dhcpv4_frame(frame: &[u8]) -> Option<DHCPv4Frame> {
    if frame.len() < 14 + 20 + 8 + 240 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ip_header = &frame[14..];
    if ip_header[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(ip_header[0] & 0x0f) * 4;
    if ihl < 20 || ip_header.len() < ihl + 8 || ip_header[9] != IPV4_PROTOCOL_UDP {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip_header[2], ip_header[3]]));
    if total_len < ihl + 8 || total_len > ip_header.len() {
        return None;
    }
    let udp = &ip_header[ihl..total_len];
    if u16::from_be_bytes([udp[0], udp[1]]) != DHCPV4_CLIENT_PORT
        || u16::from_be_bytes([udp[2], udp[3]]) != DHCPV4_SERVER_PORT
    {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some(DHCPv4Frame {
        src_mac: frame[6..12].to_vec(),
        src_ip: ipv4_at(ip_header, 12),
        dst_ip: ipv4_at(ip_header, 16),
        payload: udp[8..udp_len].to_vec(),
    })
}

fn ipv4_at(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

/// Go `parseManagedNetworkDHCPv4Message` (exported as `ParseDHCPv4Message`).
pub fn parse_dhcpv4_message(packet: &[u8]) -> anyhow::Result<DHCPv4Message> {
    if packet.len() < 240 {
        return Err(anyhow!("short dhcpv4 message"));
    }
    if packet.len() > DHCPV4_MAX_MESSAGE_SIZE {
        return Err(anyhow!("dhcpv4 message too large: {}", packet.len()));
    }
    let mut msg = DHCPv4Message {
        op: packet[0],
        htype: packet[1],
        hlen: packet[2],
        xid: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        flags: u16::from_be_bytes([packet[10], packet[11]]),
        ciaddr: Some(IpAddr::V4(ipv4_at(packet, 12))),
        yiaddr: Some(IpAddr::V4(ipv4_at(packet, 16))),
        giaddr: Some(IpAddr::V4(ipv4_at(packet, 24))),
        ..Default::default()
    };
    let hlen = usize::from(msg.hlen).min(16);
    msg.chaddr = packet[28..28 + hlen].to_vec();
    if u32::from_be_bytes([packet[236], packet[237], packet[238], packet[239]]) != DHCPV4_MAGIC_COOKIE {
        return Err(anyhow!("missing dhcpv4 magic cookie"));
    }
    let mut options = &packet[240..];
    while let Some((&code, rest)) = options.split_first() {
        options = rest;
        match code {
            0 => continue,
            DHCPV4_OPTION_END => break,
            _ => {}
        }
        let Some((&length, rest)) = options.split_first() else {
            return Err(anyhow!("invalid dhcpv4 option length"));
        };
        let length = usize::from(length);
        if length > rest.len() {
            return Err(anyhow!("invalid dhcpv4 option length"));
        }
        let (value, rest) = rest.split_at(length);
        options = rest;
        match code {
            DHCPV4_OPTION_MESSAGE_TYPE => {
                if let Some(&kind) = value.first() {
                    msg.message_type = kind;
                }
            }
            DHCPV4_OPTION_REQUESTED_IP if value.len() == 4 => msg.requested_ip = Some(IpAddr::V4(ipv4_at(value, 0))),
            DHCPV4_OPTION_SERVER_ID if value.len() == 4 => msg.server_id = Some(IpAddr::V4(ipv4_at(value, 0))),
            DHCPV4_OPTION_DNS if value.len() % 4 == 0 => {
                msg.dns_servers.extend(value.chunks(4).map(|chunk| IpAddr::V4(ipv4_at(chunk, 0))));
            }
            DHCPV4_OPTION_CLIENT_ID => msg.client_id = value.to_vec(),
            DHCPV4_OPTION_HOST_NAME => msg.hostname = parse_dhcpv4_host_name(value),
            _ => {}
        }
    }
    Ok(msg)
}

/// Option 12 as a lease keeps it: without trailing NULs, 1 to 63 bytes of
/// UTF-8 without control characters and [invisible ones](is_invisible);
/// anything else counts as no name. The
/// client chooses it, so whoever turns it into a domain name has to check
/// it against the rules for those.
pub fn parse_dhcpv4_host_name(value: &[u8]) -> String {
    let end = value.iter().rposition(|byte| *byte != 0).map_or(0, |at| at + 1);
    let value = &value[..end];
    if value.is_empty() || value.len() > DHCPV4_MAX_HOST_NAME_BYTES {
        return String::new();
    }
    match std::str::from_utf8(value) {
        Ok(name) if !name.chars().any(|c| c.is_control() || is_invisible(c)) => name.to_string(),
        _ => String::new(),
    }
}

/// Characters that show nothing or change the order of the text around them:
/// with these a device could look like another one in the panel. The joiners
/// U+200C and U+200D are part of words in some scripts.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{61c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Go `buildManagedNetworkDHCPv4Option` (exported as `BuildDHCPv4Option`).
pub fn build_dhcpv4_option(code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(code);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// Go `parseManagedNetworkIPv4Mask`: the 4-byte mask of an IPv4 CIDR.
pub(crate) fn parse_managed_network_ipv4_mask(cidr: &str) -> Option<Vec<u8>> {
    let (_, prefix) = goip::parse_cidr(cidr.trim()).ok()?;
    let mask = prefix.mask();
    (mask.len() == 4).then_some(mask)
}

/// Go `buildManagedNetworkDHCPv4Reply`: the BOOTP reply with options 53,
/// 54 and, unless a NAK, 1, 3, 6, 51, 58, 59; padded to 300 bytes.
pub(crate) fn build_managed_network_dhcpv4_reply(
    config: &DHCPv4Config,
    msg: &DHCPv4Message,
    response_type: u8,
    lease_ip: &str,
) -> anyhow::Result<Vec<u8>> {
    if msg.chaddr.len() > 16 {
        return Err(anyhow!("invalid dhcpv4 client hardware address length: {}", msg.chaddr.len()));
    }
    let server_ip = opt_to4(parse_ip_literal(&config.server_ip).as_ref())
        .ok_or_else(|| anyhow!("invalid dhcpv4 server ip {}", quote(&config.server_ip)))?;
    let yiaddr = if response_type == DHCPV4_MESSAGE_OFFER || response_type == DHCPV4_MESSAGE_ACK {
        Some(
            opt_to4(parse_ip_literal(lease_ip).as_ref())
                .ok_or_else(|| anyhow!("invalid dhcpv4 lease ip {}", quote(lease_ip)))?,
        )
    } else {
        None
    };
    let mut out = vec![0u8; 240];
    out[0] = DHCPV4_BOOT_REPLY;
    out[1] = DHCPV4_HW_TYPE_ETHERNET;
    out[2] = 6;
    out[4..8].copy_from_slice(&msg.xid.to_be_bytes());
    out[10..12].copy_from_slice(&msg.flags.to_be_bytes());
    if let Some(yiaddr) = yiaddr {
        out[16..20].copy_from_slice(&yiaddr.octets());
    }
    out[20..24].copy_from_slice(&server_ip.octets());
    out[28..28 + msg.chaddr.len()].copy_from_slice(&msg.chaddr);
    out[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());

    out.extend(build_dhcpv4_option(DHCPV4_OPTION_MESSAGE_TYPE, &[response_type]));
    out.extend(build_dhcpv4_option(DHCPV4_OPTION_SERVER_ID, &server_ip.octets()));
    if response_type != DHCPV4_MESSAGE_NAK {
        if let Some(mask) = parse_managed_network_ipv4_mask(&config.server_cidr) {
            out.extend(build_dhcpv4_option(DHCPV4_OPTION_SUBNET_MASK, &mask));
        }
        if let Some(router) = opt_to4(parse_ip_literal(&config.gateway).as_ref()) {
            out.extend(build_dhcpv4_option(DHCPV4_OPTION_ROUTER, &router.octets()));
        }
        let dns: Vec<u8> = config
            .dns_servers
            .iter()
            .filter_map(|item| opt_to4(parse_ip_literal(item).as_ref()))
            .flat_map(|ip| ip.octets())
            .collect();
        if !dns.is_empty() {
            out.extend(build_dhcpv4_option(DHCPV4_OPTION_DNS, &dns));
        }
        for (code, time) in [
            (DHCPV4_OPTION_LEASE_TIME, DHCPV4_LEASE_TIME),
            (DHCPV4_OPTION_RENEWAL_TIME, DHCPV4_RENEW_TIME),
            (DHCPV4_OPTION_REBINDING_TIME, DHCPV4_REBIND_TIME),
        ] {
            out.extend(build_dhcpv4_option(code, &(time.as_secs() as u32).to_be_bytes()));
        }
    }
    out.push(DHCPV4_OPTION_END);
    if out.len() < DHCPV4_MIN_MESSAGE_SIZE {
        out.resize(DHCPV4_MIN_MESSAGE_SIZE, 0);
    }
    Ok(out)
}

/// Go `managedNetworkDHCPv4ReplyDestination`: NAK and OFFER go to
/// broadcast; an ACK too unless it lacks the broadcast flag and the client
/// has a ciaddr, which is then unicast to.
pub(crate) fn managed_network_dhcpv4_reply_destination(msg: &DHCPv4Message, response_type: u8) -> (Ipv4Addr, Vec<u8>) {
    let unicast = response_type != DHCPV4_MESSAGE_NAK && response_type != DHCPV4_MESSAGE_OFFER && msg.flags & 0x8000 == 0;
    match nonzero_ipv4(msg.ciaddr.as_ref()) {
        Some(ciaddr) if unicast && msg.chaddr.len() >= 6 => (ciaddr, msg.chaddr.clone()),
        _ => (DHCPV4_BROADCAST_IP, DHCPV4_BROADCAST_MAC.to_vec()),
    }
}

/// Go `managedNetworkDHCPv4ReplyIfIndex`: the port the request came in on,
/// else the bridge.
pub(crate) fn managed_network_dhcpv4_reply_if_index(state: &DHCPv4State) -> i32 {
    if state.if_index > 0 {
        state.if_index
    } else {
        state.bridge_if_index
    }
}

/// Go `buildManagedNetworkDHCPv4ReplyFrame`: Ethernet (source = the bridge
/// MAC), IPv4 (TTL 64) and UDP 67 -> 68 with checksum around payload.
pub(crate) fn build_managed_network_dhcpv4_reply_frame(
    state: &DHCPv4State,
    dst_ip: Option<&IpAddr>,
    dst_mac: &[u8],
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if state.mac.len() < 6 {
        return Err(anyhow!("interface {} has no usable ethernet address", quote(&state.if_name)));
    }
    if dst_mac.len() < 6 {
        return Err(anyhow!("invalid dhcpv4 destination mac"));
    }
    let src_ip = opt_to4(parse_ip_literal(&state.config.server_ip).as_ref())
        .ok_or_else(|| anyhow!("invalid dhcpv4 server ip {}", quote(&state.config.server_ip)))?;
    let dst_ip4 = opt_to4(dst_ip)
        .ok_or_else(|| anyhow!("invalid dhcpv4 destination ip {}", quote(&goip::ip_opt_string(dst_ip))))?;
    let udp_len = 8 + payload.len();
    if udp_len > 0xffff {
        return Err(anyhow!("dhcpv4 payload too large: {}", payload.len()));
    }
    let total_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + total_len];
    frame[0..6].copy_from_slice(&dst_mac[..6]);
    frame[6..12].copy_from_slice(&state.mac[..6]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip_header = &mut frame[14..34];
    ip_header[0] = 0x45;
    ip_header[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip_header[8] = 64;
    ip_header[9] = IPV4_PROTOCOL_UDP;
    ip_header[12..16].copy_from_slice(&src_ip.octets());
    ip_header[16..20].copy_from_slice(&dst_ip4.octets());
    let checksum = internet_checksum(ip_header);
    ip_header[10..12].copy_from_slice(&checksum.to_be_bytes());

    let udp = &mut frame[34..];
    udp[0..2].copy_from_slice(&DHCPV4_SERVER_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&DHCPV4_CLIENT_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = managed_network_dhcpv4_udp_checksum(src_ip, dst_ip4, udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(frame)
}

/// The Internet checksum (Go `managedNetworkDHCPv4Checksum`,
/// `internetChecksumDHCPv6`).
pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .fold(0u32, u32::wrapping_add);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Go `managedNetworkDHCPv4UDPChecksum`: over the IPv4 pseudo header; a zero
/// result is sent as 0xffff.
pub(crate) fn managed_network_dhcpv4_udp_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + udp.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&[0, IPV4_PROTOCOL_UDP]);
    buf.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    buf.extend_from_slice(udp);
    match internet_checksum(&buf) {
        0 => 0xffff,
        checksum => checksum,
    }
}

/// Go `buildManagedNetworkDHCPv4SocketFilter`: IPv4, UDP, 68 -> 67 (IHL 5).
pub(crate) fn build_managed_network_dhcpv4_socket_filter() -> Vec<BpfInstruction> {
    build_untagged_packet_socket_filter(&[
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_ETHER_TYPE_OFFSET, size: 2, value: 0x0800 },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV4_PROTOCOL_OFFSET, size: 1, value: IPV4_PROTOCOL_UDP.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV4_UDP_SOURCE_PORT_OFFSET, size: 2, value: DHCPV4_CLIENT_PORT.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV4_UDP_DEST_PORT_OFFSET, size: 2, value: DHCPV4_SERVER_PORT.into() },
    ])
}

// ---------------------------------------------------------------- client identity

/// Go `managedNetworkDHCPv4ClientKey`: `id:` + option 61, else `mac:` +
/// chaddr; empty when there is neither. Bytes, as option 61 need not be
/// UTF-8.
pub(crate) fn managed_network_dhcpv4_client_key(msg: &DHCPv4Message) -> Vec<u8> {
    if !msg.client_id.is_empty() {
        return [b"id:".as_slice(), &msg.client_id].concat();
    }
    if msg.chaddr.len() >= 6 {
        return format!("mac:{}", managed_network_dhcpv4_client_mac(msg)).into_bytes();
    }
    Vec::new()
}

/// Go `managedNetworkDHCPv4ClientMAC`.
pub(crate) fn managed_network_dhcpv4_client_mac(msg: &DHCPv4Message) -> String {
    if msg.chaddr.len() < 6 {
        return String::new();
    }
    to_lower(&goip::hardware_addr_string(&msg.chaddr))
}

/// Go `managedNetworkDHCPv4RequestedIP`: option 50, else ciaddr; `""` when
/// neither is a non-zero IPv4 address.
pub(crate) fn managed_network_dhcpv4_requested_ip(msg: &DHCPv4Message) -> String {
    nonzero_ipv4(msg.requested_ip.as_ref())
        .or_else(|| nonzero_ipv4(msg.ciaddr.as_ref()))
        .map(|ip| ip.to_string())
        .unwrap_or_default()
}

/// Go `managedNetworkDHCPv4LeaseOffset`: where a client's probe starts,
/// `FNV-1a-32(clientKey) % size`. A contract: guests keep their address
/// across a Go/Rust switch.
pub(crate) fn managed_network_dhcpv4_lease_offset(client_key: &[u8], size: u32) -> u32 {
    if size == 0 {
        return 0;
    }
    fnv32a(client_key) % size
}

/// Go `managedNetworkDHCPv4ReservedIP`: the reservation of the client's MAC.
pub(crate) fn managed_network_dhcpv4_reserved_ip(config: &DHCPv4Config, msg: &DHCPv4Message) -> String {
    let mac_address = managed_network_dhcpv4_client_mac(msg);
    if mac_address.is_empty() {
        return String::new();
    }
    config
        .reservations
        .iter()
        .find(|item| equal_fold(item.mac_address.trim(), &mac_address))
        .map(|item| item.ipv4_address.trim().to_string())
        .unwrap_or_default()
}

/// Go `managedNetworkDHCPv4IPReserved`.
pub(crate) fn managed_network_dhcpv4_ip_reserved(config: &DHCPv4Config, ip: &str) -> bool {
    let ip = ip.trim();
    !ip.is_empty() && config.reservations.iter().any(|item| item.ipv4_address.trim() == ip)
}

// ---------------------------------------------------------------- listen interfaces

/// The interface lookups the server makes (Go's test hooks swap them).
pub(crate) trait DHCPv4Interfaces: Send + Sync {
    /// Go `netinfo.LoadInterfaceInfos`.
    fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>>;
    /// Go `interfaceByName` (the ioctl lookup).
    fn lookup_interface(&self, name: &str) -> anyhow::Result<NetInterface>;
}

/// Go `managedNetworkDHCPv4InterfaceExists`.
fn managed_network_dhcpv4_interface_exists(host: &dyn DHCPv4Interfaces, name: &str) -> bool {
    let name = name.trim();
    !name.is_empty() && matches!(host.lookup_interface(name), Ok(iface) if iface.index > 0)
}

/// Go `resolveManagedNetworkDHCPv4ListenInterfaces`: the bridge's ports plus
/// the sticky guest links, or the bridge itself.
pub(crate) fn resolve_managed_network_dhcpv4_listen_interfaces(
    config: &DHCPv4Config,
    sticky_ifaces: &[String],
    host: &dyn DHCPv4Interfaces,
) -> anyhow::Result<Vec<String>> {
    if config.bridge.trim().is_empty() {
        return Err(anyhow!("bridge is required"));
    }
    let infos = host.load_interface_infos().unwrap_or_default();
    Ok(resolve_managed_network_dhcpv4_listen_interfaces_with_infos(config, &infos, sticky_ifaces, &|name| {
        managed_network_dhcpv4_interface_exists(host, name)
    }))
}

/// Go `resolveManagedNetworkDHCPv4ListenInterfacesWithInfos`.
pub(crate) fn resolve_managed_network_dhcpv4_listen_interfaces_with_infos(
    config: &DHCPv4Config,
    infos: &[InterfaceInfo],
    sticky_ifaces: &[String],
    exists: &dyn Fn(&str) -> bool,
) -> Vec<String> {
    let bridge_name = config.bridge.trim();
    if bridge_name.is_empty() {
        return Vec::new();
    }
    let mut names: Vec<String> = collect_managed_network_child_interfaces(bridge_name, &config.uplink_interface, infos)
        .iter()
        .map(|child| child.name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
    if !sticky_ifaces.is_empty() {
        let by_name = build_interface_info_map(infos);
        for name in managed_network_dhcpv4_filter_sticky_interfaces(sticky_ifaces) {
            if !exists(&name) {
                continue;
            }
            if let Some(info) = by_name.get(name.as_str()) {
                let parent = info.parent.trim();
                if !parent.is_empty() && !equal_fold(parent, bridge_name) {
                    continue;
                }
            }
            names.push(name);
        }
    }
    let names = sort_and_dedupe_strings(&names);
    if names.is_empty() {
        return vec![bridge_name.to_string()];
    }
    names
}

/// Go `managedNetworkDHCPv4FilterStickyInterfaces`: the dynamic guest
/// links among names, sorted and deduplicated.
pub(crate) fn managed_network_dhcpv4_filter_sticky_interfaces(names: &[String]) -> Vec<String> {
    sort_and_dedupe_strings(names).into_iter().filter(|name| is_managed_network_dynamic_guest_link(name)).collect()
}

/// Go `managedNetworkDHCPv4StickyInterfacesFromSockets`.
pub(crate) fn managed_network_dhcpv4_sticky_interfaces_from_states(states: &[&DHCPv4State]) -> Vec<String> {
    let names: Vec<String> = states.iter().map(|state| state.if_name.clone()).collect();
    managed_network_dhcpv4_filter_sticky_interfaces(&names)
}

/// Go `managedNetworkDHCPv4SocketsNeedReopen`: the listen set, an
/// interface, or the bridge's index or MAC changed.
pub(crate) fn managed_network_dhcpv4_sockets_need_reopen(
    config: &DHCPv4Config,
    states: &[&DHCPv4State],
    host: &dyn DHCPv4Interfaces,
) -> bool {
    let sticky = managed_network_dhcpv4_sticky_interfaces_from_states(states);
    let Ok(desired) = resolve_managed_network_dhcpv4_listen_interfaces(config, &sticky, host) else {
        return false;
    };
    if states.iter().any(|state| managed_network_dhcpv4_socket_needs_reopen(state, host)) {
        return true;
    }
    let current: Vec<String> = states.iter().map(|state| state.if_name.clone()).collect();
    sort_and_dedupe_strings(&current) != desired
}

/// Go `managedNetworkDHCPv4SocketNeedsReopen`.
pub(crate) fn managed_network_dhcpv4_socket_needs_reopen(state: &DHCPv4State, host: &dyn DHCPv4Interfaces) -> bool {
    if state.if_name.is_empty() {
        return false;
    }
    match host.lookup_interface(&state.if_name) {
        Ok(iface) if iface.index > 0 && iface.index == state.if_index => {}
        _ => return true,
    }
    let bridge_name = state.config.bridge.trim();
    if bridge_name.is_empty() {
        return false;
    }
    let bridge = match host.lookup_interface(bridge_name) {
        Ok(iface) if iface.index > 0 => iface,
        _ => return true,
    };
    if state.bridge_if_index > 0 && bridge.index != state.bridge_if_index {
        return true;
    }
    state.mac.len() >= 6 && bridge.hardware_addr.len() >= 6 && state.mac != bridge.hardware_addr
}

/// Go `usableManagedNetworkBridgeMAC`.
pub(crate) fn usable_managed_network_bridge_mac(mac: &[u8]) -> bool {
    mac.len() >= 6 && mac.iter().any(|octet| *octet != 0)
}

// ---------------------------------------------------------------- server

pub(crate) struct ServerState {
    pub config: DHCPv4Config,
    pub current_fds: Vec<i32>,
    pub sticky_ifaces: Vec<String>,
    pub listening_since: Option<Instant>,
    pub leases: HashMap<Vec<u8>, DHCPv4Lease>,
    pub ip_owners: HashMap<String, Vec<u8>>,
    pub last_lease_cleanup_at: Option<Instant>,
    pub last_issue_text: String,
    pub last_issue_at: Option<Instant>,
    pub last_issue_log_at: Option<Instant>,
    pub last_seen_text: String,
    pub last_seen_at: Option<Instant>,
    pub last_seen_log_at: Option<Instant>,
    pub reply_total: u64,
    pub last_reply_at: Option<Instant>,
}

/// Go `time.Time.After` with zero times (`None`): a set time is after the
/// zero time; the zero time is after nothing.
pub(crate) fn after(a: Option<Instant>, b: Option<Instant>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a > b,
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Whether a throttled log may be written at now (Go: zero last time, or at
/// least every apart), recording the write.
pub(crate) fn throttle(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    let should = last.map(|at| now.saturating_duration_since(at) >= every).unwrap_or(true);
    if should {
        *last = Some(now);
    }
    should
}

/// Go `managedNetworkDHCPv4Server`.
pub(crate) struct ManagedNetworkDHCPv4Server {
    pub(crate) state: Mutex<ServerState>,
    pub(crate) host: Arc<dyn DHCPv4Interfaces>,
    #[cfg(target_os = "linux")]
    pub(crate) runner: crate::runner::Runner,
}

impl ManagedNetworkDHCPv4Server {
    pub(crate) fn with_host(config: DHCPv4Config, host: Arc<dyn DHCPv4Interfaces>) -> Self {
        ManagedNetworkDHCPv4Server {
            state: Mutex::new(ServerState {
                config,
                current_fds: Vec::new(),
                sticky_ifaces: Vec::new(),
                listening_since: None,
                leases: HashMap::new(),
                ip_owners: HashMap::new(),
                last_lease_cleanup_at: None,
                last_issue_text: String::new(),
                last_issue_at: None,
                last_issue_log_at: None,
                last_seen_text: String::new(),
                last_seen_at: None,
                last_seen_log_at: None,
                reply_total: 0,
                last_reply_at: None,
            }),
            host,
            #[cfg(target_os = "linux")]
            runner: crate::runner::Runner::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, ServerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Go `update`: applies config in place, keeping the leases; false when
    /// nothing changed.
    pub(crate) fn update(&self, config: &DHCPv4Config) -> bool {
        let mut state = self.lock();
        if state.config == *config {
            return false;
        }
        state.config = config.clone();
        true
    }

    pub(crate) fn snapshot(&self) -> DHCPv4Config {
        self.lock().config.clone()
    }

    /// Records an issue for the runtime status without logging it.
    pub(crate) fn note_issue(&self, text: &str) {
        let mut state = self.lock();
        state.last_issue_text = text.to_string();
        state.last_issue_at = Some(Instant::now());
    }

    pub(crate) fn log_issue(&self, text: &str) {
        let now = Instant::now();
        let (should_log, bridge) = {
            let mut state = self.lock();
            state.last_issue_text = text.to_string();
            state.last_issue_at = Some(now);
            (throttle(&mut state.last_issue_log_at, now, DHCPV4_TROUBLE_LOG_EVERY), state.config.bridge.clone())
        };
        if should_log {
            veer_gocompat::log::printf!("managed network dhcpv4 on {bridge}: {text}");
        }
    }

    pub(crate) fn log_seen_message(&self, text: &str) {
        let now = Instant::now();
        let (should_log, bridge) = {
            let mut state = self.lock();
            state.last_seen_text = text.to_string();
            state.last_seen_at = Some(now);
            (throttle(&mut state.last_seen_log_at, now, Duration::from_secs(1)), state.config.bridge.clone())
        };
        if should_log {
            veer_gocompat::log::printf!("managed network dhcpv4 on {bridge}: {text}");
        }
    }

    /// Go `snapshotStatus`.
    pub(crate) fn snapshot_status(&self) -> DHCPv4RuntimeState {
        let state = self.lock();
        let reply_count = state.reply_total;
        let mut healthy_at = state.listening_since;
        for at in [state.last_seen_at, state.last_reply_at] {
            if after(at, healthy_at) {
                healthy_at = at;
            }
        }
        let (status, detail) = if !state.last_issue_text.is_empty() && after(state.last_issue_at, healthy_at) {
            ("error", state.last_issue_text.clone())
        } else if !state.current_fds.is_empty() {
            ("running", format!("listening for dhcpv4 (replies={reply_count})"))
        } else {
            ("draining", "waiting for dhcpv4 listener".to_string())
        };
        DHCPv4RuntimeState { status: status.into(), detail, reply_count }
    }

    /// The ACKed leases that have not expired, with wall-clock expiry.
    pub(crate) fn lease_records(&self) -> Vec<DHCPv4LeaseRecord> {
        let state = self.lock();
        state.lease_records(&state.config.bridge, Instant::now(), unix_now())
    }

    /// Takes saved leases back; how many were taken.
    pub(crate) fn load_lease_records(&self, records: &[DHCPv4LeaseRecord]) -> usize {
        self.lock().load_lease_records(records, Instant::now(), unix_now())
    }

    /// Go `handleMessage` up to the write: the reply to send for frame, if
    /// any. Errors are those Go's `handleMessage` returned before writing.
    pub(crate) fn handle_message(&self, state: &DHCPv4State, frame: &DHCPv4Frame) -> anyhow::Result<Option<DHCPv4Reply>> {
        let msg = parse_dhcpv4_message(&frame.payload)?;
        if msg.op != DHCPV4_BOOT_REQUEST || msg.htype != DHCPV4_HW_TYPE_ETHERNET || msg.hlen != 6 || msg.chaddr.len() != 6 {
            return Ok(None);
        }
        if msg.giaddr.as_ref().is_some_and(|ip| !ip_is_ipv4_zero(ip)) {
            return Ok(None);
        }
        let (response_type, lease_ip) = match msg.message_type {
            DHCPV4_MESSAGE_DISCOVER => match self.offer_lease(&state.config, &msg) {
                Ok(ip) => (DHCPV4_MESSAGE_OFFER, ip),
                Err(AllocError::Other(err)) => return Err(err),
                Err(AllocError::Nak) => return Err(anyhow!("dhcpv4 nak")),
            },
            DHCPV4_MESSAGE_REQUEST => {
                let server_id = canonical_ip_literal(msg.server_id.as_ref());
                if !server_id.is_empty() && server_id != state.config.server_ip.trim() {
                    return Ok(None);
                }
                match self.ack_lease(&state.config, &msg) {
                    Ok(ip) => (DHCPV4_MESSAGE_ACK, ip),
                    Err(AllocError::Nak) => (DHCPV4_MESSAGE_NAK, String::new()),
                    Err(AllocError::Other(err)) => return Err(err),
                }
            }
            DHCPV4_MESSAGE_RELEASE | DHCPV4_MESSAGE_DECLINE => {
                self.release_lease(&msg);
                return Ok(None);
            }
            _ => return Ok(None),
        };
        let reply = build_managed_network_dhcpv4_reply(&state.config, &msg, response_type, &lease_ip)?;
        let (dst_ip, dst_mac) = managed_network_dhcpv4_reply_destination(&msg, response_type);
        let out = build_managed_network_dhcpv4_reply_frame(state, Some(&IpAddr::V4(dst_ip)), &dst_mac, &reply)?;
        Ok(Some(DHCPv4Reply { if_index: managed_network_dhcpv4_reply_if_index(state), dst_ip, dst_mac, frame: out }))
    }

    pub(crate) fn offer_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message) -> Result<String, AllocError> {
        self.allocate_lease(config, msg, false)
    }

    pub(crate) fn ack_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message) -> Result<String, AllocError> {
        self.allocate_lease(config, msg, true)
    }

    /// Go `allocateLease`: the reservation, else the client's lease, else
    /// the requested address, else a probe from FNV-1a-32(clientKey). strict
    /// (a REQUEST) NAKs where an OFFER would pick another address.
    pub(crate) fn allocate_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message, strict: bool) -> Result<String, AllocError> {
        let client_key = managed_network_dhcpv4_client_key(msg);
        if client_key.is_empty() {
            return Err(other(anyhow!("missing dhcpv4 client identity")));
        }
        let mut state = self.lock();
        let now = Instant::now();
        state.cleanup_expired_leases_locked(now);
        if !state.leases.contains_key(&client_key) && state.leases.len() >= DHCPV4_MAX_ACTIVE_LEASES {
            return Err(other(anyhow!("dhcpv4 active lease limit reached: {DHCPV4_MAX_ACTIVE_LEASES}")));
        }
        let lifetime = if strict { DHCPV4_LEASE_TIME } else { DHCPV4_OFFER_HOLD_TIME };
        let start = managed_network_ipv4_literal_to_u32(&config.pool_start);
        let end = managed_network_ipv4_literal_to_u32(&config.pool_end);
        if start == 0 || end == 0 || start > end {
            return Err(other(anyhow!("invalid dhcpv4 pool")));
        }
        let in_pool = |ip: &str| (start..=end).contains(&managed_network_ipv4_literal_to_u32(ip));
        let requested = managed_network_dhcpv4_requested_ip(msg);

        let reserved_ip = managed_network_dhcpv4_reserved_ip(config, msg);
        if !reserved_ip.is_empty() {
            if strict && !requested.is_empty() && requested != reserved_ip {
                return Err(AllocError::Nak);
            }
            state.store_lease_locked(&client_key, &reserved_ip, now, lifetime, msg, strict);
            return Ok(reserved_ip);
        }
        if let Some(lease_ip) = state.leases.get(&client_key).map(|lease| lease.ip.clone()) {
            let usable = opt_to4(parse_ip_literal(&lease_ip).as_ref())
                .is_some_and(|ip| (start..=end).contains(&u32::from(ip)))
                && !managed_network_dhcpv4_ip_reserved(config, &lease_ip);
            if !lease_ip.is_empty() && usable {
                let mut chosen = lease_ip.clone();
                if strict && !requested.is_empty() && requested != lease_ip {
                    if managed_network_dhcpv4_ip_reserved(config, &requested)
                        || state.owned_by_other(&requested, &client_key)
                        || !in_pool(&requested)
                    {
                        return Err(AllocError::Nak);
                    }
                    chosen = requested.clone();
                }
                state.store_lease_locked(&client_key, &chosen, now, lifetime, msg, strict);
                return Ok(chosen);
            }
            state.delete_lease_locked(&client_key);
        }
        if !requested.is_empty() {
            let free = in_pool(&requested)
                && !managed_network_dhcpv4_ip_reserved(config, &requested)
                && !state.owned_by_other(&requested, &client_key);
            if free {
                state.store_lease_locked(&client_key, &requested, now, lifetime, msg, strict);
                return Ok(requested);
            }
            if strict {
                return Err(AllocError::Nak);
            }
        }

        let size = end - start + 1;
        let start_offset = managed_network_dhcpv4_lease_offset(&client_key, size);
        for probe in 0..size {
            let ip = u32_to_ipv4(start.wrapping_add(start_offset.wrapping_add(probe) % size)).to_string();
            if managed_network_dhcpv4_ip_reserved(config, &ip) || state.owned_by_other(&ip, &client_key) {
                continue;
            }
            state.store_lease_locked(&client_key, &ip, now, lifetime, msg, strict);
            return Ok(ip);
        }
        if strict {
            return Err(AllocError::Nak);
        }
        Err(other(anyhow!("dhcpv4 pool is exhausted")))
    }

    /// Go `releaseLease`: RELEASE and DECLINE drop the client's lease.
    pub(crate) fn release_lease(&self, msg: &DHCPv4Message) {
        let client_key = managed_network_dhcpv4_client_key(msg);
        if !client_key.is_empty() {
            self.lock().delete_lease_locked(&client_key);
        }
    }
}

fn ip_is_ipv4_zero(ip: &IpAddr) -> bool {
    goip::to4(ip).is_some_and(|ip| ip.is_unspecified())
}

impl ServerState {
    fn owned_by_other(&self, ip: &str, client_key: &[u8]) -> bool {
        self.ip_owners.get(ip).is_some_and(|owner| owner.as_slice() != client_key)
    }

    /// Go `storeLeaseLocked`, recording also the client's MAC and host name
    /// from msg and whether the address is ACKed: an ACK, or an earlier ACK
    /// of the same address to this client. A request without a host name
    /// keeps the one the client sent before.
    pub(crate) fn store_lease_locked(&mut self, client_key: &[u8], ip: &str, now: Instant, lifetime: Duration, msg: &DHCPv4Message, ack: bool) {
        if client_key.is_empty() || ip.trim().is_empty() {
            return;
        }
        let lifetime = if lifetime.is_zero() { DHCPV4_OFFER_HOLD_TIME } else { lifetime };
        let previous = self.leases.get(client_key);
        let acked = ack || previous.is_some_and(|lease| lease.acked && lease.ip == ip);
        let hostname = match previous {
            Some(lease) if msg.hostname.is_empty() => lease.hostname.clone(),
            _ => msg.hostname.clone(),
        };
        let mac = managed_network_dhcpv4_client_mac(msg);
        if let Some(current) = self.leases.get(client_key).map(|lease| lease.ip.clone()) {
            if !current.is_empty() && current != ip && self.ip_owners.get(&current).map(Vec::as_slice) == Some(client_key) {
                self.ip_owners.remove(&current);
            }
        }
        if let Some(owner) = self.ip_owners.get(ip).cloned() {
            if owner != client_key {
                self.leases.remove(&owner);
                self.ip_owners.remove(ip);
            }
        }
        self.leases.insert(client_key.to_vec(), DHCPv4Lease { ip: ip.to_string(), expires_at: now + lifetime, mac, hostname, acked });
        self.ip_owners.insert(ip.to_string(), client_key.to_vec());
    }

    /// The ACKed leases that have not expired at now (`now_unix` is the
    /// same moment on the wall clock), sorted by client key.
    pub(crate) fn lease_records(&self, bridge: &str, now: Instant, now_unix: i64) -> Vec<DHCPv4LeaseRecord> {
        let mut out: Vec<DHCPv4LeaseRecord> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.acked && now < lease.expires_at)
            .map(|(key, lease)| DHCPv4LeaseRecord {
                bridge: bridge.to_string(),
                client_key: key.clone(),
                mac: lease.mac.clone(),
                ip: lease.ip.clone(),
                hostname: lease.hostname.clone(),
                expires_at: now_unix.saturating_add((lease.expires_at.saturating_duration_since(now) + Duration::from_millis(500)).as_secs() as i64),
            })
            .collect();
        out.sort_by(|a, b| a.client_key.cmp(&b.client_key));
        out
    }

    /// Takes saved leases back (docs/DEVICES.md 6.6) as ACKed leases: an
    /// expired one is dropped, one expiring more than a lease time from
    /// now (the clock jumped) is cut to a lease time, and of two for one
    /// address or one client the first is kept. A lease already held is
    /// never replaced.
    pub(crate) fn load_lease_records(&mut self, records: &[DHCPv4LeaseRecord], now: Instant, now_unix: i64) -> usize {
        let mut loaded = 0;
        for record in records {
            if record.expires_at <= now_unix || record.client_key.is_empty() || self.leases.contains_key(&record.client_key) {
                continue;
            }
            let Some(ip) = opt_to4(parse_ip_literal(&record.ip).as_ref()).map(|ip| ip.to_string()) else { continue };
            if self.ip_owners.contains_key(&ip) || self.leases.len() >= DHCPV4_MAX_ACTIVE_LEASES {
                continue;
            }
            let remaining = Duration::from_secs((record.expires_at - now_unix) as u64).min(DHCPV4_LEASE_TIME);
            let lease = DHCPv4Lease {
                ip: ip.clone(),
                expires_at: now + remaining,
                mac: record.mac.clone(),
                hostname: parse_dhcpv4_host_name(record.hostname.as_bytes()),
                acked: true,
            };
            self.leases.insert(record.client_key.clone(), lease);
            self.ip_owners.insert(ip, record.client_key.clone());
            loaded += 1;
        }
        loaded
    }

    /// Go `deleteLeaseLocked`.
    pub(crate) fn delete_lease_locked(&mut self, client_key: &[u8]) {
        if let Some(lease) = self.leases.remove(client_key) {
            if self.ip_owners.get(&lease.ip).map(Vec::as_slice) == Some(client_key) {
                self.ip_owners.remove(&lease.ip);
            }
        }
    }

    /// Go `cleanupExpiredLeasesLocked`: at most once a second.
    pub(crate) fn cleanup_expired_leases_locked(&mut self, now: Instant) {
        if let Some(last) = self.last_lease_cleanup_at {
            if now >= last && now - last < DHCPV4_LEASE_CLEANUP_EVERY {
                return;
            }
        }
        self.last_lease_cleanup_at = Some(now);
        let ip_owners = &mut self.ip_owners;
        self.leases.retain(|key, lease| {
            if now < lease.expires_at {
                return true;
            }
            if ip_owners.get(&lease.ip) == Some(key) {
                ip_owners.remove(&lease.ip);
            }
            false
        });
    }
}

/// Saved leases by bridge, held until the bridge's server is created, so
/// that it has them before it answers anything.
#[derive(Debug, Default)]
pub(crate) struct PendingLeases(HashMap<String, Vec<DHCPv4LeaseRecord>>);

impl PendingLeases {
    pub(crate) fn hold(&mut self, records: Vec<DHCPv4LeaseRecord>) {
        for record in records {
            self.0.entry(record.bridge.clone()).or_default().push(record);
        }
    }

    pub(crate) fn take(&mut self, bridge: &str) -> Vec<DHCPv4LeaseRecord> {
        self.0.remove(bridge).unwrap_or_default()
    }
}

/// The tail of the manager's "dhcpv4 enabled/updated" log lines.
pub(crate) fn dhcpv4_config_log_suffix(config: &DHCPv4Config) -> String {
    format!(
        "(gateway={} pool={}-{} dns=[{}] reservations={})",
        config.gateway,
        config.pool_start,
        config.pool_end,
        config.dns_servers.join(" "),
        config.reservations.len()
    )
}

#[cfg(target_os = "linux")]
pub use self::linux::DHCPv4Manager;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::iface_events::{interface_reopen_delay, InterfaceCheckGate, InterfaceWatch};
    use crate::router_advertisement::is_link_gone_or_down_error;
    use crate::{iface_lookup, sys};
    use std::os::fd::{AsRawFd, OwnedFd};
    use veer_sys::netlink::errno_is;

    /// The system lookups: rtnetlink for the inventory, ioctls for one
    /// interface.
    pub(crate) struct SystemInterfaces;

    impl DHCPv4Interfaces for SystemInterfaces {
        fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>> {
            veer_sys::netinfo::load_interface_infos()
        }

        fn lookup_interface(&self, name: &str) -> anyhow::Result<NetInterface> {
            iface_lookup::interface_by_name(name)
        }
    }

    struct Socket {
        state: DHCPv4State,
        fd: OwnedFd,
    }

    impl ManagedNetworkDHCPv4Server {
        pub(crate) fn new(config: DHCPv4Config) -> Arc<Self> {
            Arc::new(Self::with_host(config, Arc::new(SystemInterfaces)))
        }

        pub(crate) fn start(self: &Arc<Self>) {
            let server = self.clone();
            self.runner.spawn("dhcpv4", move || server.run());
        }

        /// Go `stop`: the sockets belong to the server thread, which closes
        /// them on its way out; see `ServiceWaker`.
        pub(crate) fn stop(&self) {
            self.runner.stop();
        }

        fn run(&self) {
            let watch = InterfaceWatch::new();
            let mut failures = 0u32;
            while !self.runner.stop.is_stopped() {
                let config = self.snapshot();
                let sticky = self.lock().sticky_ifaces.clone();
                let sockets = match self.open_sockets(&config, &sticky) {
                    Ok(sockets) => sockets,
                    Err(err) => {
                        self.log_issue(&format!("open socket: {err:#}"));
                        failures = failures.saturating_add(1);
                        if self.runner.wait_reopen(&watch, interface_reopen_delay(failures)) {
                            return;
                        }
                        continue;
                    }
                };
                failures = 0;
                {
                    let states: Vec<&DHCPv4State> = sockets.iter().map(|s| &s.state).collect();
                    let sticky = managed_network_dhcpv4_sticky_interfaces_from_states(&states);
                    let mut state = self.lock();
                    state.sticky_ifaces = sticky;
                    state.current_fds = sockets.iter().map(|s| s.fd.as_raw_fd()).collect();
                    state.listening_since = Some(Instant::now());
                }
                self.serve(&config, &sockets, &watch);
                self.lock().current_fds.clear();
                drop(sockets);
            }
        }

        /// One socket set's receive loop; returns to reopen or stop.
        fn serve(&self, config: &DHCPv4Config, sockets: &[Socket], watch: &InterfaceWatch) {
            let mut poll_fds: Vec<libc::pollfd> = sockets
                .iter()
                .map(|s| libc::pollfd {
                    fd: s.fd.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL,
                    revents: 0,
                })
                .collect();
            let states: Vec<&DHCPv4State> = sockets.iter().map(|s| &s.state).collect();
            let mut interfaces = InterfaceCheckGate::default();
            let sockets_need_reopen = |interfaces: &mut InterfaceCheckGate| {
                interfaces.run(Instant::now(), || {
                    managed_network_dhcpv4_sockets_need_reopen(config, &states, self.host.as_ref())
                })
            };
            while !self.runner.stop.is_stopped() {
                let timeout = interfaces.wait_timeout(Instant::now());
                let ready = match self.runner.wake.wait_or_interface_change(&mut poll_fds, watch, timeout) {
                    Ok((_, true)) => return,
                    Ok((ready, false)) => ready,
                    Err(err) => {
                        if errno_is(&err, libc::EINTR) {
                            continue;
                        }
                        self.log_issue(&format!("poll: {err:#}"));
                        return;
                    }
                };
                if ready == 0 {
                    if sockets_need_reopen(&mut interfaces) {
                        return;
                    }
                    continue;
                }
                let mut reopen = false;
                for (poll_fd, socket) in poll_fds.iter().zip(sockets) {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    let frame = match read_dhcpv4_frame(socket.fd.as_raw_fd()) {
                        Ok(Some(frame)) => frame,
                        Ok(None) => continue,
                        Err(err) if errno_is(&err, libc::EINTR) => {
                            if self.runner.stop.is_stopped() {
                                return;
                            }
                            continue;
                        }
                        Err(err) if errno_is(&err, libc::EAGAIN) => {
                            if managed_network_dhcpv4_socket_needs_reopen(&socket.state, self.host.as_ref()) {
                                reopen = true;
                                break;
                            }
                            continue;
                        }
                        Err(err) => {
                            if errno_is(&err, libc::EBADF) && self.runner.stop.is_stopped() {
                                return;
                            }
                            if is_link_gone_or_down_error(&err) && socket.state.if_name != self.snapshot().bridge {
                                // A bridge port went down or away, as a guest's
                                // tap does when the guest stops; the sockets
                                // are reopened on the ports there are now.
                                self.note_issue(&format!("read on {}: {err:#}", socket.state.if_name));
                            } else {
                                self.log_issue(&format!("read: {err:#}"));
                            }
                            reopen = true;
                            break;
                        }
                    };
                    let mut state = socket.state.clone();
                    state.config = self.snapshot();
                    self.log_seen_message(&format!("recv on {} from {}", state.if_name, frame.src_ip));
                    let sent = self.handle_message(&state, &frame).and_then(|reply| match reply {
                        Some(reply) => {
                            sys::send_packet_frame(libc::ETH_P_IP as u16, reply.if_index, &reply.dst_mac, &reply.frame)?;
                            Ok(true)
                        }
                        None => Ok(false),
                    });
                    match sent {
                        Ok(true) => {
                            let mut guard = self.lock();
                            guard.last_reply_at = Some(Instant::now());
                            guard.reply_total += 1;
                        }
                        Ok(false) => {}
                        Err(err) => self.log_issue(&format!("{err:#}")),
                    }
                }
                if reopen || sockets_need_reopen(&mut interfaces) {
                    return;
                }
            }
        }

        /// Go `openManagedNetworkDHCPv4Sockets`.
        fn open_sockets(&self, config: &DHCPv4Config, sticky_ifaces: &[String]) -> anyhow::Result<Vec<Socket>> {
            let bridge_name = config.bridge.trim();
            let listen = resolve_managed_network_dhcpv4_listen_interfaces(config, sticky_ifaces, self.host.as_ref())?;
            let bridge = self.host.lookup_interface(bridge_name)?;
            if !usable_managed_network_bridge_mac(&bridge.hardware_addr) {
                // A bridge takes its MAC from its ports unless one is set, so
                // a bridge without ports has none. DHCPv4 retries.
                return Err(anyhow!(
                    "bridge {} has no usable ethernet address yet: a bridge without ports has none until its first port joins; DHCPv4 starts once a guest attaches, or give the bridge a fixed MAC (for example hwaddress in /etc/network/interfaces)",
                    quote(bridge_name)
                ));
            }
            let filter = build_managed_network_dhcpv4_socket_filter();
            listen
                .iter()
                .map(|name| {
                    let (iface, fd) = crate::packet::open_packet_listener_socket(name, Duration::from_secs(2), &filter)?;
                    let state = DHCPv4State {
                        if_index: iface.index,
                        if_name: iface.name,
                        bridge_if_index: bridge.index,
                        mac: bridge.hardware_addr.clone(),
                        config: config.clone(),
                    };
                    Ok(Socket { state, fd })
                })
                .collect()
        }
    }

    /// Go `readManagedNetworkDHCPv4Frame`: the next DHCPv4 frame without
    /// blocking (EAGAIN once none is queued). None when the first
    /// READ_ATTEMPTS were something else: the other ports have their turn.
    fn read_dhcpv4_frame(fd: i32) -> anyhow::Result<Option<DHCPv4Frame>> {
        let mut buf = vec![0u8; DHCPV4_MAX_MESSAGE_SIZE];
        for _ in 0..sys::READ_ATTEMPTS {
            let n = sys::recv_dontwait(fd, &mut buf)?;
            if let Some(frame) = parse_dhcpv4_frame(&buf[..n]) {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    /// Go `DHCPv4Manager`: one server per bridge.
    #[derive(Default)]
    pub struct DHCPv4Manager {
        servers: Mutex<HashMap<String, Arc<ManagedNetworkDHCPv4Server>>>,
        /// Saved leases of bridges without a server yet. Locked after
        /// `servers`.
        pending: Mutex<PendingLeases>,
    }

    impl DHCPv4Manager {
        pub fn new() -> Self {
            Self::default()
        }

        fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<ManagedNetworkDHCPv4Server>>> {
            self.servers.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Starts the bridge's server, or applies config to it in place
        /// (the leases stay).
        pub fn ensure(&self, config: &DHCPv4Config) -> anyhow::Result<()> {
            let mut servers = self.lock();
            if let Some(server) = servers.get(&config.bridge).cloned() {
                drop(servers);
                if server.update(config) {
                    veer_gocompat::log::printf!(
                        "network service: dhcpv4 updated on {} {}",
                        config.bridge,
                        dhcpv4_config_log_suffix(config)
                    );
                }
                return Ok(());
            }
            let server = ManagedNetworkDHCPv4Server::new(config.clone());
            let restored = self.pending.lock().unwrap_or_else(|e| e.into_inner()).take(&config.bridge);
            if !restored.is_empty() {
                let loaded = server.load_lease_records(&restored);
                veer_gocompat::log::printf!("network service: dhcpv4 on {}: restored {loaded} of {} saved lease(s)", config.bridge, restored.len());
            }
            servers.insert(config.bridge.clone(), server.clone());
            server.start();
            drop(servers);
            veer_gocompat::log::printf!(
                "network service: dhcpv4 enabled on {} {}",
                config.bridge,
                dhcpv4_config_log_suffix(config)
            );
            Ok(())
        }

        pub fn delete(&self, bridge: &str) -> anyhow::Result<()> {
            let server = self.lock().remove(bridge);
            if let Some(server) = server {
                server.stop();
            }
            Ok(())
        }

        /// Each server's status (empty when there are none).
        pub fn snapshot(&self) -> HashMap<String, DHCPv4RuntimeState> {
            let servers: Vec<_> = self.lock().iter().map(|(bridge, server)| (bridge.clone(), server.clone())).collect();
            servers.into_iter().map(|(bridge, server)| (bridge, server.snapshot_status())).collect()
        }

        /// The ACKed, unexpired leases of every server, by bridge then
        /// client key.
        pub fn leases(&self) -> Vec<DHCPv4LeaseRecord> {
            let mut servers: Vec<_> = self.lock().iter().map(|(bridge, server)| (bridge.clone(), server.clone())).collect();
            servers.sort_by(|a, b| a.0.cmp(&b.0));
            servers.into_iter().flat_map(|(_, server)| server.lease_records()).collect()
        }

        /// Saved leases (docs/DEVICES.md 6.6): each bridge's are loaded
        /// when `ensure` creates its server, before the server answers
        /// anything; a server that runs already takes them at once.
        pub fn restore(&self, records: Vec<DHCPv4LeaseRecord>) {
            let servers = self.lock();
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.hold(records);
            for (bridge, server) in servers.iter() {
                let restored = pending.take(bridge);
                if !restored.is_empty() {
                    server.load_lease_records(&restored);
                }
            }
        }

        pub fn close(&self) -> anyhow::Result<()> {
            let servers = std::mem::take(&mut *self.lock());
            for server in servers.into_values() {
                server.stop();
            }
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn server(&self, bridge: &str) -> Option<Arc<ManagedNetworkDHCPv4Server>> {
            self.lock().get(bridge).cloned()
        }
    }
}
