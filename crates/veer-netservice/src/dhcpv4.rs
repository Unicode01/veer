//! Port of internal/netservice/dhcpv4_linux.go: the DHCPv4 server of a
//! managed bridge.
//!
//! The wire format (parsing, replies, frames), the lease allocation and the
//! listen-interface choice are portable; the sockets, the server thread and
//! `DHCPv4Manager` are Linux-only, as in Go.

use crate::dhcpv4_helpers::{
    canonical_ip_literal, collect_managed_network_child_interfaces, go_equal_fold,
    is_managed_network_dynamic_guest_link, managed_network_ipv4_literal_to_u32,
    parse_ip_literal, sort_and_dedupe_strings, u32_to_ipv4,
};
use crate::gocompat::{fnv1a32, go_quote, hardware_addr_string, log_line, parse_cidr, NetIp};
use crate::packet::{
    build_packet_socket_equality_filter, BpfInstruction, PacketSocketEqualityCheck, PACKET_SOCKET_ETHER_TYPE_OFFSET,
};
use crate::types::{
    build_interface_info_map, DHCPv4Config, DHCPv4RuntimeState, InterfaceInfo, NetInterface,
    MAX_DHCPV4_POOL_ADDRESSES,
};
use anyhow::anyhow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const DHCPV4_CLIENT_PORT: u16 = 68;
pub const DHCPV4_SERVER_PORT: u16 = 67;
pub const DHCPV4_BOOT_REQUEST: u8 = 1;
pub const DHCPV4_BOOT_REPLY: u8 = 2;
pub const DHCPV4_HW_TYPE_ETHERNET: u8 = 1;
pub const DHCPV4_MAGIC_COOKIE: u32 = 0x6382_5363;
pub const DHCPV4_OPTION_SUBNET_MASK: u8 = 1;
pub const DHCPV4_OPTION_ROUTER: u8 = 3;
pub const DHCPV4_OPTION_DNS: u8 = 6;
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
pub const IPV4_PROTOCOL_UDP: u8 = 17;

pub(crate) const DHCPV4_BROADCAST_MAC: [u8; 6] = [0xff; 6];

const PACKET_SOCKET_IPV4_PROTOCOL_OFFSET: u32 = 14 + 9;
const PACKET_SOCKET_IPV4_UDP_SOURCE_PORT_OFFSET: u32 = 14 + 20;
const PACKET_SOCKET_IPV4_UDP_DEST_PORT_OFFSET: u32 = 14 + 22;

/// Go `net.IPv4bcast` (the 16-byte form).
pub(crate) fn dhcpv4_broadcast_ip() -> NetIp {
    NetIp::ipv4(255, 255, 255, 255)
}

/// Go `net.IPv4zero`.
fn ipv4_zero() -> NetIp {
    NetIp::ipv4(0, 0, 0, 0)
}

/// A DHCPv4 request as received (Go `managedNetworkDHCPv4Frame`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4Frame {
    pub src_mac: Vec<u8>,
    pub src_ip: NetIp,
    pub dst_ip: NetIp,
    pub payload: Vec<u8>,
}

/// A parsed DHCPv4 message (Go `parsedManagedNetworkDHCPv4Message`). IP
/// fields keep Go's `net.IP` semantics: nil when absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv4Message {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: NetIp,
    pub yiaddr: NetIp,
    pub giaddr: NetIp,
    pub chaddr: Vec<u8>,
    pub message_type: u8,
    pub requested_ip: NetIp,
    pub server_id: NetIp,
    pub dns_servers: Vec<NetIp>,
    pub client_id: Vec<u8>,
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
    pub dst_ip: NetIp,
    pub dst_mac: Vec<u8>,
    pub frame: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv4Lease {
    pub client_key: Vec<u8>,
    pub ip: String,
    pub expires_at: Instant,
}

/// Go `errDHCPv4NAK` or another allocation error.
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

// ---------------------------------------------------------------- wire format

/// Go `parseManagedNetworkDHCPv4Frame`: an IPv4/UDP 68->67 frame with at
/// least a BOOTP header, or none.
pub(crate) fn parse_managed_network_dhcpv4_frame(frame: &[u8]) -> Option<DHCPv4Frame> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ip_header = &frame[14..];
    if ip_header[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(ip_header[0] & 0x0f) * 4;
    if ihl < 20 || ip_header.len() < ihl + 8 {
        return None;
    }
    if ip_header[9] != IPV4_PROTOCOL_UDP {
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
        src_ip: NetIp::from_slice(&ip_header[12..16]),
        dst_ip: NetIp::from_slice(&ip_header[16..20]),
        payload: udp[8..udp_len].to_vec(),
    })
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
        ciaddr: NetIp::from_slice(&packet[12..16]),
        yiaddr: NetIp::from_slice(&packet[16..20]),
        giaddr: NetIp::from_slice(&packet[24..28]),
        ..Default::default()
    };
    let hlen = usize::from(msg.hlen).min(16);
    if hlen > 0 {
        msg.chaddr = packet[28..28 + hlen].to_vec();
    }
    if u32::from_be_bytes([packet[236], packet[237], packet[238], packet[239]]) != DHCPV4_MAGIC_COOKIE {
        return Err(anyhow!("missing dhcpv4 magic cookie"));
    }
    let mut options = &packet[240..];
    while !options.is_empty() {
        let code = options[0];
        options = &options[1..];
        if code == 0 {
            continue;
        }
        if code == DHCPV4_OPTION_END {
            break;
        }
        if options.is_empty() {
            return Err(anyhow!("invalid dhcpv4 option length"));
        }
        let length = usize::from(options[0]);
        options = &options[1..];
        if length > options.len() {
            return Err(anyhow!("invalid dhcpv4 option length"));
        }
        let value = &options[..length];
        options = &options[length..];
        match code {
            DHCPV4_OPTION_MESSAGE_TYPE => {
                if !value.is_empty() {
                    msg.message_type = value[0];
                }
            }
            DHCPV4_OPTION_REQUESTED_IP => {
                if value.len() == 4 {
                    msg.requested_ip = NetIp::from_slice(value);
                }
            }
            DHCPV4_OPTION_SERVER_ID => {
                if value.len() == 4 {
                    msg.server_id = NetIp::from_slice(value);
                }
            }
            DHCPV4_OPTION_DNS => {
                if value.len() % 4 == 0 {
                    for chunk in value.chunks(4) {
                        msg.dns_servers.push(NetIp::from_slice(chunk));
                    }
                }
            }
            DHCPV4_OPTION_CLIENT_ID => msg.client_id = value.to_vec(),
            _ => {}
        }
    }
    Ok(msg)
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
    let (_, prefix) = parse_cidr(cidr.trim()).ok()?;
    if prefix.mask.0.len() != 4 {
        return None;
    }
    Some(prefix.mask.0)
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
    let server_ip = parse_ip_literal(&config.server_ip)
        .to4()
        .ok_or_else(|| anyhow!("invalid dhcpv4 server ip {}", go_quote(&config.server_ip)))?;
    let mut yiaddr = None;
    if response_type == DHCPV4_MESSAGE_OFFER || response_type == DHCPV4_MESSAGE_ACK {
        yiaddr = Some(
            parse_ip_literal(lease_ip)
                .to4()
                .ok_or_else(|| anyhow!("invalid dhcpv4 lease ip {}", go_quote(lease_ip)))?,
        );
    }
    let mut out = vec![0u8; 240];
    out[0] = DHCPV4_BOOT_REPLY;
    out[1] = DHCPV4_HW_TYPE_ETHERNET;
    out[2] = 6;
    out[4..8].copy_from_slice(&msg.xid.to_be_bytes());
    out[10..12].copy_from_slice(&msg.flags.to_be_bytes());
    if let Some(yiaddr) = yiaddr {
        out[16..20].copy_from_slice(&yiaddr);
    }
    out[20..24].copy_from_slice(&server_ip);
    out[28..28 + msg.chaddr.len()].copy_from_slice(&msg.chaddr);
    out[236..240].copy_from_slice(&DHCPV4_MAGIC_COOKIE.to_be_bytes());

    out.extend(build_dhcpv4_option(DHCPV4_OPTION_MESSAGE_TYPE, &[response_type]));
    out.extend(build_dhcpv4_option(DHCPV4_OPTION_SERVER_ID, &server_ip));
    if response_type != DHCPV4_MESSAGE_NAK {
        if let Some(mask) = parse_managed_network_ipv4_mask(&config.server_cidr) {
            out.extend(build_dhcpv4_option(DHCPV4_OPTION_SUBNET_MASK, &mask));
        }
        if let Some(router) = parse_ip_literal(&config.gateway).to4() {
            out.extend(build_dhcpv4_option(DHCPV4_OPTION_ROUTER, &router));
        }
        if !config.dns_servers.is_empty() {
            let mut dns = Vec::with_capacity(config.dns_servers.len() * 4);
            for item in &config.dns_servers {
                if let Some(ip) = parse_ip_literal(item).to4() {
                    dns.extend_from_slice(&ip);
                }
            }
            if !dns.is_empty() {
                out.extend(build_dhcpv4_option(DHCPV4_OPTION_DNS, &dns));
            }
        }
        let lease = (DHCPV4_LEASE_TIME.as_secs() as u32).to_be_bytes();
        out.extend(build_dhcpv4_option(DHCPV4_OPTION_LEASE_TIME, &lease));
        let renew = (DHCPV4_RENEW_TIME.as_secs() as u32).to_be_bytes();
        out.extend(build_dhcpv4_option(DHCPV4_OPTION_RENEWAL_TIME, &renew));
        let rebind = (DHCPV4_REBIND_TIME.as_secs() as u32).to_be_bytes();
        out.extend(build_dhcpv4_option(DHCPV4_OPTION_REBINDING_TIME, &rebind));
    }
    out.push(DHCPV4_OPTION_END);
    if out.len() < DHCPV4_MIN_MESSAGE_SIZE {
        out.resize(DHCPV4_MIN_MESSAGE_SIZE, 0);
    }
    Ok(out)
}

/// Go `managedNetworkDHCPv4ReplyDestination`: NAK and OFFER broadcast; an
/// ACK broadcast unless it has no broadcast flag and the client has a
/// ciaddr, then unicast to it.
pub(crate) fn managed_network_dhcpv4_reply_destination(
    msg: &DHCPv4Message,
    _frame: &DHCPv4Frame,
    response_type: u8,
    _lease_ip: &str,
) -> (NetIp, Vec<u8>) {
    let broadcast = || (dhcpv4_broadcast_ip(), DHCPV4_BROADCAST_MAC.to_vec());
    if response_type == DHCPV4_MESSAGE_NAK || response_type == DHCPV4_MESSAGE_OFFER {
        return broadcast();
    }
    if msg.flags & 0x8000 != 0 {
        return broadcast();
    }
    if let Some(ciaddr) = msg.ciaddr.to4() {
        if !NetIp::from4(ciaddr).equal(&ipv4_zero()) && msg.chaddr.len() >= 6 {
            return (NetIp::from4(ciaddr), msg.chaddr.clone());
        }
    }
    // Go checks the lease and the frame's source MAC next, and broadcasts
    // whichever holds.
    broadcast()
}

/// Go `managedNetworkDHCPv4ReplyIfIndex`: the port the request came in on,
/// else the bridge.
pub(crate) fn managed_network_dhcpv4_reply_if_index(state: &DHCPv4State) -> i32 {
    if state.if_index > 0 {
        return state.if_index;
    }
    state.bridge_if_index
}

/// Go `buildManagedNetworkDHCPv4ReplyFrame`: Ethernet (source = the bridge
/// MAC), IPv4 (TTL 64) and UDP 67->68 with checksum around payload.
pub(crate) fn build_managed_network_dhcpv4_reply_frame(
    state: &DHCPv4State,
    dst_ip: &NetIp,
    dst_mac: &[u8],
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if state.mac.len() < 6 {
        return Err(anyhow!("interface {} has no usable ethernet address", go_quote(&state.if_name)));
    }
    if dst_mac.len() < 6 {
        return Err(anyhow!("invalid dhcpv4 destination mac"));
    }
    let src_ip = parse_ip_literal(&state.config.server_ip)
        .to4()
        .ok_or_else(|| anyhow!("invalid dhcpv4 server ip {}", go_quote(&state.config.server_ip)))?;
    let dst_ip4 = dst_ip
        .to4()
        .ok_or_else(|| anyhow!("invalid dhcpv4 destination ip {}", go_quote(&dst_ip.to_string())))?;
    let udp_len = 8 + payload.len();
    if udp_len > 0xffff {
        return Err(anyhow!("dhcpv4 payload too large: {}", payload.len()));
    }
    let total_len = 20 + udp_len;
    let mut frame = vec![0u8; 14 + total_len];
    frame[0..6].copy_from_slice(&dst_mac[..6]);
    frame[6..12].copy_from_slice(&state.mac[..6]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    {
        let ip_header = &mut frame[14..34];
        ip_header[0] = 0x45;
        ip_header[8] = 64;
        ip_header[9] = IPV4_PROTOCOL_UDP;
        ip_header[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        ip_header[12..16].copy_from_slice(&src_ip);
        ip_header[16..20].copy_from_slice(&dst_ip4);
        let checksum = managed_network_dhcpv4_checksum(ip_header);
        ip_header[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    let udp = &mut frame[34..];
    udp[0..2].copy_from_slice(&DHCPV4_SERVER_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&DHCPV4_CLIENT_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = managed_network_dhcpv4_udp_checksum(&NetIp::from4(src_ip), &NetIp::from4(dst_ip4), udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(frame)
}

/// Go `managedNetworkDHCPv4Checksum`: the Internet checksum.
pub(crate) fn managed_network_dhcpv4_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
        i += 2;
    }
    if data.len() % 2 != 0 {
        sum = sum.wrapping_add(u32::from(data[data.len() - 1]) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Go `managedNetworkDHCPv4UDPChecksum`: over the IPv4 pseudo header; a zero
/// result is sent as 0xffff.
pub(crate) fn managed_network_dhcpv4_udp_checksum(src_ip: &NetIp, dst_ip: &NetIp, udp: &[u8]) -> u16 {
    let (Some(src), Some(dst)) = (src_ip.to4(), dst_ip.to4()) else {
        return 0;
    };
    let mut buf = Vec::with_capacity(12 + udp.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.extend_from_slice(&[0, IPV4_PROTOCOL_UDP]);
    buf.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    buf.extend_from_slice(udp);
    let checksum = managed_network_dhcpv4_checksum(&buf);
    if checksum == 0 {
        return 0xffff;
    }
    checksum
}

/// Go `buildManagedNetworkDHCPv4SocketFilter`: IPv4, UDP, 68 -> 67 (IHL 5).
pub(crate) fn build_managed_network_dhcpv4_socket_filter() -> Vec<BpfInstruction> {
    build_packet_socket_equality_filter(&[
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_ETHER_TYPE_OFFSET, size: 2, value: 0x0800 },
        PacketSocketEqualityCheck {
            offset: PACKET_SOCKET_IPV4_PROTOCOL_OFFSET,
            size: 1,
            value: u32::from(IPV4_PROTOCOL_UDP),
        },
        PacketSocketEqualityCheck {
            offset: PACKET_SOCKET_IPV4_UDP_SOURCE_PORT_OFFSET,
            size: 2,
            value: u32::from(DHCPV4_CLIENT_PORT),
        },
        PacketSocketEqualityCheck {
            offset: PACKET_SOCKET_IPV4_UDP_DEST_PORT_OFFSET,
            size: 2,
            value: u32::from(DHCPV4_SERVER_PORT),
        },
    ])
}

// ---------------------------------------------------------------- client identity

/// Go `managedNetworkDHCPv4ClientKey`: `id:` + option 61, else `mac:` +
/// chaddr; empty when there is neither.
pub(crate) fn managed_network_dhcpv4_client_key(msg: &DHCPv4Message) -> Vec<u8> {
    if !msg.client_id.is_empty() {
        let mut key = b"id:".to_vec();
        key.extend_from_slice(&msg.client_id);
        return key;
    }
    if msg.chaddr.len() >= 6 {
        let mut key = b"mac:".to_vec();
        key.extend_from_slice(hardware_addr_string(&msg.chaddr).to_lowercase().as_bytes());
        return key;
    }
    Vec::new()
}

/// Go `managedNetworkDHCPv4ClientMAC`.
pub(crate) fn managed_network_dhcpv4_client_mac(msg: &DHCPv4Message) -> String {
    if msg.chaddr.len() < 6 {
        return String::new();
    }
    hardware_addr_string(&msg.chaddr).to_lowercase()
}

/// Go `managedNetworkDHCPv4RequestedIP`: option 50, else ciaddr; `""` when
/// neither is a non-zero IPv4 address.
pub(crate) fn managed_network_dhcpv4_requested_ip(msg: &DHCPv4Message) -> String {
    for ip in [&msg.requested_ip, &msg.ciaddr] {
        if let Some(ip4) = ip.to4() {
            let ip4 = NetIp::from4(ip4);
            if !ip4.equal(&ipv4_zero()) {
                return ip4.to_string();
            }
        }
    }
    String::new()
}

/// Go `managedNetworkDHCPv4LeaseOffset`: where the probe for a client
/// starts, `FNV-1a-32(clientKey) % size`.
pub(crate) fn managed_network_dhcpv4_lease_offset(client_key: &[u8], size: u32) -> u32 {
    if size == 0 {
        return 0;
    }
    fnv1a32(client_key) % size
}

/// Go `managedNetworkDHCPv4ReservedIP`: the reservation of the client's MAC.
pub(crate) fn managed_network_dhcpv4_reserved_ip(config: &DHCPv4Config, msg: &DHCPv4Message) -> String {
    let mac_address = managed_network_dhcpv4_client_mac(msg);
    if mac_address.is_empty() {
        return String::new();
    }
    for item in &config.reservations {
        if go_equal_fold(item.mac_address.trim(), &mac_address) {
            return item.ipv4_address.trim().to_string();
        }
    }
    String::new()
}

/// Go `managedNetworkDHCPv4IPReserved`.
pub(crate) fn managed_network_dhcpv4_ip_reserved(config: &DHCPv4Config, ip: &str) -> bool {
    let ip = ip.trim();
    if ip.is_empty() {
        return false;
    }
    config.reservations.iter().any(|item| item.ipv4_address.trim() == ip)
}

/// Go `managedNetworkDHCPv4ConfigsEqual`.
pub(crate) fn managed_network_dhcpv4_configs_equal(a: &DHCPv4Config, b: &DHCPv4Config) -> bool {
    a == b
}

// ---------------------------------------------------------------- listen interfaces

/// The interface lookups the server makes; Go swaps them through test hooks.
pub(crate) trait DHCPv4Interfaces: Send + Sync {
    /// Go `netinfo.LoadInterfaceInfos`.
    fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>>;
    /// Go `interfaceByName` (the ioctl lookup).
    fn lookup_interface(&self, name: &str) -> anyhow::Result<NetInterface>;
}

/// Go `managedNetworkDHCPv4InterfaceExists`.
fn managed_network_dhcpv4_interface_exists(host: &dyn DHCPv4Interfaces, name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() {
        return false;
    }
    matches!(host.lookup_interface(name), Ok(iface) if iface.index > 0)
}

/// Go `resolveManagedNetworkDHCPv4ListenInterfaces`: the bridge's ports plus
/// the sticky guest links, or the bridge itself.
pub(crate) fn resolve_managed_network_dhcpv4_listen_interfaces(
    config: &DHCPv4Config,
    sticky_ifaces: &[String],
    host: &dyn DHCPv4Interfaces,
) -> anyhow::Result<Vec<String>> {
    let bridge_name = config.bridge.trim();
    if bridge_name.is_empty() {
        return Err(anyhow!("bridge is required"));
    }
    let infos = host.load_interface_infos().unwrap_or_default();
    let listen = resolve_managed_network_dhcpv4_listen_interfaces_with_infos(config, &infos, sticky_ifaces, &|name| {
        managed_network_dhcpv4_interface_exists(host, name)
    });
    if listen.is_empty() {
        return Ok(vec![bridge_name.to_string()]);
    }
    Ok(listen)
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
    let children = collect_managed_network_child_interfaces(bridge_name, &config.uplink_interface, infos);
    let mut names: Vec<String> = Vec::with_capacity(children.len() + sticky_ifaces.len());
    for child in &children {
        let name = child.name.trim();
        if name.is_empty() {
            continue;
        }
        names.push(name.to_string());
    }
    if !sticky_ifaces.is_empty() {
        let iface_by_name = build_interface_info_map(infos);
        for name in managed_network_dhcpv4_filter_sticky_interfaces(sticky_ifaces) {
            if !exists(&name) {
                continue;
            }
            if let Some(info) = iface_by_name.get(name.as_str()) {
                let parent = info.parent.trim();
                if !parent.is_empty() && !go_equal_fold(parent, bridge_name) {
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
    if names.is_empty() {
        return Vec::new();
    }
    sort_and_dedupe_strings(names)
        .into_iter()
        .filter(|name| is_managed_network_dynamic_guest_link(name))
        .collect()
}

/// Go `managedNetworkDHCPv4StickyInterfacesFromSockets`.
pub(crate) fn managed_network_dhcpv4_sticky_interfaces_from_states(states: &[&DHCPv4State]) -> Vec<String> {
    let names: Vec<String> = states
        .iter()
        .map(|state| state.if_name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();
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
    let mut current = Vec::with_capacity(states.len());
    for state in states {
        if managed_network_dhcpv4_socket_needs_reopen(state, host) {
            return true;
        }
        current.push(state.if_name.clone());
    }
    let current = sort_and_dedupe_strings(&current);
    current != desired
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

/// Go `managedNetworkDHCPv4Server`.
pub(crate) struct ManagedNetworkDHCPv4Server {
    pub(crate) state: Mutex<ServerState>,
    pub(crate) host: Arc<dyn DHCPv4Interfaces>,
    #[cfg(target_os = "linux")]
    pub(crate) runner: linux::Runner,
}

fn later(a: Option<Instant>, b: Option<Instant>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a > b,
        (Some(_), None) => true,
        _ => false,
    }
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
            runner: linux::Runner::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, ServerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Go `update`: applies config in place, keeping the leases; false when
    /// nothing changed.
    pub(crate) fn update(&self, config: &DHCPv4Config) -> bool {
        let mut state = self.lock();
        if managed_network_dhcpv4_configs_equal(&state.config, config) {
            return false;
        }
        state.config = config.clone();
        true
    }

    pub(crate) fn snapshot(&self) -> DHCPv4Config {
        self.lock().config.clone()
    }

    pub(crate) fn snapshot_sticky_interfaces(&self) -> Vec<String> {
        self.lock().sticky_ifaces.clone()
    }

    pub(crate) fn set_sticky_interfaces(&self, names: &[String]) {
        let sticky = managed_network_dhcpv4_filter_sticky_interfaces(names);
        self.lock().sticky_ifaces = sticky;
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
            let should_log = state
                .last_issue_log_at
                .map(|at| now.saturating_duration_since(at) >= DHCPV4_TROUBLE_LOG_EVERY)
                .unwrap_or(true);
            if should_log {
                state.last_issue_log_at = Some(now);
            }
            (should_log, state.config.bridge.clone())
        };
        if should_log {
            log_line(&format!("managed network dhcpv4 on {bridge}: {text}"));
        }
    }

    pub(crate) fn log_seen_message(&self, text: &str) {
        let now = Instant::now();
        let (should_log, bridge) = {
            let mut state = self.lock();
            state.last_seen_text = text.to_string();
            state.last_seen_at = Some(now);
            let should_log = state
                .last_seen_log_at
                .map(|at| now.saturating_duration_since(at) >= Duration::from_secs(1))
                .unwrap_or(true);
            if should_log {
                state.last_seen_log_at = Some(now);
            }
            (should_log, state.config.bridge.clone())
        };
        if should_log {
            log_line(&format!("managed network dhcpv4 on {bridge}: {text}"));
        }
    }

    /// Go `snapshotStatus`.
    pub(crate) fn snapshot_status(&self) -> DHCPv4RuntimeState {
        let state = self.lock();
        let reply_count = state.reply_total;
        let mut healthy_at = state.listening_since;
        if later(state.last_seen_at, healthy_at) {
            healthy_at = state.last_seen_at;
        }
        if later(state.last_reply_at, healthy_at) {
            healthy_at = state.last_reply_at;
        }
        let mut out = DHCPv4RuntimeState { reply_count, ..Default::default() };
        if !state.last_issue_text.is_empty() && later(state.last_issue_at, healthy_at) {
            out.status = "error".into();
            out.detail = state.last_issue_text.clone();
        } else if !state.current_fds.is_empty() {
            out.status = "running".into();
            out.detail = format!("listening for dhcpv4 (replies={reply_count})");
        } else {
            out.status = "draining".into();
            out.detail = "waiting for dhcpv4 listener".into();
        }
        out
    }

    /// Go `handleMessage` up to the write: the reply to send for frame, if
    /// any. Errors are what Go's `handleMessage` returned before writing.
    pub(crate) fn handle_message(&self, state: &DHCPv4State, frame: &DHCPv4Frame) -> anyhow::Result<Option<DHCPv4Reply>> {
        let msg = parse_dhcpv4_message(&frame.payload)?;
        if msg.op != DHCPV4_BOOT_REQUEST || msg.htype != DHCPV4_HW_TYPE_ETHERNET || msg.hlen != 6 || msg.chaddr.len() != 6 {
            return Ok(None);
        }
        if !msg.giaddr.is_nil() && !msg.giaddr.equal(&ipv4_zero()) {
            return Ok(None);
        }
        let (response_type, lease_ip) = match msg.message_type {
            DHCPV4_MESSAGE_DISCOVER => match self.offer_lease(&state.config, &msg) {
                Ok(ip) => (DHCPV4_MESSAGE_OFFER, ip),
                Err(AllocError::Other(err)) => return Err(err),
                Err(AllocError::Nak) => return Err(anyhow!("dhcpv4 nak")),
            },
            DHCPV4_MESSAGE_REQUEST => {
                let server_id = canonical_ip_literal(&msg.server_id);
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
        let (dst_ip, dst_mac) = managed_network_dhcpv4_reply_destination(&msg, frame, response_type, &lease_ip);
        let out = build_managed_network_dhcpv4_reply_frame(state, &dst_ip, &dst_mac, &reply)?;
        Ok(Some(DHCPv4Reply { if_index: managed_network_dhcpv4_reply_if_index(state), dst_ip, dst_mac, frame: out }))
    }

    pub(crate) fn offer_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message) -> Result<String, AllocError> {
        self.allocate_lease(config, msg, false)
    }

    pub(crate) fn ack_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message) -> Result<String, AllocError> {
        self.allocate_lease(config, msg, true)
    }

    /// Go `allocateLease`: the reservation, else the client's lease, else
    /// the requested address, else a probe from FNV-1a-32(clientKey).
    pub(crate) fn allocate_lease(&self, config: &DHCPv4Config, msg: &DHCPv4Message, strict: bool) -> Result<String, AllocError> {
        let client_key = managed_network_dhcpv4_client_key(msg);
        if client_key.is_empty() {
            return Err(AllocError::Other(anyhow!("missing dhcpv4 client identity")));
        }
        let mut state = self.lock();
        let now = Instant::now();
        state.cleanup_expired_leases_locked(now);
        if !state.leases.contains_key(&client_key) && state.leases.len() >= DHCPV4_MAX_ACTIVE_LEASES {
            return Err(AllocError::Other(anyhow!(
                "dhcpv4 active lease limit reached: {}",
                DHCPV4_MAX_ACTIVE_LEASES
            )));
        }
        let lifetime = if strict { DHCPV4_LEASE_TIME } else { DHCPV4_OFFER_HOLD_TIME };

        let start = managed_network_ipv4_literal_to_u32(&config.pool_start);
        let end = managed_network_ipv4_literal_to_u32(&config.pool_end);
        if start == 0 || end == 0 || start > end {
            return Err(AllocError::Other(anyhow!("invalid dhcpv4 pool")));
        }
        let reserved_ip = managed_network_dhcpv4_reserved_ip(config, msg);
        if !reserved_ip.is_empty() {
            let requested = managed_network_dhcpv4_requested_ip(msg);
            if strict && !requested.is_empty() && requested != reserved_ip {
                return Err(AllocError::Nak);
            }
            state.store_lease_locked(&client_key, &reserved_ip, now, lifetime);
            return Ok(reserved_ip);
        }
        let owner_is_other = |state: &ServerState, ip: &str| {
            matches!(state.ip_owners.get(ip), Some(owner) if !owner.is_empty() && *owner != client_key)
        };
        if let Some(lease_ip) = state.leases.get(&client_key).map(|lease| lease.ip.clone()) {
            if !lease_ip.is_empty() {
                if let Some(ip) = parse_ip_literal(&lease_ip).to4() {
                    let value = u32::from_be_bytes(ip);
                    if value >= start && value <= end && !managed_network_dhcpv4_ip_reserved(config, &lease_ip) {
                        let mut chosen = lease_ip.clone();
                        if strict {
                            let requested = managed_network_dhcpv4_requested_ip(msg);
                            if !requested.is_empty() && requested != lease_ip {
                                if managed_network_dhcpv4_ip_reserved(config, &requested) {
                                    return Err(AllocError::Nak);
                                }
                                if owner_is_other(&state, &requested) {
                                    return Err(AllocError::Nak);
                                }
                                let requested_value = managed_network_ipv4_literal_to_u32(&requested);
                                if requested_value < start || requested_value > end {
                                    return Err(AllocError::Nak);
                                }
                                chosen = requested;
                            }
                        }
                        state.store_lease_locked(&client_key, &chosen, now, lifetime);
                        return Ok(chosen);
                    }
                }
            }
            state.delete_lease_locked(&client_key);
        }

        let requested = managed_network_dhcpv4_requested_ip(msg);
        if strict && !requested.is_empty() {
            let requested_value = managed_network_ipv4_literal_to_u32(&requested);
            if requested_value < start || requested_value > end {
                return Err(AllocError::Nak);
            }
            if managed_network_dhcpv4_ip_reserved(config, &requested) {
                return Err(AllocError::Nak);
            }
            if owner_is_other(&state, &requested) {
                return Err(AllocError::Nak);
            }
            state.store_lease_locked(&client_key, &requested, now, lifetime);
            return Ok(requested);
        }
        if !strict && !requested.is_empty() {
            let requested_value = managed_network_ipv4_literal_to_u32(&requested);
            if requested_value >= start
                && requested_value <= end
                && !managed_network_dhcpv4_ip_reserved(config, &requested)
                && !owner_is_other(&state, &requested)
            {
                state.store_lease_locked(&client_key, &requested, now, lifetime);
                return Ok(requested);
            }
        }

        let size = end - start + 1;
        let start_offset = managed_network_dhcpv4_lease_offset(&client_key, size);
        let mut probe: u32 = 0;
        while probe < size {
            let value = start.wrapping_add(start_offset.wrapping_add(probe) % size);
            probe += 1;
            let ip = u32_to_ipv4(value).to_string();
            if managed_network_dhcpv4_ip_reserved(config, &ip) {
                continue;
            }
            if owner_is_other(&state, &ip) {
                continue;
            }
            state.store_lease_locked(&client_key, &ip, now, lifetime);
            return Ok(ip);
        }
        if strict {
            return Err(AllocError::Nak);
        }
        Err(AllocError::Other(anyhow!("dhcpv4 pool is exhausted")))
    }

    /// Go `releaseLease`: RELEASE and DECLINE drop the client's lease.
    pub(crate) fn release_lease(&self, msg: &DHCPv4Message) {
        let client_key = managed_network_dhcpv4_client_key(msg);
        if client_key.is_empty() {
            return;
        }
        self.lock().delete_lease_locked(&client_key);
    }
}

impl ServerState {
    /// Go `storeLeaseLocked`.
    pub(crate) fn store_lease_locked(&mut self, client_key: &[u8], ip: &str, now: Instant, lifetime: Duration) {
        if client_key.is_empty() || ip.trim().is_empty() {
            return;
        }
        let lifetime = if lifetime.is_zero() { DHCPV4_OFFER_HOLD_TIME } else { lifetime };
        if let Some(current) = self.leases.get(client_key) {
            if !current.ip.is_empty()
                && current.ip != ip
                && self.ip_owners.get(&current.ip).map(|o| o.as_slice()) == Some(client_key)
            {
                let current_ip = current.ip.clone();
                self.ip_owners.remove(&current_ip);
            }
        }
        if let Some(owner) = self.ip_owners.get(ip).cloned() {
            if !owner.is_empty() && owner != client_key {
                self.leases.remove(&owner);
                self.ip_owners.remove(ip);
            }
        }
        self.leases.insert(
            client_key.to_vec(),
            DHCPv4Lease { client_key: client_key.to_vec(), ip: ip.to_string(), expires_at: now + lifetime },
        );
        self.ip_owners.insert(ip.to_string(), client_key.to_vec());
    }

    /// Go `deleteLeaseLocked`.
    pub(crate) fn delete_lease_locked(&mut self, client_key: &[u8]) {
        let Some(lease) = self.leases.remove(client_key) else {
            return;
        };
        if self.ip_owners.get(&lease.ip).map(|o| o.as_slice()) == Some(client_key) {
            self.ip_owners.remove(&lease.ip);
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
        let expired: Vec<(Vec<u8>, String)> = self
            .leases
            .iter()
            .filter(|(_, lease)| now >= lease.expires_at)
            .map(|(key, lease)| (key.clone(), lease.ip.clone()))
            .collect();
        for (key, ip) in expired {
            self.leases.remove(&key);
            if self.ip_owners.get(&ip) == Some(&key) {
                self.ip_owners.remove(&ip);
            }
        }
    }
}

/// The Go `%v` of a reservation slice length etc. for the manager's logs.
pub(crate) fn dhcpv4_config_log_suffix(config: &DHCPv4Config) -> String {
    format!(
        "(gateway={} pool={}-{} dns={} reservations={})",
        config.gateway,
        config.pool_start,
        config.pool_end,
        crate::gocompat::fmt_string_slice(&config.dns_servers),
        config.reservations.len()
    )
}

#[cfg(target_os = "linux")]
pub use self::linux::DHCPv4Manager;

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::*;
    use crate::gocompat::error_is_errno;
    use crate::router_advertisement::is_link_gone_or_down_error;
    use crate::iface_events::InterfaceCheckGate;
    use crate::service_waker::ServiceWaker;
    use crate::stop_signal::StopSignal;
    use crate::{iface_lookup, sys};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::thread::JoinHandle;

    /// The thread side of a server: Go's stopCh, doneCh and waker.
    pub(crate) struct Runner {
        pub(crate) stop: StopSignal,
        pub(crate) wake: ServiceWaker,
        pub(crate) thread: Mutex<Option<JoinHandle<()>>>,
    }

    impl Runner {
        pub(crate) fn new() -> Self {
            Runner { stop: StopSignal::new(), wake: ServiceWaker::new(), thread: Mutex::new(None) }
        }
    }

    /// The system lookups: rtnetlink for the inventory, ioctls for one
    /// interface.
    pub(crate) struct SystemInterfaces;

    impl DHCPv4Interfaces for SystemInterfaces {
        fn load_interface_infos(&self) -> anyhow::Result<Vec<InterfaceInfo>> {
            sys::load_interface_infos()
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
            let handle = std::thread::Builder::new()
                .name("dhcpv4".into())
                .stack_size(256 * 1024)
                .spawn(move || server.run())
                .expect("spawn dhcpv4 server thread");
            *self.runner.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }

        /// Go `stop`: the sockets belong to the server thread, which closes
        /// them on its way out; see `ServiceWaker`.
        pub(crate) fn stop(&self) {
            self.runner.stop.stop();
            self.runner.wake.wake();
            let handle = self.runner.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = handle {
                let _ = handle.join();
            }
            self.runner.wake.close();
        }

        fn run(self: Arc<Self>) {
            loop {
                if self.runner.stop.is_stopped() {
                    return;
                }
                let config = self.snapshot();
                let sockets = match self.open_sockets(&config, &self.snapshot_sticky_interfaces()) {
                    Ok(sockets) => sockets,
                    Err(err) => {
                        self.log_issue(&format!("open socket: {err:#}"));
                        if self.runner.stop.wait_timeout(Duration::from_secs(2)) {
                            return;
                        }
                        continue;
                    }
                };
                {
                    let states: Vec<&DHCPv4State> = sockets.iter().map(|s| &s.state).collect();
                    self.set_sticky_interfaces(&managed_network_dhcpv4_sticky_interfaces_from_states(&states));
                }
                {
                    let mut state = self.lock();
                    state.current_fds = sockets.iter().map(|s| s.fd.as_raw_fd()).collect();
                    state.listening_since = Some(Instant::now());
                }
                self.serve(&config, &sockets);
                self.lock().current_fds.clear();
                drop(sockets);
                if self.runner.stop.is_stopped() {
                    return;
                }
            }
        }

        /// One socket set's receive loop; returns to reopen or stop.
        fn serve(&self, config: &DHCPv4Config, sockets: &[Socket]) {
            let mut poll_fds: Vec<libc::pollfd> = sockets
                .iter()
                .map(|s| libc::pollfd {
                    fd: s.fd.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL,
                    revents: 0,
                })
                .collect();
            let mut interfaces = InterfaceCheckGate::default();
            let states: Vec<&DHCPv4State> = sockets.iter().map(|s| &s.state).collect();
            let mut sockets_need_reopen = |interfaces: &mut InterfaceCheckGate| {
                interfaces.run(Instant::now(), || {
                    managed_network_dhcpv4_sockets_need_reopen(config, &states, self.host.as_ref())
                })
            };
            loop {
                if self.runner.stop.is_stopped() {
                    return;
                }
                let (ready, woken) = match self.runner.wake.wait(&mut poll_fds, Duration::from_secs(2)) {
                    Ok(result) => result,
                    Err(err) => {
                        if error_is_errno(&err, libc::EINTR) {
                            if self.runner.stop.is_stopped() {
                                return;
                            }
                            continue;
                        }
                        self.log_issue(&format!("poll: {err:#}"));
                        return;
                    }
                };
                if woken {
                    return;
                }
                if ready == 0 {
                    if sockets_need_reopen(&mut interfaces) {
                        return;
                    }
                    continue;
                }
                let mut reopen = false;
                for (i, poll_fd) in poll_fds.iter().enumerate() {
                    if poll_fd.revents == 0 {
                        continue;
                    }
                    let socket = &sockets[i];
                    let frame = match read_managed_network_dhcpv4_frame(socket.fd.as_raw_fd()) {
                        Ok(frame) => frame,
                        Err(err) => {
                            if error_is_errno(&err, libc::EINTR) {
                                if self.runner.stop.is_stopped() {
                                    return;
                                }
                                continue;
                            }
                            if error_is_errno(&err, libc::EAGAIN) || error_is_errno(&err, libc::EWOULDBLOCK) {
                                if managed_network_dhcpv4_socket_needs_reopen(&socket.state, self.host.as_ref()) {
                                    reopen = true;
                                    break;
                                }
                                continue;
                            }
                            if error_is_errno(&err, libc::EBADF) && self.runner.stop.is_stopped() {
                                return;
                            }
                            if is_link_gone_or_down_error(&err) && socket.state.if_name != self.snapshot().bridge {
                                // A bridge port went down or away, as a guest's tap
                                // does when the guest stops; the sockets are
                                // reopened on the ports there are now.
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
                    match self.handle_message(&state, &frame) {
                        Ok(None) => {}
                        Ok(Some(reply)) => {
                            if let Err(err) = sys::send_packet_frame(libc::ETH_P_IP as u16, reply.if_index, &reply.dst_mac, &reply.frame) {
                                self.log_issue(&format!("{err:#}"));
                                continue;
                            }
                            let mut guard = self.lock();
                            guard.last_reply_at = Some(Instant::now());
                            guard.reply_total += 1;
                        }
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
            if bridge_name.is_empty() {
                return Err(anyhow!("bridge is required"));
            }
            let listen = resolve_managed_network_dhcpv4_listen_interfaces(config, sticky_ifaces, self.host.as_ref())?;
            let bridge = self.host.lookup_interface(bridge_name)?;
            if !usable_managed_network_bridge_mac(&bridge.hardware_addr) {
                // A bridge takes its MAC from its ports unless one is set, so a
                // bridge without ports has none. DHCPv4 retries on the next
                // reconcile.
                return Err(anyhow!(
                    "bridge {} has no usable ethernet address yet: a bridge without ports has none until its first port joins; DHCPv4 starts once a guest attaches, or give the bridge a fixed MAC (for example hwaddress in /etc/network/interfaces)",
                    go_quote(bridge_name)
                ));
            }
            let mut sockets = Vec::with_capacity(listen.len());
            for interface_name in &listen {
                let (iface, fd) = crate::packet::open_packet_listener_socket(
                    interface_name,
                    Duration::from_secs(2),
                    &build_managed_network_dhcpv4_socket_filter(),
                )?;
                sockets.push(Socket {
                    state: DHCPv4State {
                        if_index: iface.index,
                        if_name: iface.name,
                        bridge_if_index: bridge.index,
                        mac: bridge.hardware_addr.clone(),
                        config: config.clone(),
                    },
                    fd,
                });
            }
            Ok(sockets)
        }
    }

    /// Go `readManagedNetworkDHCPv4Frame`: the next DHCPv4 frame without
    /// blocking (EAGAIN once none is queued).
    fn read_managed_network_dhcpv4_frame(fd: i32) -> anyhow::Result<DHCPv4Frame> {
        let mut buf = vec![0u8; DHCPV4_MAX_MESSAGE_SIZE];
        loop {
            let n = sys::recv_dontwait(fd, &mut buf)?;
            if let Some(frame) = parse_managed_network_dhcpv4_frame(&buf[..n]) {
                return Ok(frame);
            }
        }
    }

    /// Go `DHCPv4Manager`: one server per bridge.
    pub struct DHCPv4Manager {
        servers: Mutex<HashMap<String, Arc<ManagedNetworkDHCPv4Server>>>,
    }

    impl Default for DHCPv4Manager {
        fn default() -> Self {
            Self::new()
        }
    }

    impl DHCPv4Manager {
        pub fn new() -> Self {
            DHCPv4Manager { servers: Mutex::new(HashMap::new()) }
        }

        fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<ManagedNetworkDHCPv4Server>>> {
            self.servers.lock().unwrap_or_else(|e| e.into_inner())
        }

        /// Starts the bridge's server, or applies config to it in place.
        pub fn ensure(&self, config: &DHCPv4Config) -> anyhow::Result<()> {
            let mut servers = self.lock();
            if let Some(server) = servers.get(&config.bridge).cloned() {
                let changed = server.update(config);
                drop(servers);
                if changed {
                    log_line(&format!(
                        "network service: dhcpv4 updated on {} {}",
                        config.bridge,
                        dhcpv4_config_log_suffix(config)
                    ));
                }
                return Ok(());
            }
            let server = ManagedNetworkDHCPv4Server::new(config.clone());
            servers.insert(config.bridge.clone(), server.clone());
            server.start();
            drop(servers);
            log_line(&format!("network service: dhcpv4 enabled on {} {}", config.bridge, dhcpv4_config_log_suffix(config)));
            Ok(())
        }

        pub fn delete(&self, bridge: &str) -> anyhow::Result<()> {
            let server = self.lock().remove(bridge);
            if let Some(server) = server {
                server.stop();
            }
            Ok(())
        }

        /// Each server's status; empty when there are none (Go nil).
        pub fn snapshot(&self) -> HashMap<String, DHCPv4RuntimeState> {
            let servers: Vec<(String, Arc<ManagedNetworkDHCPv4Server>)> =
                self.lock().iter().map(|(bridge, server)| (bridge.clone(), server.clone())).collect();
            servers.into_iter().map(|(bridge, server)| (bridge, server.snapshot_status())).collect()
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
