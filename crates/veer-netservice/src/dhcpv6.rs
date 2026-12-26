//! Port of internal/netservice/dhcpv6_linux.go: the DHCPv6 server that
//! hands a target interface its assigned /128 addresses.
//!
//! The wire format is portable; the socket and the server thread are
//! Linux-only, as in Go.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use veer_gocompat::fmt::quote;
use veer_sys::goip;

use crate::dhcpv4::{after, internet_checksum, throttle};
use crate::dhcpv4_helpers::parse_ip_literal;
use crate::packet::{
    build_untagged_packet_socket_filter, BpfInstruction, PacketSocketEqualityCheck, PACKET_SOCKET_ETHER_TYPE_OFFSET,
    PACKET_SOCKET_IPV6_NEXT_HEADER_OFFSET, PACKET_SOCKET_IPV6_UDP_DEST_PORT_OFFSET,
    PACKET_SOCKET_IPV6_UDP_SOURCE_PORT_OFFSET,
};
use crate::types::DHCPv6Config;

pub const DHCPV6_CLIENT_PORT: u16 = 546;
pub const DHCPV6_SERVER_PORT: u16 = 547;
pub const DHCPV6_MESSAGE_SOLICIT: u8 = 1;
pub const DHCPV6_MESSAGE_ADVERTISE: u8 = 2;
pub const DHCPV6_MESSAGE_REQUEST: u8 = 3;
pub const DHCPV6_MESSAGE_CONFIRM: u8 = 4;
pub const DHCPV6_MESSAGE_RENEW: u8 = 5;
pub const DHCPV6_MESSAGE_REBIND: u8 = 6;
pub const DHCPV6_MESSAGE_REPLY: u8 = 7;
pub const DHCPV6_OPTION_CLIENT_ID: u16 = 1;
pub const DHCPV6_OPTION_SERVER_ID: u16 = 2;
pub const DHCPV6_OPTION_IANA: u16 = 3;
pub const DHCPV6_OPTION_IAADDR: u16 = 5;
pub const DHCPV6_OPTION_DNS_SERVERS: u16 = 23;
pub(crate) const DHCPV6_DUID_TYPE_LL: u16 = 3;
pub(crate) const DHCPV6_HW_TYPE_ETHERNET: u16 = 1;
pub(crate) const DHCPV6_T1: Duration = Duration::from_secs(3600);
pub(crate) const DHCPV6_T2: Duration = Duration::from_secs(2 * 3600);
pub(crate) const DHCPV6_PREFERRED_LIFETIME: Duration = Duration::from_secs(4 * 3600);
pub(crate) const DHCPV6_VALID_LIFETIME: Duration = Duration::from_secs(24 * 3600);
pub(crate) const DHCPV6_TROUBLE_LOG_EVERY: Duration = Duration::from_secs(5 * 60);
pub(crate) const DHCPV6_MAX_DUID_LENGTH: usize = 128;
pub(crate) const DHCPV6_MAX_IAIDS: usize = 16;
pub(crate) const DHCPV6_MAX_MESSAGE_SIZE: usize = 1232;
pub(crate) const DHCPV6_MAX_REQUEST_SIZE: usize = 2048;
pub(crate) const IPV6_NEXT_HEADER_UDP: u8 = 17;

/// Go `DHCPv6AllServersAndRelays` (ff02::1:2).
pub const DHCPV6_ALL_SERVERS_AND_RELAYS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// A parsed DHCPv6 message (Go `parsedDHCPv6Message`, exported as
/// `DHCPv6Message`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DHCPv6Message {
    pub msg_type: u8,
    pub tx_id: [u8; 3],
    pub client_id: Vec<u8>,
    pub server_id: Vec<u8>,
    pub iaids: Vec<[u8; 4]>,
}

/// The listening socket's interface and identity (Go `ipv6DHCPv6State`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv6State {
    pub if_index: i32,
    pub if_name: String,
    pub mac: Vec<u8>,
    pub src_ip: Ipv6Addr,
    pub duid: Vec<u8>,
    pub config: DHCPv6Config,
}

/// A received DHCPv6 frame (Go `ipv6DHCPv6Frame`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv6Frame {
    pub src_mac: Vec<u8>,
    pub src_ip: Ipv6Addr,
    pub payload: Vec<u8>,
}

/// A reply ready to send on the target interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DHCPv6Reply {
    pub if_index: i32,
    pub dst_mac: Vec<u8>,
    pub frame: Vec<u8>,
}

/// Go `buildIPv6DHCPv6SocketFilter`: IPv6, UDP 546 -> 547 (no extension
/// headers).
pub(crate) fn build_ipv6_dhcpv6_socket_filter() -> Vec<BpfInstruction> {
    build_untagged_packet_socket_filter(&[
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_ETHER_TYPE_OFFSET, size: 2, value: 0x86dd },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_NEXT_HEADER_OFFSET, size: 1, value: IPV6_NEXT_HEADER_UDP.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_UDP_SOURCE_PORT_OFFSET, size: 2, value: DHCPV6_CLIENT_PORT.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_UDP_DEST_PORT_OFFSET, size: 2, value: DHCPV6_SERVER_PORT.into() },
    ])
}

/// Go `parseDHCPv6Message` (exported as `ParseDHCPv6Message`).
pub fn parse_dhcpv6_message(packet: &[u8]) -> anyhow::Result<DHCPv6Message> {
    if packet.len() < 4 {
        return Err(anyhow!("short dhcpv6 message"));
    }
    if packet.len() > DHCPV6_MAX_REQUEST_SIZE {
        return Err(anyhow!("dhcpv6 message too large: {}", packet.len()));
    }
    let mut msg = DHCPv6Message { msg_type: packet[0], tx_id: [packet[1], packet[2], packet[3]], ..Default::default() };
    let mut options = &packet[4..];
    let (mut seen_client_id, mut seen_server_id) = (false, false);
    while !options.is_empty() {
        if options.len() < 4 {
            return Err(anyhow!("truncated dhcpv6 option header"));
        }
        let code = u16::from_be_bytes([options[0], options[1]]);
        let length = usize::from(u16::from_be_bytes([options[2], options[3]]));
        options = &options[4..];
        if length > options.len() {
            return Err(anyhow!("invalid dhcpv6 option length"));
        }
        let (value, rest) = options.split_at(length);
        options = rest;
        let duid_ok = |seen: bool| !seen && !value.is_empty() && value.len() <= DHCPV6_MAX_DUID_LENGTH;
        match code {
            DHCPV6_OPTION_CLIENT_ID => {
                if !duid_ok(seen_client_id) {
                    return Err(anyhow!("invalid dhcpv6 client id"));
                }
                seen_client_id = true;
                msg.client_id = value.to_vec();
            }
            DHCPV6_OPTION_SERVER_ID => {
                if !duid_ok(seen_server_id) {
                    return Err(anyhow!("invalid dhcpv6 server id"));
                }
                seen_server_id = true;
                msg.server_id = value.to_vec();
            }
            DHCPV6_OPTION_IANA => {
                if value.len() < 12 {
                    return Err(anyhow!("invalid dhcpv6 IA_NA option length"));
                }
                let iaid = [value[0], value[1], value[2], value[3]];
                if msg.iaids.contains(&iaid) {
                    return Err(anyhow!("duplicate dhcpv6 IAID"));
                }
                if msg.iaids.len() >= DHCPV6_MAX_IAIDS {
                    return Err(anyhow!("too many dhcpv6 IA_NA options"));
                }
                msg.iaids.push(iaid);
            }
            _ => {}
        }
    }
    Ok(msg)
}

/// Go `parseIPv6DHCPv6Frame`: an IPv6/UDP 546 -> 547 frame to ff02::1:2
/// with consistent lengths, or none.
pub(crate) fn parse_ipv6_dhcpv6_frame(frame: &[u8]) -> Option<DHCPv6Frame> {
    if frame.len() < 14 + 40 + 8 + 4 || u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return None;
    }
    let ipv6_header = &frame[14..];
    if ipv6_header[0] >> 4 != 6 || ipv6_header[6] != IPV6_NEXT_HEADER_UDP {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([ipv6_header[4], ipv6_header[5]]));
    if payload_len < 8 + 4 || payload_len > ipv6_header.len() - 40 {
        return None;
    }
    let src_ip = ipv6_at(ipv6_header, 8);
    if ipv6_at(ipv6_header, 24) != DHCPV6_ALL_SERVERS_AND_RELAYS {
        return None;
    }
    let udp = &ipv6_header[40..40 + payload_len];
    if u16::from_be_bytes([udp[0], udp[1]]) != DHCPV6_CLIENT_PORT
        || u16::from_be_bytes([udp[2], udp[3]]) != DHCPV6_SERVER_PORT
    {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 + 4 || udp_len != udp.len() {
        return None;
    }
    Some(DHCPv6Frame { src_mac: frame[6..12].to_vec(), src_ip, payload: udp[8..].to_vec() })
}

fn ipv6_at(b: &[u8], at: usize) -> Ipv6Addr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&b[at..at + 16]);
    Ipv6Addr::from(octets)
}

/// Go `handleIPv6DHCPv6Message` up to the send: the reply for a request
/// from remote_ip/remote_mac, if any. neighbor_mac is the neighbour-table
/// lookup of the MAC fallback.
pub(crate) fn handle_ipv6_dhcpv6_message(
    state: &DHCPv6State,
    remote_ip: &IpAddr,
    remote_mac: &[u8],
    packet: &[u8],
    neighbor_mac: &dyn Fn(i32, &IpAddr) -> Option<Vec<u8>>,
) -> anyhow::Result<Option<DHCPv6Reply>> {
    let msg = parse_dhcpv6_message(packet)?;
    if msg.client_id.is_empty() || (!msg.server_id.is_empty() && msg.server_id != state.duid) {
        return Ok(None);
    }
    let response_type = match msg.msg_type {
        DHCPV6_MESSAGE_SOLICIT => DHCPV6_MESSAGE_ADVERTISE,
        DHCPV6_MESSAGE_REQUEST | DHCPV6_MESSAGE_CONFIRM | DHCPV6_MESSAGE_RENEW | DHCPV6_MESSAGE_REBIND => DHCPV6_MESSAGE_REPLY,
        _ => return Ok(None),
    };
    let reply = build_dhcpv6_response(state, &msg, response_type)?;
    let (dst_mac, frame) = prepare_ipv6_dhcpv6_reply(state, remote_ip, remote_mac, &msg.client_id, &reply, neighbor_mac)?;
    Ok(Some(DHCPv6Reply { if_index: state.if_index, dst_mac, frame }))
}

/// A Go `net.IP` that is a 16-byte, non-IPv4 address (`To16() != nil &&
/// To4() == nil`).
fn pure_ipv6(ip: &IpAddr) -> Option<Ipv6Addr> {
    match ip {
        IpAddr::V6(v6) if goip::to4(ip).is_none() => Some(*v6),
        _ => None,
    }
}

/// Go `buildDHCPv6Response`: SERVERID, CLIENTID, DNS servers, then one IA_NA
/// per requested IAID (or IAID 0) holding every configured address.
pub(crate) fn build_dhcpv6_response(state: &DHCPv6State, msg: &DHCPv6Message, response_type: u8) -> anyhow::Result<Vec<u8>> {
    if state.config.addresses.is_empty() {
        return Err(anyhow!("no assigned /128 address available"));
    }
    let duid_ok = |duid: &[u8]| !duid.is_empty() && duid.len() <= DHCPV6_MAX_DUID_LENGTH;
    if !duid_ok(&state.duid) || !duid_ok(&msg.client_id) {
        return Err(anyhow!("invalid dhcpv6 DUID length"));
    }
    if msg.iaids.len() > DHCPV6_MAX_IAIDS {
        return Err(anyhow!("too many dhcpv6 IA_NA options"));
    }
    let max = DHCPV6_MAX_MESSAGE_SIZE as i64;
    let mut out = vec![response_type, msg.tx_id[0], msg.tx_id[1], msg.tx_id[2]];
    append_dhcpv6_option(&mut out, DHCPV6_OPTION_SERVER_ID, &state.duid, max)?;
    append_dhcpv6_option(&mut out, DHCPV6_OPTION_CLIENT_ID, &msg.client_id, max)?;
    if !state.config.dns_servers.is_empty() {
        let mut dns_payload = Vec::with_capacity(state.config.dns_servers.len() * 16);
        for server in &state.config.dns_servers {
            let ip = goip::parse_ip(server)
                .and_then(|ip| pure_ipv6(&ip))
                .ok_or_else(|| anyhow!("invalid dhcpv6 DNS server {}", quote(server)))?;
            dns_payload.extend_from_slice(&ip.octets());
        }
        append_dhcpv6_option(&mut out, DHCPV6_OPTION_DNS_SERVERS, &dns_payload, max)?;
    }
    let iaids: &[[u8; 4]] = if msg.iaids.is_empty() { &[[0; 4]] } else { &msg.iaids };
    for iaid in iaids {
        let mut iana = Vec::with_capacity(12);
        iana.extend_from_slice(iaid);
        iana.extend_from_slice(&(DHCPV6_T1.as_secs() as u32).to_be_bytes());
        iana.extend_from_slice(&(DHCPV6_T2.as_secs() as u32).to_be_bytes());
        for address_text in &state.config.addresses {
            // Go accepts any 16-byte form here but an IPv4 one.
            let ip = parse_ip_literal(address_text)
                .filter(|ip| goip::to4(ip).is_none())
                .ok_or_else(|| anyhow!("invalid dhcpv6 address {}", quote(address_text)))?;
            let mut addr_option = Vec::with_capacity(24);
            addr_option.extend_from_slice(&goip::to16(&ip));
            addr_option.extend_from_slice(&(DHCPV6_PREFERRED_LIFETIME.as_secs() as u32).to_be_bytes());
            addr_option.extend_from_slice(&(DHCPV6_VALID_LIFETIME.as_secs() as u32).to_be_bytes());
            let max_iana_value_size = max - out.len() as i64 - 4;
            append_dhcpv6_option(&mut iana, DHCPV6_OPTION_IAADDR, &addr_option, max_iana_value_size)?;
        }
        append_dhcpv6_option(&mut out, DHCPV6_OPTION_IANA, &iana, max)?;
    }
    Ok(out)
}

/// Go `appendDHCPv6Option`: appends code/length/value if dst stays within
/// max_size.
pub(crate) fn append_dhcpv6_option(dst: &mut Vec<u8>, code: u16, value: &[u8], max_size: i64) -> anyhow::Result<()> {
    if value.len() > 0xffff {
        return Err(anyhow!("dhcpv6 option {} is too large: {}", code, value.len()));
    }
    let option_size = 4 + value.len() as i64;
    let len = dst.len() as i64;
    if max_size < 0 || len > max_size || option_size > max_size - len {
        return Err(anyhow!("dhcpv6 response exceeds {DHCPV6_MAX_MESSAGE_SIZE} bytes"));
    }
    dst.extend_from_slice(&code.to_be_bytes());
    dst.extend_from_slice(&(value.len() as u16).to_be_bytes());
    dst.extend_from_slice(value);
    Ok(())
}

/// Go `BuildDHCPv6Option`.
pub fn build_dhcpv6_option(code: u16, value: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + value.len());
    append_dhcpv6_option(&mut out, code, value, 4 + value.len() as i64)?;
    Ok(out)
}

/// Go `buildDHCPv6DUID` (exported as `BuildDHCPv6DUID`): DUID-LL (type 3,
/// hardware type 1) of mac.
pub fn build_dhcpv6_duid(mac: &[u8]) -> Vec<u8> {
    [&DHCPV6_DUID_TYPE_LL.to_be_bytes()[..], &DHCPV6_HW_TYPE_ETHERNET.to_be_bytes(), mac].concat()
}

/// Go `writeIPv6DHCPv6Reply` up to the send: the destination MAC and the
/// frame. The reply is unicast to the request's source.
pub(crate) fn prepare_ipv6_dhcpv6_reply(
    state: &DHCPv6State,
    remote_ip: &IpAddr,
    remote_mac: &[u8],
    client_id: &[u8],
    payload: &[u8],
    neighbor_mac: &dyn Fn(i32, &IpAddr) -> Option<Vec<u8>>,
) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let dst_ip = pure_ipv6(remote_ip)
        .ok_or_else(|| anyhow!("invalid dhcpv6 remote ip {}", quote(&goip::ip_string(remote_ip))))?;
    let dst_mac = resolve_ipv6_dhcpv6_remote_mac(state.if_index, &IpAddr::V6(dst_ip), remote_mac, client_id, neighbor_mac)?;
    let frame = build_ipv6_dhcpv6_reply_frame(state, dst_ip, &dst_mac, payload)?;
    Ok((dst_mac, frame))
}

/// Go `resolveIPv6DHCPv6RemoteMAC`: the frame's source MAC, else the
/// neighbour table, else the MAC inside a DUID-LLT/LL client ID.
pub(crate) fn resolve_ipv6_dhcpv6_remote_mac(
    if_index: i32,
    dst_ip: &IpAddr,
    remote_mac: &[u8],
    client_id: &[u8],
    neighbor_mac: &dyn Fn(i32, &IpAddr) -> Option<Vec<u8>>,
) -> anyhow::Result<Vec<u8>> {
    if remote_mac.len() >= 6 {
        return Ok(remote_mac.to_vec());
    }
    neighbor_mac(if_index, dst_ip)
        .filter(|hw| hw.len() >= 6)
        .or_else(|| parse_dhcpv6_client_hardware_addr(client_id).filter(|hw| hw.len() >= 6))
        .ok_or_else(|| anyhow!("unable to resolve dhcpv6 client mac for {}", goip::ip_string(dst_ip)))
}

/// Go `parseDHCPv6ClientHardwareAddr`: the link-layer address in a DUID-LLT
/// or DUID-LL of hardware type ethernet.
pub(crate) fn parse_dhcpv6_client_hardware_addr(client_id: &[u8]) -> Option<Vec<u8>> {
    if client_id.len() < 4 || u16::from_be_bytes([client_id[2], client_id[3]]) != DHCPV6_HW_TYPE_ETHERNET {
        return None;
    }
    let offset = match u16::from_be_bytes([client_id[0], client_id[1]]) {
        1 => 8,
        DHCPV6_DUID_TYPE_LL => 4,
        _ => return None,
    };
    (client_id.len() >= offset + 6).then(|| client_id[offset..].to_vec())
}

/// Go `buildIPv6DHCPv6ReplyFrame`: Ethernet, IPv6 (hop limit 64) and UDP
/// 547 -> 546 with checksum around payload.
pub(crate) fn build_ipv6_dhcpv6_reply_frame(
    state: &DHCPv6State,
    dst_ip: Ipv6Addr,
    dst_mac: &[u8],
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if state.mac.len() < 6 {
        return Err(anyhow!("interface {} has no usable ethernet address", quote(&state.if_name)));
    }
    if dst_mac.len() < 6 {
        return Err(anyhow!("invalid dhcpv6 destination mac for {}", goip::ipv6_string(&dst_ip)));
    }
    let src = state.src_ip;
    if goip::to4(&IpAddr::V6(src)).is_some() {
        return Err(anyhow!("invalid dhcpv6 source ip {}", quote(&goip::ip_string(&IpAddr::V6(src)))));
    }
    if goip::to4(&IpAddr::V6(dst_ip)).is_some() {
        return Err(anyhow!("invalid dhcpv6 destination ip {}", quote(&goip::ip_string(&IpAddr::V6(dst_ip)))));
    }
    let udp_len = 8 + payload.len();
    if udp_len > 0xffff {
        return Err(anyhow!("dhcpv6 payload too large: {}", payload.len()));
    }
    let mut frame = vec![0u8; 14 + 40 + udp_len];
    frame[0..6].copy_from_slice(&dst_mac[..6]);
    frame[6..12].copy_from_slice(&state.mac[..6]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let header = &mut frame[14..54];
    header[0] = 0x60;
    header[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    header[6] = IPV6_NEXT_HEADER_UDP;
    header[7] = 64;
    header[8..24].copy_from_slice(&src.octets());
    header[24..40].copy_from_slice(&dst_ip.octets());
    let udp = &mut frame[54..];
    udp[0..2].copy_from_slice(&DHCPV6_SERVER_PORT.to_be_bytes());
    udp[2..4].copy_from_slice(&DHCPV6_CLIENT_PORT.to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = udp_checksum_ipv6(&src, &dst_ip, udp);
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());
    Ok(frame)
}

/// Go `udpChecksumIPv6Reply`: over the IPv6 pseudo header; zero is sent as
/// 0xffff.
pub(crate) fn udp_checksum_ipv6(src: &Ipv6Addr, dst: &Ipv6Addr, udp: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + udp.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, IPV6_NEXT_HEADER_UDP]);
    buf.extend_from_slice(udp);
    match internet_checksum(&buf) {
        0 => 0xffff,
        checksum => checksum,
    }
}

// ---------------------------------------------------------------- server

pub(crate) struct DHCPv6ServerState {
    pub config: DHCPv6Config,
    pub current_fd: Option<i32>,
    pub listening_since: Option<Instant>,
    pub last_issue_text: String,
    pub last_issue_at: Option<Instant>,
    pub last_issue_log_at: Option<Instant>,
    pub last_seen_text: String,
    pub last_seen_at: Option<Instant>,
    pub last_seen_log_at: Option<Instant>,
    pub reply_total: u64,
    pub last_reply_at: Option<Instant>,
}

/// Go `ipv6DHCPv6RuntimeState`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IPv6DHCPv6RuntimeState {
    pub status: String,
    pub detail: String,
    pub reply_count: u64,
}

/// Go `ipv6DHCPv6Server`.
pub(crate) struct IPv6DHCPv6Server {
    pub(crate) state: Mutex<DHCPv6ServerState>,
    #[cfg(target_os = "linux")]
    pub(crate) runner: crate::runner::Runner,
}

impl IPv6DHCPv6Server {
    pub(crate) fn new(config: &DHCPv6Config) -> Self {
        IPv6DHCPv6Server {
            state: Mutex::new(DHCPv6ServerState {
                config: config.clone(),
                current_fd: None,
                listening_since: None,
                last_issue_text: String::new(),
                last_issue_at: None,
                last_issue_log_at: None,
                last_seen_text: String::new(),
                last_seen_at: None,
                last_seen_log_at: None,
                reply_total: 0,
                last_reply_at: None,
            }),
            #[cfg(target_os = "linux")]
            runner: crate::runner::Runner::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, DHCPv6ServerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Go `update`; false when nothing changed.
    pub(crate) fn update(&self, config: &DHCPv6Config) -> bool {
        let mut state = self.lock();
        if state.config == *config {
            return false;
        }
        state.config = config.clone();
        true
    }

    pub(crate) fn snapshot(&self) -> DHCPv6Config {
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
        let (should_log, target) = {
            let mut state = self.lock();
            state.last_issue_text = text.to_string();
            state.last_issue_at = Some(now);
            (throttle(&mut state.last_issue_log_at, now, DHCPV6_TROUBLE_LOG_EVERY), state.config.target_interface.clone())
        };
        if should_log {
            veer_gocompat::log::printf!("ipv6 assignment dhcpv6 on {target}: {text}");
        }
    }

    pub(crate) fn log_seen_message(&self, text: &str) {
        let now = Instant::now();
        let (should_log, target) = {
            let mut state = self.lock();
            state.last_seen_text = text.to_string();
            state.last_seen_at = Some(now);
            (throttle(&mut state.last_seen_log_at, now, Duration::from_secs(1)), state.config.target_interface.clone())
        };
        if should_log {
            veer_gocompat::log::printf!("ipv6 assignment dhcpv6 on {target}: {text}");
        }
    }

    /// Go `snapshotStatus`.
    pub(crate) fn snapshot_status(&self) -> IPv6DHCPv6RuntimeState {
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
        } else if state.current_fd.is_some() {
            ("running", format!("dhcpv6 listener active (replies={reply_count})"))
        } else {
            ("draining", "waiting for dhcpv6 listener".to_string())
        };
        IPv6DHCPv6RuntimeState { status: status.into(), detail, reply_count }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::iface_events::{interface_reopen_delay, InterfaceCheckGate, InterfaceWatch};
    use crate::packet::{open_packet_listener_socket, resolve_ipv6_control_identity};
    use crate::router_advertisement::is_link_gone_or_down_error;
    use crate::{iface_lookup, sys};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::Arc;
    use veer_sys::netlink::{errno_is, Errno, AF_INET6};

    impl IPv6DHCPv6Server {
        pub(crate) fn start(self: &Arc<Self>) {
            let server = self.clone();
            self.runner.spawn("dhcpv6", move || server.run());
        }

        pub(crate) fn stop(&self) {
            self.runner.stop();
        }

        fn run(&self) {
            let watch = InterfaceWatch::new();
            let mut failures = 0u32;
            while !self.runner.stop.is_stopped() {
                let config = self.snapshot();
                let (state, fd) = match open_ipv6_dhcpv6_socket(&config) {
                    Ok(opened) => opened,
                    Err(err) => {
                        if is_link_gone_or_down_error(&err) {
                            self.note_issue(&format!("open socket: {err:#}"));
                        } else {
                            self.log_issue(&format!("open socket: {err:#}"));
                        }
                        failures = failures.saturating_add(1);
                        if self.runner.wait_reopen(&watch, interface_reopen_delay(failures)) {
                            return;
                        }
                        continue;
                    }
                };
                failures = 0;
                {
                    let mut guard = self.lock();
                    guard.current_fd = Some(fd.as_raw_fd());
                    guard.listening_since = Some(Instant::now());
                }
                self.serve(state, &fd, &watch);
                self.lock().current_fd = None;
                drop(fd);
            }
        }

        fn serve(&self, mut state: DHCPv6State, fd: &OwnedFd, watch: &InterfaceWatch) {
            let raw = fd.as_raw_fd();
            let mut interfaces = InterfaceCheckGate::default();
            while !self.runner.stop.is_stopped() {
                let timeout = interfaces.wait_timeout(Instant::now());
                let result = match self.runner.wake.wait_readable_or_interface_change(raw, watch, timeout) {
                    Ok((_, true)) => return,
                    Ok((false, false)) => Err(anyhow::Error::new(Errno(libc::EAGAIN))),
                    Ok((true, false)) => read_ipv6_dhcpv6_frame(raw),
                    Err(err) => Err(err),
                };
                let frame = match result {
                    Ok(Some(frame)) => frame,
                    Ok(None) => continue,
                    Err(err) if errno_is(&err, libc::EINTR) => continue,
                    Err(err) if errno_is(&err, libc::EAGAIN) => {
                        if interfaces.run(Instant::now(), || dhcpv6_socket_needs_reopen(&state)) {
                            return;
                        }
                        continue;
                    }
                    Err(err) => {
                        if is_link_gone_or_down_error(&err) {
                            // The interface went down or away, as a guest's
                            // tap does when the guest stops; the socket is
                            // reopened once it is back. Expected, so not logged.
                            self.note_issue(&format!("read: {err:#}"));
                        } else {
                            self.log_issue(&format!("read: {err:#}"));
                        }
                        return;
                    }
                };
                state.config = self.snapshot();
                self.log_seen_message(&format!("recv from {}", goip::ip_string(&IpAddr::V6(frame.src_ip))));
                let sent = handle_ipv6_dhcpv6_message(
                    &state,
                    &IpAddr::V6(frame.src_ip),
                    &frame.src_mac,
                    &frame.payload,
                    &lookup_ipv6_dhcpv6_neighbor_mac,
                )
                .and_then(|reply| match reply {
                    Some(reply) => {
                        sys::send_packet_frame(libc::ETH_P_IPV6 as u16, reply.if_index, &reply.dst_mac, &reply.frame)?;
                        Ok(true)
                    }
                    None => Ok(false),
                });
                match sent {
                    Ok(true) => {
                        let mut guard = self.lock();
                        guard.reply_total += 1;
                        guard.last_reply_at = Some(Instant::now());
                    }
                    Ok(false) => {}
                    Err(err) => self.log_issue(&format!("{err:#}")),
                }
            }
        }
    }

    /// Go `openIPv6DHCPv6Socket`.
    fn open_ipv6_dhcpv6_socket(config: &DHCPv6Config) -> anyhow::Result<(DHCPv6State, OwnedFd)> {
        let (iface, fd) =
            open_packet_listener_socket(&config.target_interface, Duration::from_secs(2), &build_ipv6_dhcpv6_socket_filter())?;
        let identity = resolve_ipv6_control_identity(&config.target_interface)?;
        let state = DHCPv6State {
            if_index: iface.index,
            if_name: iface.name,
            duid: build_dhcpv6_duid(&identity.source_mac),
            mac: identity.source_mac,
            src_ip: identity.source_ip,
            config: config.clone(),
        };
        Ok((state, fd))
    }

    /// Go `dhcpv6SocketNeedsReopen`.
    fn dhcpv6_socket_needs_reopen(state: &DHCPv6State) -> bool {
        if state.if_name.is_empty() {
            return false;
        }
        match iface_lookup::interface_by_name(&state.if_name) {
            Ok(iface) if iface.index > 0 => iface.index != state.if_index,
            _ => true,
        }
    }

    /// Go `readIPv6DHCPv6Frame`: the next DHCPv6 frame without blocking. None
    /// when the first READ_ATTEMPTS were something else: the server looks
    /// whether it is to stop.
    fn read_ipv6_dhcpv6_frame(fd: i32) -> anyhow::Result<Option<DHCPv6Frame>> {
        let mut buf = vec![0u8; DHCPV6_MAX_REQUEST_SIZE];
        for _ in 0..sys::READ_ATTEMPTS {
            let n = sys::recv_dontwait(fd, &mut buf)?;
            if let Some(frame) = parse_ipv6_dhcpv6_frame(&buf[..n]) {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    /// Go `lookupIPv6DHCPv6NeighborMAC`.
    fn lookup_ipv6_dhcpv6_neighbor_mac(if_index: i32, dst_ip: &IpAddr) -> Option<Vec<u8>> {
        let neighbors = veer_sys::nlretry::neigh_list(if_index, AF_INET6).ok()?;
        neighbors.into_iter().find_map(|neigh| {
            let ip = neigh.ip?;
            let hw = neigh.hardware_addr?;
            (goip::ip_equal(&ip, dst_ip) && hw.len() >= 6).then_some(hw)
        })
    }
}
