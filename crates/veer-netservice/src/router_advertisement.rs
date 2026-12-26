//! Port of internal/netservice/router_advertisement_linux.go: router
//! advertisements on a target interface, unsolicited every 30 s and in
//! answer to router solicitations.
//!
//! The wire format, the prefix lifetimes and the stale-prefix bookkeeping
//! are portable; the sockets and the threads are Linux-only, as in Go.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use anyhow::anyhow;
use veer_gocompat::fmt::quote;
use veer_sys::goip;

use crate::dhcpv4::{after, throttle};
use crate::packet::{
    build_untagged_packet_socket_filter, BpfInstruction, PacketSocketEqualityCheck, PACKET_SOCKET_ETHER_TYPE_OFFSET,
    PACKET_SOCKET_IPV6_HOP_LIMIT_OFFSET, PACKET_SOCKET_IPV6_ICMP_TYPE_OFFSET, PACKET_SOCKET_IPV6_NEXT_HEADER_OFFSET,
};
use crate::types::RAConfig;

pub const IPV6_RA_HOP_LIMIT: u8 = 255;
pub(crate) const IPV6_RA_CUR_HOP_LIMIT: u8 = 64;
pub(crate) const IPV6_RA_ROUTER_LIFETIME: Duration = Duration::from_secs(1800);
/// RFC 9096's ND_VALID_LIMIT and ND_PREFERRED_LIMIT: short enough that hosts
/// drop a prefix that stopped routing soon even if they never hear it
/// deprecated, refreshed by every advertisement, and further capped by what
/// is left of the delegation (`RAConfig::prefix_lifetimes`).
pub(crate) const IPV6_RA_VALID_LIFETIME: Duration = Duration::from_secs(5400);
pub(crate) const IPV6_RA_PREFERRED_LIFETIME: Duration = Duration::from_secs(2700);
pub(crate) const IPV6_RDNSS_LIFETIME: Duration = IPV6_RA_ROUTER_LIFETIME;
pub(crate) const IPV6_RA_ADVERTISEMENT_PERIOD: Duration = Duration::from_secs(30);
pub(crate) const IPV6_RA_MIN_SOLICITED_INTERVAL: Duration = Duration::from_secs(3);
pub(crate) const IPV6_RA_TROUBLE_LOG_EVERY: Duration = Duration::from_secs(5 * 60);
pub(crate) const IPV6_RA_MAX_RDNSS_SERVERS: usize = 8;
/// A prefix the interface stops advertising is advertised with zero
/// lifetimes (RFC 9096) for this long, so hosts that hear an RA deprecate
/// their address in it. Versions up to v0.4.1 advertised a 4 h preferred
/// lifetime, which this covers.
pub(crate) const IPV6_RA_STALE_PREFIX_RETENTION: Duration = Duration::from_secs(4 * 3600);
pub(crate) const IPV6_RA_MAX_STALE_PREFIXES: usize = 16;
/// How often an advertiser that stops for good says so (RFC 4861's
/// MAX_FINAL_RTR_ADVERTISEMENTS), and how far apart: whoever stops it waits.
pub(crate) const IPV6_RA_FINAL_COUNT: usize = 3;
pub(crate) const IPV6_RA_FINAL_INTERVAL: Duration = Duration::from_millis(10);
pub(crate) const IPV6_NEXT_HEADER_ICMPV6: u8 = 58;
pub(crate) const ICMPV6_TYPE_ROUTER_SOLICIT: u8 = 133;
pub(crate) const ICMPV6_TYPE_ROUTER_ADVERTISEMENT: u8 = 134;
pub(crate) const IPV6_ALL_NODES_LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub(crate) const IPV6_ALL_NODES_MAC: [u8; 6] = [0x33, 0x33, 0x00, 0x00, 0x00, 0x01];

/// Go `ipv6RAPrefixLifetimes`: the valid and preferred lifetimes to
/// advertise for prefix at now: the advertiser's limits, cut to what is
/// left of the delegation's own lifetimes.
pub(crate) fn ipv6_ra_prefix_lifetimes(config: &RAConfig, prefix: &str, now: SystemTime) -> (Duration, Duration) {
    let (mut valid, mut preferred) = (IPV6_RA_VALID_LIFETIME, IPV6_RA_PREFERRED_LIFETIME);
    if let Some(limit) = config.prefix_lifetimes.get(prefix) {
        valid = cap_ipv6_ra_lifetime(valid, limit.valid_until, now);
        preferred = cap_ipv6_ra_lifetime(preferred, limit.preferred_until, now);
    }
    (valid, preferred.min(valid))
}

/// Go `capIPv6RALifetime`: lifetime, at most the whole seconds left until
/// `until` (none: no limit), never negative.
pub(crate) fn cap_ipv6_ra_lifetime(lifetime: Duration, until: Option<SystemTime>, now: SystemTime) -> Duration {
    match until {
        None => lifetime,
        Some(until) => {
            let left = until.duration_since(now).map(|d| Duration::from_secs(d.as_secs())).unwrap_or(Duration::ZERO);
            lifetime.min(left)
        }
    }
}

/// Go `canonicalIPv6RAPrefix`: the network of an IPv6 CIDR in Go's text
/// form, the key of the stale set.
pub(crate) fn canonical_ipv6_ra_prefix(text: &str) -> Option<String> {
    let (_, prefix) = goip::parse_cidr(text.trim()).ok()?;
    if goip::to4(&prefix.ip).is_some() {
        return None;
    }
    Some(prefix.to_string())
}

/// Go `retireIPv6RAPrefixes`: the stale set after an interface went from
/// advertising previous to advertising current. Expired and re-advertised
/// prefixes leave it, prefixes no longer advertised join it; at most 16 are
/// kept, the soonest to expire dropped first.
pub(crate) fn retire_ipv6_ra_prefixes(
    stale: Option<&HashMap<String, Instant>>,
    previous: &[String],
    current: &[String],
    now: Instant,
) -> HashMap<String, Instant> {
    let keys = |prefixes: &[String]| prefixes.iter().filter_map(|prefix| canonical_ipv6_ra_prefix(prefix)).collect();
    retire(stale, keys(previous), keys(current), IPV6_RA_STALE_PREFIX_RETENTION, IPV6_RA_MAX_STALE_PREFIXES, now)
}

/// The same for the DNS servers: hosts keep one for as long as the last
/// advertisement that named it said.
pub(crate) fn retire_ipv6_ra_dns_servers(
    stale: Option<&HashMap<String, Instant>>,
    previous: &[String],
    current: &[String],
    now: Instant,
) -> HashMap<String, Instant> {
    let keys = |servers: &[String]| {
        advertised_dns_servers(servers).iter().filter_map(|server| goip::parse_ip(server)).map(|ip| goip::ip_string(&ip)).collect()
    };
    retire(stale, keys(previous), keys(current), IPV6_RDNSS_LIFETIME, IPV6_RA_MAX_RDNSS_SERVERS, now)
}

/// Several assignments on one interface may bring more servers than one
/// option carries; the first ones go out.
fn advertised_dns_servers(servers: &[String]) -> &[String] {
    &servers[..servers.len().min(IPV6_RA_MAX_RDNSS_SERVERS)]
}

fn retire(
    stale: Option<&HashMap<String, Instant>>,
    previous: Vec<String>,
    advertised: Vec<String>,
    retention: Duration,
    limit: usize,
    now: Instant,
) -> HashMap<String, Instant> {
    let mut out: HashMap<String, Instant> = stale
        .into_iter()
        .flatten()
        .filter(|(key, until)| !advertised.contains(*key) && now < **until)
        .map(|(key, until)| (key.clone(), *until))
        .collect();
    for key in previous {
        if !advertised.contains(&key) {
            out.insert(key, now + retention);
        }
    }
    while out.len() > limit {
        let oldest = out.iter().min_by(|a, b| (a.1, a.0).cmp(&(b.1, b.0))).map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            out.remove(&oldest);
        }
    }
    out
}

/// What an interface no longer advertises, each with the time until which
/// advertisements still take it back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Stale {
    pub prefixes: HashMap<String, Instant>,
    pub dns_servers: HashMap<String, Instant>,
}

impl Stale {
    /// After the interface went from advertising `previous` to `current`.
    pub(crate) fn retire(&self, previous: &RAConfig, current: &RAConfig, now: Instant) -> Stale {
        Stale {
            prefixes: retire_ipv6_ra_prefixes(Some(&self.prefixes), &previous.prefixes, &current.prefixes, now),
            dns_servers: retire_ipv6_ra_dns_servers(Some(&self.dns_servers), &previous.dns_servers, &current.dns_servers, now),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.prefixes.is_empty() && self.dns_servers.is_empty()
    }
}

/// Go `isIPv6RouterSolicitationFrame`: ICMPv6 type 133 code 0 with hop
/// limit 255 and no extension headers.
pub(crate) fn is_ipv6_router_solicitation_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 + 40 + 8 || u16::from_be_bytes([frame[12], frame[13]]) != 0x86dd {
        return false;
    }
    let header = &frame[14..];
    if header[0] >> 4 != 6 || header[6] != IPV6_NEXT_HEADER_ICMPV6 || header[7] != IPV6_RA_HOP_LIMIT {
        return false;
    }
    let payload_len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    if payload_len < 8 || payload_len > header.len() - 40 {
        return false;
    }
    let icmp = &header[40..40 + payload_len];
    icmp[0] == ICMPV6_TYPE_ROUTER_SOLICIT && icmp[1] == 0
}

/// Go `buildIPv6RouterSolicitationSocketFilter`.
pub(crate) fn build_ipv6_router_solicitation_socket_filter() -> Vec<BpfInstruction> {
    build_untagged_packet_socket_filter(&[
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_ETHER_TYPE_OFFSET, size: 2, value: 0x86dd },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_NEXT_HEADER_OFFSET, size: 1, value: IPV6_NEXT_HEADER_ICMPV6.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_HOP_LIMIT_OFFSET, size: 1, value: IPV6_RA_HOP_LIMIT.into() },
        PacketSocketEqualityCheck { offset: PACKET_SOCKET_IPV6_ICMP_TYPE_OFFSET, size: 1, value: ICMPV6_TYPE_ROUTER_SOLICIT.into() },
    ])
}

/// What an advertisement goes out with (Go
/// `ipv6RouterAdvertisementState`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IPv6RouterAdvertisementState {
    pub if_index: i32,
    pub if_name: String,
    pub mtu: i32,
    pub mac: Vec<u8>,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub config: RAConfig,
    /// Prefixes to deprecate and DNS servers to take back (zero lifetimes).
    pub deprecated: Vec<String>,
    pub retired_dns_servers: Vec<String>,
    /// The last advertisement of an advertiser that stops for good: this is
    /// no router any more, and all it advertised is taken back.
    pub last: bool,
    /// When the advertisement is built, for the lifetimes that count down.
    pub now: SystemTime,
}

/// Go `newIPv6RouterAdvertisementState`: what an advertisement of config
/// goes out with on iface: all of config plus the interface's identity.
pub(crate) fn new_ipv6_router_advertisement_state(
    iface: &crate::types::NetInterface,
    identity: &crate::packet::IPv6ControlIdentity,
    config: &RAConfig,
    now: SystemTime,
) -> IPv6RouterAdvertisementState {
    IPv6RouterAdvertisementState {
        if_index: iface.index,
        if_name: iface.name.clone(),
        mtu: iface.mtu,
        mac: identity.source_mac.clone(),
        src_ip: identity.source_ip,
        dst_ip: IPV6_ALL_NODES_LINK_LOCAL,
        config: config.clone(),
        deprecated: Vec::new(),
        retired_dns_servers: Vec::new(),
        last: false,
        now,
    }
}

/// Go `buildIPv6RouterAdvertisementPayload`: the ICMPv6 message with its
/// checksum. Options: PIOs, PIOs of deprecated prefixes, RIOs, RDNSS,
/// source link-layer address, MTU.
pub(crate) fn build_ipv6_router_advertisement_payload(state: &IPv6RouterAdvertisementState) -> anyhow::Result<Vec<u8>> {
    let left = |lifetime: Duration| if state.last { Duration::ZERO } else { lifetime };
    let mut body = vec![0u8; 12];
    body[0] = IPV6_RA_CUR_HOP_LIMIT;
    if state.config.managed {
        body[1] |= 0x80;
    }
    body[2..4].copy_from_slice(&(left(IPV6_RA_ROUTER_LIFETIME).as_secs() as u16).to_be_bytes());
    for prefix_text in &state.config.prefixes {
        let (_, prefix) =
            goip::parse_cidr(prefix_text).map_err(|_| anyhow!("invalid router advertisement prefix {}", quote(prefix_text)))?;
        if prefix.size() != (64, 128) {
            return Err(anyhow!("router advertisements require /64 prefixes, got {}", quote(prefix_text)));
        }
        let (valid, preferred) = ipv6_ra_prefix_lifetimes(&state.config, prefix_text, state.now);
        body.extend(build_ipv6_prefix_info_option(&prefix.ip, left(valid), left(preferred)));
    }
    for prefix_text in &state.deprecated {
        // A valid lifetime of 0 only shortens a host's longer remaining one
        // to two hours (RFC 4862 5.5.3); the preferred lifetime of 0 takes
        // effect at once.
        match goip::parse_cidr(prefix_text) {
            Ok((_, prefix)) if prefix.size() == (64, 128) => {
                body.extend(build_ipv6_prefix_info_option(&prefix.ip, Duration::ZERO, Duration::ZERO));
            }
            _ => {}
        }
    }
    for route_text in &state.config.routes {
        let (_, route) =
            goip::parse_cidr(route_text).map_err(|_| anyhow!("invalid router advertisement route {}", quote(route_text)))?;
        body.extend(build_ipv6_route_info_option(&route, left(IPV6_RA_ROUTER_LIFETIME)));
    }
    if !state.config.dns_servers.is_empty() {
        body.extend(build_ipv6_rdnss_option(advertised_dns_servers(&state.config.dns_servers), left(IPV6_RDNSS_LIFETIME))?);
    }
    if !state.retired_dns_servers.is_empty() {
        body.extend(build_ipv6_rdnss_option(&state.retired_dns_servers, Duration::ZERO)?);
    }
    if state.mac.len() >= 6 {
        body.extend(build_ipv6_source_lla_option(&state.mac));
    }
    if state.mtu > 0 {
        body.extend(build_ipv6_mtu_option(state.mtu));
    }
    let mut message = vec![ICMPV6_TYPE_ROUTER_ADVERTISEMENT, 0, 0, 0];
    message.extend_from_slice(&body);
    let checksum = icmpv6_checksum(&state.src_ip, &state.dst_ip, &message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(message)
}

/// The ICMPv6 checksum over the IPv6 pseudo header (Go
/// `icmp.Message.Marshal` with `icmp.IPv6PseudoHeader`; unlike UDP, a zero
/// checksum stays zero).
pub(crate) fn icmpv6_checksum(src: &Ipv6Addr, dst: &Ipv6Addr, message: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + message.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(message.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, IPV6_NEXT_HEADER_ICMPV6]);
    buf.extend_from_slice(message);
    crate::dhcpv4::internet_checksum(&buf)
}

/// Go `buildIPv6RouterAdvertisementFrame`: Ethernet to 33:33:00:00:00:01 and
/// the IPv6 header (hop limit 255) around payload.
pub(crate) fn build_ipv6_router_advertisement_frame(state: &IPv6RouterAdvertisementState, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    if state.mac.len() < 6 {
        return Err(anyhow!("interface {} has no usable ethernet address", quote(&state.if_name)));
    }
    if payload.len() > 0xffff {
        return Err(anyhow!("router advertisement payload too large: {}", payload.len()));
    }
    let mut frame = Vec::with_capacity(14 + 40 + payload.len());
    frame.extend_from_slice(&IPV6_ALL_NODES_MAC);
    frame.extend_from_slice(&state.mac[..6]);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&[IPV6_NEXT_HEADER_ICMPV6, IPV6_RA_HOP_LIMIT]);
    frame.extend_from_slice(&state.src_ip.octets());
    frame.extend_from_slice(&state.dst_ip.octets());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Go `buildIPv6PrefixInfoOption`: a PIO (on-link, autonomous) for the /64
/// at network.
pub(crate) fn build_ipv6_prefix_info_option(network: &IpAddr, valid: Duration, preferred: Duration) -> Vec<u8> {
    let mut option = vec![0u8; 32];
    option[0] = 3;
    option[1] = 4;
    option[2] = 64;
    option[3] = 0xc0;
    option[4..8].copy_from_slice(&(valid.as_secs() as u32).to_be_bytes());
    option[8..12].copy_from_slice(&(preferred.as_secs() as u32).to_be_bytes());
    option[16..32].copy_from_slice(&goip::to16(network));
    option
}

/// Go `buildIPv6RouteInfoOption`: an RIO (type 24) with the prefix in 0, 8
/// or 16 bytes; nothing for a non-IPv6 network.
pub(crate) fn build_ipv6_route_info_option(prefix: &goip::IpNet, lifetime: Duration) -> Vec<u8> {
    let (ones, bits) = prefix.size();
    if bits != 128 {
        return Vec::new();
    }
    let prefix_bytes = match ones {
        0 => 0,
        1..=64 => 8,
        _ => 16,
    };
    let mut option = vec![0u8; 8 + prefix_bytes];
    option[0] = 24;
    option[1] = ((8 + prefix_bytes) / 8) as u8;
    option[2] = ones as u8;
    option[4..8].copy_from_slice(&(lifetime.as_secs() as u32).to_be_bytes());
    option[8..].copy_from_slice(&goip::to16(&prefix.ip)[..prefix_bytes]);
    option
}

/// Go `buildIPv6RDNSSOption`: RDNSS (type 25) with up to 8 servers.
pub(crate) fn build_ipv6_rdnss_option(servers: &[String], lifetime: Duration) -> anyhow::Result<Vec<u8>> {
    if servers.is_empty() {
        return Ok(Vec::new());
    }
    if servers.len() > IPV6_RA_MAX_RDNSS_SERVERS {
        return Err(anyhow!("router advertisement cannot contain more than {IPV6_RA_MAX_RDNSS_SERVERS} DNS servers"));
    }
    let mut option = vec![0u8; 8];
    option[0] = 25;
    option[1] = ((8 + 16 * servers.len()) / 8) as u8;
    option[4..8].copy_from_slice(&(lifetime.as_secs() as u32).to_be_bytes());
    for server in servers {
        match goip::parse_ip(server) {
            Some(ip @ IpAddr::V6(v6)) if goip::to4(&ip).is_none() => option.extend_from_slice(&v6.octets()),
            _ => return Err(anyhow!("invalid router advertisement DNS server {}", quote(server))),
        }
    }
    Ok(option)
}

/// Go `buildIPv6SourceLLAOption` (exported as `BuildIPv6SourceLLAOption`):
/// the source link-layer address option with the first 6 bytes of mac.
pub fn build_ipv6_source_lla_option(mac: &[u8]) -> Vec<u8> {
    let mut option = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
    let n = mac.len().min(6);
    option[2..2 + n].copy_from_slice(&mac[..n]);
    option
}

/// Go `buildIPv6MTUOption`.
pub(crate) fn build_ipv6_mtu_option(mtu: i32) -> Vec<u8> {
    let mut option = vec![5u8, 1, 0, 0, 0, 0, 0, 0];
    option[4..8].copy_from_slice(&(mtu as u32).to_be_bytes());
    option
}

// ---------------------------------------------------------------- advertiser

pub(crate) struct AdvertiserState {
    pub config: RAConfig,
    /// What this interface no longer has.
    pub stale: Stale,
    pub current_rs_fd: Option<i32>,
    pub rs_listening_since: Option<Instant>,
    pub last_issue_text: String,
    pub last_issue_at: Option<Instant>,
    pub last_issue_log_at: Option<Instant>,
    pub last_rs_issue: String,
    pub last_rs_issue_at: Option<Instant>,
    pub last_rs_issue_log_at: Option<Instant>,
    pub last_rs_seen_at: Option<Instant>,
    pub last_rs_seen_log_at: Option<Instant>,
    pub rs_send_pending: bool,
    pub send_count: u64,
    pub last_send_at: Option<Instant>,
    pub last_send_attempt: Option<Instant>,
}

/// Go's wakeCh and rsWakeCh (buffered, capacity 1) and stopCh for the
/// advertiser's send loop.
#[derive(Default)]
pub(crate) struct Signals {
    pub wake: bool,
    pub rs_wake: bool,
    pub stop: bool,
    /// With `stop`: say so on the way out.
    pub withdraw: bool,
}

/// Go `ipv6RouterAdvertisementRuntimeState`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct IPv6RouterAdvertisementRuntimeState {
    pub status: String,
    pub detail: String,
    pub send_count: u64,
}

/// Go `ipv6RouterAdvertiser`.
pub(crate) struct IPv6RouterAdvertiser {
    pub(crate) state: Mutex<AdvertiserState>,
    pub(crate) signals: Mutex<Signals>,
    pub(crate) signal_cv: Condvar,
    #[cfg(target_os = "linux")]
    pub(crate) runner: crate::runner::Runner,
}

impl IPv6RouterAdvertiser {
    pub(crate) fn new(config: &RAConfig) -> Self {
        IPv6RouterAdvertiser {
            state: Mutex::new(AdvertiserState {
                config: config.clone(),
                stale: Stale::default(),
                current_rs_fd: None,
                rs_listening_since: None,
                last_issue_text: String::new(),
                last_issue_at: None,
                last_issue_log_at: None,
                last_rs_issue: String::new(),
                last_rs_issue_at: None,
                last_rs_issue_log_at: None,
                last_rs_seen_at: None,
                last_rs_seen_log_at: None,
                rs_send_pending: false,
                send_count: 0,
                last_send_at: None,
                last_send_attempt: None,
            }),
            signals: Mutex::new(Signals::default()),
            signal_cv: Condvar::new(),
            #[cfg(target_os = "linux")]
            runner: crate::runner::Runner::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, AdvertiserState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn signals(&self) -> MutexGuard<'_, Signals> {
        self.signals.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn snapshot(&self) -> RAConfig {
        self.lock().config.clone()
    }

    /// Go `update`: applies config; a change retires what is no longer
    /// advertised and triggers an advertisement at once.
    pub(crate) fn update(&self, config: &RAConfig) -> bool {
        {
            let mut state = self.lock();
            if state.config == *config {
                return false;
            }
            state.stale = state.stale.retire(&state.config, config, Instant::now());
            state.config = config.clone();
        }
        self.trigger();
        true
    }

    /// Go `adoptStalePrefixes`: takes over what an earlier advertiser on the
    /// same interface stopped with.
    pub(crate) fn adopt_stale(&self, stale: &Stale, now: Instant) {
        let mut state = self.lock();
        state.stale = stale.retire(&RAConfig::default(), &state.config, now);
    }

    /// Go `stalePrefixesOnStop`: what the next advertiser on this interface
    /// must take back: everything this one advertised or still takes back.
    pub(crate) fn stale_on_stop(&self, now: Instant) -> Stale {
        let state = self.lock();
        state.stale.retire(&state.config, &RAConfig::default(), now)
    }

    /// Go `deprecatedPrefixes`: the stale prefixes still to deprecate, sorted.
    pub(crate) fn deprecated_prefixes(&self, now: Instant) -> Vec<String> {
        still_stale(&self.lock().stale.prefixes, now)
    }

    /// The DNS servers still to take back, sorted.
    pub(crate) fn retired_dns_servers(&self, now: Instant) -> Vec<String> {
        still_stale(&self.lock().stale.dns_servers, now)
    }

    /// Go `trigger`: an advertisement at once (coalesced).
    pub(crate) fn trigger(&self) {
        self.signals().wake = true;
        self.signal_cv.notify_all();
    }

    /// Go `triggerRouterSolicitation`: queues an answer to a solicitation
    /// unless one is pending.
    pub(crate) fn trigger_router_solicitation(&self) -> bool {
        {
            let mut state = self.lock();
            if state.rs_send_pending {
                return false;
            }
            state.rs_send_pending = true;
        }
        let queued = {
            let mut signals = self.signals();
            !std::mem::replace(&mut signals.rs_wake, true)
        };
        if !queued {
            self.clear_router_solicitation_pending();
            return false;
        }
        self.signal_cv.notify_all();
        true
    }

    pub(crate) fn clear_router_solicitation_pending(&self) {
        self.lock().rs_send_pending = false;
    }

    /// Go `routerSolicitationDelay`: an answer goes out at most once per 3 s
    /// after the previous send attempt.
    pub(crate) fn router_solicitation_delay(&self, now: Instant) -> Duration {
        match self.lock().last_send_attempt {
            Some(last) => (last + IPV6_RA_MIN_SOLICITED_INTERVAL).saturating_duration_since(now),
            None => Duration::ZERO,
        }
    }

    /// Records a solicitation-listener issue without logging it.
    pub(crate) fn note_router_solicitation_issue(&self, text: &str) {
        let mut state = self.lock();
        state.last_rs_issue = text.to_string();
        state.last_rs_issue_at = Some(Instant::now());
    }

    pub(crate) fn log_router_solicitation_issue(&self, text: &str) {
        let now = Instant::now();
        let (should_log, target) = {
            let mut state = self.lock();
            state.last_rs_issue = text.to_string();
            state.last_rs_issue_at = Some(now);
            (throttle(&mut state.last_rs_issue_log_at, now, IPV6_RA_TROUBLE_LOG_EVERY), state.config.target_interface.clone())
        };
        if should_log {
            veer_gocompat::log::printf!("ipv6 assignment router solicitation listener on {target}: {text}");
        }
    }

    /// Go `snapshotStatus`.
    pub(crate) fn snapshot_status(&self) -> IPv6RouterAdvertisementRuntimeState {
        let state = self.lock();
        let send_count = state.send_count;
        let mut rs_healthy_at = state.rs_listening_since;
        if after(state.last_rs_seen_at, rs_healthy_at) {
            rs_healthy_at = state.last_rs_seen_at;
        }
        let (status, detail) = if !state.last_issue_text.is_empty() && after(state.last_issue_at, state.last_send_at) {
            ("error", state.last_issue_text.clone())
        } else if !state.last_rs_issue.is_empty() && after(state.last_rs_issue_at, rs_healthy_at) {
            ("draining", format!("router solicitation listener: {}", state.last_rs_issue))
        } else if state.current_rs_fd.is_some() || state.last_send_at.is_some() {
            ("running", format!("router advertisements active (sent={send_count})"))
        } else {
            ("draining", "waiting for router advertisement runtime".to_string())
        };
        IPv6RouterAdvertisementRuntimeState { status: status.into(), detail, send_count }
    }
}

fn still_stale(stale: &HashMap<String, Instant>, now: Instant) -> Vec<String> {
    let mut out: Vec<String> = stale.iter().filter(|(_, until)| now < **until).map(|(key, _)| key.clone()).collect();
    out.sort();
    out
}

#[cfg(target_os = "linux")]
pub(crate) use self::linux::is_link_gone_or_down_error;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::iface_events::{interface_reopen_delay, InterfaceCheckGate, InterfaceWatch};
    use crate::packet::{net_interface_by_name, open_packet_listener_socket, resolve_ipv6_control_identity};
    use crate::{iface_lookup, sys};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use veer_sys::netlink::{errno_is, Errno};

    /// Go `isLinkGoneOrDownError`: a socket operation failed because its
    /// interface went down or was removed (a guest stopping or restarting,
    /// not a misconfiguration).
    pub(crate) fn is_link_gone_or_down_error(err: &anyhow::Error) -> bool {
        errno_is(err, libc::ENETDOWN)
            || errno_is(err, libc::ENXIO)
            || errno_is(err, libc::ENODEV)
            || format!("{err:#}").contains("no such network interface")
    }

    /// Go `resolveIPv6RouterAdvertisementState`.
    fn resolve_ipv6_router_advertisement_state(config: &RAConfig) -> anyhow::Result<IPv6RouterAdvertisementState> {
        let (iface, _) = net_interface_by_name(&config.target_interface)?;
        if iface.index <= 0 {
            return Err(anyhow!("interface {} is unavailable", quote(&config.target_interface)));
        }
        let identity = resolve_ipv6_control_identity(&config.target_interface)?;
        Ok(new_ipv6_router_advertisement_state(&iface, &identity, config, SystemTime::now()))
    }

    /// Go `sendIPv6RouterAdvertisement`.
    fn send_ipv6_router_advertisement(config: &RAConfig, deprecated: Vec<String>, retired_dns_servers: Vec<String>, last: bool) -> anyhow::Result<()> {
        let mut state = resolve_ipv6_router_advertisement_state(config)?;
        (state.deprecated, state.retired_dns_servers, state.last) = (deprecated, retired_dns_servers, last);
        let payload = build_ipv6_router_advertisement_payload(&state)?;
        let frame = build_ipv6_router_advertisement_frame(&state, &payload)?;
        sys::send_packet_frame(libc::ETH_P_IPV6 as u16, state.if_index, &IPV6_ALL_NODES_MAC, &frame)
    }

    /// Go `routerSolicitationSocketNeedsReopen`.
    fn router_solicitation_socket_needs_reopen(if_name: &str, if_index: i32) -> bool {
        if if_name.is_empty() {
            return false;
        }
        match iface_lookup::interface_by_name(if_name) {
            Ok(iface) if iface.index > 0 => iface.index != if_index,
            _ => true,
        }
    }

    enum Event {
        Wake,
        RsWake,
        RsTimer(Instant),
        Tick,
    }

    impl IPv6RouterAdvertiser {
        pub(crate) fn start(self: &Arc<Self>) {
            let advertiser = self.clone();
            self.runner.spawn("ra", move || advertiser.run());
            let listener = self.clone();
            self.runner.spawn("ra-rs", move || listener.listen_for_router_solicitations());
        }

        /// Go `stop`: the solicitation socket belongs to its listener, which
        /// closes it on its way out. `withdraw` tells the hosts first that
        /// this is no router any more: they would go on using it, its
        /// prefixes and its DNS servers for half an hour and longer.
        pub(crate) fn stop(&self, withdraw: bool) {
            {
                let mut signals = self.signals();
                signals.withdraw = withdraw;
                signals.stop = true;
            }
            self.signal_cv.notify_all();
            self.runner.stop();
        }

        /// The last advertisements. From the thread that sends the others, so
        /// that none of a next advertiser on the interface comes before them.
        fn withdraw(&self) {
            let config = self.snapshot();
            let now = Instant::now();
            let (deprecated, dns_servers) = (self.deprecated_prefixes(now), self.retired_dns_servers(now));
            for sent in 0..IPV6_RA_FINAL_COUNT {
                if sent > 0 {
                    std::thread::sleep(IPV6_RA_FINAL_INTERVAL);
                }
                // Nobody hears it on an interface that is down or gone.
                if send_ipv6_router_advertisement(&config, deprecated.clone(), dns_servers.clone(), true).is_err() {
                    return;
                }
            }
        }

        /// Go `send`.
        fn send(&self) {
            let config = self.snapshot();
            let now = Instant::now();
            let (deprecated, dns_servers) = (self.deprecated_prefixes(now), self.retired_dns_servers(now));
            self.lock().last_send_attempt = Some(now);
            match send_ipv6_router_advertisement(&config, deprecated, dns_servers, false) {
                Err(err) => {
                    let now = Instant::now();
                    let should_log = {
                        let mut state = self.lock();
                        state.last_issue_text = format!("{err:#}");
                        state.last_issue_at = Some(now);
                        !is_link_gone_or_down_error(&err)
                            && throttle(&mut state.last_issue_log_at, now, IPV6_RA_TROUBLE_LOG_EVERY)
                    };
                    if should_log {
                        veer_gocompat::log::printf!(
                            "ipv6 assignment router advertisement on {}: {err:#}",
                            config.target_interface
                        );
                    }
                }
                Ok(()) => {
                    let mut state = self.lock();
                    state.last_issue_text.clear();
                    state.last_issue_at = None;
                    state.send_count += 1;
                    state.last_send_at = Some(Instant::now());
                }
            }
        }

        /// Go `run`: an advertisement now, on every config change, every
        /// 30 s, and in answer to solicitations at most every 3 s.
        fn run(&self) {
            let mut next_tick = Instant::now() + IPV6_RA_ADVERTISEMENT_PERIOD;
            let mut rs_timer: Option<Instant> = None;
            self.send();
            loop {
                let event = {
                    let mut signals = self.signals();
                    loop {
                        if signals.stop {
                            if signals.withdraw {
                                drop(signals);
                                self.withdraw();
                            }
                            return;
                        }
                        if std::mem::take(&mut signals.wake) {
                            break Event::Wake;
                        }
                        if std::mem::take(&mut signals.rs_wake) {
                            break Event::RsWake;
                        }
                        let now = Instant::now();
                        if rs_timer.is_some_and(|at| now >= at) {
                            break Event::RsTimer(now);
                        }
                        if now >= next_tick {
                            // A late tick is not repeated (Go's ticker drops
                            // the ticks a slow receiver missed).
                            while next_tick <= now {
                                next_tick += IPV6_RA_ADVERTISEMENT_PERIOD;
                            }
                            break Event::Tick;
                        }
                        let deadline = rs_timer.map_or(next_tick, |at| at.min(next_tick));
                        signals = self.signal_cv.wait_timeout(signals, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
                    }
                };
                match event {
                    Event::Wake | Event::Tick => {
                        self.send();
                        rs_timer = None;
                        self.signals().rs_wake = false;
                        self.clear_router_solicitation_pending();
                    }
                    Event::RsWake => rs_timer = self.schedule_pending_rs(Instant::now()),
                    Event::RsTimer(now) => rs_timer = self.schedule_pending_rs(now),
                }
            }
        }

        /// Go `schedulePendingRS`: answers now, or when the 3 s since the
        /// last send have passed.
        fn schedule_pending_rs(&self, now: Instant) -> Option<Instant> {
            let delay = self.router_solicitation_delay(now);
            if delay.is_zero() {
                self.send();
                self.clear_router_solicitation_pending();
                return None;
            }
            Some(now + delay)
        }

        /// Go `listenForRouterSolicitations`.
        fn listen_for_router_solicitations(&self) {
            let mut buf = vec![0u8; 2048];
            let watch = InterfaceWatch::new();
            let mut failures = 0u32;
            while !self.runner.stop.is_stopped() {
                let config = self.snapshot();
                let filter = build_ipv6_router_solicitation_socket_filter();
                let (iface, fd) = match open_packet_listener_socket(&config.target_interface, Duration::from_secs(2), &filter) {
                    Ok(opened) => opened,
                    Err(err) => {
                        if is_link_gone_or_down_error(&err) {
                            self.note_router_solicitation_issue(&format!("open socket: {err:#}"));
                        } else {
                            self.log_router_solicitation_issue(&format!("open socket: {err:#}"));
                        }
                        failures = failures.saturating_add(1);
                        if self.runner.wait_reopen(&watch, interface_reopen_delay(failures)) {
                            return;
                        }
                        continue;
                    }
                };
                failures = 0;
                let raw = fd.as_raw_fd();
                {
                    let mut state = self.lock();
                    state.current_rs_fd = Some(raw);
                    state.rs_listening_since = Some(Instant::now());
                    state.last_rs_issue.clear();
                    state.last_rs_issue_at = None;
                }
                let mut interfaces = InterfaceCheckGate::default();
                while !self.runner.stop.is_stopped() {
                    // Wait here, not in a blocking recvfrom, so that stop()
                    // can end the wait without closing the socket.
                    let timeout = interfaces.wait_timeout(Instant::now());
                    let result = match self.runner.wake.wait_readable_or_interface_change(raw, &watch, timeout) {
                        Ok((_, true)) => break,
                        Ok((false, false)) => Err(anyhow::Error::new(Errno(libc::EAGAIN))),
                        Ok((true, false)) => sys::recv_dontwait(raw, &mut buf),
                        Err(err) => Err(err),
                    };
                    let n = match result {
                        Ok(n) => n,
                        Err(err) if errno_is(&err, libc::EINTR) => continue,
                        Err(err) if errno_is(&err, libc::EAGAIN) => {
                            if interfaces.run(Instant::now(), || router_solicitation_socket_needs_reopen(&iface.name, iface.index)) {
                                break;
                            }
                            continue;
                        }
                        Err(err) => {
                            if is_link_gone_or_down_error(&err) {
                                // The interface went down or away, as a
                                // guest's tap does when the guest stops; the
                                // socket is reopened once it is back.
                                self.note_router_solicitation_issue(&format!("read: {err:#}"));
                            } else {
                                self.log_router_solicitation_issue(&format!("read: {err:#}"));
                            }
                            break;
                        }
                    };
                    if !is_ipv6_router_solicitation_frame(&buf[..n]) {
                        continue;
                    }
                    let now = Instant::now();
                    let should_log = {
                        let mut state = self.lock();
                        state.last_rs_seen_at = Some(now);
                        state.last_rs_issue.clear();
                        state.last_rs_issue_at = None;
                        throttle(&mut state.last_rs_seen_log_at, now, Duration::from_secs(1))
                    };
                    if should_log {
                        veer_gocompat::log::printf!("ipv6 assignment router solicitation received on {}", iface.name);
                    }
                    self.trigger_router_solicitation();
                }
                {
                    let mut state = self.lock();
                    if state.current_rs_fd == Some(raw) {
                        state.current_rs_fd = None;
                    }
                }
                drop(fd);
            }
        }
    }
}
