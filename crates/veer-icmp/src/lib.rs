//! ICMP echo probes: `net.icmp.ping` of the plugin control API.
//!
//! The daemon (crates/veer-app, for a named network namespace or when the
//! worker does not serve the method) and the native plugin worker
//! (sdk/native/worker, in the host namespace) both run probes through this
//! crate, so a request is checked, sent, matched and reported the same way
//! wherever it runs, with the same error texts.
//!
//! A probe goes out on an unprivileged ICMP datagram socket ("ping socket")
//! when the namespace allows one (`net.ipv4.ping_group_range`, which also
//! covers IPv6, includes the process's group); the kernel then picks the
//! echo identifier and delivers only replies that carry it. Otherwise it
//! falls back to a raw ICMP socket, which sees every ICMP message of the
//! namespace: a reply then counts only when it comes from the remote
//! address, is an echo reply with code 0, carries this call's identifier,
//! the sequence number of a probe that is still waiting and exactly the
//! payload that probe sent (an 8 byte random cookie per call, then a fixed
//! pattern), and, for IPv4, has a valid checksum (the kernel checks ICMPv6
//! checksums of raw sockets itself). The datagram socket gets the same
//! checks.

use std::net::IpAddr;
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux;

/// The most probes one call sends.
pub const MAX_COUNT: i64 = 10;
pub const DEFAULT_COUNT: i64 = 1;
pub const MIN_INTERVAL_MS: i64 = 10;
pub const MAX_INTERVAL_MS: i64 = 10_000;
pub const DEFAULT_INTERVAL_MS: i64 = 1000;
/// How long a probe waits for its reply.
pub const MAX_TIMEOUT_MS: i64 = 30_000;
pub const DEFAULT_TIMEOUT_MS: i64 = 1000;
/// (count - 1) * interval + timeout: the longest a call may take.
pub const MAX_TOTAL_MS: i64 = 30_000;
/// Payload bytes after the 8 byte ICMP header (ping(8)'s -s).
pub const MIN_SIZE: i64 = 8;
pub const MAX_SIZE: i64 = 1400;
pub const DEFAULT_SIZE: i64 = 56;
/// Bytes of the per-call cookie at the start of every payload.
pub const COOKIE_BYTES: usize = 8;

const API: &str = "net.icmp.ping";

/// The request as the caller read it: None where a field was left out.
#[derive(Debug, Clone, Default)]
pub struct Params {
    pub remote: Option<IpAddr>,
    pub interface: String,
    pub local: Option<IpAddr>,
    pub count: Option<i64>,
    pub interval_ms: Option<i64>,
    pub timeout_ms: Option<i64>,
    pub size: Option<i64>,
    pub ttl: Option<i64>,
}

/// A checked request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// IPv4-mapped addresses are IPv4.
    pub remote: IpAddr,
    /// The device the probes go out on (SO_BINDTODEVICE).
    pub interface: String,
    /// The source address, when the caller chose one.
    pub local: Option<IpAddr>,
    pub count: u16,
    pub interval: Duration,
    pub timeout: Duration,
    pub size: usize,
    /// The IPv4 TTL or IPv6 hop limit; None keeps the system's.
    pub ttl: Option<u8>,
}

fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn ranged(value: Option<i64>, default: i64, min: i64, max: i64, name: &str) -> Result<i64, String> {
    let value = value.unwrap_or(default);
    if value < min || value > max {
        return Err(format!("{API} {name} must be between {min} and {max}"));
    }
    Ok(value)
}

impl Request {
    /// Checks `params` and fills in the defaults.
    pub fn new(params: &Params) -> Result<Request, String> {
        let Some(remote) = params.remote.map(unmapped) else {
            return Err("remote_ip is required".to_string());
        };
        if remote.is_unspecified() || remote.is_multicast() || remote == IpAddr::V4(std::net::Ipv4Addr::BROADCAST) {
            return Err(format!("{API} remote_ip must be a unicast address"));
        }
        let local = params.local.map(unmapped);
        if let Some(local) = local {
            if local.is_ipv4() != remote.is_ipv4() {
                return Err(format!("{API} local_ip and remote_ip must be of the same IP family"));
            }
            if local.is_multicast() {
                return Err(format!("{API} local_ip must be a unicast address"));
            }
        }
        let count = ranged(params.count, DEFAULT_COUNT, 1, MAX_COUNT, "count")?;
        let interval = ranged(params.interval_ms, DEFAULT_INTERVAL_MS, MIN_INTERVAL_MS, MAX_INTERVAL_MS, "interval_ms")?;
        let timeout = ranged(params.timeout_ms, DEFAULT_TIMEOUT_MS, 1, MAX_TIMEOUT_MS, "timeout_ms")?;
        let size = ranged(params.size, DEFAULT_SIZE, MIN_SIZE, MAX_SIZE, "size")?;
        let ttl = match params.ttl {
            None | Some(0) => None,
            Some(ttl @ 1..=255) => Some(ttl as u8),
            Some(_) => return Err(format!("{API} ttl must be between 1 and 255")),
        };
        let total = (count - 1) * interval + timeout;
        if total > MAX_TOTAL_MS {
            return Err(format!("{API}: (count - 1) * interval_ms + timeout_ms is {total} ms, more than {MAX_TOTAL_MS}"));
        }
        Ok(Request {
            remote,
            interface: params.interface.clone(),
            local,
            count: count as u16,
            interval: Duration::from_millis(interval as u64),
            timeout: Duration::from_millis(timeout as u64),
            size: size as usize,
            ttl,
        })
    }

    /// The longest the call takes: the last probe's send time plus its wait.
    pub fn total(&self) -> Duration {
        self.interval * (u32::from(self.count) - 1) + self.timeout
    }

    pub fn is_v6(&self) -> bool {
        self.remote.is_ipv6()
    }
}

/// The socket the probes went out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketKind {
    /// An unprivileged ICMP datagram socket.
    Datagram,
    /// A raw ICMP socket (the namespace's ping_group_range left out the
    /// process).
    Raw,
}

impl SocketKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SocketKind::Datagram => "dgram",
            SocketKind::Raw => "raw",
        }
    }
}

/// Which socket to try; tests force one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketChoice {
    /// A datagram socket, else a raw one.
    Auto,
    Only(SocketKind),
}

/// One probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probe {
    /// The ICMP sequence number, 1 for the first probe.
    pub seq: u16,
    /// The time from sending to the reply; None when no reply came in time.
    pub rtt: Option<Duration>,
    /// The ICMP message size of the reply (header and payload).
    pub bytes: usize,
    /// Why the probe could not be sent.
    pub error: Option<String>,
}

/// What a call found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub socket: SocketKind,
    /// The bound source address, when the caller chose one or the socket
    /// reports one.
    pub local: Option<IpAddr>,
    pub probes: Vec<Probe>,
    /// The last error the network reported for the socket while waiting
    /// (for instance "no route to host" from an ICMP unreachable).
    pub error: Option<String>,
}

impl Outcome {
    /// Probes that went out.
    pub fn sent(&self) -> usize {
        self.probes.iter().filter(|probe| probe.error.is_none()).count()
    }

    pub fn received(&self) -> usize {
        self.probes.iter().filter(|probe| probe.rtt.is_some()).count()
    }

    /// (min, avg, max) round trip time in microseconds over the replies.
    pub fn rtt_us(&self) -> Option<(u64, u64, u64)> {
        let times: Vec<u64> = self.probes.iter().filter_map(|probe| probe.rtt).map(|rtt| rtt.as_micros() as u64).collect();
        let (min, max) = (times.iter().min()?, times.iter().max()?);
        Some((*min, times.iter().sum::<u64>() / times.len() as u64, *max))
    }
}

/// Sends the probes of `req` and waits for their replies. Blocks for at most
/// `req.total()` (plus the time sends take). The error is the text after
/// "net.icmp.ping: " when the probes could not start.
pub fn ping(req: &Request) -> Result<Outcome, String> {
    ping_with(req, SocketChoice::Auto)
}

/// [`ping`] with a chosen socket.
#[cfg(target_os = "linux")]
pub fn ping_with(req: &Request, choice: SocketChoice) -> Result<Outcome, String> {
    linux::ping(req, choice)
}

/// [`ping`] with a chosen socket.
#[cfg(not(target_os = "linux"))]
pub fn ping_with(_req: &Request, _choice: SocketChoice) -> Result<Outcome, String> {
    Err("ICMP probes are supported only on linux".to_string())
}

/// The payload every probe of a call carries.
pub fn payload(cookie: &[u8; COOKIE_BYTES], size: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(size);
    data.extend_from_slice(cookie);
    data.extend((COOKIE_BYTES..size).map(|i| i as u8));
    data.truncate(size);
    data
}

/// The Internet checksum (RFC 1071) of `data`.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, rest) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An echo request. The IPv4 checksum is filled in; the kernel fills in the
/// ICMPv6 one (and on a datagram socket also the identifier and the IPv4
/// checksum).
pub fn echo_request(v6: bool, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8 + payload.len());
    packet.extend_from_slice(&[if v6 { 128 } else { 8 }, 0, 0, 0]);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    packet.extend_from_slice(payload);
    if !v6 {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// What a received message must match to count as a reply.
#[derive(Debug, Clone)]
pub struct Expect<'a> {
    pub v6: bool,
    /// The message starts with an IPv4 header (a raw IPv4 socket).
    pub ip_header: bool,
    pub remote: IpAddr,
    /// The echo identifier; None while a datagram socket has not been
    /// bound by its first send yet.
    pub id: Option<u16>,
    pub payload: &'a [u8],
}

/// The (sequence number, ICMP message size) of `message`, received from
/// `from`, when it is a reply to this call's probes. The caller checks that
/// the sequence number belongs to a probe still waiting.
pub fn match_reply(expect: &Expect<'_>, message: &[u8], from: IpAddr) -> Option<(u16, usize)> {
    let mut source = unmapped(from);
    let mut icmp = message;
    if expect.ip_header {
        let first = *message.first()?;
        let header = usize::from(first & 0x0f) * 4;
        if first >> 4 != 4 || header < 20 || message.len() < header {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([message[2], message[3]]));
        if message[9] != 1 || total < header || total > message.len() {
            return None;
        }
        source = IpAddr::from([message[12], message[13], message[14], message[15]]);
        icmp = &message[header..total];
        if icmp.len() >= 8 && checksum(icmp) != 0 {
            return None;
        }
    }
    if source != expect.remote || icmp.len() < 8 {
        return None;
    }
    let reply_type = if expect.v6 { 129 } else { 0 };
    if icmp[0] != reply_type || icmp[1] != 0 {
        return None;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    if expect.id.is_some_and(|want| want != id) {
        return None;
    }
    if &icmp[8..] != expect.payload {
        return None;
    }
    Some((u16::from_be_bytes([icmp[6], icmp[7]]), icmp.len()))
}

/// The text of an errno, as Go's syscall.Errno prints the common ones.
pub fn errno_text(errno: i32) -> String {
    let text = match errno {
        1 => "operation not permitted",
        2 => "no such file or directory",
        4 => "interrupted system call",
        5 => "input/output error",
        6 => "no such device or address",
        11 => "resource temporarily unavailable",
        12 => "cannot allocate memory",
        13 => "permission denied",
        19 => "no such device",
        22 => "invalid argument",
        24 => "too many open files",
        90 => "message too long",
        92 => "protocol not available",
        93 => "protocol not supported",
        94 => "socket type not supported",
        97 => "address family not supported by protocol",
        99 => "cannot assign requested address",
        100 => "network is down",
        101 => "network is unreachable",
        105 => "no buffer space available",
        110 => "connection timed out",
        111 => "connection refused",
        112 => "host is down",
        113 => "no route to host",
        _ => return format!("errno {errno}"),
    };
    text.to_string()
}

#[cfg(test)]
mod tests;
