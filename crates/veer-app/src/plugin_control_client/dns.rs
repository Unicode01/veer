//! Go's pure-Go DNS resolver (`net.Resolver{PreferGo: true, StrictErrors:
//! true, Dial: ...}`) as the plugin network broker uses it: /etc/hosts
//! first, then the servers and search list of /etc/resolv.conf, every
//! connection made by the broker's dial function (which may replace the
//! server and the transport). Results, record order and error texts
//! follow Go.
//!
//! Go deviations: A and AAAA are asked one after the other (Go asked them
//! in parallel unless `single-request`); addresses are not sorted by RFC
//! 6724 (the plugin API sorts them anyway; only the order the HTTP client
//! dials them in can differ); /etc/nsswitch.conf is not read (the hosts
//! file is consulted first, Go's default order on Linux). Errors say more
//! than Go's: a failed answer names its RCODE and any extended DNS errors
//! (RFC 8914), and when several servers failed the error lists each with
//! its reason. A caller may give its own ordered server list
//! ([`GoResolver::with_servers`]).

use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use super::pending::PluginControlSocketConn;

const MAX_DNS_PACKET_SIZE: usize = 1232;
const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_OPT: u16 = 41;
const CLASS_INET: u16 = 1;

/// Go `net.DNSError`.
#[derive(Debug, Clone, Default)]
pub struct DnsError {
    pub err: String,
    pub name: String,
    pub server: String,
    pub is_timeout: bool,
    pub is_temporary: bool,
    pub is_not_found: bool,
    /// `server: reason` of every server that failed for this name, in the
    /// order asked (duplicates once). With more than one, the error text
    /// lists them all instead of Go's last one.
    pub failures: Vec<String>,
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.failures.len() > 1 {
            return write!(f, "lookup {}: {}", self.name, self.failures.join("; "));
        }
        write!(f, "lookup {}", self.name)?;
        if !self.server.is_empty() {
            write!(f, " on {}", self.server)?;
        }
        write!(f, ": {}", self.err)
    }
}

impl std::error::Error for DnsError {}

impl DnsError {
    fn temporary(&self) -> bool {
        self.is_timeout || self.is_temporary
    }
}

/// Why one exchange failed (Go's error values of dnsclient_unix.go).
#[derive(Debug, Clone)]
enum ExchangeError {
    NoSuchHost,
    /// A socket-level error (Go `*OpError`): temporary.
    Op { text: String, timeout: bool },
    Timeout,
    Other { text: String, temporary: bool },
}

impl ExchangeError {
    fn into_dns_error(self, name: &str, server: &str) -> DnsError {
        let mut err = DnsError { name: name.to_string(), server: server.to_string(), ..Default::default() };
        match self {
            ExchangeError::NoSuchHost => {
                err.err = "no such host".into();
                err.is_not_found = true;
            }
            ExchangeError::Op { text, timeout } => {
                err.err = text;
                err.is_timeout = timeout;
                err.is_temporary = true;
            }
            ExchangeError::Timeout => {
                err.err = "i/o timeout".into();
                err.is_timeout = true;
                err.is_temporary = true;
            }
            ExchangeError::Other { text, temporary } => {
                err.err = text;
                err.is_temporary = temporary;
            }
        }
        err
    }
}

/// Go `dnsConfig` (the fields this resolver uses).
#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub servers: Vec<String>,
    pub search: Vec<String>,
    pub ndots: usize,
    pub timeout: Duration,
    pub attempts: usize,
    pub rotate: bool,
    pub use_tcp: bool,
    pub trust_ad: bool,
}

/// Go `ensureRooted`.
fn ensure_rooted(s: &str) -> String {
    if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// Go `dnsReadConfig` of resolv.conf text.
pub fn dns_read_config(text: Option<&str>) -> DnsConfig {
    let mut conf = DnsConfig { servers: Vec::new(), search: Vec::new(), ndots: 1, timeout: Duration::from_secs(5), attempts: 2, rotate: false, use_tcp: false, trust_ad: false };
    if let Some(text) = text {
        for line in text.lines() {
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.is_empty() {
                continue;
            }
            match f[0] {
                "nameserver" => {
                    if f.len() > 1 && conf.servers.len() < 3 {
                        let address = f[1];
                        let parsed = address.split('%').next().and_then(|ip| ip.parse::<IpAddr>().ok());
                        if parsed.is_some() {
                            let host = if address.contains(':') { format!("[{address}]") } else { address.to_string() };
                            conf.servers.push(format!("{host}:53"));
                        }
                    }
                }
                "domain" => {
                    if f.len() > 1 {
                        conf.search = vec![ensure_rooted(f[1])];
                    }
                }
                "search" => {
                    conf.search = f[1..].iter().filter(|name| **name != ".").map(|name| ensure_rooted(name)).collect();
                }
                "options" => {
                    for option in &f[1..] {
                        if let Some(value) = option.strip_prefix("ndots:") {
                            conf.ndots = value.parse::<i64>().unwrap_or(0).clamp(0, 15) as usize;
                        } else if let Some(value) = option.strip_prefix("timeout:") {
                            conf.timeout = Duration::from_secs(value.parse::<i64>().unwrap_or(0).max(1) as u64);
                        } else if let Some(value) = option.strip_prefix("attempts:") {
                            conf.attempts = value.parse::<i64>().unwrap_or(0).max(1) as usize;
                        } else if *option == "rotate" {
                            conf.rotate = true;
                        } else if matches!(*option, "use-vc" | "usevc" | "tcp") {
                            conf.use_tcp = true;
                        } else if *option == "trust-ad" {
                            conf.trust_ad = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if conf.servers.is_empty() {
        conf.servers = vec!["127.0.0.1:53".to_string(), "[::1]:53".to_string()];
    }
    if conf.search.is_empty() {
        if let Ok(hostname) = rustix_hostname() {
            if let Some(i) = hostname.find('.') {
                if i + 1 < hostname.len() {
                    conf.search = vec![ensure_rooted(&hostname[i + 1..])];
                }
            }
        }
    }
    conf
}

fn rustix_hostname() -> std::io::Result<String> {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")?;
    Ok(name.trim().to_string())
}

impl DnsConfig {
    /// Go `nameList`: the names to try, in order.
    pub fn name_list(&self, name: &str) -> Vec<String> {
        let l = name.len();
        let rooted = l > 0 && name.ends_with('.');
        if l > 254 || (l == 254 && !rooted) {
            return Vec::new();
        }
        let avoid = |name: &str| name.trim_end_matches('.').ends_with(".onion");
        if rooted {
            if avoid(name) {
                return Vec::new();
            }
            return vec![name.to_string()];
        }
        let has_ndots = name.matches('.').count() >= self.ndots;
        let name = format!("{name}.");
        let mut names = Vec::with_capacity(1 + self.search.len());
        if has_ndots && !avoid(&name) {
            names.push(name.clone());
        }
        for suffix in &self.search {
            let fqdn = format!("{name}{suffix}");
            if !avoid(&fqdn) && fqdn.len() <= 254 {
                names.push(fqdn);
            }
        }
        if !has_ndots && !avoid(&name) {
            names.push(name);
        }
        names
    }

    fn server_offset(&self) -> usize {
        static OFFSET: AtomicU32 = AtomicU32::new(0);
        if self.rotate {
            OFFSET.fetch_add(1, Ordering::SeqCst) as usize
        } else {
            0
        }
    }
}

/// Go `isDomainName`.
pub fn is_domain_name(s: &str) -> bool {
    if s == "." {
        return true;
    }
    let b = s.as_bytes();
    let l = b.len();
    if l == 0 || l > 254 || (l == 254 && b[l - 1] != b'.') {
        return false;
    }
    let mut last = b'.';
    let mut non_numeric = false;
    let mut partlen = 0;
    for &c in b {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                partlen += 1;
            }
            b'0'..=b'9' => partlen += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                partlen += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' {
                    return false;
                }
                if partlen > 63 || partlen == 0 {
                    return false;
                }
                partlen = 0;
            }
            _ => return false,
        }
        last = c;
    }
    if last == b'-' || partlen > 63 {
        return false;
    }
    non_numeric
}

/// One parsed resource record.
#[derive(Debug, Clone)]
struct Record {
    name: String,
    rtype: u16,
    ttl: u32,
    data_start: usize,
    data: Vec<u8>,
}

/// A parsed DNS message.
#[derive(Debug, Clone, Default)]
struct Message {
    id: u16,
    response: bool,
    authoritative: bool,
    truncated: bool,
    recursion_available: bool,
    rcode: u16,
    question: Option<(String, u16, u16)>,
    answers: Vec<Record>,
    additionals: Vec<Record>,
    /// Parsing stopped in the answer section (Go: errCannotUnmarshalDNSMessage there).
    answer_error: bool,
    raw: Vec<u8>,
}

/// The longest name on the wire, with the length bytes and the root (RFC
/// 1035): compression pointers could otherwise make one of millions of
/// bytes out of a small message.
const MAX_NAME_OCTETS: usize = 255;

fn read_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut octets = 1;
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(off)? as usize;
        if len & 0xc0 == 0xc0 {
            let pointer = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            if end.is_none() {
                end = Some(off + 2);
            }
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            off = pointer;
            continue;
        }
        if len == 0 {
            off += 1;
            break;
        }
        octets += 1 + len;
        if len > 63 || octets > MAX_NAME_OCTETS {
            return None;
        }
        let label = msg.get(off + 1..off + 1 + len)?;
        for &c in label {
            // Go's Name.String() escapes nothing printable; others as \DDD.
            if c == b'.' || !(0x21..0x7f).contains(&c) {
                name.push_str(&format!("\\{c:03}"));
            } else {
                name.push(c as char);
            }
        }
        name.push('.');
        off += 1 + len;
    }
    if name.is_empty() {
        name.push('.');
    }
    Some((name, end.unwrap_or(off)))
}

fn u16_at(msg: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(off)?, *msg.get(off + 1)?]))
}

fn parse_message(raw: &[u8]) -> Option<Message> {
    if raw.len() < 12 {
        return None;
    }
    let flags = u16_at(raw, 2)?;
    let mut msg = Message {
        id: u16_at(raw, 0)?,
        response: flags & 0x8000 != 0,
        authoritative: flags & 0x0400 != 0,
        truncated: flags & 0x0200 != 0,
        recursion_available: flags & 0x0080 != 0,
        rcode: flags & 0x000f,
        raw: raw.to_vec(),
        ..Default::default()
    };
    let (qd, an, ns, ar) = (u16_at(raw, 4)?, u16_at(raw, 6)?, u16_at(raw, 8)?, u16_at(raw, 10)?);
    let mut off = 12;
    for i in 0..qd {
        let (name, next) = read_name(raw, off)?;
        let qtype = u16_at(raw, next)?;
        let qclass = u16_at(raw, next + 2)?;
        off = next + 4;
        if i == 0 {
            msg.question = Some((name, qtype, qclass));
        }
    }
    let read_section = |count: u16, off: &mut usize, out: &mut Vec<Record>| -> bool {
        for _ in 0..count {
            let Some((name, next)) = read_name(raw, *off) else { return false };
            let (Some(rtype), Some(_class), Some(ttl_hi), Some(ttl_lo), Some(len)) =
                (u16_at(raw, next), u16_at(raw, next + 2), u16_at(raw, next + 4), u16_at(raw, next + 6), u16_at(raw, next + 8))
            else {
                return false;
            };
            let start = next + 10;
            let Some(data) = raw.get(start..start + len as usize) else { return false };
            out.push(Record { name, rtype, ttl: (ttl_hi as u32) << 16 | ttl_lo as u32, data_start: start, data: data.to_vec() });
            *off = start + len as usize;
        }
        true
    };
    let mut answers = Vec::new();
    if !read_section(an, &mut off, &mut answers) {
        msg.answers = answers;
        msg.answer_error = true;
        return Some(msg);
    }
    msg.answers = answers;
    let mut authorities = Vec::new();
    if read_section(ns, &mut off, &mut authorities) {
        let mut additionals = Vec::new();
        read_section(ar, &mut off, &mut additionals);
        msg.additionals = additionals;
    }
    Some(msg)
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// Go `newRequest`: the query with RD (and AD when trusted) and an EDNS0
/// OPT record advertising 1232 bytes.
fn new_request(id: u16, name: &str, qtype: u16, trust_ad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = 0x0100 | if trust_ad { 0x0020 } else { 0 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    encode_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_INET.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&(MAX_DNS_PACKET_SIZE as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out
}

fn check_response(id: u16, name: &str, qtype: u16, msg: &Message) -> bool {
    if !msg.response || msg.id != id {
        return false;
    }
    match &msg.question {
        Some((qname, t, class)) => *t == qtype && *class == CLASS_INET && qname.eq_ignore_ascii_case(name),
        None => false,
    }
}

fn random_u16() -> u16 {
    let mut bytes = [0u8; 2];
    let _ = getrandom::fill(&mut bytes);
    u16::from_be_bytes(bytes)
}

/// The dial function of the resolver: `(network, server address)`.
pub type DnsDial<'a> = &'a dyn Fn(&str, &str) -> anyhow::Result<PluginControlSocketConn>;

/// Go `OpError` text of a read or write on `conn`.
fn op_error(conn: &PluginControlSocketConn, op: &str, err: &std::io::Error) -> ExchangeError {
    let timeout = matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut);
    let text = if timeout { "i/o timeout".to_string() } else { veer_gocompat::os::io_text(err) };
    let (net, local, remote) = conn.addresses();
    ExchangeError::Op { text: format!("{op} {net} {local}->{remote}: {text}"), timeout }
}

/// One resolver run (Go `Resolver` with its context deadline).
pub struct GoResolver<'a> {
    pub dial: DnsDial<'a>,
    pub deadline: Instant,
    pub conf: DnsConfig,
    pub hosts: Option<String>,
    /// `server: reason` of every failed exchange of this run, also of
    /// lookups that another server then answered (duplicates once).
    pub failures: std::cell::RefCell<Vec<String>>,
}

impl<'a> GoResolver<'a> {
    /// A resolver reading /etc/resolv.conf and /etc/hosts.
    pub fn system(dial: DnsDial<'a>, deadline: Instant) -> GoResolver<'a> {
        GoResolver {
            dial,
            deadline,
            conf: dns_read_config(std::fs::read_to_string("/etc/resolv.conf").ok().as_deref()),
            hosts: std::fs::read_to_string("/etc/hosts").ok(),
            failures: Default::default(),
        }
    }

    /// A resolver asking `servers` (`ip:port`, `[ipv6]:port`) in this
    /// order: the next one when a server times out, cannot be reached or
    /// answers with an error (SERVFAIL, REFUSED, ...); a "no such host"
    /// answer is final. resolv.conf still gives the search list, ndots,
    /// timeout, attempts and use-vc; `rotate` does not apply.
    pub fn with_servers(dial: DnsDial<'a>, deadline: Instant, servers: Vec<String>) -> GoResolver<'a> {
        let mut resolver = GoResolver::system(dial, deadline);
        // A server that does not answer leaves time for the next ones and
        // for the request itself: each waits at most its share (at least a
        // second, at most resolv.conf's timeout).
        let share = deadline.saturating_duration_since(Instant::now()) / (servers.len() as u32 + 1);
        resolver.conf.timeout = resolver.conf.timeout.min(share.max(Duration::from_secs(1)));
        resolver.conf.servers = servers;
        resolver.conf.rotate = false;
        resolver
    }

    fn note_failure(&self, failures: &mut Vec<String>, err: &DnsError) {
        let entry = format!("{}: {}", err.server, err.err);
        if !failures.contains(&entry) {
            failures.push(entry.clone());
        }
        let mut all = self.failures.borrow_mut();
        if !all.contains(&entry) && all.len() < 16 {
            all.push(entry);
        }
    }

    /// Go `exchange`: one question to one server.
    fn exchange(&self, server: &str, name: &str, qtype: u16) -> Result<Message, ExchangeError> {
        let networks: &[&str] = if self.conf.use_tcp { &["tcp"] } else { &["udp", "tcp"] };
        for network in networks {
            if Instant::now() >= self.deadline {
                return Err(ExchangeError::Timeout);
            }
            let attempt_deadline = (Instant::now() + self.conf.timeout).min(self.deadline);
            let id = random_u16();
            let query = new_request(id, name, qtype, self.conf.trust_ad);
            let conn = (self.dial)(network, server).map_err(|err| ExchangeError::Other { text: format!("{err:#}"), temporary: false })?;
            let msg = match &conn {
                PluginControlSocketConn::Udp(socket) => {
                    let timeout = attempt_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
                    let _ = socket.set_read_timeout(Some(timeout));
                    let _ = socket.set_write_timeout(Some(timeout));
                    socket.send(&query).map_err(|err| op_error(&conn, "write", &err))?;
                    let mut buf = vec![0u8; MAX_DNS_PACKET_SIZE];
                    loop {
                        let remaining = attempt_deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(op_error(&conn, "read", &std::io::Error::from(std::io::ErrorKind::TimedOut)));
                        }
                        let _ = socket.set_read_timeout(Some(remaining));
                        let n = socket.recv(&mut buf).map_err(|err| op_error(&conn, "read", &err))?;
                        // Invalid responses may be forgeries: keep waiting.
                        let Some(msg) = parse_message(&buf[..n]) else { continue };
                        if !check_response(id, name, qtype, &msg) {
                            continue;
                        }
                        break msg;
                    }
                }
                PluginControlSocketConn::Tcp(stream) => {
                    let timeout = attempt_deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
                    let _ = stream.set_read_timeout(Some(timeout));
                    let _ = stream.set_write_timeout(Some(timeout));
                    let mut framed = Vec::with_capacity(query.len() + 2);
                    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&query);
                    (&*stream).write_all(&framed).map_err(|err| op_error(&conn, "write", &err))?;
                    let mut length = [0u8; 2];
                    read_full(stream, &mut length, attempt_deadline).map_err(|err| op_error(&conn, "read", &err))?;
                    let mut body = vec![0u8; u16::from_be_bytes(length) as usize];
                    read_full(stream, &mut body, attempt_deadline).map_err(|err| op_error(&conn, "read", &err))?;
                    let Some(msg) = parse_message(&body) else {
                        return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false });
                    };
                    if !check_response(id, name, qtype, &msg) {
                        return Err(ExchangeError::Other { text: "invalid DNS response".into(), temporary: false });
                    }
                    msg
                }
            };
            if msg.truncated {
                continue;
            }
            return Ok(msg);
        }
        Err(ExchangeError::Other { text: "no answer from DNS server".into(), temporary: false })
    }

    /// Go `tryOneName`: every server, every attempt, for one name.
    fn try_one_name(&self, name: &str, qtype: u16) -> Result<(Message, usize, String), DnsError> {
        let mut last = DnsError { err: "no DNS servers".into(), name: name.to_string(), ..Default::default() };
        let mut failures = Vec::new();
        let offset = self.conf.server_offset();
        let count = self.conf.servers.len();
        for _ in 0..self.conf.attempts {
            for j in 0..count {
                let server = &self.conf.servers[(offset + j) % count];
                let msg = match self.exchange(server, name, qtype) {
                    Ok(msg) => msg,
                    Err(err) => {
                        last = err.into_dns_error(name, server);
                        self.note_failure(&mut failures, &last);
                        continue;
                    }
                };
                match check_header(&msg) {
                    Ok(()) => {}
                    Err(ExchangeError::NoSuchHost) => return Err(ExchangeError::NoSuchHost.into_dns_error(name, server)),
                    Err(err) => {
                        last = err.into_dns_error(name, server);
                        self.note_failure(&mut failures, &last);
                        continue;
                    }
                }
                match msg.answers.iter().position(|answer| answer.rtype == qtype) {
                    Some(first) => return Ok((msg, first, server.clone())),
                    None if msg.answer_error => {
                        last = ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false }.into_dns_error(name, server);
                        self.note_failure(&mut failures, &last);
                    }
                    None => return Err(ExchangeError::NoSuchHost.into_dns_error(name, server)),
                }
            }
        }
        last.failures = failures;
        Err(last)
    }

    /// Go `lookup`: one record type over the search list.
    fn lookup(&self, name: &str, qtype: u16) -> Result<(Message, usize, String), DnsError> {
        if !is_domain_name(name) {
            return Err(ExchangeError::NoSuchHost.into_dns_error(name, ""));
        }
        let mut result = Err(DnsError { err: "no such host".into(), name: name.to_string(), is_not_found: true, ..Default::default() });
        for fqdn in self.conf.name_list(name) {
            result = self.try_one_name(&fqdn, qtype);
            match &result {
                Ok(_) => break,
                Err(err) if err.temporary() => break,
                Err(_) => {}
            }
        }
        result.map_err(|mut err| {
            err.name = name.to_string();
            err
        })
    }

    /// Go `goLookupIPFiles`.
    fn lookup_static_host(&self, name: &str) -> (Vec<IpAddr>, String) {
        let Some(hosts) = &self.hosts else { return (Vec::new(), String::new()) };
        let wanted = name.trim_end_matches('.').to_ascii_lowercase();
        let mut addrs = Vec::new();
        let mut canonical = String::new();
        for line in hosts.lines() {
            let line = line.split('#').next().unwrap_or("");
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 2 {
                continue;
            }
            let Some(ip) = fields[0].split('%').next().and_then(|ip| ip.parse::<IpAddr>().ok()) else { continue };
            if fields[1..].iter().any(|host| host.trim_end_matches('.').eq_ignore_ascii_case(&wanted)) {
                if canonical.is_empty() {
                    canonical = ensure_rooted(&fields[1].to_ascii_lowercase());
                }
                addrs.push(ip);
            }
        }
        (addrs, canonical)
    }

    /// Go `goLookupIPCNAMEOrder` (files, then DNS): addresses and the
    /// canonical name.
    fn lookup_ip_cname(&self, network: &str, name: &str) -> Result<(Vec<IpAddr>, String), DnsError> {
        let (addrs, canonical) = self.lookup_static_host(name);
        if !addrs.is_empty() {
            return Ok((addrs, canonical));
        }
        if !is_domain_name(name) {
            return Err(ExchangeError::NoSuchHost.into_dns_error(name, ""));
        }
        let qtypes: Vec<u16> = match network {
            "ip4" => vec![TYPE_A],
            "ip6" => vec![TYPE_AAAA],
            _ => vec![TYPE_A, TYPE_AAAA],
        };
        let mut addrs: Vec<IpAddr> = Vec::new();
        let mut cname = String::new();
        let mut last: Option<DnsError> = None;
        for fqdn in self.conf.name_list(name) {
            let mut hit_strict = false;
            for qtype in &qtypes {
                let (msg, first, server) = match self.try_one_name(&fqdn, *qtype) {
                    Ok(found) => found,
                    Err(err) => {
                        if err.temporary() {
                            hit_strict = true;
                            last = Some(err);
                        } else if last.is_none() || fqdn == format!("{name}.") {
                            last = Some(err);
                        }
                        continue;
                    }
                };
                let _ = server;
                for answer in &msg.answers[first..] {
                    match answer.rtype {
                        TYPE_A if answer.data.len() == 4 => {
                            addrs.push(IpAddr::from(<[u8; 4]>::try_from(answer.data.as_slice()).expect("4 bytes")));
                            if cname.is_empty() {
                                cname = answer.name.clone();
                            }
                        }
                        TYPE_AAAA if answer.data.len() == 16 => {
                            addrs.push(IpAddr::from(<[u8; 16]>::try_from(answer.data.as_slice()).expect("16 bytes")));
                            if cname.is_empty() {
                                cname = answer.name.clone();
                            }
                        }
                        TYPE_CNAME => {
                            if let Some((target, _)) = read_name(&msg.raw, answer.data_start) {
                                if cname.is_empty() {
                                    cname = target;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            if hit_strict {
                // Network flakiness must not turn a dual-stack name into a
                // single-stack one.
                addrs.clear();
                break;
            }
            if !addrs.is_empty() || (network == "CNAME" && !cname.is_empty()) {
                break;
            }
        }
        if let Some(err) = last.as_mut() {
            err.name = name.to_string();
        }
        if addrs.is_empty() && !(network == "CNAME" && !cname.is_empty()) {
            if let Some(err) = last {
                return Err(err);
            }
        }
        Ok((addrs, cname))
    }

    /// Go `Resolver.LookupIP(ctx, network, host)`.
    pub fn lookup_ip(&self, network: &str, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        if host.is_empty() {
            return Err(ExchangeError::NoSuchHost.into_dns_error(host, "").into());
        }
        if let Some(ip) = veer_sys::goip::parse_ip(host) {
            return filter_network(network, vec![ip], host);
        }
        let (addrs, _) = self.lookup_ip_cname(network, host)?;
        filter_network(network, addrs, host)
    }

    /// Go `Resolver.LookupTXT`.
    pub fn lookup_txt(&self, name: &str) -> anyhow::Result<Vec<String>> {
        let (msg, first, _) = self.lookup(name, TYPE_TXT)?;
        let mut out = Vec::new();
        for answer in msg.answers[first..].iter().filter(|answer| answer.rtype == TYPE_TXT) {
            let mut joined = Vec::new();
            let mut i = 0;
            while i < answer.data.len() {
                let len = answer.data[i] as usize;
                joined.extend_from_slice(answer.data.get(i + 1..i + 1 + len).unwrap_or(&[]));
                i += 1 + len;
            }
            out.push(String::from_utf8_lossy(&joined).into_owned());
        }
        Ok(out)
    }

    /// Go `Resolver.LookupMX`: (host, preference), sorted by preference with
    /// equal ones shuffled.
    pub fn lookup_mx(&self, name: &str) -> anyhow::Result<Vec<(String, u16)>> {
        let (msg, first, server) = self.lookup(name, TYPE_MX)?;
        let mut out = Vec::new();
        for answer in msg.answers[first..].iter().filter(|answer| answer.rtype == TYPE_MX) {
            let pref = u16_at(&msg.raw, answer.data_start).unwrap_or(0);
            let Some((host, _)) = read_name(&msg.raw, answer.data_start + 2) else {
                return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false }.into_dns_error(name, &server).into());
            };
            out.push((host, pref));
        }
        for i in 0..out.len() {
            let j = random_below(i + 1);
            out.swap(i, j);
        }
        out.sort_by_key(|(_, pref)| *pref);
        if out.iter().any(|(host, _)| !is_domain_name(host)) {
            return Err(malformed(name).into());
        }
        Ok(out)
    }

    /// Go `Resolver.LookupSRV`: (target, port, priority, weight) in Go's
    /// priority and weighted-shuffle order.
    pub fn lookup_srv(&self, service: &str, proto: &str, name: &str) -> anyhow::Result<Vec<(String, u16, u16, u16)>> {
        let target = if service.is_empty() && proto.is_empty() { name.to_string() } else { format!("_{service}._{proto}.{name}") };
        let (msg, first, server) = self.lookup(&target, TYPE_SRV)?;
        let mut out: Vec<(String, u16, u16, u16)> = Vec::new();
        for answer in msg.answers[first..].iter().filter(|answer| answer.rtype == TYPE_SRV) {
            let start = answer.data_start;
            let (Some(priority), Some(weight), Some(port)) = (u16_at(&msg.raw, start), u16_at(&msg.raw, start + 2), u16_at(&msg.raw, start + 4)) else {
                return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false }.into_dns_error(name, &server).into());
            };
            let Some((host, _)) = read_name(&msg.raw, start + 6) else {
                return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false }.into_dns_error(name, &server).into());
            };
            out.push((host, port, priority, weight));
        }
        out.sort_by(|a, b| a.2.cmp(&b.2).then(a.3.cmp(&b.3)));
        let mut i = 0;
        for j in 1..out.len() {
            if out[i].2 != out[j].2 {
                shuffle_by_weight(&mut out[i..j]);
                i = j;
            }
        }
        if !out.is_empty() {
            shuffle_by_weight(&mut out[i..]);
        }
        if out.iter().any(|(host, ..)| !(host.is_empty() || host == "." || is_domain_name(host))) {
            return Err(malformed(name).into());
        }
        Ok(out)
    }

    /// Go `Resolver.LookupCNAME`.
    pub fn lookup_cname(&self, host: &str) -> anyhow::Result<String> {
        let (_, cname) = self.lookup_ip_cname("CNAME", host)?;
        if !is_domain_name(&cname) {
            return Err(malformed(host).into());
        }
        Ok(cname)
    }

    /// Go `Resolver.LookupAddr`.
    pub fn lookup_addr(&self, addr: &str) -> anyhow::Result<Vec<String>> {
        let Some(ip) = veer_sys::goip::parse_ip(addr) else {
            return Err(DnsError { err: "unrecognized address".into(), name: addr.to_string(), ..Default::default() }.into());
        };
        if let Some(hosts) = &self.hosts {
            let mut names = Vec::new();
            for line in hosts.lines() {
                let line = line.split('#').next().unwrap_or("");
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 2 || fields[0].split('%').next().and_then(|ip| ip.parse::<IpAddr>().ok()) != Some(ip) {
                    continue;
                }
                names.extend(fields[1..].iter().map(|name| ensure_rooted(&name.to_ascii_lowercase())));
            }
            if !names.is_empty() {
                return Ok(names);
            }
        }
        let arpa = reverse_addr(ip);
        let (msg, first, server) = self.lookup(&arpa, TYPE_PTR).map_err(|mut err| {
            err.name = addr.to_string();
            err
        })?;
        let mut out = Vec::new();
        for answer in msg.answers[first..].iter().filter(|answer| answer.rtype == TYPE_PTR) {
            let Some((name, _)) = read_name(&msg.raw, answer.data_start) else {
                return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false }.into_dns_error(addr, &server).into());
            };
            out.push(name);
        }
        if out.iter().any(|name| !is_domain_name(name)) {
            return Err(malformed(addr).into());
        }
        Ok(out)
    }
}

/// The deadline is for all of it: a server that sends a byte now and then
/// does not hold the lookup.
fn read_full(stream: &std::net::TcpStream, buf: &mut [u8], deadline: Instant) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        stream.set_read_timeout(Some(remaining))?;
        let n = (&*stream).read(&mut buf[filled..])?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "EOF"));
        }
        filled += n;
    }
    Ok(())
}

fn malformed(name: &str) -> DnsError {
    DnsError { err: "DNS response contained records which contain invalid names".into(), name: name.to_string(), ..Default::default() }
}

fn random_below(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    (u64::from_le_bytes(bytes) % n as u64) as usize
}

/// Go `byPriorityWeight.shuffleByWeight`.
fn shuffle_by_weight(addrs: &mut [(String, u16, u16, u16)]) {
    let mut sum: usize = addrs.iter().map(|addr| addr.3 as usize).sum();
    let mut start = 0;
    while sum > 0 && addrs.len() - start > 1 {
        let n = random_below(sum);
        let mut s = 0;
        for i in start..addrs.len() {
            s += addrs[i].3 as usize;
            if s > n {
                if i > start {
                    addrs.swap(start, i);
                }
                break;
            }
        }
        sum -= addrs[start].3 as usize;
        start += 1;
    }
}

/// Go `reverseaddr`.
fn reverse_addr(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut out = String::new();
            for byte in v6.octets().iter().rev() {
                out.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
            }
            out.push_str("ip6.arpa.");
            out
        }
    }
}

/// Go's network filter of `internetAddrList`.
fn filter_network(network: &str, addrs: Vec<IpAddr>, host: &str) -> anyhow::Result<Vec<IpAddr>> {
    let filtered: Vec<IpAddr> = addrs
        .into_iter()
        .filter(|ip| match network {
            "ip4" => veer_sys::goip::to4(ip).is_some(),
            "ip6" => veer_sys::goip::to4(ip).is_none(),
            _ => true,
        })
        .collect();
    if filtered.is_empty() {
        return Err(anyhow::anyhow!("address {host}: no suitable address found"));
    }
    Ok(filtered)
}

/// Go `checkHeader`.
fn check_header(msg: &Message) -> Result<(), ExchangeError> {
    let mut rcode = msg.rcode;
    let has_add = !msg.additionals.is_empty();
    if let Some(opt) = msg.additionals.iter().find(|record| record.rtype == TYPE_OPT) {
        rcode |= ((opt.ttl >> 24) as u16) << 4;
    }
    if rcode == 3 {
        return Err(ExchangeError::NoSuchHost);
    }
    if msg.answer_error {
        return Err(ExchangeError::Other { text: "cannot unmarshal DNS message".into(), temporary: false });
    }
    if rcode == 0 && !msg.authoritative && !msg.recursion_available && msg.answers.is_empty() && !has_add {
        return Err(ExchangeError::Other { text: "lame referral".into(), temporary: false });
    }
    if rcode != 0 {
        // Go says only "server misbehaving"; the RCODE and the server's
        // extended errors say why (a DNSSEC failure, a refusal, ...).
        let text = format!("server misbehaving ({})", answer_error_detail(msg, rcode));
        return Err(ExchangeError::Other { text, temporary: rcode == 2 });
    }
    Ok(())
}

fn rcode_name(rcode: u16) -> String {
    match rcode {
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        6 => "YXDOMAIN".into(),
        7 => "YXRRSET".into(),
        8 => "NXRRSET".into(),
        9 => "NOTAUTH".into(),
        10 => "NOTZONE".into(),
        16 => "BADVERS".into(),
        other => format!("RCODE {other}"),
    }
}

/// RFC 8914 info codes.
fn ede_name(code: u16) -> &'static str {
    match code {
        0 => "Other Error",
        1 => "Unsupported DNSKEY Algorithm",
        2 => "Unsupported DS Digest Type",
        3 => "Stale Answer",
        4 => "Forged Answer",
        5 => "DNSSEC Indeterminate",
        6 => "DNSSEC Bogus",
        7 => "Signature Expired",
        8 => "Signature Not Yet Valid",
        9 => "DNSKEY Missing",
        10 => "RRSIGs Missing",
        11 => "No Zone Key Bit Set",
        12 => "NSEC Missing",
        13 => "Cached Error",
        14 => "Not Ready",
        15 => "Blocked",
        16 => "Censored",
        17 => "Filtered",
        18 => "Prohibited",
        19 => "Stale NXDOMAIN Answer",
        20 => "Not Authoritative",
        21 => "Not Supported",
        22 => "No Reachable Authority",
        23 => "Network Error",
        24 => "Invalid Data",
        _ => "Unknown",
    }
}

/// `SERVFAIL, EDE 10 RRSIGs Missing: <text>`: the RCODE and the extended
/// DNS errors of the OPT record (at most 4, server text printable ASCII,
/// at most 120 characters each).
fn answer_error_detail(msg: &Message, rcode: u16) -> String {
    let mut out = rcode_name(rcode);
    let Some(opt) = msg.additionals.iter().find(|record| record.rtype == TYPE_OPT) else { return out };
    let (data, mut off, mut shown) = (&opt.data, 0usize, 0);
    while off + 4 <= data.len() && shown < 4 {
        let code = u16::from_be_bytes([data[off], data[off + 1]]);
        let len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        let Some(value) = data.get(off + 4..off + 4 + len) else { break };
        off += 4 + len;
        if code != 15 || value.len() < 2 {
            continue;
        }
        let info = u16::from_be_bytes([value[0], value[1]]);
        out.push_str(&format!(", EDE {info} {}", ede_name(info)));
        let text: String = value[2..].iter().map(|&c| c as char).filter(|c| matches!(c, ' '..='~')).take(120).collect();
        let text = text.trim();
        if !text.is_empty() {
            out.push_str(": ");
            out.push_str(text);
        }
        shown += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_and_name_list_like_go() {
        let conf = dns_read_config(Some("# c\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch a.test b.test\noptions ndots:2 timeout:0 attempts:3 rotate\n"));
        assert_eq!(conf.servers, vec!["192.0.2.53:53", "[fe80::1%eth0]:53"]);
        assert_eq!(conf.search, vec!["a.test.", "b.test."]);
        assert_eq!((conf.ndots, conf.timeout, conf.attempts, conf.rotate), (2, Duration::from_secs(1), 3, true));
        assert_eq!(conf.name_list("x"), vec!["x.a.test.", "x.b.test.", "x."]);
        assert_eq!(conf.name_list("x.y.z"), vec!["x.y.z.", "x.y.z.a.test.", "x.y.z.b.test."]);
        assert_eq!(conf.name_list("x.example."), vec!["x.example."]);
        assert!(conf.name_list("secret.onion.").is_empty());
        let empty = dns_read_config(Some(""));
        assert_eq!(empty.servers, vec!["127.0.0.1:53", "[::1]:53"]);
    }

    #[test]
    fn domain_names_like_go() {
        for (name, ok) in [("example.test", true), ("a-b.c", true), ("_srv._tcp.x", true), ("1.2.3.4", false), ("-a.b", false), ("a..b", false), (".", true), ("a.-b", false)] {
            assert_eq!(is_domain_name(name), ok, "{name}");
        }
    }

    #[test]
    fn messages_round_trip() {
        let query = new_request(0x1234, "example.test.", TYPE_A, false);
        let msg = parse_message(&query).unwrap();
        assert_eq!(msg.question, Some(("example.test.".to_string(), TYPE_A, CLASS_INET)));
        assert_eq!(msg.additionals.len(), 1);
        assert_eq!(reverse_addr("192.0.2.1".parse().unwrap()), "1.2.0.192.in-addr.arpa.");
        assert!(reverse_addr("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0."));
    }

    fn header(answers: u16) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 0];
        msg.extend_from_slice(&answers.to_be_bytes());
        msg.extend_from_slice(&[0; 4]);
        msg
    }

    /// A name has 255 bytes at most, also one that pointers put together: a
    /// message of 64 KiB held names of several GB before.
    #[test]
    fn a_name_is_never_longer_than_dns_allows() {
        let name = |last: usize| {
            let mut wire: Vec<u8> = [63, 63, 63, last].iter().flat_map(|&len| std::iter::once(len as u8).chain(std::iter::repeat_n(b'a', len))).collect();
            wire.push(0);
            wire
        };
        assert_eq!(read_name(&name(61), 0).map(|(text, end)| (text.len(), end)), Some((254, 255)));
        assert_eq!(read_name(&name(62), 0), None);

        // Labels of 32 bytes made of the length byte itself: each start in
        // it is a name of its own, and pointers at its end lead from one to
        // the next.
        let mut msg = header(2740);
        msg.extend_from_slice(&[0, 0xff, 0, 0, 1, 0, 0, 0, 0]);
        let filler = 32_600;
        let start = msg.len() + 2;
        let tail = start + filler;
        msg.extend_from_slice(&((filler + 66) as u16).to_be_bytes());
        msg.resize(tail, 32);
        for i in 0..33 {
            msg.extend_from_slice(&(0xc000 | (start + i) as u16).to_be_bytes());
        }
        for _ in 0..2739 {
            msg.extend_from_slice(&(0xc000 | start as u16).to_be_bytes());
            msg.extend_from_slice(&[0, 0xff, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
        let parsed = parse_message(&msg).unwrap();
        assert!(parsed.answer_error && parsed.answers.len() == 1, "{} answers", parsed.answers.len());
    }

    /// Answers of any kind end the reading; what is read stays small.
    #[test]
    fn random_answers() {
        let mut valid = header(2);
        valid[5] = 1;
        valid.extend_from_slice(b"\x04mail\x07example\x04test\0\0\x0f\0\x01");
        valid.extend_from_slice(b"\xc0\x0c\0\x0f\0\x01\0\0\0\x3c\0\x07\0\x0a\x02mx\xc0\x11");
        valid.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01");
        assert_eq!(parse_message(&valid).unwrap().answers.len(), 2);
        veer_plugin::testing::fuzz::run("plugin_dns_answers", 20_000, |fuzz| {
            let input = if fuzz.one_in(10) { fuzz.bytes(300) } else { fuzz.damaged(&valid) };
            let Some(msg) = parse_message(&input) else { return };
            for record in msg.answers.iter().chain(&msg.additionals) {
                assert!(record.data_start <= input.len());
                for at in [record.data_start, record.data_start + 2, record.data_start + 6] {
                    assert!(read_name(&msg.raw, at).is_none_or(|(name, end)| name.len() <= 4 * MAX_NAME_OCTETS && end <= input.len()));
                }
            }
        });
    }

    /// The time for an answer over TCP is for all of it, not for each byte.
    #[test]
    fn a_tcp_answer_in_drips_ends_at_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = listener.accept().unwrap().0;
        let drips = std::thread::spawn(move || {
            while (&server).write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let begin = Instant::now();
        let err = read_full(&client, &mut [0u8; 65_535], begin + Duration::from_millis(300)).unwrap_err();
        assert!(matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock), "{err:?}");
        assert!(begin.elapsed() < Duration::from_secs(3), "{:?}", begin.elapsed());
        drop(client);
        drips.join().unwrap();
    }
}
