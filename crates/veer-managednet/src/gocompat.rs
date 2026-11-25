//! Go standard-library behaviour this crate relies on: `net.IP`, `net.IPNet`,
//! `net.ParseIP`, `net.ParseCIDR`, `net.ParseMAC`, `strconv.Quote` (`%q`),
//! the `strings` helpers whose Unicode rules differ from Rust's, and the Unix
//! flavour of `path/filepath` (`Clean`, `Join`, `Dir`, `Split`, `Match`,
//! `Glob`).
//!
// RIIR-NEEDS: veer-gocompat (net, strconv.Quote, strings, path/filepath).
// These are private copies; move them once veer-gocompat has them.

#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

pub const IPV4LEN: usize = 4;
pub const IPV6LEN: usize = 16;

const V4_IN_V6_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// Go `net.IP`: a byte slice of length 4 or 16 (or anything else, which Go
/// treats as invalid). An empty value is Go's nil IP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IP(pub Vec<u8>);

/// Go `net.IPMask`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPMask(pub Vec<u8>);

/// Go `net.IPNet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IPNet {
    pub ip: IP,
    pub mask: IPMask,
}

/// Go `net.HardwareAddr`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HardwareAddr(pub Vec<u8>);

impl IP {
    pub fn nil() -> IP {
        IP(Vec::new())
    }

    pub fn is_nil(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IP {
        // Go net.IPv4 returns the 16-byte form.
        let mut out = V4_IN_V6_PREFIX.to_vec();
        out.extend_from_slice(&[a, b, c, d]);
        IP(out)
    }

    pub fn from_slice(bytes: &[u8]) -> IP {
        IP(bytes.to_vec())
    }

    /// Go `IP.To4`.
    pub fn to4(&self) -> Option<IP> {
        let ip = &self.0;
        if ip.len() == IPV4LEN {
            return Some(self.clone());
        }
        if ip.len() == IPV6LEN && ip[..12] == V4_IN_V6_PREFIX {
            return Some(IP(ip[12..16].to_vec()));
        }
        None
    }

    /// Go `IP.To16`.
    pub fn to16(&self) -> Option<IP> {
        let ip = &self.0;
        if ip.len() == IPV4LEN {
            let mut out = V4_IN_V6_PREFIX.to_vec();
            out.extend_from_slice(ip);
            return Some(IP(out));
        }
        if ip.len() == IPV6LEN {
            return Some(self.clone());
        }
        None
    }

    /// Go `IP.Mask`.
    pub fn mask(&self, mask: &IPMask) -> IP {
        let mut ip: &[u8] = &self.0;
        let mut mask: &[u8] = &mask.0;
        if mask.len() == IPV6LEN && ip.len() == IPV4LEN && mask[..12].iter().all(|b| *b == 0xff) {
            mask = &mask[12..];
        }
        if mask.len() == IPV4LEN && ip.len() == IPV6LEN && ip[..12] == V4_IN_V6_PREFIX {
            ip = &ip[12..];
        }
        if ip.len() != mask.len() {
            return IP::nil();
        }
        IP(ip.iter().zip(mask.iter()).map(|(a, b)| a & b).collect())
    }

    /// Go `IP.IsUnspecified`.
    pub fn is_unspecified(&self) -> bool {
        self.equal(&IP(vec![0, 0, 0, 0])) || self.equal(&IP(vec![0; 16]))
    }

    /// Go `IP.IsMulticast`.
    pub fn is_multicast(&self) -> bool {
        if let Some(ip4) = self.to4() {
            return ip4.0[0] & 0xf0 == 0xe0;
        }
        self.0.len() == IPV6LEN && self.0[0] == 0xff
    }

    /// Go `IP.IsLinkLocalUnicast`.
    pub fn is_link_local_unicast(&self) -> bool {
        if let Some(ip4) = self.to4() {
            return ip4.0[0] == 169 && ip4.0[1] == 254;
        }
        self.0.len() == IPV6LEN && self.0[0] == 0xfe && self.0[1] & 0xc0 == 0x80
    }

    /// Go `IP.Equal`.
    pub fn equal(&self, other: &IP) -> bool {
        if self.0.len() == other.0.len() {
            return self.0 == other.0;
        }
        if self.0.len() == IPV4LEN && other.0.len() == IPV6LEN {
            return other.0[..12] == V4_IN_V6_PREFIX && self.0[..] == other.0[12..];
        }
        if self.0.len() == IPV6LEN && other.0.len() == IPV4LEN {
            return self.0[..12] == V4_IN_V6_PREFIX && self.0[12..] == other.0[..];
        }
        false
    }

    /// Go `IP.String`.
    pub fn go_string(&self) -> String {
        let ip = &self.0;
        if ip.is_empty() {
            return "<nil>".to_string();
        }
        if ip.len() != IPV4LEN && ip.len() != IPV6LEN {
            let mut out = String::from("?");
            for b in ip {
                out.push_str(&format!("{b:02x}"));
            }
            return out;
        }
        if let Some(p4) = self.to4() {
            return format_ipv4(&p4.0);
        }
        let mut key = [0u8; 16];
        key.copy_from_slice(ip);
        format_ipv6(&key)
    }
}

impl std::fmt::Display for IP {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.go_string())
    }
}

pub fn format_ipv4(b: &[u8]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Go `netip.Addr.String` of a 16-byte address: an IPv4-mapped address is
/// written `::ffff:a.b.c.d`, anything else in RFC 5952 form.
pub fn format_ipv6(key: &[u8; 16]) -> String {
    if key[..12] == V4_IN_V6_PREFIX {
        return format!("::ffff:{}", format_ipv4(&key[12..]));
    }
    let groups: Vec<u16> = (0..8).map(|i| u16::from_be_bytes([key[2 * i], key[2 * i + 1]])).collect();
    // Longest run of at least two zero groups; the first one wins a tie.
    let (mut zero_start, mut zero_end) = (255usize, 255usize);
    for i in 0..8 {
        let mut j = i;
        while j < 8 && groups[j] == 0 {
            j += 1;
        }
        let l = j - i;
        if l >= 2 && l > zero_end.wrapping_sub(zero_start) {
            zero_start = i;
            zero_end = j;
        }
    }
    let mut out = String::new();
    let mut i = 0usize;
    while i < 8 {
        if i == zero_start {
            out.push_str("::");
            i = zero_end;
            if i >= 8 {
                break;
            }
        } else if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[i]));
        i += 1;
    }
    out
}

impl IPMask {
    /// Go `IPMask.Size`.
    pub fn size(&self) -> (i64, i64) {
        let ones = simple_mask_length(&self.0);
        let bits = (self.0.len() * 8) as i64;
        if ones == -1 {
            return (0, 0);
        }
        (ones, bits)
    }

    /// Go `IPMask.String` (hex digits).
    pub fn go_string(&self) -> String {
        if self.0.is_empty() {
            return "<nil>".to_string();
        }
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn simple_mask_length(mask: &[u8]) -> i64 {
    let mut n = 0i64;
    for (i, v) in mask.iter().enumerate() {
        let v = *v;
        if v == 0xff {
            n += 8;
            continue;
        }
        // Found non-ff byte: count ones then check that the rest is zero.
        let mut v = v;
        while v & 0x80 != 0 {
            n += 1;
            v <<= 1;
        }
        if v != 0 {
            return -1;
        }
        for rest in &mask[i + 1..] {
            if *rest != 0 {
                return -1;
            }
        }
        break;
    }
    n
}

/// Go `net.CIDRMask`; an empty mask stands for Go's nil.
pub fn cidr_mask(ones: i64, bits: i64) -> IPMask {
    if bits != 8 * IPV4LEN as i64 && bits != 8 * IPV6LEN as i64 {
        return IPMask(Vec::new());
    }
    if ones < 0 || ones > bits {
        return IPMask(Vec::new());
    }
    let l = (bits / 8) as usize;
    let mut m = vec![0u8; l];
    let mut n = ones as u32;
    for item in m.iter_mut() {
        if n >= 8 {
            *item = 0xff;
            n -= 8;
            continue;
        }
        *item = !(0xffu8.checked_shr(n).unwrap_or(0));
        n = 0;
    }
    IPMask(m)
}

impl IPNet {
    fn network_number_and_mask(&self) -> Option<(IP, Vec<u8>)> {
        let ip = match self.ip.to4() {
            Some(ip4) => ip4,
            None => {
                if self.ip.0.len() != IPV6LEN {
                    return None;
                }
                self.ip.clone()
            }
        };
        let mut m = self.mask.0.clone();
        match m.len() {
            IPV4LEN => {
                if ip.0.len() != IPV4LEN {
                    return None;
                }
            }
            IPV6LEN => {
                if ip.0.len() == IPV4LEN {
                    m = m[12..].to_vec();
                }
            }
            _ => return None,
        }
        Some((ip, m))
    }

    /// Go `IPNet.Contains`.
    pub fn contains(&self, ip: &IP) -> bool {
        let Some((nn, m)) = self.network_number_and_mask() else {
            // Go compares against a nil network number: only a nil IP
            // (length 0) "matches".
            return ip.to4().unwrap_or_else(|| ip.clone()).0.is_empty();
        };
        let ip = ip.to4().unwrap_or_else(|| ip.clone());
        let l = ip.0.len();
        if l != nn.0.len() {
            return false;
        }
        for i in 0..l {
            if nn.0[i] & m[i] != ip.0[i] & m[i] {
                return false;
            }
        }
        true
    }

    /// Go `IPNet.String`.
    pub fn go_string(&self) -> String {
        let Some((nn, m)) = self.network_number_and_mask() else {
            return "<nil>".to_string();
        };
        let l = simple_mask_length(&m);
        if l == -1 {
            return format!("{}/{}", nn.go_string(), IPMask(m).go_string());
        }
        format!("{}/{}", nn.go_string(), l)
    }
}

impl std::fmt::Display for IPNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.go_string())
    }
}

impl HardwareAddr {
    /// Go `HardwareAddr.String`.
    pub fn go_string(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
    }
}

/// Go `netip.ParseAddr` restricted to what `net.ParseIP` accepts (no zone).
/// Returns the 16-byte form and whether the text was an IPv4 literal.
fn parse_addr(s: &str) -> Option<([u8; 16], bool)> {
    // netip decides on the first '.', ':' or '%'.
    for c in s.bytes() {
        match c {
            b'.' => {
                let v4: Ipv4Addr = parse_ipv4_strict(s)?;
                let mut out = [0u8; 16];
                out[..12].copy_from_slice(&V4_IN_V6_PREFIX);
                out[12..].copy_from_slice(&v4.octets());
                return Some((out, true));
            }
            b':' => {
                if s.contains('%') {
                    // A zone is parsed by Go and then rejected by ParseIP.
                    return None;
                }
                let v6: Ipv6Addr = s.parse().ok()?;
                return Some((v6.octets(), false));
            }
            b'%' => return None,
            _ => {}
        }
    }
    None
}

/// Go `netip.parseIPv4`: four decimal fields, no leading zeros, each <= 255.
fn parse_ipv4_strict(s: &str) -> Option<Ipv4Addr> {
    let mut fields = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        let value: u32 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        fields[count] = value as u8;
        count += 1;
    }
    if count != 4 {
        return None;
    }
    Some(Ipv4Addr::new(fields[0], fields[1], fields[2], fields[3]))
}

/// Go `net.ParseIP`: the 16-byte form, or nil.
pub fn parse_ip(s: &str) -> IP {
    match parse_addr(s) {
        Some((addr, _)) => IP(addr.to_vec()),
        None => IP::nil(),
    }
}

/// Go `net.ParseCIDR`.
pub fn parse_cidr(s: &str) -> Option<(IP, IPNet)> {
    let (addr, mask) = s.split_once('/')?;
    let (addr16, is4) = parse_addr(addr)?;
    let bit_len: i64 = if is4 { 32 } else { 128 };
    let (n, i, ok) = dtoi(mask.as_bytes());
    if !ok || i != mask.len() || n < 0 || n > bit_len {
        return None;
    }
    let m = cidr_mask(n, bit_len);
    let ip = IP(addr16.to_vec());
    let network = ip.mask(&m);
    Some((ip, IPNet { ip: network, mask: m }))
}

const BIG: i64 = 0xFFFFFF;

/// Go `net.dtoi`.
fn dtoi(s: &[u8]) -> (i64, usize, bool) {
    let mut n = 0i64;
    let mut i = 0usize;
    while i < s.len() && s[i].is_ascii_digit() {
        n = n * 10 + (s[i] - b'0') as i64;
        if n >= BIG {
            return (BIG, i, false);
        }
        i += 1;
    }
    if i == 0 {
        return (0, 0, false);
    }
    (n, i, true)
}

/// Go `net.ParseMAC`.
pub fn parse_mac(s: &str) -> Option<HardwareAddr> {
    let s = s.as_bytes();
    if s.len() < 14 {
        return None;
    }
    if s[2] == b':' || s[2] == b'-' {
        if (s.len() + 1) % 3 != 0 {
            return None;
        }
        let n = (s.len() + 1) / 3;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        let mut hw = vec![0u8; n];
        let mut x = 0usize;
        for item in hw.iter_mut() {
            *item = xtoi2(&s[x..], s[2])?;
            x += 3;
        }
        return Some(HardwareAddr(hw));
    }
    if s[4] == b'.' {
        if (s.len() + 1) % 5 != 0 {
            return None;
        }
        let n = 2 * (s.len() + 1) / 5;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        let mut hw = vec![0u8; n];
        let mut x = 0usize;
        let mut i = 0usize;
        while i < n {
            hw[i] = xtoi2(&s[x..x + 2], 0)?;
            hw[i + 1] = xtoi2(&s[x + 2..], s[4])?;
            x += 5;
            i += 2;
        }
        return Some(HardwareAddr(hw));
    }
    None
}

fn xtoi2(s: &[u8], e: u8) -> Option<u8> {
    if s.len() > 2 && s[2] != e {
        return None;
    }
    let s = &s[..2.min(s.len())];
    let mut n = 0u32;
    let mut i = 0usize;
    while i < s.len() {
        let c = s[i];
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => break,
        };
        n = n * 16 + v as u32;
        i += 1;
    }
    if i != 2 {
        return None;
    }
    Some(n as u8)
}

/// Go `strings.TrimSpace` (Unicode White_Space, as Rust's `trim`).
pub fn trim_space(s: &str) -> &str {
    s.trim()
}

/// Go `strings.ToLower` (simple per-rune lower-casing).
pub fn to_lower(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.chars().map(simple_lower).collect()
}

fn simple_lower(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

/// Go `strings.EqualFold` (simple case folding).
pub fn equal_fold(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    let mut ai = a.chars();
    let mut bi = b.chars();
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) => {
                if x == y {
                    continue;
                }
                if simple_lower(x) != simple_lower(y) && simple_upper(x) != simple_upper(y) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn simple_upper(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// Go `strconv.Quote`, as `%q` prints a string.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if c.is_ascii() => out.push(c),
            c if is_go_printable(c) => out.push(c),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push('"');
    out
}

/// An approximation of Go `strconv.IsPrint` outside ASCII: control and
/// format characters, separators other than U+0020 and unassigned surrogates
/// are not printable.
fn is_go_printable(c: char) -> bool {
    let v = c as u32;
    if c.is_control() {
        return false;
    }
    // Unicode spaces other than U+0020 (category Z) are escaped by Go.
    if c.is_whitespace() {
        return false;
    }
    // Common format characters (category Cf) and non-characters.
    matches!(v, 0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064 | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0xfffe | 0xffff)
        .then_some(false)
        .unwrap_or(true)
}

/// Go `strings.Fields` (split on Unicode white space).
pub fn fields(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}

/// Go `strings.SplitN(s, sep, 2)` as (head, Some(tail)) or (s, None).
pub fn split2<'a>(s: &'a str, sep: &str) -> (&'a str, Option<&'a str>) {
    match s.split_once(sep) {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    }
}

/// The Linux errno texts of Go's `syscall.Errno.Error()` (the Go runtime's
/// own table, so the text does not depend on the C library).
pub fn errno_text(code: i32) -> String {
    let text = match code {
        1 => "operation not permitted",
        2 => "no such file or directory",
        3 => "no such process",
        4 => "interrupted system call",
        5 => "input/output error",
        6 => "no such device or address",
        7 => "argument list too long",
        8 => "exec format error",
        9 => "bad file descriptor",
        10 => "no child processes",
        11 => "resource temporarily unavailable",
        12 => "cannot allocate memory",
        13 => "permission denied",
        14 => "bad address",
        15 => "block device required",
        16 => "device or resource busy",
        17 => "file exists",
        18 => "invalid cross-device link",
        19 => "no such device",
        20 => "not a directory",
        21 => "is a directory",
        22 => "invalid argument",
        23 => "too many open files in system",
        24 => "too many open files",
        25 => "inappropriate ioctl for device",
        26 => "text file busy",
        27 => "file too large",
        28 => "no space left on device",
        29 => "illegal seek",
        30 => "read-only file system",
        31 => "too many links",
        32 => "broken pipe",
        33 => "numerical argument out of domain",
        34 => "numerical result out of range",
        35 => "resource deadlock avoided",
        36 => "file name too long",
        37 => "no locks available",
        38 => "function not implemented",
        39 => "directory not empty",
        40 => "too many levels of symbolic links",
        42 => "no message of desired type",
        43 => "identifier removed",
        44 => "channel number out of range",
        45 => "level 2 not synchronized",
        46 => "level 3 halted",
        47 => "level 3 reset",
        48 => "link number out of range",
        49 => "protocol driver not attached",
        50 => "no CSI structure available",
        51 => "level 2 halted",
        52 => "invalid exchange",
        53 => "invalid request descriptor",
        54 => "exchange full",
        55 => "no anode",
        56 => "invalid request code",
        57 => "invalid slot",
        59 => "bad font file format",
        60 => "device not a stream",
        61 => "no data available",
        62 => "timer expired",
        63 => "out of streams resources",
        64 => "machine is not on the network",
        65 => "package not installed",
        66 => "object is remote",
        67 => "link has been severed",
        68 => "advertise error",
        69 => "srmount error",
        70 => "communication error on send",
        71 => "protocol error",
        72 => "multihop attempted",
        73 => "RFS specific error",
        74 => "bad message",
        75 => "value too large for defined data type",
        76 => "name not unique on network",
        77 => "file descriptor in bad state",
        78 => "remote address changed",
        79 => "can not access a needed shared library",
        80 => "accessing a corrupted shared library",
        81 => ".lib section in a.out corrupted",
        82 => "attempting to link in too many shared libraries",
        83 => "cannot exec a shared library directly",
        84 => "invalid or incomplete multibyte or wide character",
        85 => "interrupted system call should be restarted",
        86 => "streams pipe error",
        87 => "too many users",
        88 => "socket operation on non-socket",
        89 => "destination address required",
        90 => "message too long",
        91 => "protocol wrong type for socket",
        92 => "protocol not available",
        93 => "protocol not supported",
        94 => "socket type not supported",
        95 => "operation not supported",
        96 => "protocol family not supported",
        97 => "address family not supported by protocol",
        98 => "address already in use",
        99 => "cannot assign requested address",
        100 => "network is down",
        101 => "network is unreachable",
        102 => "network dropped connection on reset",
        103 => "software caused connection abort",
        104 => "connection reset by peer",
        105 => "no buffer space available",
        106 => "transport endpoint is already connected",
        107 => "transport endpoint is not connected",
        108 => "cannot send after transport endpoint shutdown",
        109 => "too many references: cannot splice",
        110 => "connection timed out",
        111 => "connection refused",
        112 => "host is down",
        113 => "no route to host",
        114 => "operation already in progress",
        115 => "operation now in progress",
        116 => "stale NFS file handle",
        117 => "structure needs cleaning",
        118 => "not a XENIX named type file",
        119 => "no XENIX semaphores available",
        120 => "is a named type file",
        121 => "remote I/O error",
        122 => "disk quota exceeded",
        123 => "no medium found",
        124 => "wrong medium type",
        125 => "operation canceled",
        126 => "required key not available",
        127 => "key has expired",
        128 => "key has been revoked",
        129 => "key was rejected by service",
        130 => "owner died",
        131 => "state not recoverable",
        132 => "operation not possible due to RF-kill",
        133 => "memory page has hardware error",
        _ => return format!("errno {code}"),
    };
    text.to_string()
}

/// Go `os.PathError.Error()` text of an I/O error: `op path: text`.
pub fn path_error(op: &str, path: &str, err: &std::io::Error) -> String {
    format!("{op} {path}: {}", io_error_text(err))
}

/// The Go text of an OS error (its errno text), falling back to Rust's.
pub fn io_error_text(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => errno_text(code),
        None => err.to_string(),
    }
}

/// Go `log.Printf` with the standard flags: `YYYY/MM/DD HH:MM:SS message`
/// on stderr, newline added.
// RIIR-NEEDS: veer_gocompat::log. This copy prints UTC; Go prints the local
// time zone (systemd units without TZ use /etc/localtime).
pub fn log_printf(message: &str) {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    let mut line = format!("{year:04}/{month:02}/{day:02} {:02}:{:02}:{:02} {message}", rem / 3600, (rem % 3600) / 60, rem % 60);
    if !line.ends_with('\n') {
        line.push('\n');
    }
    use std::io::Write;
    let _ = std::io::stderr().write_all(line.as_bytes());
}

/// Unix `path/filepath`, the way Go behaves on Linux.
pub mod filepath {
    use std::path::Path;

    pub const SEPARATOR: u8 = b'/';

    /// Go `filepath.IsAbs` (Unix).
    pub fn is_abs(path: &str) -> bool {
        path.starts_with('/')
    }

    /// Go `filepath.Clean` (Unix).
    pub fn clean(path: &str) -> String {
        if path.is_empty() {
            return ".".to_string();
        }
        let rooted = path.starts_with('/');
        let bytes = path.as_bytes();
        let n = bytes.len();
        let mut out: Vec<u8> = Vec::with_capacity(n);
        let (mut r, mut dotdot) = (0usize, 0usize);
        if rooted {
            out.push(b'/');
            r = 1;
            dotdot = 1;
        }
        while r < n {
            if bytes[r] == b'/' {
                r += 1;
            } else if bytes[r] == b'.' && (r + 1 == n || bytes[r + 1] == b'/') {
                r += 1;
            } else if bytes[r] == b'.' && bytes[r + 1] == b'.' && (r + 2 == n || bytes[r + 2] == b'/') {
                r += 2;
                if out.len() > dotdot {
                    let mut w = out.len() - 1;
                    while w > dotdot && out[w] != b'/' {
                        w -= 1;
                    }
                    out.truncate(w);
                } else if !rooted {
                    if !out.is_empty() {
                        out.push(b'/');
                    }
                    out.extend_from_slice(b"..");
                    dotdot = out.len();
                }
            } else {
                if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                    out.push(b'/');
                }
                while r < n && bytes[r] != b'/' {
                    out.push(bytes[r]);
                    r += 1;
                }
            }
        }
        if out.is_empty() {
            return ".".to_string();
        }
        String::from_utf8(out).unwrap_or_default()
    }

    /// Go `filepath.Join` (Unix).
    pub fn join(parts: &[&str]) -> String {
        let non_empty: Vec<&str> = parts.iter().copied().skip_while(|p| p.is_empty()).collect();
        if non_empty.is_empty() {
            return String::new();
        }
        clean(&non_empty.join("/"))
    }

    /// Go `filepath.Split` (Unix).
    pub fn split(path: &str) -> (&str, &str) {
        match path.rfind('/') {
            Some(i) => (&path[..i + 1], &path[i + 1..]),
            None => ("", path),
        }
    }

    /// Go `filepath.Dir` (Unix).
    pub fn dir(path: &str) -> String {
        let i = path.rfind('/').map(|i| i + 1).unwrap_or(0);
        clean(&path[..i])
    }

    /// Go `filepath.Base` (Unix).
    pub fn base(path: &str) -> String {
        if path.is_empty() {
            return ".".to_string();
        }
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return "/".to_string();
        }
        match trimmed.rfind('/') {
            Some(i) => trimmed[i + 1..].to_string(),
            None => trimmed.to_string(),
        }
    }

    /// Go `filepath.Ext`.
    pub fn ext(path: &str) -> &str {
        let bytes = path.as_bytes();
        let mut i = bytes.len();
        while i > 0 && bytes[i - 1] != b'/' {
            i -= 1;
            if bytes[i] == b'.' {
                return &path[i..];
            }
        }
        ""
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct ErrBadPattern;

    impl std::fmt::Display for ErrBadPattern {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("syntax error in pattern")
        }
    }

    impl std::error::Error for ErrBadPattern {}

    /// Go `utf8.DecodeRuneInString` over bytes.
    fn decode_rune(s: &[u8]) -> (u32, usize) {
        if s.is_empty() {
            return (0xfffd, 0);
        }
        let b0 = s[0];
        if b0 < 0x80 {
            return (b0 as u32, 1);
        }
        let len = match b0 {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return (0xfffd, 1),
        };
        if s.len() < len {
            return (0xfffd, 1);
        }
        match std::str::from_utf8(&s[..len]) {
            Ok(text) => (text.chars().next().map(|c| c as u32).unwrap_or(0xfffd), len),
            Err(_) => (0xfffd, 1),
        }
    }

    /// Go `filepath.Match` (Unix).
    pub fn match_pattern(pattern: &str, name: &str) -> Result<bool, ErrBadPattern> {
        let mut pattern = pattern.as_bytes();
        let mut name = name.as_bytes();
        'pattern: while !pattern.is_empty() {
            let (star, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            if star && chunk.is_empty() {
                return Ok(!name.contains(&SEPARATOR));
            }
            let (t, ok, err) = match_chunk(chunk, name);
            if ok && (t.is_empty() || !pattern.is_empty()) {
                name = t;
                continue;
            }
            if let Some(err) = err {
                return Err(err);
            }
            if star {
                let mut i = 0usize;
                while i < name.len() && name[i] != SEPARATOR {
                    let (t, ok, err) = match_chunk(chunk, &name[i + 1..]);
                    if ok {
                        if pattern.is_empty() && !t.is_empty() {
                            i += 1;
                            continue;
                        }
                        name = t;
                        continue 'pattern;
                    }
                    if let Some(err) = err {
                        return Err(err);
                    }
                    i += 1;
                }
            }
            return Ok(false);
        }
        Ok(name.is_empty())
    }

    fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
        let mut star = false;
        while !pattern.is_empty() && pattern[0] == b'*' {
            pattern = &pattern[1..];
            star = true;
        }
        let mut inrange = false;
        let mut i = 0usize;
        while i < pattern.len() {
            match pattern[i] {
                b'\\' => {
                    if i + 1 < pattern.len() {
                        i += 1;
                    }
                }
                b'[' => inrange = true,
                b']' => inrange = false,
                b'*' => {
                    if !inrange {
                        return (star, &pattern[..i], &pattern[i..]);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        (star, pattern, &[])
    }

    fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> (&'a [u8], bool, Option<ErrBadPattern>) {
        let mut failed = false;
        while !chunk.is_empty() {
            failed = failed || s.is_empty();
            match chunk[0] {
                b'[' => {
                    let mut r = 0u32;
                    if !failed {
                        let (rr, n) = decode_rune(s);
                        r = rr;
                        s = &s[n..];
                    }
                    chunk = &chunk[1..];
                    let mut negated = false;
                    if !chunk.is_empty() && chunk[0] == b'^' {
                        negated = true;
                        chunk = &chunk[1..];
                    }
                    let mut matched = false;
                    let mut nrange = 0;
                    loop {
                        if !chunk.is_empty() && chunk[0] == b']' && nrange > 0 {
                            chunk = &chunk[1..];
                            break;
                        }
                        let (lo, rest) = match get_esc(chunk) {
                            Ok(v) => v,
                            Err(e) => return (&[], false, Some(e)),
                        };
                        chunk = rest;
                        let mut hi = lo;
                        if chunk[0] == b'-' {
                            let (h, rest) = match get_esc(&chunk[1..]) {
                                Ok(v) => v,
                                Err(e) => return (&[], false, Some(e)),
                            };
                            hi = h;
                            chunk = rest;
                        }
                        matched = matched || (lo <= r && r <= hi);
                        nrange += 1;
                    }
                    failed = failed || matched == negated;
                }
                b'?' => {
                    if !failed {
                        failed = s[0] == SEPARATOR;
                        let (_, n) = decode_rune(s);
                        s = &s[n..];
                    }
                    chunk = &chunk[1..];
                }
                c => {
                    let mut c = c;
                    if c == b'\\' {
                        chunk = &chunk[1..];
                        if chunk.is_empty() {
                            return (&[], false, Some(ErrBadPattern));
                        }
                        c = chunk[0];
                    }
                    if !failed {
                        failed = c != s[0];
                        s = &s[1..];
                    }
                    chunk = &chunk[1..];
                }
            }
        }
        if failed {
            return (&[], false, None);
        }
        (s, true, None)
    }

    fn get_esc(chunk: &[u8]) -> Result<(u32, &[u8]), ErrBadPattern> {
        if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
            return Err(ErrBadPattern);
        }
        let mut chunk = chunk;
        if chunk[0] == b'\\' {
            chunk = &chunk[1..];
            if chunk.is_empty() {
                return Err(ErrBadPattern);
            }
        }
        let (r, n) = decode_rune(chunk);
        if r == 0xfffd && n == 1 {
            return Err(ErrBadPattern);
        }
        let nchunk = &chunk[n..];
        if nchunk.is_empty() {
            return Err(ErrBadPattern);
        }
        Ok((r, nchunk))
    }

    fn has_meta(path: &str) -> bool {
        path.bytes().any(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
    }

    /// Go `filepath.Glob` (Unix).
    pub fn glob(pattern: &str) -> Result<Vec<String>, ErrBadPattern> {
        glob_with_limit(pattern, 0)
    }

    fn glob_with_limit(pattern: &str, depth: usize) -> Result<Vec<String>, ErrBadPattern> {
        const PATH_SEPARATORS_LIMIT: usize = 10000;
        if depth == PATH_SEPARATORS_LIMIT {
            return Err(ErrBadPattern);
        }
        match_pattern(pattern, "")?;
        if !has_meta(pattern) {
            if std::fs::symlink_metadata(Path::new(pattern)).is_err() {
                return Ok(Vec::new());
            }
            return Ok(vec![pattern.to_string()]);
        }
        let (dir, file) = split(pattern);
        let dir = clean_glob_path(dir);
        if !has_meta(&dir) {
            return glob_dir(&dir, file, Vec::new());
        }
        if dir == pattern {
            return Err(ErrBadPattern);
        }
        let m = glob_with_limit(&dir, depth + 1)?;
        let mut matches = Vec::new();
        for d in m {
            matches = glob_dir(&d, file, matches)?;
        }
        Ok(matches)
    }

    fn clean_glob_path(path: &str) -> String {
        match path {
            "" => ".".to_string(),
            "/" => path.to_string(),
            _ => path[..path.len() - 1].to_string(),
        }
    }

    fn glob_dir(dir: &str, pattern: &str, mut matches: Vec<String>) -> Result<Vec<String>, ErrBadPattern> {
        let Ok(meta) = std::fs::metadata(dir) else {
            return Ok(matches);
        };
        if !meta.is_dir() {
            return Ok(matches);
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(matches);
        };
        let mut names: Vec<String> = entries.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for n in names {
            if match_pattern(pattern, &n)? {
                matches.push(join(&[dir, &n]));
            }
        }
        Ok(matches)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_formatting_follows_go() {
        let cases = [
            ("2001:db8::1", "2001:db8::1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("2001:0:0:1:0:0:1:1", "2001::1:0:0:1:1"),
            ("::", "::"),
            ("::1", "::1"),
            ("1::", "1::"),
            ("1:0:2:0:3:0:4:0", "1:0:2:0:3:0:4:0"),
            ("::ffff:10.0.0.1", "10.0.0.1"),
        ];
        for (input, want) in cases {
            assert_eq!(parse_ip(input).go_string(), want, "{input}");
        }
    }

    #[test]
    fn parse_ip_rejects_what_go_rejects() {
        for bad in ["", "1.2.3", "01.2.3.4", "1.2.3.256", "fe80::1%eth0", "1.2.3.4 ", "::1::", "12345::"] {
            assert!(parse_ip(bad).is_nil(), "{bad}");
        }
        assert_eq!(parse_ip("::ffff:1.2.3.4").to4().unwrap().go_string(), "1.2.3.4");
    }

    #[test]
    fn parse_cidr_masks_like_go() {
        let (ip, net) = parse_cidr("192.0.2.77/24").unwrap();
        assert_eq!(ip.len(), 16);
        assert_eq!(net.ip.len(), 4);
        assert_eq!(net.go_string(), "192.0.2.0/24");
        assert!(parse_cidr("192.0.2.1/33").is_none());
        assert!(parse_cidr("192.0.2.1/").is_none());
        assert_eq!(parse_cidr("192.0.2.1/024").unwrap().1.go_string(), "192.0.2.0/24");
    }

    #[test]
    fn parse_mac_formats() {
        assert_eq!(parse_mac("BC:24:11:31:53:DB").unwrap().go_string(), "bc:24:11:31:53:db");
        assert_eq!(parse_mac("bc-24-11-31-53-db").unwrap().go_string(), "bc:24:11:31:53:db");
        assert_eq!(parse_mac("bc24.1131.53db").unwrap().go_string(), "bc:24:11:31:53:db");
        assert!(parse_mac("vmbr1").is_none());
        assert!(parse_mac("bc:24:11:31:53-db").is_none());
    }

    #[test]
    fn quote_matches_go() {
        assert_eq!(quote("vmbr0"), "\"vmbr0\"");
        assert_eq!(quote("a\"b\\c\n\x01"), "\"a\\\"b\\\\c\\n\\x01\"");
        assert_eq!(quote("br\u{e9}"), "\"br\u{e9}\"");
    }

    #[test]
    fn filepath_clean_and_join() {
        assert_eq!(filepath::clean("/etc/network/../x//y/."), "/etc/x/y");
        assert_eq!(filepath::join(&["/etc/network", "interfaces.d/*.cfg"]), "/etc/network/interfaces.d/*.cfg");
        assert_eq!(filepath::join(&["/etc/network", "../x"]), "/etc/x");
        assert_eq!(filepath::dir("/etc/network/interfaces"), "/etc/network");
        assert_eq!(filepath::dir("interfaces"), ".");
        assert_eq!(filepath::base("/etc/pve/lxc/101.conf"), "101.conf");
        assert_eq!(filepath::ext("101.conf"), ".conf");
    }

    #[test]
    fn filepath_match_follows_go() {
        let cases = [
            ("*.cfg", "a.cfg", true),
            ("*.cfg", ".hidden.cfg", true),
            ("*", "a/b", false),
            ("a?c", "abc", true),
            ("[a-c]x", "bx", true),
            ("[^a-c]x", "bx", false),
            ("\\*", "*", true),
        ];
        for (p, n, want) in cases {
            assert_eq!(filepath::match_pattern(p, n), Ok(want), "{p} {n}");
        }
        assert!(filepath::match_pattern("[", "x").is_err());
        assert!(filepath::match_pattern("a\\", "a").is_err());
    }
}
