//! Go `net.IP`, `net.IPMask`, `net.IPNet`, `net.ParseIP` and `net.ParseCIDR`
//! as Go 1.26 implements them (parsing is `net/netip`'s), and
//! `net.HardwareAddr.String`.

use std::fmt;

const V4_IN_V6_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// A Go `net.IP`: 4 or 16 bytes, or empty for nil (any other length prints
/// as `?hex`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetIp(pub Vec<u8>);

impl NetIp {
    /// Go `nil`.
    pub fn nil() -> Self {
        NetIp(Vec::new())
    }

    pub fn from_slice(bytes: &[u8]) -> Self {
        NetIp(bytes.to_vec())
    }

    /// A 4-byte IP, as `net.IP{a, b, c, d}` or `ip.To4()` gives.
    pub fn from4(octets: [u8; 4]) -> Self {
        NetIp(octets.to_vec())
    }

    /// Go `net.IPv4(a, b, c, d)`: the 16-byte IPv4-in-IPv6 form.
    pub fn ipv4(a: u8, b: u8, c: u8, d: u8) -> Self {
        let mut out = V4_IN_V6_PREFIX.to_vec();
        out.extend_from_slice(&[a, b, c, d]);
        NetIp(out)
    }

    pub fn from16(bytes: [u8; 16]) -> Self {
        NetIp(bytes.to_vec())
    }

    pub fn is_nil(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Go `ip.To4()`.
    pub fn to4(&self) -> Option<[u8; 4]> {
        match self.0.len() {
            4 => Some([self.0[0], self.0[1], self.0[2], self.0[3]]),
            16 if self.0[..12] == V4_IN_V6_PREFIX => {
                Some([self.0[12], self.0[13], self.0[14], self.0[15]])
            }
            _ => None,
        }
    }

    /// Go `ip.To16()`.
    pub fn to16(&self) -> Option<[u8; 16]> {
        match self.0.len() {
            4 => {
                let mut out = [0u8; 16];
                out[..12].copy_from_slice(&V4_IN_V6_PREFIX);
                out[12..].copy_from_slice(&self.0);
                Some(out)
            }
            16 => {
                let mut out = [0u8; 16];
                out.copy_from_slice(&self.0);
                Some(out)
            }
            _ => None,
        }
    }

    /// Go `ip.Equal(x)`.
    pub fn equal(&self, other: &NetIp) -> bool {
        let (a, b) = (&self.0, &other.0);
        if a.len() == b.len() {
            return a == b;
        }
        if a.len() == 4 && b.len() == 16 {
            return b[..12] == V4_IN_V6_PREFIX && a[..] == b[12..];
        }
        if a.len() == 16 && b.len() == 4 {
            return a[..12] == V4_IN_V6_PREFIX && a[12..] == b[..];
        }
        false
    }

    /// Go `ip.IsLinkLocalUnicast()`.
    pub fn is_link_local_unicast(&self) -> bool {
        if let Some(ip4) = self.to4() {
            return ip4[0] == 169 && ip4[1] == 254;
        }
        self.0.len() == 16 && self.0[0] == 0xfe && self.0[1] & 0xc0 == 0x80
    }

    /// Go `ip.Mask(mask)`; empty (nil) when the lengths do not fit.
    pub fn mask(&self, mask: &IpMask) -> NetIp {
        let mut m: &[u8] = &mask.0;
        let mut ip: &[u8] = &self.0;
        if m.len() == 16 && ip.len() == 4 && m[..12].iter().all(|b| *b == 0xff) {
            m = &m[12..];
        }
        if m.len() == 4 && ip.len() == 16 && ip[..12] == V4_IN_V6_PREFIX {
            ip = &ip[12..];
        }
        if ip.len() != m.len() {
            return NetIp::nil();
        }
        NetIp(ip.iter().zip(m).map(|(a, b)| a & b).collect())
    }
}

impl fmt::Display for NetIp {
    /// Go `ip.String()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ip = &self.0;
        if ip.is_empty() {
            return f.write_str("<nil>");
        }
        if ip.len() != 4 && ip.len() != 16 {
            f.write_str("?")?;
            for byte in ip {
                write!(f, "{byte:02x}")?;
            }
            return Ok(());
        }
        if let Some(v4) = self.to4() {
            return write!(f, "{}.{}.{}.{}", v4[0], v4[1], v4[2], v4[3]);
        }
        let groups: Vec<u16> = (0..8)
            .map(|i| u16::from_be_bytes([ip[2 * i], ip[2 * i + 1]]))
            .collect();
        // The longest run of two or more zero groups, the first one on a tie.
        let (mut zero_start, mut zero_end) = (255usize, 255usize);
        let mut i = 0;
        while i < 8 {
            let mut j = i;
            while j < 8 && groups[j] == 0 {
                j += 1;
            }
            let run = j - i;
            if run >= 2 && run > zero_end.wrapping_sub(zero_start) & 0xff {
                zero_start = i;
                zero_end = j;
            }
            i += 1;
        }
        let mut i = 0;
        while i < 8 {
            if i == zero_start {
                f.write_str("::")?;
                i = zero_end;
                if i >= 8 {
                    break;
                }
            } else if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{:x}", groups[i])?;
            i += 1;
        }
        Ok(())
    }
}

/// A Go `net.IPMask`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpMask(pub Vec<u8>);

impl IpMask {
    /// Go `net.CIDRMask(ones, bits)` (callers keep ones within bits).
    pub fn cidr(ones: usize, bits: usize) -> IpMask {
        let mut out = vec![0u8; bits / 8];
        let mut remaining = ones;
        for byte in out.iter_mut() {
            if remaining >= 8 {
                *byte = 0xff;
                remaining -= 8;
                continue;
            }
            *byte = !(0xffu8 >> remaining);
            remaining = 0;
        }
        IpMask(out)
    }

    /// Go `mask.Size()`.
    pub fn size(&self) -> (usize, usize) {
        match simple_mask_length(&self.0) {
            Some(ones) => (ones, self.0.len() * 8),
            None => (0, 0),
        }
    }
}

impl fmt::Display for IpMask {
    /// Go `mask.String()`: hex, or `<nil>` when empty.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("<nil>");
        }
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn simple_mask_length(mask: &[u8]) -> Option<usize> {
    let mut n = 0;
    for (i, value) in mask.iter().enumerate() {
        let mut v = *value;
        if v == 0xff {
            n += 8;
            continue;
        }
        while v & 0x80 != 0 {
            n += 1;
            v <<= 1;
        }
        if v != 0 {
            return None;
        }
        if mask[i + 1..].iter().any(|b| *b != 0) {
            return None;
        }
        break;
    }
    Some(n)
}

/// A Go `net.IPNet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct IpNet {
    pub ip: NetIp,
    pub mask: IpMask,
}

impl fmt::Display for IpNet {
    /// Go `(*IPNet).String()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ip = match self.ip.to4() {
            Some(v4) => NetIp::from4(v4),
            None => {
                if self.ip.len() != 16 {
                    return f.write_str("<nil>");
                }
                self.ip.clone()
            }
        };
        let mask: &[u8] = match self.mask.0.len() {
            4 => {
                if ip.len() != 4 {
                    return f.write_str("<nil>");
                }
                &self.mask.0
            }
            16 if ip.len() == 4 => &self.mask.0[12..],
            16 => &self.mask.0,
            _ => return f.write_str("<nil>"),
        };
        match simple_mask_length(mask) {
            Some(ones) => write!(f, "{ip}/{ones}"),
            None => write!(f, "{ip}/{}", IpMask(mask.to_vec())),
        }
    }
}

/// Go `*net.ParseError` for a CIDR: `invalid CIDR address: <text>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseError {
    pub text: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR address: {}", self.text)
    }
}

impl std::error::Error for ParseError {}

/// A parsed `netip.Addr`: 16 bytes, whether it is a plain IPv4 address, and
/// whether a zone was given.
struct ParsedAddr {
    bytes: [u8; 16],
    is4: bool,
    has_zone: bool,
}

/// Go `net.ParseIP`: the 16-byte form, or nil.
pub fn parse_ip(text: &str) -> NetIp {
    match parse_addr(text.as_bytes()) {
        Some(addr) if !addr.has_zone => NetIp::from16(addr.bytes),
        _ => NetIp::nil(),
    }
}

/// Go `net.ParseCIDR`: the address (16 bytes) and the masked network.
pub(crate) fn parse_cidr(text: &str) -> Result<(NetIp, IpNet), ParseError> {
    let err = || ParseError { text: text.to_string() };
    let (addr_text, mask_text) = text.split_once('/').ok_or_else(err)?;
    let addr = parse_addr(addr_text.as_bytes()).ok_or_else(err)?;
    if addr.has_zone {
        return Err(err());
    }
    let bit_len = if addr.is4 { 32 } else { 128 };
    let (n, consumed, ok) = dtoi(mask_text.as_bytes());
    if !ok || consumed != mask_text.len() || n > bit_len {
        return Err(err());
    }
    let mask = IpMask::cidr(n, bit_len);
    let ip = NetIp::from16(addr.bytes);
    let net = IpNet { ip: ip.mask(&mask), mask };
    Ok((ip, net))
}

/// Go net's `dtoi`.
fn dtoi(s: &[u8]) -> (usize, usize, bool) {
    const BIG: usize = 0xFF_FFFF;
    let mut n = 0usize;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        n = n * 10 + usize::from(s[i] - b'0');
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

/// Go `netip.ParseAddr`.
fn parse_addr(s: &[u8]) -> Option<ParsedAddr> {
    for c in s {
        match c {
            b'.' => {
                let mut fields = [0u8; 4];
                parse_ipv4_fields(s, &mut fields)?;
                let mut bytes = [0u8; 16];
                bytes[..12].copy_from_slice(&V4_IN_V6_PREFIX);
                bytes[12..].copy_from_slice(&fields);
                return Some(ParsedAddr { bytes, is4: true, has_zone: false });
            }
            b':' => return parse_ipv6(s),
            b'%' => return None,
            _ => {}
        }
    }
    None
}

/// Go `netip.parseIPv4Fields` over s.
fn parse_ipv4_fields(s: &[u8], fields: &mut [u8; 4]) -> Option<()> {
    let mut val: u32 = 0;
    let mut pos = 0;
    let mut dig_len = 0;
    for i in 0..s.len() {
        let c = s[i];
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return None;
            }
            val = val * 10 + u32::from(c - b'0');
            dig_len += 1;
            if val > 255 {
                return None;
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                return None;
            }
            if pos == 3 {
                return None;
            }
            fields[pos] = val as u8;
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return None;
        }
    }
    if pos < 3 {
        return None;
    }
    fields[3] = val as u8;
    Some(())
}

/// Go `netip.parseIPv6`.
fn parse_ipv6(input: &[u8]) -> Option<ParsedAddr> {
    let mut s = input;
    let mut has_zone = false;
    if let Some(i) = s.iter().position(|c| *c == b'%') {
        let zone = &s[i + 1..];
        if zone.is_empty() {
            return None;
        }
        has_zone = true;
        s = &s[..i];
    }
    let mut ip = [0u8; 16];
    let mut ellipsis: isize = -1;
    if s.len() >= 2 && s[0] == b':' && s[1] == b':' {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Some(ParsedAddr { bytes: [0u8; 16], is4: false, has_zone });
        }
    }
    let mut i: usize = 0;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while off < s.len() {
            let c = s[off];
            let digit = match c {
                b'0'..=b'9' => u32::from(c - b'0'),
                b'a'..=b'f' => u32::from(c - b'a' + 10),
                b'A'..=b'F' => u32::from(c - b'A' + 10),
                _ => break,
            };
            acc = (acc << 4) + digit;
            if off > 3 {
                return None;
            }
            if acc > 0xffff {
                return None;
            }
            off += 1;
        }
        if off == 0 {
            return None;
        }
        if off < s.len() && s[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return None;
            }
            if i + 4 > 16 {
                return None;
            }
            let mut fields = [0u8; 4];
            parse_ipv4_fields(s, &mut fields)?;
            ip[i..i + 4].copy_from_slice(&fields);
            s = &[];
            i += 4;
            break;
        }
        ip[i] = (acc >> 8) as u8;
        ip[i + 1] = acc as u8;
        i += 2;
        s = &s[off..];
        if s.is_empty() {
            break;
        }
        if s[0] != b':' {
            return None;
        } else if s.len() == 1 {
            return None;
        }
        s = &s[1..];
        if s[0] == b':' {
            if ellipsis >= 0 {
                return None;
            }
            ellipsis = i as isize;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return None;
    }
    if i < 16 {
        if ellipsis < 0 {
            return None;
        }
        let ellipsis = ellipsis as usize;
        let n = 16 - i;
        let mut j = i as isize - 1;
        while j >= ellipsis as isize {
            ip[j as usize + n] = ip[j as usize];
            j -= 1;
        }
        for byte in &mut ip[ellipsis..ellipsis + n] {
            *byte = 0;
        }
    } else if ellipsis >= 0 {
        return None;
    }
    Some(ParsedAddr { bytes: ip, is4: false, has_zone })
}

/// Go `net.HardwareAddr.String()`.
pub(crate) fn hardware_addr_string(addr: &[u8]) -> String {
    let mut out = String::with_capacity(addr.len() * 3);
    for (i, byte) in addr.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
