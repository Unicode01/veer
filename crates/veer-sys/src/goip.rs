//! Go `net.IP`, `net.IPNet`, `net.ParseIP`, `net.ParseCIDR` and
//! `netip.ParseAddr` semantics on `std::net` types.
//!
//! A Go `net.IP` is a byte slice of 4 or 16 bytes, and an IPv4 address may
//! come in either form; most of Go's IP functions first try `To4()`. Here an
//! IP is a [`std::net::IpAddr`]: `V4` stands for the 4-byte form and `V6` for
//! the 16-byte form, so an IPv4-mapped `V6` (`::ffff:a.b.c.d`) behaves like
//! Go's 16-byte IPv4 address (it prints dotted, `to4` returns it). A nil
//! `net.IP` is `None`. `net.ParseIP` returns the 16-byte form in Go; here it
//! returns `V4` for an IPv4 literal, which no Go caller can tell apart except
//! by `len()`.
//!
//! RIIR-NEEDS: this is Go standard-library behaviour and could move to
//! veer-gocompat.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Go `ip.To4()`: the IPv4 address of a 4-byte IP or of an IPv4-mapped
/// 16-byte one.
pub fn to4(ip: &IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(*v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// The address in its 4-byte form when it has one (Go `To4()`, else the IP).
pub fn canonical(ip: &IpAddr) -> IpAddr {
    match to4(ip) {
        Some(v4) => IpAddr::V4(v4),
        None => *ip,
    }
}

/// The bytes of the IP in the form it has (4 or 16).
pub fn ip_bytes(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// An IP from 4 or 16 bytes, as Go's `net.IP(b)` of a netlink attribute.
/// Other lengths, which the kernel never sends, give `None`.
pub fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    }
}

/// Go `ip.To16()` bytes.
pub fn to16(ip: &IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Go `net.IP.String()`.
pub fn ip_string(ip: &IpAddr) -> String {
    if let Some(v4) = to4(ip) {
        return v4.to_string();
    }
    match ip {
        IpAddr::V6(v6) => ipv6_string(v6),
        IpAddr::V4(v4) => v4.to_string(),
    }
}

/// Go `net.IP.String()` of a possibly nil IP: "<nil>" for `None`.
pub fn ip_opt_string(ip: Option<&IpAddr>) -> String {
    match ip {
        Some(ip) => ip_string(ip),
        None => "<nil>".to_string(),
    }
}

/// netip's IPv6 text form: the longest run of two or more zero groups (the
/// first on a tie) becomes "::", hex in lower case.
pub fn ipv6_string(ip: &Ipv6Addr) -> String {
    let groups = ip.segments();
    let (mut zero_start, mut zero_end) = (255usize, 255usize);
    let mut i = 0;
    while i < 8 {
        let mut j = i;
        while j < 8 && groups[j] == 0 {
            j += 1;
        }
        let l = j - i;
        if l >= 2 && l > zero_end.wrapping_sub(zero_start) {
            zero_start = i;
            zero_end = j;
        }
        i += 1;
    }
    let mut out = String::with_capacity(39);
    let mut i = 0;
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

/// Go `ip.Equal(x)`: an IPv4 address equals its mapped 16-byte form.
pub fn ip_equal(a: &IpAddr, b: &IpAddr) -> bool {
    to16(a) == to16(b)
}

/// Go `ip.Equal(x)` with nil IPs: nil equals only nil.
pub fn ip_opt_equal(a: Option<&IpAddr>, b: Option<&IpAddr>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => ip_equal(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// Go `ip.IsUnspecified()`.
pub fn is_unspecified(ip: &IpAddr) -> bool {
    match to4(ip) {
        Some(v4) => v4.is_unspecified(),
        None => to16(ip) == [0u8; 16],
    }
}

/// Go `ip.IsLoopback()`.
pub fn is_loopback(ip: &IpAddr) -> bool {
    match to4(ip) {
        Some(v4) => v4.octets()[0] == 127,
        None => to16(ip) == Ipv6Addr::LOCALHOST.octets(),
    }
}

/// Go `ip.IsMulticast()`.
pub fn is_multicast(ip: &IpAddr) -> bool {
    match to4(ip) {
        Some(v4) => v4.octets()[0] & 0xf0 == 0xe0,
        None => to16(ip)[0] == 0xff,
    }
}

/// Go `ip.IsLinkLocalUnicast()`.
pub fn is_link_local_unicast(ip: &IpAddr) -> bool {
    match to4(ip) {
        Some(v4) => v4.octets()[0] == 169 && v4.octets()[1] == 254,
        None => {
            let b = to16(ip);
            b[0] == 0xfe && b[1] & 0xc0 == 0x80
        }
    }
}

/// Go `net.CIDRMask(ones, bits)`; `None` where Go returns nil.
pub fn cidr_mask(ones: i32, bits: i32) -> Option<Vec<u8>> {
    if bits != 32 && bits != 128 {
        return None;
    }
    if ones < 0 || ones > bits {
        return None;
    }
    let l = (bits / 8) as usize;
    let mut m = vec![0u8; l];
    let mut n = ones as u32;
    for byte in m.iter_mut() {
        if n >= 8 {
            *byte = 0xff;
            n -= 8;
            continue;
        }
        *byte = !(0xffu8.checked_shr(n).unwrap_or(0));
        n = 0;
    }
    Some(m)
}

/// Go `simpleMaskLength`: the prefix length of a canonical mask, or -1.
pub fn simple_mask_length(mask: &[u8]) -> i32 {
    let mut n = 0i32;
    let mut i = 0;
    while i < mask.len() {
        let v = mask[i];
        if v == 0xff {
            n += 8;
            i += 1;
            continue;
        }
        let mut v = v;
        while v & 0x80 != 0 {
            n += 1;
            v <<= 1;
        }
        if v != 0 {
            return -1;
        }
        for &rest in &mask[i + 1..] {
            if rest != 0 {
                return -1;
            }
        }
        break;
    }
    n
}

/// Go `ip.Mask(mask)` on raw bytes; `None` where Go returns nil.
pub fn mask_bytes(ip: &[u8], mask: &[u8]) -> Option<Vec<u8>> {
    let mut ip = ip;
    let mut mask = mask;
    if mask.len() == 16 && ip.len() == 4 && mask[..12].iter().all(|&b| b == 0xff) {
        mask = &mask[12..];
    }
    const V4_IN_V6: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
    if mask.len() == 4 && ip.len() == 16 && ip[..12] == V4_IN_V6 {
        ip = &ip[12..];
    }
    if ip.len() != mask.len() {
        return None;
    }
    Some(ip.iter().zip(mask).map(|(a, m)| a & m).collect())
}

/// Go `ip.Mask(net.CIDRMask(ones, bits))`.
pub fn ip_mask(ip: &IpAddr, ones: i32, bits: i32) -> Option<IpAddr> {
    let mask = cidr_mask(ones, bits)?;
    mask_bytes(&ip_bytes(ip), &mask).and_then(|b| ip_from_bytes(&b))
}

/// A Go `net.IPNet` with a canonical mask: `prefix_len` ones out of 32 bits
/// when `ip` is `V4`, out of 128 when it is `V6` (as the masks netlink and
/// `net.ParseCIDR` produce). The IP is kept as given, not masked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpNet {
    pub ip: IpAddr,
    pub prefix_len: u8,
}

impl IpNet {
    pub fn new(ip: IpAddr, prefix_len: u8) -> IpNet {
        IpNet { ip, prefix_len }
    }

    /// The mask's length in bits: 32 for `V4`, 128 for `V6`.
    pub fn bits(&self) -> i32 {
        match self.ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    /// Go `n.Mask` bytes.
    pub fn mask(&self) -> Vec<u8> {
        cidr_mask(self.prefix_len as i32, self.bits()).unwrap_or_default()
    }

    /// Go `n.Mask.Size()`.
    pub fn size(&self) -> (i32, i32) {
        let mask = self.mask();
        let ones = simple_mask_length(&mask);
        if ones == -1 {
            return (0, 0);
        }
        (ones, mask.len() as i32 * 8)
    }

    /// Go `networkNumberAndMask`.
    fn network_number_and_mask(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let ip = match to4(&self.ip) {
            Some(v4) => v4.octets().to_vec(),
            None => ip_bytes(&self.ip),
        };
        let mut m = self.mask();
        match m.len() {
            4 => {
                if ip.len() != 4 {
                    return None;
                }
            }
            16 => {
                if ip.len() == 4 {
                    m = m[12..].to_vec();
                }
            }
            _ => return None,
        }
        Some((ip, m))
    }

    /// Go `n.Contains(ip)`.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        let Some((nn, m)) = self.network_number_and_mask() else {
            return false;
        };
        let ip = match to4(ip) {
            Some(v4) => v4.octets().to_vec(),
            None => ip_bytes(ip),
        };
        if ip.len() != nn.len() {
            return false;
        }
        (0..ip.len()).all(|i| nn[i] & m[i] == ip[i] & m[i])
    }

    /// Go `n.IP.Mask(n.Mask)`.
    pub fn masked_ip(&self) -> Option<IpAddr> {
        mask_bytes(&ip_bytes(&self.ip), &self.mask()).and_then(|b| ip_from_bytes(&b))
    }
}

impl fmt::Display for IpNet {
    /// Go `(*IPNet).String()`: the IP as given (not masked) and the prefix
    /// length of the mask in the IP's 4- or 16-byte form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((nn, m)) = self.network_number_and_mask() else {
            return f.write_str("<nil>");
        };
        let nn_ip = ip_from_bytes(&nn).expect("4 or 16 bytes");
        let l = simple_mask_length(&m);
        if l == -1 {
            let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
            return write!(f, "{}/{}", ip_string(&nn_ip), hex);
        }
        write!(f, "{}/{}", ip_string(&nn_ip), l)
    }
}

/// Go `(*IPNet).String()` of a possibly nil network: "<nil>" for `None`.
pub fn ipnet_opt_string(n: Option<&IpNet>) -> String {
    match n {
        Some(n) => n.to_string(),
        None => "<nil>".to_string(),
    }
}

/// The error of [`parse_addr`], printed like Go's `netip.parseAddrError`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseAddrError {
    pub input: String,
    pub msg: &'static str,
    pub at: String,
}

impl fmt::Display for ParseAddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ParseAddr({:?}): {}", self.input, self.msg)?;
        if !self.at.is_empty() {
            write!(f, " (at {:?})", self.at)?;
        }
        Ok(())
    }
}

impl std::error::Error for ParseAddrError {}

fn addr_err(input: &str, msg: &'static str, at: &str) -> ParseAddrError {
    ParseAddrError { input: input.to_string(), msg, at: at.to_string() }
}

/// Go `netip.ParseAddr`: the address and its zone ("" when it has none).
pub fn parse_addr(s: &str) -> Result<(IpAddr, String), ParseAddrError> {
    for &c in s.as_bytes() {
        match c {
            b'.' => return parse_ipv4(s).map(|ip| (IpAddr::V4(ip), String::new())),
            b':' => return parse_ipv6(s).map(|(ip, zone)| (IpAddr::V6(ip), zone)),
            b'%' => return Err(addr_err(s, "missing IPv6 address", "")),
            _ => {}
        }
    }
    Err(addr_err(s, "unable to parse IP", ""))
}

fn parse_ipv4_fields(input: &str, off: usize, end: usize, fields: &mut [u8]) -> Result<(), ParseAddrError> {
    let s = &input.as_bytes()[off..end];
    let (mut val, mut pos, mut dig_len) = (0u32, 0usize, 0);
    for i in 0..s.len() {
        let c = s[i];
        if c.is_ascii_digit() {
            if dig_len == 1 && val == 0 {
                return Err(addr_err(input, "IPv4 field has octet with leading zero", ""));
            }
            val = val * 10 + (c - b'0') as u32;
            dig_len += 1;
            if val > 255 {
                return Err(addr_err(input, "IPv4 field has value >255", ""));
            }
        } else if c == b'.' {
            if i == 0 || i == s.len() - 1 || s[i - 1] == b'.' {
                return Err(addr_err(input, "IPv4 field must have at least one digit", &String::from_utf8_lossy(&s[i..])));
            }
            if pos == 3 {
                return Err(addr_err(input, "IPv4 address too long", ""));
            }
            fields[pos] = val as u8;
            pos += 1;
            val = 0;
            dig_len = 0;
        } else {
            return Err(addr_err(input, "unexpected character", &String::from_utf8_lossy(&s[i..])));
        }
    }
    if pos < 3 {
        return Err(addr_err(input, "IPv4 address too short", ""));
    }
    fields[3] = val as u8;
    Ok(())
}

fn parse_ipv4(s: &str) -> Result<Ipv4Addr, ParseAddrError> {
    let mut fields = [0u8; 4];
    parse_ipv4_fields(s, 0, s.len(), &mut fields)?;
    Ok(Ipv4Addr::from(fields))
}

fn parse_ipv6(input: &str) -> Result<(Ipv6Addr, String), ParseAddrError> {
    let mut s = input.as_bytes();
    let mut zone = String::new();
    if let Some(i) = s.iter().position(|&c| c == b'%') {
        zone = String::from_utf8_lossy(&s[i + 1..]).into_owned();
        s = &s[..i];
        if zone.is_empty() {
            return Err(addr_err(input, "zone must be a non-empty string", ""));
        }
    }
    let at = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    let mut ip = [0u8; 16];
    let mut ellipsis: isize = -1;
    if s.len() >= 2 && s[0] == b':' && s[1] == b':' {
        ellipsis = 0;
        s = &s[2..];
        if s.is_empty() {
            return Ok((Ipv6Addr::UNSPECIFIED, zone));
        }
    }
    let mut i = 0usize;
    while i < 16 {
        let mut off = 0;
        let mut acc: u32 = 0;
        while off < s.len() {
            let c = s[off];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => break,
            };
            acc = (acc << 4) + d as u32;
            if off > 3 {
                return Err(addr_err(input, "each group must have 4 or less digits", &at(s)));
            }
            if acc > u16::MAX as u32 {
                return Err(addr_err(input, "IPv6 field has value >=2^16", &at(s)));
            }
            off += 1;
        }
        if off == 0 {
            return Err(addr_err(input, "each colon-separated field must have at least one digit", &at(s)));
        }
        if off < s.len() && s[off] == b'.' {
            if ellipsis < 0 && i != 12 {
                return Err(addr_err(input, "embedded IPv4 address must replace the final 2 fields of the address", &at(s)));
            }
            if i + 4 > 16 {
                return Err(addr_err(input, "too many hex fields to fit an embedded IPv4 at the end of the address", &at(s)));
            }
            let mut end = input.len();
            if !zone.is_empty() {
                end -= zone.len() + 1;
            }
            parse_ipv4_fields(input, end - s.len(), end, &mut ip[i..i + 4])?;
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
            return Err(addr_err(input, "unexpected character, want colon", &at(s)));
        } else if s.len() == 1 {
            return Err(addr_err(input, "colon must be followed by more characters", &at(s)));
        }
        s = &s[1..];
        if s[0] == b':' {
            if ellipsis >= 0 {
                return Err(addr_err(input, "multiple :: in address", &at(s)));
            }
            ellipsis = i as isize;
            s = &s[1..];
            if s.is_empty() {
                break;
            }
        }
    }
    if !s.is_empty() {
        return Err(addr_err(input, "trailing garbage after address", &at(s)));
    }
    if i < 16 {
        if ellipsis < 0 {
            return Err(addr_err(input, "address string too short", ""));
        }
        let e = ellipsis as usize;
        let n = 16 - i;
        let mut j = i as isize - 1;
        while j >= ellipsis {
            ip[j as usize + n] = ip[j as usize];
            j -= 1;
        }
        for b in &mut ip[e..e + n] {
            *b = 0;
        }
    } else if ellipsis >= 0 {
        return Err(addr_err(input, "the :: must expand to at least one field of zeros", ""));
    }
    Ok((Ipv6Addr::from(ip), zone))
}

/// Go `net.ParseIP`: `None` for anything that is not an IP literal, zones
/// included.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    match parse_addr(s) {
        Ok((ip, zone)) if zone.is_empty() => Some(ip),
        _ => None,
    }
}

/// The error of [`parse_cidr`], Go's `*net.ParseError` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseCidrError(pub String);

impl fmt::Display for ParseCidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid CIDR address: {}", self.0)
    }
}

impl std::error::Error for ParseCidrError {}

/// Go `dtoi`: the decimal number at the start of `s`, how many bytes it took,
/// and whether it parsed.
fn dtoi(s: &str) -> (i64, usize, bool) {
    const BIG: i64 = 0xFF_FFFF;
    let b = s.as_bytes();
    let mut n: i64 = 0;
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        n = n * 10 + (b[i] - b'0') as i64;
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

/// Go `net.ParseCIDR`: the IP as written and its network, masked.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, IpNet), ParseCidrError> {
    let err = || ParseCidrError(s.to_string());
    let (addr, mask) = s.split_once('/').ok_or_else(err)?;
    let (ip, zone) = parse_addr(addr).map_err(|_| err())?;
    if !zone.is_empty() {
        return Err(err());
    }
    let bit_len = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let (n, i, ok) = dtoi(mask);
    if !ok || i != mask.len() || n < 0 || n > bit_len {
        return Err(err());
    }
    let net_ip = ip_mask(&ip, n as i32, bit_len as i32).ok_or_else(err)?;
    Ok((ip, IpNet { ip: net_ip, prefix_len: n as u8 }))
}

/// A Go `net.HardwareAddr` printed like `HardwareAddr.String()`: lower-case
/// hex pairs joined by ':' ("" when empty).
pub fn hardware_addr_string(addr: &[u8]) -> String {
    addr.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Go `net.ParseMAC`: colon or dash pairs, or dotted quads; 6, 8 or 20
/// bytes. `None` is Go's error.
pub fn parse_mac(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() < 14 {
        return None;
    }
    let xtoi2 = |s: &[u8], e: u8| -> Option<u8> {
        if s.len() > 2 && s[2] != e {
            return None;
        }
        let hex = |c: u8| (c as char).to_digit(16);
        Some((hex(*s.first()?)? * 16 + hex(*s.get(1)?)?) as u8)
    };
    if s[2] == b':' || s[2] == b'-' {
        if (s.len() + 1) % 3 != 0 {
            return None;
        }
        let n = (s.len() + 1) / 3;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        return (0..n).map(|i| xtoi2(&s[3 * i..], s[2])).collect();
    }
    if s[4] == b'.' {
        if (s.len() + 1) % 5 != 0 {
            return None;
        }
        let n = 2 * (s.len() + 1) / 5;
        if n != 6 && n != 8 && n != 20 {
            return None;
        }
        let mut hw = Vec::with_capacity(n);
        for x in (0..n / 2).map(|i| 5 * i) {
            hw.push(xtoi2(&s[x..x + 2], 0)?);
            hw.push(xtoi2(&s[x + 2..], s[4])?);
        }
        return Some(hw);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mac_follows_go() {
        assert_eq!(parse_mac("BC:24:11:31:53:DB"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("bc-24-11-31-53-db"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("bc24.1131.53db"), Some(vec![0xbc, 0x24, 0x11, 0x31, 0x53, 0xdb]));
        assert_eq!(parse_mac("02:00:00:00:00:00:00:01").map(|m| m.len()), Some(8));
        for bad in ["vmbr1", "bc:24:11:31:53-db", "bc:24:11:31:53:d", "zz:24:11:31:53:db", "bc:24:11:31:53:db:", "02:00:5e:10:00"] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
    }

    #[test]
    fn ip_strings_follow_go() {
        for (input, want) in [
            ("1.2.3.4", "1.2.3.4"),
            ("::ffff:1.2.3.4", "1.2.3.4"),
            ("2001:db8::1", "2001:db8::1"),
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("::", "::"),
            ("::1", "::1"),
            ("1::", "1::"),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2:3:4:5:6"),
            ("2001:db8:0:1:2:3:4:5", "2001:db8:0:1:2:3:4:5"),
            ("fe80::1:2", "fe80::1:2"),
            ("::1.2.3.4", "::102:304"),
        ] {
            let ip = parse_ip(input).unwrap_or_else(|| panic!("parse {input}"));
            assert_eq!(ip_string(&ip), want, "{input}");
        }
    }

    #[test]
    fn parse_rejects_what_go_rejects() {
        for input in ["", "1.2.3", "01.2.3.4", "1.2.3.256", "1.2.3.4.5", "fe80::1%eth0", "1:2:3:4:5:6:7:8:9", "::1::", "12345::", "1.2.3.4 "] {
            assert!(parse_ip(input).is_none(), "{input:?}");
        }
        assert_eq!(parse_addr("fe80::1%eth0").unwrap().1, "eth0");
        assert_eq!(
            parse_addr("01.2.3.4").unwrap_err().to_string(),
            "ParseAddr(\"01.2.3.4\"): IPv4 field has octet with leading zero"
        );
    }

    #[test]
    fn cidr_follows_go() {
        let (ip, net) = parse_cidr("192.0.2.77/24").unwrap();
        assert_eq!(ip_string(&ip), "192.0.2.77");
        assert_eq!(net.to_string(), "192.0.2.0/24");
        let (_, net) = parse_cidr("2001:db8:1::1234/64").unwrap();
        assert_eq!(net.to_string(), "2001:db8:1::/64");
        let (_, net) = parse_cidr("::ffff:10.0.0.1/120").unwrap();
        assert_eq!(net.to_string(), "10.0.0.0/24");
        assert!(net.contains(&"10.0.0.9".parse().unwrap()));
        for bad in ["10.0.0.1", "10.0.0.1/33", "10.0.0.1/", "10.0.0.1/+8", "fe80::1%x/64", "::/129"] {
            assert_eq!(parse_cidr(bad).unwrap_err().to_string(), format!("invalid CIDR address: {bad}"));
        }
        // Go prints an IPNet's IP unmasked.
        let unmasked = IpNet::new("10.1.2.3".parse().unwrap(), 8);
        assert_eq!(unmasked.to_string(), "10.1.2.3/8");
        let mapped = IpNet::new("::ffff:1.2.3.4".parse().unwrap(), 64);
        assert_eq!(mapped.to_string(), "1.2.3.4/0");
    }

    #[test]
    fn predicates_follow_go() {
        let ip = |s: &str| parse_ip(s).unwrap();
        assert!(is_unspecified(&ip("0.0.0.0")) && is_unspecified(&ip("::")) && is_unspecified(&ip("::ffff:0.0.0.0")));
        assert!(is_link_local_unicast(&ip("169.254.1.1")) && is_link_local_unicast(&ip("fe80::1")));
        assert!(is_multicast(&ip("224.0.0.1")) && is_multicast(&ip("ff02::1")));
        assert!(is_loopback(&ip("127.0.0.2")) && is_loopback(&ip("::1")));
        assert!(ip_equal(&ip("1.2.3.4"), &ip("::ffff:1.2.3.4")));
        assert_eq!(hardware_addr_string(&[0, 0x1a, 0xff, 1, 2, 3]), "00:1a:ff:01:02:03");
        assert_eq!(cidr_mask(20, 32).unwrap(), vec![255, 255, 240, 0]);
    }
}
