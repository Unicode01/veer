//! The IP addresses of a rule set, for the kernel's direct table
//! (DESIGN-V2.md §4.11). Reads what the cores read: Mihomo rule providers
//! (`.mrs`, YAML, text), sing-box rule sets (`.srs`, JSON) and one country
//! of `GeoIP.dat`. Only rules that match on the destination address alone
//! count: a domain, a port or a combination cannot be decided from a
//! packet's destination, so those are counted as skipped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use veer_plugin::{Result, Value};

use crate::files::RuleFile;
use crate::{bounds, fail, zstd};

/// A whole file (or an unpacked one) is at most this large; GeoIP.dat is
/// read piece by piece and may be larger.
const FILE_MAX: u64 = 16 << 20;
const UNPACKED_MAX: usize = 48 << 20;
/// files.read returns at most 1 MiB per call.
const READ_MAX: usize = 1 << 20;
/// What GeoIP.dat is read in: most countries are smaller.
const WINDOW: usize = 64 << 10;
/// Ranges of one kind that are held. A longer list is joined where it can
/// be; when more than half are left, they fill the direct table twice.
const RANGES_MAX: usize = 1 << 18;

/// Reads at most this many bytes at this offset.
pub type ReadAt<'a> = dyn Fn(u64, usize) -> Result<Vec<u8>> + 'a;

/// Address ranges, both ends included. An IPv4 address is its 32 bits.
#[derive(Default, Debug, PartialEq)]
pub struct IpSet {
    pub v4: Vec<(u128, u128)>,
    pub v6: Vec<(u128, u128)>,
    /// Rules that are not about the destination address alone.
    pub skipped: u64,
    /// There were more ranges than any direct table takes; the rest is
    /// not here.
    pub overflow: bool,
}

fn invalid(what: &str) -> veer_plugin::Error {
    fail("ruleset_invalid", what)
}

impl IpSet {
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn add(&mut self, from: IpAddr, to: IpAddr) -> bool {
        let Some((v4, from, to)) = ends(from, to) else { return false };
        let list = if v4 { &mut self.v4 } else { &mut self.v6 };
        if list.len() >= RANGES_MAX && !self.overflow {
            join(list);
            self.overflow = list.len() > RANGES_MAX / 2;
        }
        if !self.overflow {
            list.push((from, to));
        }
        true
    }

    fn add_prefix(&mut self, address: IpAddr, bits: u32) -> bool {
        match address {
            IpAddr::V4(address) if bits <= 32 => {
                let host = u32::MAX.checked_shr(bits).unwrap_or(0);
                self.add(Ipv4Addr::from_bits(address.to_bits() & !host).into(), Ipv4Addr::from_bits(address.to_bits() | host).into())
            }
            IpAddr::V6(address) if bits <= 128 => {
                let host = u128::MAX.checked_shr(bits).unwrap_or(0);
                self.add(Ipv6Addr::from_bits(address.to_bits() & !host).into(), Ipv6Addr::from_bits(address.to_bits() | host).into())
            }
            _ => false,
        }
    }

    /// `1.0.1.0/24` or a single address.
    fn add_text(&mut self, text: &str) -> bool {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, Some(bits)),
            None => (text, None),
        };
        let Ok(address) = address.parse::<IpAddr>() else { return false };
        match bits {
            None => self.add(address, address),
            Some(bits) => bits.parse().is_ok_and(|bits| self.add_prefix(address, bits)),
        }
    }

    pub fn extend(&mut self, other: IpSet) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
        self.skipped += other.skipped;
    }

    /// Joins the ranges that touch.
    pub fn join(&mut self) {
        join(&mut self.v4);
        join(&mut self.v6);
    }
}

/// Sorts ranges and joins those that touch.
fn join(ranges: &mut Vec<(u128, u128)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let touches = next.0 <= last.1.saturating_add(1);
        if touches {
            last.1 = last.1.max(next.1);
        }
        touches
    });
}

/// The two ends of a range as numbers, and whether they are IPv4. None when
/// it ends before it starts, or in the other family.
fn ends(from: IpAddr, to: IpAddr) -> Option<(bool, u128, u128)> {
    let (v4, from, to) = match (unmapped(from), unmapped(to)) {
        (IpAddr::V4(from), IpAddr::V4(to)) => (true, from.to_bits().into(), to.to_bits().into()),
        (IpAddr::V6(from), IpAddr::V6(to)) => (false, from.to_bits(), to.to_bits()),
        _ => return None,
    };
    (from <= to).then_some((v4, from, to))
}

fn unmapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// The fewest prefixes (length, address) that cover `ranges` of `width`-bit
/// addresses, in order of address. None when there are more than `max`: one
/// range can take two for every bit.
pub fn prefixes(mut ranges: Vec<(u128, u128)>, width: u32, max: usize) -> Option<Vec<(u32, u128)>> {
    join(&mut ranges);
    let mut out = Vec::with_capacity(ranges.len());
    for (mut from, to) in ranges {
        loop {
            if out.len() == max {
                return None;
            }
            // The largest block that starts here and does not pass the end.
            let span = to - from;
            let fits = if span == u128::MAX { 128 } else { (span + 1).ilog2() };
            let bits = from.trailing_zeros().min(fits).min(width);
            out.push((width - bits, from));
            let last = from + if bits == 128 { u128::MAX } else { (1 << bits) - 1 };
            if last >= to {
                break;
            }
            from = last + 1;
        }
    }
    Some(out)
}

/// The destination addresses of a rule-set file of `size` bytes. `value` is
/// the country of `GeoIP.dat`.
pub fn parse(kind: RuleFile, value: &str, size: u64, read: &ReadAt<'_>) -> Result<IpSet> {
    let set = parse_all(kind, value, size, read)?;
    if set.overflow {
        return Err(fail("steer_set_too_large", "The rule set has more addresses than the direct table takes"));
    }
    Ok(set)
}

fn parse_all(kind: RuleFile, value: &str, size: u64, read: &ReadAt<'_>) -> Result<IpSet> {
    if let RuleFile::Geo(name) = kind {
        return match name {
            "GeoIP.dat" => geoip(value, size, read),
            _ => Err(fail("steer_set_unsupported", &format!("{name} cannot be a direct destination list; use GeoIP.dat or an IP rule set"))),
        };
    }
    if size > FILE_MAX {
        return Err(fail("steer_set_too_large", "The rule set is too large for a direct destination list (16 MiB at most)"));
    }
    let mut data = Vec::with_capacity(size as usize);
    while (data.len() as u64) < size {
        let part = read(data.len() as u64, READ_MAX.min(size as usize - data.len()))?;
        if part.is_empty() {
            return Err(invalid("The rule set ends early"));
        }
        data.extend_from_slice(&part);
    }
    match kind {
        RuleFile::Provider("mrs") => mrs(&data),
        RuleFile::RuleSet("binary") => srs(&data),
        RuleFile::RuleSet(_) => source(&data),
        _ => Ok(list(&String::from_utf8_lossy(&data), kind == RuleFile::Provider("yaml"))),
    }
}

/// A Mihomo text or YAML rule list: bare prefixes (behavior ipcidr) and
/// `IP-CIDR` rules (classical).
fn list(text: &str, yaml: bool) -> IpSet {
    let mut set = IpSet::default();
    let mut inside = !yaml;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if yaml && !line.starts_with('-') {
            inside = matches!(line.split_once(':'), Some(("payload" | "rules", rest)) if rest.trim().is_empty() || rest.trim().starts_with('#'));
            continue;
        }
        if !inside {
            continue;
        }
        let item = if yaml { scalar(&line[1..]) } else { line };
        let mut words = item.split(',').map(str::trim);
        let first = words.next().unwrap_or("");
        let added = match first.to_ascii_uppercase().as_str() {
            "IP-CIDR" | "IP-CIDR6" => words.next().is_some_and(|prefix| set.add_text(prefix)),
            _ => words.next().is_none() && set.add_text(first),
        };
        if !added {
            set.skipped += 1;
        }
    }
    set
}

/// A YAML list item as its text: quotes and a trailing comment removed.
fn scalar(item: &str) -> &str {
    let item = item.trim();
    for quote in ['\'', '"'] {
        if let Some(rest) = item.strip_prefix(quote) {
            return rest.split(quote).next().unwrap_or("").trim();
        }
    }
    item.split(" #").next().unwrap_or("").trim()
}

/// A sing-box source rule set.
fn source(data: &[u8]) -> Result<IpSet> {
    let text = String::from_utf8_lossy(data);
    let value = bounds::json(text.trim_start_matches('\u{feff}')).ok_or_else(|| invalid("The rule set is not valid JSON or takes too much memory"))?;
    let mut set = IpSet::default();
    for rule in value.get("rules").and_then(Value::as_array).ok_or_else(|| invalid("The rule set has no rules"))? {
        source_rule(rule, &mut set, 0);
    }
    Ok(set)
}

fn source_rule(rule: &Value, set: &mut IpSet, depth: usize) {
    let Some(fields) = rule.as_object() else { return };
    let is = |name: &str, text: &str| rule.get(name).and_then(Value::as_str) == Some(text);
    let inverted = rule.get("invert").and_then(Value::as_bool) == Some(true);
    if is("type", "logical") {
        match rule.get("rules").and_then(Value::as_array) {
            Some(rules) if is("mode", "or") && !inverted && depth < 16 => rules.iter().for_each(|rule| source_rule(rule, set, depth + 1)),
            _ => set.skipped += 1,
        }
        return;
    }
    // Destination names and addresses are alternatives; anything else is a
    // further condition.
    let plain = fields.keys().all(|key| matches!(key.as_str(), "type" | "invert" | "ip_cidr" | "domain" | "domain_suffix" | "domain_keyword" | "domain_regex"));
    let addresses: Vec<&str> = match rule.get("ip_cidr") {
        Some(Value::String(text)) => vec![text],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !plain || inverted || addresses.is_empty() {
        set.skipped += 1;
        return;
    }
    for address in addresses {
        if !set.add_text(address) {
            set.skipped += 1;
        }
    }
    if fields.keys().any(|key| key.starts_with("domain")) {
        set.skipped += 1;
    }
}

/// A cursor over unpacked bytes.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, count: u64) -> Result<&'a [u8]> {
        if count > self.0.len() as u64 {
            return Err(invalid("The rule set ends early"));
        }
        let (head, tail) = self.0.split_at(count as usize);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Eight bytes, most significant first.
    fn u64(&mut self) -> Result<u64> {
        Ok(self.take(8)?.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    /// A protobuf or Go varint.
    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("The rule set is damaged"))
    }

    /// An address of 4 or 16 bytes after its length.
    fn address(&mut self) -> Result<IpAddr> {
        let length = self.varint()?;
        address(self.take(length)?)
    }
}

fn address(bytes: &[u8]) -> Result<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Ok(v4.into());
    }
    <[u8; 16]>::try_from(bytes).map(IpAddr::from).map_err(|_| invalid("The rule set has an address of an unknown length"))
}

/// A Mihomo binary rule set: a zstd frame of "MRS", version 1, the
/// behavior, two counts and the ranges.
fn mrs(data: &[u8]) -> Result<IpSet> {
    let unpacked = zstd::decompress(data, UNPACKED_MAX).map_err(|err| invalid(&format!("The rule set does not unpack: {err}")))?;
    let mut data = Cursor(&unpacked);
    if data.take(4)? != b"MRS\x01" {
        return Err(invalid("The file is not a Mihomo .mrs rule set of a known version"));
    }
    if data.byte()? != 1 {
        // Domain sets have no addresses; there is no classical .mrs.
        return Ok(IpSet { skipped: data.u64()?.max(1), ..IpSet::default() });
    }
    data.u64()?;
    let extra = data.u64()?;
    data.take(extra)?;
    if data.byte()? != 1 {
        return Err(invalid("The rule set has addresses of an unknown version"));
    }
    let mut set = IpSet::default();
    for _ in 0..data.u64()? {
        let (from, to) = (address(data.take(16)?)?, address(data.take(16)?)?);
        if !set.add(from, to) {
            return Err(invalid("The rule set has a range that ends before it starts"));
        }
    }
    Ok(set)
}

/// The newest sing-box binary rule set this reads.
const SRS_VERSION: u8 = 5;

/// A sing-box binary rule set: "SRS", the version, zlib data with the rules.
fn srs(data: &[u8]) -> Result<IpSet> {
    let Some(packed) = data.strip_prefix(b"SRS") else { return Err(invalid("The file is not a sing-box .srs rule set")) };
    match packed.first() {
        Some(1..=SRS_VERSION) => {}
        version => return Err(invalid(&format!("sing-box rule sets of version {} are not supported", version.copied().unwrap_or(0)))),
    }
    let unpacked = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&packed[1..], UNPACKED_MAX).map_err(|_| invalid("The rule set does not unpack"))?;
    let mut data = Cursor(&unpacked);
    let mut found = Found::default();
    for _ in 0..data.varint()? {
        srs_rule(&mut data, &mut found, 0)?;
    }
    let mut set = IpSet { skipped: found.skipped, ..IpSet::default() };
    for mut ranges in found.ranges {
        srs_ranges(&mut ranges, |from, to| {
            set.add(from, to);
        })?;
    }
    Ok(set)
}

/// Where the rules that the destination address alone decides have their
/// addresses: whether a rule is one of them is known at its end, and a rule
/// may hold others.
#[derive(Default)]
struct Found<'a> {
    ranges: Vec<Cursor<'a>>,
    skipped: u64,
}

/// One rule: what it has goes to `found` when addresses alone decide it.
fn srs_rule<'a>(data: &mut Cursor<'a>, found: &mut Found<'a>, depth: usize) -> Result<()> {
    let before = (found.ranges.len(), found.skipped);
    let unusable = |found: &mut Found<'a>| {
        found.ranges.truncate(before.0);
        found.skipped = before.1 + 1;
    };
    if depth > 100 {
        return Err(invalid("The rule set is nested too deep"));
    }
    match data.byte()? {
        0 => {}
        1 => {
            let or = data.byte()? == 1;
            for _ in 0..data.varint()? {
                srs_rule(data, found, depth + 1)?;
            }
            if data.byte()? != 0 || !or {
                unusable(found);
            }
            return Ok(());
        }
        _ => return Err(invalid("The rule set has an unknown kind of rule")),
    }
    let mut conditions = false;
    loop {
        let item = data.byte()?;
        match item {
            // Names and addresses of the destination are alternatives.
            2 | 16 => {
                srs_domains(data)?;
                found.skipped += 1;
            }
            3 | 4 => {
                srs_strings(data)?;
                found.skipped += 1;
            }
            5 | 6 => {
                let ranges = Cursor(data.0);
                let mut empty = true;
                srs_ranges(data, |_, _| empty = false)?;
                if item == 5 {
                    conditions = true;
                } else if !empty {
                    found.ranges.push(ranges);
                }
            }
            // Query types, ports, network types, names of processes and the like.
            0 | 7 | 9 => {
                let count = data.varint()?;
                data.take(count.saturating_mul(2))?;
                conditions = true;
            }
            18 => {
                let count = data.varint()?;
                data.take(count)?;
                conditions = true;
            }
            1 | 8 | 10..=15 | 17 | 23 => {
                srs_strings(data)?;
                conditions = true;
            }
            19 | 20 => conditions = true,
            21 => {
                for _ in 0..data.varint()? {
                    data.byte()?;
                    srs_prefixes(data)?;
                }
                conditions = true;
            }
            22 => {
                srs_prefixes(data)?;
                conditions = true;
            }
            0xff => break,
            _ => return Err(invalid("The rule set has an unknown kind of rule item")),
        }
    }
    if data.byte()? != 0 || conditions {
        unusable(found);
    }
    Ok(())
}

fn srs_strings(data: &mut Cursor<'_>) -> Result<()> {
    for _ in 0..data.varint()? {
        let length = data.varint()?;
        data.take(length)?;
    }
    Ok(())
}

/// A succinct set of domains: a version, two lists of 64-bit words and the
/// labels.
fn srs_domains(data: &mut Cursor<'_>) -> Result<()> {
    data.byte()?;
    for size in [8, 8, 1] {
        let count = data.varint()?;
        data.take(count.saturating_mul(size))?;
    }
    Ok(())
}

fn srs_prefixes(data: &mut Cursor<'_>) -> Result<()> {
    for _ in 0..data.varint()? {
        data.address()?;
        data.byte()?;
    }
    Ok(())
}

fn srs_ranges(data: &mut Cursor<'_>, mut each: impl FnMut(IpAddr, IpAddr)) -> Result<()> {
    if data.byte()? != 1 {
        return Err(invalid("The rule set has addresses of an unknown version"));
    }
    for _ in 0..data.u64()? {
        let (from, to) = (data.address()?, data.address()?);
        if ends(from, to).is_none() {
            return Err(invalid("The rule set has a range that ends before it starts"));
        }
        each(from, to);
    }
    Ok(())
}

/// One country of V2Ray's GeoIP.dat, a protobuf list of
/// `{country_code = 1, cidr = 2 {ip = 1, prefix = 2}, reverse_match = 3}`.
/// The file holds every country, so only the one asked for is read whole.
fn geoip(country: &str, size: u64, read: &ReadAt<'_>) -> Result<IpSet> {
    let mut window: (u64, Vec<u8>) = (0, Vec::new());
    let mut at = 0u64;
    let mut seen = false;
    while at < size {
        if at < window.0 || at + 80 > (window.0 + window.1.len() as u64).min(size) && window.0 + (window.1.len() as u64) < size {
            window = (at, read(at, WINDOW)?);
        }
        let mut head = Cursor(window.1.get((at - window.0) as usize..).unwrap_or(&[]));
        let before = head.0.len();
        if head.byte()? != 0x0a {
            return Err(invalid("The file is not V2Ray geodata"));
        }
        let length = head.varint()?;
        let body = at + (before - head.0.len()) as u64;
        // The country comes first in its entry.
        let named = head.byte()? == 0x0a && {
            let length = head.varint()?;
            head.take(length)?.eq_ignore_ascii_case(country.as_bytes())
        };
        if length > size - body {
            return Err(invalid("The geodata ends early"));
        }
        if named {
            if length > FILE_MAX {
                return Err(fail("steer_set_too_large", "The country has too many addresses"));
            }
            let mut entry = Vec::with_capacity(length as usize);
            while (entry.len() as u64) < length {
                let part = read(body + entry.len() as u64, READ_MAX.min(length as usize - entry.len()))?;
                if part.is_empty() {
                    return Err(invalid("The geodata ends early"));
                }
                entry.extend_from_slice(&part);
            }
            seen = true;
            let set = geoip_entry(&entry)?;
            if !set.is_empty() {
                return Ok(set);
            }
        }
        at = body + length;
    }
    if seen {
        return Ok(IpSet::default());
    }
    Err(fail("steer_set_no_country", &format!("GeoIP.dat has no {:?}", country.to_ascii_lowercase())))
}

fn geoip_entry(entry: &[u8]) -> Result<IpSet> {
    let mut set = IpSet::default();
    let mut data = Cursor(entry);
    while !data.0.is_empty() {
        match data.varint()? {
            0x12 => {
                let length = data.varint()?;
                let mut cidr = Cursor(data.take(length)?);
                let (mut ip, mut bits) = (None, 0);
                while !cidr.0.is_empty() {
                    match cidr.varint()? {
                        0x0a => {
                            let length = cidr.varint()?;
                            ip = Some(address(cidr.take(length)?)?);
                        }
                        0x10 => bits = cidr.varint()?,
                        tag => skip(&mut cidr, tag)?,
                    }
                }
                let added = ip.is_some_and(|ip| bits <= 128 && set.add_prefix(ip, bits as u32));
                if !added {
                    return Err(invalid("The geodata has a damaged address"));
                }
            }
            // reverse_match: everything but the addresses listed.
            0x18 if data.varint()? != 0 => return Err(fail("steer_set_unsupported", "The country lists what it does not contain")),
            0x18 => {}
            tag => skip(&mut data, tag)?,
        }
    }
    Ok(set)
}

/// Passes over a protobuf field this does not read.
fn skip(data: &mut Cursor<'_>, tag: u64) -> Result<()> {
    let length = match tag & 7 {
        0 => {
            data.varint()?;
            0
        }
        1 => 8,
        2 => data.varint()?,
        5 => 4,
        _ => return Err(invalid("The geodata is damaged")),
    };
    data.take(length)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use miniz_oxide::deflate::compress_to_vec_zlib;
    use veer_plugin::json;
    use veer_plugin::testing::fuzz::{self, Fuzz};

    use super::*;

    fn read(kind: RuleFile, value: &str, data: &[u8]) -> Result<IpSet> {
        parse(kind, value, data.len() as u64, &|at, max| Ok(data[at as usize..].iter().take(max.min(1000)).copied().collect()))
    }

    /// The set as its prefixes, IPv4 first.
    fn texts(set: IpSet) -> Vec<String> {
        let v4 = prefixes(set.v4, 32, usize::MAX).unwrap().into_iter().map(|(bits, at)| format!("{}/{bits}", Ipv4Addr::from_bits(at as u32)));
        let v6 = prefixes(set.v6, 128, usize::MAX).unwrap().into_iter().map(|(bits, at)| format!("{}/{bits}", Ipv6Addr::from_bits(at)));
        v4.chain(v6).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn ranges_become_the_fewest_prefixes() {
        let v4 = |text: &str| u128::from(text.parse::<Ipv4Addr>().unwrap().to_bits());
        let of = |ranges: &[(&str, &str)]| -> Vec<String> {
            prefixes(ranges.iter().map(|(a, b)| (v4(a), v4(b))).collect(), 32, 100).unwrap().into_iter().map(|(bits, at)| format!("{}/{bits}", Ipv4Addr::from_bits(at as u32))).collect()
        };
        assert_eq!(of(&[("1.0.1.0", "1.0.1.255"), ("1.0.2.0", "1.0.3.255")]), ["1.0.1.0/24", "1.0.2.0/23"]);
        // Neighbours and overlaps join, in any order.
        assert_eq!(of(&[("1.0.2.0", "1.0.3.255"), ("1.0.0.0", "1.0.1.255"), ("1.0.1.0", "1.0.1.7")]), ["1.0.0.0/22"]);
        assert_eq!(of(&[("10.0.0.1", "10.0.0.6")]), ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]);
        assert_eq!(of(&[("0.0.0.0", "255.255.255.255")]), ["0.0.0.0/0"]);
        assert_eq!(of(&[("255.255.255.255", "255.255.255.255")]), ["255.255.255.255/32"]);
        assert_eq!(prefixes(vec![(0, u128::MAX)], 128, 1).unwrap(), [(0, 0)]);
        assert_eq!(prefixes(vec![(1, u128::MAX)], 128, 128).unwrap().len(), 128);
        assert_eq!(prefixes(vec![(1, u128::MAX)], 128, 127), None);
        assert!(prefixes(Vec::new(), 32, 0).unwrap().is_empty());
    }

    #[test]
    fn text_and_yaml_lists() {
        let text = RuleFile::Provider("text");
        let list = "\u{feff}# China\n// more\n1.0.1.0/24\n1.0.2.0/23\r\n  2001:250::/35 \nIP-CIDR,36.0.0.1/8,no-resolve\nip-cidr6,240e::/18\n1.2.3.4\n";
        let set = read(text, "", list.as_bytes()).unwrap();
        assert_eq!(set.skipped, 0);
        assert_eq!(texts(set), ["1.0.1.0/24", "1.0.2.0/23", "1.2.3.4/32", "36.0.0.0/8", "2001:250::/35", "240e::/18"]);
        // What does not go by the destination address is counted.
        let set = read(text, "", b"DOMAIN-SUFFIX,cn\nSRC-IP-CIDR,10.0.0.0/8\n+.example.com\nIP-CIDR,1.2.3.0/33\nGEOIP,CN\n1.0.1.0/24,x\n").unwrap();
        assert!(set.is_empty());
        assert_eq!(set.skipped, 6);

        let yaml = RuleFile::Provider("yaml");
        let list = "# list\npayload: # rules\n  - '1.0.1.0/24'\n  - \"1.0.2.0/24\" # x\n  - 1.0.3.0/24 # y\n  - IP-CIDR,36.0.0.0/8\n  - 'DOMAIN,example.cn'\nother:\n  - 9.9.9.9\n";
        let set = read(yaml, "", list.as_bytes()).unwrap();
        assert_eq!(set.skipped, 1);
        assert_eq!(texts(set), ["1.0.1.0/24", "1.0.2.0/23", "36.0.0.0/8"]);
    }

    #[test]
    fn sing_box_source_rule_sets() {
        let json = r#"{"version": 3, "rules": [
            {"ip_cidr": ["1.0.1.0/24", "2001:250::/35"]},
            {"ip_cidr": "36.0.0.0/8", "domain_suffix": ["cn"]},
            {"ip_cidr": ["10.0.0.0/8"], "port": 53},
            {"ip_cidr": ["11.0.0.0/8"], "invert": true},
            {"type": "logical", "mode": "or", "rules": [{"ip_cidr": ["42.0.0.0/8"]}, {"domain": ["a.cn"]}]},
            {"type": "logical", "mode": "and", "rules": [{"ip_cidr": ["43.0.0.0/8"]}, {"port": 443}]}]}"#;
        let set = read(RuleFile::RuleSet("source"), "", json.as_bytes()).unwrap();
        assert_eq!(set.skipped, 5);
        assert_eq!(texts(set), ["1.0.1.0/24", "36.0.0.0/8", "42.0.0.0/8", "2001:250::/35"]);
        assert!(read(RuleFile::RuleSet("source"), "", b"{\"version\":3}").is_err());
    }

    /// Files the cores' own code wrote (tests/data/rulesets.go).
    #[test]
    fn binary_rule_sets_of_the_cores() {
        let mut seen = Vec::new();
        for line in include_str!("tests/data/rulesets.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let fields: Vec<&str> = line.split(' ').collect();
            let [name, skipped, want, data] = fields[..] else { panic!("{line}") };
            let kind = crate::files::rule_file(name).unwrap();
            let data = unhex(data);
            let set = read(kind, "cn", &data).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(set.skipped, skipped.parse::<u64>().unwrap(), "{name}");
            assert_eq!(texts(set).join(","), want.trim_matches('-'), "{name}");
            for at in (0..data.len()).step_by(1 + data.len() / 200) {
                if kind != RuleFile::Geo("GeoIP.dat") {
                    assert!(read(kind, "cn", &data[..at]).is_err(), "{name} cut at {at}");
                }
                let mut changed = data.clone();
                changed[at] ^= 0x2b;
                let _ = read(kind, "cn", &changed);
            }
            seen.push(name.rsplit_once('.').unwrap().1);
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen, ["mrs", "srs"]);
    }

    #[test]
    fn one_country_of_geoip_dat() {
        let field = |tag: u8, body: &[u8]| [&[tag, body.len() as u8][..], body].concat();
        let cidr = |ip: &[u8], bits: u8| field(0x12, &[field(0x0a, ip), vec![0x10, bits]].concat());
        let entry = |code: &str, rest: Vec<u8>| {
            let body = [field(0x0a, code.as_bytes()), rest].concat();
            // A length of two bytes, as large countries have.
            [vec![0x0a, body.len() as u8 | 0x80, (body.len() >> 7) as u8], body].concat()
        };
        let many: Vec<u8> = (0..200u8).flat_map(|i| cidr(&[44, i, 0, 0], 24)).collect();
        let data = [
            entry("AD", many),
            entry("CN", [cidr(&[1, 0, 1, 0], 24), cidr(&[1, 0, 2, 0], 23), cidr(&std::net::Ipv6Addr::new(0x2001, 0x250, 0, 0, 0, 0, 0, 0).octets(), 35)].concat()),
            entry("JP", cidr(&[1, 0, 16, 0], 20)),
            entry("XX", [cidr(&[9, 0, 0, 0], 8), vec![0x18, 1]].concat()),
        ]
        .concat();
        let geo = RuleFile::Geo("GeoIP.dat");
        assert_eq!(texts(read(geo, "cn", &data).unwrap()), ["1.0.1.0/24", "1.0.2.0/23", "2001:250::/35"]);
        assert_eq!(texts(read(geo, "JP", &data).unwrap()), ["1.0.16.0/20"]);
        assert_eq!(texts(read(geo, "ad", &data).unwrap()).len(), 200);
        assert!(read(geo, "us", &data).unwrap_err().to_string().starts_with("[steer_set_no_country]"));
        assert!(read(geo, "xx", &data).unwrap_err().to_string().starts_with("[steer_set_unsupported]"));
        assert!(read(geo, "jp", &data[..data.len() - 30]).is_err());
        assert!(read(geo, "cn", b"PK\x03\x04").is_err());
        assert!(read(RuleFile::Geo("Country.mmdb"), "cn", &data).unwrap_err().to_string().starts_with("[steer_set_unsupported]"));
    }

    fn packed(rules: &[u8]) -> Vec<u8> {
        [b"SRS\x03".to_vec(), compress_to_vec_zlib(rules, 1)].concat()
    }

    #[test]
    fn a_long_list_is_joined_where_it_can_be_and_given_up_where_not() {
        let count = RANGES_MAX as u32 * 5 / 4;
        let mut set = IpSet::default();
        for at in (0..count).rev() {
            assert!(set.add_prefix(Ipv4Addr::from_bits(at).into(), 32));
        }
        assert!(!set.overflow && set.v4.len() <= RANGES_MAX);
        assert_eq!(texts(set), ["0.0.0.0/14", "0.4.0.0/16"]);

        // Every second address.
        let mut ranges = [&[1][..], &u64::from(count).to_be_bytes()].concat();
        for [a, b, c, d] in (0..count).map(|at| (2 * at).to_be_bytes()) {
            ranges.extend([4, a, b, c, d, 4, a, b, c, d]);
        }
        let binary = |start: &[u8]| read(RuleFile::RuleSet("binary"), "", &packed(&[start, &ranges, &[0xff, 0]].concat()));
        assert!(binary(&[1, 0, 6]).unwrap_err().to_string().starts_with("[steer_set_too_large]"));
        // With a port as well, or as sources, they are no destinations.
        for start in [&[1, 0, 9, 1, 0, 53, 6][..], &[1, 0, 5]] {
            assert_eq!(binary(start).unwrap(), IpSet { skipped: 1, ..IpSet::default() });
        }
    }

    /// Addresses as a source file has them, and as a binary one does. There
    /// are few different ones, so that some touch and some overlap.
    fn addresses(fuzz: &mut Fuzz) -> (Vec<String>, Vec<u8>) {
        let count = 1 + fuzz.below(4);
        let (mut texts, mut data) = (Vec::new(), [&[1][..], &(count as u64).to_be_bytes()].concat());
        for _ in 0..count {
            let at = fuzz.below(8) as u8;
            if fuzz.one_in(3) {
                texts.push(format!("2001:db8:{at}::/48"));
                let network = [0x20, 1, 0x0d, 0xb8, 0, at];
                data.extend([&[16][..], &network, &[0; 10], &[16], &network, &[255; 10]].concat());
            } else {
                texts.push(format!("10.{at}.0.0/16"));
                data.extend([4, 10, at, 0, 0, 4, 10, at, 255, 255]);
            }
        }
        (texts, data)
    }

    /// A rule as sing-box writes it to a source file and to a binary one.
    fn rule(fuzz: &mut Fuzz, depth: usize) -> (Value, Vec<u8>) {
        let inverted = fuzz.one_in(6);
        if depth > 0 && fuzz.one_in(3) {
            let or = !fuzz.one_in(4);
            let (rules, data): (Vec<_>, Vec<_>) = (0..fuzz.below(4)).map(|_| rule(fuzz, depth - 1)).unzip();
            let head = [1, u8::from(or), rules.len() as u8];
            let json = json!({"type": "logical", "mode": if or { "or" } else { "and" }, "invert": inverted, "rules": rules});
            return (json, [&head[..], &data.concat(), &[u8::from(inverted)]].concat());
        }
        let (mut json, mut data) = (json!({"invert": inverted}), vec![0]);
        for (name, item) in [("ip_cidr", 6), ("source_ip_cidr", 5)] {
            if fuzz.one_in(if item == 6 { 1 } else { 6 }) {
                let (texts, ranges) = addresses(fuzz);
                json[name] = json!(texts);
                data.push(item);
                data.extend(ranges);
            }
        }
        if fuzz.one_in(3) {
            json["domain_keyword"] = json!(["cn"]);
            data.extend([3, 1, 2, b'c', b'n']);
        }
        if fuzz.one_in(5) {
            json["port"] = json!([53]);
            data.extend([9, 1, 0, 53]);
        }
        data.extend([0xff, u8::from(inverted)]);
        (json, data)
    }

    /// The set covers what its prefixes cover, which read as a list are the
    /// same set again.
    fn check(set: &IpSet) {
        assert!(set.v4.iter().all(|(from, to)| from <= to && *to <= u128::from(u32::MAX)) && set.v6.iter().all(|(from, to)| from <= to));
        let copy = || IpSet { v4: set.v4.clone(), v6: set.v6.clone(), ..IpSet::default() };
        let texts = texts(copy());
        let mut again = read(RuleFile::Provider("text"), "", texts.join("\n").as_bytes()).unwrap();
        let mut whole = copy();
        again.join();
        whole.join();
        assert_eq!(again, whole);
    }

    #[test]
    fn both_kinds_of_sing_box_rule_sets_say_the_same() {
        let mut found = 0;
        fuzz::run("sing-box rule sets", 600, |fuzz| {
            let (json, data): (Vec<_>, Vec<_>) = (0..fuzz.below(5)).map(|_| rule(fuzz, 3)).unzip();
            let source = read(RuleFile::RuleSet("source"), "", json!({"version": 3, "rules": json}).to_string().as_bytes()).unwrap();
            let binary = read(RuleFile::RuleSet("binary"), "", &packed(&[&[data.len() as u8][..], &data.concat()].concat())).unwrap();
            assert_eq!(binary, source, "{json:?}");
            check(&source);
            found += usize::from(!source.is_empty());
        });
        assert!(found > 250, "{found}");
    }

    #[test]
    fn damaged_rule_sets_are_read_or_refused() {
        let text = "\u{feff}# China\n1.0.1.0/24\n1.0.2.0/23\r\n  2001:250::/35 \nIP-CIDR,36.0.0.1/8,no-resolve\n1.2.3.4\nDOMAIN,a.cn\n";
        let yaml = "payload: # rules\n  - '1.0.1.0/24'\n  - \"1.0.2.0/24\" # x\n  - IP-CIDR,36.0.0.0/8\nother:\n  - 9.9.9.9\n";
        let tokens = ["payload:", "- ", "'", "\"", "/", "/0", "/129", "::", ",", "{", "}", "[", "]", ":", "\"ip_cidr\":", "IP-CIDR6,", "::ffff:1.2.3.4/112"];
        let geoip = [&[0x0a, 14, 0x0a, 2, b'C', b'N', 0x12, 8, 0x0a, 4, 1, 0, 1, 0, 0x10, 24][..], &[0x0a, 14, 0x0a, 2, b'J', b'P', 0x12, 8, 0x0a, 4, 9, 0, 0, 0, 0x10, 8]].concat();
        let files: Vec<(RuleFile, Vec<u8>)> = include_str!("tests/data/rulesets.txt")
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| (crate::files::rule_file(line.split(' ').next().unwrap()).unwrap(), unhex(line.rsplit(' ').next().unwrap())))
            .collect();
        let mut read_ones = 0;
        fuzz::run("damaged rule sets", 3000, |fuzz| {
            let (kind, data) = match fuzz.below(6) {
                0 => (RuleFile::Provider("text"), fuzz.damaged_text(text, &tokens).into_bytes()),
                1 => (RuleFile::Provider("yaml"), fuzz.damaged_text(yaml, &tokens).into_bytes()),
                2 => {
                    let rules = json!({"rules": [rule(fuzz, 2).0, rule(fuzz, 2).0]}).to_string();
                    (RuleFile::RuleSet("source"), fuzz.damaged_text(&rules, &tokens).into_bytes())
                }
                3 => {
                    let rules = [&[2][..], &rule(fuzz, 2).1, &rule(fuzz, 2).1].concat();
                    (RuleFile::RuleSet("binary"), packed(&fuzz.damaged(&rules)))
                }
                4 => (RuleFile::Geo("GeoIP.dat"), fuzz.damaged(&geoip)),
                _ => {
                    let (kind, data) = &files[fuzz.below(files.len())];
                    (*kind, fuzz.damaged(data))
                }
            };
            if let Ok(set) = read(kind, "cn", &data) {
                check(&set);
                read_ones += usize::from(!set.is_empty());
            }
        });
        assert!(read_ones > 500, "{read_ones}");
    }
}
