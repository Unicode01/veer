//! V2Ray's geosite.dat: a protobuf `GeoSiteList` of named categories.
//!
//! ```text
//! GeoSiteList { repeated GeoSite entry = 1 }
//! GeoSite     { string country_code = 1; repeated Domain domain = 2; … }
//! Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3 }
//! Attribute   { string key = 1; … }
//! ```
//!
//! The file holds every category there is (over a thousand, "cn" as well as
//! what is not), so only those asked for are read; the others are passed
//! over without being kept, and reading ends with the last one asked for.

use super::{Found, Result};

/// A longer name of a category, or longer domain entry, is no real one.
const MAX_NAME: u64 = 256;
const MAX_DOMAIN: u64 = 4096;
pub const MAX_CATEGORIES: usize = 16;

const DAMAGED: &str = "the geosite file is damaged";

/// One category asked for, and the attribute its domains must have
/// (`google@ads`); empty takes all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wanted {
    name: String,
    attribute: String,
    seen: bool,
}

/// `category` as people write it (`CN, geolocation-!cn google@ads`) in the
/// form it is compared in: lowercase, separated by commas, none twice. An
/// error names what is no category.
pub fn parse_category(text: &str) -> Result<String> {
    let mut names: Vec<String> = Vec::new();
    for name in text.split(|c: char| c == ',' || c.is_whitespace()).filter(|name| !name.is_empty()) {
        if name.len() as u64 > MAX_NAME {
            return Err(format!("the name of a category of a geosite.dat has at most {MAX_NAME} characters"));
        }
        let name = name.to_ascii_lowercase();
        // v2ray's own spelling of a category.
        let name = name.strip_prefix("geosite:").unwrap_or(&name).to_string();
        let (category, attribute) = name.split_once('@').unwrap_or((&name, "x"));
        let valid = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'!' | b'.' | b'+'));
        if !valid(category) || !valid(attribute) {
            return Err(format!("{name:?} is not a category of a geosite.dat"));
        }
        if names.contains(&name) {
            continue;
        }
        if names.len() == MAX_CATEGORIES {
            return Err(format!("at most {MAX_CATEGORIES} categories of a geosite.dat"));
        }
        names.push(name);
    }
    Ok(names.join(","))
}

/// Whether a file starts like a geosite.dat: the first entry, its name and
/// then its first domain. Text that starts with empty lines shares the first
/// byte, but has no `0x12`.
pub fn starts(head: &[u8]) -> bool {
    matches!(entry_header(head), Ok(Some((header, _, _))) if head.get(header) == Some(&0x12))
}

pub struct Geosite {
    wanted: Vec<Wanted>,
    /// The start of something cut off by the end of a part.
    carry: Vec<u8>,
    /// Bytes still to pass over.
    skip: u64,
    /// Bytes left of the category being read.
    left: u64,
    categories: usize,
    /// The attributes that let a domain of this category in; empty takes all.
    attributes: Vec<String>,
}

/// A varint at the start of `data` and its length; `None` when it is cut off.
fn varint(data: &[u8]) -> Result<Option<(u64, usize)>> {
    let mut value = 0u64;
    for (at, byte) in data.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * at);
        if byte & 0x80 == 0 {
            return Ok(Some((value, at + 1)));
        }
    }
    if data.len() >= 10 {
        return Err(DAMAGED.to_string());
    }
    Ok(None)
}

/// A varint of data that is all there.
fn whole(data: &[u8]) -> Result<(u64, usize)> {
    Ok(varint(data)?.ok_or(DAMAGED)?)
}

/// The start of a category up to the end of its name: its length, the name
/// and how much of the category follows. `None` when it is cut off.
fn entry_header(data: &[u8]) -> Result<Option<(usize, &[u8], u64)>> {
    match data.first() {
        None => return Ok(None),
        Some(0x0a) => {}
        Some(_) => return Err(DAMAGED.to_string()),
    }
    let Some((length, digits)) = varint(&data[1..])? else { return Ok(None) };
    let start = 1 + digits;
    let Some(tag) = data.get(start) else { return Ok(None) };
    if *tag != 0x0a {
        return Err(DAMAGED.to_string());
    }
    let Some((size, digits)) = varint(&data[start + 1..])? else { return Ok(None) };
    let used = 1 + digits as u64 + size;
    if size > MAX_NAME || used > length {
        return Err(DAMAGED.to_string());
    }
    let end = start + used as usize;
    Ok(data.get(end - size as usize..end).map(|name| (end, name, length - used)))
}

impl Geosite {
    /// `category` as [`parse_category`] gives it.
    pub fn new(category: &str) -> Result<Geosite> {
        let wanted = parse_category(category)?
            .split(',')
            .filter(|name| !name.is_empty())
            .map(|name| {
                let (name, attribute) = name.split_once('@').unwrap_or((name, ""));
                Wanted { name: name.to_string(), attribute: attribute.to_string(), seen: false }
            })
            .collect();
        Ok(Geosite { wanted, carry: Vec::new(), skip: 0, left: 0, categories: 0, attributes: Vec::new() })
    }

    /// Every category asked for has been read to its end.
    pub fn complete(&self) -> bool {
        !self.wanted.is_empty() && self.left == 0 && self.wanted.iter().all(|wanted| wanted.seen)
    }

    pub fn feed(&mut self, part: &[u8], found: &mut Found) -> Result<()> {
        // Nothing is copied of what is passed over.
        let skipped = self.skip.min(part.len() as u64);
        self.skip -= skipped;
        let part = &part[skipped as usize..];
        if part.is_empty() || self.complete() {
            return Ok(());
        }
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(part);
        let mut at = 0;
        while !self.complete() {
            let Some(used) = self.item(&data[at..], found)? else { break };
            let rest = (data.len() - at) as u64;
            if used > rest {
                self.skip = used - rest;
                return Ok(());
            }
            at += used as usize;
        }
        if !self.complete() {
            self.carry = data.split_off(at);
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<()> {
        if !self.complete() && (self.left > 0 || self.skip > 0 || !self.carry.is_empty()) {
            return Err("the geosite file ends early".to_string());
        }
        if let Some(missing) = self.wanted.iter().find(|wanted| !wanted.seen) {
            return Err(format!("the geosite file has no category {:?}", missing.name));
        }
        Ok(())
    }

    /// Reads what `data` starts with and tells how long it is, which can be
    /// more than is there when it is not looked at. `None` when it has to be
    /// seen and is cut off.
    fn item(&mut self, data: &[u8], found: &mut Found) -> Result<Option<u64>> {
        if self.left == 0 {
            return self.category(data);
        }
        let Some((tag, digits)) = varint(data)? else { return Ok(None) };
        let rest = &data[digits..];
        let Some((value, more)) = varint(rest)? else {
            return Ok(None);
        };
        // The fields of a category are strings, messages and numbers.
        let (length, body) = match tag & 7 {
            0 => ((digits + more) as u64, None),
            2 => (((digits + more) as u64).checked_add(value).ok_or(DAMAGED)?, Some(value)),
            _ => return Err(DAMAGED.to_string()),
        };
        if length > self.left {
            return Err(DAMAGED.to_string());
        }
        match body {
            Some(size) if tag == 0x12 && size > MAX_DOMAIN => found.skipped += 1,
            Some(size) if tag == 0x12 => match rest.get(more..more + size as usize) {
                Some(body) => self.domain(body, found)?,
                None => return Ok(None),
            },
            _ => {}
        }
        self.left -= length;
        Ok(Some(length))
    }

    /// The start of a category: entered when it is asked for, passed over
    /// when not.
    fn category(&mut self, data: &[u8]) -> Result<Option<u64>> {
        let Some((used, name, length)) = entry_header(data)? else { return Ok(None) };
        self.categories += 1;
        if self.wanted.is_empty() && self.categories > 1 {
            return Err("the geosite file has many categories: say which to use, such as cn or geolocation-!cn".to_string());
        }
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        let mut asked = self.wanted.is_empty();
        self.attributes.clear();
        let mut all = asked;
        for wanted in self.wanted.iter_mut().filter(|wanted| wanted.name == name) {
            wanted.seen = true;
            asked = true;
            all |= wanted.attribute.is_empty();
            self.attributes.push(wanted.attribute.clone());
        }
        if all {
            self.attributes.clear();
        }
        if !asked {
            return Ok(Some((used as u64).checked_add(length).ok_or(DAMAGED)?));
        }
        self.left = length;
        Ok(Some(used as u64))
    }

    fn domain(&self, mut data: &[u8], found: &mut Found) -> Result<()> {
        let (mut kind, mut name) = (0, &data[..0]);
        let mut asked = self.attributes.is_empty();
        while !data.is_empty() {
            let (tag, value, body) = field(&mut data)?;
            match tag {
                0x08 => kind = value,
                0x12 => name = body,
                0x1a if !asked => {
                    let mut attribute = body;
                    while !attribute.is_empty() {
                        let (tag, _, key) = field(&mut attribute)?;
                        asked |= tag == 0x0a && self.attributes.iter().any(|wanted| key.eq_ignore_ascii_case(wanted.as_bytes()));
                    }
                }
                _ => {}
            }
        }
        if asked {
            match kind {
                2 => found.add(name, true),
                3 => found.add(name, false),
                // Keywords and patterns.
                _ => found.skipped += 1,
            }
        }
        Ok(())
    }
}

/// The next field of a message that is all there: its tag, its number and
/// its bytes.
fn field<'a>(data: &mut &'a [u8]) -> Result<(u64, u64, &'a [u8])> {
    let (tag, digits) = whole(data)?;
    *data = &data[digits..];
    if tag & 7 == 1 || tag & 7 == 5 {
        let size = if tag & 7 == 1 { 8 } else { 4 };
        *data = data.get(size..).ok_or(DAMAGED)?;
        return Ok((tag, 0, &[]));
    }
    let (value, digits) = whole(data)?;
    *data = &data[digits..];
    match tag & 7 {
        0 => Ok((tag, value, &[])),
        2 if value <= data.len() as u64 => {
            let (body, rest) = data.split_at(value as usize);
            *data = rest;
            Ok((tag, value, body))
        }
        _ => Err(DAMAGED.to_string()),
    }
}
