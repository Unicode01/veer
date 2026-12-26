//! The binary rule sets of the proxy cores: sing-box's `.srs` and Mihomo's
//! `.mrs`. Both hold their names in the same structure, a trie of the
//! reversed names in two bitmaps and a string (<https://github.com/openacid/succinct>),
//! which can only be walked when it is whole.

use miniz_oxide::inflate::stream::{inflate, InflateState};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

use super::{Found, Result, MAX_WALK};

/// The decoder vpn_core has for its own `.mrs` files.
#[path = "../../../vpn_core/src/zstd.rs"]
mod zstd;

pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
/// The most a set of names takes unpacked: a million names need about 12 MiB.
const MAX_SET: usize = 16 << 20;
/// The most a `.srs` file unpacks to, sets and everything else in it.
const MAX_UNPACKED: u64 = 64 << 20;
/// The longest name with its markers.
const MAX_KEY: usize = 256;
/// What is unpacked of a `.srs` file at a time.
const WINDOW: usize = 16 << 10;

const DAMAGED: &str = "the rule set is damaged";
const ENDS_EARLY: &str = "the rule set ends early";
const SET_TOO_LARGE: &str = "a set of names in the rule set is too large";

/// The names of a set: for every node of the trie, in breadth-first order,
/// `bitmap` has a 0 for each child and then a 1, `labels` has the character
/// of each child, and `leaves` a 1 when a name ends at the node. The bitmaps
/// are 64-bit words, most significant byte first, with bit 0 the lowest.
struct Names<'a> {
    leaves: &'a [u8],
    bitmap: &'a [u8],
    labels: &'a [u8],
    /// The word of `bitmap` with every [`SAMPLE`]th one, and how many ones
    /// come before that word.
    samples: Vec<(u32, u32)>,
}

const SAMPLE: usize = 128;

fn word(bytes: &[u8], at: usize) -> u64 {
    bytes[8 * at..8 * at + 8].iter().fold(0, |word, byte| word << 8 | u64::from(*byte))
}

fn bit(bytes: &[u8], at: usize) -> bool {
    bytes.get(at / 64 * 8 + 7 - at % 64 / 8).is_some_and(|byte| byte >> (at % 8) & 1 != 0)
}

impl<'a> Names<'a> {
    /// The lengths of the bitmaps are whole words.
    fn new(leaves: &'a [u8], bitmap: &'a [u8], labels: &'a [u8]) -> Result<Names<'a>> {
        // About as many as there are: half of the bits are ones.
        let mut samples = Vec::with_capacity(bitmap.len() * 8 / 2 / SAMPLE + 1);
        let (mut ones, mut bits) = (0usize, 0);
        for at in 0..bitmap.len() / 8 {
            let word = word(bitmap, at);
            let before = ones;
            ones += word.count_ones() as usize;
            while samples.len() * SAMPLE < ones {
                samples.push((at as u32, before as u32));
            }
            if word != 0 {
                bits = 64 * at + 64 - word.leading_zeros() as usize;
            }
        }
        // A tree has one node more than it has edges, so every lookup below
        // finds the bit it is after.
        if ones == 0 || ones != bits - ones + 1 || labels.len() != bits - ones {
            return Err(DAMAGED.to_string());
        }
        Ok(Names { leaves, bitmap, labels, samples })
    }

    /// The position of the one that ends the children of `node`.
    fn end(&self, node: usize) -> usize {
        let (at, before) = self.samples[node / SAMPLE];
        let (mut at, mut skip) = (at as usize, node - before as usize);
        let mut word = word(self.bitmap, at);
        while skip >= word.count_ones() as usize {
            skip -= word.count_ones() as usize;
            at += 1;
            word = self::word(self.bitmap, at);
        }
        for _ in 0..skip {
            word &= word - 1;
        }
        64 * at + word.trailing_zeros() as usize
    }

    /// Calls `visit` with every name, reversed as it is stored, until it says
    /// no. Returns how many branches were left out because nothing in them
    /// is short enough for a name.
    ///
    /// Every 0 of the bitmap is the way to one node and is passed once, and
    /// `MAX_KEY` bounds the depth. `walked` counts every step and the length
    /// of every name, and ends the walk at [`MAX_WALK`].
    fn each(&self, walked: &mut u64, mut visit: impl FnMut(&[u8]) -> bool) -> u64 {
        let mut key: Vec<u8> = Vec::with_capacity(MAX_KEY);
        // Of every node on the way: itself and the position of the child
        // that comes next.
        let mut way: Vec<(usize, usize)> = vec![(0, 0)];
        let mut too_long = 0;
        while let Some((node, at)) = way.last_mut() {
            if bit(self.bitmap, *at) {
                way.pop();
                key.pop();
                continue;
            }
            let edge = *at - *node;
            *at += 1;
            if key.len() == MAX_KEY {
                too_long += 1;
                continue;
            }
            key.push(self.labels[edge]);
            let child = edge + 1;
            let named = bit(self.leaves, child);
            *walked += 1 + if named { key.len() as u64 } else { 0 };
            if *walked > MAX_WALK || (named && !visit(&key)) {
                break;
            }
            way.push((child, self.end(child - 1) + 1));
        }
        too_long
    }
}

/// Reads the names of a set into `found`. `read` takes the reversed name
/// apart: the reversed name without markers and whether it covers what is
/// under it, or `None` when it is something else.
fn names(set: &Names<'_>, found: &mut Found, read: impl Fn(&[u8]) -> Option<(&[u8], bool)>) -> Result<()> {
    let mut name = [0u8; MAX_KEY];
    let mut walked = found.walked;
    let too_long = set.each(&mut walked, |key| {
        match read(key) {
            Some((reversed, suffix)) => {
                for (to, from) in name.iter_mut().zip(reversed.iter().rev()) {
                    *to = *from;
                }
                found.add(&name[..reversed.len()], suffix);
            }
            None => found.skipped += 1,
        }
        !found.full
    });
    found.skipped += too_long;
    found.walked = walked;
    found.check()
}

/// How sing-box writes a name: `name\n` covers what is under it as well,
/// `.name\r` only that; here the name is taken along, as everywhere a name
/// starts with a dot. In the sets converted from AdGuard lists `\r` alone
/// means "with anything in front", and `\b` "with anything after it", which
/// makes it no name.
fn sing_box(key: &[u8]) -> Option<(&[u8], bool)> {
    match key.split_last() {
        Some((b'\n', name)) => Some((name, true)),
        Some((b'\r', name)) => name.strip_suffix(b".").map(|name| (name, true)),
        _ => Some((key, false)),
    }
}

/// How Mihomo writes it: `+.name` is what is under the name and stands next
/// to the name itself, `*.name` one label of that.
fn mihomo(key: &[u8]) -> Option<(&[u8], bool)> {
    let name = key.strip_suffix(b"+").or_else(|| key.strip_suffix(b"*")).unwrap_or(key);
    Some(match name.strip_suffix(b".") {
        Some(name) => (name, true),
        None => (key, false),
    })
}

/// Takes `count` bytes off `data`.
fn take<'a>(data: &mut &'a [u8], count: u64) -> Result<&'a [u8]> {
    if count > data.len() as u64 {
        return Err(ENDS_EARLY.to_string());
    }
    let (head, rest) = data.split_at(count as usize);
    *data = rest;
    Ok(head)
}

fn number(data: &mut &[u8]) -> Result<u64> {
    Ok(take(data, 8)?.iter().fold(0, |value, byte| value << 8 | u64::from(*byte)))
}

/// A Mihomo rule set: a zstd frame with "MRS", version 1, what it is about,
/// a count, room for more, and the set.
pub fn mrs(file: Vec<u8>, found: &mut Found) -> Result<()> {
    let unpacked = zstd::decompress(&file, MAX_SET).map_err(|err| format!("the rule set does not unpack: {err}"))?;
    drop(file);
    let mut data = unpacked.as_slice();
    if take(&mut data, 4)? != b"MRS\x01" {
        return Err("the file is not a Mihomo .mrs rule set of a known version".to_string());
    }
    if take(&mut data, 1)?[0] != 0 {
        return Err("the rule set has addresses, not domain names".to_string());
    }
    number(&mut data)?;
    let extra = number(&mut data)?;
    take(&mut data, extra)?;
    if take(&mut data, 1)?[0] != 1 {
        return Err("the rule set has names of an unknown version".to_string());
    }
    let mut part = |size: u64| {
        let count = number(&mut data)?;
        take(&mut data, count.checked_mul(size).ok_or(DAMAGED)?)
    };
    let (leaves, bitmap, labels) = (part(8)?, part(8)?, part(1)?);
    names(&Names::new(leaves, bitmap, labels)?, found, mihomo)
}

/// The newest sing-box binary rule set this reads.
const SRS_VERSION: u8 = 5;

/// A sing-box rule set: "SRS", the version, zlib data with the rules.
pub fn srs(file: &[u8], found: &mut Found) -> Result<()> {
    let Some((header, packed)) = file.split_first_chunk::<4>() else { return Err(ENDS_EARLY.to_string()) };
    if !matches!(header[3], 1..=SRS_VERSION) {
        return Err(format!("sing-box rule sets of version {} are not supported", header[3]));
    }
    let mut data = Unpacked::new(packed);
    for _ in 0..data.varint()? {
        rule(&mut data, found, 0)?;
    }
    data.end()
}

/// Unpacks a zlib stream as it is read: only [`WINDOW`] bytes of it are there
/// at a time.
struct Unpacked<'a> {
    packed: &'a [u8],
    state: Box<InflateState>,
    window: Vec<u8>,
    at: usize,
    filled: usize,
    total: u64,
    ended: bool,
}

impl<'a> Unpacked<'a> {
    fn new(packed: &'a [u8]) -> Unpacked<'a> {
        Unpacked { packed, state: InflateState::new_boxed(DataFormat::Zlib), window: vec![0; WINDOW], at: 0, filled: 0, total: 0, ended: false }
    }

    /// The bytes that are there, at least one; empty at the end.
    fn fill(&mut self) -> Result<&[u8]> {
        while self.at == self.filled && !self.ended {
            let step = inflate(&mut self.state, self.packed, &mut self.window, MZFlush::None);
            self.packed = &self.packed[step.bytes_consumed..];
            (self.at, self.filled) = (0, step.bytes_written);
            self.total += step.bytes_written as u64;
            match step.status {
                Ok(MZStatus::StreamEnd) => self.ended = true,
                Ok(_) if step.bytes_written > 0 || step.bytes_consumed > 0 => {}
                // It wants more than there is.
                Ok(_) | Err(MZError::Buf) => return Err(ENDS_EARLY.to_string()),
                Err(_) => return Err("the rule set does not unpack".to_string()),
            }
            if self.total > MAX_UNPACKED {
                return Err("the unpacked rule set is too large".to_string());
            }
        }
        Ok(&self.window[self.at..self.filled])
    }

    /// Hands the next `count` bytes to `to`, piece by piece.
    fn pieces(&mut self, mut count: u64, mut to: impl FnMut(&[u8])) -> Result<()> {
        while count > 0 {
            let there = self.fill()?;
            if there.is_empty() {
                return Err(ENDS_EARLY.to_string());
            }
            let size = count.min(there.len() as u64) as usize;
            to(&there[..size]);
            self.at += size;
            count -= size as u64;
        }
        Ok(())
    }

    fn pass(&mut self, count: u64) -> Result<()> {
        self.pieces(count, |_| {})
    }

    fn byte(&mut self) -> Result<u8> {
        let mut value = 0;
        self.pieces(1, |byte| value = byte[0])?;
        Ok(value)
    }

    fn number(&mut self) -> Result<u64> {
        (0..8).try_fold(0, |value, _| Ok(value << 8 | u64::from(self.byte()?)))
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(DAMAGED.to_string())
    }

    /// `count` items of `size` bytes, as part of a set that has `used` bytes
    /// already. The memory grows with what is really there.
    fn part(&mut self, size: u64, used: usize) -> Result<Vec<u8>> {
        let count = self.varint()?.saturating_mul(size);
        if count > (MAX_SET - used) as u64 {
            return Err(SET_TOO_LARGE.to_string());
        }
        let mut data = Vec::new();
        self.pieces(count, |piece| data.extend_from_slice(piece))?;
        Ok(data)
    }

    /// Nothing but the end is left, where the checksum is checked.
    fn end(&mut self) -> Result<()> {
        if self.fill()?.is_empty() {
            return Ok(());
        }
        Err(DAMAGED.to_string())
    }
}

/// One rule. Its names count when they alone decide it: names, keywords,
/// patterns and addresses of the destination are alternatives, anything else
/// is a further condition.
fn rule(data: &mut Unpacked<'_>, found: &mut Found, depth: usize) -> Result<()> {
    if depth > 32 {
        return Err("the rule set is nested too deep".to_string());
    }
    let mark = found.mark();
    let mut further = false;
    match data.byte()? {
        0 => {}
        1 => {
            let or = data.byte()? == 1;
            for _ in 0..data.varint()? {
                rule(data, found, depth + 1)?;
            }
            if data.byte()? != 0 || !or {
                found.take_back(mark);
            }
            return Ok(());
        }
        _ => return Err("the rule set has an unknown kind of rule".to_string()),
    }
    loop {
        match data.byte()? {
            // Names; 16 is how an AdGuard list is kept.
            2 | 16 => {
                data.byte()?;
                let leaves = data.part(8, 0)?;
                let bitmap = data.part(8, leaves.len())?;
                let labels = data.part(1, leaves.len() + bitmap.len())?;
                names(&Names::new(&leaves, &bitmap, &labels)?, found, sing_box)?;
            }
            // Keywords and patterns.
            3 | 4 => found.skipped += strings(data)?,
            // Addresses.
            6 => found.skipped += ranges(data)?,
            5 => {
                ranges(data)?;
                further = true;
            }
            // Query types and ports.
            0 | 7 | 9 => {
                let count = data.varint()?;
                data.pass(count.saturating_mul(2))?;
                further = true;
            }
            // Kinds of network.
            18 => {
                let count = data.varint()?;
                data.pass(count)?;
                further = true;
            }
            // Protocols, port ranges, processes, packages, Wi-Fi names.
            1 | 8 | 10..=15 | 17 | 23 => {
                strings(data)?;
                further = true;
            }
            19 | 20 => further = true,
            // Addresses of interfaces.
            21 => {
                for _ in 0..data.varint()? {
                    data.byte()?;
                    prefixes(data)?;
                }
                further = true;
            }
            22 => {
                prefixes(data)?;
                further = true;
            }
            0xff => break,
            _ => return Err("the rule set has an unknown kind of rule item".to_string()),
        }
    }
    if data.byte()? != 0 || further {
        found.take_back(mark);
    }
    Ok(())
}

fn strings(data: &mut Unpacked<'_>) -> Result<u64> {
    let count = data.varint()?;
    for _ in 0..count {
        let length = data.varint()?;
        data.pass(length)?;
    }
    Ok(count)
}

fn prefixes(data: &mut Unpacked<'_>) -> Result<()> {
    for _ in 0..data.varint()? {
        let length = data.varint()?;
        data.pass(length.saturating_add(1))?;
    }
    Ok(())
}

fn ranges(data: &mut Unpacked<'_>) -> Result<u64> {
    if data.byte()? != 1 {
        return Err("the rule set has addresses of an unknown version".to_string());
    }
    let count = data.number()?;
    for _ in 0..count {
        for _ in 0..2 {
            let length = data.varint()?;
            data.pass(length)?;
        }
    }
    Ok(count)
}
