//! A zstd decoder (RFC 8878) for Mihomo's `.mrs` rule sets, which are zstd
//! frames. Whole input to whole output, no dictionaries; the content
//! checksum is checked when a frame has one. Every read is bounds checked:
//! the input is a download.

/// Why a frame does not decode, for a message.
pub type Error = &'static str;
type Result<T> = std::result::Result<T, Error>;

const TRUNCATED: Error = "the zstd data ends early";
const CORRUPT: Error = "the zstd data is damaged";
const TOO_LARGE: Error = "the unpacked data is too large";
const MAGIC: u32 = 0xfd2f_b528;
/// A block unpacks to at most this much.
const BLOCK_MAX: usize = 128 << 10;

/// Unpacks every frame of `input`, at most `max` bytes in all.
pub fn decompress(input: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut rest = input;
    let mut out = Vec::new();
    if rest.is_empty() {
        return Err(TRUNCATED);
    }
    while !rest.is_empty() {
        let magic = number(take(&mut rest, 4)?) as u32;
        if magic & 0xffff_fff0 == 0x184d_2a50 {
            let size = number(take(&mut rest, 4)?) as usize;
            take(&mut rest, size)?;
            continue;
        }
        if magic != MAGIC {
            return Err("not zstd data");
        }
        frame(&mut rest, &mut out, max)?;
    }
    Ok(out)
}

fn take<'a>(rest: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
    if rest.len() < count {
        return Err(TRUNCATED);
    }
    let (head, tail) = rest.split_at(count);
    *rest = tail;
    Ok(head)
}

/// Up to eight little-endian bytes.
fn number(bytes: &[u8]) -> u64 {
    bytes.iter().rev().fold(0, |n, b| n << 8 | u64::from(*b))
}

/// What the blocks of a frame keep for the ones after them.
#[derive(Default)]
struct State {
    huffman: Option<Huffman>,
    literal_lengths: Option<Fse>,
    offsets: Option<Fse>,
    match_lengths: Option<Fse>,
    repeated: [usize; 3],
}

fn frame(rest: &mut &[u8], out: &mut Vec<u8>, max: usize) -> Result<()> {
    let descriptor = take(rest, 1)?[0];
    if descriptor & 0x08 != 0 {
        return Err(CORRUPT);
    }
    let single = descriptor & 0x20 != 0;
    if !single {
        take(rest, 1)?; // the window: the whole output is kept anyway
    }
    if number(take(rest, [0, 1, 2, 4][usize::from(descriptor & 3)])?) != 0 {
        return Err("zstd dictionaries are not supported");
    }
    let size_bytes = match descriptor >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let content = match number(take(rest, size_bytes)?) {
        _ if size_bytes == 0 => None,
        n if size_bytes == 2 => Some(n + 256),
        n => Some(n),
    };
    let start = out.len();
    if content.is_some_and(|size| size > (max - start) as u64) {
        return Err(TOO_LARGE);
    }
    let mut state = State { repeated: [1, 4, 8], ..State::default() };
    loop {
        let header = number(take(rest, 3)?) as usize;
        let size = header >> 3;
        if size > BLOCK_MAX {
            return Err(CORRUPT);
        }
        match header >> 1 & 3 {
            0 => out.extend_from_slice(take(rest, size)?),
            1 => {
                let byte = take(rest, 1)?[0];
                out.resize(out.len() + size, byte);
            }
            2 => block(take(rest, size)?, &mut state, start, out)?,
            _ => return Err(CORRUPT),
        }
        if out.len() > max {
            return Err(TOO_LARGE);
        }
        if header & 1 != 0 {
            break;
        }
    }
    if content.is_some_and(|size| size != (out.len() - start) as u64) {
        return Err(CORRUPT);
    }
    if descriptor & 0x04 != 0 && number(take(rest, 4)?) as u32 != xxh64(&out[start..]) as u32 {
        return Err("the zstd checksum does not match");
    }
    Ok(())
}

fn block(data: &[u8], state: &mut State, start: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut rest = data;
    let literals = literals(&mut rest, state)?;
    let first = usize::from(take(&mut rest, 1)?[0]);
    let count = match first {
        0..=127 => first,
        128..=254 => ((first - 128) << 8) + usize::from(take(&mut rest, 1)?[0]),
        _ => number(take(&mut rest, 2)?) as usize + 0x7f00,
    };
    if count == 0 {
        out.extend_from_slice(&literals);
        return if rest.is_empty() { Ok(()) } else { Err(CORRUPT) };
    }
    let modes = take(&mut rest, 1)?[0];
    if modes & 3 != 0 {
        return Err(CORRUPT);
    }
    table(&mut rest, modes >> 6, &mut state.literal_lengths, &LITERAL_LENGTHS, 6, 9)?;
    table(&mut rest, modes >> 4 & 3, &mut state.offsets, &OFFSETS, 5, 8)?;
    table(&mut rest, modes >> 2 & 3, &mut state.match_lengths, &MATCH_LENGTHS, 6, 9)?;
    let (Some(ll), Some(of), Some(ml)) = (&state.literal_lengths, &state.offsets, &state.match_lengths) else { return Err(CORRUPT) };

    let end = out.len() + BLOCK_MAX;
    let mut bits = Backward::new(rest)?;
    let (mut ll_state, mut of_state, mut ml_state) = (bits.read(ll.log)?, bits.read(of.log)?, bits.read(ml.log)?);
    let mut used = 0;
    for left in (0..count).rev() {
        let of_code = u32::from(of.at(of_state).symbol);
        if of_code > 31 {
            return Err(CORRUPT);
        }
        let offset_value = (1usize << of_code) + bits.read(of_code)?;
        let match_length = length(&MATCH_LENGTH_CODES, 32, 3, ml.at(ml_state).symbol, &mut bits)?;
        let literal_length = length(&LITERAL_LENGTH_CODES, 16, 0, ll.at(ll_state).symbol, &mut bits)?;
        if left > 0 {
            ll_state = ll.next(ll_state, &mut bits)?;
            ml_state = ml.next(ml_state, &mut bits)?;
            of_state = of.next(of_state, &mut bits)?;
        }
        let offset = resolve(&mut state.repeated, offset_value, literal_length == 0);
        out.extend_from_slice(literals.get(used..used + literal_length).ok_or(CORRUPT)?);
        used += literal_length;
        if offset == 0 || offset > out.len() - start || out.len() + match_length > end {
            return Err(CORRUPT);
        }
        let from = out.len() - offset;
        if offset >= match_length {
            out.extend_from_within(from..from + match_length);
        } else {
            for at in from..from + match_length {
                out.push(out[at]);
            }
        }
    }
    if bits.left != 0 || out.len() + literals.len() - used > end {
        return Err(CORRUPT);
    }
    out.extend_from_slice(&literals[used..]);
    Ok(())
}

/// The offset a sequence means: a new one, or one of the last three.
fn resolve(repeated: &mut [usize; 3], value: usize, no_literals: bool) -> usize {
    let index = match value {
        4.. => {
            *repeated = [value - 3, repeated[0], repeated[1]];
            return repeated[0];
        }
        _ => value - 1 + usize::from(no_literals),
    };
    let offset = if index < 3 { repeated[index] } else { repeated[0].wrapping_sub(1) };
    if index > 1 {
        repeated[2] = repeated[1];
    }
    if index > 0 {
        repeated[1] = repeated[0];
        repeated[0] = offset;
    }
    offset
}

fn literals(rest: &mut &[u8], state: &mut State) -> Result<Vec<u8>> {
    let first = *rest.first().ok_or(TRUNCATED)?;
    let (kind, format) = (first & 3, first >> 2 & 3);
    if kind < 2 {
        let size = match format {
            0 | 2 => number(take(rest, 1)?) >> 3,
            1 => number(take(rest, 2)?) >> 4,
            _ => number(take(rest, 3)?) >> 4,
        } as usize;
        if size > BLOCK_MAX {
            return Err(CORRUPT);
        }
        return Ok(if kind == 0 { take(rest, size)?.to_vec() } else { vec![take(rest, 1)?[0]; size] });
    }
    let (header, width) = [(3, 10), (3, 10), (4, 14), (5, 18)][usize::from(format)];
    let sizes = number(take(rest, header)?) >> 4;
    let size = (sizes & ((1 << width) - 1)) as usize;
    let packed = (sizes >> width & ((1 << width) - 1)) as usize;
    if size > BLOCK_MAX {
        return Err(CORRUPT);
    }
    let mut data = take(rest, packed)?;
    if kind == 2 {
        state.huffman = Some(Huffman::read(&mut data)?);
    }
    let huffman = state.huffman.as_ref().ok_or(CORRUPT)?;
    let mut out = Vec::with_capacity(size);
    if format == 0 {
        huffman.decode(data, size, &mut out)?;
        return Ok(out);
    }
    let jump = take(&mut data, 6)?;
    let each = size.div_ceil(4);
    for stream in 0..3 {
        let packed = take(&mut data, number(&jump[2 * stream..2 * stream + 2]) as usize)?;
        huffman.decode(packed, each, &mut out)?;
    }
    let last = size.checked_sub(3 * each).ok_or(CORRUPT)?;
    huffman.decode(data, last, &mut out)?;
    Ok(out)
}

/// A bit stream written forwards and read from its end: the highest set bit
/// of the last byte marks where it starts.
struct Backward<'a> {
    data: &'a [u8],
    left: usize,
}

impl<'a> Backward<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        match data.last() {
            Some(last) if *last != 0 => Ok(Backward { data, left: data.len() * 8 - last.leading_zeros() as usize - 1 }),
            _ => Err(CORRUPT),
        }
    }

    /// The next `count` (at most 31) bits; zeros past the start.
    fn peek(&self, count: u32) -> usize {
        let count = count as usize;
        let (low, missing) = if self.left >= count { (self.left - count, 0) } else { (0, count - self.left) };
        let bytes = &self.data[low / 8..self.data.len().min(low / 8 + 8)];
        let mask = (1u64 << (count - missing)) - 1;
        ((number(bytes) >> (low % 8) & mask) << missing) as usize
    }

    fn read(&mut self, count: u32) -> Result<usize> {
        let value = self.peek(count);
        self.left = self.left.checked_sub(count as usize).ok_or(CORRUPT)?;
        Ok(value)
    }
}

#[derive(Clone, Copy, Default)]
struct Entry {
    symbol: u8,
    bits: u8,
    base: u16,
}

/// A finite state entropy decoding table.
struct Fse {
    log: u32,
    entries: Vec<Entry>,
}

impl Fse {
    fn at(&self, state: usize) -> Entry {
        self.entries[state]
    }

    fn next(&self, state: usize, bits: &mut Backward<'_>) -> Result<usize> {
        let entry = self.entries[state];
        Ok(usize::from(entry.base) + bits.read(u32::from(entry.bits))?)
    }

    /// One symbol, read without bits.
    fn repeat(symbol: u8) -> Fse {
        Fse { log: 0, entries: vec![Entry { symbol, bits: 0, base: 0 }] }
    }

    /// The table of a distribution: how many states each symbol has, -1 for
    /// one that is less likely than a single state.
    fn build(counts: &[i16], log: u32) -> Result<Fse> {
        let size = 1usize << log;
        let mut entries = vec![Entry::default(); size];
        let mut next = [0u16; 256];
        let mut high = size;
        for (symbol, count) in counts.iter().enumerate().filter(|(_, count)| **count == -1) {
            high = high.checked_sub(1).ok_or(CORRUPT)?;
            entries[high].symbol = symbol as u8;
            next[symbol] = -count as u16;
        }
        let mut at = 0;
        for (symbol, count) in counts.iter().enumerate().filter(|(_, count)| **count > 0) {
            next[symbol] = *count as u16;
            for _ in 0..*count {
                entries[at].symbol = symbol as u8;
                loop {
                    at = (at + (size >> 1) + (size >> 3) + 3) & (size - 1);
                    if at < high {
                        break;
                    }
                }
            }
        }
        if at != 0 {
            return Err(CORRUPT);
        }
        for entry in &mut entries {
            let state = &mut next[usize::from(entry.symbol)];
            entry.bits = (log - state.ilog2()) as u8;
            entry.base = ((usize::from(*state) << entry.bits) - size) as u16;
            *state += 1;
        }
        Ok(Fse { log, entries })
    }

    /// Reads a table description of at most `max_log` and `symbols` symbols.
    fn read(rest: &mut &[u8], max_log: u32, symbols: usize) -> Result<Fse> {
        let data = *rest;
        let mut at = 0usize; // in bits
        let get = |count: u32, at: &mut usize| -> Result<usize> {
            let from = *at / 8;
            let bytes = data.get(from..data.len().min(from + 8)).ok_or(TRUNCATED)?;
            if *at + count as usize > data.len() * 8 {
                return Err(TRUNCATED);
            }
            let value = number(bytes) >> (*at % 8) & ((1 << count) - 1);
            *at += count as usize;
            Ok(value as usize)
        };
        let log = get(4, &mut at)? as u32 + 5;
        if log > max_log {
            return Err(CORRUPT);
        }
        let mut left = 1i32 << log;
        let mut counts: Vec<i16> = Vec::new();
        while left > 0 {
            let width = (left as u32 + 1).ilog2() + 1;
            // The last bit may belong to what follows: near the end of the
            // data it may not be there.
            let low = get(width - 1, &mut at)?;
            let spare = (1usize << width) - 1 - (left as usize + 1);
            let value = if low < spare {
                low
            } else {
                let full = low | get(1, &mut at)? << (width - 1);
                if full >= 1 << (width - 1) { full - spare } else { full }
            };
            let count = value as i32 - 1;
            left -= count.abs();
            counts.push(count as i16);
            if count == 0 {
                loop {
                    let more = get(2, &mut at)?;
                    counts.resize(counts.len() + more, 0);
                    if more != 3 {
                        break;
                    }
                }
            }
            if counts.len() > symbols {
                return Err(CORRUPT);
            }
        }
        if left != 0 {
            return Err(CORRUPT);
        }
        *rest = &data[at.div_ceil(8)..];
        Fse::build(&counts, log)
    }
}

/// The table one kind of sequence code uses in this block.
fn table(rest: &mut &[u8], mode: u8, slot: &mut Option<Fse>, default: &[i16], default_log: u32, max_log: u32) -> Result<()> {
    match mode {
        0 => *slot = Some(Fse::build(default, default_log)?),
        1 => {
            let symbol = take(rest, 1)?[0];
            if usize::from(symbol) >= default.len().max(32) {
                return Err(CORRUPT);
            }
            *slot = Some(Fse::repeat(symbol));
        }
        2 => *slot = Some(Fse::read(rest, max_log, default.len().max(32))?),
        _ if slot.is_none() => return Err(CORRUPT),
        _ => {}
    }
    Ok(())
}

/// A length from its code: codes below `direct` are lengths themselves.
fn length(codes: &[(u32, u8)], direct: u8, least: usize, code: u8, bits: &mut Backward<'_>) -> Result<usize> {
    if code < direct {
        return Ok(usize::from(code) + least);
    }
    let (base, extra) = *codes.get(usize::from(code - direct)).ok_or(CORRUPT)?;
    Ok(base as usize + bits.read(u32::from(extra))?)
}

struct Huffman {
    /// Symbol and code length by the next `log` bits.
    entries: Vec<(u8, u8)>,
    log: u32,
}

impl Huffman {
    fn read(rest: &mut &[u8]) -> Result<Huffman> {
        let header = usize::from(take(rest, 1)?[0]);
        let mut weights: Vec<u8> = Vec::with_capacity(256);
        if header >= 128 {
            let count = header - 127;
            let packed = take(rest, count.div_ceil(2))?;
            weights.extend((0..count).map(|i| if i % 2 == 0 { packed[i / 2] >> 4 } else { packed[i / 2] & 15 }));
        } else {
            let mut packed = take(rest, header)?;
            let fse = Fse::read(&mut packed, 6, 256)?;
            let mut bits = Backward::new(packed)?;
            let mut states = [bits.read(fse.log)?, bits.read(fse.log)?];
            // Two states take turns until one finds its bits gone.
            for turn in 0.. {
                if weights.len() > 254 {
                    return Err(CORRUPT);
                }
                let entry = fse.at(states[turn % 2]);
                weights.push(entry.symbol);
                if bits.left < usize::from(entry.bits) {
                    weights.push(fse.at(states[1 - turn % 2]).symbol);
                    break;
                }
                states[turn % 2] = fse.next(states[turn % 2], &mut bits)?;
            }
        }
        // The last symbol's weight is what completes a power of two.
        let sum: u32 = weights.iter().map(|w| if *w == 0 { 0 } else { 1u32 << (w - 1).min(15) }).sum();
        if sum == 0 || weights.iter().any(|w| *w > 11) {
            return Err(CORRUPT);
        }
        let log = sum.ilog2() + 1;
        let left = (1u32 << log) - sum;
        if log > 11 || !left.is_power_of_two() {
            return Err(CORRUPT);
        }
        weights.push(left.ilog2() as u8 + 1);
        let mut entries = Vec::with_capacity(1 << log);
        for weight in 1..=log as u8 {
            for (symbol, _) in weights.iter().enumerate().filter(|(_, w)| **w == weight) {
                entries.extend(std::iter::repeat_n((symbol as u8, log as u8 + 1 - weight), 1 << (weight - 1)));
            }
        }
        if entries.len() != 1 << log {
            return Err(CORRUPT);
        }
        Ok(Huffman { entries, log })
    }

    /// One stream of `count` symbols.
    fn decode(&self, data: &[u8], count: usize, out: &mut Vec<u8>) -> Result<()> {
        let mut bits = Backward::new(data)?;
        for _ in 0..count {
            let (symbol, length) = self.entries[bits.peek(self.log)];
            bits.left = bits.left.checked_sub(usize::from(length)).ok_or(CORRUPT)?;
            out.push(symbol);
        }
        if bits.left == 0 {
            Ok(())
        } else {
            Err(CORRUPT)
        }
    }
}

const LITERAL_LENGTHS: [i16; 36] = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
const MATCH_LENGTHS: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
const OFFSETS: [i16; 29] = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];
/// (base, extra bits) of the literal length codes from 16 on.
const LITERAL_LENGTH_CODES: [(u32, u8); 20] = [
    (16, 1), (18, 1), (20, 1), (22, 1), (24, 2), (28, 2), (32, 3), (40, 3), (48, 4), (64, 6), (128, 7), (256, 8), (512, 9), (1024, 10), (2048, 11),
    (4096, 12), (8192, 13), (16384, 14), (32768, 15), (65536, 16),
];
/// (base, extra bits) of the match length codes from 32 on.
const MATCH_LENGTH_CODES: [(u32, u8); 21] = [
    (35, 1), (37, 1), (39, 1), (41, 1), (43, 2), (47, 2), (51, 3), (59, 3), (67, 4), (83, 4), (99, 5), (131, 7), (259, 8), (515, 9), (1027, 10),
    (2051, 11), (4099, 12), (8195, 13), (16387, 14), (32771, 15), (65539, 16),
];

/// XXH64 with seed 0: the content checksum is its low half.
fn xxh64(data: &[u8]) -> u64 {
    const P: [u64; 5] = [0x9e37_79b1_85eb_ca87, 0xc2b2_ae3d_27d4_eb4f, 0x1656_67b1_9e37_79f9, 0x85eb_ca77_c2b2_ae63, 0x27d4_eb2f_1656_67c5];
    let round = |acc: u64, lane: u64| acc.wrapping_add(lane.wrapping_mul(P[1])).rotate_left(31).wrapping_mul(P[0]);
    let mut rest = data;
    let mut hash = P[4];
    if data.len() >= 32 {
        let mut acc = [P[0].wrapping_add(P[1]), P[1], 0, 0u64.wrapping_sub(P[0])];
        while rest.len() >= 32 {
            for (i, acc) in acc.iter_mut().enumerate() {
                *acc = round(*acc, number(&rest[8 * i..8 * i + 8]));
            }
            rest = &rest[32..];
        }
        hash = [1, 7, 12, 18].iter().zip(acc).fold(0u64, |sum, (turn, acc)| sum.wrapping_add(acc.rotate_left(*turn)));
        for acc in acc {
            hash = (hash ^ round(0, acc)).wrapping_mul(P[0]).wrapping_add(P[3]);
        }
    }
    hash = hash.wrapping_add(data.len() as u64);
    while rest.len() >= 8 {
        hash = (hash ^ round(0, number(&rest[..8]))).rotate_left(27).wrapping_mul(P[0]).wrapping_add(P[3]);
        rest = &rest[8..];
    }
    if rest.len() >= 4 {
        hash = (hash ^ number(&rest[..4]).wrapping_mul(P[0])).rotate_left(23).wrapping_mul(P[1]).wrapping_add(P[2]);
        rest = &rest[4..];
    }
    for byte in rest {
        hash = (hash ^ u64::from(*byte).wrapping_mul(P[4])).rotate_left(11).wrapping_mul(P[0]);
    }
    hash = (hash ^ hash >> 33).wrapping_mul(P[1]);
    hash = (hash ^ hash >> 29).wrapping_mul(P[2]);
    hash ^ hash >> 32
}

#[cfg(test)]
mod tests {
    use veer_plugin::testing::fuzz;

    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn checksums() {
        assert_eq!(xxh64(b""), 0xef46_db37_51d8_e999);
        assert_eq!(xxh64(b"abc"), 0x44bc_2cf5_ad77_0999);
        let long: Vec<u8> = (0..100).collect();
        assert_eq!(xxh64(&long), xxh64(&long.clone()));
    }

    /// Frames written by zstd itself (tests/data/zstd.txt: level, the
    /// recipe of the content, the frame in hex).
    #[test]
    fn frames_of_the_reference_encoder() {
        let mut seen = 0;
        for line in include_str!("tests/data/zstd.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let fields: Vec<&str> = line.split(' ').collect();
            let [name, frame] = fields[..] else { panic!("{line}") };
            let want = content(name);
            let frame = unhex(frame);
            assert_eq!(decompress(&frame, want.len()), Ok(want.clone()), "{name}");
            if !want.is_empty() {
                assert_eq!(decompress(&frame, want.len() - 1), Err(TOO_LARGE), "{name}");
            }
            // Any cut or changed byte is an error or other data, not a panic.
            for at in (0..frame.len()).step_by(1 + frame.len() / 97) {
                assert!(decompress(&frame[..at], want.len()).is_err(), "{name} cut at {at}");
                let mut changed = frame.clone();
                changed[at] ^= 0x15;
                let _ = decompress(&changed, want.len() * 2 + 64);
            }
            seen += 1;
        }
        assert!(seen >= 20, "{seen}");
    }

    /// Several faults in one frame, several frames in one file: whatever
    /// comes out keeps to the bound, however the frame ends.
    #[test]
    fn damaged_frames_keep_to_the_bound() {
        let frames: Vec<Vec<u8>> = include_str!("tests/data/zstd.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')).map(|l| unhex(l.split(' ').nth(1).unwrap())).collect();
        let skipped = [&[0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0][..], b"abc"].concat();
        let mut whole = 0;
        fuzz::run("zstd frames", 3000, |fuzz| {
            let mut input = Vec::new();
            for _ in 0..1 + fuzz.below(3) {
                let frame = if fuzz.one_in(5) { &skipped } else { &frames[fuzz.below(frames.len())] };
                input.extend(if fuzz.one_in(4) { frame.clone() } else { fuzz.damaged(frame) });
            }
            let max = [0, 63, 5000, 100_000][fuzz.below(4)];
            if let Ok(out) = decompress(&input, max) {
                assert!(out.len() <= max && out.capacity() <= 2 * max + 64, "{} of {max}", out.capacity());
                whole += 1;
            }
        });
        assert!(whole > 100, "{whole}");
    }

    /// The content a line of zstd.txt was packed from, by its recipe
    /// (tests/data/zstd.py has the same).
    fn content(name: &str) -> Vec<u8> {
        let (kind, size) = name.split('/').next().unwrap().split_once(':').unwrap();
        let size: usize = size.parse().unwrap();
        let mut seed = 0x2545_f491u32;
        let mut random = move || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut out = Vec::with_capacity(size + 64);
        while out.len() < size {
            match kind {
                "zero" => out.push(0),
                "random" => out.push(random() as u8),
                "skew" => out.push((random() & random() & random() & 0x3f) as u8 + b'0'),
                "ranges" => {
                    let from = random() & 0x3fff_ff00;
                    for end in [from, from | 0xff] {
                        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]);
                        out.extend_from_slice(&end.to_be_bytes());
                    }
                }
                "text" => out.extend_from_slice(format!("{}.{}.0.0/16\n", random() % 224, random() % 256).as_bytes()),
                _ => panic!("{name}"),
            }
        }
        out.truncate(size);
        out
    }
}
