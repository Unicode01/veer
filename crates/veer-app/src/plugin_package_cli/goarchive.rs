//! Go's archive writers as `veer plugin pack` uses them, byte for byte:
//! `compress/flate` at the default level (6: lazy matching, good 8, lazy
//! 16, nice 128, chain 128; Go 1.26's compressor and Huffman block
//! writer), `compress/gzip` (no name, mtime 0, OS 255) and the
//! `archive/tar` header encoding (USTAR with Go's prefix split, PAX `path`
//! records for names USTAR cannot hold).
//!
//! The archive digest a plugin author publishes is the sha256 of these
//! bytes, so a package packed by either implementation from the same
//! source has the same digest.
//!
//! RIIR-NEEDS(veer-gocompat): Go standard-library behaviour; belongs in
//! veer-gocompat (`flate`, `gzip`, `tar`) next to `json`.

// ---- compress/flate --------------------------------------------------------

const LOG_WINDOW_SIZE: usize = 15;
const WINDOW_SIZE: i64 = 1 << LOG_WINDOW_SIZE;
const WINDOW_MASK: i64 = WINDOW_SIZE - 1;
const BASE_MATCH_LENGTH: i64 = 3;
const MIN_MATCH_LENGTH: i64 = 4;
const MAX_MATCH_LENGTH: i64 = 258;
const BASE_MATCH_OFFSET: i64 = 1;
const MAX_FLATE_BLOCK_TOKENS: usize = 1 << 14;
const MAX_STORE_BLOCK_SIZE: usize = 65535;
const HASH_BITS: u32 = 17;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: u32 = (1 << HASH_BITS) - 1;
const MAX_HASH_OFFSET: i64 = 1 << 24;
const MAX_INT32: i64 = i32::MAX as i64;
const HASHMUL: u32 = 0x1e35a7bd;

// Level 6 (DefaultCompression) of Go's `levels` table; fastSkipHashing is
// skipNever, so only the lazy-matching branches of `deflate` apply.
const GOOD: i64 = 8;
const LAZY: i64 = 16;
const NICE: i64 = 128;
const CHAIN: i64 = 128;

const LENGTH_SHIFT: u32 = 22;
const OFFSET_MASK: u32 = (1 << LENGTH_SHIFT) - 1;
const MATCH_TYPE: u32 = 1 << 30;

const MAX_NUM_LIT: usize = 286;
const OFFSET_CODE_COUNT: usize = 30;
const END_BLOCK_MARKER: u32 = 256;
const LENGTH_CODES_START: usize = 257;
const CODEGEN_CODE_COUNT: usize = 19;
const BAD_CODE: u8 = 255;

const LENGTH_EXTRA_BITS: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const LENGTH_BASE: [u32; 29] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 255];
const OFFSET_EXTRA_BITS: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const OFFSET_BASE: [u32; 30] = [
    0x000000, 0x000001, 0x000002, 0x000003, 0x000004, 0x000006, 0x000008, 0x00000c, 0x000010, 0x000018, 0x000020, 0x000030, 0x000040, 0x000060, 0x000080,
    0x0000c0, 0x000100, 0x000180, 0x000200, 0x000300, 0x000400, 0x000600, 0x000800, 0x000c00, 0x001000, 0x001800, 0x002000, 0x003000, 0x004000, 0x006000,
];
const CODEGEN_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// Go `lengthCodes[len]` (len = match length - 3).
fn length_code(len: u32) -> u32 {
    if len >= 255 {
        return 28;
    }
    let mut code = 0;
    while code + 1 < 28 && LENGTH_BASE[code + 1] <= len {
        code += 1;
    }
    code as u32
}

/// Go `offsetCodes[off]` for off < 256.
fn offset_code_small(off: u32) -> u32 {
    let mut code = 0;
    while code + 1 < 16 && OFFSET_BASE[code + 1] <= off {
        code += 1;
    }
    code as u32
}

/// Go `offsetCode`.
fn offset_code(off: u32) -> u32 {
    if off < 256 {
        return offset_code_small(off);
    }
    if off >> 7 < 256 {
        return offset_code_small(off >> 7) + 14;
    }
    offset_code_small(off >> 14) + 28
}

fn literal_token(literal: u32) -> u32 {
    literal
}

fn match_token(xlength: u32, xoffset: u32) -> u32 {
    MATCH_TYPE + (xlength << LENGTH_SHIFT) + xoffset
}

fn token_length(t: u32) -> u32 {
    (t - MATCH_TYPE) >> LENGTH_SHIFT
}

fn token_offset(t: u32) -> u32 {
    t & OFFSET_MASK
}

fn hash4(b: &[u8]) -> u32 {
    (u32::from(b[3]) | u32::from(b[2]) << 8 | u32::from(b[1]) << 16 | u32::from(b[0]) << 24).wrapping_mul(HASHMUL) >> (32 - HASH_BITS)
}

fn reverse_bits(number: u16, bit_length: u8) -> u16 {
    (number << (16 - u32::from(bit_length))).reverse_bits()
}

#[derive(Debug, Clone, Copy, Default)]
struct HCode {
    code: u16,
    len: u16,
}

#[derive(Debug, Clone, Copy)]
struct LiteralNode {
    literal: u16,
    freq: i32,
}

#[derive(Debug, Clone, Copy, Default)]
struct LevelInfo {
    level: i32,
    last_freq: i32,
    next_char_freq: i32,
    next_pair_freq: i32,
    needed: i32,
}

/// Go `huffmanEncoder`.
struct HuffmanEncoder {
    codes: Vec<HCode>,
}

impl HuffmanEncoder {
    fn new(size: usize) -> HuffmanEncoder {
        HuffmanEncoder { codes: vec![HCode::default(); size] }
    }

    /// Go `generateFixedLiteralEncoding`.
    fn fixed_literal() -> HuffmanEncoder {
        let mut h = HuffmanEncoder::new(MAX_NUM_LIT);
        for ch in 0..MAX_NUM_LIT as u16 {
            let (bits, size) = match ch {
                0..=143 => (ch + 48, 8),
                144..=255 => (ch + 400 - 144, 9),
                256..=279 => (ch - 256, 7),
                _ => (ch + 192 - 280, 8),
            };
            h.codes[ch as usize] = HCode { code: reverse_bits(bits, size as u8), len: size };
        }
        h
    }

    /// Go `generateFixedOffsetEncoding`.
    fn fixed_offset() -> HuffmanEncoder {
        let mut h = HuffmanEncoder::new(30);
        for ch in 0..30u16 {
            h.codes[ch as usize] = HCode { code: reverse_bits(ch, 5), len: 5 };
        }
        h
    }

    /// Go `bitLength`.
    fn bit_length(&self, freq: &[i32]) -> i64 {
        freq.iter().enumerate().filter(|(_, f)| **f != 0).map(|(i, f)| i64::from(*f) * i64::from(self.codes[i].len)).sum()
    }

    /// Go `bitCounts`: the number of literals per code length (lengths at
    /// most `max_bits`), Go's package-merge variant.
    fn bit_counts(list: &mut Vec<LiteralNode>, mut max_bits: i32) -> Vec<i32> {
        let n = list.len() as i32;
        list.push(LiteralNode { literal: u16::MAX, freq: i32::MAX });
        if max_bits > n - 1 {
            max_bits = n - 1;
        }
        let mut levels = [LevelInfo::default(); 18];
        let mut leaf_counts = [[0i32; 17]; 17];
        for level in 1..=max_bits {
            levels[level as usize] = LevelInfo {
                level,
                last_freq: list[1].freq,
                next_char_freq: list[2].freq,
                next_pair_freq: list[0].freq + list[1].freq,
                needed: 0,
            };
            leaf_counts[level as usize][level as usize] = 2;
            if level == 1 {
                levels[level as usize].next_pair_freq = i32::MAX;
            }
        }
        levels[max_bits as usize].needed = 2 * n - 4;
        let mut level = max_bits as usize;
        loop {
            if levels[level].next_pair_freq == i32::MAX && levels[level].next_char_freq == i32::MAX {
                levels[level].needed = 0;
                levels[level + 1].next_pair_freq = i32::MAX;
                level += 1;
                continue;
            }
            let prev_freq = levels[level].last_freq;
            if levels[level].next_char_freq < levels[level].next_pair_freq {
                let count = leaf_counts[level][level] + 1;
                levels[level].last_freq = levels[level].next_char_freq;
                leaf_counts[level][level] = count;
                levels[level].next_char_freq = list[count as usize].freq;
            } else {
                levels[level].last_freq = levels[level].next_pair_freq;
                let (lower, upper) = leaf_counts.split_at_mut(level);
                upper[0][..level].copy_from_slice(&lower[level - 1][..level]);
                let below = levels[level].level as usize - 1;
                levels[below].needed = 2;
            }
            levels[level].needed -= 1;
            if levels[level].needed == 0 {
                if levels[level].level == max_bits {
                    break;
                }
                let next = levels[level].level as usize + 1;
                levels[next].next_pair_freq = prev_freq + levels[level].last_freq;
                level += 1;
            } else {
                while levels[level - 1].needed > 0 {
                    level -= 1;
                }
            }
        }
        list.pop();
        let mut bit_count = vec![0i32; max_bits as usize + 1];
        let mut bits = 1;
        let counts = &leaf_counts[max_bits as usize];
        let mut level = max_bits as usize;
        while level > 0 {
            bit_count[bits] = counts[level] - counts[level - 1];
            bits += 1;
            level -= 1;
        }
        bit_count
    }

    /// Go `assignEncodingAndSize`.
    fn assign_encoding_and_size(&mut self, bit_count: &[i32], list: &[LiteralNode]) {
        let mut code: u16 = 0;
        let mut list = list;
        for (n, bits) in bit_count.iter().enumerate() {
            code <<= 1;
            if n == 0 || *bits == 0 {
                continue;
            }
            let split = list.len() - *bits as usize;
            let mut chunk = list[split..].to_vec();
            chunk.sort_by_key(|node| node.literal);
            for node in chunk {
                self.codes[node.literal as usize] = HCode { code: reverse_bits(code, n as u8), len: n as u16 };
                code = code.wrapping_add(1);
            }
            list = &list[..split];
        }
    }

    /// Go `generate`.
    fn generate(&mut self, freq: &[i32], max_bits: i32) {
        let mut list: Vec<LiteralNode> = Vec::with_capacity(freq.len() + 1);
        for (i, f) in freq.iter().enumerate() {
            if *f != 0 {
                list.push(LiteralNode { literal: i as u16, freq: *f });
            } else {
                self.codes[i].len = 0;
            }
        }
        if list.len() <= 2 {
            for (i, node) in list.iter().enumerate() {
                self.codes[node.literal as usize] = HCode { code: i as u16, len: 1 };
            }
            return;
        }
        list.sort_by(|a, b| a.freq.cmp(&b.freq).then(a.literal.cmp(&b.literal)));
        let bit_count = Self::bit_counts(&mut list, max_bits);
        self.assign_encoding_and_size(&bit_count, &list);
    }
}

/// Go `huffmanBitWriter`, writing into a byte vector (Go's 240-byte
/// buffering does not change the bytes).
struct HuffmanBitWriter {
    out: Vec<u8>,
    bits: u64,
    nbits: u32,
    codegen_freq: [i32; CODEGEN_CODE_COUNT],
    literal_freq: Vec<i32>,
    offset_freq: Vec<i32>,
    codegen: Vec<u8>,
    literal_encoding: HuffmanEncoder,
    offset_encoding: HuffmanEncoder,
    codegen_encoding: HuffmanEncoder,
    fixed_literal: HuffmanEncoder,
    fixed_offset: HuffmanEncoder,
}

impl HuffmanBitWriter {
    fn new() -> HuffmanBitWriter {
        HuffmanBitWriter {
            out: Vec::new(),
            bits: 0,
            nbits: 0,
            codegen_freq: [0; CODEGEN_CODE_COUNT],
            literal_freq: vec![0; MAX_NUM_LIT],
            offset_freq: vec![0; OFFSET_CODE_COUNT],
            codegen: vec![0; MAX_NUM_LIT + OFFSET_CODE_COUNT + 1],
            literal_encoding: HuffmanEncoder::new(MAX_NUM_LIT),
            offset_encoding: HuffmanEncoder::new(OFFSET_CODE_COUNT),
            codegen_encoding: HuffmanEncoder::new(CODEGEN_CODE_COUNT),
            fixed_literal: HuffmanEncoder::fixed_literal(),
            fixed_offset: HuffmanEncoder::fixed_offset(),
        }
    }

    fn emit48(&mut self) {
        if self.nbits >= 48 {
            let bits = self.bits;
            self.bits >>= 48;
            self.nbits -= 48;
            self.out.extend_from_slice(&bits.to_le_bytes()[..6]);
        }
    }

    fn flush(&mut self) {
        while self.nbits != 0 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.nbits = self.nbits.saturating_sub(8);
        }
        self.bits = 0;
    }

    fn write_bits(&mut self, b: i32, nb: u32) {
        self.bits |= u64::from(b as u32) << self.nbits;
        self.nbits += nb;
        self.emit48();
    }

    fn write_code(&mut self, c: HCode) {
        self.bits |= u64::from(c.code) << self.nbits;
        self.nbits += u32::from(c.len);
        self.emit48();
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        debug_assert!(self.nbits & 7 == 0, "writeBytes with unfinished bits");
        while self.nbits != 0 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.nbits -= 8;
        }
        self.out.extend_from_slice(bytes);
    }

    /// Go `generateCodegen` over the current literal and offset encodings.
    fn generate_codegen(&mut self, num_literals: usize, num_offsets: usize, use_fixed: bool) {
        self.codegen_freq = [0; CODEGEN_CODE_COUNT];
        let (lit, off) = if use_fixed { (&self.fixed_literal, &self.fixed_offset) } else { (&self.literal_encoding, &self.offset_encoding) };
        for i in 0..num_literals {
            self.codegen[i] = lit.codes[i].len as u8;
        }
        for i in 0..num_offsets {
            self.codegen[num_literals + i] = off.codes[i].len as u8;
        }
        self.codegen[num_literals + num_offsets] = BAD_CODE;
        let codegen = &mut self.codegen;
        let freq = &mut self.codegen_freq;
        let mut size = codegen[0];
        let mut count: i32 = 1;
        let mut out_index = 0usize;
        let mut in_index = 1usize;
        while size != BAD_CODE {
            let next_size = codegen[in_index];
            if next_size == size {
                count += 1;
                in_index += 1;
                continue;
            }
            if size != 0 {
                codegen[out_index] = size;
                out_index += 1;
                freq[size as usize] += 1;
                count -= 1;
                while count >= 3 {
                    let n = count.min(6);
                    codegen[out_index] = 16;
                    out_index += 1;
                    codegen[out_index] = (n - 3) as u8;
                    out_index += 1;
                    freq[16] += 1;
                    count -= n;
                }
            } else {
                while count >= 11 {
                    let n = count.min(138);
                    codegen[out_index] = 18;
                    out_index += 1;
                    codegen[out_index] = (n - 11) as u8;
                    out_index += 1;
                    freq[18] += 1;
                    count -= n;
                }
                if count >= 3 {
                    codegen[out_index] = 17;
                    out_index += 1;
                    codegen[out_index] = (count - 3) as u8;
                    out_index += 1;
                    freq[17] += 1;
                    count = 0;
                }
            }
            count -= 1;
            while count >= 0 {
                codegen[out_index] = size;
                out_index += 1;
                freq[size as usize] += 1;
                count -= 1;
            }
            size = next_size;
            count = 1;
            in_index += 1;
        }
        codegen[out_index] = BAD_CODE;
    }

    /// Go `dynamicSize` with the dynamic literal and offset encodings.
    fn dynamic_size(&self, extra_bits: i64) -> (i64, usize) {
        let mut num_codegens = self.codegen_freq.len();
        while num_codegens > 4 && self.codegen_freq[CODEGEN_ORDER[num_codegens - 1]] == 0 {
            num_codegens -= 1;
        }
        let header = 3 + 5 + 5 + 4 + (3 * num_codegens as i64)
            + self.codegen_encoding.bit_length(&self.codegen_freq)
            + i64::from(self.codegen_freq[16]) * 2
            + i64::from(self.codegen_freq[17]) * 3
            + i64::from(self.codegen_freq[18]) * 7;
        let size = header + self.literal_encoding.bit_length(&self.literal_freq) + self.offset_encoding.bit_length(&self.offset_freq) + extra_bits;
        (size, num_codegens)
    }

    fn fixed_size(&self, extra_bits: i64) -> i64 {
        3 + self.fixed_literal.bit_length(&self.literal_freq) + self.fixed_offset.bit_length(&self.offset_freq) + extra_bits
    }

    fn write_dynamic_header(&mut self, num_literals: usize, num_offsets: usize, num_codegens: usize, is_eof: bool) {
        self.write_bits(if is_eof { 5 } else { 4 }, 3);
        self.write_bits((num_literals - 257) as i32, 5);
        self.write_bits((num_offsets - 1) as i32, 5);
        self.write_bits((num_codegens - 4) as i32, 4);
        for i in 0..num_codegens {
            let value = self.codegen_encoding.codes[CODEGEN_ORDER[i]].len;
            self.write_bits(i32::from(value), 3);
        }
        let mut i = 0;
        loop {
            let code_word = self.codegen[i];
            i += 1;
            if code_word == BAD_CODE {
                break;
            }
            let code = self.codegen_encoding.codes[code_word as usize];
            self.write_code(code);
            match code_word {
                16 => {
                    self.write_bits(i32::from(self.codegen[i]), 2);
                    i += 1;
                }
                17 => {
                    self.write_bits(i32::from(self.codegen[i]), 3);
                    i += 1;
                }
                18 => {
                    self.write_bits(i32::from(self.codegen[i]), 7);
                    i += 1;
                }
                _ => {}
            }
        }
    }

    fn write_stored_header(&mut self, length: usize, is_eof: bool) {
        self.write_bits(i32::from(is_eof), 3);
        self.flush();
        self.write_bits(length as i32, 16);
        self.write_bits(i32::from(!(length as u16)), 16);
    }

    fn write_fixed_header(&mut self, is_eof: bool) {
        self.write_bits(if is_eof { 3 } else { 2 }, 3);
    }

    /// Go `writeBlock`: the smallest of a stored, fixed or dynamic block.
    fn write_block(&mut self, tokens: &[u32], eof: bool, input: Option<&[u8]>) {
        let mut tokens = tokens.to_vec();
        tokens.push(END_BLOCK_MARKER);
        let (num_literals, num_offsets) = self.index_tokens(&tokens);
        let mut extra_bits: i64 = 0;
        let stored = input.filter(|input| input.len() <= MAX_STORE_BLOCK_SIZE).map(|input| (input.len() as i64 + 5) * 8);
        if stored.is_some() {
            for length_code in LENGTH_CODES_START + 8..num_literals {
                extra_bits += i64::from(self.literal_freq[length_code]) * i64::from(LENGTH_EXTRA_BITS[length_code - LENGTH_CODES_START]);
            }
            for offset_code in 4..num_offsets {
                extra_bits += i64::from(self.offset_freq[offset_code]) * i64::from(OFFSET_EXTRA_BITS[offset_code]);
            }
        }
        let mut size = self.fixed_size(extra_bits);
        let mut use_fixed = true;
        self.generate_codegen(num_literals, num_offsets, false);
        let codegen_freq = self.codegen_freq;
        self.codegen_encoding.generate(&codegen_freq, 7);
        let (dynamic_size, num_codegens) = self.dynamic_size(extra_bits);
        if dynamic_size < size {
            size = dynamic_size;
            use_fixed = false;
        }
        if let (Some(stored_size), Some(input)) = (stored, input) {
            if stored_size < size {
                self.write_stored_header(input.len(), eof);
                self.write_bytes(input);
                return;
            }
        }
        if use_fixed {
            self.write_fixed_header(eof);
        } else {
            self.write_dynamic_header(num_literals, num_offsets, num_codegens, eof);
        }
        self.write_tokens(&tokens, use_fixed);
    }

    /// Go `indexTokens`.
    fn index_tokens(&mut self, tokens: &[u32]) -> (usize, usize) {
        self.literal_freq.iter_mut().for_each(|f| *f = 0);
        self.offset_freq.iter_mut().for_each(|f| *f = 0);
        for &t in tokens {
            if t < MATCH_TYPE {
                self.literal_freq[t as usize] += 1;
                continue;
            }
            self.literal_freq[LENGTH_CODES_START + length_code(token_length(t)) as usize] += 1;
            self.offset_freq[offset_code(token_offset(t)) as usize] += 1;
        }
        let mut num_literals = self.literal_freq.len();
        while self.literal_freq[num_literals - 1] == 0 {
            num_literals -= 1;
        }
        let mut num_offsets = self.offset_freq.len();
        while num_offsets > 0 && self.offset_freq[num_offsets - 1] == 0 {
            num_offsets -= 1;
        }
        if num_offsets == 0 {
            self.offset_freq[0] = 1;
            num_offsets = 1;
        }
        let literal_freq = self.literal_freq.clone();
        self.literal_encoding.generate(&literal_freq, 15);
        let offset_freq = self.offset_freq.clone();
        self.offset_encoding.generate(&offset_freq, 15);
        (num_literals, num_offsets)
    }

    /// Go `writeTokens`.
    fn write_tokens(&mut self, tokens: &[u32], use_fixed: bool) {
        for &t in tokens {
            let (lit, off) = if use_fixed { (&self.fixed_literal, &self.fixed_offset) } else { (&self.literal_encoding, &self.offset_encoding) };
            if t < MATCH_TYPE {
                let code = lit.codes[t as usize];
                self.write_code(code);
                continue;
            }
            let length = token_length(t);
            let lcode = length_code(length);
            let code = lit.codes[lcode as usize + LENGTH_CODES_START];
            let offset = token_offset(t);
            let ocode = offset_code(offset);
            let off_code = off.codes[ocode as usize];
            self.write_code(code);
            let extra_length_bits = u32::from(LENGTH_EXTRA_BITS[lcode as usize]);
            if extra_length_bits > 0 {
                self.write_bits((length - LENGTH_BASE[lcode as usize]) as i32, extra_length_bits);
            }
            self.write_code(off_code);
            let extra_offset_bits = u32::from(OFFSET_EXTRA_BITS[ocode as usize]);
            if extra_offset_bits > 0 {
                self.write_bits((offset - OFFSET_BASE[ocode as usize]) as i32, extra_offset_bits);
            }
        }
    }
}

/// Go `compress/flate`'s `compressor` at DefaultCompression.
pub struct GoDeflater {
    w: HuffmanBitWriter,
    index: i64,
    window: Vec<u8>,
    window_end: i64,
    block_start: i64,
    byte_available: bool,
    sync: bool,
    tokens: Vec<u32>,
    length: i64,
    offset: i64,
    max_insert_index: i64,
    chain_head: i64,
    hash_head: Vec<u32>,
    hash_prev: Vec<u32>,
    hash_offset: i64,
}

impl Default for GoDeflater {
    fn default() -> Self {
        Self::new()
    }
}

impl GoDeflater {
    /// Go `flate.NewWriter(w, DefaultCompression)`.
    pub fn new() -> GoDeflater {
        GoDeflater {
            w: HuffmanBitWriter::new(),
            index: 0,
            window: vec![0; 2 * WINDOW_SIZE as usize],
            window_end: 0,
            block_start: 0,
            byte_available: false,
            sync: false,
            tokens: Vec::with_capacity(MAX_FLATE_BLOCK_TOKENS + 1),
            length: MIN_MATCH_LENGTH - 1,
            offset: 0,
            max_insert_index: 0,
            chain_head: -1,
            hash_head: vec![0; HASH_SIZE],
            hash_prev: vec![0; WINDOW_SIZE as usize],
            hash_offset: 1,
        }
    }

    /// The compressed bytes produced so far (taken).
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.w.out)
    }

    /// Go `fillDeflate`.
    fn fill(&mut self, b: &[u8]) -> usize {
        if self.index >= 2 * WINDOW_SIZE - (MIN_MATCH_LENGTH + MAX_MATCH_LENGTH) {
            self.window.copy_within(WINDOW_SIZE as usize..2 * WINDOW_SIZE as usize, 0);
            self.index -= WINDOW_SIZE;
            self.window_end -= WINDOW_SIZE;
            if self.block_start >= WINDOW_SIZE {
                self.block_start -= WINDOW_SIZE;
            } else {
                self.block_start = MAX_INT32;
            }
            self.hash_offset += WINDOW_SIZE;
            if self.hash_offset > MAX_HASH_OFFSET {
                let delta = self.hash_offset - 1;
                self.hash_offset -= delta;
                self.chain_head -= delta;
                for v in self.hash_prev.iter_mut().chain(self.hash_head.iter_mut()) {
                    *v = if i64::from(*v) > delta { (i64::from(*v) - delta) as u32 } else { 0 };
                }
            }
        }
        let start = self.window_end as usize;
        let n = b.len().min(self.window.len() - start);
        self.window[start..start + n].copy_from_slice(&b[..n]);
        self.window_end += n as i64;
        n
    }

    /// Go `(*compressor).writeBlock`.
    fn write_block(&mut self, index: i64) {
        if index > 0 {
            let window = if self.block_start <= index { Some(self.window[self.block_start as usize..index as usize].to_vec()) } else { None };
            self.block_start = index;
            let tokens = std::mem::take(&mut self.tokens);
            self.w.write_block(&tokens, false, window.as_deref());
            self.tokens = tokens;
        }
    }

    fn insert_hash(&mut self, index: i64) {
        let i = index as usize;
        let hash = hash4(&self.window[i..i + MIN_MATCH_LENGTH as usize]);
        let head = (hash & HASH_MASK) as usize;
        self.hash_prev[(index & WINDOW_MASK) as usize] = self.hash_head[head];
        self.hash_head[head] = (index + self.hash_offset) as u32;
    }

    /// Go `findMatch`.
    fn find_match(&self, pos: i64, prev_head: i64, prev_length: i64, lookahead: i64) -> Option<(i64, i64)> {
        let min_match_look = MAX_MATCH_LENGTH.min(lookahead);
        let win = &self.window[..(pos + min_match_look) as usize];
        let nice = (win.len() as i64 - pos).min(NICE);
        let mut tries = CHAIN;
        let mut length = prev_length;
        if length >= GOOD {
            tries >>= 2;
        }
        let mut w_end = win[(pos + length) as usize];
        let w_pos = &win[pos as usize..];
        let min_index = pos - WINDOW_SIZE;
        let mut found = None;
        let mut i = prev_head;
        while tries > 0 {
            if w_end == win[(i + length) as usize] {
                let n = match_len(&win[i as usize..], w_pos, min_match_look as usize) as i64;
                if n > length && (n > MIN_MATCH_LENGTH || pos - i <= 4096) {
                    length = n;
                    found = Some((n, pos - i));
                    if n >= nice {
                        break;
                    }
                    w_end = win[(pos + n) as usize];
                }
            }
            if i == min_index {
                break;
            }
            i = i64::from(self.hash_prev[(i & WINDOW_MASK) as usize]) - self.hash_offset;
            if i < min_index || i < 0 {
                break;
            }
            tries -= 1;
        }
        found
    }

    /// Go `deflate` (the lazy-matching levels).
    fn deflate(&mut self) {
        if self.window_end - self.index < MIN_MATCH_LENGTH + MAX_MATCH_LENGTH && !self.sync {
            return;
        }
        self.max_insert_index = self.window_end - (MIN_MATCH_LENGTH - 1);
        loop {
            let lookahead = self.window_end - self.index;
            if lookahead < MIN_MATCH_LENGTH + MAX_MATCH_LENGTH {
                if !self.sync {
                    break;
                }
                if lookahead == 0 {
                    if self.byte_available {
                        let literal = self.window[(self.index - 1) as usize];
                        self.tokens.push(literal_token(u32::from(literal)));
                        self.byte_available = false;
                    }
                    if !self.tokens.is_empty() {
                        self.write_block(self.index);
                        self.tokens.clear();
                    }
                    break;
                }
            }
            if self.index < self.max_insert_index {
                let i = self.index as usize;
                let hash = hash4(&self.window[i..i + MIN_MATCH_LENGTH as usize]);
                let head = (hash & HASH_MASK) as usize;
                self.chain_head = i64::from(self.hash_head[head]);
                self.hash_prev[(self.index & WINDOW_MASK) as usize] = self.chain_head as u32;
                self.hash_head[head] = (self.index + self.hash_offset) as u32;
            }
            let prev_length = self.length;
            let prev_offset = self.offset;
            self.length = MIN_MATCH_LENGTH - 1;
            self.offset = 0;
            let min_index = (self.index - WINDOW_SIZE).max(0);
            if self.chain_head - self.hash_offset >= min_index && lookahead > prev_length && prev_length < LAZY {
                if let Some((length, offset)) = self.find_match(self.index, self.chain_head - self.hash_offset, MIN_MATCH_LENGTH - 1, lookahead) {
                    self.length = length;
                    self.offset = offset;
                }
            }
            if prev_length >= MIN_MATCH_LENGTH && self.length <= prev_length {
                self.tokens.push(match_token((prev_length - BASE_MATCH_LENGTH) as u32, (prev_offset - BASE_MATCH_OFFSET) as u32));
                let new_index = self.index + prev_length - 1;
                let mut index = self.index + 1;
                while index < new_index {
                    if index < self.max_insert_index {
                        self.insert_hash(index);
                    }
                    index += 1;
                }
                self.index = index;
                self.byte_available = false;
                self.length = MIN_MATCH_LENGTH - 1;
                if self.tokens.len() == MAX_FLATE_BLOCK_TOKENS {
                    self.write_block(self.index);
                    self.tokens.clear();
                }
            } else {
                if self.byte_available {
                    let i = self.index - 1;
                    self.tokens.push(literal_token(u32::from(self.window[i as usize])));
                    if self.tokens.len() == MAX_FLATE_BLOCK_TOKENS {
                        self.write_block(i + 1);
                        self.tokens.clear();
                    }
                }
                self.index += 1;
                self.byte_available = true;
            }
        }
    }

    /// Go `(*compressor).write`.
    pub fn write(&mut self, mut b: &[u8]) {
        while !b.is_empty() {
            self.deflate();
            let n = self.fill(b);
            b = &b[n..];
        }
    }

    /// Go `(*compressor).close`.
    pub fn close(&mut self) {
        self.sync = true;
        self.deflate();
        self.w.write_stored_header(0, true);
        self.w.flush();
    }
}

fn match_len(a: &[u8], b: &[u8], max: usize) -> usize {
    let a = &a[..max];
    let b = &b[..max];
    a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(max)
}

// ---- compress/gzip ---------------------------------------------------------

/// Go `gzip.NewWriter` with `Header.ModTime = time.Unix(0, 0)` and
/// `Header.OS = 255`, streaming into `out`.
pub struct GoGzipWriter<W: std::io::Write> {
    out: W,
    deflater: GoDeflater,
    wrote_header: bool,
    crc: crc32fast::Hasher,
    size: u32,
}

impl<W: std::io::Write> GoGzipWriter<W> {
    pub fn new(out: W) -> GoGzipWriter<W> {
        GoGzipWriter { out, deflater: GoDeflater::new(), wrote_header: false, crc: crc32fast::Hasher::new(), size: 0 }
    }

    fn header(&mut self) -> std::io::Result<()> {
        if !self.wrote_header {
            self.wrote_header = true;
            self.out.write_all(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255])?;
        }
        Ok(())
    }

    /// Go `(*gzip.Writer).Close`: the deflate end and the CRC-32/size
    /// trailer; returns the inner writer.
    pub fn finish(mut self) -> std::io::Result<W> {
        self.header()?;
        self.deflater.close();
        let compressed = self.deflater.take_output();
        self.out.write_all(&compressed)?;
        let crc = self.crc.clone().finalize();
        self.out.write_all(&crc.to_le_bytes())?;
        self.out.write_all(&self.size.to_le_bytes())?;
        Ok(self.out)
    }
}

impl<W: std::io::Write> std::io::Write for GoGzipWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.header()?;
        self.size = self.size.wrapping_add(buf.len() as u32);
        self.crc.update(buf);
        self.deflater.write(buf);
        let compressed = self.deflater.take_output();
        if !compressed.is_empty() {
            self.out.write_all(&compressed)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

// ---- archive/tar -----------------------------------------------------------

const BLOCK_SIZE: usize = 512;
const NAME_SIZE: usize = 100;
const PREFIX_SIZE: usize = 155;

fn is_ascii(s: &str) -> bool {
    s.chars().all(|c| (c as u32) < 0x80 && c != '\0')
}

fn to_ascii(s: &str) -> String {
    s.chars().filter(|c| (*c as u32) < 0x80 && *c != '\0').collect()
}

/// Go `splitUSTARPath`.
fn split_ustar_path(name: &str) -> Option<(&str, &str)> {
    let mut length = name.len();
    if length <= NAME_SIZE || !is_ascii(name) {
        return None;
    } else if length > PREFIX_SIZE + 1 {
        length = PREFIX_SIZE + 1;
    } else if name.as_bytes()[length - 1] == b'/' {
        length -= 1;
    }
    let i = name[..length].rfind('/')?;
    let nlen = name.len() - i - 1;
    if i == 0 || nlen > NAME_SIZE || nlen == 0 || i > PREFIX_SIZE {
        return None;
    }
    Some((&name[..i], &name[i + 1..]))
}

/// Go `formatter.formatString`.
fn format_string(b: &mut [u8], s: &[u8]) {
    let n = s.len().min(b.len());
    b[..n].copy_from_slice(&s[..n]);
    if s.len() < b.len() {
        b[s.len()] = 0;
    }
    if s.len() > b.len() && b[b.len() - 1] == b'/' {
        let trimmed = std::str::from_utf8(&s[..b.len() - 1]).map(|s| s.trim_end_matches('/').len()).unwrap_or(b.len() - 1);
        b[trimmed] = 0;
    }
}

/// Go `formatter.formatOctal` (values that fit).
fn format_octal(b: &mut [u8], x: i64) {
    let mut s = format!("{x:o}");
    if b.len() > s.len() + 1 {
        s = format!("{}{s}", "0".repeat(b.len() - s.len() - 1));
    }
    format_string(b, s.as_bytes());
}

/// Go `formatPAXRecord`.
fn format_pax_record(k: &str, v: &str) -> String {
    let mut size = k.len() + v.len() + 3;
    size += size.to_string().len();
    let mut record = format!("{size} {k}={v}\n");
    if record.len() != size {
        size = record.len();
        record = format!("{size} {k}={v}\n");
    }
    record
}

/// One V7/USTAR header block of a Veer package entry (mode, size, type,
/// mtime 0, owner 0, empty user and group names).
/// `raw` is Go's `writeRawFile` (the PAX record entry), which leaves the
/// device numbers zero bytes instead of octal zeros.
fn header_block(name: &[u8], prefix: &[u8], mode: i64, size: i64, typeflag: u8, raw: bool) -> [u8; BLOCK_SIZE] {
    let mut blk = [0u8; BLOCK_SIZE];
    blk[156] = typeflag;
    format_string(&mut blk[0..100], name);
    format_string(&mut blk[157..257], b"");
    format_octal(&mut blk[100..108], mode);
    format_octal(&mut blk[108..116], 0);
    format_octal(&mut blk[116..124], 0);
    format_octal(&mut blk[124..136], size);
    format_octal(&mut blk[136..148], 0);
    if !raw {
        format_string(&mut blk[265..297], b"");
        format_string(&mut blk[297..329], b"");
        format_octal(&mut blk[329..337], 0);
        format_octal(&mut blk[337..345], 0);
        format_string(&mut blk[345..500], prefix);
    }
    // Go `setFormat(FormatUSTAR|FormatPAX)`: the magic, then the checksum.
    blk[257..263].copy_from_slice(b"ustar\0");
    blk[263..265].copy_from_slice(b"00");
    let checksum: i64 = blk.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { i64::from(b' ') } else { i64::from(*b) }).sum();
    format_octal(&mut blk[148..155], checksum);
    blk[155] = b' ';
    blk
}

/// Go `(*tar.Writer).WriteHeader` for a package entry header with
/// `Format: tar.FormatPAX` and `ModTime: time.Unix(0, 0)`: USTAR when the
/// name fits (possibly split), else a PAX `path` record first. Returns the
/// blocks to write (the PAX header and its padded records, then the main
/// header).
pub fn go_tar_header(name: &str, directory: bool, size: i64) -> Vec<u8> {
    let (mode, size, typeflag) = if directory { (0o755, 0, b'5') } else { (0o644, size, b'0') };
    let mut out = Vec::with_capacity(BLOCK_SIZE * 3);
    let fits = name.len() <= NAME_SIZE && is_ascii(name);
    if fits {
        out.extend_from_slice(&header_block(name.as_bytes(), b"", mode, size, typeflag, false));
        return out;
    }
    if let Some((prefix, suffix)) = split_ustar_path(name) {
        out.extend_from_slice(&header_block(suffix.as_bytes(), prefix.as_bytes(), mode, size, typeflag, false));
        return out;
    }
    // Go `writePAXHeader`: the records in a "PaxHeaders.0" entry.
    let data = format_pax_record("path", name);
    let (dir, file) = match name.rfind('/') {
        Some(i) => (&name[..=i], &name[i + 1..]),
        None => ("", name),
    };
    let pax_name = go_path_join(&[dir, "PaxHeaders.0", file]);
    let mut pax_name = to_ascii(&pax_name);
    if pax_name.len() > NAME_SIZE {
        pax_name.truncate(NAME_SIZE);
    }
    let pax_name = pax_name.trim_end_matches('/').to_string();
    out.extend_from_slice(&header_block(pax_name.as_bytes(), b"", 0, data.len() as i64, b'x', true));
    out.extend_from_slice(data.as_bytes());
    out.extend(std::iter::repeat_n(0u8, (BLOCK_SIZE - data.len() % BLOCK_SIZE) % BLOCK_SIZE));
    out.extend_from_slice(&header_block(to_ascii(name).as_bytes(), b"", mode, size, typeflag, false));
    out
}

/// Go `path.Join` of slash paths.
fn go_path_join(parts: &[&str]) -> String {
    let joined: Vec<&str> = parts.iter().copied().filter(|part| !part.is_empty()).collect();
    if joined.is_empty() {
        return String::new();
    }
    veer_gocompat::filepath::clean(&joined.join("/"))
}

/// The zero padding after an entry of `size` bytes.
pub fn go_tar_padding(size: i64) -> Vec<u8> {
    vec![0u8; ((BLOCK_SIZE as i64 - size % BLOCK_SIZE as i64) % BLOCK_SIZE as i64) as usize]
}

/// Go `(*tar.Writer).Close`: two zero blocks.
pub fn go_tar_trailer() -> Vec<u8> {
    vec![0u8; 2 * BLOCK_SIZE]
}
