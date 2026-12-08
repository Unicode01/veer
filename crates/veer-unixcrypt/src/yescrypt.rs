//! Port of internal/unixcrypt/yescrypt.go.
//!
//! yescrypt, from the reference implementation (yescrypt-ref.c of yescrypt
//! 1.1, the code libxcrypt ships as $y$). The port keeps the reference's
//! data layout on purpose: blocks are held as 32-bit words in the "SIMD
//! shuffled" order (word i of a 64-byte block holds input word i*5%16), and
//! pwxform and Integerify read that shuffled layout, so following it word for
//! word is what makes the results match libxcrypt.
//!
//! Supported: the $y$ encoding with the flavors yescrypt ships (classic
//! scrypt, WORM and the RW defaults every distribution uses), p and t. Not
//! supported: a shared ROM (NROM) and hash upgrades (g), which crypt(3)
//! hashes do not use, and the $7$ encoding.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::{atoi64, VerifyError, ITOA64, MAX_YESCRYPT_MEMORY, MAX_YESCRYPT_TIME_PARAM};

const YESCRYPT_WORM: u32 = 0x001;
const YESCRYPT_RW: u32 = 0x002;
const YESCRYPT_PREHASH: u32 = 0x1000_0000;

const YESCRYPT_RW_FLAVOR_MASK: u32 = 0x3fc;
/// The only RW flavor the reference implements: ROUNDS_6, GATHER_4,
/// SIMPLE_2 and SBOX_12K.
pub(crate) const YESCRYPT_RW_DEFAULTS: u32 = YESCRYPT_RW | 0x004 | 0x010 | 0x020 | 0x080;

const PWX_SIMPLE: usize = 2;
const PWX_GATHER: usize = 4;
const PWX_ROUNDS: usize = 6;
const S_WIDTH: usize = 8;

const PWX_WORDS: usize = PWX_GATHER * PWX_SIMPLE * 2; // 16 u32 = 64 bytes
const S_BYTES: usize = 3 * (1 << S_WIDTH) * PWX_SIMPLE * 8; // 12288
const S_WORDS: usize = S_BYTES / 4;
const S_MASK: u32 = (((1 << S_WIDTH) - 1) * PWX_SIMPLE * 8) as u32; // byte mask, 4080
const S_SUB_WORDS: usize = (1 << S_WIDTH) * PWX_SIMPLE * 2; // words in each of S0, S1, S2

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct YescryptParams {
    pub(crate) flags: u32,
    pub(crate) n: u64,
    pub(crate) r: u32,
    pub(crate) p: u32,
    pub(crate) t: u32,
}

fn last_index_byte(s: &[u8], c: u8) -> Option<usize> {
    s.iter().rposition(|&b| b == c)
}

/// Computes the full $y$ string for `password` with the parameters and salt
/// of `setting`.
pub(crate) fn yescrypt_crypt(password: &[u8], setting: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let (params, rest) = decode_yescrypt_setting(setting)?;
    let salt_text = match last_index_byte(rest, b'$') {
        Some(end) => &rest[..end],
        None => rest,
    };
    let salt = decode64_bytes(salt_text, 64)?;
    let prefix = &setting[..setting.len() - rest.len()];
    let sum = yescrypt_kdf(password, &salt, params, 32)?;
    let mut out = Vec::with_capacity(prefix.len() + salt_text.len() + 1 + 43);
    out.extend_from_slice(prefix);
    out.extend_from_slice(salt_text);
    out.push(b'$');
    encode64_bytes(&mut out, &sum);
    Ok(out)
}

/// Parses "$y$<flavor><N><r>[<have>...]$" and returns the parameters and
/// what follows the closing '$'.
pub(crate) fn decode_yescrypt_setting(setting: &[u8]) -> Result<(YescryptParams, &[u8]), VerifyError> {
    let mut params = YescryptParams { p: 1, ..Default::default() };
    if !setting.starts_with(b"$y$") {
        return Err(VerifyError::Malformed);
    }
    let src = &setting[3..];
    let (flavor, src) = decode64_uint32(src, 0)?;
    if flavor < YESCRYPT_RW {
        params.flags = flavor;
    } else if flavor <= YESCRYPT_RW + (YESCRYPT_RW_FLAVOR_MASK >> 2) {
        params.flags = YESCRYPT_RW + ((flavor - YESCRYPT_RW) << 2);
    } else {
        return Err(VerifyError::Malformed);
    }
    let (n_log2, src) = decode64_uint32(src, 1)?;
    if n_log2 > 63 {
        return Err(VerifyError::Malformed);
    }
    params.n = 1u64 << n_log2;
    let (r, mut src) = decode64_uint32(src, 1)?;
    params.r = r;
    if !src.is_empty() && src[0] != b'$' {
        let (have, rest) = decode64_uint32(src, 1)?;
        src = rest;
        if have & 1 != 0 {
            let (p, rest) = decode64_uint32(src, 2)?;
            params.p = p;
            src = rest;
        }
        if have & 2 != 0 {
            let (t, rest) = decode64_uint32(src, 1)?;
            params.t = t;
            src = rest;
        }
        if have & 4 != 0 {
            // g: hash upgrades, which yescrypt itself rejects.
            return Err(VerifyError::Unsupported);
        }
        if have & 8 != 0 {
            // NROM: a shared ROM, never part of a crypt(3) hash.
            return Err(VerifyError::Unsupported);
        }
        if have & !0xf != 0 {
            return Err(VerifyError::Malformed);
        }
    }
    if src.is_empty() || src[0] != b'$' {
        return Err(VerifyError::Malformed);
    }
    Ok((params, &src[1..]))
}

/// Reads one variable-length integer of the yescrypt setting.
fn decode64_uint32(src: &[u8], min: u32) -> Result<(u32, &[u8]), VerifyError> {
    if src.is_empty() {
        return Err(VerifyError::Malformed);
    }
    let mut c = atoi64(src[0]);
    let mut src = &src[1..];
    if c > 63 {
        return Err(VerifyError::Malformed);
    }
    let mut value = min as u64;
    let (mut start, mut end, mut chars, mut shift) = (0u32, 47u32, 1, 0u32);
    while c > end {
        value += ((end + 1 - start) as u64) << shift;
        start = end + 1;
        end = start + (62 - end) / 2;
        chars += 1;
        shift += 6;
    }
    value += ((c - start) as u64) << shift;
    while chars > 1 {
        if src.is_empty() {
            return Err(VerifyError::Malformed);
        }
        c = atoi64(src[0]);
        src = &src[1..];
        if c > 63 {
            return Err(VerifyError::Malformed);
        }
        shift -= 6;
        value += (c as u64) << shift;
        chars -= 1;
    }
    if value > 0xffff_ffff {
        return Err(VerifyError::Malformed);
    }
    Ok((value as u32, src))
}

/// Decodes yescrypt's little-endian base-64: each group of up to four
/// characters carries up to three bytes, low bits first.
pub(crate) fn decode64_bytes(mut src: &[u8], max_len: usize) -> Result<Vec<u8>, VerifyError> {
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    while !src.is_empty() {
        let (mut value, mut have) = (0u32, 0u32);
        let mut n = 0;
        while n < 4 && n < src.len() {
            let c = atoi64(src[n]);
            if c > 63 {
                return Err(VerifyError::Malformed);
            }
            value |= c << have;
            have += 6;
            n += 1;
        }
        src = &src[n..];
        if have < 12 {
            return Err(VerifyError::Malformed);
        }
        while have >= 8 {
            out.push(value as u8);
            value >>= 8;
            have -= 8;
        }
        if value != 0 {
            return Err(VerifyError::Malformed);
        }
        if out.len() > max_len {
            return Err(VerifyError::Malformed);
        }
    }
    Ok(out)
}

pub(crate) fn encode64_bytes(dst: &mut Vec<u8>, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        let (mut value, mut have) = (0u32, 0u32);
        while have < 24 && i < src.len() {
            value |= (src[i] as u32) << have;
            have += 8;
            i += 1;
        }
        let mut n = 0;
        while n < have {
            dst.push(ITOA64[(value & 0x3f) as usize]);
            value >>= 6;
            n += 6;
        }
    }
}

pub(crate) fn yescrypt_kdf(password: &[u8], salt: &[u8], params: YescryptParams, dk_len: usize) -> Result<Vec<u8>, VerifyError> {
    let YescryptParams { flags, n, r, p, t } = params;
    let prehashed;
    let mut password = password;
    if flags & YESCRYPT_RW != 0 && p >= 1 && n / p as u64 >= 0x100 && n / p as u64 * r as u64 >= 0x20000 {
        let dk = yescrypt_kdf_body(password, salt, flags | YESCRYPT_PREHASH, n >> 6, r, p, 0, 32)?;
        prehashed = dk;
        password = &prehashed;
    }
    yescrypt_kdf_body(password, salt, flags, n, r, p, t, dk_len)
}

#[allow(clippy::too_many_arguments)]
fn yescrypt_kdf_body(password: &[u8], salt: &[u8], flags: u32, n: u64, r: u32, p: u32, t: u32, dk_len: usize) -> Result<Vec<u8>, VerifyError> {
    match flags & !YESCRYPT_PREHASH & 0x3 {
        0 => {
            if flags != 0 || t != 0 {
                return Err(VerifyError::Unsupported);
            }
        }
        YESCRYPT_WORM => {
            if flags != YESCRYPT_WORM {
                return Err(VerifyError::Unsupported);
            }
        }
        YESCRYPT_RW => {
            if flags & !YESCRYPT_PREHASH != YESCRYPT_RW_DEFAULTS {
                return Err(VerifyError::Unsupported);
            }
        }
        _ => return Err(VerifyError::Unsupported),
    }
    if r < 1 || p < 1 || n <= 1 || n & (n - 1) != 0 || r as u64 * p as u64 >= 1 << 30 {
        return Err(VerifyError::Malformed);
    }
    if flags & YESCRYPT_RW != 0 && n / p as u64 <= 3 {
        return Err(VerifyError::Malformed);
    }
    if t > MAX_YESCRYPT_TIME_PARAM || n > MAX_YESCRYPT_MEMORY / 128 / r as u64 {
        return Err(VerifyError::Unsupported);
    }
    if 128u64 * r as u64 * p as u64 > MAX_YESCRYPT_MEMORY {
        return Err(VerifyError::Unsupported);
    }

    let mut passwd = [0u8; 32];
    let mut password = password;
    if flags != 0 {
        let key: &[u8] = if flags & YESCRYPT_PREHASH == 0 { b"yescrypt" } else { b"yescrypt-prehash" };
        passwd.copy_from_slice(&hmac_sha256(key, password));
        password = &passwd;
    }
    let password = password.to_vec();

    let block_bytes = 128 * r as usize;
    let mut b = pbkdf2_sha256_once(&password, salt, block_bytes * p as usize);
    if flags != 0 {
        // The reference copies the first 32 bytes of B over the buffer the
        // password points to, so everything after this uses them.
        passwd.copy_from_slice(&b[..32]);
    }

    let s = 32 * r as usize;
    let mut v = vec![0u32; s * n as usize];
    let mut xy = vec![0u32; 2 * s];
    if flags & YESCRYPT_RW != 0 {
        let mut sbox = vec![0u32; S_WORDS * p as usize];
        yescrypt_smix(&mut b, r as usize, n, p as usize, t, flags, &mut v, &mut xy, &mut sbox, &mut passwd);
    } else {
        for i in 0..p as usize {
            let mut empty: [u32; 0] = [];
            let mut no_passwd = [0u8; 32];
            yescrypt_smix(&mut b[i * block_bytes..(i + 1) * block_bytes], r as usize, n, 1, t, flags, &mut v, &mut xy, &mut empty, &mut no_passwd);
        }
    }

    // After the RW setup the password the final PBKDF2 sees is the updated
    // passwd buffer when flags are set, as in the reference.
    let final_password: &[u8] = if flags != 0 { &passwd } else { &password };
    let mut dk = pbkdf2_sha256_once(final_password, &b, dk_len.max(32));
    if flags != 0 && flags & YESCRYPT_PREHASH == 0 {
        let client_key = hmac_sha256(&dk[..32], b"Client Key");
        let stored = Sha256::digest(client_key);
        let n = dk_len.min(stored.len());
        dk[..n].copy_from_slice(&stored[..n]);
    }
    dk.truncate(dk_len);
    Ok(dk)
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// PBKDF2-HMAC-SHA256 with one iteration, the only count yescrypt uses.
fn pbkdf2_sha256_once(password: &[u8], salt: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 32);
    let base = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("HMAC takes keys of any length");
    let mut block: u32 = 1;
    while out.len() < length {
        let mut mac = base.clone();
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        block += 1;
    }
    out.truncate(length);
    out
}

struct PwxformCtx<'a> {
    s: &'a mut [u32],
    s0: usize,
    s1: usize,
    s2: usize,
    w: usize,
}

/// The reference smix(): `b` holds p blocks of 128*r bytes.
#[allow(clippy::too_many_arguments)]
fn yescrypt_smix(b: &mut [u8], r: usize, n: u64, p: usize, t: u32, flags: u32, v: &mut [u32], xy: &mut [u32], sbox: &mut [u32], passwd: &mut [u8; 32]) {
    let s = 32 * r;
    let mut n_chunk = n / p as u64;
    let mut n_loop_all = n_chunk;
    if flags & YESCRYPT_RW != 0 {
        if t <= 1 {
            if t != 0 {
                n_loop_all *= 2;
            }
            n_loop_all = (n_loop_all + 2) / 3;
        } else {
            n_loop_all *= (t - 1) as u64;
        }
    } else if t != 0 {
        if t == 1 {
            n_loop_all += (n_loop_all + 1) / 2;
        }
        n_loop_all *= t as u64;
    }
    let mut n_loop_rw = 0u64;
    if flags & YESCRYPT_RW != 0 {
        n_loop_rw = n_loop_all / p as u64;
    }
    n_chunk &= !1;
    n_loop_all += 1;
    n_loop_all &= !1;
    n_loop_rw += 1;
    n_loop_rw &= !1;

    // The S-boxes of every block, as (offsets, w) per block: the contexts
    // borrow sbox one at a time.
    let mut ctx_state: Vec<Option<(usize, usize, usize, usize)>> = vec![None; p];
    let mut v_chunk = 0u64;
    for i in 0..p {
        let np = if i == p - 1 { n - v_chunk } else { n_chunk };
        let bp = &mut b[i * 4 * s..(i + 1) * 4 * s];
        let vp = &mut v[(s as u64 * v_chunk) as usize..];
        if flags & YESCRYPT_RW != 0 {
            let si = &mut sbox[i * S_WORDS..(i + 1) * S_WORDS];
            // SMix1 of one 128-byte block with no flags fills S_i.
            yescrypt_smix1(bp, 1, (S_BYTES / 128) as u64, 0, si, xy, None);
            let s2 = 0;
            let s1 = s2 + S_SUB_WORDS;
            let s0 = s1 + S_SUB_WORDS;
            if i == 0 {
                let mac = hmac_sha256(&bp[4 * s - 64..4 * s], &passwd[..]);
                passwd.copy_from_slice(&mac);
            }
            let mut ctx = PwxformCtx { s: si, s0, s1, s2, w: 0 };
            yescrypt_smix1(bp, r, np, flags, vp, xy, Some(&mut ctx));
            yescrypt_smix2(bp, r, p2floor(np), n_loop_rw, flags, vp, xy, Some(&mut ctx));
            ctx_state[i] = Some((ctx.s0, ctx.s1, ctx.s2, ctx.w));
        } else {
            yescrypt_smix1(bp, r, np, flags, vp, xy, None);
            yescrypt_smix2(bp, r, p2floor(np), n_loop_rw, flags, vp, xy, None);
        }
        v_chunk += n_chunk;
    }
    for i in 0..p {
        let bp = &mut b[i * 4 * s..(i + 1) * 4 * s];
        match ctx_state[i] {
            Some((s0, s1, s2, w)) => {
                let si = &mut sbox[i * S_WORDS..(i + 1) * S_WORDS];
                let mut ctx = PwxformCtx { s: si, s0, s1, s2, w };
                yescrypt_smix2(bp, r, n, n_loop_all - n_loop_rw, flags & !YESCRYPT_RW, v, xy, Some(&mut ctx));
            }
            None => yescrypt_smix2(bp, r, n, n_loop_all - n_loop_rw, flags & !YESCRYPT_RW, v, xy, None),
        }
    }
}

fn load_shuffled(x: &mut [u32], b: &[u8], r: usize) {
    for k in 0..2 * r {
        for i in 0..16 {
            let off = (k * 16 + i * 5 % 16) * 4;
            x[k * 16 + i] = u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
        }
    }
}

fn store_shuffled(b: &mut [u8], x: &[u32], r: usize) {
    for k in 0..2 * r {
        for i in 0..16 {
            let off = (k * 16 + i * 5 % 16) * 4;
            b[off..off + 4].copy_from_slice(&x[k * 16 + i].to_le_bytes());
        }
    }
}

fn yescrypt_smix1(b: &mut [u8], r: usize, n: u64, flags: u32, v: &mut [u32], xy: &mut [u32], mut ctx: Option<&mut PwxformCtx<'_>>) {
    let s = 32 * r;
    let (x, y) = xy[..2 * s].split_at_mut(s);
    load_shuffled(x, b, r);
    for i in 0..n {
        let i_us = i as usize;
        v[i_us * s..(i_us + 1) * s].copy_from_slice(x);
        if flags & YESCRYPT_RW != 0 && i > 1 {
            let j = wrap(integerify(x, r), i) as usize;
            block_xor(x, &v[j * s..(j + 1) * s]);
        }
        match ctx.as_deref_mut() {
            Some(ctx) => block_mix_pwxform(x, ctx, r),
            None => block_mix_salsa8(x, y, r),
        }
    }
    store_shuffled(b, x, r);
}

#[allow(clippy::too_many_arguments)]
fn yescrypt_smix2(b: &mut [u8], r: usize, n: u64, n_loop: u64, flags: u32, v: &mut [u32], xy: &mut [u32], mut ctx: Option<&mut PwxformCtx<'_>>) {
    if n_loop == 0 {
        return;
    }
    let s = 32 * r;
    let (x, y) = xy[..2 * s].split_at_mut(s);
    load_shuffled(x, b, r);
    for _ in 0..n_loop {
        let j = (integerify(x, r) & (n - 1)) as usize;
        let vj = &mut v[j * s..(j + 1) * s];
        block_xor(x, vj);
        if flags & YESCRYPT_RW != 0 {
            vj.copy_from_slice(x);
        }
        match ctx.as_deref_mut() {
            Some(ctx) => block_mix_pwxform(x, ctx, r),
            None => block_mix_salsa8(x, y, r),
        }
    }
    store_shuffled(b, x, r);
}

fn p2floor(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    1u64 << (63 - x.leading_zeros())
}

fn wrap(x: u64, i: u64) -> u64 {
    let n = p2floor(i);
    (x & (n - 1)) + (i - n)
}

/// Reads the first 64 bits of the last 64-byte block; word 13 of the
/// shuffled block is input word 1.
fn integerify(x: &[u32], r: usize) -> u64 {
    let last = &x[(2 * r - 1) * 16..];
    (last[13] as u64) << 32 | last[0] as u64
}

fn block_xor(dst: &mut [u32], src: &[u32]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

fn block_mix_salsa8(b: &mut [u32], y: &mut [u32], r: usize) {
    let mut x = [0u32; 16];
    x.copy_from_slice(&b[(2 * r - 1) * 16..2 * r * 16]);
    for i in 0..2 * r {
        block_xor(&mut x, &b[i * 16..(i + 1) * 16]);
        salsa20_shuffled(&mut x, 8);
        y[i * 16..(i + 1) * 16].copy_from_slice(&x);
    }
    for i in 0..r {
        b[i * 16..(i + 1) * 16].copy_from_slice(&y[(i * 2) * 16..(i * 2 + 1) * 16]);
    }
    for i in 0..r {
        b[(i + r) * 16..(i + r + 1) * 16].copy_from_slice(&y[(i * 2 + 1) * 16..(i * 2 + 2) * 16]);
    }
}

fn block_mix_pwxform(b: &mut [u32], ctx: &mut PwxformCtx<'_>, r: usize) {
    let mut x = [0u32; PWX_WORDS];
    let r1 = 128 * r / (PWX_WORDS * 4);
    x.copy_from_slice(&b[(r1 - 1) * PWX_WORDS..r1 * PWX_WORDS]);
    for i in 0..r1 {
        if r1 > 1 {
            block_xor(&mut x, &b[i * PWX_WORDS..(i + 1) * PWX_WORDS]);
        }
        ctx.pwxform(&mut x);
        b[i * PWX_WORDS..(i + 1) * PWX_WORDS].copy_from_slice(&x);
    }
    let i = (r1 - 1) * PWX_WORDS * 4 / 64;
    let mut block = [0u32; 16];
    block.copy_from_slice(&b[i * 16..(i + 1) * 16]);
    salsa20_shuffled(&mut block, 2);
    b[i * 16..(i + 1) * 16].copy_from_slice(&block);
    // With 64-byte pwxform blocks r1 = 2r, so the reference's remaining
    // "B_i <-- H(B_i xor B_{i-1})" loop never runs.
}

impl PwxformCtx<'_> {
    fn pwxform(&mut self, b: &mut [u32; PWX_WORDS]) {
        let (s0, s1, s2) = (self.s0, self.s1, self.s2);
        let mut w = self.w;
        for i in 0..PWX_ROUNDS {
            for j in 0..PWX_GATHER {
                let base = j * PWX_SIMPLE * 2;
                let p0 = (b[base] & S_MASK) as usize / 4;
                let p1 = (b[base + 1] & S_MASK) as usize / 4;
                for k in 0..PWX_SIMPLE {
                    let lo = base + 2 * k;
                    let v0 = (self.s[s0 + p0 + 2 * k + 1] as u64) << 32 | self.s[s0 + p0 + 2 * k] as u64;
                    let v1 = (self.s[s1 + p1 + 2 * k + 1] as u64) << 32 | self.s[s1 + p1 + 2 * k] as u64;
                    let mut value = (b[lo + 1] as u64).wrapping_mul(b[lo] as u64);
                    value = value.wrapping_add(v0);
                    value ^= v1;
                    b[lo] = value as u32;
                    b[lo + 1] = (value >> 32) as u32;
                    if i != 0 && i != PWX_ROUNDS - 1 {
                        self.s[s2 + 2 * w] = value as u32;
                        self.s[s2 + 2 * w + 1] = (value >> 32) as u32;
                        w += 1;
                    }
                }
            }
        }
        self.s0 = s2;
        self.s1 = s0;
        self.s2 = s1;
        self.w = w & ((1 << S_WIDTH) * PWX_SIMPLE - 1);
    }
}

/// The reference's salsa20(): `b` is in shuffled order and gets the
/// feed-forward sum of `rounds` rounds of Salsa20 added to it.
fn salsa20_shuffled(b: &mut [u32; 16], rounds: usize) {
    let mut x = [0u32; 16];
    for i in 0..16 {
        x[i * 5 % 16] = b[i];
    }
    let mut i = 0;
    while i < rounds {
        x[4] ^= x[0].wrapping_add(x[12]).rotate_left(7);
        x[8] ^= x[4].wrapping_add(x[0]).rotate_left(9);
        x[12] ^= x[8].wrapping_add(x[4]).rotate_left(13);
        x[0] ^= x[12].wrapping_add(x[8]).rotate_left(18);

        x[9] ^= x[5].wrapping_add(x[1]).rotate_left(7);
        x[13] ^= x[9].wrapping_add(x[5]).rotate_left(9);
        x[1] ^= x[13].wrapping_add(x[9]).rotate_left(13);
        x[5] ^= x[1].wrapping_add(x[13]).rotate_left(18);

        x[14] ^= x[10].wrapping_add(x[6]).rotate_left(7);
        x[2] ^= x[14].wrapping_add(x[10]).rotate_left(9);
        x[6] ^= x[2].wrapping_add(x[14]).rotate_left(13);
        x[10] ^= x[6].wrapping_add(x[2]).rotate_left(18);

        x[3] ^= x[15].wrapping_add(x[11]).rotate_left(7);
        x[7] ^= x[3].wrapping_add(x[15]).rotate_left(9);
        x[11] ^= x[7].wrapping_add(x[3]).rotate_left(13);
        x[15] ^= x[11].wrapping_add(x[7]).rotate_left(18);

        x[1] ^= x[0].wrapping_add(x[3]).rotate_left(7);
        x[2] ^= x[1].wrapping_add(x[0]).rotate_left(9);
        x[3] ^= x[2].wrapping_add(x[1]).rotate_left(13);
        x[0] ^= x[3].wrapping_add(x[2]).rotate_left(18);

        x[6] ^= x[5].wrapping_add(x[4]).rotate_left(7);
        x[7] ^= x[6].wrapping_add(x[5]).rotate_left(9);
        x[4] ^= x[7].wrapping_add(x[6]).rotate_left(13);
        x[5] ^= x[4].wrapping_add(x[7]).rotate_left(18);

        x[11] ^= x[10].wrapping_add(x[9]).rotate_left(7);
        x[8] ^= x[11].wrapping_add(x[10]).rotate_left(9);
        x[9] ^= x[8].wrapping_add(x[11]).rotate_left(13);
        x[10] ^= x[9].wrapping_add(x[8]).rotate_left(18);

        x[12] ^= x[15].wrapping_add(x[14]).rotate_left(7);
        x[13] ^= x[12].wrapping_add(x[15]).rotate_left(9);
        x[14] ^= x[13].wrapping_add(x[12]).rotate_left(13);
        x[15] ^= x[14].wrapping_add(x[13]).rotate_left(18);
        i += 2;
    }
    for i in 0..16 {
        b[i] = b[i].wrapping_add(x[i * 5 % 16]);
    }
}
