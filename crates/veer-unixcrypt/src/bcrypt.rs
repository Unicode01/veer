//! golang.org/x/crypto/bcrypt's `CompareHashAndPassword` (v0.57.0), which
//! internal/unixcrypt/crypt.go calls for $2a$, $2b$ and $2y$.
//!
//! Reproduced step for step rather than through a bcrypt crate, so that the
//! hashes Go accepts, rejects and calls malformed stay exactly the same: Go
//! takes the version byte and cost digits as found, decodes the salt
//! leniently, compares only the first 31 hash characters, and makes no
//! difference between the $2a$, $2b$ and $2y$ variants.

use blowfish::Blowfish;

use crate::constant_time_eq;

const MIN_COST: i64 = 4;
const MAX_COST: i64 = 31;
const MAJOR_VERSION: u8 = b'2';
const MIN_HASH_SIZE: usize = 59;
const ENCODED_SALT_SIZE: usize = 22;
const ENCODED_HASH_SIZE: usize = 31;
const MAX_CRYPTED_HASH_SIZE: usize = 23;

const MAGIC_CIPHER_DATA: [u8; 24] = *b"OrpheanBeholderScryDoubt";

/// bcrypt's base-64 alphabet.
const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The errors of `CompareHashAndPassword` that unixcrypt tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BcryptError {
    /// `ErrMismatchedHashAndPassword`.
    Mismatched,
    /// `ErrHashTooShort`.
    HashTooShort,
    /// `InvalidCostError`.
    InvalidCost,
    /// Everything else: a bad prefix or version, unparsable cost digits, a
    /// salt that is not base 64.
    Other,
}

struct Hashed {
    hash: Vec<u8>,
    salt: Vec<u8>,
    cost: i64,
    major: u8,
    minor: u8,
}

impl Hashed {
    /// Go `(*hashed).Hash`: always 60 bytes for a two-digit cost, the hash
    /// part cut or zero-padded to 31 characters.
    fn hash(&self) -> Vec<u8> {
        let mut arr = [0u8; 60];
        arr[0] = b'$';
        arr[1] = self.major;
        let mut n = 2;
        if self.minor != 0 {
            arr[2] = self.minor;
            n = 3;
        }
        arr[n] = b'$';
        n += 1;
        let cost = format!("{:02}", self.cost);
        copy_into(&mut arr[n..], cost.as_bytes());
        n += 2;
        arr[n] = b'$';
        n += 1;
        copy_into(&mut arr[n..], &self.salt);
        n += ENCODED_SALT_SIZE;
        copy_into(&mut arr[n..], &self.hash);
        n += ENCODED_HASH_SIZE;
        arr[..n.min(60)].to_vec()
    }
}

fn copy_into(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
}

pub(crate) fn compare_hash_and_password(hashed_password: &[u8], password: &[u8]) -> Result<(), BcryptError> {
    let p = new_from_hash(hashed_password)?;
    let other_hash = bcrypt(password, p.cost, &p.salt)?;
    let other = Hashed { hash: other_hash, salt: p.salt.clone(), cost: p.cost, major: p.major, minor: p.minor };
    if constant_time_eq(&p.hash(), &other.hash()) {
        return Ok(());
    }
    Err(BcryptError::Mismatched)
}

fn new_from_hash(mut hashed_secret: &[u8]) -> Result<Hashed, BcryptError> {
    if hashed_secret.len() < MIN_HASH_SIZE {
        return Err(BcryptError::HashTooShort);
    }
    // decodeVersion
    if hashed_secret[0] != b'$' {
        return Err(BcryptError::Other);
    }
    if hashed_secret[1] > MAJOR_VERSION {
        return Err(BcryptError::Other);
    }
    let major = hashed_secret[1];
    let mut minor = 0u8;
    let mut n = 3;
    if hashed_secret[2] != b'$' {
        minor = hashed_secret[2];
        n += 1;
    }
    hashed_secret = &hashed_secret[n..];
    // decodeCost: strconv.Atoi of two bytes, then the '$' is skipped unseen.
    let cost = go_atoi(&hashed_secret[0..2]).ok_or(BcryptError::Other)?;
    if !(MIN_COST..=MAX_COST).contains(&cost) {
        return Err(BcryptError::InvalidCost);
    }
    hashed_secret = &hashed_secret[3..];
    let salt = hashed_secret[..ENCODED_SALT_SIZE].to_vec();
    let hash = hashed_secret[ENCODED_SALT_SIZE..].to_vec();
    Ok(Hashed { hash, salt, cost, major, minor })
}

/// Go `strconv.Atoi` for the short inputs it gets here: an optional sign and
/// decimal digits.
fn go_atoi(s: &[u8]) -> Option<i64> {
    let (negative, digits) = match s.first() {
        Some(b'+') => (false, &s[1..]),
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: i64 = 0;
    for &c in digits {
        value = value * 10 + (c - b'0') as i64;
    }
    Some(if negative { -value } else { value })
}

fn bcrypt(password: &[u8], cost: i64, salt: &[u8]) -> Result<Vec<u8>, BcryptError> {
    let mut cipher_data = MAGIC_CIPHER_DATA;
    let c = expensive_blowfish_setup(password, cost as u32, salt)?;
    for i in (0..24).step_by(8) {
        let block = &mut cipher_data[i..i + 8];
        let mut words = [
            u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
            u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
        ];
        for _ in 0..64 {
            words = c.bc_encrypt(words);
        }
        block[..4].copy_from_slice(&words[0].to_be_bytes());
        block[4..].copy_from_slice(&words[1].to_be_bytes());
    }
    // Bug compatibility with C bcrypt implementations: only 23 of the 24
    // encrypted bytes are encoded.
    Ok(base64_encode(&cipher_data[..MAX_CRYPTED_HASH_SIZE]))
}

fn expensive_blowfish_setup(key: &[u8], cost: u32, salt: &[u8]) -> Result<Blowfish, BcryptError> {
    let csalt = base64_decode(salt)?;
    // Bug compatibility with C bcrypt implementations: the trailing NUL of
    // the key string takes part in the expansion.
    let mut ckey = key.to_vec();
    ckey.push(0);
    // blowfish.NewSaltedCipher(ckey, csalt); csalt is never empty here.
    let mut c = Blowfish::bc_init_state();
    c.salted_expand_key(&csalt, &ckey);
    let rounds: u64 = 1u64 << cost;
    for _ in 0..rounds {
        c.bc_expand_key(&ckey);
        c.bc_expand_key(&csalt);
    }
    Ok(c)
}

fn decode_char(c: u8) -> Option<u32> {
    ALPHABET.iter().position(|&a| a == c).map(|p| p as u32)
}

/// Go's bcrypt `base64Decode`: pads with '=' and decodes with the standard
/// (non-strict) decoder, which ignores leftover low bits.
fn base64_decode(src: &[u8]) -> Result<Vec<u8>, BcryptError> {
    let mut out = Vec::with_capacity(src.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in src {
        let v = decode_char(c).ok_or(BcryptError::Other)?;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // A quantum of a single character cannot be decoded.
    if src.len() % 4 == 1 {
        return Err(BcryptError::Other);
    }
    Ok(out)
}

/// Go's bcrypt `base64Encode`: standard encoding without the padding.
fn base64_encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len().div_ceil(3) * 4);
    for chunk in src.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let w = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((w >> (18 - 6 * i)) & 0x3f) as usize]);
        }
    }
    out
}
