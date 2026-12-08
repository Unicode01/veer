//! Port of internal/unixcrypt/shacrypt.go.
//!
//! sha-crypt as specified by Ulrich Drepper ("Unix crypt using SHA-256 and
//! SHA-512", the scheme glibc and libxcrypt implement as $5$ and $6$), and
//! Poul-Henning Kamp's md5-crypt ($1$).

use md5::{Digest as _, Md5};
use sha2::{Sha256, Sha512};

use crate::{append_b64_from_24, VerifyError, MAX_SHA_CRYPT_ROUNDS};

const SHA_CRYPT_DEFAULT_ROUNDS: u64 = 5000;
const SHA_CRYPT_MIN_ROUNDS: u64 = 1000;
const SHA_CRYPT_MAX_ROUNDS: u64 = 999_999_999;
const SHA_CRYPT_MAX_SALT: usize = 16;

pub(crate) struct ShaCryptVariant {
    prefix: &'static [u8],
    sum: fn(&[&[u8]]) -> Vec<u8>,
    size: usize,
    /// The digest bytes of each 4-character output group as (b2, b1, b0).
    groups: &'static [[usize; 3]],
    /// Encodes what is left after the groups.
    tail: fn(&mut Vec<u8>, &[u8]),
}

fn sum_sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().to_vec()
}

fn sum_sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().to_vec()
}

pub(crate) static SHA512_VARIANT: ShaCryptVariant = ShaCryptVariant {
    prefix: b"$6$",
    sum: sum_sha512,
    size: 64,
    groups: &[
        [0, 21, 42], [22, 43, 1], [44, 2, 23], [3, 24, 45], [25, 46, 4], [47, 5, 26], [6, 27, 48],
        [28, 49, 7], [50, 8, 29], [9, 30, 51], [31, 52, 10], [53, 11, 32], [12, 33, 54], [34, 55, 13],
        [56, 14, 35], [15, 36, 57], [37, 58, 16], [59, 17, 38], [18, 39, 60], [40, 61, 19], [62, 20, 41],
    ],
    tail: |dst, sum| append_b64_from_24(dst, 0, 0, sum[63], 2),
};

pub(crate) static SHA256_VARIANT: ShaCryptVariant = ShaCryptVariant {
    prefix: b"$5$",
    sum: sum_sha256,
    size: 32,
    groups: &[
        [0, 10, 20], [21, 1, 11], [12, 22, 2], [3, 13, 23], [24, 4, 14],
        [15, 25, 5], [6, 16, 26], [27, 7, 17], [18, 28, 8], [9, 19, 29],
    ],
    tail: |dst, sum| append_b64_from_24(dst, 0, sum[31], sum[30], 3),
};

fn index_byte(s: &[u8], c: u8) -> Option<usize> {
    s.iter().position(|&b| b == c)
}

/// Go `strconv.ParseUint(s, 10, 64)`.
fn parse_uint10(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(value)
}

/// Computes the full $5$/$6$ string for `password` under the setting
/// (prefix, optional rounds=N$, salt) taken from `setting`.
pub(crate) fn sha_crypt(v: &ShaCryptVariant, password: &[u8], setting: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let mut rest = &setting[v.prefix.len()..];
    let mut rounds = SHA_CRYPT_DEFAULT_ROUNDS;
    let mut custom_rounds = false;
    if rest.starts_with(b"rounds=") {
        let digits = &rest[b"rounds=".len()..];
        if let Some(end) = index_byte(digits, b'$').filter(|&end| end > 0) {
            let value = parse_uint10(&digits[..end]).ok_or(VerifyError::Malformed)?;
            rounds = value.clamp(SHA_CRYPT_MIN_ROUNDS, SHA_CRYPT_MAX_ROUNDS);
            custom_rounds = true;
            rest = &digits[end + 1..];
        }
    }
    if rounds > MAX_SHA_CRYPT_ROUNDS {
        return Err(VerifyError::Unsupported);
    }
    let salt_len = index_byte(rest, b'$').unwrap_or(rest.len()).min(SHA_CRYPT_MAX_SALT);
    let salt = &rest[..salt_len];
    let sum = v.sum;

    let alternate = sum(&[password, salt, password]);

    let mut parts: Vec<&[u8]> = vec![password, salt];
    let mut n = password.len();
    while n > v.size {
        parts.push(&alternate);
        n -= v.size;
    }
    parts.push(&alternate[..n]);
    let mut n = password.len();
    while n > 0 {
        parts.push(if n & 1 != 0 { &alternate } else { password });
        n >>= 1;
    }
    let mut digest = sum(&parts);

    let repeated: Vec<&[u8]> = (0..password.len()).map(|_| password).collect();
    let p = repeat_digest(&sum(&repeated), password.len());

    let salt_repeats = 16 + digest[0] as usize;
    let repeated: Vec<&[u8]> = (0..salt_repeats).map(|_| salt).collect();
    let s = repeat_digest(&sum(&repeated), salt.len());

    for i in 0..rounds {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(4);
        parts.push(if i & 1 != 0 { &p } else { &digest });
        if i % 3 != 0 {
            parts.push(&s);
        }
        if i % 7 != 0 {
            parts.push(&p);
        }
        parts.push(if i & 1 != 0 { &digest } else { &p });
        digest = sum(&parts);
    }

    let mut out = Vec::with_capacity(setting.len() + 90);
    out.extend_from_slice(v.prefix);
    if custom_rounds {
        out.extend_from_slice(b"rounds=");
        out.extend_from_slice(rounds.to_string().as_bytes());
        out.push(b'$');
    }
    out.extend_from_slice(salt);
    out.push(b'$');
    for g in v.groups {
        append_b64_from_24(&mut out, digest[g[0]], digest[g[1]], digest[g[2]], 4);
    }
    (v.tail)(&mut out, &digest);
    Ok(out)
}

fn repeat_digest(digest: &[u8], length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    let mut i = 0;
    while i < length {
        let n = digest.len().min(length - i);
        out[i..i + n].copy_from_slice(&digest[..n]);
        i += digest.len();
    }
    out
}

/// Computes the $1$ string of md5-crypt.
pub(crate) fn md5_crypt(password: &[u8], setting: &[u8]) -> Vec<u8> {
    const PREFIX: &[u8] = b"$1$";
    const SIZE: usize = 16;
    let rest = &setting[PREFIX.len()..];
    let salt_len = index_byte(rest, b'$').unwrap_or(rest.len()).min(8);
    let salt = &rest[..salt_len];

    let mut alt = Md5::new();
    alt.update(password);
    alt.update(salt);
    alt.update(password);
    let alternate = alt.finalize();

    let mut h = Md5::new();
    h.update(password);
    h.update(PREFIX);
    h.update(salt);
    let mut n = password.len() as isize;
    while n > 0 {
        if n > SIZE as isize {
            h.update(alternate);
        } else {
            h.update(&alternate[..n as usize]);
        }
        n -= SIZE as isize;
    }
    let mut n = password.len();
    while n > 0 {
        if n & 1 != 0 {
            h.update([0u8]);
        } else {
            h.update(&password[..1]);
        }
        n >>= 1;
    }
    let mut sum = h.finalize().to_vec();

    for i in 0..1000 {
        let mut h = Md5::new();
        if i & 1 != 0 {
            h.update(password);
        } else {
            h.update(&sum);
        }
        if i % 3 != 0 {
            h.update(salt);
        }
        if i % 7 != 0 {
            h.update(password);
        }
        if i & 1 != 0 {
            h.update(&sum);
        } else {
            h.update(password);
        }
        sum = h.finalize().to_vec();
    }

    let mut out = Vec::with_capacity(PREFIX.len() + salt.len() + 23);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(salt);
    out.push(b'$');
    append_b64_from_24(&mut out, sum[0], sum[6], sum[12], 4);
    append_b64_from_24(&mut out, sum[1], sum[7], sum[13], 4);
    append_b64_from_24(&mut out, sum[2], sum[8], sum[14], 4);
    append_b64_from_24(&mut out, sum[3], sum[9], sum[15], 4);
    append_b64_from_24(&mut out, sum[4], sum[10], sum[5], 4);
    append_b64_from_24(&mut out, 0, 0, sum[11], 2);
    out
}
