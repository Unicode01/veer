//! Port of internal/unixcrypt (crypt.go).
//!
//! Verifies passwords against the crypt(3) hashes found in /etc/shadow, with
//! no libcrypt, so that the static release binary needs none.
//!
//! Supported: yescrypt (`$y$`, the default of Debian 11+, Ubuntu 22.04+ and
//! Fedora 35+), sha512-crypt (`$6$`), sha256-crypt (`$5$`), md5-crypt (`$1$`)
//! and bcrypt (`$2a$`, `$2b$`, `$2y$`). Everything else, including
//! traditional DES crypt, is reported as unsupported rather than guessed at.

mod bcrypt;
mod shacrypt;
mod yescrypt;

use std::fmt;

/// The errors of `Verify`, Go's sentinel errors `ErrMismatch`,
/// `ErrUnsupported` and `ErrMalformed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The password does not match the hash.
    Mismatch,
    /// The hash uses a scheme or parameters this crate does not implement or
    /// refuses to run (for example a cost beyond the limits below).
    Unsupported,
    /// The hash string cannot be parsed.
    Malformed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::Mismatch => "password does not match",
            VerifyError::Unsupported => "unsupported password hash",
            VerifyError::Malformed => "malformed password hash",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Go `ErrMismatch`.
pub const ERR_MISMATCH: VerifyError = VerifyError::Mismatch;
/// Go `ErrUnsupported`.
pub const ERR_UNSUPPORTED: VerifyError = VerifyError::Unsupported;
/// Go `ErrMalformed`.
pub const ERR_MALFORMED: VerifyError = VerifyError::Malformed;

// Limits keep a hash whose parameters were raised far beyond any
// distribution default from tying up the daemon. /etc/shadow is written by
// root, so these are guards against mistakes, not against an attacker.
pub(crate) const MAX_SHA_CRYPT_ROUNDS: u64 = 10_000_000;
pub(crate) const MAX_YESCRYPT_MEMORY: u64 = 1 << 30; // bytes of V
pub(crate) const MAX_YESCRYPT_TIME_PARAM: u32 = 16;
pub(crate) const MAX_PASSWORD_BYTES: usize = 4096;

/// Names the hashing scheme of `hash` ("yescrypt", "sha512crypt", ...), or ""
/// when it is not one this crate knows.
pub fn scheme(hash: &str) -> &'static str {
    scheme_bytes(hash.as_bytes())
}

fn scheme_bytes(hash: &[u8]) -> &'static str {
    if hash.starts_with(b"$y$") {
        "yescrypt"
    } else if hash.starts_with(b"$6$") {
        "sha512crypt"
    } else if hash.starts_with(b"$5$") {
        "sha256crypt"
    } else if hash.starts_with(b"$1$") {
        "md5crypt"
    } else if hash.starts_with(b"$2a$") || hash.starts_with(b"$2b$") || hash.starts_with(b"$2y$") {
        "bcrypt"
    } else {
        ""
    }
}

/// Reports whether `password` matches `hash`: `Ok(())` on a match,
/// [`VerifyError::Mismatch`] when it does not, and
/// [`VerifyError::Unsupported`] or [`VerifyError::Malformed`] when `hash`
/// cannot be checked at all.
pub fn verify(hash: &str, password: &str) -> Result<(), VerifyError> {
    verify_bytes(hash.as_bytes(), password.as_bytes())
}

/// [`verify`] on raw bytes, as Go strings may hold any bytes.
pub fn verify_bytes(hash: &[u8], password: &[u8]) -> Result<(), VerifyError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(VerifyError::Mismatch);
    }
    let computed = match scheme_bytes(hash) {
        "yescrypt" => yescrypt::yescrypt_crypt(password, hash)?,
        "sha512crypt" => shacrypt::sha_crypt(&shacrypt::SHA512_VARIANT, password, hash)?,
        "sha256crypt" => shacrypt::sha_crypt(&shacrypt::SHA256_VARIANT, password, hash)?,
        "md5crypt" => shacrypt::md5_crypt(password, hash),
        "bcrypt" => {
            return match bcrypt::compare_hash_and_password(hash, password) {
                Ok(()) => Ok(()),
                Err(bcrypt::BcryptError::Mismatched) => Err(VerifyError::Mismatch),
                Err(bcrypt::BcryptError::HashTooShort) => Err(VerifyError::Malformed),
                Err(bcrypt::BcryptError::InvalidCost) => Err(VerifyError::Unsupported),
                Err(bcrypt::BcryptError::Other) => Err(VerifyError::Malformed),
            };
        }
        _ => return Err(VerifyError::Unsupported),
    };
    if computed.len() != hash.len() || !constant_time_eq(&computed, hash) {
        return Err(VerifyError::Mismatch);
    }
    Ok(())
}

/// Go `subtle.ConstantTimeCompare(a, b) == 1`.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The crypt(3) base-64 alphabet.
pub(crate) const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub(crate) fn atoi64(c: u8) -> u32 {
    match c {
        b'.' => 0,
        b'/' => 1,
        b'0'..=b'9' => (c - b'0') as u32 + 2,
        b'A'..=b'Z' => (c - b'A') as u32 + 12,
        b'a'..=b'z' => (c - b'a') as u32 + 38,
        _ => 64,
    }
}

/// Appends `n` characters of the 24-bit value made of b2, b1, b0, least
/// significant six bits first, as md5-crypt and sha-crypt do.
pub(crate) fn append_b64_from_24(dst: &mut Vec<u8>, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = (b2 as u32) << 16 | (b1 as u32) << 8 | b0 as u32;
    for _ in 0..n {
        dst.push(ITOA64[(w & 0x3f) as usize]);
        w >>= 6;
    }
}

#[cfg(test)]
mod tests;
