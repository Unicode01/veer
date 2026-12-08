//! The management tokens of the config: `web_token` (Bearer, token login)
//! and `plugin_admin_token` (`X-Veer-Plugin-Admin`). A config keeps each
//! one in plaintext, or only as the lowercase hex SHA-256 of the token
//! (`web_token_sha256`, `plugin_admin_token_sha256`). deploy.sh writes the
//! hash form for new installs; `veer token` (crate::token_cli) converts an
//! existing config or issues new tokens.
//!
//! The daemon never needs a token back: it hashes what a client presents
//! and compares digests, the same way for both forms. Tokens are random
//! (deploy.sh and `veer token reset` make 32 characters of [A-Za-z0-9],
//! about 190 bits), so a plain SHA-256 is enough and costs nothing per
//! request. A short hand-picked token would not withstand an offline
//! search of a leaked hash; tokens are checked for length where they are
//! set, not here.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};

use crate::config::go_trim_space;
use crate::plugin_control_runtime::pending::fill_random;
use crate::plugin_package_trust::{hex_decode, hex_encode};
use crate::web_auth::constant_time_eq;

/// The SHA-256 of a token.
pub type TokenDigest = [u8; 32];

/// Characters of a token `veer token reset` makes (deploy.sh makes the
/// same).
pub const GENERATED_MANAGEMENT_TOKEN_CHARACTERS: usize = 32;

const GENERATED_MANAGEMENT_TOKEN_ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub fn management_token_sha256(token: &str) -> TokenDigest {
    Sha256::digest(token.as_bytes()).into()
}

pub fn management_token_sha256_hex(token: &str) -> String {
    hex_encode(&management_token_sha256(token))
}

/// The digest 64 hex digits stand for; None for anything else.
pub fn decode_management_token_sha256(value: &str) -> Option<TokenDigest> {
    if value.len() != 64 {
        return None;
    }
    hex_decode(value)?.try_into().ok()
}

/// The digest of a configured token: the stored hash, else the hash of the
/// plaintext. None when neither is set, or the hash is malformed (which
/// load_config rejects).
pub fn configured_token_digest(plaintext: &str, sha256_hex: &str) -> Option<TokenDigest> {
    let hashed = go_trim_space(sha256_hex);
    if !hashed.is_empty() {
        return decode_management_token_sha256(hashed);
    }
    let plaintext = go_trim_space(plaintext);
    (!plaintext.is_empty()).then(|| management_token_sha256(plaintext))
}

/// Whether a presented token is the configured one, in constant time.
pub fn management_token_matches(expected: Option<&TokenDigest>, provided: &str) -> bool {
    let Some(expected) = expected else { return false };
    !provided.is_empty() && constant_time_eq(&management_token_sha256(provided), expected)
}

/// A `*_sha256` field as load_config keeps it: trimmed and lowercase, or
/// empty when not set.
pub fn normalize_management_token_sha256(name: &str, value: &str) -> Result<String> {
    let value = go_trim_space(value).to_ascii_lowercase();
    if !value.is_empty() && decode_management_token_sha256(&value).is_none() {
        return Err(anyhow!("{name} must be 64 hexadecimal digits (the SHA-256 of the token)"));
    }
    Ok(value)
}

/// A new random token: [`GENERATED_MANAGEMENT_TOKEN_CHARACTERS`] characters
/// of [A-Za-z0-9], drawn without modulo bias.
pub fn generate_management_token() -> Result<String> {
    let mut token = String::with_capacity(GENERATED_MANAGEMENT_TOKEN_CHARACTERS);
    let mut random = [0u8; 64];
    while token.len() < GENERATED_MANAGEMENT_TOKEN_CHARACTERS {
        fill_random(&mut random)?;
        // 248 = 4 * 62: bytes above it would favour the first characters.
        for byte in random.iter().copied().filter(|&byte| byte < 248) {
            token.push(GENERATED_MANAGEMENT_TOKEN_ALPHABET[usize::from(byte % 62)] as char);
            if token.len() == GENERATED_MANAGEMENT_TOKEN_CHARACTERS {
                break;
            }
        }
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_comes_from_the_hash_or_the_plaintext() {
        let token = "0123456789abcdefghijklmnopqrstuv";
        let hex = management_token_sha256_hex(token);
        assert_eq!(hex.len(), 64);
        assert_eq!(configured_token_digest(token, ""), Some(management_token_sha256(token)));
        assert_eq!(configured_token_digest(&format!("  {token} "), ""), Some(management_token_sha256(token)));
        assert_eq!(configured_token_digest("", &hex), Some(management_token_sha256(token)));
        assert_eq!(configured_token_digest("", &hex.to_ascii_uppercase()), Some(management_token_sha256(token)));
        assert_eq!(configured_token_digest("", ""), None);
        assert_eq!(configured_token_digest("", "abc"), None);
        assert_eq!(configured_token_digest("", &"g".repeat(64)), None);
    }

    #[test]
    fn matches_compare_digests() {
        let token = "0123456789abcdefghijklmnopqrstuv";
        let expected = configured_token_digest("", &management_token_sha256_hex(token));
        assert!(management_token_matches(expected.as_ref(), token));
        assert!(!management_token_matches(expected.as_ref(), "0123456789abcdefghijklmnopqrstuw"));
        assert!(!management_token_matches(expected.as_ref(), ""));
        assert!(!management_token_matches(None, token));
        // The hash itself is not a token.
        assert!(!management_token_matches(expected.as_ref(), &management_token_sha256_hex(token)));
    }

    #[test]
    fn sha256_fields_normalize() {
        let hex = management_token_sha256_hex("x");
        assert_eq!(normalize_management_token_sha256("web_token_sha256", &format!(" {} ", hex.to_ascii_uppercase())).unwrap(), hex);
        assert_eq!(normalize_management_token_sha256("web_token_sha256", "  ").unwrap(), "");
        let err = normalize_management_token_sha256("web_token_sha256", "sha256:abc").unwrap_err();
        assert!(err.to_string().contains("web_token_sha256 must be 64 hexadecimal digits"), "{err}");
    }

    #[test]
    fn generated_tokens_are_long_random_alphanumerics() {
        let a = generate_management_token().unwrap();
        let b = generate_management_token().unwrap();
        assert_eq!(a.len(), GENERATED_MANAGEMENT_TOKEN_CHARACTERS);
        assert!(a.bytes().all(|byte| byte.is_ascii_alphanumeric()), "{a}");
        assert_ne!(a, b);
    }
}
