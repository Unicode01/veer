//! Go's `encoding/pem` (`Decode`, `EncodeToMemory`) and the Ed25519
//! corners of `crypto/x509` the plugin CLIs use: `MarshalPKCS8PrivateKey`
//! (PKCS#8 v1, the 32-byte seed), `ParsePKCS8PrivateKey` and
//! `ParsePKIXPublicKey`.
//!
//! The DER parsing covers what an Ed25519 key needs; keys of other known
//! algorithms (RSA, ECDSA, X25519, X448, Ed448) are recognised by their
//! OID and reported as not Ed25519 without validating their key material.
//! Malformed DER is refused with Go's asn1 texts for the common cases
//! (truncated data, wrong tags, trailing data).
//!
//! RIIR-NEEDS(veer-gocompat): Go standard-library behaviour; belongs in
//! veer-gocompat (`pem`, the Ed25519 parts of `x509`) next to `json`.

use anyhow::{anyhow, Result};

/// Go `pem.Block`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PemBlock {
    pub block_type: String,
    pub headers: Vec<(String, String)>,
    pub bytes: Vec<u8>,
}

/// Go `getLine`: the line up to a newline (and a carriage return before
/// it) with trailing spaces and tabs removed, the rest, and the bytes
/// consumed.
fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (mut i, j) = match data.iter().position(|b| *b == b'\n') {
        Some(i) => (i, i + 1),
        None => (data.len(), data.len()),
    };
    if j > i && i > 0 && data[i - 1] == b'\r' {
        i -= 1;
    }
    let line = &data[..i];
    let end = line.iter().rposition(|b| !matches!(*b, b' ' | b'\t')).map(|k| k + 1).unwrap_or(0);
    (&line[..end], &data[j..], j)
}

fn trim_spaces(s: &[u8]) -> &[u8] {
    let is_space = |b: &u8| matches!(*b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let start = s.iter().position(|b| !is_space(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !is_space(b)).map(|i| i + 1).unwrap_or(start);
    &s[start..end.max(start)]
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if haystack.len() < needle.len() {
        return None;
    }
    (0..=haystack.len() - needle.len()).rev().find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// Go 1.26 `pem.Decode`: the first PEM block and the rest of the input,
/// or `None` and the whole input.
pub fn pem_decode(data: &[u8]) -> (Option<PemBlock>, &[u8]) {
    const PEM_START: &[u8] = b"\n-----BEGIN ";
    const PEM_END: &[u8] = b"\n-----END ";
    const PEM_END_OF_LINE: &[u8] = b"-----";
    let mut rest = data;
    let mut end_trailer_index: i64 = 0;
    loop {
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            return (None, data);
        }
        rest = &rest[end_trailer_index as usize..];
        let Some(end_index) = find(rest, PEM_END) else {
            return (None, data);
        };
        let mut end_index = end_index as i64;
        end_trailer_index = end_index + PEM_END.len() as i64;
        let begin_index = match rfind(&rest[..end_index as usize], &PEM_START[1..]) {
            Some(i) if i == 0 || rest[i - 1] == b'\n' => i,
            _ => continue,
        };
        let skip = begin_index + PEM_START.len() - 1;
        rest = &rest[skip..];
        end_index -= skip as i64;
        end_trailer_index -= skip as i64;
        let (type_line, after_type, consumed) = get_line(rest);
        rest = after_type;
        end_index -= consumed as i64;
        end_trailer_index -= consumed as i64;
        let Some(type_name) = type_line.strip_suffix(PEM_END_OF_LINE) else {
            continue;
        };
        let mut block = PemBlock { block_type: String::from_utf8_lossy(type_name).into_owned(), ..Default::default() };
        let mut complete = true;
        loop {
            if rest.is_empty() {
                complete = false;
                break;
            }
            let (line, next, consumed) = get_line(rest);
            let Some(colon) = line.iter().position(|b| *b == b':') else { break };
            let key = String::from_utf8_lossy(trim_spaces(&line[..colon])).into_owned();
            let value = String::from_utf8_lossy(trim_spaces(&line[colon + 1..])).into_owned();
            block.headers.retain(|(k, _)| *k != key);
            block.headers.push((key, value));
            rest = next;
            end_index -= consumed as i64;
            end_trailer_index -= consumed as i64;
        }
        if !complete {
            return (None, data);
        }
        if !block.headers.is_empty() && end_index < 0 {
            continue;
        }
        if end_trailer_index < 0 || end_trailer_index as usize > rest.len() {
            continue;
        }
        let end_trailer = &rest[end_trailer_index as usize..];
        let end_trailer_len = type_name.len() + PEM_END_OF_LINE.len();
        if end_trailer.len() < end_trailer_len {
            continue;
        }
        let rest_of_end_line = &end_trailer[end_trailer_len..];
        let end_trailer = &end_trailer[..end_trailer_len];
        if !end_trailer.starts_with(type_name) || !end_trailer.ends_with(PEM_END_OF_LINE) {
            continue;
        }
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }
        if end_index > 0 {
            let base64_data: Vec<u8> = rest[..end_index as usize].iter().copied().filter(|b| !matches!(*b, b' ' | b'\t')).collect();
            match go_base64_decode(&base64_data) {
                Some(bytes) => block.bytes = bytes,
                None => continue,
            }
        }
        let (_, after, _) = get_line(&rest[end_index as usize + PEM_END.len() - 1..]);
        return (Some(block), after);
    }
}

/// Go `base64.StdEncoding.Decode`, which skips carriage returns and
/// newlines.
fn go_base64_decode(data: &[u8]) -> Option<Vec<u8>> {
    let clean: String = data.iter().filter(|b| !matches!(**b, b'\r' | b'\n')).map(|b| *b as char).collect();
    veer_gocompat::base64::decode_string(&clean).ok()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Go `pem.EncodeToMemory` of a block without headers.
pub fn pem_encode(block_type: &str, bytes: &[u8]) -> Vec<u8> {
    let encoded = veer_gocompat::base64::encode_to_string(bytes);
    let mut out = format!("-----BEGIN {block_type}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {block_type}-----\n"));
    out.into_bytes()
}

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_X25519: &[u8] = &[0x2b, 0x65, 0x6e];
const OID_X448: &[u8] = &[0x2b, 0x65, 0x6f];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Go `x509.MarshalPKCS8PrivateKey` of an Ed25519 key (its seed).
pub fn marshal_pkcs8_ed25519(seed: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    der.extend_from_slice(seed);
    der
}

/// One DER element: (tag, content, rest).
fn der_element(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return Err(anyhow!("asn1: syntax error: data truncated"));
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return Err(anyhow!("asn1: syntax error: data truncated"));
    }
    let (length, header) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2)
    } else {
        let count = (data[1] & 0x7f) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return Err(anyhow!("asn1: syntax error: data truncated"));
        }
        let mut length = 0usize;
        for b in &data[2..2 + count] {
            length = length << 8 | *b as usize;
        }
        if length < 0x80 || (count > 1 && data[2] == 0) {
            return Err(anyhow!("asn1: structure error: non-minimal length"));
        }
        (length, 2 + count)
    };
    if data.len() < header + length {
        return Err(anyhow!("asn1: syntax error: data truncated"));
    }
    Ok((tag, &data[header..header + length], &data[header + length..]))
}

fn expect_tag<'a>(data: &'a [u8], tag: u8, what: &str) -> Result<(&'a [u8], &'a [u8])> {
    let (got, content, rest) = der_element(data)?;
    if got != tag {
        return Err(anyhow!("asn1: structure error: tags don't match ({} vs {{class:0 tag:{} length:{} isCompound:{}}}) {{optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}} {what} @2", tag & 0x1f, got & 0x1f, content.len(), got & 0x20 != 0));
    }
    Ok((content, rest))
}

/// The algorithm OID and parameters of an AlgorithmIdentifier.
fn algorithm_identifier(data: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    let (algo, rest) = expect_tag(data, 0x30, "AlgorithmIdentifier")?;
    let (oid, params) = expect_tag(algo, 0x06, "ObjectIdentifier")?;
    Ok((oid, params, rest))
}

/// The dotted form of a DER OID (Go's `asn1.ObjectIdentifier.String`).
fn oid_string(oid: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for (i, b) in oid.iter().enumerate() {
        value = value << 7 | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() && i < oid.len() {
                let first = if value < 80 { value / 40 } else { 2 };
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        }
    }
    parts.iter().map(|part| part.to_string()).collect::<Vec<_>>().join(".")
}

/// Go `x509.ParsePKCS8PrivateKey` restricted to Ed25519: the 32-byte seed
/// (`Ok(None)` for a key of another known algorithm).
pub fn parse_pkcs8_ed25519(der: &[u8]) -> Result<Option<[u8; 32]>> {
    let parsed = (|| -> Result<(&[u8], &[u8], &[u8])> {
        let (outer, trailing) = expect_tag(der, 0x30, "pkcs8")?;
        if !trailing.is_empty() {
            return Err(anyhow!("x509: trailing data after PKCS#8"));
        }
        let (_version, rest) = expect_tag(outer, 0x02, "Version")?;
        let (oid, params, rest) = algorithm_identifier(rest)?;
        let (private_key, _attributes) = expect_tag(rest, 0x04, "PrivateKey")?;
        Ok((oid, params, private_key))
    })();
    let (oid, params, private_key) = match parsed {
        Ok(parsed) => parsed,
        Err(err) => {
            // Go's hints for the other private key encodings.
            if expect_tag(der, 0x30, "").is_ok_and(|(content, _)| expect_tag(content, 0x02, "").is_ok_and(|(_, rest)| expect_tag(rest, 0x04, "").is_ok())) {
                return Err(anyhow!("x509: failed to parse private key (use ParseECPrivateKey instead for this key format)"));
            }
            if expect_tag(der, 0x30, "").is_ok_and(|(content, _)| expect_tag(content, 0x02, "").is_ok_and(|(_, rest)| expect_tag(rest, 0x02, "").is_ok())) {
                return Err(anyhow!("x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)"));
            }
            return Err(err);
        }
    };
    if oid == OID_ED25519 {
        if !params.is_empty() {
            return Err(anyhow!("x509: invalid Ed25519 private key parameters"));
        }
        let (seed, _) = expect_tag(private_key, 0x04, "").map_err(|err| anyhow!("x509: invalid Ed25519 private key: {err:#}"))?;
        if seed.len() != 32 {
            return Err(anyhow!("x509: invalid Ed25519 private key length: {}", seed.len()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(seed);
        return Ok(Some(out));
    }
    if [OID_RSA, OID_EC, OID_X25519, OID_X448, OID_ED448].contains(&oid) {
        return Ok(None);
    }
    Err(anyhow!("x509: PKCS#8 wrapping contained private key with unknown algorithm: {}", oid_string(oid)))
}

/// Go `x509.ParsePKIXPublicKey` restricted to Ed25519 (`Ok(None)` for a
/// key of another known algorithm).
pub fn parse_pkix_ed25519(der: &[u8]) -> Result<Option<Vec<u8>>> {
    let (outer, trailing) = expect_tag(der, 0x30, "publicKeyInfo")?;
    if !trailing.is_empty() {
        return Err(anyhow!("x509: trailing data after ASN.1 of public-key"));
    }
    let (oid, params, rest) = algorithm_identifier(outer)?;
    let (bits, _) = expect_tag(rest, 0x03, "PublicKey")?;
    if oid == OID_ED25519 {
        if !params.is_empty() {
            return Err(anyhow!("x509: Ed25519 key encoded with illegal parameters"));
        }
        let key = bits.get(1..).unwrap_or_default();
        if key.len() != 32 {
            return Err(anyhow!("x509: wrong Ed25519 public key size"));
        }
        return Ok(Some(key.to_vec()));
    }
    if [OID_RSA, OID_EC, OID_X25519].contains(&oid) {
        return Ok(None);
    }
    Err(anyhow!("x509: unknown public key algorithm"))
}
