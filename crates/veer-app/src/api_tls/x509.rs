//! The parts of Go's `crypto/x509` and `crypto/tls` the panel certificate
//! needs: a self-signed ECDSA P-256 certificate laid out like
//! `x509.CreateCertificate` lays out the panel's template, the SEC1 key of
//! `x509.MarshalECPrivateKey`, a reader for the certificate fields the
//! daemon looks at (validity, names), `Certificate.VerifyHostname`, and
//! `tls.X509KeyPair`'s PEM and key handling on rustls.
//!
//! RIIR-NEEDS(veer-gocompat): Go standard-library behaviour (DER, x509);
//! it could move there next to plugin_package_cli/keys.rs.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use ring::rand::SecureRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use rustls::sign::CertifiedKey;

use crate::plugin_package_cli::keys::{pem_decode, pem_encode};

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

// ---- DER writing ----

fn der_len(out: &mut Vec<u8>, n: usize) {
    if n < 0x80 {
        out.push(n as u8);
        return;
    }
    let bytes: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

fn oid(o: &[u8]) -> Vec<u8> {
    tlv(0x06, o)
}

/// A non-negative INTEGER from big-endian magnitude bytes.
fn uint(magnitude: &[u8]) -> Vec<u8> {
    let mut m: Vec<u8> = magnitude.iter().copied().skip_while(|b| *b == 0).collect();
    if m.is_empty() {
        m.push(0);
    }
    if m[0] & 0x80 != 0 {
        m.insert(0, 0);
    }
    tlv(0x02, &m)
}

fn bit_string(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![unused];
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

/// Go asn1 `isPrintable` as `Marshal` uses it (no '*' or '&').
fn asn1_printable(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric() || (b'\''..=b')').contains(&b) || (b'+'..=b'/').contains(&b) || matches!(b, b' ' | b':' | b'=' | b'?')
    })
}

fn directory_string(s: &str) -> Vec<u8> {
    if asn1_printable(s) && s.is_ascii() {
        tlv(0x13, s.as_bytes())
    } else {
        tlv(0x0c, s.as_bytes())
    }
}

/// Go `asn1` time: UTCTime for 1950..=2049, else GeneralizedTime.
fn der_time(unix: i64) -> Vec<u8> {
    let t = veer_gocompat::time::GoTime::unix(unix, 0).utc();
    let (y, mo, d, h, mi, s) = t.fields();
    if (1950..2050).contains(&y) {
        tlv(0x17, format!("{:02}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, format!("{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}Z").as_bytes())
    }
}

fn extension(id: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(tlv(0x01, &[0xff]));
    }
    parts.push(tlv(0x04, &value));
    seq(&parts)
}

/// What the self-signed certificate names (Go `panelCertificateNameSet`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CertificateNames {
    pub dns: Vec<String>,
    pub ips: Vec<IpAddr>,
}

/// Go `generateSelfSignedPanelCertificate`: the certificate and key PEM.
pub fn generate_self_signed(common_name: &str, names: &CertificateNames, not_before: i64, not_after: i64) -> Result<(Vec<u8>, Vec<u8>)> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).map_err(|_| anyhow!("ecdsa: key generation failed"))?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).map_err(|_| anyhow!("ecdsa: bad generated key"))?;
    let public = key.public_key().as_ref().to_vec();
    let private_scalar = pkcs8_ec_private_scalar(pkcs8.as_ref()).ok_or_else(|| anyhow!("ecdsa: bad generated key"))?;
    let mut serial = [0u8; 16];
    rng.fill(&mut serial).map_err(|_| anyhow!("crypto/rand: read failed"))?;
    let alg = seq(&[oid(OID_ECDSA_SHA256)]);
    let name = seq(&[
        set(&[seq(&[oid(OID_O), directory_string("Veer")])]),
        set(&[seq(&[oid(OID_CN), directory_string(common_name)])]),
    ]);
    let spki = seq(&[seq(&[oid(OID_EC_PUBLIC_KEY), oid(OID_PRIME256V1)]), bit_string(0, &public)]);
    let mut sans: Vec<Vec<u8>> = names.dns.iter().map(|d| tlv(0x82, d.as_bytes())).collect();
    for ip in &names.ips {
        let bytes = match veer_sys::goip::to4(ip) {
            Some(v4) => v4.octets().to_vec(),
            None => veer_sys::goip::ip_bytes(ip),
        };
        sans.push(tlv(0x87, &bytes));
    }
    let mut extensions = vec![
        extension(OID_KEY_USAGE, true, bit_string(7, &[0x80])),
        extension(OID_EXT_KEY_USAGE, false, seq(&[oid(OID_SERVER_AUTH)])),
        extension(OID_BASIC_CONSTRAINTS, true, seq(&[])),
    ];
    if !sans.is_empty() {
        extensions.push(extension(OID_SAN, false, seq(&sans)));
    }
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        uint(&serial),
        alg.clone(),
        name.clone(),
        seq(&[der_time(not_before), der_time(not_after)]),
        name,
        spki,
        tlv(0xa3, &seq(&extensions)),
    ]);
    let signature = key.sign(&rng, &tbs).map_err(|_| anyhow!("ecdsa: signing failed"))?;
    let cert = seq(&[tbs, alg, bit_string(0, signature.as_ref())]);
    let sec1 = seq(&[
        tlv(0x02, &[1]),
        tlv(0x04, &private_scalar),
        tlv(0xa0, &oid(OID_PRIME256V1)),
        tlv(0xa1, &bit_string(0, &public)),
    ]);
    Ok((pem_encode("CERTIFICATE", &cert), pem_encode("EC PRIVATE KEY", &sec1)))
}

// ---- DER reading ----

#[derive(Clone, Copy)]
struct Der<'a> {
    data: &'a [u8],
}

struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Der<'a> {
        Der { data }
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    fn next(&mut self) -> Result<Tlv<'a>> {
        let d = self.data;
        if d.len() < 2 {
            return Err(anyhow!("x509: malformed certificate"));
        }
        let tag = d[0];
        let (len, hdr) = if d[1] < 0x80 {
            (d[1] as usize, 2)
        } else {
            let n = (d[1] & 0x7f) as usize;
            if n == 0 || n > 4 || d.len() < 2 + n {
                return Err(anyhow!("x509: malformed certificate"));
            }
            let mut len = 0usize;
            for b in &d[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            (len, 2 + n)
        };
        if d.len() < hdr + len {
            return Err(anyhow!("x509: malformed certificate"));
        }
        self.data = &d[hdr + len..];
        Ok(Tlv { tag, body: &d[hdr..hdr + len], raw: &d[..hdr + len] })
    }

    fn expect(&mut self, tag: u8) -> Result<Tlv<'a>> {
        let t = self.next()?;
        if t.tag != tag {
            return Err(anyhow!("x509: malformed certificate"));
        }
        Ok(t)
    }
}

/// ring's PKCS#8 v1 P-256 document: the private scalar inside.
fn pkcs8_ec_private_scalar(pkcs8: &[u8]) -> Option<Vec<u8>> {
    let mut outer = Der::new(pkcs8);
    let info = outer.expect(0x30).ok()?;
    let mut fields = Der::new(info.body);
    fields.expect(0x02).ok()?;
    fields.expect(0x30).ok()?;
    let key = fields.expect(0x04).ok()?;
    let mut ec = Der::new(key.body);
    let ec_key = ec.expect(0x30).ok()?;
    let mut ec_fields = Der::new(ec_key.body);
    ec_fields.expect(0x02).ok()?;
    Some(ec_fields.expect(0x04).ok()?.body.to_vec())
}

/// UTCTime (`YYMMDDHHMMSSZ`, years 50..99 in 19xx as Go reads them) or
/// GeneralizedTime (`YYYYMMDDHHMMSSZ`), as Unix seconds.
fn parse_der_time(t: &Tlv<'_>) -> Result<i64> {
    let bad = || anyhow!("x509: malformed validity");
    let s = t.body;
    let digits = match t.tag {
        0x17 => 12,
        0x18 => 14,
        _ => return Err(bad()),
    };
    if s.len() != digits + 1 || s[digits] != b'Z' || !s[..digits].iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let num = |a: usize, b: usize| -> i64 { s[a..b].iter().fold(0i64, |n, d| n * 10 + (d - b'0') as i64) };
    let (year, off) = if t.tag == 0x17 {
        let yy = num(0, 2);
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    } else {
        (num(0, 4), 4)
    };
    let (mo, d, h, mi, sec) = (num(off, off + 2), num(off + 2, off + 4), num(off + 4, off + 6), num(off + 6, off + 8), num(off + 8, off + 10));
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 59 {
        return Err(bad());
    }
    let t = veer_gocompat::time::GoTime::date(year, mo, d, h, mi, sec, 0, veer_gocompat::time::Location::Utc);
    Ok(t.unix_sec())
}

/// The certificate fields the panel reads (Go `*x509.Certificate`).
#[derive(Debug, Clone, Default)]
pub struct Leaf {
    pub not_before: i64,
    pub not_after: i64,
    pub common_name: String,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
    /// The SubjectPublicKeyInfo algorithm OID.
    pub public_key_algorithm: Vec<u8>,
}

/// Go `x509.ParseCertificate`, reading what [`Leaf`] holds. The structure
/// is checked in Go's order with Go's texts (`x509: malformed tbs
/// certificate`, `... serial number`, ...; RIIR(coordinator): the texts
/// reach `veer tls fingerprint`), the trailing data last.
pub fn parse_certificate(der: &[u8]) -> Result<Leaf> {
    fn step<'a>(r: Result<Tlv<'a>>, what: &str) -> Result<Tlv<'a>> {
        r.map_err(|_| anyhow!("x509: malformed {what}"))
    }
    let mut top = Der::new(der);
    let cert = step(top.expect(0x30), "certificate")?;
    let mut c = Der::new(cert.body);
    let tbs = step(c.expect(0x30), "tbs certificate")?;
    let mut t = Der::new(tbs.body);
    if t.peek_tag() == Some(0xa0) {
        let version = step(t.next(), "version")?;
        step(Der::new(version.body).expect(0x02), "version")?;
    }
    step(t.expect(0x02), "serial number")?;
    let inner_sig = step(t.expect(0x30), "signature algorithm identifier")?;
    let outer_sig = step(c.expect(0x30), "algorithm identifier")?;
    if inner_sig.body != outer_sig.body {
        return Err(anyhow!("x509: inner and outer signature algorithm identifiers don't match"));
    }
    step(t.expect(0x30), "issuer")?;
    let validity = step(t.expect(0x30), "validity")?;
    let mut v = Der::new(validity.body);
    let nb = step(v.next(), "validity")?;
    let na = step(v.next(), "validity")?;
    let mut leaf = Leaf { not_before: parse_der_time(&nb)?, not_after: parse_der_time(&na)?, ..Default::default() };
    let subject = step(t.expect(0x30), "subject")?;
    let mut rdns = Der::new(subject.body);
    // Go parseName.
    let invalid = |what: &str| anyhow!("x509: invalid RDNSequence{what}");
    while !rdns.is_empty() {
        let rdn = rdns.expect(0x31).map_err(|_| invalid(""))?;
        let mut atvs = Der::new(rdn.body);
        while !atvs.is_empty() {
            let atv = atvs.expect(0x30).map_err(|_| invalid(": invalid attribute"))?;
            let mut a = Der::new(atv.body);
            let id = a.expect(0x06).map_err(|_| invalid(": invalid attribute type"))?;
            let value = a.next().map_err(|_| invalid(": invalid attribute value"))?;
            if id.body == OID_CN {
                leaf.common_name = String::from_utf8_lossy(value.body).into_owned();
            }
        }
    }
    let spki = step(t.expect(0x30), "spki")?;
    let mut s = Der::new(spki.body);
    let alg = step(s.expect(0x30), "public key algorithm identifier")?;
    leaf.public_key_algorithm = Der::new(alg.body).expect(0x06).map_err(|_| anyhow!("x509: malformed OID"))?.body.to_vec();
    while !t.is_empty() {
        let item = t.next()?;
        if item.tag != 0xa3 {
            continue;
        }
        let mut exts_outer = Der::new(item.body);
        let exts = exts_outer.expect(0x30)?;
        let mut e = Der::new(exts.body);
        while !e.is_empty() {
            let ext = e.expect(0x30)?;
            let mut f = Der::new(ext.body);
            let id = f.expect(0x06)?;
            let mut value = f.next()?;
            if value.tag == 0x01 {
                value = f.next()?;
            }
            if id.body != OID_SAN {
                continue;
            }
            let mut sans_outer = Der::new(value.body);
            let sans = sans_outer.expect(0x30)?;
            let mut n = Der::new(sans.body);
            while !n.is_empty() {
                let name = n.next()?;
                match name.tag {
                    0x82 => leaf.dns_names.push(String::from_utf8_lossy(name.body).into_owned()),
                    0x87 => match name.body.len() {
                        4 | 16 => {
                            if let Some(ip) = veer_sys::goip::ip_from_bytes(name.body) {
                                leaf.ip_addresses.push(ip);
                            }
                        }
                        _ => return Err(anyhow!("x509: cannot parse IP address of length {}", name.body.len())),
                    },
                    _ => {}
                }
            }
        }
    }
    step(c.expect(0x03), "signature")?;
    if !top.is_empty() {
        return Err(anyhow!("x509: trailing data"));
    }
    let _ = cert.raw;
    Ok(leaf)
}

/// Go `toLowerCaseASCII`.
fn to_lower_ascii(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Go `validHostname(host, isPattern)`.
fn valid_hostname(host: &str, is_pattern: bool) -> bool {
    let host = if is_pattern { host } else { host.strip_suffix('.').unwrap_or(host) };
    if host.is_empty() {
        return false;
    }
    if host == "*" {
        return false;
    }
    for (i, part) in host.split('.').enumerate() {
        if part.is_empty() {
            return false;
        }
        if is_pattern && i == 0 && part == "*" {
            continue;
        }
        for (j, c) in part.bytes().enumerate() {
            if c.is_ascii_alphanumeric() {
                continue;
            }
            if c == b'-' && j != 0 {
                continue;
            }
            if c == b'_' {
                continue;
            }
            return false;
        }
    }
    true
}

fn match_exactly(host_a: &str, host_b: &str) -> bool {
    if host_a.is_empty() || host_a == "." || host_b.is_empty() || host_b == "." {
        return false;
    }
    to_lower_ascii(host_a) == to_lower_ascii(host_b)
}

fn match_hostnames(pattern: &str, host: &str) -> bool {
    let pattern = to_lower_ascii(pattern);
    let host = to_lower_ascii(host.strip_suffix('.').unwrap_or(host));
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    let pattern_parts: Vec<&str> = pattern.split('.').collect();
    let host_parts: Vec<&str> = host.split('.').collect();
    if pattern_parts.len() != host_parts.len() {
        return false;
    }
    for (i, p) in pattern_parts.iter().enumerate() {
        if i == 0 && *p == "*" {
            continue;
        }
        if *p != host_parts[i] {
            return false;
        }
    }
    true
}

impl Leaf {
    /// Go `Certificate.VerifyHostname(h) == nil`.
    pub fn verify_hostname(&self, h: &str) -> bool {
        let candidate_ip = if h.len() >= 3 && h.starts_with('[') && h.ends_with(']') { &h[1..h.len() - 1] } else { h };
        if let Some(ip) = veer_sys::goip::parse_ip(candidate_ip) {
            return self.ip_addresses.iter().any(|c| veer_sys::goip::ip_equal(&ip, c));
        }
        let candidate = to_lower_ascii(h);
        let valid_candidate = valid_hostname(&candidate, false);
        self.dns_names.iter().any(|m| {
            if valid_candidate && valid_hostname(m, true) {
                match_hostnames(m, &candidate)
            } else {
                match_exactly(m, &candidate)
            }
        })
    }
}

/// Go `tls.Certificate` as rustls serves it, with its parsed leaf.
#[derive(Clone)]
pub struct KeyPair {
    pub chain: Vec<Vec<u8>>,
    pub leaf: Leaf,
    pub certified: Arc<CertifiedKey>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair").field("leaf", &self.leaf).finish()
    }
}

/// Go `tls.X509KeyPair`.
pub fn x509_key_pair(cert_pem: &[u8], key_pem: &[u8]) -> Result<KeyPair> {
    let mut chain = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut rest = cert_pem;
    loop {
        let (block, after) = pem_decode(rest);
        let Some(block) = block else { break };
        rest = after;
        if block.block_type == "CERTIFICATE" {
            chain.push(block.bytes);
        } else {
            skipped.push(block.block_type);
        }
    }
    if chain.is_empty() {
        if skipped.is_empty() {
            return Err(anyhow!("tls: failed to find any PEM data in certificate input"));
        }
        if skipped.len() == 1 && skipped[0].ends_with("PRIVATE KEY") {
            return Err(anyhow!("tls: failed to find certificate PEM data in certificate input, but did find a private key; PEM inputs may have been switched"));
        }
        return Err(anyhow!(
            "tls: failed to find \"CERTIFICATE\" PEM block in certificate input after skipping PEM blocks of the following types: [{}]",
            skipped.join(" ")
        ));
    }
    skipped.clear();
    let mut rest = key_pem;
    let key_block = loop {
        let (block, after) = pem_decode(rest);
        let Some(block) = block else {
            if skipped.is_empty() {
                return Err(anyhow!("tls: failed to find any PEM data in key input"));
            }
            if skipped.len() == 1 && skipped[0] == "CERTIFICATE" {
                return Err(anyhow!("tls: found a certificate rather than a key in the PEM for the private key"));
            }
            return Err(anyhow!(
                "tls: failed to find PEM block with type ending in \"PRIVATE KEY\" in key input after skipping PEM blocks of the following types: [{}]",
                skipped.join(" ")
            ));
        };
        rest = after;
        if block.block_type == "PRIVATE KEY" || block.block_type.ends_with(" PRIVATE KEY") {
            break block;
        }
        skipped.push(block.block_type);
    };
    let leaf = parse_certificate(&chain[0])?;
    let der = key_block.bytes;
    let provider_key = [
        PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.clone())),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.clone())),
        PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.clone())),
    ]
    .iter()
    .find_map(|k| rustls::crypto::ring::sign::any_supported_type(k).ok())
    .ok_or_else(|| anyhow!("tls: failed to parse private key"))?;
    let key_alg = match provider_key.algorithm() {
        rustls::SignatureAlgorithm::ECDSA => OID_EC_PUBLIC_KEY.to_vec(),
        rustls::SignatureAlgorithm::RSA => vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        rustls::SignatureAlgorithm::ED25519 => vec![0x2b, 0x65, 0x70],
        _ => Vec::new(),
    };
    if key_alg != leaf.public_key_algorithm {
        return Err(anyhow!("tls: private key type does not match public key type"));
    }
    let certs: Vec<CertificateDer<'static>> = chain.iter().map(|c| CertificateDer::from(c.clone())).collect();
    let certified = CertifiedKey::new(certs, provider_key);
    if certified.keys_match().is_err() {
        return Err(anyhow!("tls: private key does not match public key"));
    }
    Ok(KeyPair { chain, leaf, certified: Arc::new(certified) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificate_reads_back() {
        let names = CertificateNames {
            dns: vec!["localhost".into(), "panel.example".into()],
            ips: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        };
        let (cert, key) = generate_self_signed("Veer panel panel.example", &names, 1_700_000_000, 2_015_360_000).unwrap();
        let pair = x509_key_pair(&cert, &key).unwrap();
        assert_eq!(pair.leaf.not_before, 1_700_000_000);
        assert_eq!(pair.leaf.not_after, 2_015_360_000);
        assert_eq!(pair.leaf.common_name, "Veer panel panel.example");
        assert_eq!(pair.leaf.dns_names, names.dns);
        assert_eq!(pair.leaf.ip_addresses, names.ips);
        assert!(pair.leaf.verify_hostname("LOCALHOST") && pair.leaf.verify_hostname("127.0.0.1") && pair.leaf.verify_hostname("[::1]"));
        assert!(!pair.leaf.verify_hostname("evil.example") && !pair.leaf.verify_hostname("10.0.0.5"));
        assert!(x509_key_pair(&key, &cert).unwrap_err().to_string().contains("PEM inputs may have been switched"));
        let (_, other_key) = generate_self_signed("x", &names, 0, 1).unwrap();
        assert_eq!(x509_key_pair(&cert, &other_key).unwrap_err().to_string(), "tls: private key does not match public key");
        assert_eq!(x509_key_pair(b"junk", &key).unwrap_err().to_string(), "tls: failed to find any PEM data in certificate input");
    }
}
