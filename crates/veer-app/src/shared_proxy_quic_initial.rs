//! Port of internal/app/shared_proxy_quic_initial.go: the server name of a
//! QUIC v1/v2 Initial (RFC 9000/9001/9369): long header, Initial keys
//! (HKDF-SHA256 from the destination connection ID and the version's
//! salt), header protection (AES-128-ECB mask), AES-128-GCM decryption,
//! CRYPTO frame reassembly across packets and datagrams, and the
//! ClientHello's `server_name`. The error texts are Go's.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, Error, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const SHARED_QUIC_VERSION1: u32 = 0x0000_0001;
pub const SHARED_QUIC_VERSION2: u32 = 0x6b33_43cf;

pub const SHARED_QUIC_MAX_CONNECTION_ID_BYTES: usize = 20;
pub const SHARED_QUIC_MAX_CRYPTO_BYTES: u64 = 64 * 1024;
pub const SHARED_QUIC_MAX_CRYPTO_SEGMENTS: usize = 64;
pub const SHARED_QUIC_MAX_FRAMES: u64 = 256;

const INITIAL_SALT_V1: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const INITIAL_SALT_V2: [u8; 20] = [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];

/// Go `sharedQUICPacketType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedQuicPacketType {
    Unknown,
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

/// Go `sharedQUICLongHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedQuicLongHeader {
    pub version: u32,
    pub typ: SharedQuicPacketType,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub off: usize,
}

/// Go `parseSharedQUICLongHeader`.
pub fn parse_shared_quic_long_header(packet: &[u8]) -> Result<SharedQuicLongHeader> {
    if packet.len() < 7 || packet[0] & 0x80 == 0 {
        return Err(anyhow!("not a QUIC long-header packet"));
    }
    let version = u32::from_be_bytes(packet[1..5].try_into().expect("4 bytes"));
    if version != 0 && packet[0] & 0x40 == 0 {
        return Err(anyhow!("QUIC fixed bit is not set"));
    }
    let mut off = 5;
    let dcid_len = packet[off] as usize;
    off += 1;
    if dcid_len > SHARED_QUIC_MAX_CONNECTION_ID_BYTES || off + dcid_len >= packet.len() {
        return Err(anyhow!("invalid QUIC destination connection ID"));
    }
    let dcid = packet[off..off + dcid_len].to_vec();
    off += dcid_len;
    let scid_len = packet[off] as usize;
    off += 1;
    if scid_len > SHARED_QUIC_MAX_CONNECTION_ID_BYTES || off + scid_len > packet.len() {
        return Err(anyhow!("invalid QUIC source connection ID"));
    }
    let scid = packet[off..off + scid_len].to_vec();
    off += scid_len;
    use SharedQuicPacketType::*;
    let wire_type = ((packet[0] >> 4) & 0x03) as usize;
    let typ = match version {
        SHARED_QUIC_VERSION1 => [Initial, ZeroRtt, Handshake, Retry][wire_type],
        SHARED_QUIC_VERSION2 => [Retry, Initial, ZeroRtt, Handshake][wire_type],
        _ => Unknown,
    };
    Ok(SharedQuicLongHeader { version, typ, dcid, scid, off })
}

/// Go `io.ErrUnexpectedEOF`.
fn unexpected_eof() -> Error {
    anyhow!("unexpected EOF")
}

/// Go `parseSharedQUICVarint`: the value and its size.
pub fn parse_shared_quic_varint(data: &[u8]) -> Result<(u64, usize)> {
    let Some(&first) = data.first() else { return Err(unexpected_eof()) };
    let size = 1usize << (first >> 6);
    if data.len() < size {
        return Err(unexpected_eof());
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &data[1..size] {
        value = value << 8 | b as u64;
    }
    Ok((value, size))
}

/// Go `sharedQUICInitialKeys`: the client's Initial key, IV and header
/// protection key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedQuicInitialKeys {
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    pub hp: Vec<u8>,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// HKDF-Expand (RFC 5869) with SHA-256.
fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let block = hmac_sha256(prk, &[&previous, info, &[counter]]);
        out.extend_from_slice(&block);
        previous = block.to_vec();
        counter += 1;
    }
    out.truncate(length);
    out
}

/// Go `expandSharedQUICLabel`: TLS 1.3 HKDF-Expand-Label with an empty
/// context.
pub fn expand_shared_quic_label(secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    hkdf_expand(secret, &info, length)
}

/// Go `deriveSharedQUICInitialKeys`.
pub fn derive_shared_quic_initial_keys(version: u32, dcid: &[u8]) -> Result<SharedQuicInitialKeys> {
    let (salt, key_label, iv_label, hp_label) = match version {
        SHARED_QUIC_VERSION1 => (&INITIAL_SALT_V1, "quic key", "quic iv", "quic hp"),
        SHARED_QUIC_VERSION2 => (&INITIAL_SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp"),
        _ => return Err(anyhow!("unsupported QUIC version 0x{version:08x}")),
    };
    if dcid.is_empty() {
        return Err(anyhow!("empty QUIC destination connection ID"));
    }
    let initial_secret = hmac_sha256(salt, &[dcid]);
    let client_secret = expand_shared_quic_label(&initial_secret, "client in", 32);
    Ok(SharedQuicInitialKeys {
        key: expand_shared_quic_label(&client_secret, key_label, 16),
        iv: expand_shared_quic_label(&client_secret, iv_label, 12),
        hp: expand_shared_quic_label(&client_secret, hp_label, 16),
    })
}

/// Go `decodeSharedQUICPacketNumber` (RFC 9000 A.3).
pub fn decode_shared_quic_packet_number(largest: i64, truncated: u64, pn_len: usize) -> u64 {
    let expected = if largest >= 0 { largest as u64 + 1 } else { 0 };
    let window = 1u64 << (pn_len * 8);
    let half_window = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | truncated;
    if candidate.wrapping_add(half_window) <= expected && candidate < (1u64 << 62) - window {
        return candidate + window;
    }
    if candidate > expected.wrapping_add(half_window) && candidate >= window {
        return candidate - window;
    }
    candidate
}

/// Go `decryptSharedQUICInitial`: the plaintext payload and packet number
/// of one Initial packet.
pub fn decrypt_shared_quic_initial(packet: &[u8], largest_packet_number: i64) -> Result<(Vec<u8>, u64)> {
    let header = parse_shared_quic_long_header(packet)?;
    if header.typ != SharedQuicPacketType::Initial {
        return Err(anyhow!("not a supported QUIC Initial packet"));
    }
    let keys = derive_shared_quic_initial_keys(header.version, &header.dcid)?;
    let mut off = header.off;
    let (token_len, n) = parse_shared_quic_varint(&packet[off..]).map_err(|err| anyhow!("parse QUIC token length: {err}"))?;
    off += n;
    if token_len > (packet.len() - off) as u64 {
        return Err(anyhow!("QUIC packet is truncated within token"));
    }
    off += token_len as usize;
    let (length, n) = parse_shared_quic_varint(&packet[off..]).map_err(|err| anyhow!("parse QUIC payload length: {err}"))?;
    off += n;
    let pn_offset = off;
    if length > (packet.len() - pn_offset) as u64 {
        return Err(anyhow!("QUIC packet is truncated within protected payload"));
    }
    let packet_end = pn_offset + length as usize;
    const SAMPLE_SIZE: usize = 16;
    let sample_offset = pn_offset + 4;
    if sample_offset + SAMPLE_SIZE > packet_end {
        return Err(anyhow!("QUIC Initial is too short for header protection"));
    }
    let hp = Aes128::new_from_slice(&keys.hp).map_err(|err| anyhow!("create QUIC header cipher: {err}"))?;
    let mut mask = aes::Block::clone_from_slice(&packet[sample_offset..sample_offset + SAMPLE_SIZE]);
    hp.encrypt_block(&mut mask);
    let unprotected_first = packet[0] ^ (mask[0] & 0x0f);
    if unprotected_first & 0x0c != 0 {
        return Err(anyhow!("QUIC Initial has non-zero reserved bits"));
    }
    let pn_len = (unprotected_first & 0x03) as usize + 1;
    if pn_offset + pn_len > packet_end {
        return Err(anyhow!("QUIC packet number exceeds protected payload"));
    }
    let mut pn_bytes = vec![0u8; pn_len];
    let mut truncated = 0u64;
    for i in 0..pn_len {
        pn_bytes[i] = packet[pn_offset + i] ^ mask[1 + i];
        truncated = truncated << 8 | pn_bytes[i] as u64;
    }
    let packet_number = decode_shared_quic_packet_number(largest_packet_number, truncated, pn_len);
    let mut aad = packet[..pn_offset + pn_len].to_vec();
    aad[0] = unprotected_first;
    aad[pn_offset..].copy_from_slice(&pn_bytes);
    let mut nonce = keys.iv.clone();
    let encoded = packet_number.to_be_bytes();
    let base = nonce.len() - encoded.len();
    for (i, b) in encoded.iter().enumerate() {
        nonce[base + i] ^= b;
    }
    let aead = Aes128Gcm::new_from_slice(&keys.key).map_err(|err| anyhow!("create QUIC payload cipher: {err}"))?;
    let ciphertext = &packet[pn_offset + pn_len..packet_end];
    if ciphertext.len() < 16 {
        return Err(anyhow!("QUIC Initial ciphertext is too short"));
    }
    let plaintext = aead
        .decrypt(aes_gcm::Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad: &aad })
        .map_err(|_| anyhow!("decrypt QUIC Initial: cipher: message authentication failed"))?;
    Ok((plaintext, packet_number))
}

/// Go `sharedQUICCryptoSegment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedQuicCryptoSegment {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Go `sharedQUICFrameReader`.
struct FrameReader<'a> {
    data: &'a [u8],
    err: Option<Error>,
}

impl<'a> FrameReader<'a> {
    fn varint(&mut self, name: &str) -> u64 {
        if self.err.is_some() {
            return 0;
        }
        match parse_shared_quic_varint(self.data) {
            Ok((value, n)) => {
                self.data = &self.data[n..];
                value
            }
            Err(err) => {
                self.err = Some(anyhow!("parse QUIC {name}: {err}"));
                0
            }
        }
    }

    fn take(&mut self, length: u64, name: &str) -> &'a [u8] {
        if self.err.is_some() {
            return &[];
        }
        if length > self.data.len() as u64 {
            self.err = Some(anyhow!("QUIC {name} is truncated"));
            return &[];
        }
        let (taken, rest) = self.data.split_at(length as usize);
        self.data = rest;
        taken
    }
}

/// Go `parseSharedQUICInitialCrypto`: the CRYPTO frames of one packet.
pub fn parse_shared_quic_initial_crypto(packet: &[u8], largest_packet_number: i64) -> Result<(Vec<SharedQuicCryptoSegment>, u64)> {
    let (payload, packet_number) = decrypt_shared_quic_initial(packet, largest_packet_number)?;
    let mut reader = FrameReader { data: &payload, err: None };
    let mut segments = Vec::with_capacity(2);
    let mut frame_count = 0u64;
    while !reader.data.is_empty() {
        if reader.data[0] == 0 {
            let skip = reader.data.iter().take_while(|&&b| b == 0).count();
            reader.data = &reader.data[skip..];
            continue;
        }
        frame_count += 1;
        if frame_count > SHARED_QUIC_MAX_FRAMES {
            return Err(anyhow!("QUIC Initial contains too many frames"));
        }
        let typ = reader.varint("frame type");
        match typ {
            0x01 => {}
            0x02 | 0x03 => {
                reader.varint("ACK largest acknowledged");
                reader.varint("ACK delay");
                let range_count = reader.varint("ACK range count");
                reader.varint("ACK first range");
                if range_count > SHARED_QUIC_MAX_FRAMES {
                    return Err(anyhow!("QUIC Initial ACK contains too many ranges"));
                }
                for _ in 0..range_count {
                    reader.varint("ACK gap");
                    reader.varint("ACK range");
                }
                if typ == 0x03 {
                    reader.varint("ACK ECT0");
                    reader.varint("ACK ECT1");
                    reader.varint("ACK ECN-CE");
                }
            }
            0x06 => {
                let offset = reader.varint("CRYPTO offset");
                let length = reader.varint("CRYPTO length");
                let data = reader.take(length, "CRYPTO frame");
                if reader.err.is_none() {
                    segments.push(SharedQuicCryptoSegment { offset, data: data.to_vec() });
                }
            }
            0x1c | 0x1d => {
                reader.varint("CONNECTION_CLOSE error code");
                if typ == 0x1c {
                    reader.varint("CONNECTION_CLOSE frame type");
                }
                let reason_length = reader.varint("CONNECTION_CLOSE reason length");
                reader.take(reason_length, "CONNECTION_CLOSE reason");
            }
            _ => return Err(anyhow!("unexpected frame type 0x{typ:x} in QUIC Initial")),
        }
        if let Some(err) = reader.err.take() {
            return Err(err);
        }
    }
    Ok((segments, packet_number))
}

/// Go `sharedQUICInitialPacketLength`: the length of the first (Initial)
/// packet of a datagram.
pub fn shared_quic_initial_packet_length(packet: &[u8]) -> Result<usize> {
    let header = parse_shared_quic_long_header(packet)?;
    if header.typ != SharedQuicPacketType::Initial {
        return Err(anyhow!("not a supported QUIC Initial packet"));
    }
    let mut off = header.off;
    let (token_length, n) = parse_shared_quic_varint(&packet[off..]).map_err(|err| anyhow!("parse QUIC token length: {err}"))?;
    off += n;
    if token_length > (packet.len() - off) as u64 {
        return Err(anyhow!("QUIC packet is truncated within token"));
    }
    off += token_length as usize;
    let (length, n) = parse_shared_quic_varint(&packet[off..]).map_err(|err| anyhow!("parse QUIC payload length: {err}"))?;
    off += n;
    if length > (packet.len() - off) as u64 {
        return Err(anyhow!("QUIC packet is truncated within protected payload"));
    }
    Ok(off + length as usize)
}

/// Go `parseSharedQUICInitialDatagramCrypto`: the CRYPTO frames of the
/// coalesced Initial packets of a datagram, and the new largest packet
/// number.
pub fn parse_shared_quic_initial_datagram_crypto(datagram: &[u8], mut largest_packet_number: i64) -> Result<(Vec<SharedQuicCryptoSegment>, i64)> {
    let mut remaining = datagram;
    let mut segments = Vec::with_capacity(2);
    let mut processed = false;
    while !remaining.is_empty() {
        let packet_length = match shared_quic_initial_packet_length(remaining) {
            Ok(length) => length,
            Err(_) if processed => break,
            Err(err) => return Err(err),
        };
        let (packet_segments, packet_number) = parse_shared_quic_initial_crypto(&remaining[..packet_length], largest_packet_number)?;
        segments.extend(packet_segments);
        if packet_number <= u64::MAX >> 1 && packet_number as i64 > largest_packet_number {
            largest_packet_number = packet_number as i64;
        }
        processed = true;
        remaining = &remaining[packet_length..];
        if remaining.is_empty() {
            break;
        }
        match parse_shared_quic_long_header(remaining) {
            Ok(next) if next.typ == SharedQuicPacketType::Initial => {}
            _ => break,
        }
    }
    Ok((segments, largest_packet_number))
}

/// Go `sharedQUICCryptoAccumulator`: the CRYPTO data of one handshake
/// across datagrams.
#[derive(Debug, Clone)]
pub struct SharedQuicCryptoAccumulator {
    segments: Vec<SharedQuicCryptoSegment>,
    stored_bytes: usize,
    largest_packet_number: i64,
}

impl Default for SharedQuicCryptoAccumulator {
    fn default() -> Self {
        new_shared_quic_crypto_accumulator()
    }
}

/// Go `newSharedQUICCryptoAccumulator`.
pub fn new_shared_quic_crypto_accumulator() -> SharedQuicCryptoAccumulator {
    SharedQuicCryptoAccumulator { segments: Vec::new(), stored_bytes: 0, largest_packet_number: -1 }
}

impl SharedQuicCryptoAccumulator {
    /// Go `feed`: adds a datagram; returns the server name (raw bytes) once
    /// the ClientHello is complete.
    pub fn feed(&mut self, packet: &[u8]) -> Result<(Vec<u8>, bool)> {
        let (segments, largest) = parse_shared_quic_initial_datagram_crypto(packet, self.largest_packet_number)?;
        for segment in &segments {
            if segment.offset > SHARED_QUIC_MAX_CRYPTO_BYTES || segment.data.len() as u64 > SHARED_QUIC_MAX_CRYPTO_BYTES - segment.offset {
                return Err(anyhow!("QUIC ClientHello exceeds the reassembly limit"));
            }
            if self.segments.iter().any(|existing| shared_quic_crypto_segments_conflict(existing, segment)) {
                return Err(anyhow!("QUIC ClientHello contains conflicting CRYPTO data"));
            }
        }
        for segment in segments {
            if self.segments.iter().any(|existing| existing.offset == segment.offset && existing.data == segment.data) {
                continue;
            }
            if self.segments.len() >= SHARED_QUIC_MAX_CRYPTO_SEGMENTS || self.stored_bytes + segment.data.len() > SHARED_QUIC_MAX_CRYPTO_BYTES as usize {
                return Err(anyhow!("QUIC ClientHello has too many CRYPTO fragments"));
            }
            self.stored_bytes += segment.data.len();
            self.segments.push(segment);
        }
        self.largest_packet_number = largest;
        let data = reassemble_shared_quic_crypto(&self.segments);
        if data.is_empty() {
            return Ok((Vec::new(), false));
        }
        parse_shared_quic_client_hello_sni(&data)
    }
}

/// Go `sharedQUICCryptoSegmentsConflict`: overlapping bytes differ.
pub fn shared_quic_crypto_segments_conflict(a: &SharedQuicCryptoSegment, b: &SharedQuicCryptoSegment) -> bool {
    let start = a.offset.max(b.offset);
    let end = (a.offset + a.data.len() as u64).min(b.offset + b.data.len() as u64);
    if start >= end {
        return false;
    }
    a.data[(start - a.offset) as usize..(end - a.offset) as usize] != b.data[(start - b.offset) as usize..(end - b.offset) as usize]
}

/// Go `reassembleSharedQUICCrypto`: the contiguous bytes from offset 0.
pub fn reassemble_shared_quic_crypto(segments: &[SharedQuicCryptoSegment]) -> Vec<u8> {
    if segments.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<&SharedQuicCryptoSegment> = segments.iter().collect();
    sorted.sort_by(|a, b| a.offset.cmp(&b.offset).then(b.data.len().cmp(&a.data.len())));
    if sorted[0].offset != 0 {
        return Vec::new();
    }
    let mut result = sorted[0].data.clone();
    for segment in &sorted[1..] {
        let next = result.len() as u64;
        if segment.offset > next {
            break;
        }
        let overlap = (next - segment.offset) as usize;
        if overlap < segment.data.len() {
            result.extend_from_slice(&segment.data[overlap..]);
        }
    }
    result
}

/// Go's `cryptobyte.String` reads: they advance only on success.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn read(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn uint(&mut self, n: usize) -> Option<usize> {
        self.read(n).map(|b| b.iter().fold(0usize, |acc, &x| acc << 8 | x as usize))
    }

    fn prefixed(&mut self, len_len: usize) -> Option<Bytes<'a>> {
        let length = self.uint(len_len)?;
        self.read(length).map(Bytes)
    }
}

/// Go `parseSharedQUICClientHelloSNI`: `(name, true)` once found,
/// `(_, false)` while the ClientHello is incomplete.
pub fn parse_shared_quic_client_hello_sni(data: &[u8]) -> Result<(Vec<u8>, bool)> {
    let mut handshake = Bytes(data);
    let Some(message_type) = handshake.uint(1) else { return Ok((Vec::new(), false)) };
    if message_type != 1 {
        return Err(anyhow!("unexpected TLS handshake type {message_type} in QUIC Initial"));
    }
    let Some(mut body) = handshake.prefixed(3) else { return Ok((Vec::new(), false)) };
    if body.read(2 + 32).is_none() {
        return Ok((Vec::new(), false));
    }
    if body.prefixed(1).is_none() || body.prefixed(2).is_none() || body.prefixed(1).is_none() {
        return Ok((Vec::new(), false));
    }
    if body.0.is_empty() {
        return Err(anyhow!("QUIC ClientHello does not contain extensions"));
    }
    let Some(mut extensions) = body.prefixed(2) else { return Ok((Vec::new(), false)) };
    while !extensions.0.is_empty() {
        let malformed = || anyhow!("malformed TLS extension in QUIC ClientHello");
        let extension_type = extensions.uint(2).ok_or_else(malformed)?;
        let mut extension_data = extensions.prefixed(2).ok_or_else(malformed)?;
        if extension_type != 0 {
            continue;
        }
        let Some(mut names) = extension_data.prefixed(2) else {
            return Err(anyhow!("malformed server_name extension in QUIC ClientHello"));
        };
        while !names.0.is_empty() {
            let malformed = || anyhow!("malformed server name in QUIC ClientHello");
            let name_type = names.uint(1).ok_or_else(malformed)?;
            let name = names.prefixed(2).ok_or_else(malformed)?;
            if name_type == 0 && !name.0.is_empty() {
                return Ok((name.0.to_vec(), true));
            }
        }
        return Err(anyhow!("QUIC ClientHello has no host_name server name"));
    }
    Err(anyhow!("QUIC ClientHello has no server_name extension"))
}

#[cfg(test)]
pub(crate) mod tests_support;

#[cfg(test)]
mod tests;
