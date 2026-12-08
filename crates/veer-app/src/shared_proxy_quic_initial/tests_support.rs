//! shared_proxy_quic_test.go's builders: a minimal ClientHello and a
//! protected QUIC Initial carrying a CRYPTO frame.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;

use super::{derive_shared_quic_initial_keys, SHARED_QUIC_VERSION2};

/// Go `buildSharedQUICTestClientHello`.
pub fn build_shared_quic_test_client_hello(domain: &str) -> Vec<u8> {
    let name = domain.as_bytes();
    let mut server_names = Vec::new();
    server_names.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    server_names.push(0);
    server_names.extend_from_slice(&(name.len() as u16).to_be_bytes());
    server_names.extend_from_slice(name);
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(server_names.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&server_names);
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut hello = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    hello.extend_from_slice(&body);
    hello
}

/// Go `appendSharedQUICTestVarint`.
pub fn append_varint(dst: &mut Vec<u8>, value: u64) {
    if value < 1 << 6 {
        dst.push(value as u8);
    } else if value < 1 << 14 {
        dst.extend_from_slice(&(value as u16 | 1 << 14).to_be_bytes());
    } else if value < 1 << 30 {
        dst.extend_from_slice(&(value as u32 | 2 << 30).to_be_bytes());
    } else {
        dst.extend_from_slice(&(value | 3 << 62).to_be_bytes());
    }
}

/// Go `buildSharedQUICTestInitial`: an Initial (2-byte packet number)
/// with one CRYPTO frame and 32 bytes of padding.
pub fn build_shared_quic_test_initial(version: u32, dcid: &[u8], packet_number: u64, crypto_offset: u64, crypto_data: &[u8]) -> Vec<u8> {
    build_initial_with_frames(version, dcid, &[], packet_number, &{
        let mut plaintext = Vec::new();
        append_varint(&mut plaintext, 0x06);
        append_varint(&mut plaintext, crypto_offset);
        append_varint(&mut plaintext, crypto_data.len() as u64);
        plaintext.extend_from_slice(crypto_data);
        plaintext.extend_from_slice(&[0u8; 32]);
        plaintext
    })
}

/// An Initial with the given source CID and plaintext frames.
pub fn build_initial_with_frames(version: u32, dcid: &[u8], scid: &[u8], packet_number: u64, plaintext: &[u8]) -> Vec<u8> {
    let keys = derive_shared_quic_initial_keys(version, dcid).expect("keys");
    const PN_LEN: usize = 2;
    let mut first = 0xc0 | (PN_LEN as u8 - 1);
    if version == SHARED_QUIC_VERSION2 {
        first |= 0x10;
    }
    let mut header = vec![first];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    append_varint(&mut header, 0);
    append_varint(&mut header, (PN_LEN + plaintext.len() + 16) as u64);
    let pn_offset = header.len();
    let mut aad = header;
    aad.extend_from_slice(&[(packet_number >> 8) as u8, packet_number as u8]);
    let mut nonce = keys.iv.clone();
    let encoded = packet_number.to_be_bytes();
    let base = nonce.len() - 8;
    for (i, b) in encoded.iter().enumerate() {
        nonce[base + i] ^= b;
    }
    let aead = Aes128Gcm::new_from_slice(&keys.key).expect("key");
    let ciphertext = aead.encrypt(aes_gcm::Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad }).expect("seal");
    let mut packet = aad;
    packet.extend_from_slice(&ciphertext);
    let hp = Aes128::new_from_slice(&keys.hp).expect("hp key");
    let mut mask = aes::Block::clone_from_slice(&packet[pn_offset + 4..pn_offset + 20]);
    hp.encrypt_block(&mut mask);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..PN_LEN {
        packet[pn_offset + i] ^= mask[i + 1];
    }
    packet
}
