//! shared_proxy_quic_test.go (the Initial parser parts).

use super::tests_support::*;
use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// TestSharedQUICInitialKeysMatchRFCVectors (RFC 9001 A.1, RFC 9369 A.1).
#[test]
fn initial_keys_match_rfc_vectors() {
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let cases = [
        (SHARED_QUIC_VERSION1, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"),
        (SHARED_QUIC_VERSION2, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"),
    ];
    for (version, key, iv, hp) in cases {
        let keys = derive_shared_quic_initial_keys(version, &dcid).unwrap();
        assert_eq!(hex(&keys.key), key);
        assert_eq!(hex(&keys.iv), iv);
        assert_eq!(hex(&keys.hp), hp);
    }
    assert_eq!(format!("{:#}", derive_shared_quic_initial_keys(7, &dcid).unwrap_err()), "unsupported QUIC version 0x00000007");
}

// TestSharedQUICInitialReassemblesFragmentedClientHello.
#[test]
fn reassembles_fragmented_client_hello() {
    let hello = build_shared_quic_test_client_hello("fragmented.example.test");
    let dcid = b"12345678";
    let split = hello.len() / 2;
    let second = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 1, split as u64, &hello[split..]);
    let first = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 0, 0, &hello[..split]);
    let mut acc = new_shared_quic_crypto_accumulator();
    assert_eq!(acc.feed(&second).unwrap(), (Vec::new(), false));
    assert_eq!(acc.feed(&first).unwrap(), (b"fragmented.example.test".to_vec(), true));
}

// TestSharedQUICInitialReassemblesCoalescedClientHello.
#[test]
fn reassembles_coalesced_client_hello() {
    let hello = build_shared_quic_test_client_hello("coalesced.example.test");
    let dcid = b"12345678";
    let split = hello.len() / 2;
    let mut datagram = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 0, 0, &hello[..split]);
    datagram.extend(build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 1, split as u64, &hello[split..]));
    assert_eq!(new_shared_quic_crypto_accumulator().feed(&datagram).unwrap(), (b"coalesced.example.test".to_vec(), true));
}

// TestSharedQUICInitialSupportsVersion2.
#[test]
fn supports_version2() {
    let hello = build_shared_quic_test_client_hello("v2.example.test");
    let packet = build_shared_quic_test_initial(SHARED_QUIC_VERSION2, b"abcdefgh", 7, 0, &hello);
    assert_eq!(new_shared_quic_crypto_accumulator().feed(&packet).unwrap(), (b"v2.example.test".to_vec(), true));
}

// TestSharedQUICInitialRejectsConflictingCrypto.
#[test]
fn rejects_conflicting_crypto() {
    let hello = build_shared_quic_test_client_hello("conflict.example.test");
    let dcid = b"12345678";
    let first = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 0, 0, &hello[..24]);
    let mut overlap = hello[12..36].to_vec();
    overlap[0] ^= 0xff;
    let second = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, dcid, 1, 12, &overlap);
    let mut acc = new_shared_quic_crypto_accumulator();
    acc.feed(&first).unwrap();
    assert_eq!(format!("{:#}", acc.feed(&second).unwrap_err()), "QUIC ClientHello contains conflicting CRYPTO data");
}

// TestSharedQUICInitialEnforcesCryptoLimit.
#[test]
fn enforces_crypto_limit() {
    let packet = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"12345678", 0, SHARED_QUIC_MAX_CRYPTO_BYTES, &[1]);
    assert_eq!(format!("{:#}", new_shared_quic_crypto_accumulator().feed(&packet).unwrap_err()), "QUIC ClientHello exceeds the reassembly limit");
}

#[test]
fn tampered_packets_fail_authentication() {
    let hello = build_shared_quic_test_client_hello("x.test");
    let mut packet = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"12345678", 0, 0, &hello);
    let last = packet.len() - 1;
    packet[last] ^= 1;
    assert_eq!(format!("{:#}", new_shared_quic_crypto_accumulator().feed(&packet).unwrap_err()), "decrypt QUIC Initial: cipher: message authentication failed");
}

#[test]
fn packet_numbers_decode_like_rfc9000() {
    // RFC 9000 A.3: largest 0xa82f30ea, truncated 0x9b32 (16 bits).
    assert_eq!(decode_shared_quic_packet_number(0xa82f30ea, 0x9b32, 2), 0xa82f9b32);
    assert_eq!(decode_shared_quic_packet_number(-1, 0, 1), 0);
}

/// A ClientHello in any number of pieces, in any order, some of them twice,
/// gives the name it holds; damaged frames give none it does not hold.
#[test]
fn random_initials() {
    veer_plugin::testing::fuzz::run("quic_initials", 1_500, |fuzz| {
        let hello = build_shared_quic_test_client_hello("random.example.test");
        let mut at = 0;
        let mut pieces: Vec<(u64, &[u8])> = Vec::new();
        for piece in fuzz.pieces(&hello) {
            pieces.push((at, piece));
            at += piece.len() as u64;
        }
        for i in (1..pieces.len()).rev() {
            pieces.swap(i, fuzz.below(i + 1));
        }
        if fuzz.one_in(2) {
            pieces.push(pieces[fuzz.below(pieces.len())]);
        }
        let mut crypto = new_shared_quic_crypto_accumulator();
        let mut name = None;
        for (number, (offset, piece)) in pieces.iter().enumerate() {
            let datagram = build_shared_quic_test_initial(SHARED_QUIC_VERSION1, b"randomid", number as u64, *offset, piece);
            if let (found, true) = crypto.feed(&datagram).unwrap() {
                name.get_or_insert(found);
            }
        }
        if pieces.len() <= SHARED_QUIC_MAX_CRYPTO_SEGMENTS {
            assert_eq!(name.as_deref(), Some(&b"random.example.test"[..]));
        }

        // The frames are the attacker's: whoever sends an Initial knows its keys.
        let mut frames = vec![0x01, 0x02, 0x05, 0x00, 0x01, 0x02, 0x00, 0x00];
        for (offset, piece) in pieces.iter().take(4) {
            frames.push(0x06);
            append_varint(&mut frames, *offset);
            append_varint(&mut frames, piece.len() as u64);
            frames.extend_from_slice(piece);
        }
        let mut frames = fuzz.damaged(&frames);
        // A sender pads what is too short for the header protection.
        frames.resize(frames.len().max(4), 0);
        let mut datagram = build_initial_with_frames(SHARED_QUIC_VERSION2, b"randomid", b"src", 0, &frames);
        if fuzz.one_in(3) {
            datagram = fuzz.damaged(&datagram);
        }
        let mut crypto = new_shared_quic_crypto_accumulator();
        if let Ok((name, true)) = crypto.feed(&datagram) {
            assert!(!name.is_empty() && name.len() <= frames.len());
        }
        assert!(crypto.stored_bytes <= SHARED_QUIC_MAX_CRYPTO_BYTES as usize && crypto.segments.len() <= SHARED_QUIC_MAX_CRYPTO_SEGMENTS);
    });
}
