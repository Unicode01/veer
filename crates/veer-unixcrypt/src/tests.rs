//! Port of internal/unixcrypt/crypt_test.go and yescrypt_vectors_test.go,
//! plus bcrypt vectors generated with golang.org/x/crypto/bcrypt v0.57.0.

use super::*;
use crate::yescrypt::{decode64_bytes, decode_yescrypt_setting, encode64_bytes, yescrypt_kdf, YescryptParams, YESCRYPT_RW_DEFAULTS};

struct CryptVector {
    password: Vec<u8>,
    hash: &'static str,
}

fn v(password: &str, hash: &'static str) -> CryptVector {
    CryptVector { password: password.as_bytes().to_vec(), hash }
}

/// Vectors produced by libxcrypt (crypt(3) on Debian 12) and OpenSSL 3
/// (`openssl passwd -1/-5/-6`); the sha-crypt ones include the examples of
/// Drepper's specification.
fn known_vectors() -> Vec<CryptVector> {
    vec![
        v("Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"),
        v("Hello world!", "$6$saltstringsaltst$e.3mR68CqZEpesEX1HlFZT6sEanSOjM/b5UoDyDo00a8syek2cJldMjrbtKP86.FJvzluVR7nc3DNzelAwTxj."),
        v("Hello world!", "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5"),
        v("Hello world!", "$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA"),
        v("Hello world!", "$1$saltstri$YMyguxXMBpd2TEZ.vS/3q1"),
        v("abc", "$1$$j0yT3c/2mYPQF09fpvPLb0"),
    ]
}

/// yescryptVectors were produced by libxcrypt's crypt(3) (Perl's crypt on
/// Debian 12). They cover the distribution default j9T (N=4096, r=32, which
/// takes the prehash path), cheaper settings without the prehash, p and t
/// parameters, the WORM and classic flavors, an empty, a 200-byte and a UTF-8
/// password. The jD5.7 one is also in yescrypt's own TESTS-OK.
fn yescrypt_vectors() -> Vec<CryptVector> {
    vec![
        v("pleaseletmein", "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$iofk68xbXBoXKsxTyMBCh2qkQuzQZ2Zik521F9TsTq6"),
        v("", "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$0VoQRSq3WjXDU.r5dyEx3bs9lIvBVufPNCNqODXmIC8"),
        v("correct horse battery staple", "$y$j9T$3aXl0WCPDhZ7JZFH/NqW9/$BZAVK.lZG0l964HSxN81UVRTK8AHPAP.lyU6Norjhs5"),
        v("Hello world!", "$y$j75$saltsaltsaltsaltsalt..$yV5eLO3gNlU9v6pzxkwgPk44iniP5.vzmlDY/bGIA53"),
        v("Hello world!", "$y$jC5$abcdefghijklmnopqrstu.$d3cxKwE4Qtw2lW7SPh9H5dfNVkL8esiffyRRyMoFN32"),
        v("p and t", "$y$j750..$LdJMENpBABJJ3hIHjB1Bi.$BSfWHJoaYt095OBoFY4LOTMd9CrEolPG8eQkRl3DEsD"),
        v("time only", "$y$j75//$LdJMENpBABJJ3hIHjB1Bi.$g/aGu275MzUjvgKo5NnD6R8SH.5Z92hZwNjdQIAMbM7"),
        v("pleaseletmein", "$y$jD5.7$LdJMENpBABJJ3hIHjB1Bi.$HboGM6qPrsK.StKYGt6KErmUYtioHreJd98oIugoNB6"),
        v("worm flavor", "$y$/75$LdJMENpBABJJ3hIHjB1Bi.$0GdrZWYpx2q1r0DHQCKHZyOreABf.1yRHZVT4h/.1q2"),
        v("classic flavor", "$y$.75$LdJMENpBABJJ3hIHjB1Bi.$MmEjYRC.u/aHxZMzHqlrJnVkE4rgsEpoRPylsgUUUZ1"),
        v("\u{5bc6}\u{7801}-utf8", "$y$j9T$q/VRxRA2hIHjB1Bi7ue6m0$CkcFrHGm1R/MvR36.wrgStFrwdZmseDPvGD.6EgZZr/"),
        CryptVector { password: vec![b'a'; 200], hash: "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$V4ewTPl5uPMV37aPFVg.L3lHqc/xCDtZyGZ2UVNFtL7" },
        v("r1", "$y$j7/$LdJMENpBABJJ3hIHjB1Bi.$ARbOhE1kpIhhkDBEwe6zatNKwt3reiEJ5fRYMU/COZ6"),
    ]
}

/// Generated with golang.org/x/crypto/bcrypt v0.57.0 (GenerateFromPassword;
/// the 73- and 100-byte ones from the 72-byte prefix, which bcrypt keys on).
fn bcrypt_vectors() -> Vec<CryptVector> {
    vec![
        v("", "$2a$04$/FdwWvXGPsE.8Fb89q9iaeii.xk55J4jvYYBa/rf9O3KdYN465OEa"),
        v("router-secret", "$2a$05$pdTejlbqb/VClJ8zEQa57e4WekU4tsUjJxqSL/yKe7Oy/Cm2b4Qf2"),
        CryptVector { password: vec![b'a'; 71], hash: "$2a$04$SBVDmNKfPaBON/uPKyFOIenOiDsYEK/ocdr9FzMg46PUdRPFE9NiG" },
        CryptVector { password: vec![b'a'; 72], hash: "$2a$05$Owl5H22tDuTAvMRGmbCN6etQCSPG/v1DFFnUzE4396DfG0oZUas4K" },
        CryptVector { password: vec![b'a'; 73], hash: "$2a$04$.AnpYyl6VMqFeUE1.8nYWuc2FtwfIu7JBvCh/utUejB7UqEesZ9Hu" },
        CryptVector { password: vec![b'b'; 100], hash: "$2a$05$XTkUy/69Hy2F.JIlT4kuuulqGE.alHXHOEmuyntmgi6l8pQvlPqG." },
        v("\u{5bc6}\u{7801}", "$2a$04$rEi9JXStSc1cNl4cb3tHgOxMKN6SrPiSjYbw9rwf0kf4GdSBiWsgW"),
    ]
}

#[test]
fn verify_known_vectors() {
    let mut vectors = known_vectors();
    vectors.extend(yescrypt_vectors());
    for vector in vectors {
        assert_eq!(verify_bytes(vector.hash.as_bytes(), &vector.password), Ok(()), "Verify({:?}) want match", vector.hash);
        let mut wrong = vector.password.clone();
        wrong.push(b'x');
        assert_eq!(verify_bytes(vector.hash.as_bytes(), &wrong), Err(ERR_MISMATCH), "Verify({:?}, wrong password)", vector.hash);
    }
}

#[test]
fn verify_bcrypt() {
    for vector in bcrypt_vectors() {
        for prefix in ["$2a$", "$2b$", "$2y$"] {
            let h = format!("{prefix}{}", &vector.hash[4..]);
            assert_eq!(scheme(&h), "bcrypt");
            assert_eq!(verify_bytes(h.as_bytes(), &vector.password), Ok(()), "Verify({h})");
            let mut wrong = vector.password.clone();
            if wrong.len() < 72 {
                wrong.push(b'x');
            } else {
                // Only the first 72 bytes count: change one of them.
                wrong[0] ^= 1;
            }
            assert_eq!(verify_bytes(h.as_bytes(), &wrong), Err(ERR_MISMATCH), "Verify({h}, wrong)");
        }
    }
    // Bytes past the 72nd do not count, as in Go.
    let long = bcrypt_vectors().remove(5);
    let mut longer = long.password.clone();
    longer.extend_from_slice(b"anything");
    assert_eq!(verify_bytes(long.hash.as_bytes(), &longer), Ok(()));
    // A published $2b$ vector (OpenBSD regress).
    assert_eq!(verify("$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"), Ok(()));
}

#[test]
fn verify_rejects_unsupported_and_malformed() {
    for hash in [
        "",
        "x",
        "*",
        "!",
        "!$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
        "abJnggxhB/yWI", // traditional DES
        "$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D",
        "$gy$j9T$salt$hash",
        "$sha1$40000$jtNX3nZ2$hBNaIXkt4wBI2o5rsi8KejSjNqIq",
    ] {
        assert_eq!(verify(hash, "password"), Err(ERR_UNSUPPORTED), "Verify({hash:?})");
    }
    for hash in ["$y$", "$y$j9T", "$y$j9T$", "$y$j9T$!!$abc", "$y$~9T$salt$hash", "$5$rounds=abc$salt$hash", "$2b$05$tooshort"] {
        let err = verify(hash, "password");
        assert!(matches!(err, Err(ERR_MALFORMED) | Err(ERR_MISMATCH)), "Verify({hash:?}) = {err:?}, want ErrMalformed or ErrMismatch");
    }
    // Parameters beyond the limits are refused instead of computed.
    for hash in [
        "$6$rounds=999999999$saltstring$abc",
        "$y$jMT$LdJMENpBABJJ3hIHjB1Bi.$abc", // N = 2^25, r = 32: 128 GiB
    ] {
        assert_eq!(verify(hash, "password"), Err(ERR_UNSUPPORTED), "Verify({hash:?})");
    }
}

#[test]
fn verify_bcrypt_error_classes() {
    // A cost outside 4..31 is InvalidCostError: unsupported.
    assert_eq!(verify("$2b$03$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"), Err(ERR_UNSUPPORTED));
    assert_eq!(verify("$2b$32$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"), Err(ERR_UNSUPPORTED));
    // Unparsable cost digits and a salt outside the alphabet are malformed.
    assert_eq!(verify("$2b$x5$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"), Err(ERR_MALFORMED));
    assert_eq!(verify("$2b$05$CCCCCCCCCC!CCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW", "U*U"), Err(ERR_MALFORMED));
    // Go compares only the first 31 hash characters.
    assert_eq!(verify("$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeWextra", "U*U"), Ok(()));
}

#[test]
fn verify_treats_overlong_password_as_mismatch() {
    let long = vec![b'a'; MAX_PASSWORD_BYTES + 1];
    assert_eq!(verify_bytes(known_vectors()[0].hash.as_bytes(), &long), Err(ERR_MISMATCH));
}

/// Classic scrypt is yescrypt with no flags, so the salsa20/8 BlockMix, SMix
/// and PBKDF2 plumbing can be checked against an independent scrypt.
#[test]
fn yescrypt_classic_mode_matches_scrypt() {
    for (password, salt, n, r, p) in [
        ("", "", 16u64, 1u32, 1u32),
        ("password", "NaCl", 1024, 8, 16),
        ("pleaseletmein", "SodiumChloride", 16384, 8, 1),
        ("veer", "salt", 64, 3, 2),
    ] {
        let params = scrypt::Params::new(n.trailing_zeros() as u8, r, p, 64).unwrap();
        let mut want = [0u8; 64];
        scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut want).unwrap();
        let got = yescrypt_kdf(password.as_bytes(), salt.as_bytes(), YescryptParams { n, r, p, ..Default::default() }, 64).unwrap();
        assert_eq!(got, want.to_vec(), "classic yescrypt({password:?}, {salt:?}, N={n} r={r} p={p})");
    }
}

#[test]
fn yescrypt_setting_encoding() {
    let (params, rest) = decode_yescrypt_setting(b"$y$j9T$saltpart$hashpart").unwrap();
    assert_eq!(params, YescryptParams { flags: YESCRYPT_RW_DEFAULTS, n: 4096, r: 32, p: 1, t: 0 });
    assert_eq!(rest, b"saltpart$hashpart");
    // "jD5.7": D is 15, so N_log2 = 16; r = 8 ('5' = 7, +1); have = 1
    // ('.' = 0, +1) so p follows: '7' = 9, +2 = 11.
    let (params, _) = decode_yescrypt_setting(b"$y$jD5.7$x").unwrap();
    assert_eq!((params.n, params.r, params.p), (1 << 16, 8, 11));
    let salt = decode64_bytes(b"LdJMENpBABJJ3hIHjB1Bi.", 64).unwrap();
    let mut out = Vec::new();
    encode64_bytes(&mut out, &salt);
    assert_eq!(out, b"LdJMENpBABJJ3hIHjB1Bi.");
}
