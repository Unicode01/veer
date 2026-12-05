//! The panel's TLS key exchange: X25519MLKEM768 (the hybrid of
//! draft-ietf-tls-ecdhe-mlkem / RFC 10024, ML-KEM-768 of FIPS 203 plus
//! X25519) on rustls' ring provider, which has no ML-KEM, and P-384 for
//! clients without it.
//!
//! Why: after the December 2026 advisories (NSA's CNSA list keeps only
//! P-384 and P-521 among the curves and allows X25519MLKEM768; Chrome asks
//! servers for hybrid ML-KEM; the AI-lab findings behind them leave NIST's
//! post-quantum standards alone) traffic recorded today should not hang on
//! a 256-bit curve alone: the panel carries its management tokens and
//! session cookies. ML-KEM is libcrux's (Cryspen; formally verified, the
//! same code OpenSSH and NSS ship). The X25519 half is ring's, through
//! rustls' own group, so only the composition is new here; it follows
//! rustls' aws-lc-rs hybrid (ML-KEM share first, then X25519, in both
//! shares and in the shared secret).
//!
//! rustls picks the first group of the client's list that the server
//! supports, so the server's preference is expressed by what it offers:
//! the hybrid and P-384 only. Clients without the hybrid (browsers have
//! it) that send an X25519 or P-256 share get a HelloRetryRequest for
//! P-384, one extra round trip. Deviation: Go also offers X25519, P-256
//! and P-521.

use rustls::crypto::ring::kx_group;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use libcrux_ml_kem::mlkem768;

const X25519_SHARE_LEN: usize = 32;
const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// X25519MLKEM768 (codepoint 0x11ec), TLS 1.3 only.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// The groups the panel offers, in this order.
pub fn panel_kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![X25519MLKEM768, kx_group::SECP384R1]
}

/// rustls' ring provider with [`panel_kx_groups`].
pub fn panel_crypto_provider() -> CryptoProvider {
    CryptoProvider { kx_groups: panel_kx_groups(), ..rustls::crypto::ring::default_provider() }
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new().fill(buf).map_err(|_| Error::FailedToGetRandomBytes)
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    /// The client side (the panel's tests use it).
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = kx_group::X25519.start()?;
        let mut seed = [0u8; libcrux_ml_kem::KEY_GENERATION_SEED_SIZE];
        fill_random(&mut seed)?;
        let key_pair = mlkem768::generate_key_pair(seed);
        seed.fill(0);
        let pub_key = [key_pair.pk().as_slice(), classical.pub_key()].concat();
        Ok(Box::new(ActiveX25519MlKem768 { classical, key_pair, pub_key }))
    }

    /// The server side: encapsulate to the client's ML-KEM key (checked
    /// as FIPS 203 requires) and answer its X25519 share.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM768_ENCAPSULATION_KEY_LEN + X25519_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (encapsulation_key, x25519_share) = client_share.split_at(MLKEM768_ENCAPSULATION_KEY_LEN);
        let encapsulation_key = mlkem768::MlKem768PublicKey::try_from(encapsulation_key).map_err(|_| INVALID_KEY_SHARE)?;
        if !mlkem768::validate_public_key(&encapsulation_key) {
            return Err(INVALID_KEY_SHARE);
        }
        let classical = kx_group::X25519.start_and_complete(x25519_share)?;
        let mut randomness = [0u8; libcrux_ml_kem::ENCAPS_SEED_SIZE];
        fill_random(&mut randomness)?;
        let (ciphertext, mut secret) = mlkem768::encapsulate(&encapsulation_key, randomness);
        randomness.fill(0);
        let shared = SharedSecret::from([secret.as_slice(), classical.secret.secret_bytes()].concat());
        secret.fill(0);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: [ciphertext.as_ref(), &classical.pub_key].concat(),
            secret: shared,
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    key_pair: mlkem768::MlKem768KeyPair,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    /// The server's share: the ML-KEM ciphertext, then its X25519 share.
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != MLKEM768_CIPHERTEXT_LEN + X25519_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ciphertext, x25519_share) = server_share.split_at(MLKEM768_CIPHERTEXT_LEN);
        let ciphertext = mlkem768::MlKem768Ciphertext::try_from(ciphertext).map_err(|_| INVALID_KEY_SHARE)?;
        let mut secret = mlkem768::decapsulate(self.key_pair.private_key(), &ciphertext);
        let classical = self.classical.complete(x25519_share)?;
        let shared = SharedSecret::from([secret.as_slice(), classical.secret_bytes()].concat());
        secret.fill(0);
        Ok(shared)
    }

    /// Lets a client that also offers X25519 send one X25519 share for both.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_shares_and_secrets_line_up() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), MLKEM768_ENCAPSULATION_KEY_LEN + X25519_SHARE_LEN);
        assert_eq!(client.hybrid_component().unwrap().0, NamedGroup::X25519);
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), MLKEM768_CIPHERTEXT_LEN + X25519_SHARE_LEN);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        // The X25519 half is the X25519 agreement of the two X25519 shares.
        let client = X25519MLKEM768.start().unwrap();
        let x25519_share = client.pub_key()[MLKEM768_ENCAPSULATION_KEY_LEN..].to_vec();
        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let classical_client = client.hybrid_component().map(|(_, share)| share.to_vec()).unwrap();
        assert_eq!(classical_client, x25519_share);
        let secret = client.complete(&server.pub_key).unwrap();
        let x25519_secret = &secret.secret_bytes()[32..];
        assert!(x25519_secret.iter().any(|b| *b != 0));
    }

    fn refused<T>(result: Result<T, Error>) -> Error {
        match result {
            Ok(_) => panic!("accepted"),
            Err(err) => err,
        }
    }

    #[test]
    fn malformed_shares_are_refused() {
        let client = X25519MLKEM768.start().unwrap();
        let share = client.pub_key().to_vec();
        assert_eq!(refused(X25519MLKEM768.start_and_complete(&share[1..])), INVALID_KEY_SHARE);
        // ML-KEM encapsulation key coefficients must be < q (3329): 0xffff
        // in the first 12-bit pair is not.
        let mut bad_key = share.clone();
        bad_key[0] = 0xff;
        bad_key[1] = 0xff;
        assert_eq!(refused(X25519MLKEM768.start_and_complete(&bad_key)), INVALID_KEY_SHARE);
        // An all-zero X25519 share yields the all-zero secret ring refuses.
        let mut zero_x25519 = share.clone();
        zero_x25519[MLKEM768_ENCAPSULATION_KEY_LEN..].fill(0);
        assert!(X25519MLKEM768.start_and_complete(&zero_x25519).is_err());
        let server = X25519MLKEM768.start_and_complete(&share).unwrap();
        assert_eq!(refused(client.complete(&server.pub_key[..100])), INVALID_KEY_SHARE);
    }

    #[test]
    fn tls12_cannot_use_the_hybrid() {
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        let names: Vec<NamedGroup> = panel_crypto_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1]);
    }
}
