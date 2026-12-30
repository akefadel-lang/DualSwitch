
//! X25519 key agreement for DualSwitch, mirroring `dp_handshake.py`.
//! Peer identity must be authenticated separately.
//!
//! Performs an ephemeral Diffie-Hellman exchange over Curve25519 and
//! derives `enc_key`, `hmac_key_a`, `hmac_key_b` via HKDF-SHA256, using
//! the same info string as the Python/Go/C implementations so the
//! derived keys are identical given the same shared secret.

use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use std::fmt;
use x25519_dalek::{EphemeralSecret, PublicKey};

const HKDF_INFO: &[u8] = b"doublepulse-handshake-v1";
const HKDF_OUTPUT_LEN: usize = 96; // 32 enc_key + 32 hmac_key_a + 32 hmac_key_b

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// There is no pending exchange, or the previous one was already consumed.
    NotStarted,
    /// X25519 produced an all-zero shared secret.
    NonContributoryPeer,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotStarted => "no pending handshake",
            Self::NonContributoryPeer => "peer key rejected by X25519 contributory check",
        })
    }
}

impl std::error::Error for HandshakeError {}

#[derive(Clone)]
pub struct HandshakeKeys {
    pub enc_key: [u8; 32],
    pub hmac_key_a: [u8; 32],
    pub hmac_key_b: [u8; 32],
}

impl fmt::Debug for HandshakeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandshakeKeys { [REDACTED] }")
    }
}

fn derive_keys(shared_secret: &[u8]) -> HandshakeKeys {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; HKDF_OUTPUT_LEN];
    hk.expand(HKDF_INFO, &mut okm)
        .expect("96 bytes is a valid HKDF-SHA256 output length");

    let mut enc_key = [0u8; 32];
    let mut hmac_key_a = [0u8; 32];
    let mut hmac_key_b = [0u8; 32];
    enc_key.copy_from_slice(&okm[0..32]);
    hmac_key_a.copy_from_slice(&okm[32..64]);
    hmac_key_b.copy_from_slice(&okm[64..96]);

    HandshakeKeys { enc_key, hmac_key_a, hmac_key_b }
}

/// One side of the X25519 handshake (e.g. the client).
///
/// ```
/// use doublepulse::{HandshakeError, HandshakeInitiator};
///
/// let initiator = HandshakeInitiator::new();
/// let peer = HandshakeInitiator::new();
/// let public = initiator.public_bytes();
/// let keys = initiator.complete(&peer.public_bytes())?;
/// let peer_keys = peer.complete(&public)?;
/// assert!(keys.enc_key == peer_keys.enc_key);
/// # Ok::<(), HandshakeError>(())
/// ```
pub struct HandshakeInitiator {
    private_key: EphemeralSecret,
    public_key: PublicKey,
}

impl HandshakeInitiator {
    pub fn new() -> Self {
        let private_key = EphemeralSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&private_key);
        Self { private_key, public_key }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public_key.to_bytes()
    }

    /// Consumes the ephemeral secret on both success and failure.
    /// Returns `NonContributoryPeer` before key derivation for an all-zero result.
    pub fn complete(self, peer_public_bytes: &[u8; 32]) -> Result<HandshakeKeys, HandshakeError> {
        let peer_public = PublicKey::from(*peer_public_bytes);
        let shared_secret = self.private_key.diffie_hellman(&peer_public);
        if !shared_secret.was_contributory() {
            return Err(HandshakeError::NonContributoryPeer);
        }
        Ok(derive_keys(shared_secret.as_bytes()))
    }
}

impl Default for HandshakeInitiator {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience helper that simulates both sides of a handshake locally
/// (useful for tests/benchmarks). Returns (client_keys, server_keys);
/// both should be identical since they're derived from the same shared
/// secret. In a real deployment the two sides run on different machines
/// and exchange only their public bytes over the wire.
pub fn perform_handshake() -> Result<(HandshakeKeys, HandshakeKeys), HandshakeError> {
    let client = HandshakeInitiator::new();
    let server = HandshakeInitiator::new();

    let client_pub = client.public_bytes();
    let server_pub = server.public_bytes();

    let client_keys = client.complete(&server_pub)?;
    let server_keys = server.complete(&client_pub)?;

    Ok((client_keys, server_keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn both_sides_agree_on_all_three_keys() -> Result<(), HandshakeError> {
        let (client, server) = perform_handshake()?;
        assert!(client.enc_key == server.enc_key);
        assert!(client.hmac_key_a == server.hmac_key_a);
        assert!(client.hmac_key_b == server.hmac_key_b);
        Ok(())
    }

    #[test]
    fn rejects_non_contributory_peer() {
        let result = HandshakeInitiator::new().complete(&[0; 32]);
        assert_eq!(result.unwrap_err(), HandshakeError::NonContributoryPeer);
    }

    #[test]
    fn key_order_and_hkdf_match_python() {
        // SHA-256 of the Python HKDF output for 32 synthetic 0x2a bytes.
        let keys = derive_keys(&[0x2a; 32]);
        let digest = Sha256::new()
            .chain_update(keys.enc_key)
            .chain_update(keys.hmac_key_a)
            .chain_update(keys.hmac_key_b)
            .finalize();
        assert_eq!(
            format!("{digest:x}"),
            "76f3bc4ce1c850e2c9ba5b8dfd455a96a43bdc1dff00d28baf85bdc7c7562344"
        );
    }

    #[test]
    fn debug_output_redacts_keys() {
        let keys = derive_keys(&[0x2a; 32]);
        assert_eq!(format!("{keys:?}"), "HandshakeKeys { [REDACTED] }");
    }
}

