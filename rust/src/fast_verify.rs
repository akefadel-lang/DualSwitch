//! DualSwitch v6 commitment prefilter with post-authentication replay commit.

use crate::nonce_set::NonceSet;
use crate::packet::{
    packet_commitment_wire, pulse_message, unpack_packet, ALGO_SUITE, DOMAIN_A, DOMAIN_B,
    PACKET_LEN, VERSION,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub struct FastVerifier {
    base_a: HmacSha256,
    base_b: HmacSha256,
    committed_nonces: NonceSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyOutcome {
    PrefilterValid,
    ReplayDetected,
    HmacAFailed,
    HmacBFailed,
    BadLength,
    UnsupportedVersion,
    UnsupportedSuite,
    InternalError,
}

impl FastVerifier {
    pub fn new(hmac_key_a: &[u8], hmac_key_b: &[u8]) -> Self {
        Self {
            base_a: HmacSha256::new_from_slice(hmac_key_a).expect("any HMAC key length"),
            base_b: HmacSha256::new_from_slice(hmac_key_b).expect("any HMAC key length"),
            committed_nonces: NonceSet::new(),
        }
    }

    /// Commitment-HMAC prefilter only. Replay state remains unchanged.
    pub fn verify_packet(&self, pkt_bytes: &[u8]) -> (VerifyOutcome, Option<u64>) {
        if pkt_bytes.len() != PACKET_LEN {
            return (VerifyOutcome::BadLength, None);
        }
        let packet = match unpack_packet(pkt_bytes) {
            Ok(packet) => packet,
            Err(_) => return (VerifyOutcome::BadLength, None),
        };
        if packet.version != VERSION {
            return (VerifyOutcome::UnsupportedVersion, Some(packet.nonce));
        }
        if packet.algo_suite != ALGO_SUITE {
            return (VerifyOutcome::UnsupportedSuite, Some(packet.nonce));
        }
        let commitment = match packet_commitment_wire(pkt_bytes) {
            Ok(value) => value,
            Err(_) => return (VerifyOutcome::InternalError, Some(packet.nonce)),
        };

        let mut ha = self.base_a.clone();
        ha.update(&pulse_message(DOMAIN_A, &commitment, 0));
        if ha.verify_slice(&packet.hmac_a).is_err() {
            return (VerifyOutcome::HmacAFailed, Some(packet.nonce));
        }
        let mut hb = self.base_b.clone();
        hb.update(&pulse_message(DOMAIN_B, &commitment, 1));
        if hb.verify_slice(&packet.hmac_b).is_err() {
            return (VerifyOutcome::HmacBFailed, Some(packet.nonce));
        }
        (VerifyOutcome::PrefilterValid, Some(packet.nonce))
    }

    /// Returns true for replay, false when this call commits a new nonce.
    pub fn commit_nonce(&self, nonce: u64) -> bool {
        !self.committed_nonces.insert(nonce)
    }

    pub fn nonce_committed(&self, nonce: u64) -> bool {
        self.committed_nonces.contains(nonce)
    }
}
