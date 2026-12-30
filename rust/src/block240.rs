//! Standalone DualSwitch v6 fixed 240-byte payload profile.

use crate::fast_verify::{FastVerifier, VerifyOutcome};
use crate::packet::{build_doublepulse_at, ALGO_SUITE, PACKET_LEN, VERSION};
use crate::replay_window::ReplayWindow;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

pub const BLOCK240_PROFILE_VERSION: u16 = 1;
pub const BLOCK240_PAYLOAD_LEN: usize = 240;
pub const BLOCK240_AAD_LEN: usize = 56;
const AAD_MAGIC: &[u8; 8] = b"DP6B240\0";

#[derive(Debug, Clone)]
pub struct Block240SessionConfig {
    pub sender_id: u64,
    pub receiver_id: u64,
    pub session_id: u64,
    pub aad_flags: u16,
    pub nonce_prefix: [u8; 4],
    pub encryption_key: [u8; 32],
    pub hmac_key_a: [u8; 32],
    pub hmac_key_b: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block240ReceiveStatus {
    Accepted,
    BadLength,
    PrefilterRejected,
    GcmFailed,
    Replay,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block240ReceiveResult {
    pub status: Block240ReceiveStatus,
    pub reason: String,
    pub prefilter_outcome: VerifyOutcome,
    pub payload: Option<Vec<u8>>,
}

pub fn block240_nonce(config: &Block240SessionConfig, sequence: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(&config.nonce_prefix);
    nonce[4..].copy_from_slice(&sequence.to_le_bytes());
    nonce
}

pub fn block240_aad(
    config: &Block240SessionConfig,
    sequence: u64,
    timestamp: u64,
) -> [u8; BLOCK240_AAD_LEN] {
    let mut aad = [0u8; BLOCK240_AAD_LEN];
    aad[0..8].copy_from_slice(AAD_MAGIC);
    aad[8..10].copy_from_slice(&BLOCK240_PROFILE_VERSION.to_le_bytes());
    aad[10..12].copy_from_slice(&config.aad_flags.to_le_bytes());
    aad[12..20].copy_from_slice(&config.sender_id.to_le_bytes());
    aad[20..28].copy_from_slice(&config.receiver_id.to_le_bytes());
    aad[28..36].copy_from_slice(&config.session_id.to_le_bytes());
    aad[36..44].copy_from_slice(&sequence.to_le_bytes());
    aad[44..52].copy_from_slice(&timestamp.to_le_bytes());
    aad[52] = VERSION;
    aad[53] = ALGO_SUITE;
    aad
}

pub fn build_block240_packet(
    config: &Block240SessionConfig,
    sequence: u64,
    timestamp: u64,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if sequence == 0 {
        return Err("sequence zero is reserved".into());
    }
    if payload.len() != BLOCK240_PAYLOAD_LEN {
        return Err("payload must be exactly 240 bytes".into());
    }
    let cipher = Aes256Gcm::new_from_slice(&config.encryption_key).map_err(|e| e.to_string())?;
    let nonce_bytes = block240_nonce(config, sequence);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = block240_aad(config, sequence, timestamp);
    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: payload, aad: &aad })
        .map_err(|e| e.to_string())?;
    if ciphertext.len() != 256 {
        return Err("unexpected fixed-block ciphertext length".into());
    }
    build_doublepulse_at(
        sequence,
        timestamp,
        &ciphertext,
        &config.hmac_key_a,
        &config.hmac_key_b,
        VERSION,
        ALGO_SUITE,
    )
    .map_err(|e| format!("packet build failed: {e:?}"))
}

/// Mirrors Block240Receiver for the build/encrypt direction: its cipher is
/// constructed once from the session key and reused for every packet,
/// instead of an Aes256Gcm::new_from_slice() allocation per call. Use one
/// per worker/session shard on the build side of a throughput benchmark,
/// exactly like Block240Receiver. build_block240_packet() above is
/// unchanged and remains the simplest entry point for one-off builds
/// (tests, interop, demos) where per-call setup cost doesn't matter.
pub struct Block240Sender {
    config: Block240SessionConfig,
    cipher: Aes256Gcm,
}

impl Block240Sender {
    pub fn new(config: Block240SessionConfig) -> Self {
        let cipher = Aes256Gcm::new_from_slice(&config.encryption_key)
            .expect("encryption_key is always a valid 32-byte AES-256 key");
        Self { config, cipher }
    }

    pub fn build(&self, sequence: u64, timestamp: u64, payload: &[u8]) -> Result<Vec<u8>, String> {
        if sequence == 0 {
            return Err("sequence zero is reserved".into());
        }
        if payload.len() != BLOCK240_PAYLOAD_LEN {
            return Err("payload must be exactly 240 bytes".into());
        }
        let nonce_bytes = block240_nonce(&self.config, sequence);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = block240_aad(&self.config, sequence, timestamp);
        let ciphertext = self
            .cipher
            .encrypt(nonce, Payload { msg: payload, aad: &aad })
            .map_err(|e| e.to_string())?;
        if ciphertext.len() != 256 {
            return Err("unexpected fixed-block ciphertext length".into());
        }
        build_doublepulse_at(
            sequence,
            timestamp,
            &ciphertext,
            &self.config.hmac_key_a,
            &self.config.hmac_key_b,
            VERSION,
            ALGO_SUITE,
        )
        .map_err(|e| format!("packet build failed: {e:?}"))
    }
}

pub struct Block240Receiver {
    config: Block240SessionConfig,
    prefilter: FastVerifier,
    // Constructed once from this receiver's fixed session key and reused
    // for every receive() call. The original code called
    // Aes256Gcm::new_from_slice() (AES key schedule expansion + GHASH
    // subkey/table setup, a heap allocation) on every single packet;
    // under concurrent load that repeated setup, multiplied across every
    // worker thread, is the dominant reason multi-thread throughput
    // stopped scaling. Reusing one cipher instance is safe for
    // concurrent calls from multiple threads on the same receiver:
    // Aead::encrypt/decrypt take &self, not &mut self, and Aes256Gcm
    // holds no interior mutability, so the compiler enforces Sync here
    // rather than this being a documentation-only claim like it would be
    // in C or Go.
    cipher: Aes256Gcm,
    replay: ReplayWindow,
}

impl Block240Receiver {
    pub fn new(config: Block240SessionConfig) -> Self {
        let prefilter = FastVerifier::new(&config.hmac_key_a, &config.hmac_key_b);
        let cipher = Aes256Gcm::new_from_slice(&config.encryption_key)
            .expect("encryption_key is always a valid 32-byte AES-256 key");
        Self { config, prefilter, cipher, replay: ReplayWindow::new(4096) }
    }

    pub fn receive(&self, raw: &[u8]) -> Block240ReceiveResult {
        self.receive_inner(raw, false)
    }

    /// Lock-free replay fast path for a receiver permanently owned by one worker.
    pub fn receive_owned(&mut self, raw: &[u8]) -> Block240ReceiveResult {
        self.receive_inner_owned(raw)
    }

    fn prefilter_and_decrypt(&self, raw: &[u8]) -> Result<(VerifyOutcome, u64, Vec<u8>), Block240ReceiveResult> {
        if raw.len() != PACKET_LEN {
            return Err(Block240ReceiveResult {
                status: Block240ReceiveStatus::BadLength,
                reason: "bad packet length".into(),
                prefilter_outcome: VerifyOutcome::BadLength,
                payload: None,
            });
        }
        let (outcome, nonce_opt) = self.prefilter.verify_packet(raw);
        if outcome != VerifyOutcome::PrefilterValid {
            return Err(Block240ReceiveResult {
                status: Block240ReceiveStatus::PrefilterRejected,
                reason: "commitment prefilter rejected".into(),
                prefilter_outcome: outcome,
                payload: None,
            });
        }
        let sequence = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let timestamp = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if sequence == 0 || Some(sequence) != nonce_opt {
            return Err(Block240ReceiveResult {
                status: Block240ReceiveStatus::GcmFailed,
                reason: "reserved or inconsistent sequence".into(),
                prefilter_outcome: outcome,
                payload: None,
            });
        }
        let nonce_bytes = block240_nonce(&self.config, sequence);
        let aad = block240_aad(&self.config, sequence, timestamp);
        let payload = self.cipher.decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: &raw[18..18 + 256], aad: &aad },
        ).map_err(|_| Block240ReceiveResult {
            status: Block240ReceiveStatus::GcmFailed,
            reason: "AES-GCM authentication failed".into(),
            prefilter_outcome: outcome,
            payload: None,
        })?;
        if payload.len() != BLOCK240_PAYLOAD_LEN {
            return Err(Block240ReceiveResult {
                status: Block240ReceiveStatus::InternalError,
                reason: "unexpected payload length".into(),
                prefilter_outcome: outcome,
                payload: None,
            });
        }
        Ok((outcome, sequence, payload))
    }

    fn receive_inner(&self, raw: &[u8], _owned: bool) -> Block240ReceiveResult {
        let (outcome, sequence, payload) = match self.prefilter_and_decrypt(raw) {
            Ok(value) => value,
            Err(result) => return result,
        };
        if self.replay.commit(sequence) {
            return Block240ReceiveResult {
                status: Block240ReceiveStatus::Replay,
                reason: "replay or stale sequence detected after authentication".into(),
                prefilter_outcome: outcome,
                payload: None,
            };
        }
        Block240ReceiveResult {
            status: Block240ReceiveStatus::Accepted,
            reason: "Accepted".into(),
            prefilter_outcome: outcome,
            payload: Some(payload),
        }
    }

    fn receive_inner_owned(&mut self, raw: &[u8]) -> Block240ReceiveResult {
        let (outcome, sequence, payload) = match self.prefilter_and_decrypt(raw) {
            Ok(value) => value,
            Err(result) => return result,
        };
        if self.replay.commit_owned(sequence) {
            return Block240ReceiveResult {
                status: Block240ReceiveStatus::Replay,
                reason: "replay or stale sequence detected after authentication".into(),
                prefilter_outcome: outcome,
                payload: None,
            };
        }
        Block240ReceiveResult {
            status: Block240ReceiveStatus::Accepted,
            reason: "Accepted".into(),
            prefilter_outcome: outcome,
            payload: Some(payload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const SEQUENCE: u64 = 0x3132333435363738;
    const TIMESTAMP: u64 = 0x4142434445464748;
    const EXPECTED_SHA256: &str = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0";

    fn config() -> Block240SessionConfig {
        let mut encryption_key = [0u8; 32];
        let mut hmac_key_a = [0u8; 32];
        let mut hmac_key_b = [0u8; 32];
        for i in 0..32 {
            encryption_key[i] = i as u8;
            hmac_key_a[i] = (0x20 + i) as u8;
            hmac_key_b[i] = (0x40 + i) as u8;
        }
        Block240SessionConfig {
            sender_id: 0x0102030405060708,
            receiver_id: 0x1112131415161718,
            session_id: 0x2122232425262728,
            aad_flags: 0x3344,
            nonce_prefix: [0xa1, 0xb2, 0xc3, 0xd4],
            encryption_key,
            hmac_key_a,
            hmac_key_b,
        }
    }

    fn payload() -> Vec<u8> {
        (0..BLOCK240_PAYLOAD_LEN)
            .map(|i| ((i * 17 + 3) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn deterministic_vector_roundtrip_replay() {
        let cfg = config();
        let raw = build_block240_packet(&cfg, SEQUENCE, TIMESTAMP, &payload()).unwrap();
        let digest = Sha256::digest(&raw);
        assert_eq!(format!("{digest:x}"), EXPECTED_SHA256);
        let receiver = Block240Receiver::new(cfg);
        let accepted = receiver.receive(&raw);
        assert_eq!(accepted.status, Block240ReceiveStatus::Accepted);
        assert_eq!(accepted.payload.unwrap(), payload());
        assert_eq!(receiver.receive(&raw).status, Block240ReceiveStatus::Replay);
    }

    #[test]
    fn tamper_does_not_consume_sequence() {
        let cfg = config();
        let raw = build_block240_packet(&cfg, SEQUENCE, TIMESTAMP, &payload()).unwrap();
        let mut tampered = raw.clone();
        tampered[18 + 31] ^= 1;
        let receiver = Block240Receiver::new(cfg);
        assert_eq!(receiver.receive(&tampered).status, Block240ReceiveStatus::PrefilterRejected);
        assert_eq!(receiver.receive(&raw).status, Block240ReceiveStatus::Accepted);
    }

    #[test]
    fn context_binding_and_zero_sequence() {
        let cfg = config();
        let raw = build_block240_packet(&cfg, SEQUENCE, TIMESTAMP, &payload()).unwrap();
        let mut wrong = cfg.clone();
        wrong.receiver_id ^= 1;
        assert_eq!(Block240Receiver::new(wrong).receive(&raw).status, Block240ReceiveStatus::GcmFailed);
        assert!(build_block240_packet(&cfg, 0, TIMESTAMP, &payload()).is_err());
        assert!(build_block240_packet(&cfg, SEQUENCE, TIMESTAMP, &[0u8; 239]).is_err());
    }
}
