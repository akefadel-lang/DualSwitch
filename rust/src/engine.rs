
//! Core engine: AES-256-GCM build/verify path, PBKDF2 key derivation,
//! nonce replay tracking, and handshake wiring. Mirrors `engine.py`.

use crate::fast_verify::FastVerifier;
use crate::handshake::{HandshakeError, HandshakeInitiator, HandshakeKeys};
use crate::nonce_set::NonceSet;
use crate::packet::{build_doublepulse_versioned, ALGO_SUITE, VERSION};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Returns a cached AES-256-GCM cipher for `key`, reusing `*slot` if its
/// key still matches, so repeated Engine::build()/verify() calls with the
/// same session key (the common case) don't pay an
/// Aes256Gcm::new_from_slice allocation on every call. Under concurrent
/// load that repeated allocation -- multiplied across every worker thread
/// -- is exactly the kind of shared-resource pressure that caps
/// throughput well below what the CPU could otherwise do.
///
/// An `RwLock` (not a plain `Mutex`) so that the common case -- many
/// threads calling with the *same* key -- only ever takes read locks and
/// can proceed genuinely in parallel; a write lock is only needed on the
/// rarer path where the key actually changed.
fn get_or_build_cipher(
    slot: &RwLock<Option<(Vec<u8>, Arc<Aes256Gcm>)>>,
    key: &[u8],
) -> Result<Arc<Aes256Gcm>, String> {
    if let Some((cached_key, cipher)) =
        slot.read().expect("cipher cache lock poisoned").as_ref()
    {
        if cached_key.as_slice() == key {
            return Ok(Arc::clone(cipher));
        }
    }
    let cipher = Arc::new(Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?);
    *slot.write().expect("cipher cache lock poisoned") = Some((key.to_vec(), Arc::clone(&cipher)));
    Ok(cipher)
}

/// Optional, opt-in Bloom filter for nonce replay tracking at very large
/// scale. NOT used by `FastVerifier`'s hot path (which uses a plain
/// `HashSet`, faster for typical session sizes) -- this exists purely as
/// a memory/scale trade for deployments tracking so many nonces a
/// `HashSet` would no longer fit comfortably in memory.
pub struct NonceBloomFilter {
    bits: Vec<u8>,
    mask: u64,
}

impl NonceBloomFilter {
    pub fn new(size_bits: u64) -> Self {
        assert!(size_bits.is_power_of_two(), "size_bits must be a power of 2");
        Self {
            bits: vec![0u8; (size_bits / 8) as usize],
            mask: size_bits - 1,
        }
    }

    fn hashes(&self, nonce: u64) -> (u64, u64) {
        let mut x = nonce;
        x = (x ^ (x >> 33)).wrapping_mul(0xFF51AFD7ED558CCD);
        x = (x ^ (x >> 33)).wrapping_mul(0xC4CEB9FE1A85EC53);
        let h1 = x ^ (x >> 33);
        let h2 = h1.wrapping_mul(0x9E3779B97F4A7C15);
        (h1 & self.mask, h2 & self.mask)
    }

    pub fn add(&mut self, nonce: u64) {
        let (i1, i2) = self.hashes(nonce);
        self.bits[(i1 >> 3) as usize] |= 1 << (i1 & 7);
        self.bits[(i2 >> 3) as usize] |= 1 << (i2 & 7);
    }

    pub fn might_contain(&self, nonce: u64) -> bool {
        let (i1, i2) = self.hashes(nonce);
        (self.bits[(i1 >> 3) as usize] & (1 << (i1 & 7)) != 0)
            && (self.bits[(i2 >> 3) as usize] & (1 << (i2 & 7)) != 0)
    }
}

pub struct Record {
    pub user_id: String,
    pub receiver_id: String,
}

pub struct Challenge {
    pub nonce: u64,
}

pub struct Bundle {
    pub nonce: u64,
    pub ciphertext: Vec<u8>,
    pub aad: Vec<u8>,
}

pub struct VerifyResult {
    pub accepted: bool,
    pub reason: String,
}

/// Concurrency: `used_nonces` is genuinely shared, per-call-mutated
/// state (replay detection only works if every caller agrees on "have I
/// seen this nonce before", regardless of which thread asked), so it's
/// a `NonceSet` -- same reasoning as `FastVerifier::committed_nonces` in
/// `fast_verify.rs`. `NonceSet` shards its locking internally (see
/// `nonce_set.rs`) rather than using one `Mutex` for the whole set, so
/// this remains just as correct under concurrent `verify()` calls while
/// reducing how often unrelated threads block on each other. This lets
/// `verify()` take `&self` (matching
/// `build()`, which was already `&self`), so `Engine` can be shared as
/// `Arc<Engine>` across threads for the build/verify path. Note this
/// does NOT cover `challenge()` or `handshake_start()`/`handshake_finish()`,
/// which still take `&mut self` -- a handshake is inherently a one-time
/// sequential exchange per session, not something meant to run
/// concurrently, so no attempt is made to make those thread-shareable.
pub struct Engine {
    pub used_nonces: NonceSet,
    pub nonce_counter: u16,
    /// None by default; see `NonceBloomFilter` docs.
    pub bloom_filter: Option<NonceBloomFilter>,
    /// Populated after `handshake_finish()`.
    pub fast_verifier: Option<FastVerifier>,
    handshake_initiator: Option<HandshakeInitiator>,
    // Caches the AES-256-GCM cipher for the most recently used key on
    // each direction (kept separate since build() and verify() could in
    // principle be called with different keys on the same Engine). See
    // get_or_build_cipher above.
    build_cipher: RwLock<Option<(Vec<u8>, Arc<Aes256Gcm>)>>,
    verify_cipher: RwLock<Option<(Vec<u8>, Arc<Aes256Gcm>)>>,
}

impl Engine {
    pub fn new() -> Self {
        Self {
            used_nonces: NonceSet::new(),
            nonce_counter: 0,
            bloom_filter: None,
            fast_verifier: None,
            handshake_initiator: None,
            build_cipher: RwLock::new(None),
            verify_cipher: RwLock::new(None),
        }
    }

    pub fn enroll(&self, user_id: &str, _pw: &str, receiver_id: &str, _salt: &[u8]) -> Record {
        Record { user_id: user_id.to_string(), receiver_id: receiver_id.to_string() }
    }

    /// Begin an X25519 handshake. Returns this side's public key bytes
    /// (32 bytes) to send to the peer. Call `handshake_finish()` once
    /// the peer's public key bytes have been received. Starting a new
    /// exchange retires the previous verifier and any pending exchange.
    pub fn handshake_start(&mut self) -> [u8; 32] {
        self.fast_verifier = None;
        let initiator = HandshakeInitiator::new();
        let pub_bytes = initiator.public_bytes();
        self.handshake_initiator = Some(initiator);
        pub_bytes
    }

    /// Consume the pending exchange. Only success installs a verifier.
    /// A rejected peer requires a fresh call to `handshake_start`.
    pub fn handshake_finish(
        &mut self,
        peer_public_bytes: &[u8; 32],
    ) -> Result<HandshakeKeys, HandshakeError> {
        let initiator = self
            .handshake_initiator
            .take()
            .ok_or(HandshakeError::NotStarted)?;
        let keys = initiator.complete(peer_public_bytes)?;
        self.fast_verifier = Some(FastVerifier::new(&keys.hmac_key_a, &keys.hmac_key_b));
        Ok(keys)
    }

    /// Generate a unique 64-bit nonce: upper bits timestamp(ms), lower
    /// 16 bits a per-engine counter.
    pub fn challenge(&mut self, _record: &Record) -> Challenge {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_millis() as u64;
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let nonce = (timestamp << 16) | (self.nonce_counter as u64);
        Challenge { nonce }
    }

    /// Build a DualSwitch packet using AES-256-GCM + HMAC-A/B. Only
    /// the v6 suite identifier is implemented; other values are reserved for
    /// future crypto agility.
    pub fn build(
        &self,
        record: &Record,
        pw: &str,
        challenge: &Challenge,
        enc_key: &[u8],
        hmac_key_a: &[u8],
        hmac_key_b: &[u8],
    ) -> Result<(Bundle, Vec<u8>), String> {
        let cipher = get_or_build_cipher(&self.build_cipher, enc_key)?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&challenge.nonce.to_le_bytes());
        let gcm_nonce = Nonce::from_slice(&nonce_bytes);

        let aad = record.user_id.clone().into_bytes();
        let ciphertext = cipher
            .encrypt(gcm_nonce, Payload { msg: pw.as_bytes(), aad: &aad })
            .map_err(|e| e.to_string())?;

        let pkt = build_doublepulse_versioned(
            challenge.nonce,
            &ciphertext,
            hmac_key_a,
            hmac_key_b,
            VERSION,
            ALGO_SUITE,
        );

        Ok((
            Bundle { nonce: challenge.nonce, ciphertext: ciphertext.clone(), aad },
            pkt,
        ))
    }

    /// Verify AES-GCM decryption + replay protection.
    ///
    /// Safe to call concurrently from multiple threads on a shared
    /// `&Engine`: the cached cipher is reached through an `RwLock` (see
    /// `get_or_build_cipher`), and the replay decision goes through a
    /// single lock-and-insert on `used_nonces` rather than a separate
    /// contains-then-insert, so two threads decrypting the same replayed
    /// bundle concurrently can't both come back accepted.
    pub fn verify(
        &self,
        challenge: &Challenge,
        bundle: &Bundle,
        enc_key: &[u8],
    ) -> VerifyResult {
        if bundle.nonce != challenge.nonce {
            return VerifyResult { accepted: false, reason: "Rejected: Nonce mismatch".into() };
        }
        {
            // Cheap early-out only, saves a decrypt on an obvious
            // replay -- not the correctness check, see below.
            if self.used_nonces.contains(bundle.nonce) {
                return VerifyResult { accepted: false, reason: "Rejected: Replay detected".into() };
            }
        }

        let cipher = match get_or_build_cipher(&self.verify_cipher, enc_key) {
            Ok(c) => c,
            Err(e) => return VerifyResult { accepted: false, reason: format!("Rejected: bad key: {e}") },
        };
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&bundle.nonce.to_le_bytes());
        let gcm_nonce = Nonce::from_slice(&nonce_bytes);

        match cipher.decrypt(gcm_nonce, Payload { msg: &bundle.ciphertext, aad: &bundle.aad }) {
            Ok(_) => {
                if !self.used_nonces.insert(bundle.nonce) {
                    return VerifyResult { accepted: false, reason: "Rejected: Replay detected".into() };
                }
                VerifyResult { accepted: true, reason: "Accepted".into() }
            }
            Err(e) => VerifyResult { accepted: false, reason: format!("Rejected: Decryption failed: {e}") },
        }
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

/// Derive an AES-GCM key using PBKDF2-HMAC-SHA256, 480,000 iterations
/// (NIST 2024 recommendation), from a 16-byte salt.
pub fn derive_encryption_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    if salt.len() != 16 {
        return Err("Salt must be 16 bytes".to_string());
    }
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, 480_000, &mut key);
    Ok(key)
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    #[test]
    fn finish_requires_one_pending_start() -> Result<(), HandshakeError> {
        let mut engine = Engine::new();
        let peer = HandshakeInitiator::new().public_bytes();
        assert_eq!(
            engine.handshake_finish(&peer).unwrap_err(),
            HandshakeError::NotStarted
        );
        assert!(engine.fast_verifier.is_none());
        engine.handshake_start();
        engine.handshake_finish(&peer)?;
        assert_eq!(
            engine.handshake_finish(&peer).unwrap_err(),
            HandshakeError::NotStarted
        );
        assert!(engine.fast_verifier.is_some());
        Ok(())
    }

    #[test]
    fn rejected_rekey_leaves_no_verifier_and_requires_fresh_start() -> Result<(), HandshakeError> {
        let mut engine = Engine::new();
        engine.handshake_start();
        engine.handshake_finish(&HandshakeInitiator::new().public_bytes())?;
        assert!(engine.fast_verifier.is_some());

        engine.handshake_start();
        assert!(engine.fast_verifier.is_none());
        assert_eq!(
            engine.handshake_finish(&[0; 32]).unwrap_err(),
            HandshakeError::NonContributoryPeer
        );
        let peer = HandshakeInitiator::new();
        assert_eq!(
            engine.handshake_finish(&peer.public_bytes()).unwrap_err(),
            HandshakeError::NotStarted
        );
        assert!(engine.fast_verifier.is_none());

        let public = engine.handshake_start();
        let keys = engine.handshake_finish(&peer.public_bytes())?;
        let peer_keys = peer.complete(&public)?;
        assert!(keys.enc_key == peer_keys.enc_key);
        assert!(engine.fast_verifier.is_some());
        Ok(())
    }
}

