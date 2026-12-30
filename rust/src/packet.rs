//! DualSwitch v6 fixed packet and commitment-HMAC framing.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const DOMAIN_A: &[u8] = b"pulseA";
pub const DOMAIN_B: &[u8] = b"pulseB";
pub const VERSION: u8 = 2;
pub const ALGO_SUITE: u8 = 2;
pub const CIPHERTEXT_FIELD_LEN: usize = 256;
pub const COMMITMENT_LEN: usize = 32;
pub const PULSE_MESSAGE_LEN: usize = 46;
pub const PACKET_LEN: usize = 8 + 8 + 1 + 1 + CIPHERTEXT_FIELD_LEN + 32 + 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpPacket {
    pub nonce: u64,
    pub timestamp: u64,
    pub version: u8,
    pub algo_suite: u8,
    pub ciphertext: [u8; CIPHERTEXT_FIELD_LEN],
    pub hmac_a: [u8; 32],
    pub hmac_b: [u8; 32],
}

pub fn packet_commitment_fields(
    nonce: u64,
    timestamp: u64,
    version: u8,
    algo_suite: u8,
    ciphertext_field: &[u8; CIPHERTEXT_FIELD_LEN],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(nonce.to_le_bytes());
    hasher.update(timestamp.to_le_bytes());
    hasher.update([version, algo_suite]);
    hasher.update(ciphertext_field);
    hasher.finalize().into()
}

pub fn packet_commitment_wire(packet: &[u8]) -> Result<[u8; 32], UnpackError> {
    if packet.len() != PACKET_LEN {
        return Err(UnpackError::WrongLength(packet.len()));
    }
    Ok(Sha256::digest(&packet[..18 + CIPHERTEXT_FIELD_LEN]).into())
}

pub fn pulse_message(domain: &[u8], commitment: &[u8; 32], pulse_id: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PULSE_MESSAGE_LEN);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(commitment);
    msg.extend_from_slice(&pulse_id.to_le_bytes());
    debug_assert_eq!(msg.len(), PULSE_MESSAGE_LEN);
    msg
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before epoch")
        .as_millis() as u64
}

pub fn build_doublepulse(
    nonce: u64,
    ciphertext: &[u8],
    hmac_key_a: &[u8],
    hmac_key_b: &[u8],
) -> Vec<u8> {
    build_doublepulse_versioned(nonce, ciphertext, hmac_key_a, hmac_key_b, VERSION, ALGO_SUITE)
}

pub fn build_doublepulse_versioned(
    nonce: u64,
    ciphertext: &[u8],
    hmac_key_a: &[u8],
    hmac_key_b: &[u8],
    version: u8,
    algo_suite: u8,
) -> Vec<u8> {
    build_doublepulse_at(
        nonce,
        now_millis(),
        ciphertext,
        hmac_key_a,
        hmac_key_b,
        version,
        algo_suite,
    )
    .expect("ciphertext must fit the fixed DualSwitch field")
}

pub fn build_doublepulse_at(
    nonce: u64,
    timestamp: u64,
    ciphertext: &[u8],
    hmac_key_a: &[u8],
    hmac_key_b: &[u8],
    version: u8,
    algo_suite: u8,
) -> Result<Vec<u8>, BuildError> {
    if ciphertext.len() > CIPHERTEXT_FIELD_LEN {
        return Err(BuildError::CiphertextTooLong(ciphertext.len()));
    }
    let mut field = [0u8; CIPHERTEXT_FIELD_LEN];
    field[..ciphertext.len()].copy_from_slice(ciphertext);
    let commitment = packet_commitment_fields(nonce, timestamp, version, algo_suite, &field);

    let mut mac_a = HmacSha256::new_from_slice(hmac_key_a).expect("HMAC accepts any key length");
    mac_a.update(&pulse_message(DOMAIN_A, &commitment, 0));
    let sig_a = mac_a.finalize().into_bytes();
    let mut mac_b = HmacSha256::new_from_slice(hmac_key_b).expect("HMAC accepts any key length");
    mac_b.update(&pulse_message(DOMAIN_B, &commitment, 1));
    let sig_b = mac_b.finalize().into_bytes();

    let mut pkt = Vec::with_capacity(PACKET_LEN);
    pkt.extend_from_slice(&nonce.to_le_bytes());
    pkt.extend_from_slice(&timestamp.to_le_bytes());
    pkt.extend_from_slice(&[version, algo_suite]);
    pkt.extend_from_slice(&field);
    pkt.extend_from_slice(&sig_a);
    pkt.extend_from_slice(&sig_b);
    Ok(pkt)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    CiphertextTooLong(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnpackError {
    WrongLength(usize),
}

pub fn unpack_packet(bytes: &[u8]) -> Result<DpPacket, UnpackError> {
    if bytes.len() != PACKET_LEN {
        return Err(UnpackError::WrongLength(bytes.len()));
    }
    let mut ciphertext = [0u8; CIPHERTEXT_FIELD_LEN];
    ciphertext.copy_from_slice(&bytes[18..18 + CIPHERTEXT_FIELD_LEN]);
    let mut hmac_a = [0u8; 32];
    hmac_a.copy_from_slice(&bytes[18 + CIPHERTEXT_FIELD_LEN..18 + CIPHERTEXT_FIELD_LEN + 32]);
    let mut hmac_b = [0u8; 32];
    hmac_b.copy_from_slice(&bytes[18 + CIPHERTEXT_FIELD_LEN + 32..]);
    Ok(DpPacket {
        nonce: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        timestamp: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        version: bytes[16],
        algo_suite: bytes[17],
        ciphertext,
        hmac_a,
        hmac_b,
    })
}
