//! Standalone DualSwitch v6 commitment-HMAC monitor.

use crate::packet::{
    packet_commitment_fields, pulse_message, DpPacket, ALGO_SUITE, DOMAIN_A, DOMAIN_B, VERSION,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn verify_domain(pkt: &DpPacket, domain: &[u8], pulse_id: u64, sig: &[u8], key: &[u8]) -> bool {
    let commitment = packet_commitment_fields(
        pkt.nonce,
        pkt.timestamp,
        pkt.version,
        pkt.algo_suite,
        &pkt.ciphertext,
    );
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&pulse_message(domain, &commitment, pulse_id));
    mac.verify_slice(sig).is_ok()
}

pub fn verify_hmac_a(pkt: &DpPacket, key: &[u8]) -> bool {
    verify_domain(pkt, DOMAIN_A, 0, &pkt.hmac_a, key)
}

pub fn verify_hmac_b(pkt: &DpPacket, key: &[u8]) -> bool {
    verify_domain(pkt, DOMAIN_B, 1, &pkt.hmac_b, key)
}

#[derive(Debug, Clone)]
pub struct DpResult {
    pub accepted: bool,
    pub reason: String,
}

pub fn dp_monitor_process(pkt: &DpPacket, hmac_key_a: &[u8], hmac_key_b: &[u8]) -> DpResult {
    let reject = |reason: &str| DpResult { accepted: false, reason: reason.into() };
    if pkt.version != VERSION { return reject("Unsupported packet version"); }
    if pkt.algo_suite != ALGO_SUITE { return reject("Unsupported algo suite"); }
    if !verify_hmac_a(pkt, hmac_key_a) { return reject("HMAC-A failed"); }
    if !verify_hmac_b(pkt, hmac_key_b) { return reject("HMAC-B failed"); }
    DpResult {
        accepted: true,
        reason: "Prefilter valid; AES-GCM and replay commit still required".into(),
    }
}
