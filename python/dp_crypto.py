"""Standalone DualSwitch v6 commitment-HMAC monitor."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from dp_packet import (
    ALGO_SUITE,
    DOMAIN_A,
    DOMAIN_B,
    VERSION,
    DpPacket,
    build_pulse_message,
    packet_commitment_fields,
)


@dataclass(frozen=True)
class DpResult:
    accepted: bool
    reason: str


def _verify_domain(pkt: DpPacket, domain: bytes, pulse_id: int, sig: bytes, key: bytes) -> bool:
    commitment = packet_commitment_fields(
        pkt.nonce, pkt.timestamp, pkt.version, pkt.algo_suite, pkt.ciphertext
    )
    expected = hmac.new(key, build_pulse_message(domain, commitment, pulse_id), hashlib.sha256).digest()
    return hmac.compare_digest(expected, sig)


def monitor_process(pkt: DpPacket, hmac_key_a: bytes, hmac_key_b: bytes) -> DpResult:
    if pkt.version != VERSION:
        return DpResult(False, "Unsupported packet version")
    if pkt.algo_suite != ALGO_SUITE:
        return DpResult(False, "Unsupported algo suite")
    if not _verify_domain(pkt, DOMAIN_A, 0, pkt.hmac_a, hmac_key_a):
        return DpResult(False, "HMAC-A failed")
    if not _verify_domain(pkt, DOMAIN_B, 1, pkt.hmac_b, hmac_key_b):
        return DpResult(False, "HMAC-B failed")
    return DpResult(True, "Prefilter valid; AES-GCM and replay commit still required")
