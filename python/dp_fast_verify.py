"""DualSwitch v6 commitment prefilter with post-authentication replay commit."""
from __future__ import annotations

import enum
import hashlib
import hmac

from dp_nonce_set import DpNonceSet
from dp_packet import (
    ALGO_SUITE,
    DOMAIN_A,
    DOMAIN_B,
    PACKET_LEN,
    VERSION,
    build_pulse_message,
    packet_commitment_wire,
    unpack_packet,
)


class DpVerifyOutcome(enum.Enum):
    PREFILTER_VALID = 0
    REPLAY = 1
    HMAC_A_FAILED = 2
    HMAC_B_FAILED = 3
    BAD_LENGTH = 4
    UNSUPPORTED_VERSION = 5
    UNSUPPORTED_SUITE = 6
    INTERNAL_ERROR = 7


class DpFastVerifier:
    def __init__(self, hmac_key_a: bytes, hmac_key_b: bytes):
        self._base_a = hmac.new(hmac_key_a, digestmod=hashlib.sha256)
        self._base_b = hmac.new(hmac_key_b, digestmod=hashlib.sha256)
        self._committed_nonces = DpNonceSet()

    def verify_packet(self, pkt_bytes: bytes):
        """Validate framing and Pulse A/B. Does not consume replay state."""
        if len(pkt_bytes) != PACKET_LEN:
            return DpVerifyOutcome.BAD_LENGTH, None
        try:
            packet = unpack_packet(pkt_bytes)
            if packet.version != VERSION:
                return DpVerifyOutcome.UNSUPPORTED_VERSION, packet.nonce
            if packet.algo_suite != ALGO_SUITE:
                return DpVerifyOutcome.UNSUPPORTED_SUITE, packet.nonce
            commitment = packet_commitment_wire(pkt_bytes)

            ha = self._base_a.copy()
            ha.update(build_pulse_message(DOMAIN_A, commitment, 0))
            if not hmac.compare_digest(ha.digest(), packet.hmac_a):
                return DpVerifyOutcome.HMAC_A_FAILED, packet.nonce

            hb = self._base_b.copy()
            hb.update(build_pulse_message(DOMAIN_B, commitment, 1))
            if not hmac.compare_digest(hb.digest(), packet.hmac_b):
                return DpVerifyOutcome.HMAC_B_FAILED, packet.nonce
            return DpVerifyOutcome.PREFILTER_VALID, packet.nonce
        except Exception:
            return DpVerifyOutcome.INTERNAL_ERROR, None

    def commit_nonce(self, nonce: int) -> bool:
        """Atomically commit after AES-GCM + schema validation. True means replay."""
        return self._committed_nonces.contains_and_add(nonce)

    def nonce_committed(self, nonce: int) -> bool:
        return self._committed_nonces.contains(nonce)
