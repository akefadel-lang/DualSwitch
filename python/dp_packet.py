"""DualSwitch v6 fixed 338-byte packet and commitment-HMAC framing."""
from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass

DOMAIN_A = b"pulseA"
DOMAIN_B = b"pulseB"
VERSION = 2
ALGO_SUITE = 2
COMMITMENT_LEN = 32
PULSE_MESSAGE_LEN = 46
CIPHERTEXT_FIELD_LEN = 256
PACKET_STRUCT = struct.Struct("<QQBB256s32s32s")
PACKET_LEN = PACKET_STRUCT.size


@dataclass(frozen=True)
class DpPacket:
    nonce: int
    timestamp: int
    version: int
    algo_suite: int
    ciphertext: bytes
    hmac_a: bytes
    hmac_b: bytes


def _now_millis() -> int:
    return time.time_ns() // 1_000_000


def packet_commitment_fields(
    nonce: int,
    timestamp: int,
    version: int,
    algo_suite: int,
    ciphertext_field: bytes,
) -> bytes:
    if len(ciphertext_field) != CIPHERTEXT_FIELD_LEN:
        raise ValueError("ciphertext_field must be exactly 256 bytes")
    return hashlib.sha256(
        struct.pack("<QQBB", nonce, timestamp, version, algo_suite) + ciphertext_field
    ).digest()


def packet_commitment_wire(packet: bytes) -> bytes:
    if len(packet) != PACKET_LEN:
        raise ValueError(f"expected {PACKET_LEN} bytes")
    return hashlib.sha256(packet[: 18 + CIPHERTEXT_FIELD_LEN]).digest()


def build_pulse_message(domain: bytes, commitment: bytes, pulse_id: int) -> bytes:
    if len(domain) != 6 or len(commitment) != COMMITMENT_LEN:
        raise ValueError("invalid pulse-message inputs")
    msg = domain + commitment + struct.pack("<Q", pulse_id)
    assert len(msg) == PULSE_MESSAGE_LEN
    return msg


def build_packet(
    nonce: int,
    ciphertext: bytes,
    hmac_key_a: bytes,
    hmac_key_b: bytes,
    version: int = VERSION,
    algo_suite: int = ALGO_SUITE,
    timestamp: int | None = None,
) -> bytes:
    if len(ciphertext) > CIPHERTEXT_FIELD_LEN:
        raise ValueError("ciphertext_len > 256")
    ts = _now_millis() if timestamp is None else timestamp
    ct_field = ciphertext.ljust(CIPHERTEXT_FIELD_LEN, b"\x00")
    commitment = packet_commitment_fields(nonce, ts, version, algo_suite, ct_field)
    sig_a = hmac.new(hmac_key_a, build_pulse_message(DOMAIN_A, commitment, 0), hashlib.sha256).digest()
    sig_b = hmac.new(hmac_key_b, build_pulse_message(DOMAIN_B, commitment, 1), hashlib.sha256).digest()
    return PACKET_STRUCT.pack(nonce, ts, version, algo_suite, ct_field, sig_a, sig_b)


def unpack_packet(data: bytes) -> DpPacket:
    if len(data) != PACKET_LEN:
        raise ValueError(f"expected {PACKET_LEN} bytes, got {len(data)}")
    return DpPacket(*PACKET_STRUCT.unpack(data))
