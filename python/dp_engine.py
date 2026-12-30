
"""
Core engine: AES-256-GCM build/verify path + PBKDF2 key derivation +
nonce replay tracking (Python port of engine.py / dp_engine.h/.c).
"""
import os
import time
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from dp_packet import CIPHERTEXT_FIELD_LEN, build_packet
from dp_nonce_set import DpNonceSet

GCM_TAG_LEN = 16
GCM_NONCE_LEN = 12
PBKDF2_ITERATIONS = 480_000  # NIST 2024 recommendation


def derive_encryption_key(password: str, salt: bytes) -> bytes:
    if len(salt) != 16:
        raise ValueError("salt must be 16 bytes")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def _now_millis() -> int:
    return time.time_ns() // 1_000_000


def _gcm_nonce_from_challenge(nonce: int) -> bytes:
    return struct.pack("<Q", nonce) + b"\x00" * (GCM_NONCE_LEN - 8)


@dataclass
class DpVerifyResult:
    accepted: bool
    reason: str


class DpEngine:
    def __init__(self):
        self._used_nonces = DpNonceSet()
        self._nonce_counter = 0

    def challenge(self) -> int:
        """Generates a unique 64-bit nonce: upper 48 bits timestamp(ms),
        lower 16 bits a per-engine counter."""
        timestamp = _now_millis()
        self._nonce_counter = (self._nonce_counter + 1) & 0xFFFF
        return (timestamp << 16) | self._nonce_counter

    def build(self, challenge_nonce: int, plaintext: bytes, aad: bytes,
               enc_key: bytes, hmac_key_a: bytes, hmac_key_b: bytes):
        """Encrypts plaintext with AES-256-GCM and builds the wire packet.
        Returns (ciphertext_with_tag, packet_bytes)."""
        if len(plaintext) + GCM_TAG_LEN > CIPHERTEXT_FIELD_LEN:
            raise ValueError("plaintext too long for ciphertext field")

        gcm_nonce = _gcm_nonce_from_challenge(challenge_nonce)
        aesgcm = AESGCM(enc_key)
        ciphertext = aesgcm.encrypt(gcm_nonce, plaintext, aad)  # includes 16-byte tag

        pkt = build_packet(challenge_nonce, ciphertext, hmac_key_a, hmac_key_b)
        return ciphertext, pkt

    def verify(self, challenge_nonce: int, bundle_nonce: int,
               ciphertext: bytes, aad: bytes, enc_key: bytes) -> tuple[DpVerifyResult, bytes | None]:
        """Verifies AES-256-GCM decryption + replay protection.
        Returns (DpVerifyResult, plaintext_or_None).

        Thread-safety: AESGCM(enc_key) is constructed fresh on every
        call and cryptography's AEAD objects don't mutate shared state
        during encrypt/decrypt, so the crypto step here was already
        safe for concurrent callers. self._used_nonces is the one piece
        of real shared state; the accept decision below goes through
        its atomic contains_and_add() rather than a separate
        contains()-then-add(), for the same reason as in
        dp_fast_verify.py: two threads decrypting the same valid,
        replayed ciphertext concurrently must not both come back
        accepted."""
        if bundle_nonce != challenge_nonce:
            return DpVerifyResult(False, "Rejected: Nonce mismatch"), None
        if self._used_nonces.contains(bundle_nonce):
            # Cheap early-out only, not the correctness check.
            return DpVerifyResult(False, "Rejected: Replay detected"), None
        if len(ciphertext) < GCM_TAG_LEN:
            return DpVerifyResult(False, "Rejected: Decryption failed: ciphertext too short"), None

        gcm_nonce = _gcm_nonce_from_challenge(bundle_nonce)
        aesgcm = AESGCM(enc_key)
        try:
            plaintext = aesgcm.decrypt(gcm_nonce, ciphertext, aad)
        except Exception:
            return DpVerifyResult(False, "Rejected: Decryption failed"), None

        if self._used_nonces.contains_and_add(bundle_nonce):
            return DpVerifyResult(False, "Rejected: Replay detected"), None
        return DpVerifyResult(True, "Accepted"), plaintext


def random_salt() -> bytes:
    return os.urandom(16)

