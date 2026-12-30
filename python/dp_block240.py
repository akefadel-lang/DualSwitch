"""DualSwitch v6 standalone fixed 240-byte payload profile."""
from __future__ import annotations

import enum
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from dp_fast_verify import DpFastVerifier, DpVerifyOutcome
from dp_replay_window import ReplayWindow
from dp_packet import ALGO_SUITE, CIPHERTEXT_FIELD_LEN, PACKET_LEN, VERSION, build_packet

PROFILE_VERSION = 1
PAYLOAD_LEN = 240
GCM_TAG_LEN = 16
AAD_LEN = 56
_AAD_MAGIC = b"DP6B240\x00"


@dataclass(frozen=True)
class Block240SessionConfig:
    sender_id: int
    receiver_id: int
    session_id: int
    aad_flags: int
    nonce_prefix: bytes
    encryption_key: bytes
    hmac_key_a: bytes
    hmac_key_b: bytes

    def validate(self) -> None:
        if len(self.nonce_prefix) != 4:
            raise ValueError("nonce_prefix must be exactly four bytes")
        if len(self.encryption_key) != 32:
            raise ValueError("encryption_key must be exactly 32 bytes")
        if not self.hmac_key_a or not self.hmac_key_b:
            raise ValueError("HMAC keys must not be empty")
        if not 0 <= self.aad_flags <= 0xFFFF:
            raise ValueError("aad_flags must fit uint16")


class ReceiveStatus(enum.Enum):
    ACCEPTED = 0
    BAD_LENGTH = 1
    PREFILTER_REJECTED = 2
    GCM_FAILED = 3
    REPLAY = 4
    INTERNAL_ERROR = 5


@dataclass(frozen=True)
class ReceiveResult:
    status: ReceiveStatus
    reason: str
    prefilter_outcome: DpVerifyOutcome
    payload: bytes | None = None


def build_gcm_nonce(prefix: bytes, sequence: int) -> bytes:
    if len(prefix) != 4:
        raise ValueError("prefix must be exactly four bytes")
    if not 0 <= sequence <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("sequence must fit uint64")
    return prefix + struct.pack("<Q", sequence)


def build_aad(config: Block240SessionConfig, sequence: int, timestamp_ms: int) -> bytes:
    config.validate()
    aad = bytearray(AAD_LEN)
    aad[0:8] = _AAD_MAGIC
    struct.pack_into("<HHQQQQQ", aad, 8,
                     PROFILE_VERSION,
                     config.aad_flags,
                     config.sender_id,
                     config.receiver_id,
                     config.session_id,
                     sequence,
                     timestamp_ms)
    aad[52] = VERSION
    aad[53] = ALGO_SUITE
    return bytes(aad)


def build_block240_packet(
    config: Block240SessionConfig,
    sequence: int,
    timestamp_ms: int,
    payload: bytes,
) -> bytes:
    config.validate()
    if sequence == 0:
        raise ValueError("sequence zero is reserved")
    if len(payload) != PAYLOAD_LEN:
        raise ValueError(f"payload must be exactly {PAYLOAD_LEN} bytes")
    ciphertext = AESGCM(config.encryption_key).encrypt(
        build_gcm_nonce(config.nonce_prefix, sequence),
        payload,
        build_aad(config, sequence, timestamp_ms),
    )
    if len(ciphertext) != CIPHERTEXT_FIELD_LEN:
        raise AssertionError("AES-GCM output must fill the fixed ciphertext field")
    return build_packet(
        sequence,
        ciphertext,
        config.hmac_key_a,
        config.hmac_key_b,
        version=VERSION,
        algo_suite=ALGO_SUITE,
        timestamp=timestamp_ms,
    )


class Block240Receiver:
    def __init__(self, config: Block240SessionConfig):
        config.validate()
        self.config = config
        self.prefilter = DpFastVerifier(config.hmac_key_a, config.hmac_key_b)
        # Constructed once from this receiver's fixed session key and
        # reused for every receive() call, instead of a fresh AESGCM(...)
        # object per packet. Mirrors the same fix applied to the C/Go/
        # Rust ports (see Block240Receiver there): AES-GCM encrypt/decrypt
        # only depends on the key, which is fixed for this receiver's
        # lifetime, so there is nothing to reconstruct on each call.
        # This does not change Python's threading story -- the GIL still
        # means CPython threads don't get real parallelism for this
        # CPU-bound work either way, see benchmark_concurrent.py and
        # benchmark_full_pipeline.py's multiprocessing comparisons for
        # the actual fix to that -- it only removes needless per-call
        # object-construction overhead that would otherwise be paid
        # again inside every multiprocessing worker too.
        self._aead = AESGCM(config.encryption_key)
        self._replay = ReplayWindow(4096)

    def receive(self, raw: bytes) -> ReceiveResult:
        return self._receive(raw, owned=False)

    def receive_owned(self, raw: bytes) -> ReceiveResult:
        """Fast path for a receiver permanently owned by one worker."""
        return self._receive(raw, owned=True)

    def _receive(self, raw: bytes, *, owned: bool) -> ReceiveResult:
        if len(raw) != PACKET_LEN:
            return ReceiveResult(
                ReceiveStatus.BAD_LENGTH,
                "Bad packet length",
                DpVerifyOutcome.BAD_LENGTH,
            )

        outcome, nonce = self.prefilter.verify_packet(raw)
        if outcome is not DpVerifyOutcome.PREFILTER_VALID:
            return ReceiveResult(
                ReceiveStatus.PREFILTER_REJECTED,
                "Packet commitment prefilter rejected",
                outcome,
            )

        sequence, timestamp = struct.unpack_from("<QQ", raw, 0)
        if nonce is None or sequence == 0 or sequence != nonce:
            return ReceiveResult(
                ReceiveStatus.GCM_FAILED,
                "Reserved or inconsistent sequence",
                outcome,
            )

        try:
            # Direct wire view: no packet dataclass and no 256-byte field copy.
            payload = self._aead.decrypt(
                build_gcm_nonce(self.config.nonce_prefix, sequence),
                raw[18 : 18 + CIPHERTEXT_FIELD_LEN],
                build_aad(self.config, sequence, timestamp),
            )
        except Exception:
            return ReceiveResult(
                ReceiveStatus.GCM_FAILED,
                "AES-GCM authentication failed",
                outcome,
            )

        if len(payload) != PAYLOAD_LEN:
            return ReceiveResult(
                ReceiveStatus.INTERNAL_ERROR,
                "Unexpected payload length",
                outcome,
            )
        replay = (
            self._replay.commit_owned(sequence)
            if owned
            else self._replay.commit(sequence)
        )
        if replay:
            return ReceiveResult(
                ReceiveStatus.REPLAY,
                "Replay or stale sequence detected after authentication",
                outcome,
            )
        return ReceiveResult(ReceiveStatus.ACCEPTED, "Accepted", outcome, payload)


class Block240Sender:
    """Mirrors Block240Receiver for the build/encrypt direction: its AEAD
    is constructed once from the session key and reused for every packet.
    Use one per worker (thread, process, or async task) on the build side
    of a throughput benchmark, exactly like Block240Receiver.
    build_block240_packet() above is unchanged and remains the simplest
    entry point for one-off builds (tests, interop, demos)."""

    def __init__(self, config: Block240SessionConfig):
        config.validate()
        self.config = config
        self._aead = AESGCM(config.encryption_key)

    def build(self, sequence: int, timestamp_ms: int, payload: bytes) -> bytes:
        if sequence == 0:
            raise ValueError("sequence zero is reserved")
        if len(payload) != PAYLOAD_LEN:
            raise ValueError(f"payload must be exactly {PAYLOAD_LEN} bytes")
        ciphertext = self._aead.encrypt(
            build_gcm_nonce(self.config.nonce_prefix, sequence),
            payload,
            build_aad(self.config, sequence, timestamp_ms),
        )
        if len(ciphertext) != CIPHERTEXT_FIELD_LEN:
            raise AssertionError("AES-GCM output must fill the fixed ciphertext field")
        return build_packet(
            sequence,
            ciphertext,
            self.config.hmac_key_a,
            self.config.hmac_key_b,
            version=VERSION,
            algo_suite=ALGO_SUITE,
            timestamp=timestamp_ms,
        )
