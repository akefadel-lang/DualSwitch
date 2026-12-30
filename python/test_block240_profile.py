import hashlib

import pytest

from dp_block240 import (
    PAYLOAD_LEN,
    Block240Receiver,
    Block240SessionConfig,
    ReceiveStatus,
    build_block240_packet,
)

EXPECTED_SHA256 = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0"
SEQUENCE = 0x3132333435363738
TIMESTAMP = 0x4142434445464748


def config() -> Block240SessionConfig:
    return Block240SessionConfig(
        sender_id=0x0102030405060708,
        receiver_id=0x1112131415161718,
        session_id=0x2122232425262728,
        aad_flags=0x3344,
        nonce_prefix=bytes.fromhex("a1b2c3d4"),
        encryption_key=bytes(range(0x00, 0x20)),
        hmac_key_a=bytes(range(0x20, 0x40)),
        hmac_key_b=bytes(range(0x40, 0x60)),
    )


def payload() -> bytes:
    return bytes(((i * 17 + 3) & 0xFF) for i in range(PAYLOAD_LEN))


def test_deterministic_vector_and_roundtrip():
    cfg = config()
    raw = build_block240_packet(cfg, SEQUENCE, TIMESTAMP, payload())
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA256

    receiver = Block240Receiver(cfg)
    result = receiver.receive(raw)
    assert result.status is ReceiveStatus.ACCEPTED
    assert result.payload == payload()
    assert receiver.receive(raw).status is ReceiveStatus.REPLAY


def test_tamper_does_not_consume_authentic_sequence():
    cfg = config()
    raw = build_block240_packet(cfg, SEQUENCE, TIMESTAMP, payload())
    tampered = bytearray(raw)
    tampered[18 + 31] ^= 1

    receiver = Block240Receiver(cfg)
    assert receiver.receive(bytes(tampered)).status is ReceiveStatus.PREFILTER_REJECTED
    assert receiver.receive(raw).status is ReceiveStatus.ACCEPTED


def test_context_binding_and_reserved_sequence():
    cfg = config()
    raw = build_block240_packet(cfg, SEQUENCE, TIMESTAMP, payload())
    wrong = Block240SessionConfig(**{**cfg.__dict__, "receiver_id": cfg.receiver_id ^ 1})
    assert Block240Receiver(wrong).receive(raw).status is ReceiveStatus.GCM_FAILED
    with pytest.raises(ValueError):
        build_block240_packet(cfg, 0, TIMESTAMP, payload())
    with pytest.raises(ValueError):
        build_block240_packet(cfg, SEQUENCE, TIMESTAMP, b"x" * (PAYLOAD_LEN - 1))
