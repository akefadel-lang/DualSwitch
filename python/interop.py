#!/usr/bin/env python3
"""DualSwitch v6 standalone Block240 interop tool.

Usage:
    python3 interop.py build <outfile>
    python3 interop.py verify <infile>
"""
from __future__ import annotations

import sys
from dataclasses import replace

from dp_handshake import DpHandshakeInitiator

from dp_block240 import (
    PAYLOAD_LEN,
    Block240Receiver,
    Block240SessionConfig,
    ReceiveStatus,
    build_block240_packet,
)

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


def exchange(sender: bool) -> None:
    h = DpHandshakeInitiator()
    src, dst = sys.stdin.buffer, sys.stdout.buffer
    dst.write(h.public_bytes())
    dst.flush()
    keys = h.complete(src.read(32))
    cfg = replace(config(), encryption_key=keys.enc_key,
                  hmac_key_a=keys.hmac_key_a, hmac_key_b=keys.hmac_key_b)
    if sender:
        for i, seq in enumerate((4097, 1, 2, 1 << 63, (1 << 64) - 1)):
            dst.write(build_block240_packet(cfg, seq, i, payload()))
        wrong = replace(cfg, receiver_id=cfg.receiver_id ^ 1)
        dst.write(build_block240_packet(wrong, 3, 5, payload()))
        return
    rx = Block240Receiver(cfg)
    while raw := src.read(338):
        result = rx.receive(raw)
        expected = payload() if result.status is ReceiveStatus.ACCEPTED else None
        if result.payload != expected:
            raise SystemExit("unexpected payload")
        dst.write(bytes([result.status.value]))


def main() -> None:
    if len(sys.argv) == 2 and sys.argv[1] in ("send", "receive"):
        exchange(sys.argv[1] == "send")
        return
    if len(sys.argv) != 3:
        print("usage: interop.py build|verify <file>", file=sys.stderr)
        raise SystemExit(2)
    mode, path = sys.argv[1], sys.argv[2]
    cfg = config()
    expected = payload()

    if mode == "build":
        raw = build_block240_packet(cfg, SEQUENCE, TIMESTAMP, expected)
        with open(path, "wb") as file:
            file.write(raw)
        print(f"[Python] built byte-identical Block240 packet ({len(raw)} bytes) -> {path}")
        return

    if mode == "verify":
        with open(path, "rb") as file:
            raw = file.read()
        result = Block240Receiver(cfg).receive(raw)
        if result.status is not ReceiveStatus.ACCEPTED or result.payload != expected:
            print(f"[Python] verify failed: {result.reason}", file=sys.stderr)
            raise SystemExit(1)
        print("[Python] MATCH: packet and 240-byte payload verified")
        return

    print(f"unknown mode: {mode}", file=sys.stderr)
    raise SystemExit(2)


if __name__ == "__main__":
    main()
