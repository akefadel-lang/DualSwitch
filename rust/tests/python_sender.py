"""Local peer for python_handshake.rs, launched from the Python port directory."""
import sys

from dp_block240 import Block240SessionConfig, PAYLOAD_LEN, build_block240_packet
from dp_handshake import DpHandshakeInitiator


def main():
    peer = DpHandshakeInitiator()
    public = peer.public_bytes()
    keys = peer.complete(sys.stdin.buffer.read(32))
    config = Block240SessionConfig(
        sender_id=1,
        receiver_id=2,
        session_id=3,
        aad_flags=4,
        nonce_prefix=b"test",
        encryption_key=keys.enc_key,
        hmac_key_a=keys.hmac_key_a,
        hmac_key_b=keys.hmac_key_b,
    )
    packet = build_block240_packet(config, 1, 0, b"Z" * PAYLOAD_LEN)
    sys.stdout.buffer.write(public + packet)


if __name__ == "__main__":
    main()
