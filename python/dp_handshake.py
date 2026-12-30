
"""X25519-based handshake (Python port of handshake.py / dp_handshake.h/.c)."""
from dataclasses import dataclass
from threading import Lock

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

X25519_PUBLIC_LEN = 32
HKDF_INFO = b"doublepulse-handshake-v1"
HKDF_OUTPUT_LEN = 96  # 32 enc_key + 32 hmac_key_a + 32 hmac_key_b


@dataclass(repr=False)
class DpHandshakeKeys:
    enc_key: bytes
    hmac_key_a: bytes
    hmac_key_b: bytes


class DpHandshakeInitiator:
    """Generates a fresh ephemeral X25519 keypair. Single-use, like the
    ephemeral secret it wraps -- complete() consumes it."""

    def __init__(self):
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        self._lock = Lock()
        self._private_key = X25519PrivateKey.generate()
        self._public = self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def __copy__(self):
        raise TypeError("an ephemeral handshake cannot be copied")

    def public_bytes(self) -> bytes:
        return self._public

    def complete(self, peer_public: bytes) -> DpHandshakeKeys:
        with self._lock:
            private, self._private_key = self._private_key, None
        if private is None:
            raise ValueError("handshake already consumed")
        if len(peer_public) != X25519_PUBLIC_LEN:
            raise ValueError("peer_public must be 32 bytes")

        peer_key = X25519PublicKey.from_public_bytes(peer_public)
        shared = private.exchange(peer_key)

        # Reject an all-zero shared secret (low-order point attack guard).
        if shared == b"\x00" * len(shared):
            raise ValueError("all-zero shared secret (low-order point)")

        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=HKDF_OUTPUT_LEN,
            salt=None,  # HKDF(salt=None) => zero-filled salt, matches C/Go/Rust ports
            info=HKDF_INFO,
        ).derive(shared)

        return DpHandshakeKeys(
            enc_key=okm[0:32],
            hmac_key_a=okm[32:64],
            hmac_key_b=okm[64:96],
        )


def perform_handshake():
    """Simulates both sides of a handshake locally (tests/benchmarks only).
    Returns (client_keys, server_keys)."""
    client = DpHandshakeInitiator()
    server = DpHandshakeInitiator()

    client_pub = client.public_bytes()
    server_pub = server.public_bytes()

    client_keys = client.complete(server_pub)
    server_keys = server.complete(client_pub)

    return client_keys, server_keys

