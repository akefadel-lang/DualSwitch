
"""End-to-end demo: handshake -> build packet -> fast verify -> AES-GCM verify.
Mirrors demo.c / demo.go / demo.rs."""
from dp_handshake import perform_handshake
from dp_engine import DpEngine
from dp_fast_verify import DpFastVerifier
from dp_packet import PACKET_LEN


def main():
    print("=== DualSwitch Python demo ===")

    client_keys, server_keys = perform_handshake()
    assert client_keys.enc_key == server_keys.enc_key
    print("Handshake OK, derived keys match.")
    print(f"enc_key: {client_keys.enc_key[:8].hex()}...")

    client = DpEngine()
    server = DpEngine()

    server_fast = DpFastVerifier(server_keys.hmac_key_a, server_keys.hmac_key_b)

    nonce = client.challenge()

    password = "CorrectHorseBatteryStaple"
    aad = b"adel"

    ciphertext, pkt = client.build(
        nonce, password.encode("utf-8"), aad,
        client_keys.enc_key, client_keys.hmac_key_a, client_keys.hmac_key_b,
    )
    print(f"Built packet: {len(pkt)} bytes (expected {PACKET_LEN})")

    outcome, out_nonce = server_fast.verify_packet(pkt)
    print(f"Fast verify: outcome={outcome.name} nonce={out_nonce:#x}")

    result, plaintext = client.verify(nonce, nonce, ciphertext, aad, client_keys.enc_key)
    print(f"AES-GCM verify: accepted={result.accepted} reason={result.reason}")
    if result.accepted:
        print(f"Decrypted plaintext: {plaintext.decode('utf-8')}")

    replay_result, _ = client.verify(nonce, nonce, ciphertext, aad, client_keys.enc_key)
    print(f"Replay check: accepted={replay_result.accepted} reason={replay_result.reason}")


if __name__ == "__main__":
    main()

