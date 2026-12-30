#!/usr/bin/env python3
"""
Concurrency correctness test for DualSwitch v6 replay commit.

The HMAC prefilter is intentionally stateless: every thread may obtain
PREFILTER_VALID. Correctness is decided by the post-AES-GCM atomic nonce
commit, for which exactly one thread must win and all others must observe
a replay.
"""
import sys
import threading

from dp_handshake import perform_handshake
from dp_engine import DpEngine
from dp_fast_verify import DpFastVerifier, DpVerifyOutcome

N_THREADS = 64
N_ROUNDS = 200


def race_fast_verify():
    client_keys, server_keys = perform_handshake()
    engine = DpEngine()
    verifier = DpFastVerifier(server_keys.hmac_key_a, server_keys.hmac_key_b)

    failures = 0
    for round_i in range(N_ROUNDS):
        nonce = engine.challenge()
        _ct, pkt = engine.build(nonce, b"race-test-payload", b"aad",
                                 client_keys.enc_key,
                                 client_keys.hmac_key_a, client_keys.hmac_key_b)

        accepted_count = [0]
        lock = threading.Lock()
        barrier = threading.Barrier(N_THREADS)

        def worker():
            barrier.wait()  # line every thread up, release together
            outcome, verified_nonce = verifier.verify_packet(pkt)
            if (outcome == DpVerifyOutcome.PREFILTER_VALID
                    and verified_nonce is not None
                    and not verifier.commit_nonce(verified_nonce)):
                with lock:
                    accepted_count[0] += 1

        threads = [threading.Thread(target=worker) for _ in range(N_THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        if accepted_count[0] != 1:
            print(f"  [FAST] round {round_i}: {accepted_count[0]} threads got "
                  f"won the final nonce commit (expected exactly 1)")
            failures += 1

    return failures


def race_full_engine_verify():
    client_keys, server_keys = perform_handshake()
    engine = DpEngine()

    failures = 0
    for round_i in range(N_ROUNDS // 4):  # AES-GCM path is slower; fewer rounds
        nonce = engine.challenge()
        ciphertext, _pkt = engine.build(nonce, b"race-test-payload", b"aad",
                                         client_keys.enc_key,
                                         client_keys.hmac_key_a, client_keys.hmac_key_b)

        server_engine = DpEngine()
        accepted_count = [0]
        lock = threading.Lock()
        barrier = threading.Barrier(N_THREADS)

        def worker():
            barrier.wait()
            result, _pt = server_engine.verify(nonce, nonce, ciphertext, b"aad", client_keys.enc_key)
            if result.accepted:
                with lock:
                    accepted_count[0] += 1

        threads = [threading.Thread(target=worker) for _ in range(N_THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        if accepted_count[0] != 1:
            print(f"  [FULL] round {round_i}: {accepted_count[0]} threads got "
                  f"accepted=True for the same ciphertext (expected exactly 1)")
            failures += 1

    return failures


def main():
    print(f"=== Race test: {N_THREADS} threads x {N_ROUNDS} rounds, same nonce each round ===\n")

    print("Prefilter + atomic final nonce commit:")
    fast_failures = race_fast_verify()
    print(f"  {N_ROUNDS - fast_failures}/{N_ROUNDS} rounds correct "
          f"(exactly 1 commit winner, rest replay)\n")

    print("Full engine (AES-GCM) verify:")
    full_rounds = N_ROUNDS // 4
    full_failures = race_full_engine_verify()
    print(f"  {full_rounds - full_failures}/{full_rounds} rounds correct "
          f"(exactly 1 accepted=True, rest rejected)\n")

    total_failures = fast_failures + full_failures
    if total_failures == 0:
        print("PASS: exactly one final replay commit won under concurrent pressure.")
        sys.exit(0)
    else:
        print(f"FAIL: {total_failures} round(s) allowed an invalid final commit count "
              f"for the same nonce -- replay commit is racy.")
        sys.exit(1)


if __name__ == "__main__":
    main()
