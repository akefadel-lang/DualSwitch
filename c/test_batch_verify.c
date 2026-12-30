/* OpenSSL-free equivalence test for the v6 AVX2 commitment prefilter. */
#include "dp_fast_verify_batch.h"
#include "dp_packet.h"
#include "dp_sha256_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COMMIT_INPUT_LEN (18 + DP_CIPHERTEXT_FIELD_LEN)

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; ++i) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_message(uint8_t msg[DP_PULSE_MESSAGE_LEN],
                          const char domain[6],
                          const uint8_t commitment[32],
                          uint64_t pulse_id) {
    memcpy(msg, domain, 6);
    memcpy(msg + 6, commitment, 32);
    put_u64_le(msg + 38, pulse_id);
}

static void build_packet_local(uint64_t nonce, uint64_t timestamp,
                               const uint8_t *ciphertext, size_t ciphertext_len,
                               const dp_hmac_key_t *key_a,
                               const dp_hmac_key_t *key_b,
                               uint8_t out[DP_PACKET_LEN]) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN];
    uint8_t msg_b[DP_PULSE_MESSAGE_LEN];
    memset(out, 0, DP_PACKET_LEN);
    put_u64_le(out, nonce);
    put_u64_le(out + 8, timestamp);
    out[16] = DP_VERSION;
    out[17] = DP_ALGO_SUITE;
    memcpy(out + 18, ciphertext, ciphertext_len);
    dp_sha256(out, COMMIT_INPUT_LEN, commitment);
    build_message(msg_a, DP_DOMAIN_A, commitment, 0);
    build_message(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a), out + COMMIT_INPUT_LEN) != 0) abort();
    if (dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b), out + COMMIT_INPUT_LEN + 32) != 0) abort();
}

static dp_batch_verify_outcome_t verify_scalar(const dp_hmac_key_t *key_a,
                                                const dp_hmac_key_t *key_b,
                                                const uint8_t *pkt) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    uint8_t digest_a[32], digest_b[32];
    if (pkt[16] != DP_VERSION) return DP_BVERIFY_UNSUPPORTED_VERSION;
    if (pkt[17] != DP_ALGO_SUITE) return DP_BVERIFY_UNSUPPORTED_SUITE;
    dp_sha256(pkt, COMMIT_INPUT_LEN, commitment);
    build_message(msg_a, DP_DOMAIN_A, commitment, 0);
    build_message(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a), digest_a) != 0) return DP_BVERIFY_BAD_LENGTH;
    if (memcmp(digest_a, pkt + COMMIT_INPUT_LEN, 32) != 0) return DP_BVERIFY_HMAC_A_FAILED;
    if (dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b), digest_b) != 0) return DP_BVERIFY_BAD_LENGTH;
    if (memcmp(digest_b, pkt + COMMIT_INPUT_LEN + 32, 32) != 0) return DP_BVERIFY_HMAC_B_FAILED;
    return DP_BVERIFY_PREFILTER_VALID;
}

int main(void) {
    int ok = 1;
    srand(2026);
    for (int session = 0; session < 100; ++session) {
        uint8_t key_a_bytes[24], key_b_bytes[24];
        dp_hmac_key_t key_a, key_b;
        dp_fast_verifier_batch_t batch_verifier;
        uint8_t packets[4][DP_PACKET_LEN];
        const uint8_t *packet_ptrs[4];
        dp_batch_verify_outcome_t outcomes[4];
        uint64_t nonces[4];

        for (int i = 0; i < 24; ++i) {
            key_a_bytes[i] = (uint8_t)(rand() & 0xFF);
            key_b_bytes[i] = (uint8_t)(rand() & 0xFF);
        }
        dp_hmac_key_init(&key_a, key_a_bytes, sizeof(key_a_bytes));
        dp_hmac_key_init(&key_b, key_b_bytes, sizeof(key_b_bytes));
        if (dp_fast_verifier_batch_init(&batch_verifier,
                                        key_a_bytes, sizeof(key_a_bytes),
                                        key_b_bytes, sizeof(key_b_bytes)) != 0) return 1;

        for (int p = 0; p < 4; ++p) {
            uint8_t ciphertext[32];
            uint64_t nonce = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            uint64_t timestamp = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            for (size_t i = 0; i < sizeof(ciphertext); ++i) ciphertext[i] = (uint8_t)(rand() & 0xFF);
            build_packet_local(nonce, timestamp, ciphertext, sizeof(ciphertext), &key_a, &key_b, packets[p]);
            packet_ptrs[p] = packets[p];
        }
        packets[2][18 + 9] ^= 0x40; /* HMAC must fail after ciphertext mutation. */
        packets[3][16] = 9;        /* Unsupported version must be gated explicitly. */

        dp_fast_verify_batch4(&batch_verifier, packet_ptrs, DP_PACKET_LEN, outcomes, nonces);
        for (int p = 0; p < 4; ++p) {
            dp_batch_verify_outcome_t expected = verify_scalar(&key_a, &key_b, packets[p]);
            if (outcomes[p] != expected) {
                printf("mismatch session=%d packet=%d batch=%d scalar=%d\n",
                       session, p, outcomes[p], expected);
                ok = 0;
            }
        }

        /* Replay state is a separate post-authentication transaction. */
        if (dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 0 ||
            dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 1) {
            printf("replay commit mismatch session=%d\n", session);
            ok = 0;
        }
        dp_fast_verifier_batch_free(&batch_verifier);
    }
    printf("[batch-v6] AVX2 commitment prefilter vs scalar reference: %s\n", ok ? "PASS" : "FAIL");

    int ok8 = 1;
    for (int session = 0; session < 100; ++session) {
        uint8_t key_a_bytes[24], key_b_bytes[24];
        dp_hmac_key_t key_a, key_b;
        dp_fast_verifier_batch_t batch_verifier;
        uint8_t packets[8][DP_PACKET_LEN];
        const uint8_t *packet_ptrs[8];
        dp_batch_verify_outcome_t outcomes[8];
        uint64_t nonces[8];

        for (int i = 0; i < 24; ++i) {
            key_a_bytes[i] = (uint8_t)(rand() & 0xFF);
            key_b_bytes[i] = (uint8_t)(rand() & 0xFF);
        }
        dp_hmac_key_init(&key_a, key_a_bytes, sizeof(key_a_bytes));
        dp_hmac_key_init(&key_b, key_b_bytes, sizeof(key_b_bytes));
        if (dp_fast_verifier_batch_init(&batch_verifier,
                                        key_a_bytes, sizeof(key_a_bytes),
                                        key_b_bytes, sizeof(key_b_bytes)) != 0) return 1;

        for (int p = 0; p < 8; ++p) {
            uint8_t ciphertext[32];
            uint64_t nonce = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            uint64_t timestamp = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            for (size_t i = 0; i < sizeof(ciphertext); ++i) ciphertext[i] = (uint8_t)(rand() & 0xFF);
            build_packet_local(nonce, timestamp, ciphertext, sizeof(ciphertext), &key_a, &key_b, packets[p]);
            packet_ptrs[p] = packets[p];
        }
        packets[2][18 + 9] ^= 0x40; /* HMAC must fail after ciphertext mutation. */
        packets[3][16] = 9;         /* Unsupported version must be gated explicitly. */
        packets[6][18 + 3] ^= 0x11; /* Second mutated packet, in the upper (8-15) lane half. */
        packets[7][17] = 5;         /* Unsupported suite, also in the upper lane half. */

        dp_fast_verify_batch8(&batch_verifier, packet_ptrs, DP_PACKET_LEN, outcomes, nonces);
        for (int p = 0; p < 8; ++p) {
            dp_batch_verify_outcome_t expected = verify_scalar(&key_a, &key_b, packets[p]);
            if (outcomes[p] != expected) {
                printf("mismatch(8) session=%d packet=%d batch=%d scalar=%d\n",
                       session, p, outcomes[p], expected);
                ok8 = 0;
            }
        }

        if (dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 0 ||
            dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 1) {
            printf("replay commit mismatch(8) session=%d\n", session);
            ok8 = 0;
        }
        dp_fast_verifier_batch_free(&batch_verifier);
    }
    printf("[batch8-v6] 16-lane (AVX-512 or AVX2-fallback) prefilter vs scalar reference, backend=%s: %s\n",
           dp_cpu_has_avx512() ? "avx512-16way" : "avx2-8way-fallback", ok8 ? "PASS" : "FAIL");

    ok &= ok8;

    int ok16 = 1;
    for (int session = 0; session < 100; ++session) {
        uint8_t key_a_bytes[24], key_b_bytes[24];
        dp_hmac_key_t key_a, key_b;
        dp_fast_verifier_batch_t batch_verifier;
        uint8_t packets[16][DP_PACKET_LEN];
        const uint8_t *packet_ptrs[16];
        dp_batch_verify_outcome_t outcomes[16];
        uint64_t nonces[16];

        for (int i = 0; i < 24; ++i) {
            key_a_bytes[i] = (uint8_t)(rand() & 0xFF);
            key_b_bytes[i] = (uint8_t)(rand() & 0xFF);
        }
        dp_hmac_key_init(&key_a, key_a_bytes, sizeof(key_a_bytes));
        dp_hmac_key_init(&key_b, key_b_bytes, sizeof(key_b_bytes));
        if (dp_fast_verifier_batch_init(&batch_verifier,
                                        key_a_bytes, sizeof(key_a_bytes),
                                        key_b_bytes, sizeof(key_b_bytes)) != 0) return 1;

        for (int p = 0; p < 16; ++p) {
            uint8_t ciphertext[32];
            uint64_t nonce = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            uint64_t timestamp = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
            for (size_t i = 0; i < sizeof(ciphertext); ++i) ciphertext[i] = (uint8_t)(rand() & 0xFF);
            build_packet_local(nonce, timestamp, ciphertext, sizeof(ciphertext), &key_a, &key_b, packets[p]);
            packet_ptrs[p] = packets[p];
        }
        packets[2][18 + 9] ^= 0x40;   /* HMAC must fail after ciphertext mutation. */
        packets[3][16] = 9;          /* Unsupported version. */
        packets[9][18 + 3] ^= 0x11;  /* Mutated packet in the upper half. */
        packets[10][17] = 5;         /* Unsupported suite in the upper half. */
        packets[15][18 + 20] ^= 0x01; /* Mutated packet at the very last lane. */

        dp_fast_verify_batch16(&batch_verifier, packet_ptrs, DP_PACKET_LEN, outcomes, nonces);
        for (int p = 0; p < 16; ++p) {
            dp_batch_verify_outcome_t expected = verify_scalar(&key_a, &key_b, packets[p]);
            if (outcomes[p] != expected) {
                printf("mismatch(16) session=%d packet=%d batch=%d scalar=%d\n",
                       session, p, outcomes[p], expected);
                ok16 = 0;
            }
        }

        if (dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 0 ||
            dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonces[0]) != 1) {
            printf("replay commit mismatch(16) session=%d\n", session);
            ok16 = 0;
        }
        dp_fast_verifier_batch_free(&batch_verifier);
    }
    printf("[batch16-v6] 32-lane (native AVX-512 16-way commitment) prefilter vs scalar reference, backend=%s: %s\n",
           dp_cpu_has_avx512() ? "avx512-16way" : "avx2-8way-fallback", ok16 ? "PASS" : "FAIL");

    ok &= ok16;

    int oks = 1;
    for (int session = 0; session < 100; ++session) {
        uint8_t key_a_bytes[24], key_b_bytes[24];
        dp_hmac_key_t key_a, key_b;
        dp_fast_verifier_batch_t batch_verifier;
        uint8_t packet[DP_PACKET_LEN];
        dp_batch_verify_outcome_t outcome;
        uint64_t nonce_out;

        for (int i = 0; i < 24; ++i) {
            key_a_bytes[i] = (uint8_t)(rand() & 0xFF);
            key_b_bytes[i] = (uint8_t)(rand() & 0xFF);
        }
        dp_hmac_key_init(&key_a, key_a_bytes, sizeof(key_a_bytes));
        dp_hmac_key_init(&key_b, key_b_bytes, sizeof(key_b_bytes));
        if (dp_fast_verifier_batch_init(&batch_verifier,
                                        key_a_bytes, sizeof(key_a_bytes),
                                        key_b_bytes, sizeof(key_b_bytes)) != 0) return 1;

        uint8_t ciphertext[32];
        uint64_t nonce = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
        uint64_t timestamp = ((uint64_t)rand() << 32) ^ (uint64_t)rand();
        for (size_t i = 0; i < sizeof(ciphertext); ++i) ciphertext[i] = (uint8_t)(rand() & 0xFF);
        build_packet_local(nonce, timestamp, ciphertext, sizeof(ciphertext), &key_a, &key_b, packet);

        /* Spread tamper/unsupported-version/unsupported-suite cases
         * across sessions, same edge cases batch4/8/16 cover per-lane,
         * since this path has only one packet per session. */
        if (session % 5 == 2) packet[18 + 9] ^= 0x40;   /* HMAC must fail after ciphertext mutation. */
        if (session % 5 == 3) packet[16] = 9;           /* Unsupported version. */
        if (session % 5 == 4) packet[17] = 5;           /* Unsupported suite. */

        dp_fast_verify_single_shani(&batch_verifier, packet, DP_PACKET_LEN, &outcome, &nonce_out);
        dp_batch_verify_outcome_t expected = verify_scalar(&key_a, &key_b, packet);
        if (outcome != expected) {
            printf("mismatch(shani) session=%d shani=%d scalar=%d\n", session, outcome, expected);
            oks = 0;
        }
        if (nonce_out != nonce) {
            printf("nonce mismatch(shani) session=%d\n", session);
            oks = 0;
        }

        if (dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonce_out) != 0 ||
            dp_fast_verifier_batch_commit_nonce(&batch_verifier, nonce_out) != 1) {
            printf("replay commit mismatch(shani) session=%d\n", session);
            oks = 0;
        }
        dp_fast_verifier_batch_free(&batch_verifier);
    }
    printf("[batch1-shani-v6] single-packet prefilter vs scalar reference, backend=%s: %s\n",
           dp_cpu_has_sha_ni() ? "sha-ni" : "sha-ni(scalar-fallback, SHA not present)", oks ? "PASS" : "FAIL");

    ok &= oks;
    return ok ? 0 : 1;
}
