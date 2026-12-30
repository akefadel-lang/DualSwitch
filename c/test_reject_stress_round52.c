/* Round 52/60: single-record rejection, mixed packed prefixes and full batches.
 * Compare the active output lanes with an independent receiver. */
#include "dp_block240.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *config, uint64_t shard) {
    memset(config, 0, sizeof(*config));
    config->sender_id = 0x0102030405060708ULL + shard;
    config->receiver_id = 0x1112131415161718ULL;
    config->session_id = 0x2122232425262728ULL + shard;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa1 + shard);
    config->nonce_prefix[1] = 0xb2;
    config->nonce_prefix[2] = 0xc3;
    config->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        config->encryption_key[i] = (uint8_t)(i + shard * 7u);
        config->hmac_key_a[i] = (uint8_t)(0x20 + i + shard * 11u);
        config->hmac_key_b[i] = (uint8_t)(0x40 + i + shard * 13u);
    }
}

static unsigned long g_checked = 0;
static unsigned long g_false_accepts = 0;
static unsigned long g_leaked_plaintext = 0;

static int payload_is_zeroed(const uint8_t payload[DP_B240_PAYLOAD_LEN]) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        if (payload[i] != 0u) return 0;
    return 1;
}

/* Feeds one (possibly corrupted) wire buffer through the single-packet
 * path. must_reject: 1 if this input must never be ACCEPTED. */
static void check_single(dp_b240_receiver_t *receiver, const uint8_t *wire,
                         size_t len, int must_reject, const char *label) {
    uint8_t out[DP_B240_PAYLOAD_LEN];
    memset(out, 0xAA, sizeof(out)); /* poison, so a leak would be visible */
    dp_b240_receive_result_t r =
        dp_b240_receive_packet_owned(receiver, wire, len, out);
    ++g_checked;
    if (must_reject) {
        if (r.status == DP_B240_RECEIVE_ACCEPTED) {
            fprintf(stderr, "[FALSE ACCEPT] %s (single) -- status=ACCEPTED, "
                    "reason=%s\n", label, r.reason ? r.reason : "(null)");
            ++g_false_accepts;
        } else if ((r.status == DP_B240_RECEIVE_GCM_FAILED ||
                   r.status == DP_B240_RECEIVE_REPLAY) &&
                  !payload_is_zeroed(out)) {
            /* Only these two statuses mean decrypt_payload() ran (GCM
             * auth failed after a valid prefilter, or replay caught a
             * packet that DID decrypt successfully first). For
             * PREFILTER_REJECTED / BAD_LENGTH / INTERNAL_ERROR, GCM
             * decrypt never executed, so out_payload legitimately still
             * holds our 0xAA poison -- that is not a leak, there was
             * never any plaintext to leak. */
            fprintf(stderr, "[LEAK] %s (single) -- rejected (%s) after "
                    "decrypt ran, but out_payload not cleansed\n", label,
                    r.reason ? r.reason : "(null)");
            ++g_leaked_plaintext;
        }
    }
}

static dp_b240_receive_status_t expected_status(size_t pass, size_t i) {
    if (pass == 3) return DP_B240_RECEIVE_PREFILTER_REJECTED;
    if (pass == 2) return DP_B240_RECEIVE_REPLAY;
    if (pass == 1) return i % 4 == 3 ? DP_B240_RECEIVE_REPLAY : DP_B240_RECEIVE_ACCEPTED;
    if (i % 4 == 3) return DP_B240_RECEIVE_ACCEPTED;
    if (i % 4 == 1) return DP_B240_RECEIVE_GCM_FAILED;
    return DP_B240_RECEIVE_PREFILTER_REJECTED;
}

static int check_widths(const dp_b240_session_config_t *cfg) {
    dp_b240_session_config_t other = *cfg;
    other.encryption_key[0] ^= 1u; /* same Pulse keys, wrong GCM key */
    dp_b240_packed_batch32_t good, mixed, bad;
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
        uint8_t msg[DP_B240_PAYLOAD_LEN];
        memset(msg, (int)i, sizeof(msg)); /* lane zero is valid all-zero plaintext */
        if (dp_b240_build_packet(cfg, 1000 + i, 123, msg, good.wire[i])) return 1;
        memcpy(bad.wire[i], good.wire[i], DP_PACKET_LEN);
        bad.wire[i][DP_PACKET_LEN - 64] ^= 1u;
        memcpy(mixed.wire[i], good.wire[i], DP_PACKET_LEN);
        if (i % 4 == 0) mixed.wire[i][DP_PACKET_LEN - 64] ^= 1u;
        if (i % 4 == 1 && dp_b240_build_packet(&other, 1000 + i, 123, msg, mixed.wire[i]))
            return 1;
        if (i % 4 == 2) mixed.wire[i][DP_PACKET_LEN - 1] ^= 1u;
    }
    const dp_b240_packed_batch32_t *passes[] = {&mixed, &good, &good, &bad};
    for (size_t n = 1; n <= DP_B240_BATCH_WIDTH; ++n) {
        dp_b240_receiver_t rx[4];
        size_t ready = 0;
        int failed = 0;
        for (; ready < 4; ++ready) {
            if (dp_b240_receiver_init(&rx[ready], cfg)) { failed = 1; break; }
        }
        for (size_t pass = 0; pass < 4 && !failed; ++pass) {
            const dp_b240_packed_batch32_t *batch = passes[pass];
            uint8_t expected[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN] = {{0}};
            uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
            const uint8_t *in_ptrs[DP_B240_BATCH_WIDTH];
            uint8_t *out_ptrs[DP_B240_BATCH_WIDTH];
            uint32_t mask = 0;
            for (size_t i = 0; i < n; ++i) {
                in_ptrs[i] = batch->wire[i];
                out_ptrs[i] = out[i];
                dp_b240_receive_result_t r = dp_b240_receive_packet_owned(
                    &rx[0], in_ptrs[i], DP_PACKET_LEN, expected[i]);
                if (r.status != expected_status(pass, i)) failed = 1;
                if (r.status == DP_B240_RECEIVE_ACCEPTED) mask |= UINT32_C(1) << i;
            }
            const size_t count = (size_t)__builtin_popcount(mask);
            memset(out, 0xaa, sizeof(out));
            if (dp_b240_receive_packed_owned_count_n(&rx[1], batch, n, out) != count ||
                memcmp(out, expected, n * DP_B240_PAYLOAD_LEN)) failed = 1;
            memset(out, 0xaa, sizeof(out));
            if (dp_b240_receive_packed_owned_mask_n(&rx[2], batch, n, out) != mask ||
                memcmp(out, expected, n * DP_B240_PAYLOAD_LEN)) failed = 1;
            if (n == DP_B240_BATCH_WIDTH) {
                dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH];
                memset(out, 0, sizeof(out));
                if (dp_b240_receive_batch32_owned(&rx[3], in_ptrs, out_ptrs, results) != count ||
                    memcmp(out, expected, sizeof(out))) failed = 1;
                for (size_t i = 0; i < n; ++i)
                    if (results[i].status != expected_status(pass, i)) failed = 1;
            }
            if (failed) fprintf(stderr, "receiver mismatch n=%zu pass=%zu\n", n, pass);
        }
        while (ready) dp_b240_receiver_free(&rx[--ready]);
        if (failed) return 1;
    }
    puts("PASS packed count/mask widths 1..32 and detailed Batch32: mixed, recovery, replay, all rejected");
    return 0;
}

int main(void) {
    dp_b240_session_config_t cfg;
    make_config(&cfg, 0);
    if (check_widths(&cfg)) return 1;
    dp_b240_receiver_t receiver;
    if (dp_b240_receiver_init(&receiver, &cfg) != 0) {
        fprintf(stderr, "receiver init failed\n");
        return 1;
    }
    printf("=== Round 52 (Kori A): hylkaysreittien stressitesti ===\n");

    /* Field offsets, from the wire layout documented in dp_packet.h:
     * nonce(8) | timestamp(8) | version+suite(2) | ciphertext-field(256:
     *   ciphertext ... | tag ) | HMAC A(32) | HMAC B(32) = 338 total.
     * We treat the ciphertext-field as opaque and flip bytes at a few
     * offsets within it (early = ciphertext-ish, late = tag-ish) rather
     * than assuming an exact GCM tag boundary that isn't part of the
     * public wire contract tested here. */
    const size_t OFF_HMAC_A = DP_PACKET_LEN - 64u; /* 32B A, 32B B at tail */
    const size_t OFF_HMAC_B = DP_PACKET_LEN - 32u;
    const size_t OFF_CIPHER_EARLY = 20u;   /* just past the 18B header */
    const size_t OFF_CIPHER_LATE = DP_PACKET_LEN - 66u; /* end of cipher field */

    const int N_PACKETS = 200; /* corrupted variants per packet built */
    for (int p = 0; p < N_PACKETS; ++p) {
        uint64_t seq = (uint64_t)p + 1u;
        uint64_t ts = 1700000000000ULL + (uint64_t)p;
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        for (size_t k = 0; k < DP_B240_PAYLOAD_LEN; ++k)
            payload[k] = (uint8_t)((k * 17u + 3u + p) & 0xffu);

        uint8_t good[DP_PACKET_LEN];
        if (dp_b240_build_packet(&cfg, seq, ts, payload, good) != 0) {
            fprintf(stderr, "build failed at p=%d\n", p);
            dp_b240_receiver_free(&receiver);
            return 1;
        }

        uint8_t variant[DP_PACKET_LEN];

        /* 1) bad HMAC A */
        memcpy(variant, good, DP_PACKET_LEN);
        variant[OFF_HMAC_A] ^= 0xFFu;
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "bad-hmac-a");

        /* 2) bad HMAC B */
        memcpy(variant, good, DP_PACKET_LEN);
        variant[OFF_HMAC_B] ^= 0xFFu;
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "bad-hmac-b");

        /* 3) bad both */
        memcpy(variant, good, DP_PACKET_LEN);
        variant[OFF_HMAC_A] ^= 0xFFu;
        variant[OFF_HMAC_B] ^= 0xFFu;
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "bad-hmac-both");

        /* 4) bad ciphertext, early byte (post-auth, HMAC still valid ==
         * commitment covers this, so this must ALSO be prefilter-rejected
         * since commitment includes ciphertext bytes) */
        memcpy(variant, good, DP_PACKET_LEN);
        variant[OFF_CIPHER_EARLY] ^= 0xFFu;
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "bad-cipher-early");

        /* 5) bad ciphertext/tag region, late byte */
        memcpy(variant, good, DP_PACKET_LEN);
        variant[OFF_CIPHER_LATE] ^= 0xFFu;
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "bad-cipher-late");

        /* 6) zeroed sequence number (first 8 bytes = nonce/seq per wire) */
        memcpy(variant, good, DP_PACKET_LEN);
        memset(variant, 0, 8u);
        check_single(&receiver, variant, DP_PACKET_LEN, 1, "zero-sequence");

        /* 7) truncated lengths */
        {
            size_t trunc_lens[] = {0u, 1u, 17u, 18u, 100u,
                                   DP_PACKET_LEN - 1u};
            for (size_t t = 0; t < sizeof(trunc_lens) / sizeof(trunc_lens[0]);
                 ++t) {
                check_single(&receiver, good, trunc_lens[t], 1, "truncated");
            }
        }

        /* 8) pure random garbage, never built by the builder */
        {
            uint8_t garbage[DP_PACKET_LEN];
            uint32_t rstate = (uint32_t)(p * 2654435761u + 12345u);
            for (size_t k = 0; k < DP_PACKET_LEN; ++k) {
                rstate = rstate * 1103515245u + 12345u;
                garbage[k] = (uint8_t)(rstate >> 16);
            }
            check_single(&receiver, garbage, DP_PACKET_LEN, 1, "garbage");
        }

        /* 9) the GOOD packet must be accepted exactly once, then its
         * replay MUST be rejected (duplicate). This is the one case
         * where must_reject is 0 for the first call. */
        {
            uint8_t out[DP_B240_PAYLOAD_LEN];
            dp_b240_receive_result_t r =
                dp_b240_receive_packet_owned(&receiver, good, DP_PACKET_LEN,
                                             out);
            ++g_checked;
            if (r.status != DP_B240_RECEIVE_ACCEPTED || memcmp(out, payload, sizeof(out))) {
                fprintf(stderr, "[UNEXPECTED REJECT] good packet p=%d "
                        "rejected: %s\n", p, r.reason ? r.reason : "?");
                ++g_false_accepts; /* count as a failure either way */
            }
            /* Now replay it -- must be rejected. */
            check_single(&receiver, good, DP_PACKET_LEN, 1, "replay-dup");
        }
    }

    dp_b240_receiver_free(&receiver);

    printf("checked %lu corrupted/edge inputs across %d base packets\n",
           g_checked, N_PACKETS);
    printf("false accepts: %lu | leaked plaintext on reject: %lu\n",
           g_false_accepts, g_leaked_plaintext);

    if (g_false_accepts == 0 && g_leaked_plaintext == 0) {
        printf("\n==== ALL EXECUTED TESTS PASSED ====\n");
        return 0;
    }
    printf("\n==== TEST FAILURE ====\n");
    return 1;
}
