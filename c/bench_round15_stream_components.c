#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int first_allowed_cpu(void) {
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) != 0) return -1;
    for (int i = 0; i < CPU_SETSIZE; ++i) if (CPU_ISSET(i, &set)) return i;
    return -1;
}

static int pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
}

static void make_config(dp_b240_session_config_t *c) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x10000001);
    c->receiver_id = UINT64_C(0x20000001);
    c->session_id = UINT64_C(0x30000001);
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1;
    c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = 0xc3;
    c->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)i;
        c->hmac_key_a[i] = (uint8_t)(0x20 + i);
        c->hmac_key_b[i] = (uint8_t)(0x40 + i);
    }
}

static void bind_batch(dp_b240_packed_batch32_t *batch,
                       uint8_t *out[32], const uint8_t *in[32]) {
    dp_b240_packed_batch32_bind(batch, out, in);
}

static double wire_gbps(size_t batches, double sec) {
    return (double)batches * 32.0 * (double)DP_PACKET_LEN * 8.0 / sec / 1e9;
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 16384u;
    const int reps = argc > 2 ? atoi(argv[2]) : 5;
    const int cpu = first_allowed_cpu();
    if (cpu < 0 || !pin_cpu(cpu)) {
        fprintf(stderr, "failed to pin CPU\n");
        return 2;
    }

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) {
        puts("SKIP: resolved VAES/VPCLMUL MB16 backend unavailable");
        return 0;
    }

    dp_b240_session_config_t cfg;
    dp_b240_builder_t tx;
    dp_b240_receiver_t rx;
    make_config(&cfg);
    if (dp_b240_builder_init(&tx, &cfg) != 0 ||
        dp_b240_receiver_init(&rx, &cfg) != 0)
        return 3;
    if (dp_b240_builder_set_gcm_backend(&tx, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_gcm_backend(&rx, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_prefilter_backend(&rx, DP_B240_PREFILTER_BATCH32) != 0)
        return 4;
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(&tx,
            DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return 5;

    dp_b240_packed_batch32_t *store = aligned_alloc(64, batches * sizeof(*store));
    if (!store) return 6;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint64_t seq[32], ts[32];
    for (size_t lane = 0; lane < 32; ++lane) {
        payloads[lane] = payload[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 7u + i);
    }
    for (size_t b = 0; b < batches; ++b) {
        uint8_t *packet_out[32];
        bind_batch(&store[b], packet_out, NULL);
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = (uint64_t)b * 32u + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) + (uint64_t)b * 32u + lane;
        }
        if (dp_b240_builder_build_batch32(&tx, seq, ts, payloads, packet_out) != 0)
            return 7;
    }

    uint8_t plain[32][DP_B240_PAYLOAD_LEN];
    uint64_t nonces[32];
    volatile uint64_t sink = 0;

    for (int rep = 0; rep < reps; ++rep) {
        double t0, t1;
        uint32_t mask = 0;
        uint16_t gmask = 0;

        t0 = now_sec();
        for (size_t b = 0; b < batches; ++b) {
            mask ^= dp_fast_verify_packed32_mask(&rx.prefilter,
                store[b].wire[0], DP_PACKET_LEN, DP_PACKET_LEN, nonces);
        }
        t1 = now_sec();
        printf("rep=%d phase=prefilter_stream sec=%.9f gbps=%.6f sink=%u\n",
               rep, t1 - t0, wire_gbps(batches, t1 - t0), mask);

        t0 = now_sec();
        for (size_t b = 0; b < batches; ++b) {
            gmask ^= dp_gcm_mb16_decrypt_block240_packed_trusted(
                &rx.gcm_mb, rx.config.nonce_prefix, rx.aad_template,
                store[b].wire[0], DP_PACKET_LEN, 18u,
                18u + DP_B240_PAYLOAD_LEN, plain[0], DP_B240_PAYLOAD_LEN);
            gmask ^= dp_gcm_mb16_decrypt_block240_packed_trusted(
                &rx.gcm_mb, rx.config.nonce_prefix, rx.aad_template,
                store[b].wire[16], DP_PACKET_LEN, 18u,
                18u + DP_B240_PAYLOAD_LEN, plain[16], DP_B240_PAYLOAD_LEN);
        }
        t1 = now_sec();
        printf("rep=%d phase=gcm_stream sec=%.9f gbps=%.6f sink=%u\n",
               rep, t1 - t0, wire_gbps(batches, t1 - t0), gmask);

        t0 = now_sec();
        for (size_t b = 0; b < batches; ++b) {
            const uint32_t m = dp_fast_verify_packed32_mask(&rx.prefilter,
                store[b].wire[0], DP_PACKET_LEN, DP_PACKET_LEN, nonces);
            const uint16_t lo = dp_gcm_mb16_decrypt_block240_packed_trusted(
                &rx.gcm_mb, rx.config.nonce_prefix, rx.aad_template,
                store[b].wire[0], DP_PACKET_LEN, 18u,
                18u + DP_B240_PAYLOAD_LEN, plain[0], DP_B240_PAYLOAD_LEN);
            const uint16_t hi = dp_gcm_mb16_decrypt_block240_packed_trusted(
                &rx.gcm_mb, rx.config.nonce_prefix, rx.aad_template,
                store[b].wire[16], DP_PACKET_LEN, 18u,
                18u + DP_B240_PAYLOAD_LEN, plain[16], DP_B240_PAYLOAD_LEN);
            sink ^= (uint64_t)m ^ lo ^ ((uint64_t)hi << 16);
        }
        t1 = now_sec();
        printf("rep=%d phase=prefilter_gcm_stream sec=%.9f gbps=%.6f sink=%llu\n",
               rep, t1 - t0, wire_gbps(batches, t1 - t0),
               (unsigned long long)sink);

        /* Fresh receiver because replay state is monotonic. */
        dp_b240_receiver_free(&rx);
        if (dp_b240_receiver_init(&rx, &cfg) != 0 ||
            dp_b240_receiver_set_gcm_backend(&rx, DP_B240_GCM_VAES_MB16) != 0 ||
            dp_b240_receiver_set_prefilter_backend(&rx, DP_B240_PREFILTER_BATCH32) != 0)
            return 8;

        t0 = now_sec();
        size_t accepted = 0;
        for (size_t b = 0; b < batches; ++b)
            accepted += dp_b240_receive_packed32_owned_count(&rx, &store[b], plain);
        t1 = now_sec();
        printf("rep=%d phase=full_receive_stream sec=%.9f gbps=%.6f accepted=%zu\n",
               rep, t1 - t0, wire_gbps(batches, t1 - t0), accepted);
    }

    dp_b240_receiver_free(&rx);
    dp_b240_builder_free(&tx);
    free(store);
    return 0;
}
