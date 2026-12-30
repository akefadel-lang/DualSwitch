#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_hmac_multibuf.h"
#include "dp_sha256_multiblock.h"

#include <immintrin.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int pin_first_allowed_cpu(void) {
#ifdef __linux__
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed)) continue;
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        return pthread_setaffinity_np(pthread_self(), sizeof(one), &one) == 0;
    }
#endif
    return 0;
}

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3701020304050607);
    cfg->receiver_id = UINT64_C(0x3711121314151617);
    cfg->session_id = UINT64_C(0x3721222324252627);
    cfg->aad_flags = 0x3701u;
    cfg->nonce_prefix[0] = 0x37u;
    cfg->nonce_prefix[1] = 0x48u;
    cfg->nonce_prefix[2] = 0x59u;
    cfg->nonce_prefix[3] = 0x6au;
    for (size_t i = 0u; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

__attribute__((target("avx512f")))
static uint16_t compare_pair_strided(
    const uint8_t *base, size_t stride,
    const uint32_t hmac_a[8][16], const uint32_t hmac_b[8][16]) {
    __m512i tags[16];
    const size_t sig_offset = 18u + DP_CIPHERTEXT_FIELD_LEN;
    dp_transpose16x16_be32_avx512bw_strided(base, stride, sig_offset, tags);
    __mmask16 ma = UINT16_MAX, mb = UINT16_MAX;
    for (int word = 0; word < 8; ++word) {
        ma &= _mm512_cmpeq_epi32_mask(
            _mm512_load_si512((const void *)hmac_a[word]), tags[word]);
        mb &= _mm512_cmpeq_epi32_mask(
            _mm512_load_si512((const void *)hmac_b[word]), tags[8 + word]);
    }
    return (uint16_t)(ma & mb);
}

static void print_metric(const char *name, uint64_t elapsed_ns,
                         size_t iterations, size_t records_per_iteration,
                         uint64_t sink) {
    const double ns_iter = (double)elapsed_ns / (double)iterations;
    const double records = (double)iterations * (double)records_per_iteration;
    const double ns_record = (double)elapsed_ns / records;
    const double mrecords_s = 1000.0 / ns_record;
    const double gbps = mrecords_s * 338.0 * 8.0 / 1000.0;
    printf("stage=%s elapsed_ns=%llu iterations=%zu records_per_iter=%zu "
           "ns_iter=%.3f ns_record=%.3f us_iter=%.6f mrecords_s=%.6f "
           "record_gbps=%.6f sink=%llu\n",
           name, (unsigned long long)elapsed_ns, iterations,
           records_per_iteration, ns_iter, ns_record, ns_iter / 1000.0,
           mrecords_s, gbps, (unsigned long long)sink);
}

int main(int argc, char **argv) {
    const size_t iterations = argc > 1
        ? (size_t)strtoull(argv[1], NULL, 10) : 300000u;
    if (!pin_first_allowed_cpu()) {
        fputs("affinity failed\n", stderr);
        return 2;
    }
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_avx512bw_shuffle_transpose_enabled()) {
        puts("SKIP: AVX-512BW transpose unavailable");
        return 0;
    }

    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t batch;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[32];
    uint8_t *packet_ptrs[32];
    uint64_t seq[32], ts[32], nonces[32];
    make_config(&cfg);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_receiver_init(&receiver, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_BATCH32) != 0)
        return 3;
    for (size_t lane = 0; lane < 32u; ++lane) {
        seq[lane] = UINT64_C(0x37000000) + lane + 1u;
        ts[lane] = UINT64_C(1700000000000) + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 13u + i * 7u + 1u);
        payload_ptrs[lane] = payload[lane];
        packet_ptrs[lane] = batch.wire[lane];
    }
    if (dp_b240_builder_build_batch32(
            &builder, seq, ts, payload_ptrs, packet_ptrs) != 0)
        return 4;

    _Alignas(64) uint32_t commitment[8][16];
    _Alignas(64) uint32_t hmac_a[8][16];
    _Alignas(64) uint32_t hmac_b[8][16];
    volatile uint64_t sink = 0u;

    for (size_t warm = 0; warm < 1024u; ++warm) {
        dp_sha256_block240_commitment_state_16way_strided_mode(
            batch.wire[0], DP_PACKET_LEN, commitment, 1);
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &receiver.prefilter.key_a, &receiver.prefilter.key_b,
            commitment, hmac_a, hmac_b);
        sink ^= compare_pair_strided(batch.wire[0], DP_PACKET_LEN,
                                     hmac_a, hmac_b);
    }

    uint64_t start = now_ns();
    for (size_t i = 0; i < iterations; ++i) {
        dp_sha256_block240_commitment_state_16way_strided_mode(
            batch.wire[0], DP_PACKET_LEN, commitment, 1);
        sink ^= commitment[i & 7u][i & 15u];
    }
    print_metric("commitment16", now_ns() - start, iterations, 16u, sink);

    dp_sha256_block240_commitment_state_16way_strided_mode(
        batch.wire[0], DP_PACKET_LEN, commitment, 1);
    start = now_ns();
    for (size_t i = 0; i < iterations; ++i) {
        dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
            &receiver.prefilter.key_a, &receiver.prefilter.key_b,
            commitment, hmac_a, hmac_b);
        sink ^= hmac_a[i & 7u][i & 15u];
    }
    print_metric("dual_hmac16", now_ns() - start, iterations, 16u, sink);

    dp_hmac_block240_pulse_pair_state_avx512_16way_prevalidated(
        &receiver.prefilter.key_a, &receiver.prefilter.key_b,
        commitment, hmac_a, hmac_b);
    start = now_ns();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= compare_pair_strided(batch.wire[0], DP_PACKET_LEN,
                                     hmac_a, hmac_b);
    print_metric("tag_compare16", now_ns() - start, iterations, 16u, sink);

    start = now_ns();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= dp_fast_verify_packed16_mask(
            &receiver.prefilter, batch.wire[0], DP_PACKET_LEN,
            DP_PACKET_LEN, nonces);
    print_metric("prefilter16", now_ns() - start, iterations, 16u, sink);

    start = now_ns();
    for (size_t i = 0; i < iterations; ++i)
        sink ^= dp_fast_verify_packed32_mask(
            &receiver.prefilter, batch.wire[0], DP_PACKET_LEN,
            DP_PACKET_LEN, nonces);
    print_metric("prefilter32", now_ns() - start, iterations, 32u, sink);

    start = now_ns();
    for (size_t i = 0; i < iterations; ++i) {
        const uint16_t low = dp_fast_verify_packed16_mask(
            &receiver.prefilter, batch.wire[0], DP_PACKET_LEN,
            DP_PACKET_LEN, nonces);
        const uint16_t high = dp_fast_verify_packed16_mask(
            &receiver.prefilter, batch.wire[16], DP_PACKET_LEN,
            DP_PACKET_LEN, nonces + 16);
        sink ^= (uint32_t)low | ((uint32_t)high << 16);
    }
    print_metric("prefilter32_two16", now_ns() - start, iterations, 32u, sink);

    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    return 0;
}
