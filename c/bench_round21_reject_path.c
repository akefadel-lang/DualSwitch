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

static int pin_first_cpu(void) {
    cpu_set_t allowed, one;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed)) continue;
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        return sched_setaffinity(0, sizeof(one), &one) == 0;
    }
    return 0;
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

static int init_builder(dp_b240_builder_t *b,
                        const dp_b240_session_config_t *cfg) {
    if (dp_b240_builder_init(b, cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(b, DP_B240_GCM_VAES_MB16) != 0)
        return -1;
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            b, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        return -1;
    return 0;
}

static int init_receiver(dp_b240_receiver_t *r,
                         const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(r, cfg) != 0 ||
        dp_b240_receiver_set_gcm_backend(r, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_prefilter_backend(
            r, DP_B240_PREFILTER_BATCH32) != 0)
        return -1;
    return 0;
}

static double gbps(size_t batches, double sec) {
    return (double)batches * 32.0 * (double)DP_PACKET_LEN * 8.0 / sec / 1e9;
}

static void run_case(const char *name,
                     const dp_b240_session_config_t *cfg,
                     const dp_b240_packed_batch32_t *store,
                     size_t batches, size_t expected_per_batch) {
    dp_b240_receiver_t rx;
    uint8_t plain[32][DP_B240_PAYLOAD_LEN];
    size_t accepted = 0;
    if (init_receiver(&rx, cfg) != 0) abort();
    const double t0 = now_sec();
    for (size_t b = 0; b < batches; ++b)
        accepted += dp_b240_receive_packed32_owned_count(
            &rx, &store[b], plain);
    const double elapsed = now_sec() - t0;
    if (accepted != batches * expected_per_batch) abort();
    printf("phase=%s batches=%zu accepted=%zu sec=%.9f gbps=%.6f\n",
           name, batches, accepted, elapsed, gbps(batches, elapsed));
    dp_b240_receiver_free(&rx);
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1
        ? (size_t)strtoull(argv[1], NULL, 10) : 4096u;
    dp_b240_session_config_t cfg, wrong_cfg;
    dp_b240_builder_t good_builder, wrong_builder;
    dp_b240_packed_batch32_t *valid = NULL, *hmac_bad = NULL, *gcm_bad = NULL;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint64_t seq[32], ts[32];

    if (!pin_first_cpu()) return 2;
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) return 0;
    make_config(&cfg);
    wrong_cfg = cfg;
    wrong_cfg.encryption_key[0] ^= 0x5au;
    if (init_builder(&good_builder, &cfg) != 0 ||
        init_builder(&wrong_builder, &wrong_cfg) != 0)
        return 3;

    valid = aligned_alloc(64, batches * sizeof(*valid));
    hmac_bad = aligned_alloc(64, batches * sizeof(*hmac_bad));
    gcm_bad = aligned_alloc(64, batches * sizeof(*gcm_bad));
    if (!valid || !hmac_bad || !gcm_bad) return 4;
    for (size_t lane = 0; lane < 32; ++lane) {
        payloads[lane] = payload[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 17u + i * 3u);
    }

    for (size_t b = 0; b < batches; ++b) {
        uint8_t *good_out[32], *wrong_out[32];
        dp_b240_packed_batch32_bind(&valid[b], good_out, NULL);
        dp_b240_packed_batch32_bind(&gcm_bad[b], wrong_out, NULL);
        for (size_t lane = 0; lane < 32; ++lane) {
            seq[lane] = (uint64_t)b * 32u + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) + (uint64_t)b * 32u + lane;
        }
        if (dp_b240_builder_build_batch32(&good_builder, seq, ts, payloads,
                                          good_out) != 0 ||
            dp_b240_builder_build_batch32(&wrong_builder, seq, ts, payloads,
                                          wrong_out) != 0)
            return 5;
        memcpy(&hmac_bad[b], &valid[b], sizeof(valid[b]));
        hmac_bad[b].wire[7][18u + DP_B240_PAYLOAD_LEN +
                            DP_B240_GCM_TAG_LEN] ^= 1u;
        /* Replace only lane 11 with the packet authenticated under the same
         * HMAC keys but encrypted/tagged with the wrong AES key. */
        {
            uint8_t wrong_lane[DP_PACKET_LEN];
            memcpy(wrong_lane, gcm_bad[b].wire[11], DP_PACKET_LEN);
            memcpy(&gcm_bad[b], &valid[b], sizeof(valid[b]));
            memcpy(gcm_bad[b].wire[11], wrong_lane, DP_PACKET_LEN);
        }
    }

    run_case("valid", &cfg, valid, batches, 32u);
    run_case("one_hmac_reject", &cfg, hmac_bad, batches, 31u);
    run_case("one_gcm_reject", &cfg, gcm_bad, batches, 31u);

    free(gcm_bad);
    free(hmac_bad);
    free(valid);
    dp_b240_builder_free(&wrong_builder);
    dp_b240_builder_free(&good_builder);
    return 0;
}
