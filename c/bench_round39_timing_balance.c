#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define STAGES 7

enum {
    S_PREFILTER_LOW16 = 0,
    S_GCM_LOW16,
    S_PREFILTER_HIGH16,
    S_GCM_HIGH16,
    S_REPLAY32,
    S_COMPONENT_TOTAL,
    S_FULL_RECEIVE,
};

static const char *stage_names[STAGES] = {
    "prefilter_low16", "gcm_low16", "prefilter_high16", "gcm_high16",
    "replay32", "half_pipeline_component_total", "production_full_receive"
};

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int pin_first_allowed_cpu(void) {
#ifdef __linux__
    cpu_set_t allowed;
    CPU_ZERO(&allowed);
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
    cfg->sender_id = UINT64_C(0x3901020304050607);
    cfg->receiver_id = UINT64_C(0x3911121314151617);
    cfg->session_id = UINT64_C(0x3921222324252627);
    cfg->aad_flags = 0x3901u;
    cfg->nonce_prefix[0] = 0x39u;
    cfg->nonce_prefix[1] = 0x48u;
    cfg->nonce_prefix[2] = 0x59u;
    cfg->nonce_prefix[3] = 0x6au;
    for (size_t i = 0; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int cmp_u64(const void *a, const void *b) {
    const uint64_t x = *(const uint64_t *)a;
    const uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static double percentile_sorted(const uint64_t *v, size_t n, double p) {
    if (n == 0u) return 0.0;
    const double pos = p * (double)(n - 1u);
    const size_t lo = (size_t)pos;
    const size_t hi = lo + 1u < n ? lo + 1u : lo;
    const double f = pos - (double)lo;
    return (double)v[lo] * (1.0 - f) + (double)v[hi] * f;
}

static void print_stats(const char *name, uint64_t *values, size_t n,
                        double stamp_overhead_ns) {
    qsort(values, n, sizeof(*values), cmp_u64);
    const double p20 = percentile_sorted(values, n, 0.20);
    const double p50 = percentile_sorted(values, n, 0.50);
    const double p80 = percentile_sorted(values, n, 0.80);
    const double p95 = percentile_sorted(values, n, 0.95);
    const double adjusted = p50 > stamp_overhead_ns
                                ? p50 - stamp_overhead_ns : 0.0;
    printf("ROUND39_STAGE stage=%s samples=%zu p20_ns=%.3f median_ns=%.3f "
           "p80_ns=%.3f p95_ns=%.3f adjusted_median_ns=%.3f "
           "median_us=%.6f ns_record=%.6f\n",
           name, n, p20, p50, p80, p95, adjusted, adjusted / 1000.0,
           adjusted / 32.0);
}

static double measure_stamp_overhead(void) {
    const size_t n = 100000u;
    uint64_t *v = malloc(n * sizeof(*v));
    if (!v) return 0.0;
    for (size_t i = 0; i < n; ++i) {
        const uint64_t a = now_ns();
        const uint64_t b = now_ns();
        v[i] = b - a;
    }
    qsort(v, n, sizeof(*v), cmp_u64);
    const double median = percentile_sorted(v, n, 0.50);
    free(v);
    return median;
}

static int init_receiver(dp_b240_receiver_t *r,
                         const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(r, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(
            r, DP_B240_PREFILTER_BATCH32) != 0 ||
        dp_b240_receiver_set_gcm_backend(r, DP_B240_GCM_VAES_MB16) != 0) {
        dp_b240_receiver_free(r);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1
        ? (size_t)strtoull(argv[1], NULL, 10) : 4096u;
    const size_t repeats = argc > 2
        ? (size_t)strtoull(argv[2], NULL, 10) : 5u;
    if (batches < 128u || repeats < 1u) return 2;
    if (!pin_first_allowed_cpu()) return 2;

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available() ||
        !dp_avx512bw_shuffle_transpose_enabled()) {
        puts("SKIP: native AVX-512/VAES unavailable");
        return 0;
    }

    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_packed_batch32_t *store = NULL;
    make_config(&cfg);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0)
        return 3;
    if (posix_memalign((void **)&store, 4096u,
                       batches * sizeof(*store)) != 0)
        return 3;

    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[32];
    uint8_t *packet_ptrs[32];
    uint64_t seq[32], ts[32];
    for (size_t lane = 0; lane < 32u; ++lane) {
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 13u + i * 7u + 1u);
        payload_ptrs[lane] = payload[lane];
    }
    for (size_t batch = 0; batch < batches; ++batch) {
        for (size_t lane = 0; lane < 32u; ++lane) {
            seq[lane] = (uint64_t)batch * 32u + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) + seq[lane];
            packet_ptrs[lane] = store[batch].wire[lane];
        }
        if (dp_b240_builder_build_batch32(
                &builder, seq, ts, payload_ptrs, packet_ptrs) != 0)
            return 4;
    }
    dp_b240_builder_free(&builder);

    const size_t samples = batches * repeats;
    uint64_t *timings[STAGES] = {0};
    for (size_t s = 0; s < STAGES; ++s) {
        timings[s] = calloc(samples, sizeof(*timings[s]));
        if (!timings[s]) return 5;
    }
    const double stamp_overhead_ns = measure_stamp_overhead();
    printf("ROUND39_CLOCK median_pair_ns=%.3f batches=%zu repeats=%zu\n",
           stamp_overhead_ns, batches, repeats);

    size_t sample = 0u;
    uint64_t sink = 0u;
    for (size_t repeat = 0; repeat < repeats; ++repeat) {
        dp_b240_receiver_t manual, full;
        if (init_receiver(&manual, &cfg) != 0 ||
            init_receiver(&full, &cfg) != 0)
            return 6;

        uint8_t out_manual[32][DP_B240_PAYLOAD_LEN];
        uint8_t out_full[32][DP_B240_PAYLOAD_LEN];
        uint64_t sequences[32];
        uint64_t accepted_mask, replay_mask, error_mask;

        for (size_t batch = 0; batch < batches; ++batch, ++sample) {
            const dp_b240_packed_batch32_t *p = &store[batch];
            uint64_t t0 = now_ns();
            const uint16_t valid_low = dp_fast_verify_packed16_mask(
                &manual.prefilter, p->wire[0], DP_PACKET_LEN,
                DP_PACKET_LEN, sequences);
            uint64_t t1 = now_ns();

            for (size_t lane = 16u; lane < 32u; ++lane) {
                __builtin_prefetch(p->wire[lane], 0, 1);
                __builtin_prefetch(p->wire[lane] + 128u, 0, 1);
            }
            const uint16_t auth_low =
                dp_gcm_mb16_decrypt_block240_packed_trusted(
                    &manual.gcm_mb, manual.config.nonce_prefix,
                    manual.aad_template, p->wire[0], DP_PACKET_LEN, 18u,
                    18u + DP_B240_PAYLOAD_LEN, out_manual[0],
                    DP_B240_PAYLOAD_LEN);
            uint64_t t2 = now_ns();

            const uint16_t valid_high = dp_fast_verify_packed16_mask(
                &manual.prefilter, p->wire[16], DP_PACKET_LEN,
                DP_PACKET_LEN, sequences + 16);
            uint64_t t3 = now_ns();
            const uint16_t auth_high =
                dp_gcm_mb16_decrypt_block240_packed_trusted(
                    &manual.gcm_mb, manual.config.nonce_prefix,
                    manual.aad_template, p->wire[16], DP_PACKET_LEN, 18u,
                    18u + DP_B240_PAYLOAD_LEN, out_manual[16],
                    DP_B240_PAYLOAD_LEN);
            uint64_t t4 = now_ns();

            accepted_mask = replay_mask = error_mask = 0u;
            const int replay_rc = dp_replay_window_commit_batch_owned(
                &manual.replay_window, sequences, 32u, UINT32_MAX,
                &accepted_mask, &replay_mask, &error_mask);
            uint64_t t5 = now_ns();
            if (valid_low != UINT16_MAX || valid_high != UINT16_MAX ||
                auth_low != UINT16_MAX || auth_high != UINT16_MAX ||
                replay_rc != 0 || accepted_mask != UINT32_MAX)
                return 7;

            timings[S_PREFILTER_LOW16][sample] = t1 - t0;
            timings[S_GCM_LOW16][sample] = t2 - t1;
            timings[S_PREFILTER_HIGH16][sample] = t3 - t2;
            timings[S_GCM_HIGH16][sample] = t4 - t3;
            timings[S_REPLAY32][sample] = t5 - t4;
            timings[S_COMPONENT_TOTAL][sample] = t5 - t0;

            t0 = now_ns();
            const size_t accepted = dp_b240_receive_packed32_owned_count(
                &full, p, out_full);
            t1 = now_ns();
            if (accepted != 32u) return 8;
            timings[S_FULL_RECEIVE][sample] = t1 - t0;
            sink ^= out_full[batch & 31u][batch % DP_B240_PAYLOAD_LEN];
        }
        dp_b240_receiver_free(&full);
        dp_b240_receiver_free(&manual);
    }

    for (size_t s = 0; s < STAGES; ++s)
        print_stats(stage_names[s], timings[s], samples, stamp_overhead_ns);

    for (size_t s = 0; s < STAGES; ++s)
        qsort(timings[s], samples, sizeof(uint64_t), cmp_u64);
    const double low_pf = percentile_sorted(
        timings[S_PREFILTER_LOW16], samples, 0.50) - stamp_overhead_ns;
    const double low_gcm = percentile_sorted(
        timings[S_GCM_LOW16], samples, 0.50) - stamp_overhead_ns;
    const double high_pf = percentile_sorted(
        timings[S_PREFILTER_HIGH16], samples, 0.50) - stamp_overhead_ns;
    const double high_gcm = percentile_sorted(
        timings[S_GCM_HIGH16], samples, 0.50) - stamp_overhead_ns;
    const double replay = percentile_sorted(
        timings[S_REPLAY32], samples, 0.50) - stamp_overhead_ns;
    printf("ROUND39_BALANCE low_prefilter_ns=%.3f low_gcm_ns=%.3f "
           "high_prefilter_ns=%.3f high_gcm_ns=%.3f replay_ns=%.3f "
           "eliminated_low_to_gcm_wait_ns=%.3f "
           "required_low_plaintext_to_replay_dependency_ns=%.3f "
           "prefilter_half_delta_ns=%.3f gcm_half_delta_ns=%.3f sink=%llu\n",
           low_pf, low_gcm, high_pf, high_gcm, replay, high_pf,
           high_pf + high_gcm, high_pf - low_pf, high_gcm - low_gcm,
           (unsigned long long)sink);

    for (size_t s = 0; s < STAGES; ++s) free(timings[s]);
    free(store);
    return 0;
}
