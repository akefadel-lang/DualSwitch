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
#include <unistd.h>

#define MODES 3

typedef enum {
    MODE_CURRENT = 0,
    MODE_TWO16_BARRIER,
    MODE_HALF_PIPELINE,
} mode_timing_t;

static const char *mode_name[MODES] = {
    "production_half_pipeline", "reference_barrier", "manual_half_pipeline"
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

static void make_config(dp_b240_session_config_t *cfg, uint64_t salt) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x3901020304050607) + salt;
    cfg->receiver_id = UINT64_C(0x3911121314151617);
    cfg->session_id = UINT64_C(0x3921222324252627) + salt;
    cfg->aad_flags = 0x3901u;
    cfg->nonce_prefix[0] = (uint8_t)(0x39u + salt);
    cfg->nonce_prefix[1] = 0x48u;
    cfg->nonce_prefix[2] = 0x59u;
    cfg->nonce_prefix[3] = 0x6au;
    for (size_t i = 0; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int cmp_double(const void *a, const void *b) {
    const double x = *(const double *)a;
    const double y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median(double *v, size_t n) {
    qsort(v, n, sizeof(*v), cmp_double);
    return n & 1u ? v[n / 2u] : (v[n / 2u - 1u] + v[n / 2u]) / 2.0;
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

static size_t manual_receive(dp_b240_receiver_t *r,
                             const dp_b240_packed_batch32_t *p,
                             uint8_t out[32][DP_B240_PAYLOAD_LEN],
                             mode_timing_t mode) {
    uint64_t seq[32];
    uint16_t low_valid, high_valid, low_auth, high_auth;
    uint64_t accepted = 0u, replay = 0u, error = 0u;

    low_valid = dp_fast_verify_packed16_mask(
        &r->prefilter, p->wire[0], DP_PACKET_LEN, DP_PACKET_LEN, seq);
    if (low_valid != UINT16_MAX) return 0u;

    if (mode == MODE_HALF_PIPELINE) {
        low_auth = dp_gcm_mb16_decrypt_block240_packed_trusted(
            &r->gcm_mb, r->config.nonce_prefix, r->aad_template,
            p->wire[0], DP_PACKET_LEN, 18u,
            18u + DP_B240_PAYLOAD_LEN, out[0], DP_B240_PAYLOAD_LEN);
        if (low_auth != UINT16_MAX) return 0u;
    }

    high_valid = dp_fast_verify_packed16_mask(
        &r->prefilter, p->wire[16], DP_PACKET_LEN, DP_PACKET_LEN, seq + 16);
    if (high_valid != UINT16_MAX) return 0u;

    if (mode == MODE_TWO16_BARRIER) {
        low_auth = dp_gcm_mb16_decrypt_block240_packed_trusted(
            &r->gcm_mb, r->config.nonce_prefix, r->aad_template,
            p->wire[0], DP_PACKET_LEN, 18u,
            18u + DP_B240_PAYLOAD_LEN, out[0], DP_B240_PAYLOAD_LEN);
        if (low_auth != UINT16_MAX) return 0u;
    }
    high_auth = dp_gcm_mb16_decrypt_block240_packed_trusted(
        &r->gcm_mb, r->config.nonce_prefix, r->aad_template,
        p->wire[16], DP_PACKET_LEN, 18u,
        18u + DP_B240_PAYLOAD_LEN, out[16], DP_B240_PAYLOAD_LEN);
    if (high_auth != UINT16_MAX) return 0u;

    if (dp_replay_window_commit_batch_owned(
            &r->replay_window, seq, 32u, UINT32_MAX,
            &accepted, &replay, &error) != 0)
        return 0u;
    return (size_t)__builtin_popcountll(accepted);
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1
        ? (size_t)strtoull(argv[1], NULL, 10) : 8192u;
    const size_t repeats = argc > 2
        ? (size_t)strtoull(argv[2], NULL, 10) : 9u;
    if (batches < 128u || repeats < 3u) return 2;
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
    make_config(&cfg, 0u);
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

    double *gbps[MODES] = {0};
    double *ns_record[MODES] = {0};
    for (int m = 0; m < MODES; ++m) {
        gbps[m] = calloc(repeats, sizeof(double));
        ns_record[m] = calloc(repeats, sizeof(double));
        if (!gbps[m] || !ns_record[m]) return 5;
    }

    volatile uint64_t sink = 0u;
    for (size_t repeat = 0; repeat < repeats; ++repeat) {
        const int order[MODES] = {
            (int)(repeat % MODES),
            (int)((repeat + 1u) % MODES),
            (int)((repeat + 2u) % MODES),
        };
        for (int oi = 0; oi < MODES; ++oi) {
            const int m = order[oi];
            dp_b240_receiver_t receiver;
            if (init_receiver(&receiver, &cfg) != 0) return 6;
            uint8_t out[32][DP_B240_PAYLOAD_LEN];
            const uint64_t start = now_ns();
            size_t accepted_total = 0u;
            for (size_t batch = 0; batch < batches; ++batch) {
                size_t accepted;
                if (m == MODE_CURRENT) {
                    accepted = dp_b240_receive_packed32_owned_count(
                        &receiver, &store[batch], out);
                } else {
                    accepted = manual_receive(
                        &receiver, &store[batch], out, (mode_timing_t)m);
                }
                if (accepted != 32u) return 7;
                accepted_total += accepted;
                sink ^= out[batch & 31u][batch % DP_B240_PAYLOAD_LEN];
            }
            const uint64_t elapsed = now_ns() - start;
            const double records = (double)accepted_total;
            ns_record[m][repeat] = (double)elapsed / records;
            gbps[m][repeat] = records * 338.0 * 8.0 / (double)elapsed;
            printf("ROUND39_SCHEDULE_RUN repeat=%zu order=%d mode=%s "
                   "elapsed_ms=%.6f ns_record=%.6f gbps=%.6f\n",
                   repeat, oi, mode_name[m], (double)elapsed / 1e6,
                   ns_record[m][repeat], gbps[m][repeat]);
            dp_b240_receiver_free(&receiver);
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 50000000};
            (void)nanosleep(&pause, NULL);
        }
    }

    for (int m = 0; m < MODES; ++m) {
        const double med_ns = median(ns_record[m], repeats);
        const double med_gbps = median(gbps[m], repeats);
        printf("ROUND39_SCHEDULE_SUMMARY mode=%s repeats=%zu "
               "median_ns_record=%.6f median_us_batch32=%.6f "
               "median_gbps=%.6f sink=%llu\n",
               mode_name[m], repeats, med_ns, med_ns * 32.0 / 1000.0,
               med_gbps, (unsigned long long)sink);
    }

    for (int m = 0; m < MODES; ++m) {
        free(ns_record[m]);
        free(gbps[m]);
    }
    free(store);
    return 0;
}
