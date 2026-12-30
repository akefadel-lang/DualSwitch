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

#define MODES 3

typedef enum {
    MODE_NO_LOOKAHEAD = 0,
    MODE_ROUND39_EARLY_FULL = 1,
    MODE_ROUND40_LATE_LOW16 = 2,
} timing_mode_t;

static const char *mode_names[MODES] = {
    "no_lookahead", "round39_early_full32", "round40_late_low16"
};

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) return 0u;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int pin_first_allowed_cpu(void) {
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
    return 0;
}

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x4001020304050607);
    cfg->receiver_id = UINT64_C(0x4011121314151617);
    cfg->session_id = UINT64_C(0x4021222324252627);
    cfg->aad_flags = 0x4001u;
    cfg->nonce_prefix[0] = 0x40u;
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

static double median_copy(const double *values, size_t count) {
    double *copy = malloc(count * sizeof(*copy));
    if (!copy) return 0.0;
    memcpy(copy, values, count * sizeof(*copy));
    qsort(copy, count, sizeof(*copy), cmp_double);
    const double result = count & 1u ? copy[count / 2u]
        : (copy[count / 2u - 1u] + copy[count / 2u]) / 2.0;
    free(copy);
    return result;
}

static int init_receiver(dp_b240_receiver_t *receiver,
                         const dp_b240_session_config_t *cfg) {
    if (dp_b240_receiver_init(receiver, cfg) != 0) return -1;
    if (dp_b240_receiver_set_prefilter_backend(
            receiver, DP_B240_PREFILTER_BATCH32) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            receiver, DP_B240_GCM_VAES_MB16) != 0) {
        dp_b240_receiver_free(receiver);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const size_t batches = argc > 1
        ? (size_t)strtoull(argv[1], NULL, 10) : 8192u;
    const size_t repeats = argc > 2
        ? (size_t)strtoull(argv[2], NULL, 10) : 9u;
    if (batches < 128u || repeats < 3u || !pin_first_allowed_cpu()) return 2;

    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available() ||
        !dp_avx512bw_shuffle_transpose_enabled()) {
        puts("Round40 SKIP: native AVX-512/VAES unavailable");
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

    uint8_t payload[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
        for (size_t i = 0u; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)(lane * 13u + i * 7u + 1u);
        payload_ptrs[lane] = payload[lane];
    }
    for (size_t batch = 0u; batch < batches; ++batch) {
        for (size_t lane = 0u; lane < DP_B240_BATCH_WIDTH; ++lane) {
            sequences[lane] = (uint64_t)batch * DP_B240_BATCH_WIDTH + lane + 1u;
            timestamps[lane] = UINT64_C(1700000000000) + sequences[lane];
            packet_ptrs[lane] = store[batch].wire[lane];
        }
        if (dp_b240_builder_build_batch32(
                &builder, sequences, timestamps, payload_ptrs, packet_ptrs) != 0)
            return 4;
    }
    dp_b240_builder_free(&builder);

    double *ns_record[MODES] = {0};
    double *gbps[MODES] = {0};
    for (size_t mode = 0u; mode < MODES; ++mode) {
        ns_record[mode] = calloc(repeats, sizeof(double));
        gbps[mode] = calloc(repeats, sizeof(double));
        if (!ns_record[mode] || !gbps[mode]) return 5;
    }

    volatile uint64_t sink = 0u;
    for (size_t repeat = 0u; repeat < repeats; ++repeat) {
        for (size_t order = 0u; order < MODES; ++order) {
            const size_t mode = (repeat + order) % MODES;
            dp_b240_receiver_t receiver;
            uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
            if (init_receiver(&receiver, &cfg) != 0) return 6;
            const uint64_t start = now_ns();
            size_t accepted_total = 0u;
            for (size_t batch = 0u; batch < batches; ++batch) {
                const dp_b240_packed_batch32_t *next =
                    batch + 1u < batches ? &store[batch + 1u] : NULL;
                size_t accepted;
                if (mode == MODE_ROUND39_EARLY_FULL && next) {
                    dp_b240_prefetch_packed32(next);
                    accepted = dp_b240_receive_packed32_owned_count(
                        &receiver, &store[batch], out);
                } else if (mode == MODE_ROUND40_LATE_LOW16) {
                    accepted =
                        dp_b240_receive_packed32_owned_count_prefetch_next(
                            &receiver, &store[batch], next, out);
                } else {
                    accepted = dp_b240_receive_packed32_owned_count(
                        &receiver, &store[batch], out);
                }
                if (accepted != DP_B240_BATCH_WIDTH) return 7;
                accepted_total += accepted;
                sink ^= out[batch & 31u][batch % DP_B240_PAYLOAD_LEN];
            }
            const uint64_t elapsed = now_ns() - start;
            const double records = (double)accepted_total;
            ns_record[mode][repeat] = (double)elapsed / records;
            gbps[mode][repeat] = records * 338.0 * 8.0 / (double)elapsed;
            printf("ROUND40_CROSS_RUN repeat=%zu order=%zu mode=%s "
                   "elapsed_ms=%.6f ns_record=%.6f us_batch32=%.6f "
                   "gbps=%.6f\n",
                   repeat, order, mode_names[mode], (double)elapsed / 1e6,
                   ns_record[mode][repeat],
                   ns_record[mode][repeat] * 32.0 / 1000.0,
                   gbps[mode][repeat]);
            dp_b240_receiver_free(&receiver);
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 40000000};
            (void)nanosleep(&pause, NULL);
        }
    }

    for (size_t mode = 0u; mode < MODES; ++mode) {
        const double med_ns = median_copy(ns_record[mode], repeats);
        const double med_gbps = median_copy(gbps[mode], repeats);
        printf("ROUND40_CROSS_SUMMARY mode=%s repeats=%zu "
               "median_ns_record=%.6f median_us_batch32=%.6f "
               "median_gbps=%.6f sink=%llu\n",
               mode_names[mode], repeats, med_ns, med_ns * 32.0 / 1000.0,
               med_gbps, (unsigned long long)sink);
    }

    for (size_t mode = 0u; mode < MODES; ++mode) {
        free(ns_record[mode]);
        free(gbps[mode]);
    }
    free(store);
    return 0;
}
