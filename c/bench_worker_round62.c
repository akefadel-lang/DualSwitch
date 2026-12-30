/* Closed-loop measurement: exactly one outstanding job, real owner worker.
 * Generate once per width, then reuse identical inputs with fresh receivers. */
#define _GNU_SOURCE
#include "dp_worker_runtime.h"
#include <inttypes.h>
#include <openssl/rand.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { WARM = 128, SAMPLES = 2048, JOBS = WARM + SAMPLES, REPEATS = 3 };
static dp_b240_packed_batch32_t input[JOBS];
static uint32_t expected[JOBS];
static uint64_t latency[SAMPLES];

static uint64_t now_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + t.tv_nsec;
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t percentile(unsigned p) {
    return latency[(SAMPLES * p + 99) / 100 - 1];
}

static int generate(dp_worker_session_spec_t *spec, unsigned width) {
    dp_b240_session_config_t *s = &spec->config;
    if (RAND_bytes(s->encryption_key, 32) != 1 ||
        RAND_bytes(s->hmac_key_a, 32) != 1 ||
        RAND_bytes(s->hmac_key_b, 32) != 1) return -1;
    dp_b240_builder_t b;
    if (dp_b240_builder_init(&b, s)) return -1;
    uint64_t seq = 0;
    for (unsigned j = 0; j < JOBS; j++) {
        for (unsigned i = 0; i < width; i++) {
            uint8_t payload[DP_B240_PAYLOAD_LEN] = {0};
            payload[0] = (uint8_t)++seq;
            if (dp_b240_builder_build_packet(&b, seq, seq, payload, input[j].wire[i])) {
                dp_b240_builder_free(&b);
                return -1;
            }
        }
        expected[j] = UINT32_MAX >> (32 - width);
    }
    dp_b240_builder_free(&b);
    return 0;
}

/* Cumulative: valid -> alternating -> all rejected. */
static void reject_more(unsigned width, unsigned parity) {
    for (unsigned j = 0; j < JOBS; j++)
        for (unsigned i = 0; i < width; i++)
            if ((j * width + i) % 2 == parity) {
                input[j].wire[i][DP_PACKET_LEN - 64] ^= 1;
                expected[j] &= ~(UINT32_C(1) << i);
            }
}

typedef struct {
    size_t width;
    uint32_t mask;
    unsigned calls;
} observation_t;

static void observe(void *user, void *job, size_t worker, size_t session,
                    size_t width, uint32_t mask,
                    const uint8_t plaintext[][DP_B240_PAYLOAD_LEN]) {
    (void)user; (void)worker; (void)session; (void)plaintext;
    observation_t *obs = job;
    obs->width = width;
    obs->mask = mask;
    obs->calls++;
}

static int measure(dp_worker_session_spec_t *spec, int cpu, unsigned width,
                   unsigned reject, unsigned repeat, unsigned callback) {
    dp_worker_pool_config_t cfg = {
        .worker_count = 1, .session_count = 1, .queue_capacity = 8,
        .cpu_ids = &cpu, .require_cpu_affinity = 1,
        .callback = callback ? observe : NULL
    };
    dp_worker_pool_t *pool = NULL;
    if (dp_worker_pool_create(&pool, &cfg, spec)) return -1;
    dp_worker_runtime_stats_t before, after;
    dp_worker_completion_t done;
    observation_t obs;
    unsigned accepted = 0;
    int rc = -1;
    for (unsigned j = 0; j < JOBS; j++) {
        if (j == WARM && dp_worker_pool_get_stats(pool, 0, &before)) goto out;
        dp_worker_completion_init(&done);
        obs = (observation_t){0};
        uint64_t begin = now_ns();
        if (dp_worker_pool_submit_partial_index(pool, 0, &input[j], width, &done, &obs)
            != DP_WORKER_SUBMIT_OK || dp_worker_completion_wait(&done, 2000000000u)) goto out;
        uint64_t elapsed = now_ns() - begin;
        if (done.accepted != (size_t)__builtin_popcount(expected[j]) ||
            done.rejected != width - done.accepted || obs.calls != callback ||
            (callback && (obs.mask != expected[j] || obs.width != width))) goto out;
        if (j >= WARM) {
            latency[j - WARM] = elapsed;
            accepted += done.accepted;
        }
    }
    if (dp_worker_pool_get_stats(pool, 0, &after) ||
        after.processed_jobs - before.processed_jobs != SAMPLES ||
        accepted != SAMPLES * width * (100 - reject) / 100) goto out;
    qsort(latency, SAMPLES, sizeof(*latency), compare);
    printf("worker,%u,%u,%u,%u,%u,%.2f,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%s,%s\n",
           width, reject, repeat, callback, accepted,
           (double)(after.total_service_ns - before.total_service_ns) / SAMPLES,
           percentile(50), percentile(95), percentile(99),
           dp_b240_prefilter_backend_name(after.prefilter_backend),
           dp_b240_gcm_backend_name(after.gcm_backend));
    rc = 0;
out:
    dp_worker_pool_destroy(pool);
    return rc;
}

int main(void) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return 1;
    int cpu[2], n = 0;
    for (int i = 0; i < CPU_SETSIZE && n < 2; i++)
        if (CPU_ISSET(i, &allowed)) cpu[n++] = i;
    if (n < 2) { fprintf(stderr, "need two available CPUs\n"); return 1; }
    CPU_ZERO(&allowed);
    CPU_SET(cpu[0], &allowed);
    if (sched_setaffinity(0, sizeof(allowed), &allowed)) return 1;
    printf("producer=%d worker=%d warm=%d samples=%d\n", cpu[0], cpu[1], WARM, SAMPLES);
    puts("kind,width,reject_pct,repeat,callback,accepted,service_mean_ns,p50_ns,p95_ns,p99_ns,prefilter,gcm");
    dp_worker_session_spec_t spec = {.config = {
        .sender_id = 1, .receiver_id = 2, .session_id = 3, .nonce_prefix = {1,2,3,4}
    }};
    const unsigned widths[] = {1, 4, 8, 9, 12, 16, 17, 24, 31, 32};
    for (size_t i = 0; i < sizeof(widths)/sizeof(widths[0]); i++) {
        unsigned w = widths[i];
        if (generate(&spec, w)) return 1;
        for (unsigned r = 0; r <= 2; r++) {
            if (r) reject_more(w, r - 1);
            for (unsigned rep = 0; rep < REPEATS; rep++)
                for (unsigned k = 0; k < 2; k++)
                    if (measure(&spec, cpu[1], w, r * 50, rep, (rep + k) % 2)) {
                        fprintf(stderr, "measurement failed width=%u reject=%u repeat=%u\n",
                                w, r * 50, rep);
                        return 1;
                    }
        }
    }
    return 0;
}
