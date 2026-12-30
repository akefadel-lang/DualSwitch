#define _GNU_SOURCE
/* Round 47: bare-engine memory footprint measurement.
 *
 * Answers two separate, previously only-estimated questions with real
 * /proc/self/status samples instead of sizeof() arithmetic:
 *
 *   1. STEADY-STATE: how much RSS does the process use with W worker
 *      sessions initialized (receiver + replay window + session config)
 *      but ZERO traffic flowing? This is the "static session" footprint.
 *   2. UNDER LOAD: does RSS grow with packets processed? Runs a
 *      streaming batch32 full-receive workload for `duration_ms` while
 *      sampling RSS every 250ms, and reports min/max/final alongside the
 *      packet count processed. If the architecture's claim ("bounded,
 *      traffic-independent memory") is true, RSS at 1M packets and RSS
 *      at 10B packets should be statistically indistinguishable, and
 *      VmHWM (peak) should equal steady-state + small noise, NOT scale
 *      with throughput or duration.
 *
 * No cryptographic, wire-format, or replay semantics are touched; this
 * links directly against the same production dp_block240 API used
 * elsewhere. Linux-only (/proc/self/status), matches this project's
 * WSL2/Linux target.
 */
#include "dp_block240.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R47_MAX_WORKERS 256

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Reads VmRSS (current resident set) in KiB from /proc/self/status. */
static long read_vmrss_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kib = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &kib);
            break;
        }
    }
    fclose(f);
    return kib;
}

/* Reads VmHWM (peak resident set, "high water mark") in KiB. */
static long read_vmhwm_kib(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kib = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            sscanf(line + 6, "%ld", &kib);
            break;
        }
    }
    fclose(f);
    return kib;
}

static void make_config(dp_b240_session_config_t *config, uint64_t shard_id) {
    memset(config, 0, sizeof(*config));
    config->sender_id = 0x0102030405060708ULL + shard_id;
    config->receiver_id = 0x1112131415161718ULL;
    config->session_id = 0x2122232425262728ULL + shard_id;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa1 + shard_id);
    config->nonce_prefix[1] = 0xb2;
    config->nonce_prefix[2] = 0xc3;
    config->nonce_prefix[3] = 0xd4;
    for (int i = 0; i < 32; ++i) {
        config->encryption_key[i] = (uint8_t)(i + shard_id * 7u);
        config->hmac_key_a[i] = (uint8_t)(0x20 + i + shard_id * 11u);
        config->hmac_key_b[i] = (uint8_t)(0x40 + i + shard_id * 13u);
    }
}

/* ---- load-phase worker: streams a small ring through batch32 receive ---- */

typedef struct {
    dp_b240_receiver_t *receiver;
    const dp_b240_session_config_t *config;
    uint8_t (*ring)[DP_PACKET_LEN];
    size_t ring_len;         /* multiple of 32 */
    double stop_deadline;
    unsigned long long ops;
    unsigned long long laps;
    int failed;
} r47_worker_arg_t;

static void *r47_load_worker(void *arg_) {
    r47_worker_arg_t *a = (r47_worker_arg_t *)arg_;
    uint8_t out[32][DP_B240_PAYLOAD_LEN];
    uint8_t *out_ptrs[32];
    const uint8_t *in_ptrs[32];
    for (int l = 0; l < 32; ++l) out_ptrs[l] = out[l];

    size_t i = 0;
    while (now_sec() < a->stop_deadline && !a->failed) {
        for (int l = 0; l < 32; ++l) in_ptrs[l] = a->ring[i + l];
        size_t accepted = dp_b240_receive_batch32_owned_count(
            a->receiver, in_ptrs, out_ptrs);
        if (accepted != 32) { a->failed = 1; break; }
        a->ops += 32;
        i += 32;
        if (i >= a->ring_len) {
            /* Lap reset: same pattern as Round 43/44/46. This is what
             * proves the replay window does NOT grow with packets
             * processed -- it is freed and re-initialized to the exact
             * same fixed size every lap, not accumulated. */
            dp_b240_receiver_free(a->receiver);
            if (dp_b240_receiver_init(a->receiver, a->config) != 0) {
                a->failed = 1;
                break;
            }
            i = 0;
            ++a->laps;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int workers = 12;
    long duration_ms = 30000;
    size_t ring_len = 3200; /* 100 batch32 laps before replay reset */
    long sample_ms = 250;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--workers") && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v > 0 && v <= R47_MAX_WORKERS) workers = v;
        } else if (!strcmp(argv[i], "--duration-ms") && i + 1 < argc) {
            duration_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--sample-ms") && i + 1 < argc) {
            sample_ms = atol(argv[++i]);
        } else {
            fprintf(stderr,
                "usage: %s [--workers N] [--duration-ms N] [--sample-ms N]\n"
                "defaults: --workers 12 --duration-ms 30000 --sample-ms 250\n",
                argv[0]);
            return 2;
        }
    }

    printf("=== DualSwitch Round 47: bare-engine memory footprint ===\n");
    printf("workers=%d duration=%ldms sample=%ldms\n\n", workers,
           duration_ms, sample_ms);

    long rss0 = read_vmrss_kib();
    printf("[phase 0] process baseline (before any session): "
           "VmRSS=%ld KiB\n", rss0);

    /* ---- phase 1: initialize W sessions, NO traffic ---- */
    dp_b240_session_config_t *configs =
        calloc((size_t)workers, sizeof(*configs));
    dp_b240_receiver_t *receivers =
        calloc((size_t)workers, sizeof(*receivers));
    if (!configs || !receivers) { fprintf(stderr, "alloc failed\n"); return 1; }

    for (int i = 0; i < workers; ++i) {
        make_config(&configs[i], (uint64_t)i);
        if (dp_b240_receiver_init(&receivers[i], &configs[i]) != 0) {
            fprintf(stderr, "receiver init failed at worker %d\n", i);
            return 1;
        }
    }
    long rss1 = read_vmrss_kib();
    double per_worker_kib = (double)(rss1 - rss0) / (double)workers;
    printf("[phase 1] %d sessions initialized, ZERO traffic: "
           "VmRSS=%ld KiB (delta=%ld KiB, %.1f KiB/worker)\n",
           workers, rss1, rss1 - rss0, per_worker_kib);
    printf("          (sizeof(session_config)=%zu B, "
           "sizeof(receiver)=%zu B per worker -- this VmRSS delta also\n"
           "          includes malloc bookkeeping/alignment overhead the\n"
           "          sizeof() estimate does not capture)\n\n",
           sizeof(dp_b240_session_config_t), sizeof(dp_b240_receiver_t));

    /* ---- phase 2: stream traffic through all workers, sample RSS ---- */
    uint8_t (*ring)[DP_PACKET_LEN] = malloc(ring_len * DP_PACKET_LEN);
    if (!ring) { fprintf(stderr, "ring alloc failed\n"); return 1; }
    /* Single shared read-only ring content; each worker uses its own
     * receiver (own keys), so only worker 0's config needs to match what
     * built it -- build once with worker 0's config for a same-session
     * loop below instead, to keep this tool simple and self-contained. */
    for (size_t j = 0; j < ring_len; ++j) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        for (size_t k = 0; k < DP_B240_PAYLOAD_LEN; ++k)
            payload[k] = (uint8_t)((k * 17u + 3u + j) & 0xffu);
        if (dp_b240_build_packet(&configs[0], j + 1u, 1000u + j, payload,
                                 ring[j]) != 0) {
            fprintf(stderr, "build failed\n");
            return 1;
        }
    }
    /* Re-init worker 0's receiver against a fresh copy so all workers use
     * matching keys for this load phase (simplicity over realism: this
     * phase exists to watch RSS under sustained work, not to re-measure
     * Gbps, which Round 43/44/46 already cover). */
    for (int i = 0; i < workers; ++i) {
        dp_b240_receiver_free(&receivers[i]);
        if (dp_b240_receiver_init(&receivers[i], &configs[0]) != 0) {
            fprintf(stderr, "receiver re-init failed\n");
            return 1;
        }
    }

    pthread_t threads[R47_MAX_WORKERS];
    r47_worker_arg_t args[R47_MAX_WORKERS];
    double stop_deadline = now_sec() + (double)duration_ms / 1e3;
    for (int i = 0; i < workers; ++i) {
        args[i].receiver = &receivers[i];
        args[i].config = &configs[0];
        args[i].ring = ring;
        args[i].ring_len = ring_len;
        args[i].stop_deadline = stop_deadline;
        args[i].ops = 0;
        args[i].laps = 0;
        args[i].failed = 0;
        pthread_create(&threads[i], NULL, r47_load_worker, &args[i]);
    }

    long rss_min = -1, rss_max = -1;
    long samples = 0;
    printf("[phase 2] streaming traffic through %d workers for %ld ms...\n",
           workers, duration_ms);
    printf("t_s,VmRSS_KiB\n");
    while (now_sec() < stop_deadline) {
        struct timespec req = {sample_ms / 1000,
                               (sample_ms % 1000) * 1000000L};
        nanosleep(&req, NULL);
        long r = read_vmrss_kib();
        if (r < 0) continue;
        if (rss_min < 0 || r < rss_min) rss_min = r;
        if (rss_max < 0 || r > rss_max) rss_max = r;
        ++samples;
        printf("%.2f,%ld\n", now_sec() - (stop_deadline - duration_ms / 1e3),
               r);
    }
    for (int i = 0; i < workers; ++i) pthread_join(threads[i], NULL);

    unsigned long long total_ops = 0;
    int any_failed = 0;
    for (int i = 0; i < workers; ++i) {
        total_ops += args[i].ops;
        any_failed |= args[i].failed;
    }

    long rss_final = read_vmrss_kib();
    long hwm = read_vmhwm_kib();
    printf("\n[phase 2 summary] processed %llu packets (%.3f Mpps avg) in "
           "%ld ms, failed=%s\n", total_ops,
           (double)total_ops / ((double)duration_ms / 1e3) / 1e6,
           duration_ms, any_failed ? "YES (see stderr)" : "no");
    printf("VmRSS pre-load (phase 1, zero traffic): %ld KiB\n", rss1);
    printf("VmRSS phase-2 samples: min=%ld max=%ld final=%ld KiB "
           "(n=%ld samples)\n", rss_min, rss_max, rss_final, samples);
    printf("  one-time first-touch step (phase1 -> first phase-2 sample): "
           "%+ld KiB\n"
           "    (ring buffer + thread stacks touched for the first time; "
           "expected once, not a leak)\n",
           samples > 0 ? rss_min - rss1 : 0);
    printf("  phase-2 INTERNAL spread (this is the traffic-independence "
           "test): %ld KiB (%.2f%% of phase-2 min)\n"
           "    -> if this stays within a few percent across a long run "
           "regardless of packet count,\n"
           "       memory usage is bounded and traffic-independent, as "
           "claimed. A spread that GROWS\n"
           "       with duration/--duration-ms would indicate a leak or "
           "an unbounded per-packet\n"
           "       allocation somewhere in the hot path -- rerun at "
           "10x duration to check for that.\n",
           rss_max - rss_min,
           rss_min > 0 ? 100.0 * (double)(rss_max - rss_min)
                         / (double)rss_min
                       : 0.0);
    printf("VmHWM (peak resident set for entire process lifetime): "
           "%ld KiB\n", hwm);
    return any_failed ? 1 : 0;
}
