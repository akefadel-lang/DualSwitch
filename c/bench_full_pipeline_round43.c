#define _GNU_SOURCE
/* Round 43 measurement-infrastructure rework of bench_full_pipeline.
 *
 * The Round 42 bench_full_pipeline measured a FIXED op count per sweep
 * point (200k ops total). On a 12-CPU host a 6-thread sharded point
 * therefore ran ~25-40 ms of wall clock, timed pthread_create inside the
 * measured region, had no start barrier on the sharded path, and reported
 * elapsed = the slowest thread's finish time. Five consecutive runs on an
 * i5-11400F showed ~40% spread at 4-6 threads for exactly these reasons,
 * while the duration-based bench_cpu_standard_scale held ~1.6% CV on the
 * same host in the same session.
 *
 * This harness fixes the measurement only. It does NOT touch wire format,
 * commitment, dual HMAC, AES-GCM/AAD, replay acceptance or dispatch:
 *
 *   1. Duration-based window. All workers share one absolute
 *      [warmup_deadline, warmup_deadline + duration) measurement window on
 *      CLOCK_MONOTONIC, so thread finish skew cannot leak into the rate.
 *   2. Start barrier + warmup. Threads are created, pinned and warmed
 *      before the window opens; thread creation cost is never timed.
 *   3. In-process repeats with p20 / median / CV over repeats, plus
 *      median effective cores (thread CPU time / wall) and median
 *      per-thread imbalance CV, in the same spirit as
 *      cpu_standard_scale_summary.csv.
 *   4. A sharded batch32 mode using dp_b240_receive_batch32_owned_count(),
 *      i.e. the documented production topology (one owned receiver per
 *      worker) on the documented fast path (Batch32 prefilter + MB16 GCM),
 *      next to the old per-packet mode for continuity with Round 42 logs.
 *
 * Replay handling in duration mode: each worker owns a prebuilt ring of
 * RING packets with sequences 1..RING for its own session. When the ring
 * is exhausted the worker resets its receiver (free + init), which resets
 * the replay window for that private session, and laps the ring again.
 * The reset costs a few microseconds every RING packets and is included
 * in the measured time (reported laps/s makes the overhead auditable).
 * Every accepted packet still crosses the full prefilter -> AES-GCM ->
 * replay commit transaction; nothing is skipped.
 *
 * The shared-mutex worst case intentionally stays in the old
 * bench_full_pipeline; this tool measures the recommended topology.
 */
#include "dp_block240.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R43_MAX_THREAD_POINTS 32
#define R43_MAX_REPEATS 64
#define R43_MAX_CPU_LIST 256
#define R43_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)

typedef enum { R43_MODE_SINGLE = 0, R43_MODE_BATCH32 = 1 } r43_mode_t;

static const char *r43_mode_name(r43_mode_t m) {
    return m == R43_MODE_SINGLE ? "single" : "batch32";
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static double thread_cpu_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* ---- CPU pinning (same DP_CPU_LIST contract as bench_full_pipeline) ---- */

static int g_cpu_list[R43_MAX_CPU_LIST];
static int g_cpu_list_len = 0;

static void load_cpu_list(void) {
    const char *env = getenv("DP_CPU_LIST");
    if (!env || !*env) return;
    char buf[2048];
    strncpy(buf, env, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save);
         tok && g_cpu_list_len < R43_MAX_CPU_LIST;
         tok = strtok_r(NULL, ",", &save)) {
        g_cpu_list[g_cpu_list_len++] = atoi(tok);
    }
}

static int resolve_pin_cpu(int i, long ncpu) {
    if (g_cpu_list_len > 0) return g_cpu_list[i % g_cpu_list_len];
    return ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1;
}

static void pin_to_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

/* ---- per-shard session (same construction as bench_full_pipeline) ---- */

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

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN], uint64_t salt) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 17u + 3u + salt) & 0xffu);
}

/* ---------------------------- worker ---------------------------- */

typedef struct {
    dp_b240_session_config_t config;
    uint8_t (*ring)[DP_PACKET_LEN]; /* RING prebuilt packets, seq 1..RING */
    size_t ring_len;                 /* multiple of DP_B240_BATCH_WIDTH */
    int cpu;
    r43_mode_t mode;
    double warmup_deadline;          /* absolute CLOCK_MONOTONIC seconds */
    double measure_deadline;
    pthread_barrier_t *start_barrier;
    /* outputs */
    unsigned long long ops;          /* accepted packets inside the window */
    unsigned long long laps;         /* receiver resets inside the window */
    double cpu_sec;                  /* thread CPU time inside the window */
    int failed;
} r43_worker_arg_t;

/* Runs the ring from `start` until deadline or ring end.
 * Returns the next ring index (== ring_len when a lap completed). */
static size_t run_ring_span(r43_worker_arg_t *a,
                            dp_b240_receiver_t *receiver,
                            size_t start,
                            double deadline,
                            int counting) {
    uint8_t out_single[DP_B240_PAYLOAD_LEN];
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t *out_ptrs[DP_B240_BATCH_WIDTH];
    const uint8_t *in_ptrs[DP_B240_BATCH_WIDTH];
    for (size_t l = 0; l < DP_B240_BATCH_WIDTH; ++l)
        out_ptrs[l] = out_payloads[l];

    size_t i = start;
    if (a->mode == R43_MODE_BATCH32) {
        while (i < a->ring_len) {
            for (size_t l = 0; l < DP_B240_BATCH_WIDTH; ++l)
                in_ptrs[l] = a->ring[i + l];
            size_t accepted = dp_b240_receive_batch32_owned_count(
                receiver, in_ptrs, out_ptrs);
            if (accepted != DP_B240_BATCH_WIDTH) {
                fprintf(stderr,
                        "round43 worker: batch32 accepted %zu/32 at ring "
                        "index %zu (expected all-valid)\n",
                        accepted, i);
                a->failed = 1;
                return a->ring_len;
            }
            if (counting) a->ops += DP_B240_BATCH_WIDTH;
            i += DP_B240_BATCH_WIDTH;
            if (now_sec() >= deadline) return i;
        }
        return i;
    }
    /* single-packet mode: check the clock every 64 packets */
    while (i < a->ring_len) {
        size_t chunk_start = i;
        size_t chunk_end = i + 64u;
        if (chunk_end > a->ring_len) chunk_end = a->ring_len;
        for (; i < chunk_end; ++i) {
            dp_b240_receive_result_t r = dp_b240_receive_packet_owned(
                receiver, a->ring[i], DP_PACKET_LEN, out_single);
            if (r.status != DP_B240_RECEIVE_ACCEPTED) {
                fprintf(stderr,
                        "round43 worker: unexpected rejection at ring index "
                        "%zu: %s\n", i, r.reason);
                a->failed = 1;
                return a->ring_len;
            }
        }
        if (counting) a->ops += i - chunk_start;
        if (now_sec() >= deadline) return i;
    }
    return i;
}

static void *r43_worker(void *arg_) {
    r43_worker_arg_t *a = (r43_worker_arg_t *)arg_;
    dp_b240_receiver_t receiver;

    pin_to_cpu(a->cpu);
    if (dp_b240_receiver_init(&receiver, &a->config) != 0) {
        fprintf(stderr, "round43 worker: receiver init failed\n");
        a->failed = 1;
        pthread_barrier_wait(a->start_barrier);
        return NULL;
    }

    pthread_barrier_wait(a->start_barrier);

    /* Warmup: lap the ring until the shared absolute warmup deadline.
     * Every lap consumes real sequences, so reset between laps. */
    size_t idx = 0;
    while (now_sec() < a->warmup_deadline && !a->failed) {
        idx = run_ring_span(a, &receiver, idx, a->warmup_deadline, 0);
        if (idx >= a->ring_len) {
            dp_b240_receiver_free(&receiver);
            if (dp_b240_receiver_init(&receiver, &a->config) != 0) {
                a->failed = 1;
                break;
            }
            idx = 0;
        }
    }

    /* Measurement window. The ring position carries over from warmup; the
     * receiver keeps whatever replay progress that lap already made, which
     * is exactly what a mid-stream production worker looks like. */
    double cpu0 = thread_cpu_sec();
    while (now_sec() < a->measure_deadline && !a->failed) {
        idx = run_ring_span(a, &receiver, idx, a->measure_deadline, 1);
        if (idx >= a->ring_len) {
            dp_b240_receiver_free(&receiver);
            if (dp_b240_receiver_init(&receiver, &a->config) != 0) {
                a->failed = 1;
                break;
            }
            idx = 0;
            ++a->laps;
        }
    }
    a->cpu_sec = thread_cpu_sec() - cpu0;

    dp_b240_receiver_free(&receiver);
    return NULL;
}

/* --------------------------- statistics --------------------------- */

static int cmp_double(const void *pa, const void *pb) {
    double a = *(const double *)pa, b = *(const double *)pb;
    return (a > b) - (a < b);
}

static double percentile(const double *vals, int n, double p) {
    if (n <= 0) return 0.0;
    double tmp[R43_MAX_REPEATS];
    memcpy(tmp, vals, sizeof(double) * (size_t)n);
    qsort(tmp, (size_t)n, sizeof(double), cmp_double);
    if (n == 1) return tmp[0];
    double rank = p * (double)(n - 1);
    int lo = (int)rank;
    double frac = rank - (double)lo;
    if (lo + 1 >= n) return tmp[n - 1];
    return tmp[lo] + (tmp[lo + 1] - tmp[lo]) * frac;
}

static double mean_of(const double *vals, int n) {
    double s = 0.0;
    for (int i = 0; i < n; ++i) s += vals[i];
    return n > 0 ? s / (double)n : 0.0;
}

static double cv_of(const double *vals, int n) {
    if (n < 2) return 0.0;
    double m = mean_of(vals, n);
    if (m == 0.0) return 0.0;
    double acc = 0.0;
    for (int i = 0; i < n; ++i) {
        double d = vals[i] - m;
        acc += d * d;
    }
    return sqrt(acc / (double)(n - 1)) / m;
}

/* --------------------------- one sweep point --------------------------- */

typedef struct {
    double mpps;
    double effective_cores;
    double thread_cv;
    double laps_per_sec;
} r43_repeat_result_t;

static int run_point_once(r43_mode_t mode, int n_threads, size_t ring_len,
                          double warmup_sec, double duration_sec,
                          r43_repeat_result_t *out) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    r43_worker_arg_t *args = calloc((size_t)n_threads, sizeof(*args));
    pthread_barrier_t barrier;
    int rc = -1;

    if (!threads || !args) goto out_mem;
    if (pthread_barrier_init(&barrier, NULL, (unsigned)n_threads + 1u) != 0)
        goto out_mem;

    for (int i = 0; i < n_threads; ++i) {
        r43_worker_arg_t *a = &args[i];
        make_config(&a->config, (uint64_t)i);
        a->ring_len = ring_len;
        a->ring = malloc(ring_len * DP_PACKET_LEN);
        if (!a->ring) {
            fprintf(stderr, "round43: ring alloc failed\n");
            goto out_rings;
        }
        for (size_t j = 0; j < ring_len; ++j) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            make_payload(payload, (uint64_t)i * 1000003u + j);
            if (dp_b240_build_packet(&a->config, j + 1u, 1000u + j,
                                     payload, a->ring[j]) != 0) {
                fprintf(stderr, "round43: build failed\n");
                goto out_rings;
            }
        }
        a->cpu = resolve_pin_cpu(i, ncpu);
        a->mode = mode;
        a->start_barrier = &barrier;
    }

    /* Deadlines are written by the main thread after every worker exists
     * and before the barrier is released; workers only read them after
     * the barrier, so the ordering is race-free and thread creation is
     * never inside the measured window. */
    for (int i = 0; i < n_threads; ++i) {
        if (pthread_create(&threads[i], NULL, r43_worker, &args[i]) != 0) {
            fprintf(stderr, "round43: pthread_create failed\n");
            goto out_rings;
        }
    }
    {
        double t = now_sec();
        double warm_end = t + warmup_sec + 0.005; /* small create cushion */
        double meas_end = warm_end + duration_sec;
        for (int i = 0; i < n_threads; ++i) {
            args[i].warmup_deadline = warm_end;
            args[i].measure_deadline = meas_end;
        }
        pthread_barrier_wait(&barrier); /* release workers */
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);

    {
        unsigned long long total_ops = 0, total_laps = 0;
        double per_thread_ops[R43_MAX_CPU_LIST];
        double cpu_sum = 0.0;
        int failed = 0;
        for (int i = 0; i < n_threads; ++i) {
            failed |= args[i].failed;
            total_ops += args[i].ops;
            total_laps += args[i].laps;
            cpu_sum += args[i].cpu_sec;
            per_thread_ops[i] = (double)args[i].ops;
        }
        if (failed) goto out_barrier;
        out->mpps = (double)total_ops / duration_sec / 1e6;
        out->effective_cores = cpu_sum / duration_sec;
        out->thread_cv = cv_of(per_thread_ops, n_threads);
        out->laps_per_sec = (double)total_laps / duration_sec;
        rc = 0;
    }

out_barrier:
    pthread_barrier_destroy(&barrier);
out_rings:
    if (args)
        for (int i = 0; i < n_threads; ++i) free(args[i].ring);
out_mem:
    free(args);
    free(threads);
    return rc;
}

/* ------------------------------- main ------------------------------- */

static void usage(const char *argv0) {
    fprintf(stderr,
        "usage: %s [--threads a,b,c] [--duration-ms N] [--warmup-ms N]\n"
        "          [--repeats N] [--ring N] [--mode single|batch32|both]\n"
        "defaults: --threads 1,2,4,6,8,12 --duration-ms 2000 --warmup-ms 500\n"
        "          --repeats 5 --ring 16384 --mode both\n"
        "env: DP_CPU_LIST=\"a,b,c\" pins worker i to list[i %% len]\n",
        argv0);
}

int main(int argc, char **argv) {
    int thread_points[R43_MAX_THREAD_POINTS] = {1, 2, 4, 6, 8, 12};
    int n_points = 6;
    long duration_ms = 2000, warmup_ms = 500;
    int repeats = 5;
    size_t ring_len = 16384;
    int do_single = 1, do_batch32 = 1;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            n_points = 0;
            char *save = NULL;
            for (char *tok = strtok_r(argv[++i], ",", &save);
                 tok && n_points < R43_MAX_THREAD_POINTS;
                 tok = strtok_r(NULL, ",", &save)) {
                int v = atoi(tok);
                if (v > 0 && v <= R43_MAX_CPU_LIST)
                    thread_points[n_points++] = v;
            }
        } else if (!strcmp(argv[i], "--duration-ms") && i + 1 < argc) {
            duration_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--warmup-ms") && i + 1 < argc) {
            warmup_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--repeats") && i + 1 < argc) {
            repeats = atoi(argv[++i]);
            if (repeats < 1) repeats = 1;
            if (repeats > R43_MAX_REPEATS) repeats = R43_MAX_REPEATS;
        } else if (!strcmp(argv[i], "--ring") && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v < (long)DP_B240_BATCH_WIDTH) v = DP_B240_BATCH_WIDTH;
            ring_len = ((size_t)v / DP_B240_BATCH_WIDTH) * DP_B240_BATCH_WIDTH;
        } else if (!strcmp(argv[i], "--mode") && i + 1 < argc) {
            const char *m = argv[++i];
            do_single = !strcmp(m, "single") || !strcmp(m, "both");
            do_batch32 = !strcmp(m, "batch32") || !strcmp(m, "both");
            if (!do_single && !do_batch32) { usage(argv[0]); return 2; }
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (duration_ms < 100) duration_ms = 100;
    if (warmup_ms < 0) warmup_ms = 0;

    load_cpu_list();
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("=== DualSwitch Round 43 sharded full receive "
           "(duration-based, %d repeats) ===\n", repeats);
    printf("visible CPUs: %ld | duration %ld ms | warmup %ld ms | "
           "ring %zu pkts/thread (%.1f MiB)\n",
           ncpu, duration_ms, warmup_ms, ring_len,
           (double)(ring_len * DP_PACKET_LEN) / (1024.0 * 1024.0));
    if (g_cpu_list_len > 0)
        printf("DP_CPU_LIST set: %d explicit CPU IDs\n", g_cpu_list_len);
    else
        printf("DP_CPU_LIST not set: sequential 0..ncpu-1 pinning\n");
    printf("full transaction per packet: prefilter + AES-GCM decrypt + "
           "replay commit (owned)\n\n");

    printf("%-8s %-4s | %10s %10s %8s | %10s %8s %8s %9s\n",
           "mode", "thr", "p20 Mpps", "med Mpps", "cv%",
           "med Gbps", "effcore", "thrCV%", "laps/s");
    printf("csvhdr,mode,threads,p20_mpps,median_mpps,run_cv,p20_gbps,"
           "median_gbps,median_effective_cores,median_thread_cv,"
           "median_laps_per_sec,repeats,duration_ms,ring\n");

    for (int mi = 0; mi < 2; ++mi) {
        r43_mode_t mode = mi == 0 ? R43_MODE_SINGLE : R43_MODE_BATCH32;
        if (mode == R43_MODE_SINGLE && !do_single) continue;
        if (mode == R43_MODE_BATCH32 && !do_batch32) continue;
        for (int pi = 0; pi < n_points; ++pi) {
            int thr = thread_points[pi];
            double mpps[R43_MAX_REPEATS], effc[R43_MAX_REPEATS];
            double tcv[R43_MAX_REPEATS], laps[R43_MAX_REPEATS];
            int ok = 0;
            for (int r = 0; r < repeats; ++r) {
                r43_repeat_result_t res;
                if (run_point_once(mode, thr, ring_len,
                                   (double)warmup_ms / 1e3,
                                   (double)duration_ms / 1e3, &res) != 0) {
                    fprintf(stderr, "point mode=%s threads=%d repeat=%d "
                            "failed; skipping point\n",
                            r43_mode_name(mode), thr, r);
                    ok = 0;
                    break;
                }
                mpps[r] = res.mpps;
                effc[r] = res.effective_cores;
                tcv[r] = res.thread_cv;
                laps[r] = res.laps_per_sec;
                ok = r + 1;
            }
            if (!ok) continue;
            double p20 = percentile(mpps, ok, 0.20);
            double med = percentile(mpps, ok, 0.50);
            double cv = cv_of(mpps, ok) * 100.0;
            double med_eff = percentile(effc, ok, 0.50);
            double med_tcv = percentile(tcv, ok, 0.50) * 100.0;
            double med_laps = percentile(laps, ok, 0.50);
            printf("%-8s %-4d | %10.3f %10.3f %7.2f%% | %10.3f %8.2f "
                   "%7.2f%% %9.1f\n",
                   r43_mode_name(mode), thr, p20, med, cv,
                   med * R43_WIRE_BITS / 1e3, med_eff, med_tcv, med_laps);
            printf("csv,%s,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.3f,%.6f,%.3f,"
                   "%d,%ld,%zu\n",
                   r43_mode_name(mode), thr, p20, med, cv_of(mpps, ok),
                   p20 * R43_WIRE_BITS / 1e3, med * R43_WIRE_BITS / 1e3,
                   med_eff, percentile(tcv, ok, 0.50), med_laps,
                   ok, duration_ms, ring_len);
        }
        printf("\n");
    }

    printf("single  = dp_b240_receive_packet_owned per packet "
           "(Round 42 log continuity)\n");
    printf("batch32 = dp_b240_receive_batch32_owned_count, 32-packet "
           "all-valid batches (production fast path)\n");
    printf("Gbps is 338-byte wire-equivalent full-receive throughput.\n");
    return 0;
}
