#define _GNU_SOURCE
/* Round 44: streaming prefilter benchmark + runtime prefetch knobs.
 *
 * Motivation. bench_cpu_standard_scale replays the same 32 packets
 * (~10.8 KiB) from L1 forever, so its number is HOT-CACHE prefilter
 * throughput. Production packets arrive from memory. This tool measures
 * the STREAMING prefilter number: each worker walks a private contiguous
 * ring (default 16384 distinct valid packets, 5.3 MiB > L2) through
 * dp_fast_verify_batch32_mask(), so every batch is fetched from L3/DRAM
 * like real ingest. The prefilter path itself is untouched.
 *
 * Runtime knobs (defaults reproduce current behavior exactly):
 *   DP_PREFETCH_DIST = N   prefetch the batch N batch32-steps ahead of
 *                          the one being verified (0 = off, baseline).
 *   DP_PREFETCH_HINT = 0-3 __builtin_prefetch locality for the ring
 *                          prefetch (default 1, matching the project's
 *                          existing prefetch sites).
 *
 * Measurement infra is the Round 43 design: shared absolute
 * [warmup, warmup+duration) window on CLOCK_MONOTONIC, start barrier,
 * in-process repeats with p20 / median / CV, effective cores and
 * per-thread imbalance. No replay window is involved (prefilter only),
 * so the ring wraps forever without resets.
 */
#include "dp_block240.h"
#include "dp_fast_verify_batch.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R44_MAX_THREAD_POINTS 32
#define R44_MAX_REPEATS 64
#define R44_MAX_CPU_LIST 256
#define R44_BATCH 32u
#define R44_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)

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

/* ---- CPU pinning (same DP_CPU_LIST contract as Round 43) ---- */

static int g_cpu_list[R44_MAX_CPU_LIST];
static int g_cpu_list_len = 0;

static void load_cpu_list(void) {
    const char *env = getenv("DP_CPU_LIST");
    if (!env || !*env) return;
    char buf[2048];
    strncpy(buf, env, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save);
         tok && g_cpu_list_len < R44_MAX_CPU_LIST;
         tok = strtok_r(NULL, ",", &save))
        g_cpu_list[g_cpu_list_len++] = atoi(tok);
}

static void pin_to_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

/* ---- prefetch knobs (read once, defaults = current behavior) ---- */

static unsigned g_prefetch_dist = 0;  /* batches ahead; 0 = off */
static int g_prefetch_hint = 1;       /* __builtin_prefetch locality */

static void load_prefetch_knobs(void) {
    const char *d = getenv("DP_PREFETCH_DIST");
    const char *h = getenv("DP_PREFETCH_HINT");
    if (d && *d) {
        long v = atol(d);
        if (v > 0 && v <= 64) g_prefetch_dist = (unsigned)v;
    }
    if (h && *h) {
        int v = atoi(h);
        if (v >= 0 && v <= 3) g_prefetch_hint = v;
    }
}

/* GCC requires the locality argument to be a compile-time constant. */
static inline void prefetch_line(const uint8_t *p) {
    switch (g_prefetch_hint) {
        case 0: __builtin_prefetch(p, 0, 0); break;
        case 2: __builtin_prefetch(p, 0, 2); break;
        case 3: __builtin_prefetch(p, 0, 3); break;
        default: __builtin_prefetch(p, 0, 1); break;
    }
}

/* Prefetch one batch32 (project convention: offsets 0/128/256 per pkt). */
static inline void prefetch_batch32(const uint8_t *batch_base) {
    for (unsigned lane = 0; lane < R44_BATCH; ++lane) {
        const uint8_t *pkt = batch_base + (size_t)lane * DP_PACKET_LEN;
        prefetch_line(pkt);
        prefetch_line(pkt + 128u);
        prefetch_line(pkt + 256u);
    }
}

/* ---- per-shard session (same construction as Round 43) ---- */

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

/* ---------------------------- worker ---------------------------- */

typedef struct {
    dp_b240_session_config_t config;
    uint8_t *ring;        /* contiguous ring_len * DP_PACKET_LEN bytes */
    size_t ring_batches;  /* ring_len / 32 */
    int cpu;
    double warmup_deadline;
    double measure_deadline;
    pthread_barrier_t *start_barrier;
    unsigned long long ops;
    double cpu_sec;
    int failed;
} r44_worker_arg_t;

static void *r44_worker(void *arg_) {
    r44_worker_arg_t *a = (r44_worker_arg_t *)arg_;
    dp_fast_verifier_batch_t verifier;
    const uint8_t *ptrs[R44_BATCH];
    uint64_t nonces[R44_BATCH];
    const size_t batch_bytes = (size_t)R44_BATCH * DP_PACKET_LEN;

    pin_to_cpu(a->cpu);
    if (dp_fast_verifier_batch_init(&verifier,
                                    a->config.hmac_key_a,
                                    sizeof(a->config.hmac_key_a),
                                    a->config.hmac_key_b,
                                    sizeof(a->config.hmac_key_b)) != 0) {
        a->failed = 1;
        pthread_barrier_wait(a->start_barrier);
        return NULL;
    }

    pthread_barrier_wait(a->start_barrier);

    size_t b = 0;
    int counting = 0;
    double cpu0 = 0.0;
    for (;;) {
        double t = now_sec();
        if (!counting && t >= a->warmup_deadline) {
            counting = 1;
            cpu0 = thread_cpu_sec();
        }
        if (t >= a->measure_deadline) break;

        /* Verify one deadline-check slice: 64 batches (2048 packets). */
        for (unsigned s = 0; s < 64u && !a->failed; ++s) {
            const uint8_t *base = a->ring + b * batch_bytes;
            if (g_prefetch_dist) {
                size_t pb = b + g_prefetch_dist;
                if (pb >= a->ring_batches) pb -= a->ring_batches;
                prefetch_batch32(a->ring + pb * batch_bytes);
            }
            for (unsigned lane = 0; lane < R44_BATCH; ++lane)
                ptrs[lane] = base + (size_t)lane * DP_PACKET_LEN;
            uint32_t mask = dp_fast_verify_batch32_mask(
                &verifier, ptrs, DP_PACKET_LEN, nonces);
            if (mask != UINT32_MAX) {
                fprintf(stderr,
                        "round44 worker: prefilter mask %08x at batch %zu "
                        "(expected all-valid)\n", mask, b);
                a->failed = 1;
                break;
            }
            if (counting) a->ops += R44_BATCH;
            if (++b >= a->ring_batches) b = 0;
        }
        if (a->failed) break;
    }
    if (counting) a->cpu_sec = thread_cpu_sec() - cpu0;

    dp_fast_verifier_batch_free(&verifier);
    return NULL;
}

/* --------------------------- statistics --------------------------- */

static int cmp_double(const void *pa, const void *pb) {
    double a = *(const double *)pa, b = *(const double *)pb;
    return (a > b) - (a < b);
}

static double percentile(const double *vals, int n, double p) {
    if (n <= 0) return 0.0;
    double tmp[R44_MAX_REPEATS];
    memcpy(tmp, vals, sizeof(double) * (size_t)n);
    qsort(tmp, (size_t)n, sizeof(double), cmp_double);
    if (n == 1) return tmp[0];
    double rank = p * (double)(n - 1);
    int lo = (int)rank;
    double frac = rank - (double)lo;
    if (lo + 1 >= n) return tmp[n - 1];
    return tmp[lo] + (tmp[lo + 1] - tmp[lo]) * frac;
}

static double cv_of(const double *vals, int n) {
    if (n < 2) return 0.0;
    double m = 0.0;
    for (int i = 0; i < n; ++i) m += vals[i];
    m /= (double)n;
    if (m == 0.0) return 0.0;
    double acc = 0.0;
    for (int i = 0; i < n; ++i) {
        double d = vals[i] - m;
        acc += d * d;
    }
    return sqrt(acc / (double)(n - 1)) / m;
}

/* --------------------------- one sweep point --------------------------- */

static int run_point_once(int n_threads, size_t ring_len,
                          double warmup_sec, double duration_sec,
                          double *out_mpps, double *out_effc,
                          double *out_tcv) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    r44_worker_arg_t *args = calloc((size_t)n_threads, sizeof(*args));
    pthread_barrier_t barrier;
    int rc = -1;

    if (!threads || !args) goto out_mem;
    if (pthread_barrier_init(&barrier, NULL, (unsigned)n_threads + 1u) != 0)
        goto out_mem;

    for (int i = 0; i < n_threads; ++i) {
        r44_worker_arg_t *a = &args[i];
        make_config(&a->config, (uint64_t)i);
        a->ring_batches = ring_len / R44_BATCH;
        a->ring = aligned_alloc(64, ring_len * DP_PACKET_LEN);
        if (!a->ring) {
            fprintf(stderr, "round44: ring alloc failed\n");
            goto out_rings;
        }
        for (size_t j = 0; j < ring_len; ++j) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            for (size_t k = 0; k < DP_B240_PAYLOAD_LEN; ++k)
                payload[k] = (uint8_t)((k * 17u + 3u +
                                        (size_t)i * 1000003u + j) & 0xffu);
            if (dp_b240_build_packet(&a->config, j + 1u, 1000u + j, payload,
                                     a->ring + j * DP_PACKET_LEN) != 0) {
                fprintf(stderr, "round44: build failed\n");
                goto out_rings;
            }
        }
        a->cpu = g_cpu_list_len > 0 ? g_cpu_list[i % g_cpu_list_len]
                 : (ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1);
        a->start_barrier = &barrier;
    }

    for (int i = 0; i < n_threads; ++i) {
        if (pthread_create(&threads[i], NULL, r44_worker, &args[i]) != 0) {
            fprintf(stderr, "round44: pthread_create failed\n");
            goto out_rings;
        }
    }
    {
        double t = now_sec();
        double warm_end = t + warmup_sec + 0.005;
        double meas_end = warm_end + duration_sec;
        for (int i = 0; i < n_threads; ++i) {
            args[i].warmup_deadline = warm_end;
            args[i].measure_deadline = meas_end;
        }
        pthread_barrier_wait(&barrier);
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);

    {
        unsigned long long total_ops = 0;
        double per_thread_ops[R44_MAX_CPU_LIST];
        double cpu_sum = 0.0;
        int failed = 0;
        for (int i = 0; i < n_threads; ++i) {
            failed |= args[i].failed;
            total_ops += args[i].ops;
            cpu_sum += args[i].cpu_sec;
            per_thread_ops[i] = (double)args[i].ops;
        }
        if (failed) goto out_barrier;
        *out_mpps = (double)total_ops / duration_sec / 1e6;
        *out_effc = cpu_sum / duration_sec;
        *out_tcv = cv_of(per_thread_ops, n_threads);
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
        "          [--repeats N] [--ring N]\n"
        "defaults: --threads 1,2,4,6,8,12 --duration-ms 2000 --warmup-ms 500\n"
        "          --repeats 5 --ring 16384\n"
        "env: DP_CPU_LIST      pin worker i to list[i %% len]\n"
        "     DP_PREFETCH_DIST prefetch N batch32-steps ahead (0=off)\n"
        "     DP_PREFETCH_HINT __builtin_prefetch locality 0-3 (default 1)\n",
        argv0);
}

int main(int argc, char **argv) {
    int thread_points[R44_MAX_THREAD_POINTS] = {1, 2, 4, 6, 8, 12};
    int n_points = 6;
    long duration_ms = 2000, warmup_ms = 500;
    int repeats = 5;
    size_t ring_len = 16384;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            n_points = 0;
            char *save = NULL;
            for (char *tok = strtok_r(argv[++i], ",", &save);
                 tok && n_points < R44_MAX_THREAD_POINTS;
                 tok = strtok_r(NULL, ",", &save)) {
                int v = atoi(tok);
                if (v > 0 && v <= R44_MAX_CPU_LIST)
                    thread_points[n_points++] = v;
            }
        } else if (!strcmp(argv[i], "--duration-ms") && i + 1 < argc) {
            duration_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--warmup-ms") && i + 1 < argc) {
            warmup_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--repeats") && i + 1 < argc) {
            repeats = atoi(argv[++i]);
            if (repeats < 1) repeats = 1;
            if (repeats > R44_MAX_REPEATS) repeats = R44_MAX_REPEATS;
        } else if (!strcmp(argv[i], "--ring") && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v < (long)R44_BATCH) v = R44_BATCH;
            ring_len = ((size_t)v / R44_BATCH) * R44_BATCH;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (duration_ms < 100) duration_ms = 100;
    if (warmup_ms < 0) warmup_ms = 0;

    load_cpu_list();
    load_prefetch_knobs();
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("=== DualSwitch Round 44 STREAMING prefilter "
           "(duration-based, %d repeats) ===\n", repeats);
    printf("visible CPUs: %ld | duration %ld ms | warmup %ld ms | "
           "ring %zu pkts/thread (%.1f MiB, distinct valid packets)\n",
           ncpu, duration_ms, warmup_ms, ring_len,
           (double)(ring_len * DP_PACKET_LEN) / (1024.0 * 1024.0));
    printf("DP_CPU_LIST: %s | DP_PREFETCH_DIST=%u | DP_PREFETCH_HINT=%d\n",
           g_cpu_list_len > 0 ? "set" : "not set (sequential)",
           g_prefetch_dist, g_prefetch_hint);
    printf("path: dp_fast_verify_batch32_mask only (no GCM, no replay); "
           "every batch streamed from ring\n\n");

    printf("%-4s | %10s %10s %8s | %10s %9s %8s %8s\n",
           "thr", "p20 Mpps", "med Mpps", "cv%",
           "med Gbps", "rd GB/s", "effcore", "thrCV%");
    printf("csvhdr,threads,prefetch_dist,prefetch_hint,p20_mpps,median_mpps,"
           "run_cv,p20_gbps,median_gbps,read_gbytes_per_sec,"
           "median_effective_cores,median_thread_cv,repeats,duration_ms,"
           "ring\n");

    for (int pi = 0; pi < n_points; ++pi) {
        int thr = thread_points[pi];
        double mpps[R44_MAX_REPEATS], effc[R44_MAX_REPEATS];
        double tcv[R44_MAX_REPEATS];
        int ok = 0;
        for (int r = 0; r < repeats; ++r) {
            double m, e, t;
            if (run_point_once(thr, ring_len, (double)warmup_ms / 1e3,
                               (double)duration_ms / 1e3, &m, &e, &t) != 0) {
                fprintf(stderr, "point threads=%d repeat=%d failed; "
                        "skipping point\n", thr, r);
                ok = 0;
                break;
            }
            mpps[r] = m;
            effc[r] = e;
            tcv[r] = t;
            ok = r + 1;
        }
        if (!ok) continue;
        double p20 = percentile(mpps, ok, 0.20);
        double med = percentile(mpps, ok, 0.50);
        printf("%-4d | %10.3f %10.3f %7.2f%% | %10.3f %9.2f %8.2f %7.2f%%\n",
               thr, p20, med, cv_of(mpps, ok) * 100.0,
               med * R44_WIRE_BITS / 1e3,
               med * (double)DP_PACKET_LEN / 1e3,
               percentile(effc, ok, 0.50),
               percentile(tcv, ok, 0.50) * 100.0);
        printf("csv,%d,%u,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.6f,%.3f,%.6f,"
               "%d,%ld,%zu\n",
               thr, g_prefetch_dist, g_prefetch_hint, p20, med,
               cv_of(mpps, ok), p20 * R44_WIRE_BITS / 1e3,
               med * R44_WIRE_BITS / 1e3, med * (double)DP_PACKET_LEN / 1e3,
               percentile(effc, ok, 0.50), percentile(tcv, ok, 0.50),
               ok, duration_ms, ring_len);
    }

    printf("\nCompare against bench_cpu_standard_scale (hot-cache) at the "
           "same thread count:\nstreaming == hot-cache -> memory is not the "
           "bottleneck; streaming < hot-cache -> the\ngap is the prefetch "
           "target (sweep DP_PREFETCH_DIST).\n");
    return 0;
}
