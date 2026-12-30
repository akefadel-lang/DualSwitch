#define _GNU_SOURCE
/* Round 46: batch32 vs batch64 sharded full-receive throughput comparison.
 *
 * dp_b240_receive_batch64_owned() already exists (Round 11) but has never
 * been measured with the Round 43/44 methodology (shared absolute window,
 * start barrier, in-process repeats, streaming ring). This tool runs both
 * widths through the identical harness so the comparison is apples-to-apples.
 *
 * Internally batch64 is NOT a wider SIMD op: it runs the prefilter twice at
 * width 32 and the VAES MB16 GCM decrypt four times at width 16, then issues
 * ONE replay commit for all 64 lanes. Any throughput delta here comes from
 * amortized call/bookkeeping overhead and the halved commit count, not from
 * wider crypto lanes. This tool measures whether that amortization is
 * visible above the ~1% noise floor Round 43/44 established.
 *
 * No cryptographic, wire-format, or replay semantics are touched.
 */
#include "dp_block240.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R46_MAX_THREAD_POINTS 32
#define R46_MAX_REPEATS 64
#define R46_MAX_CPU_LIST 256
#define R46_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)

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

static int g_cpu_list[R46_MAX_CPU_LIST];
static int g_cpu_list_len = 0;

static void load_cpu_list(void) {
    const char *env = getenv("DP_CPU_LIST");
    if (!env || !*env) return;
    char buf[2048];
    strncpy(buf, env, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save);
         tok && g_cpu_list_len < R46_MAX_CPU_LIST;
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

typedef struct {
    dp_b240_session_config_t config;
    uint8_t (*ring)[DP_PACKET_LEN];
    size_t ring_len;      /* multiple of width */
    size_t width;         /* 32 or 64 */
    int cpu;
    double warmup_deadline;
    double measure_deadline;
    pthread_barrier_t *start_barrier;
    unsigned long long ops;
    unsigned long long laps;
    double cpu_sec;
    int failed;
} r46_worker_arg_t;

static size_t run_span(r46_worker_arg_t *a, dp_b240_receiver_t *receiver,
                       size_t start, double deadline, int counting) {
    uint8_t out64[64][DP_B240_PAYLOAD_LEN];
    uint8_t *out_ptrs[64];
    const uint8_t *in_ptrs[64];
    dp_b240_receive_result_t results[64];
    for (size_t l = 0; l < 64; ++l) out_ptrs[l] = out64[l];

    size_t i = start;
    while (i < a->ring_len) {
        for (size_t l = 0; l < a->width; ++l)
            in_ptrs[l] = a->ring[i + l];

        size_t accepted;
        if (a->width == 64) {
            accepted = dp_b240_receive_batch64_owned(
                receiver, in_ptrs, out_ptrs, results);
        } else {
            accepted = dp_b240_receive_batch32_owned_count(
                receiver, in_ptrs, out_ptrs);
        }
        if (accepted != a->width) {
            fprintf(stderr,
                    "round46 worker: width=%zu accepted %zu at ring index "
                    "%zu (expected all-valid)\n", a->width, accepted, i);
            a->failed = 1;
            return a->ring_len;
        }
        if (counting) a->ops += a->width;
        i += a->width;
        if (now_sec() >= deadline) return i;
    }
    return i;
}

static void *r46_worker(void *arg_) {
    r46_worker_arg_t *a = (r46_worker_arg_t *)arg_;
    dp_b240_receiver_t receiver;

    pin_to_cpu(a->cpu);
    if (dp_b240_receiver_init(&receiver, &a->config) != 0) {
        a->failed = 1;
        pthread_barrier_wait(a->start_barrier);
        return NULL;
    }

    pthread_barrier_wait(a->start_barrier);

    size_t idx = 0;
    while (now_sec() < a->warmup_deadline && !a->failed) {
        idx = run_span(a, &receiver, idx, a->warmup_deadline, 0);
        if (idx >= a->ring_len) {
            dp_b240_receiver_free(&receiver);
            if (dp_b240_receiver_init(&receiver, &a->config) != 0) {
                a->failed = 1;
                break;
            }
            idx = 0;
        }
    }

    double cpu0 = thread_cpu_sec();
    while (now_sec() < a->measure_deadline && !a->failed) {
        idx = run_span(a, &receiver, idx, a->measure_deadline, 1);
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

static int cmp_double(const void *pa, const void *pb) {
    double a = *(const double *)pa, b = *(const double *)pb;
    return (a > b) - (a < b);
}

static double percentile(const double *vals, int n, double p) {
    if (n <= 0) return 0.0;
    double tmp[R46_MAX_REPEATS];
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
    return __builtin_sqrt(acc / (double)(n - 1)) / m;
}

static int run_point_once(size_t width, int n_threads, size_t ring_len,
                          double warmup_sec, double duration_sec,
                          double *out_mpps, double *out_effc,
                          double *out_laps) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    r46_worker_arg_t *args = calloc((size_t)n_threads, sizeof(*args));
    pthread_barrier_t barrier;
    int rc = -1;

    if (!threads || !args) goto out_mem;
    if (pthread_barrier_init(&barrier, NULL, (unsigned)n_threads + 1u) != 0)
        goto out_mem;

    for (int i = 0; i < n_threads; ++i) {
        r46_worker_arg_t *a = &args[i];
        make_config(&a->config, (uint64_t)i);
        a->ring_len = ring_len;
        a->width = width;
        a->ring = malloc(ring_len * DP_PACKET_LEN);
        if (!a->ring) goto out_rings;
        for (size_t j = 0; j < ring_len; ++j) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            for (size_t k = 0; k < DP_B240_PAYLOAD_LEN; ++k)
                payload[k] = (uint8_t)((k * 17u + 3u +
                                        (size_t)i * 1000003u + j) & 0xffu);
            if (dp_b240_build_packet(&a->config, j + 1u, 1000u + j, payload,
                                     a->ring[j]) != 0)
                goto out_rings;
        }
        a->cpu = g_cpu_list_len > 0 ? g_cpu_list[i % g_cpu_list_len]
                 : (ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1);
        a->start_barrier = &barrier;
    }

    for (int i = 0; i < n_threads; ++i) {
        if (pthread_create(&threads[i], NULL, r46_worker, &args[i]) != 0)
            goto out_rings;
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
        unsigned long long total_ops = 0, total_laps = 0;
        double cpu_sum = 0.0;
        int failed = 0;
        for (int i = 0; i < n_threads; ++i) {
            failed |= args[i].failed;
            total_ops += args[i].ops;
            total_laps += args[i].laps;
            cpu_sum += args[i].cpu_sec;
        }
        if (failed) goto out_barrier;
        *out_mpps = (double)total_ops / duration_sec / 1e6;
        *out_effc = cpu_sum / duration_sec;
        *out_laps = (double)total_laps / duration_sec;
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

static void usage(const char *argv0) {
    fprintf(stderr,
        "usage: %s [--threads a,b,c] [--duration-ms N] [--warmup-ms N]\n"
        "          [--repeats N] [--ring N] [--width 32|64|both]\n"
        "defaults: --threads 12 --duration-ms 5000 --warmup-ms 500\n"
        "          --repeats 5 --ring 16384 --width both\n"
        "env: DP_CPU_LIST pins worker i to list[i %% len]\n",
        argv0);
}

int main(int argc, char **argv) {
    int thread_points[R46_MAX_THREAD_POINTS] = {12};
    int n_points = 1;
    long duration_ms = 5000, warmup_ms = 500;
    int repeats = 5;
    size_t ring_len = 16384;
    int do32 = 1, do64 = 1;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            n_points = 0;
            char *save = NULL;
            for (char *tok = strtok_r(argv[++i], ",", &save);
                 tok && n_points < R46_MAX_THREAD_POINTS;
                 tok = strtok_r(NULL, ",", &save)) {
                int v = atoi(tok);
                if (v > 0 && v <= R46_MAX_CPU_LIST) thread_points[n_points++] = v;
            }
        } else if (!strcmp(argv[i], "--duration-ms") && i + 1 < argc) {
            duration_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--warmup-ms") && i + 1 < argc) {
            warmup_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--repeats") && i + 1 < argc) {
            repeats = atoi(argv[++i]);
            if (repeats < 1) repeats = 1;
            if (repeats > R46_MAX_REPEATS) repeats = R46_MAX_REPEATS;
        } else if (!strcmp(argv[i], "--ring") && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v < 64) v = 64;
            ring_len = ((size_t)v / 64u) * 64u; /* multiple of 64 covers both */
        } else if (!strcmp(argv[i], "--width") && i + 1 < argc) {
            const char *w = argv[++i];
            do32 = !strcmp(w, "32") || !strcmp(w, "both");
            do64 = !strcmp(w, "64") || !strcmp(w, "both");
            if (!do32 && !do64) { usage(argv[0]); return 2; }
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (duration_ms < 100) duration_ms = 100;
    if (warmup_ms < 0) warmup_ms = 0;

    load_cpu_list();
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("=== DualSwitch Round 46 batch32 vs batch64 "
           "(duration-based, %d repeats) ===\n", repeats);
    printf("visible CPUs: %ld | duration %ld ms | warmup %ld ms | "
           "ring %zu pkts/thread\n", ncpu, duration_ms, warmup_ms, ring_len);
    printf("DP_CPU_LIST: %s\n\n",
           g_cpu_list_len > 0 ? "set" : "not set (sequential)");

    printf("%-6s %-4s | %10s %10s %8s | %10s %8s %10s\n",
           "width", "thr", "p20 Mpps", "med Mpps", "cv%",
           "med Gbps", "effcore", "laps/s");
    printf("csvhdr,width,threads,p20_mpps,median_mpps,run_cv,p20_gbps,"
           "median_gbps,median_effective_cores,median_laps_per_sec,"
           "repeats,duration_ms,ring\n");

    for (int wi = 0; wi < 2; ++wi) {
        size_t width = wi == 0 ? 32u : 64u;
        if (width == 32 && !do32) continue;
        if (width == 64 && !do64) continue;
        for (int pi = 0; pi < n_points; ++pi) {
            int thr = thread_points[pi];
            double mpps[R46_MAX_REPEATS], effc[R46_MAX_REPEATS];
            double laps[R46_MAX_REPEATS];
            int ok = 0;
            for (int r = 0; r < repeats; ++r) {
                double m, e, l;
                if (run_point_once(width, thr, ring_len,
                                   (double)warmup_ms / 1e3,
                                   (double)duration_ms / 1e3,
                                   &m, &e, &l) != 0) {
                    fprintf(stderr, "point width=%zu threads=%d repeat=%d "
                            "failed; skipping\n", width, thr, r);
                    ok = 0;
                    break;
                }
                mpps[r] = m; effc[r] = e; laps[r] = l;
                ok = r + 1;
            }
            if (!ok) continue;
            double p20 = percentile(mpps, ok, 0.20);
            double med = percentile(mpps, ok, 0.50);
            printf("%-6zu %-4d | %10.3f %10.3f %7.2f%% | %10.3f %8.2f "
                   "%10.1f\n",
                   width, thr, p20, med, cv_of(mpps, ok) * 100.0,
                   med * R46_WIRE_BITS / 1e3,
                   percentile(effc, ok, 0.50),
                   percentile(laps, ok, 0.50));
            printf("csv,%zu,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.3f,%.3f,"
                   "%d,%ld,%zu\n",
                   width, thr, p20, med, cv_of(mpps, ok),
                   p20 * R46_WIRE_BITS / 1e3, med * R46_WIRE_BITS / 1e3,
                   percentile(effc, ok, 0.50), percentile(laps, ok, 0.50),
                   ok, duration_ms, ring_len);
        }
    }

    printf("\nbatch32 = dp_b240_receive_batch32_owned_count (Round 43 baseline)\n"
           "batch64 = dp_b240_receive_batch64_owned: same 16-wide SHA/HMAC/GCM\n"
           "primitives run 2x(prefilter)+4x(GCM), one replay commit per 64.\n"
           "Any delta here is call/bookkeeping amortization, not wider SIMD.\n");
    return 0;
}
