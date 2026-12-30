#define _GNU_SOURCE
/* Round 51: variable-width full receive sweep, N in {1,2,4,8,16,32}.
 *
 * Round 43 measured only the two extremes: single (N=1, no dependency-
 * chain hiding at all) and batch32 (N=32, full MB16/AVX-512 hiding but
 * largest coalescer wait / replay exposure window). This tool fills in
 * the widths between them using dp_b240_receive_packed_owned_count_n(),
 * an existing, Round-31-tested production API that accepts any N from
 * 1..32 within one dp_b240_packed_batch32_t buffer -- no new crypto
 * path, just a different valid packet_count argument to a function that
 * already exists.
 *
 * Motivation: a single isolated packet cannot avoid the serial
 * dependency-chain latency of SHA-256/AES-GCM (each round needs the
 * previous round's output -- this is algorithmic, not fixable by more
 * execution ports). Batching hides that latency by interleaving N
 * independent messages across SIMD lanes so the core always has work
 * while any one chain is "in flight". The question this tool answers:
 * how much of the N=32 throughput benefit is already captured at much
 * smaller (lower-latency-cost) widths like 4 or 8?
 *
 * Same duration-based measurement harness as Round 43/44/46 (shared
 * absolute window, start barrier, in-process repeats, p20/median/CV).
 */
#include "dp_block240.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R51_MAX_THREAD_POINTS 32
#define R51_MAX_REPEATS 64
#define R51_MAX_CPU_LIST 256
#define R51_WIRE_BITS ((double)DP_PACKET_LEN * 8.0)
#define R51_N_WIDTHS 6
static const size_t R51_WIDTHS[R51_N_WIDTHS] = {1, 2, 4, 8, 16, 32};

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int g_cpu_list[R51_MAX_CPU_LIST];
static int g_cpu_list_len = 0;

static void load_cpu_list(void) {
    const char *env = getenv("DP_CPU_LIST");
    if (!env || !*env) return;
    char buf[2048];
    strncpy(buf, env, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save);
         tok && g_cpu_list_len < R51_MAX_CPU_LIST;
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

/* ---------------------------- worker ---------------------------- */

typedef struct {
    dp_b240_session_config_t config;
    dp_b240_packed_batch32_t *ring; /* ring_len entries, all 32 lanes valid */
    size_t ring_len;
    size_t width; /* 1,2,4,8,16,32: how many of the 32 lanes we submit */
    int cpu;
    double warmup_deadline;
    double measure_deadline;
    pthread_barrier_t *start_barrier;
    unsigned long long ops;
    unsigned long long laps;
    int failed;
} r51_worker_arg_t;

static size_t run_span(r51_worker_arg_t *a, dp_b240_receiver_t *receiver,
                       size_t start, double deadline, int counting) {
    static _Thread_local uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    size_t i = start;
    while (i < a->ring_len) {
        size_t accepted = dp_b240_receive_packed_owned_count_n(
            receiver, &a->ring[i], a->width, out);
        if (accepted != a->width) {
            fprintf(stderr,
                    "round51 worker: width=%zu accepted %zu at ring "
                    "index %zu (expected all-valid)\n",
                    a->width, accepted, i);
            a->failed = 1;
            return a->ring_len;
        }
        if (counting) a->ops += a->width;
        ++i;
        if (now_sec() >= deadline) return i;
    }
    return i;
}

static void *r51_worker(void *arg_) {
    r51_worker_arg_t *a = (r51_worker_arg_t *)arg_;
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
    double tmp[R51_MAX_REPEATS];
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

static int run_point_once(size_t width, int n_threads, size_t ring_len,
                          double warmup_sec, double duration_sec,
                          double *out_mpps, double *out_latency_us) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    r51_worker_arg_t *args = calloc((size_t)n_threads, sizeof(*args));
    pthread_barrier_t barrier;
    int rc = -1;

    if (!threads || !args) goto out_mem;
    if (pthread_barrier_init(&barrier, NULL, (unsigned)n_threads + 1u) != 0)
        goto out_mem;

    for (int i = 0; i < n_threads; ++i) {
        r51_worker_arg_t *a = &args[i];
        make_config(&a->config, (uint64_t)i);
        a->ring_len = ring_len;
        a->width = width;
        a->ring = malloc(ring_len * sizeof(*a->ring));
        if (!a->ring) goto out_rings;

        dp_b240_builder_t builder;
        if (dp_b240_builder_init(&builder, &a->config) != 0)
            goto out_rings;

        for (size_t j = 0; j < ring_len; ++j) {
            uint64_t sequences[DP_B240_BATCH_WIDTH];
            uint64_t timestamps[DP_B240_BATCH_WIDTH];
            uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
            const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
            uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
            uint64_t base = (uint64_t)j * DP_B240_BATCH_WIDTH + 1u;
            for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
                sequences[lane] = base + lane;
                timestamps[lane] = 1700000000000ULL + base + lane;
                for (size_t k = 0; k < DP_B240_PAYLOAD_LEN; ++k)
                    payloads[lane][k] = (uint8_t)((k * 17u + 3u +
                                                   (size_t)i * 1000003u +
                                                   j * 97u + lane) & 0xffu);
                payload_ptrs[lane] = payloads[lane];
                packet_ptrs[lane] = a->ring[j].wire[lane];
            }
            if (dp_b240_builder_build_batch32(&builder, sequences,
                                              timestamps, payload_ptrs,
                                              packet_ptrs) != 0) {
                dp_b240_builder_free(&builder);
                goto out_rings;
            }
        }
        dp_b240_builder_free(&builder);
        a->cpu = g_cpu_list_len > 0 ? g_cpu_list[i % g_cpu_list_len]
                 : (ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1);
        a->start_barrier = &barrier;
    }

    for (int i = 0; i < n_threads; ++i) {
        if (pthread_create(&threads[i], NULL, r51_worker, &args[i]) != 0)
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
        unsigned long long total_ops = 0;
        int failed = 0;
        for (int i = 0; i < n_threads; ++i) {
            failed |= args[i].failed;
            total_ops += args[i].ops;
        }
        if (failed) goto out_barrier;
        *out_mpps = (double)total_ops / duration_sec / 1e6;
        /* Approximate per-call latency: 1/(rate per thread), i.e. how
         * long one width-N call effectively takes end to end when the
         * core is kept saturated -- not a true idle-arrival latency,
         * but a useful comparative number across widths. */
        double calls_per_sec_per_thread =
            (*out_mpps * 1e6 / (double)width) / (double)n_threads;
        *out_latency_us = calls_per_sec_per_thread > 0.0
                              ? 1e6 / calls_per_sec_per_thread
                              : 0.0;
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
        "usage: %s [--threads N] [--duration-ms N] [--warmup-ms N]\n"
        "          [--repeats N] [--ring N] [--widths 1,2,4,8,16,32]\n"
        "defaults: --threads 12 --duration-ms 5000 --warmup-ms 500\n"
        "          --repeats 5 --ring 4096 --widths 1,2,4,8,16,32\n"
        "env: DP_CPU_LIST pins worker i to list[i %% len]\n",
        argv0);
}

int main(int argc, char **argv) {
    int threads = 12;
    long duration_ms = 5000, warmup_ms = 500;
    int repeats = 5;
    size_t ring_len = 4096;
    size_t widths[R51_N_WIDTHS];
    int n_widths = R51_N_WIDTHS;
    memcpy(widths, R51_WIDTHS, sizeof(widths));

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            threads = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--duration-ms") && i + 1 < argc) {
            duration_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--warmup-ms") && i + 1 < argc) {
            warmup_ms = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--repeats") && i + 1 < argc) {
            repeats = atoi(argv[++i]);
            if (repeats < 1) repeats = 1;
            if (repeats > R51_MAX_REPEATS) repeats = R51_MAX_REPEATS;
        } else if (!strcmp(argv[i], "--ring") && i + 1 < argc) {
            long v = atol(argv[++i]);
            if (v < 1) v = 1;
            ring_len = (size_t)v;
        } else if (!strcmp(argv[i], "--widths") && i + 1 < argc) {
            n_widths = 0;
            char *save = NULL;
            for (char *tok = strtok_r(argv[++i], ",", &save);
                 tok && n_widths < R51_N_WIDTHS;
                 tok = strtok_r(NULL, ",", &save)) {
                long v = atol(tok);
                if (v >= 1 && v <= (long)DP_B240_BATCH_WIDTH)
                    widths[n_widths++] = (size_t)v;
            }
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (duration_ms < 100) duration_ms = 100;
    if (warmup_ms < 0) warmup_ms = 0;
    if (threads < 1) threads = 1;

    load_cpu_list();
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("=== DualSwitch Round 51: variable-width full receive sweep "
           "(N=1..32, duration-based, %d repeats) ===\n", repeats);
    printf("visible CPUs: %ld | threads=%d | duration %ld ms | warmup "
           "%ld ms | ring %zu packed32-buffers/thread\n", ncpu, threads,
           duration_ms, warmup_ms, ring_len);
    printf("DP_CPU_LIST: %s | widths: ",
           g_cpu_list_len > 0 ? "set" : "not set (sequential)");
    for (int i = 0; i < n_widths; ++i) printf("%zu ", widths[i]);
    printf("\n");
    printf("path: dp_b240_receive_packed_owned_count_n -- same "
           "prefilter+GCM+replay-commit\ntransaction as batch32/64, "
           "just called with 1..32 valid lanes per call\n\n");

    printf("%-3s | %10s %10s %8s | %10s %12s\n", "N", "p20 Mpps",
           "med Mpps", "cv%", "med Gbps", "~us/call");
    printf("csvhdr,width,threads,p20_mpps,median_mpps,run_cv,p20_gbps,"
           "median_gbps,approx_latency_us,repeats,duration_ms,ring\n");

    for (int wi = 0; wi < n_widths; ++wi) {
        size_t width = widths[wi];
        double mpps[R51_MAX_REPEATS], lat[R51_MAX_REPEATS];
        int ok = 0;
        for (int r = 0; r < repeats; ++r) {
            double m, l;
            if (run_point_once(width, threads, ring_len,
                               (double)warmup_ms / 1e3,
                               (double)duration_ms / 1e3, &m, &l) != 0) {
                fprintf(stderr, "width=%zu repeat=%d failed; skipping\n",
                        width, r);
                ok = 0;
                break;
            }
            mpps[r] = m;
            lat[r] = l;
            ok = r + 1;
        }
        if (!ok) continue;
        double p20 = percentile(mpps, ok, 0.20);
        double med = percentile(mpps, ok, 0.50);
        printf("%-3zu | %10.3f %10.3f %7.2f%% | %10.3f %12.4f\n", width,
               p20, med, cv_of(mpps, ok) * 100.0,
               med * R51_WIRE_BITS / 1e3, percentile(lat, ok, 0.50));
        printf("csv,%zu,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%.4f,%d,%ld,%zu\n",
               width, threads, p20, med, cv_of(mpps, ok),
               p20 * R51_WIRE_BITS / 1e3, med * R51_WIRE_BITS / 1e3,
               percentile(lat, ok, 0.50), ok, duration_ms, ring_len);
    }

    printf("\n~us/call is an approximate per-call service time "
           "(1 / calls-per-second-per-thread)\nunder saturated "
           "back-to-back load -- NOT idle-arrival latency. Useful for "
           "comparing\nhow service cost scales with N, not as an "
           "absolute queueing-delay number.\n");
    return 0;
}
