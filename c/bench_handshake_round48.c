#define _GNU_SOURCE
/* Round 48: handshake (X25519 ephemeral DH + HKDF-SHA256) throughput and
 * latency. Previously unmeasured -- every existing benchmark either
 * skips the handshake entirely (constructs session_config directly with
 * synthetic test keys, e.g. Round 43/44/46/47) or calls
 * dp_perform_handshake() once just to obtain keys for an unrelated
 * benchmark (bench_hmac_components.c). This tool measures the handshake
 * itself: full round trip (initiator keygen + responder keygen + both
 * sides' ECDH+HKDF completion), single-threaded latency distribution,
 * and multi-threaded throughput (independent handshakes in parallel,
 * matching the "one handshake per new session" real-world pattern --
 * unlike the data-plane benches, handshakes are NOT batched or shared
 * state across threads).
 *
 * Uses the shared dp_perform_handshake helper for both sides.
 */
#include "dp_handshake.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define R48_MAX_THREADS 256
#define R48_MAX_LATENCY_SAMPLES 200000

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* One full mutual handshake: two ephemeral X25519 keypairs, one public
 * key exchange each way, two independent HKDF completions. Returns 0 on
 * success and requires both sides' derived keys to match byte-for-byte
 * (the correctness check every round performs before trusting a
 * throughput number). */
static int do_one_handshake(void) {
    dp_handshake_keys_t keys_a, keys_b;
    if (dp_perform_handshake(&keys_a, &keys_b) != 0) return -1;
    int ok = memcmp(keys_a.enc_key, keys_b.enc_key, 32) == 0 &&
             memcmp(keys_a.hmac_key_a, keys_b.hmac_key_a, 32) == 0 &&
             memcmp(keys_a.hmac_key_b, keys_b.hmac_key_b, 32) == 0;
    return ok ? 0 : -1;
}

/* ---- single-threaded latency distribution ---- */

static int cmp_double(const void *pa, const void *pb) {
    double a = *(const double *)pa, b = *(const double *)pb;
    return (a > b) - (a < b);
}

static double percentile_sorted(const double *sorted, int n, double p) {
    if (n <= 0) return 0.0;
    if (n == 1) return sorted[0];
    double rank = p * (double)(n - 1);
    int lo = (int)rank;
    double frac = rank - (double)lo;
    if (lo + 1 >= n) return sorted[n - 1];
    return sorted[lo] + (sorted[lo + 1] - sorted[lo]) * frac;
}

static void run_latency_phase(int count) {
    if (count > R48_MAX_LATENCY_SAMPLES) count = R48_MAX_LATENCY_SAMPLES;
    double *samples_us = malloc(sizeof(double) * (size_t)count);
    if (!samples_us) { fprintf(stderr, "alloc failed\n"); return; }

    int failed = 0;
    for (int i = 0; i < count; ++i) {
        double t0 = now_sec();
        if (do_one_handshake() != 0) { failed = 1; break; }
        samples_us[i] = (now_sec() - t0) * 1e6;
    }

    printf("=== Phase 1: single-threaded latency (%d handshakes) ===\n",
           count);
    if (failed) {
        printf("FAILED: derived keys mismatched or handshake error -- "
               "see stderr\n\n");
        free(samples_us);
        return;
    }

    double *sorted = malloc(sizeof(double) * (size_t)count);
    memcpy(sorted, samples_us, sizeof(double) * (size_t)count);
    qsort(sorted, (size_t)count, sizeof(double), cmp_double);

    double sum = 0.0;
    for (int i = 0; i < count; ++i) sum += samples_us[i];
    double mean = sum / (double)count;

    printf("all %d handshakes verified (derived keys matched both sides)\n",
           count);
    printf("latency us: p20=%.2f p50=%.2f p90=%.2f p99=%.2f p999=%.2f "
           "max=%.2f mean=%.2f\n\n",
           percentile_sorted(sorted, count, 0.20),
           percentile_sorted(sorted, count, 0.50),
           percentile_sorted(sorted, count, 0.90),
           percentile_sorted(sorted, count, 0.99),
           percentile_sorted(sorted, count, 0.999),
           sorted[count - 1], mean);
    printf("csv,latency,%d,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f\n\n",
           count, percentile_sorted(sorted, count, 0.20),
           percentile_sorted(sorted, count, 0.50),
           percentile_sorted(sorted, count, 0.90),
           percentile_sorted(sorted, count, 0.99),
           percentile_sorted(sorted, count, 0.999),
           sorted[count - 1], mean);

    free(samples_us);
    free(sorted);
}

/* ---- multi-threaded throughput ---- */

typedef struct {
    double stop_deadline;
    unsigned long long ok_count;
    unsigned long long fail_count;
} r48_worker_arg_t;

static void *r48_throughput_worker(void *arg_) {
    r48_worker_arg_t *a = (r48_worker_arg_t *)arg_;
    while (now_sec() < a->stop_deadline) {
        if (do_one_handshake() == 0) ++a->ok_count;
        else ++a->fail_count;
    }
    return NULL;
}

static void run_throughput_phase(int threads, double duration_sec) {
    pthread_t th[R48_MAX_THREADS];
    r48_worker_arg_t args[R48_MAX_THREADS];
    double deadline = now_sec() + duration_sec;

    for (int i = 0; i < threads; ++i) {
        args[i].stop_deadline = deadline;
        args[i].ok_count = 0;
        args[i].fail_count = 0;
        pthread_create(&th[i], NULL, r48_throughput_worker, &args[i]);
    }
    for (int i = 0; i < threads; ++i) pthread_join(th[i], NULL);

    unsigned long long total_ok = 0, total_fail = 0;
    for (int i = 0; i < threads; ++i) {
        total_ok += args[i].ok_count;
        total_fail += args[i].fail_count;
    }
    double rate = (double)total_ok / duration_sec;

    printf("=== Phase 2: %d-thread throughput (%.1f s) ===\n", threads,
           duration_sec);
    printf("%llu handshakes ok, %llu failed -> %.1f handshakes/sec "
           "(%.1f/sec/thread)\n\n",
           total_ok, total_fail, rate, rate / (double)threads);
    printf("csv,throughput,%d,%.1f,%llu,%llu,%.3f\n\n", threads,
           duration_sec, total_ok, total_fail, rate);
}

int main(int argc, char **argv) {
    int latency_count = 2000;
    int threads = 12;
    double throughput_sec = 5.0;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--latency-count") && i + 1 < argc) {
            latency_count = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--threads") && i + 1 < argc) {
            int v = atoi(argv[++i]);
            if (v > 0 && v <= R48_MAX_THREADS) threads = v;
        } else if (!strcmp(argv[i], "--throughput-sec") && i + 1 < argc) {
            throughput_sec = atof(argv[++i]);
        } else {
            fprintf(stderr,
                "usage: %s [--latency-count N] [--threads N] "
                "[--throughput-sec S]\n"
                "defaults: --latency-count 2000 --threads 12 "
                "--throughput-sec 5.0\n", argv[0]);
            return 2;
        }
    }

    printf("=== DualSwitch Round 48: X25519+HKDF handshake benchmark ===\n");
    printf("Measures dp_handshake_initiator_new/public_bytes/complete "
           "(ephemeral X25519 DH,\nsingle HKDF-SHA256 call deriving "
           "enc_key+hmac_key_a+hmac_key_b). Never benchmarked\nbefore "
           "this round -- all data-plane benches use synthetic keys and "
           "skip this path.\n\n");

    run_latency_phase(latency_count);
    run_throughput_phase(threads, throughput_sec);

    printf("csvhdr,latency,count,p20_us,p50_us,p90_us,p99_us,p999_us,"
           "max_us,mean_us\n");
    printf("csvhdr,throughput,threads,duration_s,ok,failed,"
           "handshakes_per_sec\n");
    return 0;
}
