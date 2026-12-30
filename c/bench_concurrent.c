/* Multithreaded throughput benchmark: DualSwitch C port.
 *
 * Mirrors python/benchmark_concurrent.py: sweeps thread count for (a)
 * one dp_fast_verifier_t per thread (pure compute, no shared state)
 * and (b) one dp_fast_verifier_t shared by all threads (exercises the
 * nonce-set mutex under real contention). On a genuinely multi-core
 * machine, (a) should show close to linear speedup up to the core
 * count -- unlike the Python threaded benchmark, there's no GIL here.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>

#include "dp_packet.h"
#include "dp_engine.h"
#include "dp_fast_verify.h"
#include "dp_handshake.h"

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

#define N 20000
typedef struct {
    uint8_t pkt[DP_PACKET_LEN];
} pregen_packet_t;

typedef struct {
    dp_fast_verifier_t *fv;   /* per-thread verifier, or shared -- see below */
    const pregen_packet_t *packets;
    size_t start, count;
} worker_arg_t;

static void *worker_per_thread_verifier(void *arg_) {
    worker_arg_t *arg = (worker_arg_t *)arg_;
    for (size_t i = 0; i < arg->count; i++) {
        uint64_t out_nonce = 0;
        dp_fast_verify_packet(arg->fv, arg->packets[arg->start + i].pkt, DP_PACKET_LEN, &out_nonce);
    }
    return NULL;
}

/* Runs n_threads threads, each with its OWN dp_fast_verifier_t (own
 * nonce set), each verifying a disjoint slice of `packets`. Measures
 * pure HMAC compute throughput under thread contention -- deliberately
 * NOT exercising the shared nonce-set mutex (see run_shared below for
 * that, kept separate so the two questions -- "does compute scale"
 * and "what does the lock cost" -- aren't conflated in one number). */
static double run_per_thread(int n_threads, const pregen_packet_t *packets, size_t total,
                              const uint8_t *hmac_key_a, const uint8_t *hmac_key_b) {
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    worker_arg_t *args = malloc(sizeof(worker_arg_t) * (size_t)n_threads);
    dp_fast_verifier_t **fvs = malloc(sizeof(dp_fast_verifier_t *) * (size_t)n_threads);

    size_t chunk = total / (size_t)n_threads;
    for (int i = 0; i < n_threads; i++) {
        fvs[i] = dp_fast_verifier_new(hmac_key_a, 32, hmac_key_b, 32);
        args[i].fv = fvs[i];
        args[i].packets = packets;
        args[i].start = (size_t)i * chunk;
        args[i].count = chunk;
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; i++)
        pthread_create(&threads[i], NULL, worker_per_thread_verifier, &args[i]);
    for (int i = 0; i < n_threads; i++)
        pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;

    for (int i = 0; i < n_threads; i++) dp_fast_verifier_free(fvs[i]);
    free(threads); free(args); free(fvs);
    return elapsed;
}

/* Same, but every thread shares ONE dp_fast_verifier_t -- exercises
 * the nonce-set mutex under real multi-thread contention. */
static double run_shared(int n_threads, const pregen_packet_t *packets, size_t total,
                          const uint8_t *hmac_key_a, const uint8_t *hmac_key_b) {
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    worker_arg_t *args = malloc(sizeof(worker_arg_t) * (size_t)n_threads);
    dp_fast_verifier_t *fv = dp_fast_verifier_new(hmac_key_a, 32, hmac_key_b, 32);

    size_t chunk = total / (size_t)n_threads;
    for (int i = 0; i < n_threads; i++) {
        args[i].fv = fv;
        args[i].packets = packets;
        args[i].start = (size_t)i * chunk;
        args[i].count = chunk;
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; i++)
        pthread_create(&threads[i], NULL, worker_per_thread_verifier, &args[i]);
    for (int i = 0; i < n_threads; i++)
        pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;

    dp_fast_verifier_free(fv);
    free(threads); free(args);
    return elapsed;
}

int main(void) {
    printf("=== DualSwitch C concurrent throughput benchmark ===\n");

    dp_handshake_keys_t client_keys, server_keys;
    dp_perform_handshake(&client_keys, &server_keys);

    dp_engine_t gen_engine;
    dp_engine_init(&gen_engine);
    const char *password = "CorrectHorseBatteryStaple";
    const char *aad = "adel";

    pregen_packet_t *packets = malloc(sizeof(pregen_packet_t) * N);
    for (int i = 0; i < N; i++) {
        uint64_t nonce = dp_engine_challenge(&gen_engine);
        uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
        size_t ciphertext_len = 0;
        dp_engine_build(nonce, (const uint8_t *)password, strlen(password),
                         (const uint8_t *)aad, strlen(aad),
                         client_keys.enc_key, client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32,
                         ciphertext, &ciphertext_len, packets[i].pkt);
    }

    int thread_counts[] = {1, 2, 4, 8, 16};
    size_t n_configs = sizeof(thread_counts) / sizeof(thread_counts[0]);

    printf("-- one dp_fast_verifier_t per thread (pure compute) --\n");
    double baseline = 0.0;
    for (size_t i = 0; i < n_configs; i++) {
        int n = thread_counts[i];
        double elapsed = run_per_thread(n, packets, N, client_keys.hmac_key_a, client_keys.hmac_key_b);
        double ops = N / elapsed;
        if (i == 0) baseline = ops;
        printf("  threads=%3d  %12.0f ops/s   %8.1f ms   speedup vs 1 thread: %.2fx\n",
               n, ops, elapsed * 1000.0, ops / baseline);
    }

    printf("\n-- ONE shared dp_fast_verifier_t (contends on nonce-set mutex) --\n");
    baseline = 0.0;
    for (size_t i = 0; i < n_configs; i++) {
        int n = thread_counts[i];
        double elapsed = run_shared(n, packets, N, client_keys.hmac_key_a, client_keys.hmac_key_b);
        double ops = N / elapsed;
        if (i == 0) baseline = ops;
        printf("  threads=%3d  %12.0f ops/s   %8.1f ms   speedup vs 1 thread: %.2fx\n",
               n, ops, elapsed * 1000.0, ops / baseline);
    }

    free(packets);
    return 0;
}
