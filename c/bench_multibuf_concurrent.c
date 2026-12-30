#define _GNU_SOURCE
/* Multithreaded sweep for the AVX-512 batch16 commitment-HMAC prefilter.
 *
 * This did not exist in the original standalone package either -- the
 * "C AVX-512 batch16 prefilter" thread sweep in the multicore report
 * came from an external driver not in this tree, same situation as
 * "full receive"/"full transaction" (see bench_full_pipeline.c).
 *
 * This is deliberately the simplest possible concurrent version: every
 * thread gets its own dp_fast_verifier_batch_t (own key schedule, own
 * nonce set that is never touched since batch verify doesn't consume
 * nonces) and its own slice of pre-built packets, pinned to its own CPU.
 * There is no shared mutable state at all on the hot path -- no lock,
 * no allocation, nothing for a software fix to remove. If throughput
 * still plateaus or falls as thread count grows, the cause is
 * necessarily something the CPU/hypervisor is doing, not this code:
 *
 *   - AVX-512 frequency/license downclocking: heavy AVX-512 use drops
 *     core (and often whole-package) clock speed, and does so *more* as
 *     more cores run AVX-512 code simultaneously to stay in the power/
 *     thermal budget. Throughput per thread genuinely falls as thread
 *     count rises even with zero contention.
 *   - SMT/hyperthread sharing: the two logical CPUs of one physical
 *     core share the same vector execution ports. Two AVX-512-heavy
 *     threads on siblings of the same physical core do not get 2x that
 *     core's throughput. If the 56 "vCPUs" are 28 physical cores x 2
 *     SMT threads, expect a knee somewhere around 28, not 56.
 *   - Hyper-V vCPU scheduling: the guest's view of "core N" is not
 *     necessarily a stable physical core across the run, and the
 *     hypervisor's own scheduling overhead grows with vCPU count.
 *
 * Run this next to `turbostat` (or `perf stat -e cycles,instructions,
 * ref-cycles`) on the host/guest to see directly whether core frequency
 * is dropping as thread count increases -- that is the single most
 * likely explanation and is directly observable, unlike guessing from
 * throughput numbers alone.
 */
#include "dp_fast_verify_batch.h"
#include "dp_packet.h"
#include "dp_sha256_core.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void put_u64_le(uint8_t *dst, uint64_t v) {
    for (int i = 0; i < 8; i++) dst[i] = (uint8_t)(v >> (8 * i));
}

static void build_pulse_msg(uint8_t out[DP_PULSE_MESSAGE_LEN], const char domain[6],
                            const uint8_t commitment[32], uint64_t pulse_id) {
    memcpy(out, domain, 6);
    memcpy(out + 6, commitment, 32);
    put_u64_le(out + 38, pulse_id);
}

static void build_packet_local(uint64_t nonce, uint64_t timestamp,
                               const dp_hmac_key_t *key_a, const dp_hmac_key_t *key_b,
                               uint8_t out_pkt[DP_PACKET_LEN]) {
    uint8_t commitment[32];
    uint8_t msg_a[DP_PULSE_MESSAGE_LEN], msg_b[DP_PULSE_MESSAGE_LEN];
    size_t off = 0;
    put_u64_le(out_pkt + off, nonce); off += 8;
    put_u64_le(out_pkt + off, timestamp); off += 8;
    out_pkt[off++] = DP_VERSION;
    out_pkt[off++] = DP_ALGO_SUITE;
    memset(out_pkt + off, 0x42, DP_CIPHERTEXT_FIELD_LEN);
    off += DP_CIPHERTEXT_FIELD_LEN;
    dp_sha256(out_pkt, 18 + DP_CIPHERTEXT_FIELD_LEN, commitment);
    build_pulse_msg(msg_a, DP_DOMAIN_A, commitment, 0);
    build_pulse_msg(msg_b, DP_DOMAIN_B, commitment, 1);
    if (dp_hmac_sha256_scalar(key_a, msg_a, sizeof(msg_a), out_pkt + off) != 0) abort();
    off += 32;
    if (dp_hmac_sha256_scalar(key_b, msg_b, sizeof(msg_b), out_pkt + off) != 0) abort();
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void pin_to_cpu(int cpu) {
    if (cpu < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

typedef struct {
    const uint8_t (*pkts)[DP_PACKET_LEN];
    size_t count; /* multiple of 16 */
    uint8_t key_a[24];
    uint8_t key_b[24];
    int cpu;
    pthread_barrier_t *start_barrier;
    double elapsed;
    int preflight_ok;
    int postflight_ok;
} worker_arg_t;

static void *worker(void *arg_) {
    worker_arg_t *arg = (worker_arg_t *)arg_;
    pin_to_cpu(arg->cpu);
    dp_fast_verifier_batch_t bv;
    dp_fast_verifier_batch_init(&bv, arg->key_a, sizeof(arg->key_a), arg->key_b, sizeof(arg->key_b));

    /* Correctness is checked immediately before and after the timed loop.
     * Do not count/branch over all 16 outcomes inside the timed region: that
     * would benchmark the harness in addition to the prefilter and make old
     * and new throughput figures incomparable. */
    const uint8_t *pktptrs[16];
    dp_batch_verify_outcome_t out[16];
    uint64_t out_nonce[16];
    for (int k = 0; k < 16; ++k) pktptrs[k] = arg->pkts[(size_t)k];
    dp_fast_verify_batch16(&bv, pktptrs, DP_PACKET_LEN, out, out_nonce);
    arg->preflight_ok = 1;
    for (int k = 0; k < 16; ++k)
        if (out[k] != DP_BVERIFY_PREFILTER_VALID) arg->preflight_ok = 0;

    pthread_barrier_wait(arg->start_barrier);
    double t0 = now_sec();
    for (size_t i = 0; i + 16 <= arg->count; i += 16) {
        for (int k = 0; k < 16; ++k) pktptrs[k] = arg->pkts[i + (size_t)k];
        dp_fast_verify_batch16(&bv, pktptrs, DP_PACKET_LEN, out, out_nonce);
    }
    arg->elapsed = now_sec() - t0;

    arg->postflight_ok = 1;
    for (int k = 0; k < 16; ++k)
        if (out[k] != DP_BVERIFY_PREFILTER_VALID) arg->postflight_ok = 0;

    dp_fast_verifier_batch_free(&bv);
    return NULL;
}

#define WIRE_BYTES 338
#define DEFAULT_N_PER_THREAD 400000u /* must be a multiple of 16 */

static void run(int n_threads, int pin, size_t n_per_thread) {
    uint8_t key_a_bytes[24] = "sequential-bench-key-a-1";
    uint8_t key_b_bytes[24] = "sequential-bench-key-b-2";
    dp_hmac_key_t key_a_scalar, key_b_scalar;
    dp_hmac_key_init(&key_a_scalar, key_a_bytes, 24);
    dp_hmac_key_init(&key_b_scalar, key_b_bytes, 24);

    size_t total = (n_per_thread / 16u) * 16u;
    if (total < 16u) total = 16u;
    uint8_t (*pkts)[DP_PACKET_LEN] = malloc(total * DP_PACKET_LEN);
    for (size_t i = 0; i < total; i++)
        build_packet_local((uint64_t)i + 1, 1700000000000ULL + (uint64_t)i,
                           &key_a_scalar, &key_b_scalar, pkts[i]);

    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    worker_arg_t *args = malloc(sizeof(worker_arg_t) * (size_t)n_threads);
    long ncpu = pin ? sysconf(_SC_NPROCESSORS_ONLN) : -1;
    pthread_barrier_t start_barrier;
    pthread_barrier_init(&start_barrier, NULL, (unsigned)n_threads + 1u);

    for (int i = 0; i < n_threads; i++) {
        args[i].pkts = (const uint8_t (*)[DP_PACKET_LEN])pkts;
        args[i].count = total;
        memcpy(args[i].key_a, key_a_bytes, 24);
        memcpy(args[i].key_b, key_b_bytes, 24);
        args[i].cpu = ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1;
        args[i].start_barrier = &start_barrier;
        args[i].preflight_ok = 0;
        args[i].postflight_ok = 0;
    }

    for (int i = 0; i < n_threads; i++) pthread_create(&threads[i], NULL, worker, &args[i]);
    double t0 = now_sec();
    pthread_barrier_wait(&start_barrier);
    for (int i = 0; i < n_threads; i++) pthread_join(threads[i], NULL);
    double wall = now_sec() - t0;

    double total_ops = (double)total * (double)n_threads;
    double ops_per_s = total_ops / wall;
    double gbps = ops_per_s * WIRE_BYTES * 8.0 / 1e9;

    double sum_thread_elapsed = 0.0;
    int all_checks_ok = 1;
    for (int i = 0; i < n_threads; i++) {
        sum_thread_elapsed += args[i].elapsed;
        if (!args[i].preflight_ok || !args[i].postflight_ok) all_checks_ok = 0;
    }
    double avg_thread_ops_per_s = (double)total / (sum_thread_elapsed / n_threads);

    printf("threads=%-3d wall_ops/s=%-12.0f wire_gbps=%-8.3f avg_per_thread_ops/s=%-10.0f checks=%s\n",
           n_threads, ops_per_s, gbps, avg_thread_ops_per_s,
           all_checks_ok ? "PASS" : "FAIL");
    if (!all_checks_ok) {
        fprintf(stderr, "benchmark correctness pre/postflight failure\n");
        abort();
    }

    pthread_barrier_destroy(&start_barrier);
    free(pkts); free(threads); free(args);
}

static size_t parse_thread_list(const char *text, int out[64]) {
    char *copy = strdup(text);
    if (!copy) return 0;
    size_t count = 0;
    for (char *tok = strtok(copy, ","); tok && count < 64; tok = strtok(NULL, ",")) {
        char *end = NULL;
        long value = strtol(tok, &end, 10);
        if (!end || *end != '\0' || value < 1 || value > 4096) {
            free(copy);
            return 0;
        }
        out[count++] = (int)value;
    }
    free(copy);
    return count;
}

int main(int argc, char **argv) {
    int pin = 1;
    size_t n_per_thread = DEFAULT_N_PER_THREAD;
    int counts[64] = {1, 2, 4, 8, 16, 24, 28, 32, 48, 56};
    size_t count_len = 10;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--no-pin") == 0) {
            pin = 0;
        } else if (strcmp(argv[i], "--packets") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);
            if (!end || *end != '\0' || value < 16) {
                fprintf(stderr, "invalid --packets value\n");
                return 2;
            }
            n_per_thread = (size_t)value;
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            count_len = parse_thread_list(argv[++i], counts);
            if (count_len == 0) {
                fprintf(stderr, "invalid --threads list\n");
                return 2;
            }
        } else {
            fprintf(stderr, "usage: %s [--no-pin] [--packets N] [--threads 1,2,4,8]\n", argv[0]);
            return 2;
        }
    }

    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    printf("visible CPUs: %ld, affinity pinning: %s, packets/thread: %zu\n",
           ncpu > 0 ? ncpu : -1, pin ? "on" : "off", n_per_thread);
    printf("avg_per_thread_ops/s: mean of each thread's OWN ops/s, computed from that\n");
    printf("thread's own start/stop timestamps; workers are released by a start barrier.\n\n");
    for (size_t i = 0; i < count_len; ++i)
        run(counts[i], pin, n_per_thread);
    return 0;
}
