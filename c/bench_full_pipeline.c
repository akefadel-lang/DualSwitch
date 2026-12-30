#define _GNU_SOURCE
/* Full receive / full transaction throughput, C port.
 *
 * This benchmark was not part of the original standalone package -- the
 * "full receive" / "full transaction" rows in the multicore report were
 * produced by an external driver that is not in this tree. This file
 * reconstructs the same two measurements (Block240 receive alone, and
 * build+receive together) so the fixed scaling behavior can actually be
 * exercised and re-measured on the real target machine.
 *
 * It sweeps thread count under TWO architectures on purpose:
 *
 *   SHARED  -- every worker thread calls dp_b240_receive_packet() on the
 *              SAME dp_b240_receiver_t, i.e. one session, one replay-
 *              state mutex every accepted packet must cross. This is
 *              kept in the benchmark deliberately, *not* as the
 *              recommended pattern, but so the difference against
 *              SHARDED below is visible on the same run: this is very
 *              likely the shape of whatever produced the original
 *              "full receive"/"full transaction" collapse, since exact
 *              replay correctness for one session fundamentally requires
 *              that every accepted packet serialize through one commit
 *              point (PROTOCOL.md section 4, steps 8-9).
 *
 *   SHARDED -- each worker thread owns its own dp_b240_receiver_t (own
 *              replay state, own thread-local AES-GCM/HMAC/SHA-256
 *              scratch, no cross-thread synchronization at all on the
 *              hot path). This is the topology OVERFLOW_LANE.md already
 *              documents ("one lane per worker/session shard", "route a
 *              session consistently so ... replay state stay local") --
 *              it is the correct way to use N cores for this protocol:
 *              N independent sessions in parallel, not N threads
 *              contending over one session.
 *
 * Real deployments normally look like SHARDED (a receive endpoint serves
 * many independent sender sessions, and each session's packets can be
 * routed to a fixed worker/shard). SHARED is what you get if a single
 * session is naively fanned out across threads.
 */
#include "dp_block240.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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

/* Round 24: explicit CPU list support, so a worker sweep can be pinned to a
 * chosen memory domain (e.g. the CPUs of a single NUMA node/socket)
 * instead of always wrapping sequentially 0..ncpu-1. Round 22/23 found a
 * sharp Gbps/effective-core drop between 6 and 8 workers sharing one
 * domain; testing "6 workers pinned inside one domain" vs. "8+ workers
 * spilling across a domain boundary" requires being able to choose exactly
 * which CPU IDs are used, which sequential wraparound cannot express.
 *
 * DP_CPU_LIST="8,9,10,11,12,13" pins thread i to cpu_list[i % list_len].
 * If unset, falls back to the previous i % ncpu behavior unchanged. */
#define MAX_CPU_LIST 256
static int g_cpu_list[MAX_CPU_LIST];
static int g_cpu_list_len = 0;
static int g_cpu_list_loaded = 0;

static void load_cpu_list_once(void) {
    if (g_cpu_list_loaded) return;
    g_cpu_list_loaded = 1;
    const char *env = getenv("DP_CPU_LIST");
    if (!env || !*env) return;
    char buf[2048];
    strncpy(buf, env, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save);
         tok && g_cpu_list_len < MAX_CPU_LIST;
         tok = strtok_r(NULL, ",", &save)) {
        g_cpu_list[g_cpu_list_len++] = atoi(tok);
    }
}

/* Resolves the CPU to pin worker index i to, given ncpu visible CPUs.
 * Uses DP_CPU_LIST if set (wrapping within that explicit list), otherwise
 * the original i % ncpu behavior. */
static int resolve_pin_cpu(int i, long ncpu) {
    load_cpu_list_once();
    if (g_cpu_list_len > 0)
        return g_cpu_list[i % g_cpu_list_len];
    return ncpu > 0 ? (int)((size_t)i % (size_t)ncpu) : -1;
}

static void make_config(dp_b240_session_config_t *config, uint64_t shard_id) {
    memset(config, 0, sizeof(*config));
    config->sender_id = 0x0102030405060708ULL + shard_id;
    config->receiver_id = 0x1112131415161718ULL;
    /* Distinct session_id AND distinct keys per shard: SHARDED workers
     * must be genuinely independent sessions, not just independently
     * labeled ones, or this would silently degrade into testing the
     * same thing as SHARED. */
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

/* ---------------- full receive (packets pre-built) ---------------- */

typedef struct {
    dp_b240_receiver_t *receiver; /* SHARED: one shared instance across
                                    * every worker. SHARDED: this
                                    * worker's own private instance. */
    const uint8_t (*packets)[DP_PACKET_LEN];
    size_t count;
    int cpu;
    /* SHARED benchmark scheduling. A single session may be verified in
     * parallel, but its exact replay window still limits how far a fast
     * worker may advance past a slow worker. The old benchmark assigned one
     * large contiguous sequence range per thread; a high-range thread could
     * therefore advance replay.highest by more than the 4096-entry window and
     * make still-unprocessed, fully authentic low-range packets look stale.
     *
     * Shared mode now processes one replay-window-sized epoch at a time. Each
     * epoch is striped across all workers, and the barrier prevents the next
     * epoch from starting until every sequence in the current epoch has been
     * authenticated and committed. This preserves the production replay
     * semantics and still exposes the shared receiver/mutex contention that
     * this benchmark is intended to measure. */
    int shared_schedule;
    int owned_replay;
    int thread_index;
    int thread_count;
    pthread_barrier_t *epoch_barrier;
} receive_worker_arg_t;

static void receive_one_or_abort(receive_worker_arg_t *arg, size_t index,
                                 uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    dp_b240_receive_result_t r = arg->owned_replay
        ? dp_b240_receive_packet_owned(
              arg->receiver, arg->packets[index], DP_PACKET_LEN, out_payload)
        : dp_b240_receive_packet(
              arg->receiver, arg->packets[index], DP_PACKET_LEN, out_payload);
    if (r.status != DP_B240_RECEIVE_ACCEPTED) {
        fprintf(stderr,
                "receive_worker: unexpected rejection at index=%zu "
                "sequence=%zu: %s\n",
                index, index + 1u, r.reason);
        abort();
    }
}

static void *receive_worker(void *arg_) {
    receive_worker_arg_t *arg = (receive_worker_arg_t *)arg_;
    uint8_t out_payload[DP_B240_PAYLOAD_LEN];
    pin_to_cpu(arg->cpu);
    if (arg->shared_schedule) {
        const size_t epoch_size = DP_REPLAY_WINDOW_DEFAULT_SIZE;
        for (size_t epoch_start = 0; epoch_start < arg->count;
             epoch_start += epoch_size) {
            size_t epoch_end = epoch_start + epoch_size;
            if (epoch_end > arg->count) epoch_end = arg->count;
            for (size_t i = epoch_start + (size_t)arg->thread_index;
                 i < epoch_end; i += (size_t)arg->thread_count) {
                receive_one_or_abort(arg, i, out_payload);
            }
            const int barrier_rc = pthread_barrier_wait(arg->epoch_barrier);
            if (barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD) {
                fprintf(stderr, "receive_worker: epoch barrier failed\n");
                abort();
            }
        }
        return NULL;
    }
    for (size_t i = 0; i < arg->count; ++i) {
        receive_one_or_abort(arg, i, out_payload);
    }
    return NULL;
}

static void run_full_receive_shared(int n_threads, size_t total_ops) {
    dp_b240_session_config_t config;
    dp_b240_receiver_t receiver;
    uint8_t (*packets)[DP_PACKET_LEN] = malloc(total_ops * DP_PACKET_LEN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    receive_worker_arg_t *args = malloc(sizeof(receive_worker_arg_t) * (size_t)n_threads);
    pthread_barrier_t epoch_barrier;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    make_config(&config, 0);
    if (dp_b240_receiver_init(&receiver, &config) != 0) { fprintf(stderr, "init failed\n"); exit(1); }
    for (size_t i = 0; i < total_ops; ++i) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        make_payload(payload, i);
        if (dp_b240_build_packet(&config, i + 1u, 1000u + i, payload, packets[i]) != 0) {
            fprintf(stderr, "build failed\n"); exit(1);
        }
    }
    if (pthread_barrier_init(&epoch_barrier, NULL, (unsigned)n_threads) != 0) {
        fprintf(stderr, "barrier init failed\n"); exit(1);
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; ++i) {
        args[i].receiver = &receiver;
        args[i].packets = (const uint8_t (*)[DP_PACKET_LEN])packets;
        args[i].count = total_ops;
        args[i].cpu = resolve_pin_cpu(i, ncpu);
        args[i].shared_schedule = 1;
        args[i].owned_replay = 0;
        args[i].thread_index = i;
        args[i].thread_count = n_threads;
        args[i].epoch_barrier = &epoch_barrier;
        pthread_create(&threads[i], NULL, receive_worker, &args[i]);
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;
    double ops = (double)total_ops;
    printf("  [shared ] threads=%-3d %14.0f ops/s   %9.2f us/op\n",
           n_threads, ops / elapsed, elapsed * 1e6 / ops);

    pthread_barrier_destroy(&epoch_barrier);
    dp_b240_receiver_free(&receiver);
    free(packets); free(threads); free(args);
}

static void run_full_receive_sharded(int n_threads, size_t total_ops) {
    size_t per_thread = total_ops / (size_t)n_threads;
    dp_b240_session_config_t *configs = malloc(sizeof(*configs) * (size_t)n_threads);
    dp_b240_receiver_t *receivers = malloc(sizeof(*receivers) * (size_t)n_threads);
    uint8_t (*packets)[DP_PACKET_LEN] = malloc(total_ops * DP_PACKET_LEN);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    receive_worker_arg_t *args = malloc(sizeof(receive_worker_arg_t) * (size_t)n_threads);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    for (int i = 0; i < n_threads; ++i) {
        make_config(&configs[i], (uint64_t)i);
        if (dp_b240_receiver_init(&receivers[i], &configs[i]) != 0) { fprintf(stderr, "init failed\n"); exit(1); }
        uint8_t (*shard_pkts)[DP_PACKET_LEN] = &packets[(size_t)i * per_thread];
        for (size_t j = 0; j < per_thread; ++j) {
            uint8_t payload[DP_B240_PAYLOAD_LEN];
            make_payload(payload, (uint64_t)i * 1000003u + j);
            if (dp_b240_build_packet(&configs[i], j + 1u, 1000u + j, payload, shard_pkts[j]) != 0) {
                fprintf(stderr, "build failed\n"); exit(1);
            }
        }
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; ++i) {
        args[i].receiver = &receivers[i];
        args[i].packets = (const uint8_t (*)[DP_PACKET_LEN])&packets[(size_t)i * per_thread];
        args[i].count = per_thread;
        args[i].cpu = resolve_pin_cpu(i, ncpu);
        args[i].shared_schedule = 0;
        args[i].owned_replay = 1;
        args[i].thread_index = i;
        args[i].thread_count = n_threads;
        args[i].epoch_barrier = NULL;
        pthread_create(&threads[i], NULL, receive_worker, &args[i]);
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;
    double ops = (double)(per_thread * (size_t)n_threads);
    printf("  [sharded] threads=%-3d %14.0f ops/s   %9.2f us/op\n",
           n_threads, ops / elapsed, elapsed * 1e6 / ops);

    for (int i = 0; i < n_threads; ++i) dp_b240_receiver_free(&receivers[i]);
    free(configs); free(receivers); free(packets); free(threads); free(args);
}

/* ---------------- full transaction (build + receive, timed together) ---------------- */

typedef struct {
    dp_b240_session_config_t *config; /* SHARED: same pointer for every
                                        * worker. SHARDED: own config. */
    dp_b240_receiver_t *receiver;
    size_t count;
    size_t seq_base;
    int cpu;
    int shared_schedule;
    int owned_replay;
    int thread_index;
    int thread_count;
    size_t total_count;
    pthread_barrier_t *epoch_barrier;
} transaction_worker_arg_t;

static void transaction_one_or_abort(transaction_worker_arg_t *arg,
                                     size_t global_index,
                                     uint8_t payload[DP_B240_PAYLOAD_LEN],
                                     uint8_t packet[DP_PACKET_LEN],
                                     uint8_t out_payload[DP_B240_PAYLOAD_LEN]) {
    uint64_t seq = (uint64_t)global_index + 1u;
    make_payload(payload, seq);
    if (dp_b240_build_packet(arg->config, seq, 1000u + seq, payload, packet) != 0) {
        fprintf(stderr, "transaction_worker: build failed\n"); abort();
    }
    dp_b240_receive_result_t r = arg->owned_replay
        ? dp_b240_receive_packet_owned(
              arg->receiver, packet, DP_PACKET_LEN, out_payload)
        : dp_b240_receive_packet(
              arg->receiver, packet, DP_PACKET_LEN, out_payload);
    if (r.status != DP_B240_RECEIVE_ACCEPTED) {
        fprintf(stderr,
                "transaction_worker: unexpected rejection at sequence=%llu: %s\n",
                (unsigned long long)seq, r.reason);
        abort();
    }
}

static void *transaction_worker(void *arg_) {
    transaction_worker_arg_t *arg = (transaction_worker_arg_t *)arg_;
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    uint8_t packet[DP_PACKET_LEN];
    uint8_t out_payload[DP_B240_PAYLOAD_LEN];
    pin_to_cpu(arg->cpu);
    if (arg->shared_schedule) {
        const size_t epoch_size = DP_REPLAY_WINDOW_DEFAULT_SIZE;
        for (size_t epoch_start = 0; epoch_start < arg->total_count;
             epoch_start += epoch_size) {
            size_t epoch_end = epoch_start + epoch_size;
            if (epoch_end > arg->total_count) epoch_end = arg->total_count;
            for (size_t i = epoch_start + (size_t)arg->thread_index;
                 i < epoch_end; i += (size_t)arg->thread_count) {
                transaction_one_or_abort(arg, i, payload, packet, out_payload);
            }
            const int barrier_rc = pthread_barrier_wait(arg->epoch_barrier);
            if (barrier_rc != 0 && barrier_rc != PTHREAD_BARRIER_SERIAL_THREAD) {
                fprintf(stderr, "transaction_worker: epoch barrier failed\n");
                abort();
            }
        }
        return NULL;
    }
    for (size_t i = 0; i < arg->count; ++i) {
        transaction_one_or_abort(arg, arg->seq_base + i,
                                 payload, packet, out_payload);
    }
    return NULL;
}

static void run_full_transaction_shared(int n_threads, size_t total_ops) {
    dp_b240_session_config_t config;
    dp_b240_receiver_t receiver;
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    transaction_worker_arg_t *args = malloc(sizeof(*args) * (size_t)n_threads);
    pthread_barrier_t epoch_barrier;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    make_config(&config, 0);
    if (dp_b240_receiver_init(&receiver, &config) != 0) { fprintf(stderr, "init failed\n"); exit(1); }
    if (pthread_barrier_init(&epoch_barrier, NULL, (unsigned)n_threads) != 0) {
        fprintf(stderr, "barrier init failed\n"); exit(1);
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; ++i) {
        args[i].config = &config;
        args[i].receiver = &receiver;
        args[i].count = 0;
        args[i].seq_base = 0;
        args[i].cpu = resolve_pin_cpu(i, ncpu);
        args[i].shared_schedule = 1;
        args[i].owned_replay = 0;
        args[i].thread_index = i;
        args[i].thread_count = n_threads;
        args[i].total_count = total_ops;
        args[i].epoch_barrier = &epoch_barrier;
        pthread_create(&threads[i], NULL, transaction_worker, &args[i]);
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;
    double ops = (double)total_ops;
    printf("  [shared ] threads=%-3d %14.0f ops/s   %9.2f us/op\n",
           n_threads, ops / elapsed, elapsed * 1e6 / ops);

    pthread_barrier_destroy(&epoch_barrier);
    dp_b240_receiver_free(&receiver);
    free(threads); free(args);
}

static void run_full_transaction_sharded(int n_threads, size_t total_ops) {
    size_t per_thread = total_ops / (size_t)n_threads;
    dp_b240_session_config_t *configs = malloc(sizeof(*configs) * (size_t)n_threads);
    dp_b240_receiver_t *receivers = malloc(sizeof(*receivers) * (size_t)n_threads);
    pthread_t *threads = malloc(sizeof(pthread_t) * (size_t)n_threads);
    transaction_worker_arg_t *args = malloc(sizeof(*args) * (size_t)n_threads);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);

    for (int i = 0; i < n_threads; ++i) {
        make_config(&configs[i], (uint64_t)i);
        if (dp_b240_receiver_init(&receivers[i], &configs[i]) != 0) { fprintf(stderr, "init failed\n"); exit(1); }
    }

    double t0 = now_sec();
    for (int i = 0; i < n_threads; ++i) {
        args[i].config = &configs[i];
        args[i].receiver = &receivers[i];
        args[i].count = per_thread;
        args[i].seq_base = 0;
        args[i].cpu = resolve_pin_cpu(i, ncpu);
        args[i].shared_schedule = 0;
        args[i].owned_replay = 1;
        args[i].thread_index = i;
        args[i].thread_count = n_threads;
        args[i].total_count = per_thread;
        args[i].epoch_barrier = NULL;
        pthread_create(&threads[i], NULL, transaction_worker, &args[i]);
    }
    for (int i = 0; i < n_threads; ++i) pthread_join(threads[i], NULL);
    double elapsed = now_sec() - t0;
    double ops = (double)(per_thread * (size_t)n_threads);
    printf("  [sharded] threads=%-3d %14.0f ops/s   %9.2f us/op\n",
           n_threads, ops / elapsed, elapsed * 1e6 / ops);

    for (int i = 0; i < n_threads; ++i) dp_b240_receiver_free(&receivers[i]);
    free(configs); free(receivers); free(threads); free(args);
}

int main(void) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    /* 6 is listed explicitly, not just implied by the sequence, because
     * Round 22/23 sustained retests found it to be the empirical
     * best-per-domain point (see RECOMMENDED_MAX_WORKERS_PER_MEMORY_DOMAIN
     * in python/dp_pipeline_pressure.py and ROUND23_TOPOLOGY_BANDWIDTH_FI.md).
     * 8/16/32/56 remain in the sweep so a re-run on real hardware can
     * confirm or refute whether that cap still holds there. */
    int thread_counts[] = {1, 2, 4, 6, 8, 16, 32, 56};
    size_t n = sizeof(thread_counts) / sizeof(thread_counts[0]);
    const size_t RECEIVE_TOTAL = 200000u;
    const size_t TRANSACTION_TOTAL = 100000u;

    load_cpu_list_once();
    printf("=== DualSwitch C full receive / full transaction (Block240) ===\n");
    printf("visible CPUs: %ld\n", ncpu > 0 ? ncpu : -1);
    if (g_cpu_list_len > 0) {
        printf("DP_CPU_LIST set: %d explicit CPU IDs, workers pin within this list only\n",
               g_cpu_list_len);
    } else {
        printf("DP_CPU_LIST not set: workers pin sequentially 0..ncpu-1 (set DP_CPU_LIST=\n"
               "\"a,b,c,...\" to restrict a sweep to one NUMA node/socket's CPU IDs)\n");
    }
    printf("\n");

    printf("-- full receive (prefilter + AES-GCM decrypt + replay commit) --\n");
    for (size_t i = 0; i < n; ++i) run_full_receive_shared(thread_counts[i], RECEIVE_TOTAL);
    printf("\n");
    for (size_t i = 0; i < n; ++i) run_full_receive_sharded(thread_counts[i], RECEIVE_TOTAL);

    printf("\n-- full transaction (build + full receive) --\n");
    for (size_t i = 0; i < n; ++i) run_full_transaction_shared(thread_counts[i], TRANSACTION_TOTAL);
    printf("\n");
    for (size_t i = 0; i < n; ++i) run_full_transaction_sharded(thread_counts[i], TRANSACTION_TOTAL);

    printf("\nshared   = one session/replay-state mutex fanned out across N threads (worst case)\n");
    printf("sharded  = N independent sessions, one per thread (recommended topology)\n");
    return 0;
}
