#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <sys/mman.h>
#endif

#define MAX_WORKERS 64

typedef enum { MODE_RECEIVE, MODE_TRANSACTION } bench_mode_t;
typedef enum { API_BASELINE, API_PACKED_DIRECT } bench_api_t;

typedef struct {
    int cpu;
    size_t batches;
    bench_mode_t mode;
    bench_api_t api;
    uint64_t completed;
    double elapsed;
    double thread_cpu;
    int affinity_ok;
    pthread_barrier_t *barrier;
} worker_arg_t;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static double thread_cpu_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int get_allowed_cpus(int out[MAX_WORKERS]) {
#ifdef __linux__
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) != 0) return 0;
    int n = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && n < MAX_WORKERS; ++cpu)
        if (CPU_ISSET(cpu, &set)) out[n++] = cpu;
    return n;
#else
    out[0] = 0;
    return 1;
#endif
}

static int pin_cpu(int cpu) {
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
    (void)cpu;
    return 1;
#endif
}

static void make_config(dp_b240_session_config_t *c, uint64_t shard) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x10000000) + shard;
    c->receiver_id = UINT64_C(0x20000000) + shard;
    c->session_id = UINT64_C(0x30000000) + shard;
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1;
    c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = (uint8_t)shard;
    c->nonce_prefix[3] = (uint8_t)(shard >> 8);
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(i + shard);
        c->hmac_key_a[i] = (uint8_t)(0x20 + i + shard);
        c->hmac_key_b[i] = (uint8_t)(0x40 + i + shard);
    }
}

static void init_payloads(uint8_t payload[32][DP_B240_PAYLOAD_LEN],
                          const uint8_t *ptrs[32], int cpu) {
    for (size_t lane = 0; lane < 32; ++lane) {
        ptrs[lane] = payload[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] =
                (uint8_t)((i * 17u + lane * 5u + (unsigned)cpu) & 0xffu);
    }
}

static void fill_meta(uint64_t base, size_t batch,
                      uint64_t seq[32], uint64_t ts[32]) {
    for (size_t lane = 0; lane < 32; ++lane) {
        seq[lane] = base + (uint64_t)batch * 32u + (uint64_t)lane + 1u;
        ts[lane] = UINT64_C(1700000000000) +
                   (uint64_t)batch * 32u + (uint64_t)lane;
    }
}

static void bind_batch(dp_b240_packed_batch32_t *batch,
                       uint8_t *out[32], const uint8_t *in[32]) {
    dp_b240_packed_batch32_bind(batch, out, in);
}


static void *worker(void *vp) {
    worker_arg_t *a = (worker_arg_t *)vp;
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    uint8_t payload[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t plain[32][DP_B240_PAYLOAD_LEN];
    uint8_t *plain_ptrs[32];
    uint64_t seq[32], ts[32];
    dp_b240_packed_batch32_t local_batch;
    uint8_t *local_packet_out[32];
    const uint8_t *local_packet_in[32];
    dp_b240_packed_batch32_t *receive_store = NULL;
    size_t receive_store_bytes = 0u;
    int receive_store_mmap = 0;
    int hugepage_advice_ok = 0;
    dp_b240_receive_result_t results[32];
    const uint64_t base = ((uint64_t)(a->cpu + 1) << 44);

    a->affinity_ok = pin_cpu(a->cpu);
    make_config(&cfg, (uint64_t)a->cpu + 1u);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_receiver_init(&receiver, &cfg) != 0)
        abort();
    if (dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, DP_B240_GCM_VAES_MB16) != 0)
        abort();
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        abort();
    const char *pf = getenv("DP_R15_PREFILTER");
    const dp_b240_prefilter_backend_t prefilter =
        (pf && strcmp(pf, "sha-ni") == 0)
            ? DP_B240_PREFILTER_SHA_NI
            : (pf && strcmp(pf, "batch16") == 0)
                  ? DP_B240_PREFILTER_BATCH16
                  : DP_B240_PREFILTER_BATCH32;
    if (dp_b240_receiver_set_prefilter_backend(&receiver, prefilter) != 0)
        abort();

    init_payloads(payload, payloads, a->cpu);
    bind_batch(&local_batch, local_packet_out, local_packet_in);
    for (size_t lane = 0; lane < 32; ++lane) plain_ptrs[lane] = plain[lane];

    if (a->mode == MODE_RECEIVE) {
        receive_store_bytes = a->batches * sizeof(*receive_store);
        const char *hp = getenv("DP_R16_HUGEPAGES");
#ifdef __linux__
        if (hp && strcmp(hp, "1") == 0) {
            receive_store = mmap(NULL, receive_store_bytes,
                                 PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (receive_store == MAP_FAILED) abort();
            receive_store_mmap = 1;
            hugepage_advice_ok =
                madvise(receive_store, receive_store_bytes,
                        MADV_HUGEPAGE) == 0;
            if (!hugepage_advice_ok) abort();
        } else
#endif
        {
            receive_store = aligned_alloc(64, receive_store_bytes);
            if (!receive_store) abort();
        }
        for (size_t batch = 0; batch < a->batches; ++batch) {
            uint8_t *packet_out[32];
            bind_batch(&receive_store[batch], packet_out, NULL);
            fill_meta(base, batch, seq, ts);
            if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads,
                                              packet_out) != 0)
                abort();
        }
    }

    pthread_barrier_wait(a->barrier);
    const double start = now_sec();
    const double cpu_start = thread_cpu_sec();
    for (size_t batch = 0; batch < a->batches; ++batch) {
        dp_b240_packed_batch32_t *current;
        if (a->mode == MODE_TRANSACTION) {
            fill_meta(base, batch, seq, ts);
            if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads,
                                              local_packet_out) != 0)
                abort();
            current = &local_batch;
        } else {
            current = &receive_store[batch];
        }

        size_t accepted;
        if (a->api == API_PACKED_DIRECT) {
            if (a->mode == MODE_RECEIVE) {
                const char *pd_env = getenv("DP_R16_PREFETCH_DISTANCE");
                const size_t pd = pd_env ? (size_t)strtoull(pd_env, NULL, 10) : 0u;
                if (pd != 0u && batch + pd < a->batches)
                    dp_b240_prefetch_packed32(&receive_store[batch + pd]);
            }
            accepted = dp_b240_receive_packed32_owned_count(
                &receiver, current, plain);
        } else {
            const uint8_t *packet_in[32];
            bind_batch(current, NULL, packet_in);
            accepted = dp_b240_receive_batch32_owned_count(
                &receiver, packet_in, plain_ptrs);
        }
        if (accepted != 32u) {
            /* Keep the diagnostic API available for a useful crash site. */
            const uint8_t *packet_in[32];
            bind_batch(current, NULL, packet_in);
            (void)dp_b240_receive_batch32_owned(
                &receiver, packet_in, plain_ptrs, results);
            abort();
        }
        a->completed += 32u;
    }
    a->thread_cpu = thread_cpu_sec() - cpu_start;
    a->elapsed = now_sec() - start;

    /* Signal timed completion before allocator teardown and crypto-context
     * cleanup. The controller uses this second barrier as the exact end of
     * the measured packet-processing window. */
    pthread_barrier_wait(a->barrier);

#ifdef __linux__
    if (receive_store_mmap) {
        if (munmap(receive_store, receive_store_bytes) != 0) abort();
    } else
#endif
    {
        free(receive_store);
    }
    (void)hugepage_advice_ok;
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    return NULL;
}

static double run_case(int threads, size_t batches, bench_mode_t mode,
                       bench_api_t api, const int cpus[MAX_WORKERS]) {
    pthread_t *t = calloc((size_t)threads, sizeof(*t));
    worker_arg_t *a = calloc((size_t)threads, sizeof(*a));
    pthread_barrier_t barrier;
    if (!t || !a ||
        pthread_barrier_init(&barrier, NULL, (unsigned)threads + 1u) != 0)
        abort();
    for (int i = 0; i < threads; ++i) {
        a[i].cpu = cpus[i];
        a[i].batches = batches;
        a[i].mode = mode;
        a[i].api = api;
        a[i].barrier = &barrier;
        if (pthread_create(&t[i], NULL, worker, &a[i]) != 0) abort();
    }
    pthread_barrier_wait(&barrier);
    const double wall_start = now_sec();
    /* Workers arrive here immediately after the timed packet loop and before
     * freeing their large receive stores. This prevents allocator teardown
     * and OPENSSL_cleanse/context destruction from depressing throughput. */
    pthread_barrier_wait(&barrier);
    const double wall = now_sec() - wall_start;

    uint64_t completed = 0;
    int pinned = 0;
    double total_thread_cpu = 0.0;
    double slowest_worker = 0.0;
    for (int i = 0; i < threads; ++i) {
        pthread_join(t[i], NULL);
        completed += a[i].completed;
        pinned += a[i].affinity_ok;
        total_thread_cpu += a[i].thread_cpu;
        if (a[i].elapsed > slowest_worker) slowest_worker = a[i].elapsed;
    }
    /* The synchronized slowest-worker interval is the actual packet-processing
     * window. The controller barrier interval is retained as a harness
     * diagnostic but may include scheduling delay before the controller runs. */
    const double measured = slowest_worker > 0.0 ? slowest_worker : wall;
    const double gbps = (double)completed * DP_PACKET_LEN * 8.0 / measured / 1e9;
    const double effective_cores =
        measured > 0.0 ? total_thread_cpu / measured : 0.0;
    const char *pf = getenv("DP_R15_PREFILTER");
    const char *pf_name =
        (pf && strcmp(pf, "sha-ni") == 0)
            ? "sha-ni"
            : (pf && strcmp(pf, "batch16") == 0) ? "batch16" : "batch32";
    const char *hp = getenv("DP_R16_HUGEPAGES");
    const char *pd = getenv("DP_R16_PREFETCH_DISTANCE");
    printf("round16 mode=%s api=%s prefilter=%s hugepages=%s prefetch=%s workers=%d pinned=%d/%d packets=%llu measured=%.6f harness_wall=%.6f thread_cpu=%.6f effective_cores=%.3f efficiency=%.3f Gbps=%.6f\n",
           mode == MODE_RECEIVE ? "receive" : "transaction",
           api == API_PACKED_DIRECT ? "packed-direct" : "pointer-count",
           pf_name,
           hp && strcmp(hp, "1") == 0 ? "madvise" : "off",
           pd ? pd : "0",
           threads, pinned, threads, (unsigned long long)completed,
           measured, wall, total_thread_cpu, effective_cores,
           threads > 0 ? effective_cores / (double)threads : 0.0, gbps);
    pthread_barrier_destroy(&barrier);
    free(a);
    free(t);
    return gbps;
}

int main(int argc, char **argv) {
    int cpus[MAX_WORKERS];
    const int allowed = get_allowed_cpus(cpus);
    int threads = argc > 1 ? atoi(argv[1]) : 1;
    size_t batches = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 16384u;
    const bench_mode_t mode =
        (argc > 3 && strcmp(argv[3], "transaction") == 0)
            ? MODE_TRANSACTION : MODE_RECEIVE;
    const bench_api_t api =
        (argc > 4 && strcmp(argv[4], "direct") == 0)
            ? API_PACKED_DIRECT : API_BASELINE;
    if (threads < 1 || threads > allowed || batches < 1u) {
        fprintf(stderr, "usage: %s workers batches receive|transaction baseline|direct\n",
                argv[0]);
        return 2;
    }
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    if (!dp_gcm_mb16_available()) {
        puts("Round16 benchmark SKIP: resolved VAES/VPCLMUL MB16 backend unavailable");
        return 0;
    }
    (void)run_case(threads, batches, mode, api, cpus);
    return 0;
}
