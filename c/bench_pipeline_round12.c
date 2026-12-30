#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_WORKERS 64

typedef enum { MODE_BUILD, MODE_RECEIVE, MODE_TRANSACTION } bench_mode_t;

typedef struct {
    int cpu;
    size_t batches;
    int width;
    bench_mode_t mode;
    size_t packet_stride;
    const char *layout_name;
    uint64_t completed;
    double elapsed;
    int affinity_ok;
    pthread_barrier_t *barrier;
} worker_arg_t;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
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

static void init_payloads(uint8_t payload[64][DP_B240_PAYLOAD_LEN],
                          const uint8_t *ptrs[64], int cpu) {
    for (size_t lane = 0; lane < 64; ++lane) {
        ptrs[lane] = payload[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] = (uint8_t)((i * 17u + lane * 5u + cpu) & 0xffu);
    }
}

static int build_width(dp_b240_builder_t *b, int width,
                       const uint64_t seq[64], const uint64_t ts[64],
                       const uint8_t *const payloads[64], uint8_t *const packets[64]) {
    if (width == 64)
        return dp_b240_builder_build_batch64(b, seq, ts, payloads, packets);
    return dp_b240_builder_build_batch32(b, seq, ts, payloads, packets);
}

static size_t receive_width(dp_b240_receiver_t *r, int width,
                            const uint8_t *const packets[64],
                            uint8_t *const outputs[64],
                            dp_b240_receive_result_t results[64]) {
    if (width == 64)
        return dp_b240_receive_batch64_owned(r, packets, outputs, results);
    return dp_b240_receive_batch32_owned(r, packets, outputs, results);
}

static void fill_meta(uint64_t base, size_t batch, int width,
                      uint64_t seq[64], uint64_t ts[64]) {
    for (int lane = 0; lane < width; ++lane) {
        seq[lane] = base + (uint64_t)batch * (uint64_t)width + (uint64_t)lane + 1u;
        ts[lane] = UINT64_C(1700000000000) +
                   (uint64_t)batch * (uint64_t)width + (uint64_t)lane;
    }
}

static void *worker(void *vp) {
    worker_arg_t *a = (worker_arg_t *)vp;
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    uint8_t payload[64][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[64];
    _Alignas(64) uint8_t packet_scratch[64u * DP_B240_PACKET_SLOT_LEN];
    uint8_t *packet_out[64];
    const uint8_t *packet_in[64];
    uint8_t plain[64][DP_B240_PAYLOAD_LEN];
    uint8_t *plain_out[64];
    uint64_t seq[64], ts[64];
    dp_b240_receive_result_t results[64];
    uint8_t *receive_store = NULL;
    const uint64_t base = ((uint64_t)(a->cpu + 1) << 44);

    a->affinity_ok = pin_cpu(a->cpu);
    make_config(&cfg, (uint64_t)a->cpu + 1u);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_receiver_init(&receiver, &cfg) != 0) abort();
    if (dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, DP_B240_GCM_VAES_MB16) != 0)
        abort();
    if (dp_avx512bw_shuffle_transpose_enabled() &&
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0)
        abort();
    const char *prefilter_env = getenv("DP_R15_PREFILTER");
    const dp_b240_prefilter_backend_t selected_prefilter =
        (prefilter_env && strcmp(prefilter_env, "batch16") == 0)
            ? DP_B240_PREFILTER_BATCH16
            : DP_B240_PREFILTER_BATCH32;
    if (dp_b240_receiver_set_prefilter_backend(
            &receiver, selected_prefilter) != 0)
        abort();

    init_payloads(payload, payloads, a->cpu);
    for (int lane = 0; lane < 64; ++lane) {
        packet_out[lane] = packet_scratch + (size_t)lane * a->packet_stride;
        packet_in[lane] = packet_out[lane];
        plain_out[lane] = plain[lane];
    }

    if (a->mode == MODE_RECEIVE) {
        const size_t count = a->batches * (size_t)a->width;
        const size_t stride = a->packet_stride;
        size_t allocation = count * stride;
        allocation = (allocation + 63u) & ~(size_t)63u;
        receive_store = aligned_alloc(64, allocation);
        if (!receive_store) abort();
        for (size_t batch = 0; batch < a->batches; ++batch) {
            fill_meta(base, batch, a->width, seq, ts);
            for (int lane = 0; lane < a->width; ++lane)
                packet_out[lane] = receive_store +
                    (batch * (size_t)a->width + (size_t)lane) *
                    a->packet_stride;
            if (build_width(&builder, a->width, seq, ts, payloads, packet_out) != 0)
                abort();
        }
    }

    pthread_barrier_wait(a->barrier);
    const double start = now_sec();
    for (size_t batch = 0; batch < a->batches; ++batch) {
        if (a->mode == MODE_BUILD || a->mode == MODE_TRANSACTION) {
            fill_meta(base, batch, a->width, seq, ts);
            for (int lane = 0; lane < a->width; ++lane)
                packet_out[lane] = packet_scratch +
                    (size_t)lane * a->packet_stride;
            if (build_width(&builder, a->width, seq, ts, payloads, packet_out) != 0)
                abort();
        }
        if (a->mode == MODE_RECEIVE) {
            for (int lane = 0; lane < a->width; ++lane)
                packet_in[lane] = receive_store +
                    (batch * (size_t)a->width + (size_t)lane) *
                    a->packet_stride;
        } else {
            for (int lane = 0; lane < a->width; ++lane)
                packet_in[lane] = packet_scratch +
                    (size_t)lane * a->packet_stride;
        }
        if (a->mode != MODE_BUILD) {
            size_t accepted;
            const char *compact_env = getenv("DP_R12_RX_COMPACT");
            if (a->width == 32 && compact_env && compact_env[0] == '1')
                accepted = dp_b240_receive_batch32_owned_count(
                    &receiver, packet_in, plain_out);
            else
                accepted = receive_width(&receiver, a->width,
                                         packet_in, plain_out, results);
            if (accepted != (size_t)a->width) abort();
        }
        a->completed += (uint64_t)a->width;
    }
    a->elapsed = now_sec() - start;

    free(receive_store);
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    return NULL;
}

static const char *mode_name(bench_mode_t mode) {
    if (mode == MODE_BUILD) return "tx-build";
    if (mode == MODE_RECEIVE) return "rx-receive";
    return "same-worker-transaction";
}

static double run_case(int threads, size_t batches, int width, bench_mode_t mode,
                       size_t packet_stride, const char *layout_name,
                       const int cpus[MAX_WORKERS]) {
    pthread_t *threads_v = calloc((size_t)threads, sizeof(*threads_v));
    worker_arg_t *args = calloc((size_t)threads, sizeof(*args));
    pthread_barrier_t barrier;
    if (!threads_v || !args ||
        pthread_barrier_init(&barrier, NULL, (unsigned)threads + 1u) != 0)
        abort();
    for (int i = 0; i < threads; ++i) {
        args[i].cpu = cpus[i];
        args[i].batches = batches;
        args[i].width = width;
        args[i].mode = mode;
        args[i].packet_stride = packet_stride;
        args[i].layout_name = layout_name;
        args[i].barrier = &barrier;
        if (pthread_create(&threads_v[i], NULL, worker, &args[i]) != 0) abort();
    }
    pthread_barrier_wait(&barrier);
    uint64_t completed = 0;
    double wall = 0.0;
    int affinity = 1;
    for (int i = 0; i < threads; ++i) {
        pthread_join(threads_v[i], NULL);
        completed += args[i].completed;
        if (args[i].elapsed > wall) wall = args[i].elapsed;
        if (!args[i].affinity_ok) affinity = 0;
    }
    const double pps = (double)completed / wall;
    const double gbps = pps * (double)DP_PACKET_LEN * 8.0 / 1e9;
    printf("mode=%s width=%d layout=%s workers=%d shards_8core=%.2f affinity=%s rx_api=%s packets=%llu seconds=%.6f ops_s=%.0f gbps=%.3f\n",
           mode_name(mode), width, layout_name,
           threads, (double)threads / 8.0, affinity ? "PASS" : "FAIL",
           (getenv("DP_R12_RX_COMPACT") && getenv("DP_R12_RX_COMPACT")[0] == '1')
               ? "count-only" : "detailed",
           (unsigned long long)completed,
           wall, pps, gbps);
    pthread_barrier_destroy(&barrier);
    free(args);
    free(threads_v);
    return gbps;
}

int main(int argc, char **argv) {
    int workers = argc > 1 ? atoi(argv[1]) : 8;
    size_t batches = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 1024u;
    int width = argc > 3 ? atoi(argv[3]) : 64;
    const char *mode = argc > 4 ? argv[4] : "all";
    const char *layout = argc > 5 ? argv[5] : "packed";
    size_t packet_stride = DP_PACKET_LEN;
    const char *layout_name = "packed338";
    if (strcmp(layout, "aligned32") == 0 || strcmp(layout, "352") == 0) {
        packet_stride = 352u;
        layout_name = "aligned32-352";
    } else if (strcmp(layout, "aligned64") == 0 ||
               strcmp(layout, "aligned") == 0 || strcmp(layout, "384") == 0) {
        packet_stride = DP_B240_PACKET_SLOT_LEN;
        layout_name = "aligned64-384";
    } else if (strcmp(layout, "packed") != 0) {
        fprintf(stderr, "layout must be packed|aligned32|aligned64\n");
        return 2;
    }
    int cpus[MAX_WORKERS];
    const int allowed = get_allowed_cpus(cpus);
    if (workers < 1 || workers > allowed || workers > MAX_WORKERS ||
        batches < 1 || (width != 32 && width != 64)) {
        fprintf(stderr, "usage: %s WORKERS BATCHES 32|64 all|build|receive|transaction packed|aligned32|aligned64 (allowed CPUs=%d)\n",
                argv[0], allowed);
        return 2;
    }
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);
    if (!dp_avx512bw_shuffle_transpose_enabled()) {
        fprintf(stderr, "AVX-512BW shuffle transpose probe failed; fused path unavailable\n");
        return 3;
    }
    if (!dp_gcm_mb16_available()) {
        fprintf(stderr, "VAES/VPCLMUL MB16 unavailable\n");
        return 4;
    }

    double tx = 0.0, rx = 0.0;
    if (strcmp(mode, "all") == 0 || strcmp(mode, "build") == 0)
        tx = run_case(workers, batches, width, MODE_BUILD, packet_stride, layout_name, cpus);
    if (strcmp(mode, "all") == 0 || strcmp(mode, "receive") == 0)
        rx = run_case(workers, batches, width, MODE_RECEIVE, packet_stride, layout_name, cpus);
    if (strcmp(mode, "all") == 0 || strcmp(mode, "transaction") == 0)
        (void)run_case(workers, batches, width, MODE_TRANSACTION, packet_stride, layout_name, cpus);
    if (strcmp(mode, "all") == 0 && tx > 0.0 && rx > 0.0) {
        const double line = tx < rx ? tx : rx;
        printf("mode=split-endpoint-line-capacity width=%d workers_per_endpoint=%d gbps=%.3f note=min(tx,rx),not-sum\n",
               width, workers, line);
    }
    return 0;
}
