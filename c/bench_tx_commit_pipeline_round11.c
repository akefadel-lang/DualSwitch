#define _GNU_SOURCE
#include "dp_block240.h"
#include "dp_avx512_transpose.h"

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MAX_CPUS 64
#define STAGE_LANES 16u
#define BASELINE_LANES 64u

typedef struct {
    _Alignas(64) atomic_uint state; /* 0=empty, 1=GCM-complete */
    uint8_t state_pad[64u - sizeof(atomic_uint)];
    _Alignas(64) dp_b240_commitment_state16_t commitment;
    _Alignas(64) uint8_t packets[STAGE_LANES][DP_PACKET_LEN];
} tx_slot_t;

typedef struct {
    int gcm_cpu;
    int sign_cpu;
    size_t batches;
    size_t depth;
    uint64_t shard;
    tx_slot_t *slots;
    uint8_t payload[STAGE_LANES][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[STAGE_LANES];
    pthread_barrier_t *ready;
    pthread_barrier_t *start;
    atomic_int failed;
    int gcm_affinity_ok;
    int sign_affinity_ok;
    uint64_t completed;
    uint64_t checksum;
} pair_ctx_t;

typedef struct {
    int cpu;
    size_t batches;
    uint64_t shard;
    pthread_barrier_t *ready;
    pthread_barrier_t *start;
    int affinity_ok;
    uint64_t completed;
    uint64_t checksum;
} baseline_ctx_t;

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int get_allowed_cpus(int out[MAX_CPUS]) {
#ifdef __linux__
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) != 0) return 0;
    int n = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && n < MAX_CPUS; ++cpu)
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

static inline void cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

static void make_config(dp_b240_session_config_t *c, uint64_t shard) {
    memset(c, 0, sizeof(*c));
    c->sender_id = UINT64_C(0x1000000000000000) ^ shard;
    c->receiver_id = UINT64_C(0x2000000000000000) ^ shard;
    c->session_id = UINT64_C(0x3000000000000000) ^ shard;
    c->aad_flags = 0x3344u;
    c->nonce_prefix[0] = 0xa1;
    c->nonce_prefix[1] = 0xb2;
    c->nonce_prefix[2] = (uint8_t)shard;
    c->nonce_prefix[3] = (uint8_t)(shard >> 8);
    for (int i = 0; i < 32; ++i) {
        c->encryption_key[i] = (uint8_t)(0x10u + i + shard);
        c->hmac_key_a[i] = (uint8_t)(0x30u + i + shard);
        c->hmac_key_b[i] = (uint8_t)(0x50u + i + shard);
    }
}

static void init_payload16(pair_ctx_t *c) {
    for (size_t lane = 0; lane < STAGE_LANES; ++lane) {
        c->payloads[lane] = c->payload[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            c->payload[lane][i] =
                (uint8_t)((i * 17u + lane * 11u + c->shard) & 0xffu);
    }
}

static void *gcm_stage_thread(void *vp) {
    pair_ctx_t *c = (pair_ctx_t *)vp;
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    uint64_t seq[STAGE_LANES], ts[STAGE_LANES];
    uint8_t *packets[STAGE_LANES];

    c->gcm_affinity_ok = pin_cpu(c->gcm_cpu);
    make_config(&cfg, c->shard);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0) {
        atomic_store_explicit(&c->failed, 1, memory_order_release);
        pthread_barrier_wait(c->ready);
        pthread_barrier_wait(c->start);
        return NULL;
    }

    pthread_barrier_wait(c->ready);
    pthread_barrier_wait(c->start);
    const uint64_t base = (c->shard + 1u) << 44;
    for (size_t batch = 0; batch < c->batches; ++batch) {
        tx_slot_t *slot = &c->slots[batch % c->depth];
        while (atomic_load_explicit(&slot->state, memory_order_acquire) != 0u) {
            if (atomic_load_explicit(&c->failed, memory_order_acquire)) goto out;
            cpu_relax();
        }
        for (size_t lane = 0; lane < STAGE_LANES; ++lane) {
            seq[lane] = base + (uint64_t)batch * STAGE_LANES + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) +
                       (uint64_t)batch * STAGE_LANES + lane;
            packets[lane] = slot->packets[lane];
        }
        if (dp_b240_builder_encrypt_commit_stage16(
                &builder, seq, ts, c->payloads, packets, &slot->commitment) != 0) {
            atomic_store_explicit(&c->failed, 1, memory_order_release);
            goto out;
        }
        atomic_store_explicit(&slot->state, 1u, memory_order_release);
    }
out:
    dp_b240_builder_free(&builder);
    return NULL;
}

static void *sign_stage_thread(void *vp) {
    pair_ctx_t *c = (pair_ctx_t *)vp;
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    uint8_t *packets[STAGE_LANES];
    uint64_t checksum = 0;

    c->sign_affinity_ok = pin_cpu(c->sign_cpu);
    make_config(&cfg, c->shard);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0) {
        atomic_store_explicit(&c->failed, 1, memory_order_release);
        pthread_barrier_wait(c->ready);
        pthread_barrier_wait(c->start);
        return NULL;
    }

    pthread_barrier_wait(c->ready);
    pthread_barrier_wait(c->start);
    for (size_t batch = 0; batch < c->batches; ++batch) {
        tx_slot_t *slot = &c->slots[batch % c->depth];
        while (atomic_load_explicit(&slot->state, memory_order_acquire) != 1u) {
            if (atomic_load_explicit(&c->failed, memory_order_acquire)) goto out;
            cpu_relax();
        }
        for (size_t lane = 0; lane < STAGE_LANES; ++lane)
            packets[lane] = slot->packets[lane];
        if (dp_b240_builder_sign_commitment_stage16(
                &builder, &slot->commitment, packets) != 0) {
            atomic_store_explicit(&c->failed, 1, memory_order_release);
            goto out;
        }
        /* The signer is the sole egress owner. Count and sample only after
         * both independent HMAC fields have been materialized. */
        for (size_t lane = 0; lane < STAGE_LANES; ++lane)
            checksum += packets[lane][DP_PACKET_LEN - 1u];
        c->completed += STAGE_LANES;
        atomic_store_explicit(&slot->state, 0u, memory_order_release);
    }
out:
    c->checksum = checksum;
    dp_b240_builder_free(&builder);
    return NULL;
}

static void *baseline_thread(void *vp) {
    baseline_ctx_t *c = (baseline_ctx_t *)vp;
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    uint8_t payload[BASELINE_LANES][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[BASELINE_LANES];
    uint8_t packets_store[BASELINE_LANES][DP_PACKET_LEN];
    uint8_t *packets[BASELINE_LANES];
    uint64_t seq[BASELINE_LANES], ts[BASELINE_LANES];
    uint64_t checksum = 0;

    c->affinity_ok = pin_cpu(c->cpu);
    make_config(&cfg, c->shard);
    if (dp_b240_builder_init(&builder, &cfg) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, DP_B240_GCM_VAES_MB16) != 0 ||
        dp_b240_builder_set_signature_backend(
            &builder, DP_B240_SIGNATURE_FUSED_AVX512_STATE) != 0) {
        pthread_barrier_wait(c->ready);
        pthread_barrier_wait(c->start);
        return NULL;
    }
    for (size_t lane = 0; lane < BASELINE_LANES; ++lane) {
        payloads[lane] = payload[lane];
        packets[lane] = packets_store[lane];
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payload[lane][i] =
                (uint8_t)((i * 17u + lane * 11u + c->shard) & 0xffu);
    }

    pthread_barrier_wait(c->ready);
    pthread_barrier_wait(c->start);
    const uint64_t base = (c->shard + 1u) << 44;
    for (size_t batch = 0; batch < c->batches; ++batch) {
        for (size_t lane = 0; lane < BASELINE_LANES; ++lane) {
            seq[lane] = base + (uint64_t)batch * BASELINE_LANES + lane + 1u;
            ts[lane] = UINT64_C(1700000000000) +
                       (uint64_t)batch * BASELINE_LANES + lane;
        }
        if (dp_b240_builder_build_batch64(&builder, seq, ts, payloads, packets) != 0)
            break;
        for (size_t lane = 0; lane < BASELINE_LANES; ++lane)
            checksum += packets[lane][DP_PACKET_LEN - 1u];
        c->completed += BASELINE_LANES;
    }
    c->checksum = checksum;
    dp_b240_builder_free(&builder);
    return NULL;
}

static double run_pipeline(int pairs, size_t batches, size_t depth,
                           const int cpus[MAX_CPUS]) {
    const int threads_n = pairs * 2;
    pair_ctx_t *ctx = calloc((size_t)pairs, sizeof(*ctx));
    pthread_t *threads = calloc((size_t)threads_n, sizeof(*threads));
    pthread_barrier_t ready, start;
    if (!ctx || !threads || depth < 2u ||
        pthread_barrier_init(&ready, NULL, (unsigned)threads_n + 1u) != 0 ||
        pthread_barrier_init(&start, NULL, (unsigned)threads_n + 1u) != 0)
        abort();

    for (int p = 0; p < pairs; ++p) {
        ctx[p].gcm_cpu = cpus[p * 2];
        ctx[p].sign_cpu = cpus[p * 2 + 1];
        ctx[p].batches = batches;
        ctx[p].depth = depth;
        ctx[p].shard = (uint64_t)p + 1u;
        ctx[p].ready = &ready;
        ctx[p].start = &start;
        atomic_init(&ctx[p].failed, 0);
        if (posix_memalign((void **)&ctx[p].slots, 64u,
                           depth * sizeof(tx_slot_t)) != 0)
            abort();
        memset(ctx[p].slots, 0, depth * sizeof(tx_slot_t));
        for (size_t s = 0; s < depth; ++s)
            atomic_init(&ctx[p].slots[s].state, 0u);
        init_payload16(&ctx[p]);
        if (pthread_create(&threads[p * 2], NULL, gcm_stage_thread, &ctx[p]) != 0 ||
            pthread_create(&threads[p * 2 + 1], NULL, sign_stage_thread, &ctx[p]) != 0)
            abort();
    }

    pthread_barrier_wait(&ready);
    const double t0 = now_sec();
    pthread_barrier_wait(&start);
    uint64_t completed = 0, checksum = 0;
    int affinity = 1, failed = 0;
    for (int i = 0; i < threads_n; ++i) pthread_join(threads[i], NULL);
    const double elapsed = now_sec() - t0;
    for (int p = 0; p < pairs; ++p) {
        completed += ctx[p].completed;
        checksum += ctx[p].checksum;
        affinity &= ctx[p].gcm_affinity_ok && ctx[p].sign_affinity_ok;
        failed |= atomic_load_explicit(&ctx[p].failed, memory_order_acquire);
        free(ctx[p].slots);
    }
    const double gbps = (double)completed * DP_PACKET_LEN * 8.0 / elapsed / 1e9;
    printf("mode=commit-forward-stage-pipeline pairs=%d cores=%d depth=%zu affinity=%s failed=%d packets=%llu seconds=%.6f checksum=%llu gbps=%.3f\n",
           pairs, threads_n, depth, affinity ? "PASS" : "FAIL", failed,
           (unsigned long long)completed, elapsed,
           (unsigned long long)checksum, gbps);
    pthread_barrier_destroy(&start);
    pthread_barrier_destroy(&ready);
    free(threads);
    free(ctx);
    return failed ? 0.0 : gbps;
}

static double run_baseline(int pairs, size_t pipeline_batches,
                           const int cpus[MAX_CPUS]) {
    const int workers = pairs * 2;
    const size_t total_packets = (size_t)pairs * pipeline_batches * STAGE_LANES;
    if (total_packets % ((size_t)workers * BASELINE_LANES) != 0u) abort();
    const size_t batches = total_packets / ((size_t)workers * BASELINE_LANES);
    baseline_ctx_t *ctx = calloc((size_t)workers, sizeof(*ctx));
    pthread_t *threads = calloc((size_t)workers, sizeof(*threads));
    pthread_barrier_t ready, start;
    if (!ctx || !threads ||
        pthread_barrier_init(&ready, NULL, (unsigned)workers + 1u) != 0 ||
        pthread_barrier_init(&start, NULL, (unsigned)workers + 1u) != 0)
        abort();
    for (int i = 0; i < workers; ++i) {
        ctx[i].cpu = cpus[i];
        ctx[i].batches = batches;
        ctx[i].shard = (uint64_t)i + 1u;
        ctx[i].ready = &ready;
        ctx[i].start = &start;
        if (pthread_create(&threads[i], NULL, baseline_thread, &ctx[i]) != 0)
            abort();
    }
    pthread_barrier_wait(&ready);
    const double t0 = now_sec();
    pthread_barrier_wait(&start);
    uint64_t completed = 0, checksum = 0;
    int affinity = 1;
    for (int i = 0; i < workers; ++i) {
        pthread_join(threads[i], NULL);
        completed += ctx[i].completed;
        checksum += ctx[i].checksum;
        affinity &= ctx[i].affinity_ok;
    }
    const double elapsed = now_sec() - t0;
    const double gbps = (double)completed * DP_PACKET_LEN * 8.0 / elapsed / 1e9;
    printf("mode=full-builder-baseline workers=%d width=64 affinity=%s packets=%llu seconds=%.6f checksum=%llu gbps=%.3f\n",
           workers, affinity ? "PASS" : "FAIL",
           (unsigned long long)completed, elapsed,
           (unsigned long long)checksum, gbps);
    pthread_barrier_destroy(&start);
    pthread_barrier_destroy(&ready);
    free(threads);
    free(ctx);
    return gbps;
}

int main(int argc, char **argv) {
    const int pairs = argc > 1 ? atoi(argv[1]) : 4;
    const size_t batches = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 65536u;
    const size_t depth = argc > 3 ? (size_t)strtoull(argv[3], NULL, 10) : 8u;
    int cpus[MAX_CPUS];
    const int allowed = get_allowed_cpus(cpus);
    if (pairs < 1 || pairs * 2 > allowed || pairs * 2 > MAX_CPUS ||
        batches < 8u || batches % 8u != 0u || depth < 2u || depth > 64u) {
        fprintf(stderr, "usage: %s PAIRS PIPELINE_BATCHES_MULTIPLE_OF_8 RING_DEPTH_2_TO_64 (allowed CPUs=%d)\n",
                argv[0], allowed);
        return 2;
    }
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);
    if (!dp_avx512bw_shuffle_transpose_enabled() || !dp_gcm_mb16_available()) {
        fprintf(stderr, "required SIGILL-probed AVX-512BW/VAES/VPCLMUL backends unavailable\n");
        return 3;
    }
    const double baseline = run_baseline(pairs, batches, cpus);
    const double pipeline = run_pipeline(pairs, batches, depth, cpus);
    printf("mode=comparison equal_cores=%d baseline_gbps=%.3f pipeline_gbps=%.3f change_pct=%.2f target_60=%s\n",
           pairs * 2, baseline, pipeline,
           baseline > 0.0 ? (pipeline / baseline - 1.0) * 100.0 : 0.0,
           pipeline >= 60.0 ? "PASS" : "FAIL");
    return pipeline > 0.0 ? 0 : 1;
}
