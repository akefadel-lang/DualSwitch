#define _GNU_SOURCE
#include "dp_block240.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int pin_to_cpu(int cpu) {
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
    c->sender_id = 0x1000u + shard;
    c->receiver_id = 0x2000u + shard;
    c->session_id = 0x3000u + shard;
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

static void make_payload(uint8_t *p, uint64_t seq) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        p[i] = (uint8_t)((i * 17u + seq * 3u + 7u) & 0xffu);
}

typedef struct {
    int cpu;
    size_t batches;
    int transaction;
    dp_b240_prefilter_backend_t prefilter_backend;
    dp_b240_gcm_backend_t gcm_backend;
    dp_b240_signature_backend_t signature_backend;
    uint64_t accepted;
    double elapsed;
    int affinity_ok;
    pthread_barrier_t *barrier;
} worker_arg_t;

static void fill_batch(uint64_t base, size_t batch,
                       uint64_t seq[32], uint64_t ts[32],
                       uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN],
                       const uint8_t *payloads[32]) {
    for (size_t lane = 0; lane < 32; ++lane) {
        seq[lane] = base + batch * 32u + lane + 1u;
        ts[lane] = 1000u + batch * 32u + lane;
        make_payload(payload_storage[lane], seq[lane]);
        payloads[lane] = payload_storage[lane];
    }
}

static void *worker(void *ptr) {
    worker_arg_t *arg = (worker_arg_t *)ptr;
    dp_b240_session_config_t config;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    uint8_t payload_storage[32][DP_B240_PAYLOAD_LEN];
    uint8_t packet_scratch[32][DP_PACKET_LEN];
    uint8_t output_storage[32][DP_B240_PAYLOAD_LEN];
    const uint8_t *payloads[32];
    uint8_t *packet_out[32];
    const uint8_t *packet_in[32];
    uint8_t *outputs[32];
    uint64_t seq[32], ts[32];
    dp_b240_receive_result_t results[32];
    uint8_t *receive_packets = NULL;
    uint64_t base = (uint64_t)(arg->cpu + 1) << 44;

    arg->affinity_ok = pin_to_cpu(arg->cpu);
    make_config(&config, (uint64_t)(arg->cpu + 1));
    if (dp_b240_builder_init(&builder, &config) != 0 ||
        dp_b240_receiver_init(&receiver, &config) != 0) abort();
    if (dp_b240_receiver_set_prefilter_backend(&receiver, arg->prefilter_backend) != 0 ||
        dp_b240_builder_set_gcm_backend(&builder, arg->gcm_backend) != 0 ||
        dp_b240_builder_set_signature_backend(&builder, arg->signature_backend) != 0 ||
        dp_b240_receiver_set_gcm_backend(&receiver, arg->gcm_backend) != 0) abort();
    for (size_t lane = 0; lane < 32; ++lane) outputs[lane] = output_storage[lane];

    if (!arg->transaction) {
        size_t packet_count = arg->batches * 32u;
        receive_packets = aligned_alloc(64, packet_count * DP_PACKET_LEN);
        if (!receive_packets) abort();
        for (size_t batch = 0; batch < arg->batches; ++batch) {
            fill_batch(base, batch, seq, ts, payload_storage, payloads);
            for (size_t lane = 0; lane < 32; ++lane)
                packet_out[lane] = receive_packets + (batch * 32u + lane) * DP_PACKET_LEN;
            if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads, packet_out) != 0)
                abort();
        }
    } else {
        for (size_t lane = 0; lane < 32; ++lane) packet_out[lane] = packet_scratch[lane];
    }

    pthread_barrier_wait(arg->barrier);
    const double worker_start = now_sec();
    for (size_t batch = 0; batch < arg->batches; ++batch) {
        if (arg->transaction) {
            fill_batch(base, batch, seq, ts, payload_storage, payloads);
            if (dp_b240_builder_build_batch32(&builder, seq, ts, payloads, packet_out) != 0)
                abort();
            for (size_t lane = 0; lane < 32; ++lane) packet_in[lane] = packet_scratch[lane];
        } else {
            for (size_t lane = 0; lane < 32; ++lane)
                packet_in[lane] = receive_packets + (batch * 32u + lane) * DP_PACKET_LEN;
        }
        size_t accepted = dp_b240_receive_batch32_owned(
            &receiver, packet_in, outputs, results);
        if (accepted != 32) abort();
        arg->accepted += accepted;
    }
    arg->elapsed = now_sec() - worker_start;
    free(receive_packets);
    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
    return NULL;
}

static void run_case(int threads, size_t batches, int transaction,
                     dp_b240_prefilter_backend_t prefilter_backend,
                     dp_b240_gcm_backend_t gcm_backend,
                     dp_b240_signature_backend_t signature_backend,
                     int cpu_base) {
    pthread_t *t = calloc((size_t)threads, sizeof(*t));
    worker_arg_t *a = calloc((size_t)threads, sizeof(*a));
    pthread_barrier_t barrier;
    pthread_barrier_init(&barrier, NULL, (unsigned)threads + 1u);
    for (int i = 0; i < threads; ++i) {
        a[i].cpu = cpu_base + i;
        a[i].batches = batches;
        a[i].transaction = transaction;
        a[i].prefilter_backend = prefilter_backend;
        a[i].gcm_backend = gcm_backend;
        a[i].signature_backend = signature_backend;
        a[i].barrier = &barrier;
        pthread_create(&t[i], NULL, worker, &a[i]);
    }
    pthread_barrier_wait(&barrier);
    for (int i = 0; i < threads; ++i) pthread_join(t[i], NULL);
    uint64_t packets = 0;
    double wall = 0.0;
    int affinity_ok = 1;
    for (int i = 0; i < threads; ++i) {
        packets += a[i].accepted;
        if (a[i].elapsed > wall) wall = a[i].elapsed;
        if (!a[i].affinity_ok) affinity_ok = 0;
    }
    double pps = (double)packets / wall;
    double gbps = pps * (double)DP_PACKET_LEN * 8.0 / 1e9;
    printf("mode=%s prefilter=%s gcm=%s signature=%s threads=%d affinity=%s packets=%llu seconds=%.6f ops_s=%.0f gbps=%.3f\n",
           transaction ? "batch32_transaction" : "batch32_receive",
           dp_b240_prefilter_backend_name(prefilter_backend),
           dp_b240_gcm_backend_name(gcm_backend),
           dp_b240_signature_backend_name(signature_backend),
           threads, affinity_ok ? "PASS" : "FAIL",
           (unsigned long long)packets, wall, pps, gbps);
    pthread_barrier_destroy(&barrier);
    free(t); free(a);
}

static dp_b240_prefilter_backend_t parse_prefilter_backend(const char *name) {
    if (!name || strcmp(name, "auto") == 0) return DP_B240_PREFILTER_AUTO;
    if (strcmp(name, "scalar") == 0)
        return DP_B240_PREFILTER_SCALAR;
    if (strcmp(name, "sha-ni") == 0 || strcmp(name, "shani") == 0)
        return DP_B240_PREFILTER_SHA_NI;
    if (strcmp(name, "batch16") == 0) return DP_B240_PREFILTER_BATCH16;
    if (strcmp(name, "batch32") == 0) return DP_B240_PREFILTER_BATCH32;
    fprintf(stderr, "invalid backend: %s\n", name);
    exit(2);
}

static dp_b240_gcm_backend_t parse_gcm_backend(const char *name) {
    if (!name || strcmp(name, "auto") == 0) return DP_B240_GCM_AUTO;
    if (strcmp(name, "evp") == 0 || strcmp(name, "openssl-evp") == 0)
        return DP_B240_GCM_OPENSSL_EVP;
    if (strcmp(name, "mb16") == 0 || strcmp(name, "vaes-mb16") == 0)
        return DP_B240_GCM_VAES_MB16;
    fprintf(stderr, "invalid GCM backend: %s\n", name);
    exit(2);
}


static dp_b240_signature_backend_t parse_signature_backend(const char *name) {
    if (!name || strcmp(name, "auto") == 0) return DP_B240_SIGNATURE_AUTO;
    if (strcmp(name, "legacy") == 0 || strcmp(name, "bytes") == 0)
        return DP_B240_SIGNATURE_LEGACY_BYTES;
    if (strcmp(name, "fused") == 0 || strcmp(name, "state") == 0)
        return DP_B240_SIGNATURE_FUSED_AVX512_STATE;
    fprintf(stderr, "invalid signature backend: %s\n", name);
    exit(2);
}

int main(int argc, char **argv) {
    int threads = argc > 1 ? atoi(argv[1]) : 8;
    size_t batches = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 2048u;
    dp_b240_prefilter_backend_t prefilter =
        parse_prefilter_backend(argc > 3 ? argv[3] : "auto");
    dp_b240_gcm_backend_t gcm = parse_gcm_backend(argc > 4 ? argv[4] : "auto");
    dp_b240_signature_backend_t signature =
        parse_signature_backend(argc > 5 ? argv[5] : "auto");
    if (threads < 1 || batches < 1) return 2;
    if (gcm == DP_B240_GCM_VAES_MB16 && !dp_gcm_mb16_available()) {
        fprintf(stderr, "VAES/VPCLMULQDQ MB16 unavailable on this CPU\n");
        return 3;
    }
    const char *mode = argc > 6 ? argv[6] : "both";
    int cpu_base = argc > 7 ? atoi(argv[7]) : 0;
    printf("DualSwitch round10 batch32 pipeline, wire=%u bytes, prefilter=%s gcm=%s signature=%s mode=%s\n",
           DP_PACKET_LEN, dp_b240_prefilter_backend_name(prefilter),
           dp_b240_gcm_backend_name(gcm),
           dp_b240_signature_backend_name(signature), mode);
    if (strcmp(mode, "both") == 0 || strcmp(mode, "receive") == 0)
        run_case(threads, batches, 0, prefilter, gcm, signature, cpu_base);
    if (strcmp(mode, "both") == 0 || strcmp(mode, "transaction") == 0)
        run_case(threads, batches, 1, prefilter, gcm, signature, cpu_base);
    if (strcmp(mode, "both") != 0 && strcmp(mode, "receive") != 0 &&
        strcmp(mode, "transaction") != 0) return 2;
    return 0;
}
