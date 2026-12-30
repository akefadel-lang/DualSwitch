#define _GNU_SOURCE
#include "dp_block240.h"

#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int compare_u64(const void *a, const void *b) {
    const uint64_t av = *(const uint64_t *)a;
    const uint64_t bv = *(const uint64_t *)b;
    return av < bv ? -1 : av > bv ? 1 : 0;
}

static uint64_t percentile(const uint64_t *values, size_t count, double p) {
    uint64_t *copy = malloc(count * sizeof(*copy));
    if (!copy || count == 0) return 0;
    memcpy(copy, values, count * sizeof(*copy));
    qsort(copy, count, sizeof(*copy), compare_u64);
    size_t index = (size_t)(p * (double)(count - 1u) + 0.5);
    if (index >= count) index = count - 1u;
    const uint64_t result = copy[index];
    free(copy);
    return result;
}

static int pin_first_allowed_cpu(void) {
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) return 0;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed)) continue;
        cpu_set_t one;
        CPU_ZERO(&one);
        CPU_SET(cpu, &one);
        return sched_setaffinity(0, sizeof(one), &one) == 0;
    }
    return 0;
}

static void make_config(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x1102030405060708);
    config->receiver_id = UINT64_C(0x2112131415161718);
    config->session_id = UINT64_C(0x3122232425262728);
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = 0xa1u;
    config->nonce_prefix[1] = 0xb2u;
    config->nonce_prefix[2] = 0xc3u;
    config->nonce_prefix[3] = 0xd4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i);
        config->hmac_key_a[i] = (uint8_t)(0x30u + i);
        config->hmac_key_b[i] = (uint8_t)(0x70u + i);
    }
}

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN], uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 31u + sequence * 7u) & 0xffu);
}

static int build_packets(dp_b240_builder_t *builder,
                         dp_b240_packed_batch32_t *batches,
                         size_t batch_count) {
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    uint64_t sequence = 1u;
    for (size_t batch = 0; batch < batch_count; ++batch) {
        for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane, ++sequence) {
            make_payload(payload, sequence);
            if (dp_b240_builder_build_packet(
                    builder, sequence, UINT64_C(1700000000000) + sequence,
                    payload, batches[batch].wire[lane]) != 0)
                return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    size_t single_packets = argc > 1 ? (size_t)strtoull(argv[1], NULL, 10) : 4096u;
    size_t batch_count = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 1024u;
    if (single_packets == 0u || batch_count == 0u) return 2;
    const size_t required_batches = (single_packets + DP_B240_BATCH_WIDTH - 1u) /
                                    DP_B240_BATCH_WIDTH;
    if (batch_count < required_batches) batch_count = required_batches;

    const int affinity_ok = pin_first_allowed_cpu();
    dp_b240_session_config_t config;
    dp_b240_builder_t builder;
    dp_b240_packed_batch32_t *batches = NULL;
    uint64_t *single_ns = NULL;
    uint64_t *batch_ns = NULL;
    uint8_t single_out[DP_B240_PAYLOAD_LEN];
    uint8_t batch_out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    volatile uint64_t checksum = 0u;

    make_config(&config);
    if (dp_b240_builder_init(&builder, &config) != 0) return 3;
    batches = aligned_alloc(64u, batch_count * sizeof(*batches));
    single_ns = calloc(single_packets, sizeof(*single_ns));
    batch_ns = calloc(batch_count, sizeof(*batch_ns));
    if (!batches || !single_ns || !batch_ns) return 4;
    if (build_packets(&builder, batches, batch_count) != 0) return 5;

    dp_b240_receiver_t single_receiver;
    if (dp_b240_receiver_init(&single_receiver, &config) != 0) return 6;
    const char *single_prefilter = dp_b240_prefilter_backend_name(
        dp_b240_receiver_get_prefilter_backend(&single_receiver));
    const char *single_gcm = dp_b240_gcm_backend_name(
        dp_b240_receiver_get_gcm_backend(&single_receiver));

    uint64_t start = now_ns();
    for (size_t i = 0; i < single_packets; ++i) {
        const size_t batch = i / DP_B240_BATCH_WIDTH;
        const size_t lane = i % DP_B240_BATCH_WIDTH;
        const uint64_t t0 = now_ns();
        const dp_b240_receive_result_t result = dp_b240_receive_packet_owned(
            &single_receiver, batches[batch].wire[lane], DP_PACKET_LEN, single_out);
        const uint64_t t1 = now_ns();
        if (result.status != DP_B240_RECEIVE_ACCEPTED) {
            fprintf(stderr, "single receive failed index=%zu reason=%s\n", i, result.reason);
            return 7;
        }
        single_ns[i] = t1 - t0;
        checksum += single_out[i % DP_B240_PAYLOAD_LEN];
    }
    const uint64_t single_elapsed = now_ns() - start;
    const double single_mpps = (double)single_packets * 1e3 / (double)single_elapsed;
    const double single_gbps = (double)single_packets * DP_PACKET_LEN * 8.0 /
                               (double)single_elapsed;
    printf("profile=cpu_accelerated metric=single_packet_receive affinity=%s "
           "prefilter=%s gcm=%s packets=%zu elapsed_ns=%llu mpps=%.6f wire_gbps=%.6f "
           "p50_ns=%llu p95_ns=%llu p99_ns=%llu\n",
           affinity_ok ? "PASS" : "FAIL", single_prefilter, single_gcm,
           single_packets, (unsigned long long)single_elapsed,
           single_mpps, single_gbps,
           (unsigned long long)percentile(single_ns, single_packets, 0.50),
           (unsigned long long)percentile(single_ns, single_packets, 0.95),
           (unsigned long long)percentile(single_ns, single_packets, 0.99));
    dp_b240_receiver_free(&single_receiver);

    dp_b240_receiver_t batch_receiver;
    if (dp_b240_receiver_init(&batch_receiver, &config) != 0) return 8;
    if (dp_b240_receiver_set_prefilter_backend(
            &batch_receiver, DP_B240_PREFILTER_AUTO) != 0)
        return 9;
    if (dp_b240_receiver_set_gcm_backend(&batch_receiver, DP_B240_GCM_AUTO) != 0)
        return 10;
    const char *batch_prefilter = dp_b240_prefilter_backend_name(
        dp_b240_receiver_get_prefilter_backend(&batch_receiver));
    const char *batch_gcm = dp_b240_gcm_backend_name(
        dp_b240_receiver_get_gcm_backend(&batch_receiver));

    size_t accepted_total = 0u;
    start = now_ns();
    for (size_t batch = 0; batch < batch_count; ++batch) {
        const uint64_t t0 = now_ns();
        const size_t accepted = dp_b240_receive_packed32_owned_count(
            &batch_receiver, &batches[batch], batch_out);
        const uint64_t t1 = now_ns();
        if (accepted != DP_B240_BATCH_WIDTH) {
            fprintf(stderr, "batch32 receive failed batch=%zu accepted=%zu\n", batch, accepted);
            return 11;
        }
        batch_ns[batch] = t1 - t0;
        accepted_total += accepted;
        checksum += batch_out[batch % DP_B240_BATCH_WIDTH][batch % DP_B240_PAYLOAD_LEN];
    }
    const uint64_t batch_elapsed = now_ns() - start;
    const double batch_mpps = (double)accepted_total * 1e3 / (double)batch_elapsed;
    const double batch_gbps = (double)accepted_total * DP_PACKET_LEN * 8.0 /
                              (double)batch_elapsed;
    const uint64_t batch_p95 = percentile(batch_ns, batch_count, 0.95);
    const uint64_t batch_p99 = percentile(batch_ns, batch_count, 0.99);
    printf("profile=cpu_accelerated metric=batch32_full_receiver affinity=%s "
           "prefilter=%s gcm=%s batches=%zu packets=%zu elapsed_ns=%llu mpps=%.6f wire_gbps=%.6f "
           "batch_p50_ns=%llu batch_p95_ns=%llu batch_p99_ns=%llu "
           "derived_packet_p95_ns=%.3f derived_packet_p99_ns=%.3f\n",
           affinity_ok ? "PASS" : "FAIL", batch_prefilter, batch_gcm,
           batch_count, accepted_total, (unsigned long long)batch_elapsed,
           batch_mpps, batch_gbps,
           (unsigned long long)percentile(batch_ns, batch_count, 0.50),
           (unsigned long long)batch_p95, (unsigned long long)batch_p99,
           (double)batch_p95 / DP_B240_BATCH_WIDTH,
           (double)batch_p99 / DP_B240_BATCH_WIDTH);
    printf("checksum=%llu\n", (unsigned long long)checksum);

    dp_b240_receiver_free(&batch_receiver);
    dp_b240_builder_free(&builder);
    free(batches);
    free(single_ns);
    free(batch_ns);
    return 0;
}
