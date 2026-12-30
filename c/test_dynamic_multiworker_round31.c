#define _GNU_SOURCE
#include "dp_cpu_gateway.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    dp_cpu_gateway_t *gateway;
    dp_b240_session_config_t config;
    size_t session_index;
    size_t width;
    uint64_t sequence_base;
    int result;
} producer_args_t;

static void make_session(dp_b240_session_config_t *cfg, size_t index) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x4100000000000000) + index;
    cfg->receiver_id = UINT64_C(0x4200000000000000) + index;
    cfg->session_id = UINT64_C(0x4300000000000000) + index;
    cfg->aad_flags = (uint16_t)(0x4100u + index);
    cfg->nonce_prefix[0] = (uint8_t)(0x40u + index);
    cfg->nonce_prefix[1] = 0x51u;
    cfg->nonce_prefix[2] = 0x62u;
    cfg->nonce_prefix[3] = 0x73u;
    for (size_t i = 0u; i < 32u; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x11u + i + index);
        cfg->hmac_key_a[i] = (uint8_t)(0x41u + i + index * 3u);
        cfg->hmac_key_b[i] = (uint8_t)(0x81u + i + index * 5u);
    }
}

static int build_packet(dp_b240_builder_t *builder, uint64_t sequence,
                        uint8_t packet[DP_PACKET_LEN]) {
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    for (size_t i = 0u; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)((sequence + i * 23u) & 0xffu);
    return dp_b240_builder_build_packet(
        builder, sequence, UINT64_C(41000000) + sequence, payload, packet);
}

static uint64_t expected_width_counter(
    const dp_cpu_gateway_dynamic_stats_t *stats, size_t width) {
    if (width <= 1u) return stats->flush_width_1;
    if (width <= 4u) return stats->flush_width_4;
    if (width <= 8u) return stats->flush_width_8;
    if (width <= 16u) return stats->flush_width_16;
    return stats->flush_width_32;
}

static void *producer_main(void *opaque) {
    producer_args_t *args = opaque;
    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, &args->config) != 0) {
        args->result = 1;
        return NULL;
    }
    uint8_t packet[DP_PACKET_LEN];
    for (size_t i = 0u; i < args->width; ++i) {
        if (build_packet(&builder, args->sequence_base + i, packet) != 0) {
            args->result = 2;
            goto done;
        }
        const dp_cpu_gateway_submit_result_t submit =
            dp_cpu_gateway_submit_packet_index(
                args->gateway, args->session_index, packet, UINT64_MAX);
        if (submit != DP_CPU_GATEWAY_BUFFERED &&
            submit != DP_CPU_GATEWAY_ACCEPTED) {
            args->result = 3;
            goto done;
        }
    }
    if (args->width < DP_B240_BATCH_WIDTH &&
        dp_cpu_gateway_service_dynamic_session(
            args->gateway, args->session_index, 0u, 1) != 1) {
        args->result = 4;
        goto done;
    }

    const struct timespec pause = {0, 1000000};
    for (unsigned attempt = 0u; attempt < 5000u; ++attempt) {
        dp_cpu_gateway_dynamic_stats_t stats;
        if (dp_cpu_gateway_service_dynamic_session(
                args->gateway, args->session_index, 0u, 0) < 0 ||
            dp_cpu_gateway_get_dynamic_stats(
                args->gateway, args->session_index, &stats) != 0) {
            args->result = 5;
            goto done;
        }
        if (stats.completed_packets == args->width) {
            if (stats.accepted_packets != args->width ||
                stats.rejected_packets != 0u ||
                stats.staged_packets != 0u ||
                stats.in_flight_packets != 0u ||
                expected_width_counter(&stats, args->width) != 1u) {
                args->result = 6;
                goto done;
            }
            args->result = 0;
            goto done;
        }
        (void)nanosleep(&pause, NULL);
    }
    args->result = 7;

done:
    dp_b240_builder_free(&builder);
    return NULL;
}

int main(void) {
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 31u;
    domain.worker_count = 2u;
    domain.max_active_workers = 2u;

    const dp_b240_prefilter_backend_t prefilters[2] = {
        DP_B240_PREFILTER_AUTO, DP_B240_PREFILTER_AUTO
    };
    const dp_b240_gcm_backend_t gcms[2] = {
        DP_B240_GCM_AUTO, DP_B240_GCM_AUTO
    };
    dp_domain_session_spec_t sessions[2];
    memset(sessions, 0, sizeof(sessions));
    for (size_t i = 0u; i < 2u; ++i) {
        make_session(&sessions[i].config, i);
        sessions[i].domain_index = 0u;
        sessions[i].worker_index = i;
        sessions[i].estimated_load_units = 1u;
    }

    dp_cpu_gateway_config_t config;
    memset(&config, 0, sizeof(config));
    config.runtime.domain_count = 1u;
    config.runtime.domains = &domain;
    config.runtime.session_count = 2u;
    config.runtime.ingress_capacity = 64u;
    config.runtime.completion_capacity = 64u;
    config.runtime.worker_prefilter_backends = prefilters;
    config.runtime.worker_gcm_backends = gcms;
    config.runtime.enable_safe_simd_opt_in = 1;
    config.runtime.synchronized_start_delay_ns = UINT64_MAX;
    config.overflow_capacity = 8u;
    config.overflow_max_bytes =
        16u * sizeof(dp_b240_packed_batch32_t);
    config.overflow_default_ttl_ns = UINT64_C(1000000000);
    config.enable_dynamic_batching = 1;
    config.dynamic_batch_deadline_ns = UINT64_C(1000000);
    config.dynamic_slots_per_session = 4u;

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, sessions) != 0) return 1;

    producer_args_t args[2];
    memset(args, 0, sizeof(args));
    args[0].gateway = gateway;
    args[0].config = sessions[0].config;
    args[0].session_index = 0u;
    args[0].width = 7u;   /* effective Batch8 */
    args[0].sequence_base = 1u;
    args[1].gateway = gateway;
    args[1].config = sessions[1].config;
    args[1].session_index = 1u;
    args[1].width = 19u;  /* effective Batch32 */
    args[1].sequence_base = 1000u;

    pthread_t threads[2];
    if (pthread_create(&threads[0], NULL, producer_main, &args[0]) != 0 ||
        pthread_create(&threads[1], NULL, producer_main, &args[1]) != 0)
        return 2;
    if (pthread_join(threads[0], NULL) != 0 ||
        pthread_join(threads[1], NULL) != 0)
        return 3;
    if (args[0].result != 0 || args[1].result != 0) {
        fprintf(stderr, "producer results=%d/%d\n",
                args[0].result, args[1].result);
        return 4;
    }

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        return 5;
    dp_cpu_gateway_destroy(gateway);
    puts("Round 31 multi-worker dynamic session ownership: PASS");
    return 0;
}
