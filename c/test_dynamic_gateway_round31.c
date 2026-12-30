#define _GNU_SOURCE
#include "dp_cpu_gateway.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static void fail(const char *message) {
    fprintf(stderr, "Round 31 dynamic gateway failure: %s\n", message);
    exit(1);
}


typedef struct {
    dp_cpu_gateway_t *gateway;
    int result;
} wrong_producer_args_t;

static void *wrong_producer_service(void *opaque) {
    wrong_producer_args_t *args = opaque;
    args->result = dp_cpu_gateway_service_dynamic_session(
        args->gateway, 0u, 0u, 1);
    return NULL;
}

static void make_session(dp_b240_session_config_t *config) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xc100000000000001);
    config->receiver_id = UINT64_C(0xc200000000000001);
    config->session_id = UINT64_C(0xc300000000000001);
    config->aad_flags = 0xc701u;
    config->nonce_prefix[0] = 0x31u;
    config->nonce_prefix[1] = 0x42u;
    config->nonce_prefix[2] = 0x53u;
    config->nonce_prefix[3] = 0x64u;
    for (size_t i = 0u; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x20u + i);
        config->hmac_key_a[i] = (uint8_t)(0x60u + i);
        config->hmac_key_b[i] = (uint8_t)(0xa0u + i);
    }
}

static void build_packet(dp_b240_builder_t *builder, uint64_t sequence,
                         uint8_t packet[DP_PACKET_LEN]) {
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    for (size_t i = 0u; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)((sequence + i * 13u) & 0xffu);
    if (dp_b240_builder_build_packet(
            builder, sequence, UINT64_C(8000000) + sequence,
            payload, packet) != 0)
        fail("packet build failed");
}

static void drain_dynamic(dp_cpu_gateway_t *gateway) {
    const struct timespec delay = {0, 1000000};
    for (unsigned attempt = 0u; attempt < 10000u; ++attempt) {
        if (dp_cpu_gateway_service_dynamic(gateway, 0u, SIZE_MAX, 1) < 0)
            fail("dynamic service failed");
        if (dp_cpu_gateway_pending_dynamic_packets(gateway) == 0u) return;
        (void)nanosleep(&delay, NULL);
    }
    fail("dynamic pipeline did not drain");
}

static void submit_width(dp_cpu_gateway_t *gateway,
                         dp_b240_builder_t *builder,
                         size_t width, uint64_t base) {
    uint8_t packet[DP_PACKET_LEN];
    for (size_t i = 0u; i < width; ++i) {
        build_packet(builder, base + i, packet);
        const dp_cpu_gateway_submit_result_t result =
            dp_cpu_gateway_submit_packet_index(
                gateway, 0u, packet, UINT64_MAX);
        if (result != DP_CPU_GATEWAY_BUFFERED &&
            result != DP_CPU_GATEWAY_ACCEPTED)
            fail("packet submit failed");
    }
    if (width < DP_B240_BATCH_WIDTH &&
        dp_cpu_gateway_service_dynamic(gateway, 0u, SIZE_MAX, 1) <= 0)
        fail("forced width flush failed");
    drain_dynamic(gateway);
}

int main(void) {
    dp_b240_session_config_t session_config;
    make_session(&session_config);
    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, &session_config) != 0)
        fail("builder init failed");

    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 31u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;

    const dp_b240_prefilter_backend_t prefilter[1] = {
        DP_B240_PREFILTER_AUTO
    };
    const dp_b240_gcm_backend_t gcm[1] = {DP_B240_GCM_AUTO};
    dp_domain_session_spec_t session;
    memset(&session, 0, sizeof(session));
    session.config = session_config;
    session.domain_index = 0u;
    session.worker_index = 0u;
    session.estimated_load_units = 1u;

    dp_cpu_gateway_config_t config;
    memset(&config, 0, sizeof(config));
    config.runtime.domain_count = 1u;
    config.runtime.domains = &domain;
    config.runtime.session_count = 1u;
    config.runtime.ingress_capacity = 64u;
    config.runtime.completion_capacity = 64u;
    config.runtime.worker_prefilter_backends = prefilter;
    config.runtime.worker_gcm_backends = gcm;
    config.runtime.enable_safe_simd_opt_in = 1;
    config.runtime.synchronized_start_delay_ns = UINT64_MAX;
    config.overflow_capacity = 8u;
    config.overflow_max_bytes = 8u * sizeof(dp_b240_packed_batch32_t);
    config.overflow_default_ttl_ns = UINT64_C(1000000000);
    config.enable_dynamic_batching = 1;
    config.dynamic_batch_deadline_ns = UINT64_C(20000000); /* 20 ms */
    config.dynamic_slots_per_session = 4u;

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, &session) != 0)
        fail("gateway create failed");

    submit_width(gateway, &builder, 1u, 1u);
    submit_width(gateway, &builder, 4u, 100u);
    submit_width(gateway, &builder, 8u, 200u);
    submit_width(gateway, &builder, 16u, 300u);
    submit_width(gateway, &builder, 32u, 400u);

    /* The deadline is cooperative: the owner event loop services it. A
     * different producer thread must not steal the session's SPSC lane. */
    uint8_t deadline_packet[DP_PACKET_LEN];
    build_packet(&builder, 450u, deadline_packet);
    if (dp_cpu_gateway_submit_packet_index(
            gateway, 0u, deadline_packet, UINT64_MAX) !=
        DP_CPU_GATEWAY_BUFFERED)
        fail("deadline packet staging failed");
    uint64_t session_deadline = 0u, worker_deadline = 0u;
    if (dp_cpu_gateway_next_dynamic_deadline_session(
            gateway, 0u, &session_deadline) != 1 ||
        dp_cpu_gateway_next_dynamic_deadline_worker(
            gateway, 0u, 0u, &worker_deadline) != 1 ||
        session_deadline == 0u || session_deadline != worker_deadline)
        fail("dynamic deadline query mismatch");

    wrong_producer_args_t wrong = {gateway, 0};
    pthread_t intruder;
    if (pthread_create(&intruder, NULL, wrong_producer_service, &wrong) != 0 ||
        pthread_join(intruder, NULL) != 0 || wrong.result != -1)
        fail("dynamic producer ownership guard failed");
    if (dp_cpu_gateway_service_dynamic_session(gateway, 0u, 0u, 0) != 0)
        fail("deadline flushed before expiry");
    const struct timespec deadline_delay = {0, 30000000};
    (void)nanosleep(&deadline_delay, NULL);
    if (dp_cpu_gateway_service_dynamic_session(gateway, 0u, 0u, 0) != 1)
        fail("deadline did not flush after expiry");
    drain_dynamic(gateway);
    if (dp_cpu_gateway_next_dynamic_deadline_session(
            gateway, 0u, &session_deadline) != 0 ||
        session_deadline != 0u)
        fail("dynamic deadline remained after drain");

    uint8_t packets[4][DP_PACKET_LEN];
    for (size_t i = 0u; i < 4u; ++i) {
        build_packet(&builder, 500u + i, packets[i]);
        if (i == 2u) packets[i][306u] ^= 0x80u; /* Pulse A */
        if (dp_cpu_gateway_submit_packet_index(
                gateway, 0u, packets[i], UINT64_MAX) !=
            DP_CPU_GATEWAY_BUFFERED)
            fail("tampered width4 staging failed");
    }
    if (dp_cpu_gateway_service_dynamic(gateway, 0u, SIZE_MAX, 1) <= 0)
        fail("tampered width4 flush failed");
    drain_dynamic(gateway);

    for (size_t i = 0u; i < 4u; ++i) {
        if (dp_cpu_gateway_submit_packet_index(
                gateway, 0u, packets[i], UINT64_MAX) !=
            DP_CPU_GATEWAY_BUFFERED)
            fail("replay width4 staging failed");
    }
    if (dp_cpu_gateway_service_dynamic(gateway, 0u, SIZE_MAX, 1) <= 0)
        fail("replay width4 flush failed");
    drain_dynamic(gateway);

    uint8_t expiring[DP_PACKET_LEN];
    build_packet(&builder, 600u, expiring);
    if (dp_cpu_gateway_submit_packet_index(gateway, 0u, expiring, 1u) !=
        DP_CPU_GATEWAY_BUFFERED)
        fail("expiry staging failed");
    const struct timespec expiry_delay = {0, 1000000};
    (void)nanosleep(&expiry_delay, NULL);
    if (dp_cpu_gateway_service_dynamic_session(
            gateway, 0u, 0u, 0) != 1)
        fail("TTL deadline service failed without force");
    if (dp_cpu_gateway_pending_dynamic_packets(gateway) != 0u)
        fail("expired packet remained staged");
    if (dp_cpu_gateway_submit_packet_index(
            gateway, 0u, expiring, UINT64_MAX) != DP_CPU_GATEWAY_BUFFERED)
        fail("post-expiry resubmit failed");
    if (dp_cpu_gateway_service_dynamic(gateway, 0u, SIZE_MAX, 1) <= 0)
        fail("post-expiry flush failed");
    drain_dynamic(gateway);

    dp_cpu_gateway_dynamic_stats_t stats;
    if (dp_cpu_gateway_get_dynamic_stats(gateway, 0u, &stats) != 0)
        fail("stats read failed");
    if (stats.submitted_packets != 72u ||
        stats.completed_packets != 71u ||
        stats.accepted_packets != 66u ||
        stats.rejected_packets != 5u ||
        stats.expired_packets != 1u ||
        stats.flush_width_1 != 3u ||
        stats.flush_width_4 != 3u ||
        stats.flush_width_8 != 1u ||
        stats.flush_width_16 != 1u ||
        stats.flush_width_32 != 1u ||
        stats.staged_packets != 0u || stats.in_flight_packets != 0u) {
        fprintf(stderr,
                "stats submit=%llu complete=%llu accept=%llu reject=%llu "
                "expire=%llu widths=%llu/%llu/%llu/%llu/%llu staged=%zu "
                "inflight=%zu\n",
                (unsigned long long)stats.submitted_packets,
                (unsigned long long)stats.completed_packets,
                (unsigned long long)stats.accepted_packets,
                (unsigned long long)stats.rejected_packets,
                (unsigned long long)stats.expired_packets,
                (unsigned long long)stats.flush_width_1,
                (unsigned long long)stats.flush_width_4,
                (unsigned long long)stats.flush_width_8,
                (unsigned long long)stats.flush_width_16,
                (unsigned long long)stats.flush_width_32,
                stats.staged_packets, stats.in_flight_packets);
        fail("dynamic stats mismatch");
    }

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        fail("gateway drain failed");
    dp_cpu_gateway_destroy(gateway);
    dp_b240_builder_free(&builder);
    puts("Round 31 deadline Batch1/4/8/16/32 gateway: PASS");
    return 0;
}
