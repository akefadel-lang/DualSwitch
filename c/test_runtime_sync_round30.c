#define _GNU_SOURCE
#include "dp_cpu_gateway.h"
#include "dp_avx512_transpose.h"

#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_SIG_A_OFFSET (18u + DP_B240_PAYLOAD_LEN + DP_B240_GCM_TAG_LEN)
#define TEST_SIG_B_OFFSET (TEST_SIG_A_OFFSET + 32u)

static void fail(const char *message) {
    fprintf(stderr, "Round 30 runtime-sync failure: %s\n", message);
    exit(1);
}

static void make_config(dp_b240_session_config_t *config, uint64_t id) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0xa100000000000000) + id;
    config->receiver_id = UINT64_C(0xa200000000000000) + id;
    config->session_id = UINT64_C(0xa300000000000000) + id;
    config->aad_flags = 0x301u;
    config->nonce_prefix[0] = 0x30u;
    config->nonce_prefix[1] = 0x40u;
    config->nonce_prefix[2] = 0x50u;
    config->nonce_prefix[3] = (uint8_t)id;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(0x10u + i + id);
        config->hmac_key_a[i] = (uint8_t)(0x50u + i + id);
        config->hmac_key_b[i] = (uint8_t)(0x90u + i + id);
    }
}

static int first_allowed_cpu(void) {
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0) return -1;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET(cpu, &set)) return cpu;
#endif
    return -1;
}

static void build_packet(dp_b240_builder_t *builder, uint64_t sequence,
                         uint8_t packet[DP_PACKET_LEN]) {
    uint8_t payload[DP_B240_PAYLOAD_LEN];
    for (size_t i = 0; i < sizeof(payload); ++i)
        payload[i] = (uint8_t)((sequence + i * 13u) & 0xffu);
    if (dp_b240_builder_build_packet(builder, sequence,
                                     UINT64_C(1000000) + sequence,
                                     payload, packet) != 0)
        fail("packet build failed");
}

static void build_batch(dp_b240_builder_t *builder, uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane)
        build_packet(builder, first_sequence + lane, batch->wire[lane]);
}

static void test_explicit_scalar_identity(void) {
    dp_b240_session_config_t config;
    make_config(&config, 1u);
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    if (dp_b240_builder_init(&builder, &config) != 0 ||
        dp_b240_receiver_init(&receiver, &config) != 0 ||
        dp_b240_receiver_set_prefilter_backend(
            &receiver, DP_B240_PREFILTER_SCALAR) != 0 ||
        dp_b240_receiver_set_gcm_backend(
            &receiver, DP_B240_GCM_OPENSSL_EVP) != 0)
        fail("scalar receiver initialization failed");
    if (dp_b240_receiver_get_prefilter_backend(&receiver) !=
            DP_B240_PREFILTER_SCALAR ||
        strcmp(dp_b240_prefilter_backend_name(
                   dp_b240_receiver_get_prefilter_backend(&receiver)),
               "scalar") != 0)
        fail("scalar backend identity is not truthful");

    uint8_t valid[DP_PACKET_LEN], tampered_a[DP_PACKET_LEN];
    uint8_t tampered_b[DP_PACKET_LEN], payload[DP_B240_PAYLOAD_LEN];
    build_packet(&builder, 1u, valid);
    memcpy(tampered_a, valid, sizeof(valid));
    memcpy(tampered_b, valid, sizeof(valid));
    tampered_a[TEST_SIG_A_OFFSET] ^= 1u;
    tampered_b[TEST_SIG_B_OFFSET] ^= 1u;

    dp_b240_receive_result_t result = dp_b240_receive_packet_owned(
        &receiver, tampered_a, sizeof(tampered_a), payload);
    if (result.status != DP_B240_RECEIVE_PREFILTER_REJECTED ||
        result.prefilter_outcome != DP_VERIFY_HMAC_A_FAILED)
        fail("scalar HMAC A rejection failed");
    result = dp_b240_receive_packet_owned(
        &receiver, tampered_b, sizeof(tampered_b), payload);
    if (result.status != DP_B240_RECEIVE_PREFILTER_REJECTED ||
        result.prefilter_outcome != DP_VERIFY_HMAC_B_FAILED)
        fail("scalar HMAC B rejection failed");
    result = dp_b240_receive_packet_owned(
        &receiver, valid, sizeof(valid), payload);
    if (result.status != DP_B240_RECEIVE_ACCEPTED)
        fail("scalar full receiver did not accept valid packet");

    dp_b240_receiver_free(&receiver);
    dp_b240_builder_free(&builder);
}

static void configure_gateway(dp_cpu_gateway_config_t *gateway_config,
                              const dp_domain_spec_t *domain,
                              const dp_b240_prefilter_backend_t *prefilter,
                              const dp_b240_gcm_backend_t *gcm) {
    memset(gateway_config, 0, sizeof(*gateway_config));
    gateway_config->runtime.domain_count = 1u;
    gateway_config->runtime.domains = domain;
    gateway_config->runtime.session_count = 1u;
    gateway_config->runtime.ingress_capacity = 4u;
    gateway_config->runtime.completion_capacity = 8u;
    gateway_config->runtime.start_paused = 1;
    gateway_config->runtime.require_cpu_affinity = 1;
    gateway_config->runtime.require_cpu_accelerated_backends = 1;
    gateway_config->runtime.enable_backend_startup_self_test = 1;
    gateway_config->runtime.enable_safe_simd_opt_in = 1;
    gateway_config->runtime.worker_prefilter_backends = prefilter;
    gateway_config->runtime.worker_gcm_backends = gcm;
    gateway_config->runtime.synchronized_start_delay_ns = UINT64_MAX;
    gateway_config->overflow_capacity = 2u;
    gateway_config->overflow_max_bytes =
        2u * sizeof(dp_b240_packed_batch32_t);
}

static void test_strict_affinity_rejects_invalid_cpu(
    const dp_domain_session_spec_t *session,
    dp_b240_prefilter_backend_t prefilter) {
#ifdef __linux__
    const int invalid_cpu = CPU_SETSIZE;
    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 30u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    domain.cpu_ids = &invalid_cpu;
    const dp_b240_gcm_backend_t gcm = DP_B240_GCM_VAES_MB16;
    dp_cpu_gateway_config_t config;
    configure_gateway(&config, &domain, &prefilter, &gcm);
    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, session) == 0) {
        dp_cpu_gateway_destroy(gateway);
        fail("invalid strict CPU affinity was accepted");
    }
#else
    (void)session;
    (void)prefilter;
#endif
}

static void test_accelerated_gateway_sync(void) {
    dp_b240_dispatch_snapshot_t dispatch;
    if (dp_b240_capture_dispatch_snapshot(&dispatch) != 0)
        fail("dispatch snapshot failed");
    if (!dispatch.vaes_vpclmul_mb16_ready || !dispatch.avx2_ready) {
        puts("Round 30 accelerated gateway sync: SKIP (complete AVX2 + VAES/VPCLMUL MB16 backend unavailable)");
        return;
    }
    const dp_b240_prefilter_backend_t requested_prefilter =
        dispatch.avx512f_ready ? DP_B240_PREFILTER_BATCH32
                               : DP_B240_PREFILTER_BATCH16;
    const int cpu = first_allowed_cpu();
    if (cpu < 0) fail("no allowed CPU for strict affinity test");

    dp_domain_session_spec_t session;
    memset(&session, 0, sizeof(session));
    make_config(&session.config, 2u);
    session.domain_index = 0u;
    session.worker_index = 0u;
    session.estimated_load_units = 1u;

    test_strict_affinity_rejects_invalid_cpu(&session, requested_prefilter);

    dp_domain_spec_t domain;
    memset(&domain, 0, sizeof(domain));
    domain.domain_id = 30u;
    domain.worker_count = 1u;
    domain.max_active_workers = 1u;
    domain.cpu_ids = &cpu;
    const dp_b240_gcm_backend_t requested_gcm = DP_B240_GCM_VAES_MB16;
    dp_cpu_gateway_config_t config;
    configure_gateway(&config, &domain, &requested_prefilter, &requested_gcm);

    dp_cpu_gateway_t *gateway = NULL;
    if (dp_cpu_gateway_create(&gateway, &config, &session) != 0)
        fail("strict accelerated gateway create failed");

    dp_cpu_gateway_startup_status_t startup;
    if (dp_cpu_gateway_get_startup_status(gateway, &startup) != 0 ||
        startup.workers_with_sessions != 1u ||
        startup.affinity_requested_workers != 1u ||
        startup.affinity_ok_workers != 1u ||
        startup.vaes_mb16_workers != 1u ||
        startup.explicit_prefilter_fallback_workers != 0u ||
        startup.explicit_gcm_fallback_workers != 0u ||
        startup.startup_self_test_ok_workers != 1u ||
        !startup.all_worker_dispatch_consistent ||
        !startup.all_startup_self_tests_ok ||
        !startup.cpu_accelerated_ready)
        fail("startup dispatch status is inconsistent");
    if ((requested_prefilter == DP_B240_PREFILTER_BATCH32 &&
         startup.batch32_workers != 1u) ||
        (requested_prefilter == DP_B240_PREFILTER_BATCH16 &&
         startup.batch16_workers != 1u))
        fail("requested accelerated prefilter not active");

    dp_b240_builder_t builder;
    if (dp_b240_builder_init(&builder, &session.config) != 0)
        fail("gateway test builder init failed");
    dp_b240_packed_batch32_t batch;
    build_batch(&builder, 100u, &batch);
    dp_worker_completion_t completion;
    dp_worker_completion_init(&completion);
    if (dp_cpu_gateway_submit_index(gateway, 0u, &batch, &completion,
                                    NULL, UINT64_MAX) !=
            DP_CPU_GATEWAY_ACCEPTED)
        fail("strict gateway submit failed");
    dp_cpu_gateway_release(gateway);
    if (dp_worker_completion_wait(&completion, UINT64_C(10000000000)) != 0 ||
        completion.accepted != DP_B240_BATCH_WIDTH ||
        completion.rejected != 0u || completion.error_code != 0)
        fail("dual-HMAC/VAES/replay/completion chain failed");

    if (dp_cpu_gateway_close_ingress(gateway) != 0 ||
        dp_cpu_gateway_wait_drained(gateway, UINT64_C(5000000000)) != 0)
        fail("strict gateway drain failed");
    dp_cpu_gateway_destroy(gateway);
    dp_b240_builder_free(&builder);
}

int main(void) {
    dp_gcm_mb16_set_opt_in(1);
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    test_explicit_scalar_identity();
    test_accelerated_gateway_sync();
    puts("Round 30 backend/affinity/dispatch/end-to-end synchronization: PASS");
    return 0;
}
