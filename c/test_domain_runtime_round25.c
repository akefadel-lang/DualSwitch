#include "dp_domain_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DOMAIN_COUNT 2u
#define WORKERS_PER_DOMAIN 2u
#define SESSION_COUNT 8u

static void fail(const char *message) {
    fprintf(stderr, "test_domain_runtime_round25: %s\n", message);
    exit(1);
}

static void make_config(dp_b240_session_config_t *config, size_t index) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x1000000000000000) + index;
    config->receiver_id = UINT64_C(0x2000000000000000) + index;
    config->session_id = UINT64_C(0x3000000000000000) + index;
    config->aad_flags = (uint16_t)(0x4000u + index);
    config->nonce_prefix[0] = (uint8_t)(0x80u + index);
    config->nonce_prefix[1] = 0x22u;
    config->nonce_prefix[2] = 0x33u;
    config->nonce_prefix[3] = 0x44u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(i + index * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x20u + i + index * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x60u + i + index * 7u);
    }
}

static void make_payload(uint8_t payload[DP_B240_PAYLOAD_LEN],
                         size_t session_index, uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 17u + session_index * 13u + sequence) & 0xffu);
}

static void build_batch(dp_b240_builder_t *builder, size_t session_index,
                        uint64_t first_sequence,
                        dp_b240_packed_batch32_t *batch) {
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        uint8_t payload[DP_B240_PAYLOAD_LEN];
        const uint64_t sequence = first_sequence + lane;
        make_payload(payload, session_index, sequence);
        if (dp_b240_builder_build_packet(
                builder, sequence, UINT64_C(1000000) + sequence,
                payload, batch->wire[lane]) != 0)
            fail("packet build failed");
    }
}

static size_t drain_completion_events(dp_domain_runtime_t *runtime,
                                      size_t expected) {
    size_t seen = 0u;
    for (size_t domain = 0; domain < DOMAIN_COUNT; ++domain) {
        for (size_t worker = 0; worker < WORKERS_PER_DOMAIN; ++worker) {
            dp_domain_completion_event_t event;
            while (dp_domain_runtime_poll_completion(runtime, domain, worker,
                                                      &event) == 1) {
                if (event.global_session_index >= SESSION_COUNT)
                    fail("completion session index out of range");
                if (event.accepted + event.rejected == 0u ||
                    (event.accepted + event.rejected) % DP_B240_BATCH_WIDTH != 0u)
                    fail("completion packet accounting mismatch");
                ++seen;
            }
        }
    }
    if (seen != expected) fail("unexpected completion event count");
    return seen;
}

int main(void) {
    dp_domain_spec_t domains[DOMAIN_COUNT];
    memset(domains, 0, sizeof(domains));
    for (size_t i = 0; i < DOMAIN_COUNT; ++i) {
        domains[i].domain_id = (uint32_t)i;
        domains[i].worker_count = WORKERS_PER_DOMAIN;
        domains[i].max_active_workers = WORKERS_PER_DOMAIN;
    }

    dp_domain_session_spec_t session_specs[SESSION_COUNT];
    memset(session_specs, 0, sizeof(session_specs));
    dp_b240_builder_t builders[SESSION_COUNT];
    dp_b240_packed_batch32_t batches[SESSION_COUNT];
    dp_worker_completion_t completions[SESSION_COUNT];
    memset(builders, 0, sizeof(builders));
    for (size_t i = 0; i < SESSION_COUNT; ++i) {
        make_config(&session_specs[i].config, i);
        session_specs[i].domain_index = DP_DOMAIN_AUTO;
        session_specs[i].worker_index = DP_DOMAIN_WORKER_AUTO;
        if (dp_b240_builder_init(&builders[i], &session_specs[i].config) != 0)
            fail("builder init failed");
        build_batch(&builders[i], i, 1u, &batches[i]);
        dp_worker_completion_init(&completions[i]);
    }

    dp_domain_runtime_config_t config;
    memset(&config, 0, sizeof(config));
    config.domain_count = DOMAIN_COUNT;
    config.domains = domains;
    config.session_count = SESSION_COUNT;
    config.ingress_capacity = 16u;
    config.completion_capacity = 32u;
    config.start_paused = 1;
    config.enable_safe_simd_opt_in = 1;
    config.advise_hugepages = 0;

    dp_domain_runtime_t *runtime = NULL;
    if (dp_domain_runtime_create(&runtime, &config, session_specs) != 0)
        fail("domain runtime create failed");
    if (dp_domain_runtime_worker_count(runtime) !=
        DOMAIN_COUNT * WORKERS_PER_DOMAIN)
        fail("worker count mismatch");

    size_t route_counts[DOMAIN_COUNT][WORKERS_PER_DOMAIN];
    memset(route_counts, 0, sizeof(route_counts));
    for (size_t i = 0; i < SESSION_COUNT; ++i) {
        size_t domain = 0u, worker = 0u, local = 0u;
        if (dp_domain_runtime_session_route(runtime, i, &domain, &worker,
                                            &local) != 0)
            fail("route lookup failed");
        if (domain >= DOMAIN_COUNT || worker >= WORKERS_PER_DOMAIN)
            fail("route out of range");
        (void)local;
        ++route_counts[domain][worker];
        size_t found = SIZE_MAX;
        if (dp_domain_runtime_find_session(
                runtime, session_specs[i].config.session_id, &found) != 0 ||
            found != i)
            fail("session hash lookup mismatch");
    }
    for (size_t domain = 0; domain < DOMAIN_COUNT; ++domain)
        for (size_t worker = 0; worker < WORKERS_PER_DOMAIN; ++worker)
            if (route_counts[domain][worker] != 2u)
                fail("auto routing did not balance sessions");

    for (size_t i = 0; i < SESSION_COUNT; ++i) {
        if (dp_domain_runtime_submit_index(runtime, i, &batches[i],
                                           &completions[i],
                                           (void *)(uintptr_t)(i + 1u)) !=
            DP_WORKER_SUBMIT_OK)
            fail("initial submit failed");
    }
    dp_domain_runtime_release(runtime);
    for (size_t i = 0; i < SESSION_COUNT; ++i) {
        if (dp_worker_completion_wait(&completions[i], UINT64_C(5000000000)) != 0)
            fail("initial completion wait failed");
        if (completions[i].accepted != DP_B240_BATCH_WIDTH ||
            completions[i].rejected != 0u)
            fail("valid batch was not fully accepted");
    }
    drain_completion_events(runtime, SESSION_COUNT);

    /* Replay stays with the immutable owner and must reject all lanes. */
    dp_worker_completion_t replay_completion;
    dp_worker_completion_init(&replay_completion);
    if (dp_domain_runtime_submit_index(runtime, 0u, &batches[0],
                                       &replay_completion, (void *)0xabc) !=
        DP_WORKER_SUBMIT_OK)
        fail("replay submit failed");
    if (dp_worker_completion_wait(&replay_completion,
                                  UINT64_C(5000000000)) != 0)
        fail("replay completion timeout");
    if (replay_completion.accepted != 0u ||
        replay_completion.rejected != DP_B240_BATCH_WIDTH)
        fail("replay batch was not rejected");
    drain_completion_events(runtime, 1u);

    /* A packet built for session 0 must fail closed when routed as session 1. */
    dp_worker_completion_t cross_completion;
    dp_worker_completion_init(&cross_completion);
    if (dp_domain_runtime_submit_index(runtime, 1u, &batches[0],
                                       &cross_completion, (void *)0xdef) !=
        DP_WORKER_SUBMIT_OK)
        fail("cross-session submit failed");
    if (dp_worker_completion_wait(&cross_completion,
                                  UINT64_C(5000000000)) != 0)
        fail("cross-session completion timeout");
    if (cross_completion.accepted != 0u)
        fail("cross-session packet was accepted");
    drain_completion_events(runtime, 1u);

    /* A later valid range is still accepted; rejected sequences were not
     * committed into the destination session replay state. */
    dp_b240_packed_batch32_t later_batches[2];
    build_batch(&builders[1], 1u, 33u, &later_batches[0]);
    build_batch(&builders[1], 1u, 65u, &later_batches[1]);
    dp_worker_completion_t later_completion;
    dp_worker_completion_init(&later_completion);
    if (dp_domain_runtime_submit_span_index(
            runtime, 1u, later_batches, 2u, &later_completion,
            (void *)0x123) != DP_WORKER_SUBMIT_OK)
        fail("later valid span submit failed");
    if (dp_worker_completion_wait(&later_completion,
                                  UINT64_C(5000000000)) != 0 ||
        later_completion.accepted != 2u * DP_B240_BATCH_WIDTH)
        fail("later valid span was not accepted");
    /* Completion rings are job-level: a two-batch span publishes one event. */
    drain_completion_events(runtime, 1u);

    for (size_t domain = 0; domain < DOMAIN_COUNT; ++domain) {
        for (size_t worker = 0; worker < WORKERS_PER_DOMAIN; ++worker) {
            dp_domain_worker_stats_t stats;
            if (dp_domain_runtime_get_worker_stats(runtime, domain, worker,
                                                   &stats) != 0)
                fail("stats lookup failed");
            if (stats.local_session_count != 2u)
                fail("worker-local session table size mismatch");
            if (stats.worker.owned_sessions != 2u)
                fail("underlying worker did not own exactly two sessions");
        }
    }

    dp_domain_runtime_close_ingress(runtime);
    if (dp_domain_runtime_wait_drained(runtime, UINT64_C(5000000000)) != 0)
        fail("runtime did not drain");
    dp_domain_runtime_destroy(runtime);
    for (size_t i = 0; i < SESSION_COUNT; ++i)
        dp_b240_builder_free(&builders[i]);

    puts("Round 25 domain/session-affinity runtime: PASS");
    return 0;
}
