#define _GNU_SOURCE
/* Round 54/59: directed cross-session tests and mixed callback batches. */
#include "dp_worker_runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORKERS 4u
#define SESSIONS 12u
#define STRESS_ITERS 200
#define FIRST_ID UINT64_C(0x9000000000000001)

typedef uint8_t payloads_t[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
typedef struct {
    size_t session, width;
    uint32_t mask;
    const uint8_t (*expected)[DP_B240_PAYLOAD_LEN];
    unsigned calls;
    int failed;
} expectation_t;

static void make_config(dp_b240_session_config_t *config, uint64_t shard) {
    memset(config, 0, sizeof(*config));
    config->sender_id = UINT64_C(0x0102030405060708) + shard;
    config->receiver_id = UINT64_C(0x1112131415161718);
    config->session_id = FIRST_ID + shard;
    config->aad_flags = 0x3344u;
    config->nonce_prefix[0] = (uint8_t)(0xa0u + shard);
    config->nonce_prefix[1] = 0xb2u;
    config->nonce_prefix[2] = 0xc3u;
    config->nonce_prefix[3] = 0xd4u;
    for (size_t i = 0; i < 32u; ++i) {
        config->encryption_key[i] = (uint8_t)(i + shard * 3u);
        config->hmac_key_a[i] = (uint8_t)(0x20u + i + shard * 5u);
        config->hmac_key_b[i] = (uint8_t)(0x40u + i + shard * 7u);
    }
}

static void fill_payload(uint8_t payload[DP_B240_PAYLOAD_LEN],
                         uint64_t session_id, uint64_t sequence) {
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
        payload[i] = (uint8_t)((i * 17u + session_id * 13u +
                                sequence * 3u) & 0xffu);
}

static int build_valid_batch(const dp_b240_session_config_t *config,
                             uint64_t sequence_base,
                             dp_b240_packed_batch32_t *batch,
                             uint8_t expected[DP_B240_BATCH_WIDTH]
                                             [DP_B240_PAYLOAD_LEN]) {
    dp_b240_builder_t builder;
    uint64_t sequences[DP_B240_BATCH_WIDTH];
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    if (dp_b240_builder_init(&builder, config) != 0) return -1;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        sequences[lane] = sequence_base + lane;
        timestamps[lane] = UINT64_C(1700000000000) + sequences[lane];
        fill_payload(expected[lane], config->session_id, sequences[lane]);
        payload_ptrs[lane] = expected[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    int rc = dp_b240_builder_build_batch32(&builder, sequences, timestamps,
                                           payload_ptrs, packet_ptrs);
    dp_b240_builder_free(&builder);
    return rc;
}

static void make_garbage_batch(dp_b240_packed_batch32_t *batch,
                               uint32_t seed) {
    uint32_t state = seed * 2654435761u + 12345u;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        for (size_t k = 0; k < DP_PACKET_LEN; ++k) {
            state = state * 1103515245u + 12345u;
            batch->wire[lane][k] = (uint8_t)(state >> 16);
        }
    }
}

/* Corrupts a copy of a valid batch: flips one byte in HMAC A of every
 * other lane, leaving the rest structurally "packet-shaped" but
 * cryptographically invalid -- exercises the masked-reject path under
 * load rather than pure garbage every time. */
static void corrupt_batch(dp_b240_packed_batch32_t *batch) {
    const size_t off_hmac_a = DP_PACKET_LEN - 64u;
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; lane += 2u)
        batch->wire[lane][off_hmac_a] ^= 0xFFu;
}

static void isolation_callback(void *user, void *job_user, size_t worker,
                               size_t session, size_t width, uint32_t mask,
                               const uint8_t out[][DP_B240_PAYLOAD_LEN]) {
    (void)user;
    expectation_t *e = job_user;
    ++e->calls;
    if (worker != e->session % WORKERS || session != e->session ||
        width != e->width || mask != e->mask) e->failed = 1;
    static const uint8_t zero[DP_B240_PAYLOAD_LEN] = {0};
    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) {
        const uint8_t *want = (e->mask & (UINT32_C(1) << i)) ? e->expected[i] : zero;
        if (memcmp(out[i], want, sizeof(zero)) != 0) e->failed = 1;
    }
}

static void check_job(dp_worker_pool_t *pool, size_t session,
                      const dp_b240_packed_batch32_t *batch, size_t width,
                      uint32_t mask, const uint8_t expected[][DP_B240_PAYLOAD_LEN]) {
    expectation_t e = {session, width, mask, expected, 0, 0};
    dp_worker_completion_t done;
    dp_worker_completion_init(&done);
    const size_t count = (size_t)__builtin_popcount(mask);
    dp_worker_submit_result_t submitted = width == DP_B240_BATCH_WIDTH
        ? dp_worker_pool_submit_session(pool, FIRST_ID + session,
                                        batch, &done, &e)
        : dp_worker_pool_submit_partial_index(pool, session, batch, width, &done, &e);
    if (submitted != DP_WORKER_SUBMIT_OK ||
        dp_worker_completion_wait(&done, UINT64_C(2000000000)) != 0 ||
        done.session_index != session || done.accepted != count ||
        done.rejected != width - count || e.calls != 1 || e.failed) {
        fprintf(stderr, "isolation job failed: session=%zu width=%zu\n", session, width);
        /* Join before releasing borrowed inputs, completion or expectation,
         * including when the bounded wait timed out. */
        dp_worker_pool_destroy(pool);
        exit(1);
    }
}

int main(void) {
    dp_worker_session_spec_t specs[SESSIONS] = {0};
    for (size_t i = 0; i < SESSIONS; ++i) {
        make_config(&specs[i].config, i);
        specs[i].owner_worker = i % WORKERS;
    }
    dp_worker_pool_config_t cfg = {
        .worker_count = WORKERS, .session_count = SESSIONS,
        .queue_capacity = 64, .callback = isolation_callback
    };
    dp_worker_pool_t *pool = NULL;
    if (dp_worker_pool_create(&pool, &cfg, specs) != 0) return 1;
    dp_b240_packed_batch32_t batch;
    payloads_t expected;
    size_t cross = 0, stress = 0;
    for (size_t i = 0; i < SESSIONS; ++i) {
        if (build_valid_batch(&specs[i].config, 1, &batch, expected)) goto fail;
        check_job(pool, i, &batch, 32, UINT32_MAX, expected);
    }
    dp_b240_packed_batch32_t cross_batches[SESSIONS];
    payloads_t cross_payloads[SESSIONS];
    for (size_t src = 0; src < SESSIONS; ++src) {
        if (build_valid_batch(&specs[src].config, 33, &cross_batches[src], cross_payloads[src])) goto fail;
        for (size_t dst = 0; dst < SESSIONS; ++dst) {
            if (src == dst) continue;
            check_job(pool, dst, &cross_batches[src], 32, 0, NULL);
            ++cross;
        }
    }
    /* Every session must still be able to commit the range tested above. */
    for (size_t i = 0; i < SESSIONS; ++i) {
        check_job(pool, i, &cross_batches[i], 32, UINT32_MAX, cross_payloads[i]);
        if (i % 2) continue;
        dp_b240_packed_batch32_t replay = cross_batches[i];
        corrupt_batch(&replay);
        for (unsigned iter = 0; iter < STRESS_ITERS; ++iter) {
            if (iter % 2) make_garbage_batch(&batch, iter * 97u + (uint32_t)i);
            check_job(pool, i, iter % 2 ? &batch : &replay, 32, 0, NULL);
            ++stress;
        }
    }
    /* Sessions 0 and 4 share worker 0. Fill all slots before each prefix. */
    for (size_t n = 1; n <= 32; ++n) {
        uint64_t base = 65 + n * 32;
        if (build_valid_batch(&specs[0].config, base, &batch, expected)) goto fail;
        check_job(pool, 0, &batch, 32, UINT32_MAX, expected);
        if (build_valid_batch(&specs[4].config, base, &batch, expected)) goto fail;
        corrupt_batch(&batch);
        uint32_t mask = UINT32_C(0xaaaaaaaa) & (UINT32_MAX >> (32 - n));
        check_job(pool, 4, &batch, n, mask, expected);
        check_job(pool, 4, &batch, n, 0, NULL);
    }
    for (size_t i = 0; i < SESSIONS; ++i) {
        if (build_valid_batch(&specs[i].config, 2000, &batch, expected)) goto fail;
        check_job(pool, i, &batch, 32, UINT32_MAX, expected);
    }
    if (cross != SESSIONS * (SESSIONS - 1) || stress != SESSIONS / 2 * STRESS_ITERS)
        goto fail;
    printf("PASS directed=%zu stress=%zu mixed=32 sessions=%u\n", cross, stress, SESSIONS);
    dp_worker_pool_destroy(pool);
    return 0;
fail:
    dp_worker_pool_destroy(pool);
    return 1;
}
