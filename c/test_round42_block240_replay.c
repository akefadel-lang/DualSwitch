#include "dp_block240.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void make_config(dp_b240_session_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->sender_id = UINT64_C(0x4200112233445566);
    cfg->receiver_id = UINT64_C(0x4277665544332211);
    cfg->session_id = UINT64_C(0x42abcdef01234567);
    cfg->aad_flags = 0x4201u;
    cfg->nonce_prefix[0] = 0x42u; cfg->nonce_prefix[1] = 0x4au;
    cfg->nonce_prefix[2] = 0x5bu; cfg->nonce_prefix[3] = 0x6cu;
    for (size_t i = 0; i < 32; ++i) {
        cfg->encryption_key[i] = (uint8_t)(0x10u + i);
        cfg->hmac_key_a[i] = (uint8_t)(0x40u + i);
        cfg->hmac_key_b[i] = (uint8_t)(0x80u + i);
    }
}

static int build_batch(dp_b240_builder_t *builder, const uint64_t *sequences,
                       dp_b240_packed_batch32_t *batch,
                       uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN],
                       uint8_t salt) {
    uint64_t timestamps[DP_B240_BATCH_WIDTH];
    const uint8_t *payload_ptrs[DP_B240_BATCH_WIDTH];
    uint8_t *packet_ptrs[DP_B240_BATCH_WIDTH];
    for (size_t lane = 0; lane < DP_B240_BATCH_WIDTH; ++lane) {
        timestamps[lane] = UINT64_C(1700000000000) + sequences[lane] + lane;
        for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i)
            payloads[lane][i] = (uint8_t)(salt + lane * 13u + i * 7u);
        payload_ptrs[lane] = payloads[lane];
        packet_ptrs[lane] = batch->wire[lane];
    }
    return dp_b240_builder_build_batch32(builder, sequences, timestamps,
                                          payload_ptrs, packet_ptrs);
}

static void init_receiver(dp_b240_receiver_t *receiver,
                          const dp_b240_session_config_t *cfg) {
    assert(dp_b240_receiver_init(receiver, cfg) == 0);
    dp_replay_window_set_metrics_enabled(&receiver->replay_window, 1);
}

static void check_metrics(dp_b240_receiver_t *r, uint64_t consecutive,
                          uint64_t forward, uint64_t hybrid, uint64_t slow) {
    dp_replay_window_metrics_t m;
    assert(dp_replay_window_get_metrics(&r->replay_window, &m) == 0);
    assert(m.fast_consecutive_batch_commits == consecutive);
    assert(m.fast_forward_batch_commits == forward);
    assert(m.hybrid_batch_commits == hybrid);
    assert(m.slow_batch_commits == slow);
}

int main(void) {
    dp_b240_session_config_t cfg;
    dp_b240_builder_t builder;
    dp_b240_receiver_t receiver;
    dp_b240_packed_batch32_t batch;
    uint8_t payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint8_t out[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN];
    uint64_t seq[DP_B240_BATCH_WIDTH];
    make_config(&cfg);
    assert(dp_b240_builder_init(&builder, &cfg) == 0);

    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) seq[i] = 1000u + i * 2u;
    assert(build_batch(&builder, seq, &batch, payloads, 0x11u) == 0);
    init_receiver(&receiver, &cfg);
    assert(dp_b240_receive_packed32_owned_count(&receiver, &batch, out) == 32u);
    check_metrics(&receiver, 0, 1, 0, 0);
    dp_b240_receiver_free(&receiver);

    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i)
        seq[i] = 2000u + ((i * 17u) % DP_B240_BATCH_WIDTH);
    assert(build_batch(&builder, seq, &batch, payloads, 0x33u) == 0);
    init_receiver(&receiver, &cfg);
    assert(dp_b240_receive_packed32_owned_count(&receiver, &batch, out) == 32u);
    check_metrics(&receiver, 0, 0, 1, 0);
    dp_b240_receiver_free(&receiver);

    for (size_t i = 0; i < DP_B240_BATCH_WIDTH; ++i) seq[i] = 3000u + i;
    assert(build_batch(&builder, seq, &batch, payloads, 0x55u) == 0);
    memcpy(batch.wire[31], batch.wire[2], DP_PACKET_LEN);
    init_receiver(&receiver, &cfg);
    memset(out, 0xa5, sizeof(out));
    assert(dp_b240_receive_packed32_owned_count(&receiver, &batch, out) == 31u);
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i) assert(out[31][i] == 0u);
    check_metrics(&receiver, 0, 0, 1, 0);
    dp_b240_receiver_free(&receiver);

    seq[0] = 20000u; seq[1] = 10000u;
    for (size_t i = 2; i < DP_B240_BATCH_WIDTH; ++i) seq[i] = 20000u + i;
    assert(build_batch(&builder, seq, &batch, payloads, 0x77u) == 0);
    init_receiver(&receiver, &cfg);
    memset(out, 0xa5, sizeof(out));
    assert(dp_b240_receive_packed32_owned_count(&receiver, &batch, out) == 31u);
    for (size_t i = 0; i < DP_B240_PAYLOAD_LEN; ++i) assert(out[1][i] == 0u);
    check_metrics(&receiver, 0, 0, 1, 0);
    dp_b240_receiver_free(&receiver);

    dp_b240_builder_free(&builder);
    puts("round42 Block240 replay integration: PASS");
    return 0;
}
