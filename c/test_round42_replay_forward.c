#include "dp_replay_window.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t rng_state = UINT64_C(0x8b8b8b8b31415926);

static uint64_t next_random(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(2685821657736338717);
}

static void assert_windows_equal(const dp_replay_window_t *a,
                                 const dp_replay_window_t *b) {
    assert(a->initialized && b->initialized);
    assert(a->size == b->size);
    assert(a->mask == b->mask);
    assert(a->highest == b->highest);
    assert(memcmp(a->slots, b->slots, a->size * sizeof(uint64_t)) == 0);
}

static void reference_batch(dp_replay_window_t *window,
                            const uint64_t *sequences,
                            size_t count,
                            uint64_t active_mask,
                            uint64_t *accepted,
                            uint64_t *replay,
                            uint64_t *error) {
    uint64_t a = 0u, r = 0u, e = 0u;
    for (size_t i = 0u; i < count; ++i) {
        const uint64_t bit = UINT64_C(1) << i;
        int rc;
        if ((active_mask & bit) == 0u) continue;
        rc = dp_replay_window_commit_owned(window, sequences[i]);
        if (rc == 0) a |= bit;
        else if (rc > 0) r |= bit;
        else e |= bit;
    }
    *accepted = a;
    *replay = r;
    *error = e;
}

static void generate_case(unsigned kind,
                          uint64_t highest,
                          size_t count,
                          uint64_t *sequences,
                          uint64_t *active_mask) {
    const uint64_t valid_bits = count == 64u
        ? UINT64_MAX : ((UINT64_C(1) << count) - 1u);
    const uint64_t base = highest + UINT64_C(17);
    *active_mask = valid_bits;

    switch (kind % 8u) {
    case 0u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)i;
        break;
    case 1u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)(i * 3u);
        break;
    case 2u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)((i * 17u) % count);
        break;
    case 3u:
        *active_mask = 0u;
        for (size_t i = 0u; i < count; ++i) {
            sequences[i] = i & 1u ? 0u : base + (uint64_t)(i * 2u);
            if ((i % 3u) != 1u) *active_mask |= UINT64_C(1) << i;
        }
        break;
    case 4u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)i;
        if (count > 3u) sequences[count - 1u] = sequences[1u];
        break;
    case 5u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)i;
        sequences[0] = highest;
        if (count > 1u) sequences[1] = 0u;
        if (count > 2u && highest > 80u) sequences[2] = highest - 80u;
        break;
    case 6u:
        for (size_t i = 0u; i < count; ++i)
            sequences[i] = base + (uint64_t)i;
        if (count > 1u) {
            sequences[0] = base + UINT64_C(256);
            sequences[1] = base;
        }
        break;
    default:
        *active_mask = next_random() & valid_bits;
        if (*active_mask == 0u) *active_mask = 1u;
        for (size_t i = 0u; i < count; ++i) {
            const uint64_t mode = next_random() & 7u;
            if (mode == 0u) sequences[i] = 0u;
            else if (mode == 1u && highest > 96u)
                sequences[i] = highest - (next_random() % 96u);
            else
                sequences[i] = base + (next_random() % 192u);
        }
        break;
    }
}

static void differential_test(void) {
    dp_replay_window_t batch_window;
    dp_replay_window_t reference_window;
    uint64_t sequences[64];

    assert(dp_replay_window_init(&batch_window, 128u) == 0);
    assert(dp_replay_window_init(&reference_window, 128u) == 0);
    for (uint64_t sequence = 1u; sequence <= 300u; sequence += 3u) {
        assert(dp_replay_window_commit_owned(&batch_window, sequence) == 0);
        assert(dp_replay_window_commit_owned(&reference_window, sequence) == 0);
    }

    for (unsigned iteration = 0u; iteration < 40000u; ++iteration) {
        const size_t count = 1u + (size_t)(next_random() % 64u);
        uint64_t active_mask;
        uint64_t ba, br, be, ra, rr, re;
        generate_case(iteration, batch_window.highest, count,
                      sequences, &active_mask);
        assert(dp_replay_window_commit_batch_owned(
                   &batch_window, sequences, count, active_mask,
                   &ba, &br, &be) == 0);
        reference_batch(&reference_window, sequences, count, active_mask,
                        &ra, &rr, &re);
        if (ba != ra || br != rr || be != re) {
            fprintf(stderr,
                    "mask mismatch iter=%u count=%zu active=%016" PRIx64
                    " batch=%016" PRIx64 "/%016" PRIx64 "/%016" PRIx64
                    " ref=%016" PRIx64 "/%016" PRIx64 "/%016" PRIx64
                    "\n",
                    iteration, count, active_mask,
                    ba, br, be, ra, rr, re);
            assert(0);
        }
        assert_windows_equal(&batch_window, &reference_window);
    }
    dp_replay_window_free(&reference_window);
    dp_replay_window_free(&batch_window);
}

static void metrics_test(void) {
    dp_replay_window_t w;
    dp_replay_window_metrics_t m;
    uint64_t seq[32], accepted, replay, error;
    assert(dp_replay_window_init(&w, 64u) == 0);
    dp_replay_window_set_metrics_enabled(&w, 1);

    for (size_t i = 0; i < 32; ++i) seq[i] = 1000u + i;
    assert(dp_replay_window_commit_batch_owned(&w, seq, 32,
        UINT64_C(0xffffffff), &accepted, &replay, &error) == 0);
    for (size_t i = 0; i < 32; ++i) seq[i] = 2000u + i * 2u;
    assert(dp_replay_window_commit_batch_owned(&w, seq, 32,
        UINT64_C(0xffffffff), &accepted, &replay, &error) == 0);
    for (size_t i = 0; i < 32; ++i) seq[i] = 3000u + ((i * 17u) % 32u);
    assert(dp_replay_window_commit_batch_owned(&w, seq, 32,
        UINT64_C(0xffffffff), &accepted, &replay, &error) == 0);
    for (size_t i = 0; i < 32; ++i) seq[i] = 4000u + i;
    seq[31] = seq[2];
    assert(dp_replay_window_commit_batch_owned(&w, seq, 32,
        UINT64_C(0xffffffff), &accepted, &replay, &error) == 0);
    assert(replay == (UINT64_C(1) << 31u));
    seq[0] = w.highest;
    seq[1] = w.highest - 1u;
    assert(dp_replay_window_commit_batch_owned(&w, seq, 2,
        UINT64_C(0x3), &accepted, &replay, &error) == 0);
    assert(replay == UINT64_C(0x3));

    assert(dp_replay_window_get_metrics(&w, &m) == 0);
    assert(m.fast_batch_commits == 2u);
    assert(m.fast_consecutive_batch_commits == 1u);
    assert(m.fast_forward_batch_commits == 1u);
    assert(m.hybrid_batch_commits == 2u);
    assert(m.slow_batch_commits == 1u);
    assert(m.replay_lanes == 3u && m.error_lanes == 0u);
    dp_replay_window_free(&w);
}

int main(void) {
    differential_test();
    metrics_test();
    puts("round42 replay forward hardening: PASS");
    return 0;
}
