#include "dp_replay_window.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>

static void basic_test(void) {
    dp_replay_window_t w;
    assert(dp_replay_window_init(&w, 64) == 0);
    assert(dp_replay_window_commit_owned(&w, 1) == 0);
    assert(dp_replay_window_commit_owned(&w, 1) == 1);
    assert(dp_replay_window_commit_owned(&w, 3) == 0);
    assert(dp_replay_window_commit_owned(&w, 2) == 0);
    assert(dp_replay_window_commit_owned(&w, 2) == 1);
    assert(dp_replay_window_commit_owned(&w, 100) == 0);
    assert(dp_replay_window_commit_owned(&w, 35) == 1); /* 65 behind */
    assert(dp_replay_window_commit_owned(&w, 36) == 1); /* exactly 64 behind is stale */
    dp_replay_window_free(&w);
}


static void batch_owned_test(void) {
    dp_replay_window_t w;
    uint64_t seq[64];
    uint64_t accepted, replay, error;
    assert(dp_replay_window_init(&w, 128) == 0);
    for (size_t i = 0; i < 64; ++i) seq[i] = 1000u + (uint64_t)i;
    assert(dp_replay_window_commit_batch_owned(
               &w, seq, 64, UINT64_MAX, &accepted, &replay, &error) == 0);
    assert(accepted == UINT64_MAX && replay == 0 && error == 0);
    assert(w.highest == 1063u);
    assert(dp_replay_window_commit_batch_owned(
               &w, seq, 64, UINT64_MAX, &accepted, &replay, &error) == 0);
    assert(accepted == 0 && replay == UINT64_MAX && error == 0);

    seq[0] = 2000u;
    seq[1] = 2002u;
    seq[2] = 2001u;
    assert(dp_replay_window_commit_batch_owned(
               &w, seq, 3, UINT64_C(0x7), &accepted, &replay, &error) == 0);
    assert(accepted == UINT64_C(0x7) && replay == 0 && error == 0);
    assert(w.highest == 2002u);
    assert(dp_replay_window_commit_batch_owned(
               &w, seq, 3, UINT64_C(0x5), &accepted, &replay, &error) == 0);
    assert(accepted == 0 && replay == UINT64_C(0x5) && error == 0);
    dp_replay_window_free(&w);
}

typedef struct { dp_replay_window_t *w; int accepted; } thread_arg_t;
static void *race_worker(void *p) {
    thread_arg_t *arg = (thread_arg_t *)p;
    arg->accepted = dp_replay_window_commit(arg->w, 777) == 0;
    return NULL;
}

static void race_test(void) {
    dp_replay_window_t w;
    pthread_t threads[16];
    thread_arg_t args[16];
    int winners = 0;
    assert(dp_replay_window_init(&w, 4096) == 0);
    for (int i = 0; i < 16; ++i) {
        args[i].w = &w; args[i].accepted = 0;
        assert(pthread_create(&threads[i], NULL, race_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 16; ++i) {
        pthread_join(threads[i], NULL);
        winners += args[i].accepted;
    }
    assert(winners == 1);
    dp_replay_window_free(&w);
}

int main(void) {
    basic_test();
    batch_owned_test();
    race_test();
    puts("replay window: PASS");
    return 0;
}
