/* Concurrency correctness test: DualSwitch C port.
 *
 * N_THREADS threads race to prefilter and post-authentication-commit the SAME valid packet concurrently,
 * repeated N_ROUNDS times. Correct behavior: every prefilter may validate, but exactly 1 replay commit succeeds per
 * round, rest REPLAY. Uses pthread_barrier_t to line every thread up
 * before releasing them together, maximizing the chance of hitting the
 * race window if one exists. (pthread_barrier_t is POSIX but notably
 * missing on macOS/libc++ -- this file is Linux/glibc-targeted, same
 * as the rest of the C port's assumptions per the top-level README.)
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include "dp_packet.h"
#include "dp_engine.h"
#include "dp_fast_verify.h"
#include "dp_handshake.h"

#ifndef N_THREADS
#define N_THREADS 64
#endif
#ifndef N_ROUNDS
#define N_ROUNDS 200
#endif

typedef struct {
    dp_fast_verifier_t *fv;
    const uint8_t *pkt;
    pthread_barrier_t *barrier;
    pthread_mutex_t *count_lock;
    int *accepted_count;
} race_arg_t;

static void *race_worker(void *arg_) {
    race_arg_t *arg = (race_arg_t *)arg_;
    pthread_barrier_wait(arg->barrier);
    uint64_t out_nonce = 0;
    dp_verify_outcome_t outcome = dp_fast_verify_packet(arg->fv, arg->pkt, DP_PACKET_LEN, &out_nonce);
    if (outcome == DP_VERIFY_PREFILTER_VALID &&
        dp_fast_verifier_commit_nonce(arg->fv, out_nonce) == 0) {
        pthread_mutex_lock(arg->count_lock);
        (*arg->accepted_count)++;
        pthread_mutex_unlock(arg->count_lock);
    }
    return NULL;
}

int main(void) {
    printf("=== Race test (C): %d threads x %d rounds, same packet each round ===\n",
           N_THREADS, N_ROUNDS);

    dp_handshake_keys_t client_keys, server_keys;
    dp_perform_handshake(&client_keys, &server_keys);

    dp_engine_t engine;
    dp_engine_init(&engine);
    const char *password = "race-test-payload";
    const char *aad = "aad";

    int failures = 0;
    for (int round = 0; round < N_ROUNDS; round++) {
        uint64_t nonce = dp_engine_challenge(&engine);
        uint8_t ciphertext[DP_CIPHERTEXT_FIELD_LEN];
        size_t ciphertext_len = 0;
        uint8_t pkt[DP_PACKET_LEN];
        dp_engine_build(nonce, (const uint8_t *)password, strlen(password),
                         (const uint8_t *)aad, strlen(aad),
                         client_keys.enc_key, client_keys.hmac_key_a, 32, client_keys.hmac_key_b, 32,
                         ciphertext, &ciphertext_len, pkt);

        dp_fast_verifier_t *fv = dp_fast_verifier_new(server_keys.hmac_key_a, 32, server_keys.hmac_key_b, 32);

        pthread_barrier_t barrier;
        pthread_barrier_init(&barrier, NULL, N_THREADS);
        pthread_mutex_t count_lock;
        pthread_mutex_init(&count_lock, NULL);
        int accepted_count = 0;

        pthread_t threads[N_THREADS];
        race_arg_t args[N_THREADS];
        for (int i = 0; i < N_THREADS; i++) {
            args[i].fv = fv;
            args[i].pkt = pkt;
            args[i].barrier = &barrier;
            args[i].count_lock = &count_lock;
            args[i].accepted_count = &accepted_count;
            pthread_create(&threads[i], NULL, race_worker, &args[i]);
        }
        for (int i = 0; i < N_THREADS; i++) pthread_join(threads[i], NULL);

        if (accepted_count != 1) {
            printf("  round %d: %d threads committed the nonce (expected exactly 1)\n", round, accepted_count);
            failures++;
        }

        pthread_barrier_destroy(&barrier);
        pthread_mutex_destroy(&count_lock);
        dp_fast_verifier_free(fv);
    }

    printf("\n%d/%d rounds correct (exactly 1 final nonce commit)\n",
           N_ROUNDS - failures, N_ROUNDS);
    dp_engine_free(&engine);
    if (failures == 0) {
        printf("PASS\n");
        return 0;
    } else {
        printf("FAIL: post-authentication replay commit is racy\n");
        return 1;
    }
}
