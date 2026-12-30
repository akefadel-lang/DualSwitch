/* Round 49: dedicated handshake correctness test. Previously the
 * handshake had no owned test file -- only informal exercise via
 * demo.c and bench_hmac_components.c/bench_handshake_round48.c. This
 * exists specifically so a change to dp_handshake.c's internals (e.g.
 * the RAND_priv_bytes keygen path) can be proven behavior-identical
 * before and after, not just "seems to still work".
 *
 * Covers:
 *   1. Round trip: N independent client/server handshakes, each side's
 *      derived keys must match byte-for-byte (enc_key, hmac_key_a,
 *      hmac_key_b).
 *   2. Uniqueness: across N handshakes, no two derived key sets collide
 *      (a basic sanity check that keys are not being generated
 *      deterministically or reused).
 *   3. Low-order-point guard: an all-zero peer public key must be
 *      rejected by dp_handshake_complete() (classic X25519 low-order
 *      point test vector -- the all-zero point maps to an all-zero
 *      shared secret regardless of the local private key).
 *   4. Public key determinism sanity: dp_handshake_public_bytes() must
 *      return the same 32 bytes if called twice on the same (still
 *      alive) initiator.
 */
#include "dp_handshake.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ROUND_TRIP_COUNT 2000

static int keys_equal(const dp_handshake_keys_t *a,
                      const dp_handshake_keys_t *b) {
    return memcmp(a->enc_key, b->enc_key, 32) == 0 &&
           memcmp(a->hmac_key_a, b->hmac_key_a, 32) == 0 &&
           memcmp(a->hmac_key_b, b->hmac_key_b, 32) == 0;
}

static int test_round_trip_and_uniqueness(void) {
    dp_handshake_keys_t *seen = malloc(sizeof(dp_handshake_keys_t) *
                                       ROUND_TRIP_COUNT);
    if (!seen) { fprintf(stderr, "alloc failed\n"); return 0; }

    int ok = 1;
    int n = 0;
    for (int i = 0; i < ROUND_TRIP_COUNT; ++i) {
        dp_handshake_keys_t client_keys, server_keys;
        if (dp_perform_handshake(&client_keys, &server_keys) != 0) {
            fprintf(stderr, "[round_trip] handshake %d failed\n", i);
            ok = 0;
            break;
        }
        if (!keys_equal(&client_keys, &server_keys)) {
            fprintf(stderr, "[round_trip] handshake %d: client/server "
                    "key mismatch\n", i);
            ok = 0;
            break;
        }
        for (int j = 0; j < n; ++j) {
            if (keys_equal(&client_keys, &seen[j])) {
                fprintf(stderr, "[uniqueness] handshake %d collides "
                        "with earlier handshake %d\n", i, j);
                ok = 0;
                break;
            }
        }
        if (!ok) break;
        seen[n++] = client_keys;
    }

    if (ok) {
        printf("[round_trip+uniqueness] %d/%d handshakes: client/server "
               "keys matched every time, no collisions: PASS\n",
               n, ROUND_TRIP_COUNT);
    }
    free(seen);
    return ok;
}

static int test_low_order_point_rejected(void) {
    dp_handshake_initiator_t *h = dp_handshake_initiator_new();
    if (!h) { fprintf(stderr, "[low_order] initiator_new failed\n"); return 0; }

    uint8_t all_zero_peer[DP_X25519_PUBLIC_LEN];
    memset(all_zero_peer, 0, sizeof(all_zero_peer));

    dp_handshake_keys_t keys;
    memset(&keys, 0xaa, sizeof(keys));
    int rc = dp_handshake_complete(h, all_zero_peer, &keys);
    const dp_handshake_keys_t zero = {0};
    if (memcmp(&keys, &zero, sizeof(keys)) != 0) return 0;
    /* dp_handshake_complete() frees h regardless of outcome (documented
     * single-use contract), so no cleanup call here either way. */
    if (rc == 0) {
        fprintf(stderr, "[low_order] all-zero peer public key was "
                "ACCEPTED -- guard failed\n");
        return 0;
    }
    printf("[low_order_point] all-zero peer public key correctly "
           "rejected: PASS\n");
    return 1;
}

static int test_public_bytes_stable(void) {
    dp_handshake_initiator_t *h = dp_handshake_initiator_new();
    if (!h) { fprintf(stderr, "[public_stable] initiator_new failed\n"); return 0; }

    uint8_t a[DP_X25519_PUBLIC_LEN], b[DP_X25519_PUBLIC_LEN];
    int ok = dp_handshake_public_bytes(h, a) == 0 &&
             dp_handshake_public_bytes(h, b) == 0 &&
             memcmp(a, b, DP_X25519_PUBLIC_LEN) == 0;

    dp_handshake_initiator_free(h);

    if (ok) {
        printf("[public_bytes_stable] repeated public_bytes() calls "
               "return identical 32 bytes: PASS\n");
    } else {
        fprintf(stderr, "[public_stable] public key bytes changed "
                "between calls\n");
    }
    return ok;
}

int main(void) {
    printf("=== Round 49: dp_handshake.c correctness test ===\n");
    int ok = 1;
    ok &= test_low_order_point_rejected();
    ok &= test_public_bytes_stable();
    ok &= test_round_trip_and_uniqueness();

    if (ok) {
        printf("\n==== ALL EXECUTED TESTS PASSED ====\n");
        return 0;
    }
    printf("\n==== TEST FAILURE ====\n");
    return 1;
}
