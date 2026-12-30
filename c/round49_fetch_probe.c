/* Round 49, step 1b: isolate provider/algorithm fetch overhead from raw
 * X25519 keygen cost. Step 1 showed RAND_priv_bytes only gives 1.27x
 * over RAND_bytes under 12 threads -- smaller than the RNG-lock
 * hypothesis alone predicted, so something else contributes meaningfully.
 *
 * dp_handshake_initiator_new() currently does, every single call:
 *   EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL)  <- provider fetch here
 *   EVP_PKEY_keygen_init(pctx)
 *   EVP_PKEY_keygen(pctx, &pkey)                <- RNG pull here
 *   EVP_PKEY_CTX_free(pctx)
 *
 * "cold" below reproduces that exact pattern. "warm" creates ONE
 * EVP_PKEY_CTX per thread outside the timed loop (fetch happens once)
 * and reuses keygen_init+keygen repeatedly. The delta between cold and
 * warm isolates the fetch cost specifically, separate from RNG cost
 * (both variants still pull real randomness on every keygen call).
 */
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define R49B_MAX_THREADS 256

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct {
    double deadline;
    int warm;
    unsigned long long ok;
    unsigned long long fail;
} r49b_arg_t;

static void *cold_worker(void *arg_) {
    r49b_arg_t *a = (r49b_arg_t *)arg_;
    while (now_sec() < a->deadline) {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
        EVP_PKEY *pkey = NULL;
        if (pctx && EVP_PKEY_keygen_init(pctx) > 0 &&
            EVP_PKEY_keygen(pctx, &pkey) > 0) {
            ++a->ok;
            EVP_PKEY_free(pkey);
        } else {
            ++a->fail;
        }
        if (pctx) EVP_PKEY_CTX_free(pctx);
    }
    return NULL;
}

static void *warm_worker(void *arg_) {
    r49b_arg_t *a = (r49b_arg_t *)arg_;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL); /* once */
    if (!pctx) { a->fail = 1; return NULL; }
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        a->fail = 1;
        return NULL;
    }
    while (now_sec() < a->deadline) {
        EVP_PKEY *pkey = NULL;
        if (EVP_PKEY_keygen(pctx, &pkey) > 0) {
            ++a->ok;
            EVP_PKEY_free(pkey);
        } else {
            ++a->fail;
        }
    }
    EVP_PKEY_CTX_free(pctx);
    return NULL;
}

static double run(int threads, int warm, double duration) {
    pthread_t th[R49B_MAX_THREADS];
    r49b_arg_t args[R49B_MAX_THREADS];
    double deadline = now_sec() + duration;
    for (int i = 0; i < threads; ++i) {
        args[i].deadline = deadline;
        args[i].warm = warm;
        args[i].ok = 0;
        args[i].fail = 0;
        pthread_create(&th[i], NULL, warm ? warm_worker : cold_worker,
                       &args[i]);
    }
    unsigned long long total = 0, fails = 0;
    for (int i = 0; i < threads; ++i) {
        pthread_join(th[i], NULL);
        total += args[i].ok;
        fails += args[i].fail;
    }
    if (fails) fprintf(stderr, "  (%llu failures)\n", fails);
    return (double)total / duration;
}

int main(int argc, char **argv) {
    int threads = 12;
    double duration = 3.0;
    if (argc > 1) threads = atoi(argv[1]);
    if (argc > 2) duration = atof(argv[2]);
    if (threads < 1 || threads > R49B_MAX_THREADS) threads = 12;

    printf("=== Round 49 step 1b: cold (new ctx/call, current "
           "dp_handshake.c pattern)\n"
           "    vs warm (ctx created once/thread, reused) X25519 "
           "keygen, %d threads, %.1fs each ===\n\n", threads, duration);

    double cold_rate = run(threads, 0, duration);
    printf("cold (fetch every call): %14.0f keygens/s\n", cold_rate);

    double warm_rate = run(threads, 1, duration);
    printf("warm (fetch once/thread):%14.0f keygens/s\n", warm_rate);

    printf("\nratio (warm/cold): %.2fx\n", warm_rate / cold_rate);
    printf("csv,%d,%.1f,%.1f,%.1f,%.4f\n", threads, duration, cold_rate,
           warm_rate, warm_rate / cold_rate);
    printf("csvhdr,threads,duration_s,cold_keygens_per_sec,"
           "warm_keygens_per_sec,ratio\n");
    return 0;
}
