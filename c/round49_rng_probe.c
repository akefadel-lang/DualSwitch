/* Round 49, step 1: isolated confirmation that RAND_priv_bytes (thread-
 * local CTR-DRBG per OpenSSL 3.x docs) avoids the futex contention that
 * strace showed dominating dp_handshake_initiator_new() under threading
 * (61.5% of wall time in futex, 2 getpid calls per handshake -- the
 * fork-safety check every shared-DRBG consumption performs).
 *
 * This does NOT touch dp_handshake.c. It isolates just the RNG call so
 * the hypothesis is confirmed or refuted before any production code
 * changes. Same 32-byte pull size as an X25519 private key, same
 * threading pattern as the handshake bench.
 */
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define R49_MAX_THREADS 256

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

typedef struct {
    double deadline;
    int use_private;
    unsigned long long ok;
    unsigned long long fail;
} r49_arg_t;

static void *worker(void *arg_) {
    r49_arg_t *a = (r49_arg_t *)arg_;
    uint8_t buf[32];
    while (now_sec() < a->deadline) {
        int rc = a->use_private ? RAND_priv_bytes(buf, sizeof(buf))
                                : RAND_bytes(buf, sizeof(buf));
        if (rc == 1) ++a->ok; else ++a->fail;
    }
    return NULL;
}

static double run(int threads, int use_private, double duration) {
    pthread_t th[R49_MAX_THREADS];
    r49_arg_t args[R49_MAX_THREADS];
    double deadline = now_sec() + duration;
    for (int i = 0; i < threads; ++i) {
        args[i].deadline = deadline;
        args[i].use_private = use_private;
        args[i].ok = 0;
        args[i].fail = 0;
        pthread_create(&th[i], NULL, worker, &args[i]);
    }
    unsigned long long total = 0, fails = 0;
    for (int i = 0; i < threads; ++i) {
        pthread_join(th[i], NULL);
        total += args[i].ok;
        fails += args[i].fail;
    }
    if (fails) fprintf(stderr, "  (%llu RAND failures)\n", fails);
    return (double)total / duration;
}

int main(int argc, char **argv) {
    int threads = 12;
    double duration = 3.0;
    if (argc > 1) threads = atoi(argv[1]);
    if (argc > 2) duration = atof(argv[2]);
    if (threads < 1 || threads > R49_MAX_THREADS) threads = 12;

    printf("=== Round 49 step 1: RAND_bytes vs RAND_priv_bytes, "
           "%d threads, %.1fs each ===\n\n", threads, duration);

    double shared_rate = run(threads, 0, duration);
    printf("RAND_bytes      (shared DRBG):  %14.0f pulls/s\n", shared_rate);

    double priv_rate = run(threads, 1, duration);
    printf("RAND_priv_bytes (thread-local): %14.0f pulls/s\n", priv_rate);

    printf("\nratio (private/shared): %.2fx\n", priv_rate / shared_rate);
    printf("csv,%d,%.1f,%.1f,%.1f,%.4f\n", threads, duration, shared_rate,
           priv_rate, priv_rate / shared_rate);
    printf("csvhdr,threads,duration_s,shared_pulls_per_sec,"
           "private_pulls_per_sec,ratio\n");
    return 0;
}
