#include "dp_avx512_transpose.h"
#include "dp_sha256_core.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/*
 * SIGILL-safe opt-in gate for AVX-512BW VPSHUFB based transpose/store paths.
 *
 * CPUID alone is not sufficient on every VM/hypervisor combination: a guest
 * can occasionally expose AVX-512BW while the exact instruction still traps.
 * The first enabled query therefore runs the exact shuffle instruction in a
 * child process. A SIGILL only kills the child and the parent permanently
 * disables this optional fast path. The probe is one-time and process-wide.
 */
static _Atomic int g_opt_in = -1;     /* -1 env/default, 0 disabled, 1 enabled */
static _Atomic int g_probe_state = 0; /* 0 unknown, 1 probing, 2 no, 3 yes */

static int env_opt_in(void) {
    const char *v = getenv("DP_ENABLE_AVX512BW_SHUFFLE");
    if (!v) return 0;
    return strcmp(v, "1") == 0 || strcmp(v, "true") == 0 ||
           strcmp(v, "TRUE") == 0 || strcmp(v, "yes") == 0 ||
           strcmp(v, "YES") == 0;
}

int dp_avx512bw_shuffle_transpose_set_opt_in(int enabled) {
    atomic_store_explicit(&g_opt_in, enabled ? 1 : 0, memory_order_release);
    return 0;
}

__attribute__((target("avx512bw"), noinline))
static int exact_shuffle_probe_impl(void) {
#if defined(__x86_64__) || defined(__i386__)
    _Alignas(64) uint8_t input[64];
    _Alignas(64) uint8_t output[64];
    for (int i = 0; i < 64; ++i) input[i] = (uint8_t)i;
    const __m512i reverse_each_word = _mm512_set4_epi32(
        0x0c0d0e0f, 0x08090a0b, 0x04050607, 0x00010203);
    const __m512i x = _mm512_load_si512((const void *)input);
    const __m512i y = _mm512_shuffle_epi8(x, reverse_each_word);
    _mm512_store_si512((void *)output, y);
    return output[0] == 3 && output[1] == 2 && output[2] == 1 && output[3] == 0;
#else
    return 0;
#endif
}

static int run_exact_probe(void) {
    if (!dp_cpu_has_avx512bw()) return 0;
#if defined(__unix__) || defined(__APPLE__)
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        const int ok = exact_shuffle_probe_impl();
        _exit(ok ? 0 : 2);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
#else
    /* Fail closed on platforms where a process-isolated SIGILL probe is not
     * implemented. The scalar/legacy path remains fully functional. */
    return 0;
#endif
}

int dp_avx512bw_shuffle_transpose_enabled(void) {
    int opt = atomic_load_explicit(&g_opt_in, memory_order_acquire);
    if (opt < 0) opt = env_opt_in();
    if (!opt) return 0;

    int state = atomic_load_explicit(&g_probe_state, memory_order_acquire);
    if (state == 3) return 1;
    if (state == 2) return 0;

    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_probe_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        const int ok = run_exact_probe();
        atomic_store_explicit(&g_probe_state, ok ? 3 : 2,
                              memory_order_release);
        return ok;
    }

    do {
        state = atomic_load_explicit(&g_probe_state, memory_order_acquire);
    } while (state == 1);
    return state == 3;
}
