#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"
#include "dp_sha256_core.h"

#include <stdio.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static int gcm_cpuid_complete_for_test(void) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();
    return __builtin_cpu_supports("aes") &&
           __builtin_cpu_supports("pclmul") &&
           __builtin_cpu_supports("avx512f") &&
           __builtin_cpu_supports("avx512bw") &&
           __builtin_cpu_supports("avx512vl") &&
           __builtin_cpu_supports("vaes") &&
           __builtin_cpu_supports("vpclmulqdq");
#else
    return 0;
#endif
}

static int exercise_enabled_gates(void) {
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);

    const int shuffle = dp_avx512bw_shuffle_transpose_enabled();
    const int gcm = dp_gcm_mb16_available();

    if (!dp_cpu_has_avx512bw() && shuffle) return 11;
    if (!gcm_cpuid_complete_for_test() && gcm) return 12;
    return 0;
}

int main(void) {
    dp_avx512bw_shuffle_transpose_set_opt_in(0);
    dp_gcm_mb16_set_opt_in(0);
    if (dp_avx512bw_shuffle_transpose_enabled() != 0) return 1;
    if (dp_gcm_mb16_available() != 0) return 2;

#if defined(__unix__) || defined(__APPLE__)
    pid_t pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) _exit(exercise_enabled_gates());

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return 4;
    if (!WIFEXITED(status)) {
        fprintf(stderr, "ISA gate child terminated by signal %d\n",
                WIFSIGNALED(status) ? WTERMSIG(status) : -1);
        return 5;
    }
    if (WEXITSTATUS(status) != 0) return 20 + WEXITSTATUS(status);
#else
    if (exercise_enabled_gates() != 0) return 6;
#endif

    puts("Round32 ISA dispatch gate: PASS");
    return 0;
}
