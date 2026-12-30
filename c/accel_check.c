#include "dp_sha256_core.h"
#include "dp_avx512_transpose.h"
#include "dp_gcm_mb.h"
#include <stdio.h>
#include <string.h>

static int has_feature(const char *name) {
#if defined(__x86_64__) || defined(__i386__)
    __builtin_cpu_init();
    if (strcmp(name, "aes") == 0)
        return __builtin_cpu_supports("aes") ? 1 : 0;
    if (strcmp(name, "pclmul") == 0)
        return __builtin_cpu_supports("pclmul") ? 1 : 0;
    if (strcmp(name, "avx512vl") == 0)
        return __builtin_cpu_supports("avx512vl") ? 1 : 0;
    if (strcmp(name, "vaes") == 0)
        return __builtin_cpu_supports("vaes") ? 1 : 0;
    if (strcmp(name, "vpclmulqdq") == 0)
        return __builtin_cpu_supports("vpclmulqdq") ? 1 : 0;
#else
    (void)name;
#endif
    return 0;
}

int main(void) {
    /* Diagnostics should report resolved executable backends, not just
     * individual CPUID bits. VAES/VPCLMUL without the required AVX-512
     * feature set is not sufficient for the zmm MB16 implementation. */
    dp_avx512bw_shuffle_transpose_set_opt_in(1);
    dp_gcm_mb16_set_opt_in(1);

    printf("SHA-NI available: %s\n", dp_cpu_has_sha_ni() ? "yes" : "no");
    printf("AVX2 available: %s\n", dp_cpu_has_avx2() ? "yes" : "no");
    printf("AVX-512F available: %s\n", dp_cpu_has_avx512() ? "yes" : "no");
    printf("AVX-512BW available: %s\n", dp_cpu_has_avx512bw() ? "yes" : "no");
    printf("AVX-512VL available: %s\n", has_feature("avx512vl") ? "yes" : "no");
    printf("AES-NI available: %s\n", has_feature("aes") ? "yes" : "no");
    printf("PCLMULQDQ available: %s\n", has_feature("pclmul") ? "yes" : "no");
    printf("VAES available: %s\n", has_feature("vaes") ? "yes" : "no");
    printf("VPCLMULQDQ available: %s\n", has_feature("vpclmulqdq") ? "yes" : "no");
    printf("AVX-512BW shuffle backend resolved: %s\n",
           dp_avx512bw_shuffle_transpose_enabled() ? "yes" : "no");
    printf("VAES/VPCLMUL MB16 backend resolved: %s\n",
           dp_gcm_mb16_available() ? "yes" : "no");
    printf("single-packet backend: %s\n", dp_sha256_best_single_backend_name());
    printf("batch backend: %s\n", dp_sha256_best_batch_backend_name());
    return 0;
}
