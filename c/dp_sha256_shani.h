/*
 * Single 64-byte block SHA-256 compression using Intel SHA Extensions
 * (SHANI). Follows the documented Intel SHA extensions instruction
 * sequence (SHA256RNDS2/SHA256MSG1/SHA256MSG2).
 *
 * ONLY call this if dp_cpu_has_sha_ni() (dp_sha256_core.h) returned
 * true -- it does not check CPU support itself; calling it on hardware
 * without SHA-NI raises SIGILL. Compiled with a function-level target
 * attribute (see dp_sha256_shani.c) so this translation unit builds
 * fine even though the rest of the project isn't compiled with -msha;
 * only *calling* it needs to be runtime-gated.
 *
 * Validated on real SHA-NI hardware (CPUID.7.0:EBX.SHA present):
 * dp_sha256_compress_shani() matches dp_sha256_compress_scalar() bit-
 * for-bit across the full generated single-block vector set (see the
 * "[sha-ni]" check in test_sha256_core.c, and dp_sha256_shani()'s own
 * multi-block vs-scalar check below). Earlier revisions of this file
 * were written and reviewed on a sandbox without SHA-NI hardware and
 * marked reviewed-but-unexecuted; that caveat no longer applies.
 */
#ifndef DOUBLEPULSE_DP_SHA256_SHANI_H
#define DOUBLEPULSE_DP_SHA256_SHANI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void dp_sha256_compress_shani(uint32_t state[8], const uint8_t block[64]);

/*
 * One-shot SHA-256 over an arbitrary-length buffer, using
 * dp_sha256_compress_shani() for every block instead of the scalar
 * compressor. Same FIPS 180-4 padding/finalization as dp_sha256() in
 * dp_sha256_core.c (that function is the correctness reference this
 * one is tested against) -- only the compression backend differs.
 *
 * Same contract as dp_sha256_compress_shani(): ONLY call this if
 * dp_cpu_has_sha_ni() (dp_sha256_core.h) returned true.
 */
void dp_sha256_shani(const uint8_t *data, size_t len, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_SHA256_SHANI_H */
