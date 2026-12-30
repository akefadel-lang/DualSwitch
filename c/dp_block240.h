/* DualSwitch v6 standalone fixed-block transport profile.
 *
 * Round 10 pipeline architecture:
 *   - wire format remains byte-for-byte 338 bytes
 *   - SHA-NI/AVX-512 prefilter remains in the real receive path
 *   - exact bounded replay window remains O(1)
 *   - batch32 receive/build APIs keep packets on one worker
 *   - VAES/VPCLMULQDQ AES-256-GCM MB16 is optional at runtime
 *   - commitment and Pulse A/B stay in AVX-512 SHA state form until wire store
 *   - HMAC A and HMAC B remain independent dual verification checks
 *   - OpenSSL EVP and legacy byte-array signing remain fallback/reference paths
 */
#ifndef DOUBLEPULSE_DP_BLOCK240_H
#define DOUBLEPULSE_DP_BLOCK240_H

#include "dp_fast_verify.h"
#include "dp_fast_verify_batch.h"
#include "dp_gcm_mb.h"
#include "dp_hmac_multibuf.h"
#include "dp_packet.h"
#include "dp_replay_window.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DP_B240_PROFILE_VERSION 1u
#define DP_B240_PAYLOAD_LEN 240u
#define DP_B240_GCM_TAG_LEN 16u
#define DP_B240_AAD_LEN 56u
#define DP_B240_BATCH_WIDTH 32u
#define DP_B240_SUPERBATCH_WIDTH 64u
#define DP_B240_PACKET_SLOT_LEN 384u

/* Cache-friendly in-memory slot. Only wire[0..337] is transmitted; the
 * trailing bytes are local padding so consecutive packets start on a 64-byte
 * boundary. This changes no protocol byte and is optional for callers. */
typedef struct {
    _Alignas(64) uint8_t wire[DP_PACKET_LEN];
    uint8_t padding[DP_B240_PACKET_SLOT_LEN - DP_PACKET_LEN];
} dp_b240_packet_slot_t;

_Static_assert(sizeof(dp_b240_packet_slot_t) == DP_B240_PACKET_SLOT_LEN,
               "Block240 packet slot must remain 384 bytes");

/* Round 12 streaming layout. The outer object is cache-line aligned while the
 * wire packets remain tightly packed at their exact 338-byte stride. This
 * reduces the RX working set by 11.98% compared with 384-byte padded slots. */
typedef struct {
    _Alignas(64) uint8_t wire[DP_B240_BATCH_WIDTH][DP_PACKET_LEN];
} dp_b240_packed_batch32_t;

_Static_assert(sizeof(dp_b240_packed_batch32_t) ==
                   DP_B240_BATCH_WIDTH * DP_PACKET_LEN,
               "Packed batch32 must not contain per-packet padding");

void dp_b240_packed_batch32_bind(
    dp_b240_packed_batch32_t *batch,
    uint8_t *out_packets[DP_B240_BATCH_WIDTH],
    const uint8_t *in_packets[DP_B240_BATCH_WIDTH]);

/* Issues read-prefetch hints for a caller-validated future packed batch.
 * The worker should call this on a queue slot several batches ahead, never on
 * guessed memory. It changes no packet, state or acceptance decision. */
void dp_b240_prefetch_packed32(const dp_b240_packed_batch32_t *batch);

typedef struct {
    uint64_t sender_id;
    uint64_t receiver_id;
    uint64_t session_id;
    uint16_t aad_flags;
    uint8_t nonce_prefix[4];
    uint8_t encryption_key[32];
    uint8_t hmac_key_a[32];
    uint8_t hmac_key_b[32];
} dp_b240_session_config_t;

typedef enum {
    /* AUTO selects VAES/VPCLMUL MB16 when available, otherwise EVP. */
    DP_B240_GCM_AUTO = 0,
    DP_B240_GCM_OPENSSL_EVP,
    DP_B240_GCM_VAES_MB16,
} dp_b240_gcm_backend_t;

typedef enum {
    /* AUTO selects the Round 10 state-to-wire path on AVX-512BW hosts. */
    DP_B240_SIGNATURE_AUTO = 0,
    DP_B240_SIGNATURE_LEGACY_BYTES,
    DP_B240_SIGNATURE_FUSED_AVX512_STATE,
} dp_b240_signature_backend_t;

/* Immutable per-context SIMD capability snapshot. CPUID-only facts and the
 * Round 11 exact-instruction probes are resolved before a builder/receiver is
 * published to its worker. Hot paths consume only these cached facts and never
 * re-read a global dispatch policy for an in-flight context. */
typedef struct {
    uint8_t sha_ni_ready;
    uint8_t avx2_ready;
    uint8_t avx512f_ready;
    uint8_t avx512bw_shuffle_ready;
    uint8_t vaes_vpclmul_mb16_ready;
} dp_b240_dispatch_snapshot_t;

typedef struct {
    dp_b240_session_config_t config;
    uint8_t aad_template[DP_B240_AAD_LEN];
    dp_hmac_key_t hmac_a;
    dp_hmac_key_t hmac_b;
    dp_gcm_mb_key_t gcm_mb;
    dp_b240_gcm_backend_t gcm_backend;
    dp_b240_signature_backend_t signature_backend;
    dp_b240_dispatch_snapshot_t dispatch;
    dp_b240_gcm_backend_t resolved_gcm_backend;
    dp_b240_signature_backend_t resolved_signature_backend;
    int gcm_mb_ready;
    int initialized;
} dp_b240_builder_t;

typedef enum {
    /* Select the widest available backend. The caller may override this after
     * measuring sustained throughput on the deployment host. */
    DP_B240_PREFILTER_AUTO = 0,
    /* Explicit architecture-independent scalar fallback/reference. */
    DP_B240_PREFILTER_SCALAR,
    DP_B240_PREFILTER_SHA_NI,
    DP_B240_PREFILTER_BATCH16,
    DP_B240_PREFILTER_BATCH32,
} dp_b240_prefilter_backend_t;

typedef struct {
    dp_b240_session_config_t config;
    uint8_t aad_template[DP_B240_AAD_LEN];
    dp_fast_verifier_batch_t prefilter;
    dp_replay_window_t replay_window;
    dp_gcm_mb_key_t gcm_mb;
    dp_b240_prefilter_backend_t prefilter_backend;
    dp_b240_gcm_backend_t gcm_backend;
    dp_b240_dispatch_snapshot_t dispatch;
    /* Round 15/17 resolves runtime dispatch once during init/setter calls. The
     * hot receive path reads these worker-local immutable selections without
     * repeating CPUID/probe/atomic-gate resolution for every batch. */
    dp_b240_prefilter_backend_t resolved_prefilter_backend;
    dp_b240_gcm_backend_t resolved_gcm_backend;
    int gcm_mb_ready;
    int initialized;
} dp_b240_receiver_t;

typedef enum {
    DP_B240_RECEIVE_ACCEPTED = 0,
    DP_B240_RECEIVE_BAD_LENGTH,
    DP_B240_RECEIVE_PREFILTER_REJECTED,
    DP_B240_RECEIVE_GCM_FAILED,
    DP_B240_RECEIVE_REPLAY,
    DP_B240_RECEIVE_INTERNAL_ERROR,
} dp_b240_receive_status_t;

typedef struct {
    dp_b240_receive_status_t status;
    dp_verify_outcome_t prefilter_outcome;
    const char *reason;
} dp_b240_receive_result_t;

void dp_b240_build_gcm_nonce(const uint8_t prefix[4],
                             uint64_t sequence,
                             uint8_t out_nonce[12]);

void dp_b240_build_aad(const dp_b240_session_config_t *config,
                       uint64_t sequence,
                       uint64_t timestamp_ms,
                       uint8_t out_aad[DP_B240_AAD_LEN]);

/* Capture the current safe-dispatch policy for a new worker context. The
 * AVX-512BW and VAES/VPCLMUL fields become true only after their exact
 * child-process instruction probes have succeeded. */
int dp_b240_capture_dispatch_snapshot(dp_b240_dispatch_snapshot_t *out);

/* Stateful sender: precomputes HMAC and optional MB16 GCM key states once per
 * session/worker. Scalar builds stay on EVP; batch32 can use MB16. */
int dp_b240_builder_init(dp_b240_builder_t *builder,
                         const dp_b240_session_config_t *config);
void dp_b240_builder_free(dp_b240_builder_t *builder);
int dp_b240_builder_set_gcm_backend(dp_b240_builder_t *builder,
                                    dp_b240_gcm_backend_t backend);
dp_b240_gcm_backend_t dp_b240_builder_get_gcm_backend(
    const dp_b240_builder_t *builder);
int dp_b240_builder_set_signature_backend(
    dp_b240_builder_t *builder,
    dp_b240_signature_backend_t backend);
dp_b240_signature_backend_t dp_b240_builder_get_signature_backend(
    const dp_b240_builder_t *builder);
const char *dp_b240_signature_backend_name(dp_b240_signature_backend_t backend);
int dp_b240_builder_build_packet(
    dp_b240_builder_t *builder,
    uint64_t sequence,
    uint64_t timestamp_ms,
    const uint8_t payload[DP_B240_PAYLOAD_LEN],
    uint8_t out_packet[DP_PACKET_LEN]);

/* Exact 32-packet sender batch. Two 16-lane groups use VAES/VPCLMULQDQ
 * when selected. Round 10 keeps commitment + Pulse A/B in transposed SHA state
 * form and writes A||B directly to the packet; legacy byte arrays remain the
 * byte-identical fallback/reference. */
int dp_b240_builder_build_batch32(
    dp_b240_builder_t *builder,
    const uint64_t sequences[DP_B240_BATCH_WIDTH],
    const uint64_t timestamps_ms[DP_B240_BATCH_WIDTH],
    const uint8_t *const payloads[DP_B240_BATCH_WIDTH],
    uint8_t *const out_packets[DP_B240_BATCH_WIDTH]);

/* Worker-local superbatch scheduler. It preserves the exact batch32 crypto
 * semantics and wire bytes while amortizing caller/scheduler bookkeeping over
 * two consecutive batches. No packet waits for more than 64 lanes: callers may
 * flush a partial queue through the existing batch32/scalar APIs. */
int dp_b240_builder_build_batch64(
    dp_b240_builder_t *builder,
    const uint64_t sequences[DP_B240_SUPERBATCH_WIDTH],
    const uint64_t timestamps_ms[DP_B240_SUPERBATCH_WIDTH],
    const uint8_t *const payloads[DP_B240_SUPERBATCH_WIDTH],
    uint8_t *const out_packets[DP_B240_SUPERBATCH_WIDTH]);

/* Internal pipeline stages for a permanently contained TX scheduler.
 * encrypt_stage16 produces an incomplete packet that MUST NOT be transmitted;
 * sign_stage16 completes commitment + independent HMAC A/B. The full public
 * build APIs remain the preferred interface unless a caller enforces this
 * containment boundary. */
int dp_b240_builder_encrypt_stage16(
    dp_b240_builder_t *builder,
    const uint64_t sequences[16],
    const uint64_t timestamps_ms[16],
    const uint8_t *const payloads[16],
    uint8_t *const out_packets[16]);
int dp_b240_builder_sign_stage16(
    dp_b240_builder_t *builder,
    uint8_t *const packets[16]);

/* Contained two-stage TX hand-off. Stage 1 computes both AES-GCM and the
 * SHA-256 commitment while the ciphertext is still cache-local. Only the
 * transposed 512-byte commitment state needs to be consumed by stage 2; stage
 * 2 writes the independent HMAC A/B fields directly to the final wire slots.
 * Neither API may expose a packet before stage 2 succeeds. */
typedef struct {
    _Alignas(64) uint32_t words[8][16];
} dp_b240_commitment_state16_t;

int dp_b240_builder_encrypt_commit_stage16(
    dp_b240_builder_t *builder,
    const uint64_t sequences[16],
    const uint64_t timestamps_ms[16],
    const uint8_t *const payloads[16],
    uint8_t *const out_packets[16],
    dp_b240_commitment_state16_t *out_commitment);
int dp_b240_builder_sign_commitment_stage16(
    dp_b240_builder_t *builder,
    const dp_b240_commitment_state16_t *commitment,
    uint8_t *const packets[16]);

/* Compatible one-shot builder. Internally caches one stateful builder per
 * thread and session config. */
int dp_b240_build_packet(const dp_b240_session_config_t *config,
                         uint64_t sequence,
                         uint64_t timestamp_ms,
                         const uint8_t payload[DP_B240_PAYLOAD_LEN],
                         uint8_t out_packet[DP_PACKET_LEN]);

int dp_b240_receiver_init(dp_b240_receiver_t *receiver,
                          const dp_b240_session_config_t *config);
void dp_b240_receiver_free(dp_b240_receiver_t *receiver);

int dp_b240_receiver_set_prefilter_backend(
    dp_b240_receiver_t *receiver,
    dp_b240_prefilter_backend_t backend);
dp_b240_prefilter_backend_t dp_b240_receiver_get_prefilter_backend(
    const dp_b240_receiver_t *receiver);
const char *dp_b240_prefilter_backend_name(dp_b240_prefilter_backend_t backend);

typedef struct {
    dp_b240_prefilter_backend_t requested_prefilter_backend;
    dp_b240_prefilter_backend_t resolved_prefilter_backend;
    dp_b240_gcm_backend_t requested_gcm_backend;
    dp_b240_gcm_backend_t resolved_gcm_backend;
    dp_b240_dispatch_snapshot_t dispatch;
    size_t scalar_accepted;
    size_t accelerated_accepted;
    int payload_parity_ok;
    int hmac_a_reject_ok;
    int hmac_b_reject_ok;
    int gcm_reject_ok;
    int replay_reject_ok;
} dp_b240_backend_self_test_result_t;

/* Startup-only differential self-test. Builds one deterministic batch32,
 * verifies it through explicit scalar+EVP and the requested CPU backend, then
 * checks HMAC A, HMAC B, GCM and replay rejection. It touches only temporary
 * contexts and cannot consume production replay state. */
int dp_b240_run_backend_self_test(
    const dp_b240_session_config_t *config,
    dp_b240_prefilter_backend_t prefilter_backend,
    dp_b240_gcm_backend_t gcm_backend,
    dp_b240_backend_self_test_result_t *out_result);

int dp_b240_receiver_set_gcm_backend(dp_b240_receiver_t *receiver,
                                     dp_b240_gcm_backend_t backend);
dp_b240_gcm_backend_t dp_b240_receiver_get_gcm_backend(
    const dp_b240_receiver_t *receiver);
const char *dp_b240_gcm_backend_name(dp_b240_gcm_backend_t backend);

/* Full scalar transaction: SHA-NI prefilter -> EVP AES-GCM -> replay window.
 * Thread-safe replay commit; use the owned batch API for the fastest sharded
 * one-worker-per-session topology. */
dp_b240_receive_result_t dp_b240_receive_packet(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN]);

/* Lock-free replay commit for a receiver permanently owned by one worker. */
dp_b240_receive_result_t dp_b240_receive_packet_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *packet,
    size_t packet_len,
    uint8_t out_payload[DP_B240_PAYLOAD_LEN]);

/* Thread-safe exact-32 batch receive. Round 9 can decrypt two MB16 groups. */
size_t dp_b240_receive_batch32(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH]);

/* Fastest batch receive. No replay mutex: receiver must be owned by exactly
 * one worker thread for its entire lifetime. */
size_t dp_b240_receive_batch32_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_BATCH_WIDTH]);

/* Count-only owned-worker receive for production queues that aggregate error
 * counters per batch instead of materializing 32 detailed status structs. The
 * cryptographic checks and replay commits are identical. Any non-hot case is
 * delegated to the fully diagnostic API, preserving fail-closed behavior. */
size_t dp_b240_receive_batch32_owned_count(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_BATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_BATCH_WIDTH]);

/* Round 15 packed direct receive. The packet batch has the exact 338-byte
 * wire stride and plaintext is one contiguous 32x240 worker-local array.
 * Cryptographic/replay semantics are identical to owned_count(); malformed
 * or unsupported backend cases delegate to the diagnostic implementation. */
size_t dp_b240_receive_packed32_owned_count(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* Round 40 cross-batch scheduling hint. Processes only `packets`;
 * `next_packets` is optional immutable look-ahead data used solely for
 * targeted cache prefetch on the native Batch32/VAES path. It is never
 * authenticated, decrypted or replay-committed by this call. Passing NULL
 * is exactly equivalent to dp_b240_receive_packed32_owned_count(). */
size_t dp_b240_receive_packed32_owned_count_prefetch_next(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    const dp_b240_packed_batch32_t *next_packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* Same scheduling hint as the count variant, returning the post-commit mask. */
uint32_t dp_b240_receive_packed32_owned_mask_prefetch_next(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    const dp_b240_packed_batch32_t *next_packets,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* The low packet_count bits identify accepted lanes after replay commit.
 * For valid non-overlapping buffers, rejected active lanes are cleared.
 * Inactive lanes are untouched. packet_count must be 1..32. */
uint32_t dp_b240_receive_packed_owned_mask_n(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    size_t packet_count,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* Count-only equivalent, with the original optimized full-width path. */
size_t dp_b240_receive_packed_owned_count_n(
    dp_b240_receiver_t *receiver,
    const dp_b240_packed_batch32_t *packets,
    size_t packet_count,
    uint8_t out_payloads[DP_B240_BATCH_WIDTH][DP_B240_PAYLOAD_LEN]);

/* Owned 64-packet receive scheduler. The receiver must remain permanently
 * owned by one worker; replay state is committed in packet order across the
 * first and second batch32 halves. */
size_t dp_b240_receive_batch64_owned(
    dp_b240_receiver_t *receiver,
    const uint8_t *const packets[DP_B240_SUPERBATCH_WIDTH],
    uint8_t *const out_payloads[DP_B240_SUPERBATCH_WIDTH],
    dp_b240_receive_result_t results[DP_B240_SUPERBATCH_WIDTH]);

#ifdef __cplusplus
}
#endif

#endif /* DOUBLEPULSE_DP_BLOCK240_H */
