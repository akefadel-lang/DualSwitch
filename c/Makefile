
# DualSwitch C port - build with `make`
#
# Requires OpenSSL 3.x development headers/libs (uses EVP_KDF / HKDF /
# X25519 EVP_PKEY APIs added in OpenSSL 3.0, plus the legacy-but-still-
# functional HMAC_CTX API for the fast-verify precomputed-context path).
#
#   Debian/Ubuntu: sudo apt install libssl-dev
#   macOS (Homebrew): brew install openssl@3
#                      then: make OPENSSL_PREFIX=$(brew --prefix openssl@3)

CC ?= cc
AR ?= ar
ARCH ?= $(shell uname -m)
CFLAGS ?= -std=c11 -O3 -flto -Wall -Wextra -Wno-deprecated-declarations -pthread
LDLIBS = -lcrypto -lpthread -lm

# Target-first portable build. These objects use a deliberately narrow C11
# baseline and are separate from historical .o files, so caller-wide ISA flags
# such as -march=native cannot accidentally leak into the portable archive.
PORTABLE_CALLER_CFLAGS = $(filter -O% -g -fsanitize=% -fno-omit-frame-pointer -Werror,$(CFLAGS))
PORTABLE_CFLAGS = -std=c11 $(PORTABLE_CALLER_CFLAGS) -Wall -Wextra -Wpedantic -DDP_PORTABLE_BUILD=1
PORTABLE_OBJS = dp_sha256_core.portable.o portable/dp_portable_verify.portable.o runtime/single/dp_single_runtime.portable.o
PORTABLE_LIB = libdoublepulse_portable.a
PORTABLE_TEST = test_portable_verify
PORTABLE_DIFFERENTIAL_TEST = test_portable_differential
PORTABLE_BENCH = bench_target_verify
PORTABLE_REPLAY_BENCH = bench_target_replay
PORTABLE_SCALE_BENCH = bench_target_scale
CPU_STANDARD_RECEIVER_BENCH = bench_cpu_standard_receiver
CPU_STANDARD_SCALE_BENCH = bench_cpu_standard_scale

ifneq ($(filter x86_64 amd64 i386 i686,$(ARCH)),)
SUPPORTED_ACCEL_TARGETS = cpu-standard
else
SUPPORTED_ACCEL_TARGETS =
endif

ifdef OPENSSL_PREFIX
CFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

SRCS = dp_packet.c dp_crypto.c dp_nonce_set.c dp_fast_verify.c dp_handshake.c dp_bloom.c dp_engine.c dp_replay_window.c dp_gcm_mb.c dp_block240.c
OBJS = $(SRCS:.c=.o)

# Multi-buffer SHA-256/HMAC module (dp_sha256_core/shani/avx2,
# dp_hmac_multibuf, dp_fast_verify_batch): entirely OpenSSL-free, built
# from FIPS 180-4 first principles + SHA-NI/AVX2 intrinsics instead.
# CORE_OBJS has no OpenSSL or dp_nonce_set dependency; BATCH_OBJS adds
# dp_fast_verify_batch.c, which does depend on dp_nonce_set.c (no
# OpenSSL either, just pthread). Kept separate from SRCS/OBJS above so
# targets that don't need dp_nonce_set (e.g. test_sha256_core) don't
# pull in an unused link dependency.
CORE_OBJS = dp_sha256_core.o dp_sha256_shani.o dp_sha256_avx2.o dp_sha256_avx512.o dp_sha256_multiblock.o dp_hmac_multibuf.o dp_avx512_transpose.o
BATCH_OBJS = dp_fast_verify_batch.o dp_nonce_set.o
BLOCK240_ACCEL_OBJS = $(CORE_OBJS) dp_fast_verify_batch.o
RUNTIME_OBJS = dp_packet_pool.o dp_prefilter_stream.o dp_prefilter_cache.o
WORKER_RUNTIME_OBJS = dp_worker_runtime.o
DOMAIN_RUNTIME_OBJS = dp_host_health.o dp_domain_runtime.o
CPU_GATEWAY_OBJS = dp_overflow_lane.o dp_cpu_gateway.o

# dp_sha256_shani.o is compiled with its own narrow, explicit ISA flags
# (sha+sse4.1 only) instead of the project-wide $(CFLAGS), regardless of
# what -march the caller passes for the rest of the build (e.g.
# -march=native, needed for the AVX-512 files here). Reason: on a CPU
# that has both SHA-NI and AVX-512VL, compiling dp_sha256_compress_shani
# under a broader AVX-512 baseline lets the compiler mix EVEX-encoded
# loads/shuffles with the legacy-SSE-encoded SHA256RNDS2/MSG1/MSG2
# instructions in the same function. That mixing forces a real,
# measured, order-of-magnitude slowdown from the CPU repeatedly saving/
# merging upper-register state on every SSE/EVEX boundary -- exactly
# backwards from what SHA-NI is for. This mirrors how production crypto
# libraries (OpenSSL, BoringSSL) isolate their SHA-NI/AES-NI code into
# separately-flagged translation units for the same reason, rather than
# relying on a function-level target attribute inside a broadly-flagged
# file. Verify with `objdump -d dp_sha256_shani.o | grep -c '\s62\s'`
# after building -- it should be 0 (no EVEX-prefixed instructions).
# Preserve optimization/debug/sanitizer instrumentation requested by the caller
# while deliberately excluding broad ISA flags such as -march=native.
SHANI_CALLER_CFLAGS = $(filter -O% -g -fsanitize=% -fno-omit-frame-pointer -pthread -Werror,$(CFLAGS))
SHANI_CFLAGS = -std=c11 $(SHANI_CALLER_CFLAGS) -msha -msse4.1 -Wall -Wextra -Wno-deprecated-declarations

dp_sha256_avx512.o: dp_sha256_avx512.c dp_sha256_avx512.h dp_sha256_core.h dp_avx512_transpose.h
dp_avx512_transpose.o: dp_avx512_transpose.c dp_avx512_transpose.h dp_sha256_core.h
dp_fast_verify_batch.o: dp_fast_verify_batch.c dp_fast_verify_batch.h dp_sha256_core.h dp_hmac_multibuf.h dp_avx512_transpose.h
dp_worker_runtime.o: dp_worker_runtime.c dp_worker_runtime.h dp_block240.h
dp_host_health.o: dp_host_health.c dp_host_health.h
dp_domain_runtime.o: dp_domain_runtime.c dp_domain_runtime.h dp_worker_runtime.h dp_host_health.h
test_worker_runtime_round18.o: test_worker_runtime_round18.c dp_worker_runtime.h
bench_worker_runtime_round18.o: bench_worker_runtime_round18.c dp_worker_runtime.h
test_domain_runtime_round25.o: test_domain_runtime_round25.c dp_domain_runtime.h
bench_domain_runtime_round25.o: bench_domain_runtime_round25.c dp_domain_runtime.h
test_domain_runtime_round26.o: test_domain_runtime_round26.c dp_domain_runtime.h
bench_domain_runtime_round26.o: bench_domain_runtime_round26.c dp_domain_runtime.h
test_domain_runtime_round27.o: test_domain_runtime_round27.c dp_domain_runtime.h
bench_domain_runtime_round27.o: bench_domain_runtime_round27.c dp_domain_runtime.h
bench_admission_round27.o: bench_admission_round27.c dp_domain_runtime.h
test_domain_runtime_round28.o: test_domain_runtime_round28.c dp_domain_runtime.h dp_host_health.h
bench_domain_runtime_round28.o: bench_domain_runtime_round28.c dp_domain_runtime.h dp_host_health.h
dp_cpu_gateway.o: dp_cpu_gateway.c dp_cpu_gateway.h dp_domain_runtime.h dp_overflow_lane.h
test_cpu_gateway_round29.o: test_cpu_gateway_round29.c dp_cpu_gateway.h
test_runtime_sync_round30.o: test_runtime_sync_round30.c dp_cpu_gateway.h
test_dynamic_receive_round31.o: test_dynamic_receive_round31.c dp_block240.h
test_dynamic_gateway_round31.o: test_dynamic_gateway_round31.c dp_cpu_gateway.h
test_dynamic_multiworker_round31.o: test_dynamic_multiworker_round31.c dp_cpu_gateway.h
test_isa_dispatch_round32.o: test_isa_dispatch_round32.c dp_gcm_mb.h dp_avx512_transpose.h dp_sha256_core.h
bench_dynamic_receive_round31.o: bench_dynamic_receive_round31.c dp_block240.h
bench_cpu_gateway_round29.o: bench_cpu_gateway_round29.c dp_cpu_gateway.h
bench_gateway_scale_round33.o: bench_gateway_scale_round33.c dp_cpu_gateway.h
bench_gateway_scale_round35.o: bench_gateway_scale_round35.c dp_cpu_gateway.h
bench_cpu_processing_round38.o: bench_cpu_processing_round38.c dp_worker_runtime.h
bench_round39_timing_balance.o: bench_round39_timing_balance.c dp_block240.h
bench_round39_schedule_ab.o: bench_round39_schedule_ab.c dp_block240.h
test_block240_round34.o: test_block240_round34.c dp_block240.h

dp_sha256_shani.o: dp_sha256_shani.c dp_sha256_shani.h
	$(CC) $(SHANI_CFLAGS) -c -o $@ $<

test_round37_native_evp_mixed.o: test_round37_native_evp_mixed.c dp_block240.h
test_round39_half_pipeline.o: test_round39_half_pipeline.c dp_block240.h dp_avx512_transpose.h dp_gcm_mb.h
test_round40_cross_batch_pipeline.o: test_round40_cross_batch_pipeline.c dp_block240.h dp_avx512_transpose.h dp_gcm_mb.h
bench_round40_cross_batch_ab.o: bench_round40_cross_batch_ab.c dp_block240.h dp_avx512_transpose.h dp_gcm_mb.h
test_round40_worker_lifecycle.o: test_round40_worker_lifecycle.c dp_worker_runtime.h

.PHONY: all all-supported legacy-all portable portable-test portable-audit portable-bench portable-scale-bench target-first-test cpu-standard cpu-standard-test cpu-standard-bench cpu-standard-scale-bench cpu-standard-report x86 gateway-build clean multibuf round9-test round9-bench round10-test round10-bench round11-test round11-bench round12-test round12-bench round15-test round15-bench round15-autotune round16-test round16-bench round16-autotune round17-test round17-bench round18-test round18-bench round21-test round21-bench round24-test round25-test round25-bench round25-autotune round26-test round26-bench round26-autotune round27-test round27-bench round27-calibrate round28-test round28-tools-test round28-bench round28-calibrate round29-test round29-bench round30-test round30-release-test round31-test round31-bench round31-release-test round32-source-test round32-release-test round33-source-test round33-test round33-bench round33-native-bench round34-source-test round34-test round34-bench round35-source-test round35-test round35-bench round36-source-test round36-test round36-bench round36-numa-bench round37-source-test round37-test round37-bench round38-source-test round38-test round38-bench round39-source-test round39-test round39-bench round40-source-test round40-test round40-bench round42-source-test round42-test round42-bench

# The default build now means "everything supported by this architecture",
# with the portable target always present. Historical exhaustive benchmark
# compilation remains available explicitly as legacy-all.
all: all-supported
all-supported: portable $(SUPPORTED_ACCEL_TARGETS)

legacy-all: accel_check demo bench interop bench_concurrent race_test bench_hmac_components test_sha256_core test_hmac_multibuf test_batch_verify test_multiblock test_block240_fastpath test_packet_pool test_prefilter_stream test_prefilter_cache bench_multibuf bench_multibuf_concurrent bench_prefilter_stage bench_prefilter_backends bench_prefilter_cache bench_hot_batch32 test_replay_window test_block240_profile test_block240_batch test_block240_round9 test_gcm_mb bench_gcm_round9 test_overflow_lane bench_overflow_lane bench_full_pipeline bench_pipeline_round8 bench_pipeline_round9 test_block240_round10 bench_pipeline_round10 bench_builder_round10 bench_signature_round10 test_block240_round11 bench_pipeline_round11 bench_tx_stage_pipeline_round11 bench_tx_commit_pipeline_round11 test_block240_round12 test_block240_round12_b16 bench_pipeline_round12 test_block240_round15 test_block240_round17 test_block240_round21 bench_pipeline_round16 bench_round21_reject_path

# Round 9 focused validation and performance entry points.
round9-test: accel_check test_sha256_core test_hmac_multibuf test_batch_verify \
             test_multiblock test_block240_fastpath test_replay_window \
             test_block240_profile test_block240_batch test_block240_round9 \
             test_gcm_mb race_test
	./accel_check
	./test_sha256_core
	./test_hmac_multibuf
	./test_batch_verify
	./test_multiblock
	./test_block240_fastpath
	./test_replay_window
	./test_block240_profile
	./test_block240_batch
	./test_block240_round9
	./test_gcm_mb
	./race_test 200

round9-bench: bench_gcm_round9 bench_pipeline_round9

# Round 10 focused validation and performance entry points.
round10-test: accel_check test_sha256_core test_hmac_multibuf test_batch_verify \
              test_multiblock test_block240_fastpath test_replay_window \
              test_block240_profile test_block240_batch test_block240_round9 \
              test_block240_round10 test_gcm_mb race_test
	./accel_check
	./test_sha256_core
	./test_hmac_multibuf
	./test_batch_verify
	./test_multiblock
	./test_block240_fastpath
	./test_replay_window
	./test_block240_profile
	./test_block240_batch
	./test_block240_round9
	./test_block240_round10
	./test_gcm_mb
	./race_test 200

round10-bench: bench_signature_round10 bench_builder_round10 bench_pipeline_round10


# Round 11 safety gate, batch64 scheduler and split endpoint benchmarks.
round11-test: round10-test test_block240_round11
	DP_ENABLE_VAES_MB16=1 ./test_gcm_mb
	DP_ENABLE_VAES_MB16=1 ./test_block240_round9
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round10
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round11

round11-bench: bench_pipeline_round11

# OpenSSL-free subset -- builds/runs even without libssl-dev (e.g. this
# sandbox pass, which has no network access to install it). `make all`
# needs libssl-dev for demo/bench/interop/bench_concurrent/race_test;
# this target only needs a C compiler and pthreads.

# Round 12 incremental RX hot-path validation and paired benchmark.
round12-test: round11-test test_block240_round12 test_block240_round12_b16
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round12
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round12_b16

round12-bench: bench_pipeline_round12

# Round 15 packed direct RX and one-time backend resolution.
round15-test: round12-test test_block240_round15
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round15

round15-bench: bench_pipeline_round15 bench_round15_stream_components

round15-autotune: bench_pipeline_round15
	python3 ./autotune_round15.py --binary ./bench_pipeline_round15 --workers $${WORKERS:-6} --batches $${BATCHES:-8192} --repeats $${REPEATS:-9}

# Round 16 sustained host tuning. This does not alter wire or crypto semantics;
# it selects the most stable validated backend/memory profile by p20 + median.
round16-test: round15-test
	python3 -m py_compile ./autotune_round16.py

round16-bench: bench_pipeline_round16

round16-autotune: bench_pipeline_round16
	python3 ./autotune_round16.py --binary ./bench_pipeline_round16 --workers $${WORKERS:-6} --batches $${BATCHES:-8192} --repeats $${REPEATS:-9} --output $${OUTPUT:-round16_autotune.csv} --summary-output $${SUMMARY_OUTPUT:-round16_autotune_summary.csv}

# Round 17: Round 11 exact-probe safe dispatch fused with Round 16 sustained paths.
round17-test: round16-test test_block240_round17
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round17

round17-bench: bench_pipeline_round16

# Round 21 compact batch32 SHA/HMAC integration and masked reject lanes.
round21-test: round17-test test_block240_round21
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_block240_round21

round21-bench: bench_round15_stream_components bench_pipeline_round16 bench_round21_reject_path

# Round 24 benchmark regression: bench_full_pipeline must complete the shared
# single-session sweep without falsely classifying authentic packets as stale.
# The benchmark keeps the production 4096-entry replay window and bounds
# shared-session reordering in replay-window-sized epochs.
round24-test: round21-test bench_full_pipeline
	./bench_full_pipeline

# Round 18 worker-local session/replay runtime, retained as the low-level
# single-worker pool used by Round 25.
round18-test: round17-test test_worker_runtime_round18
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_worker_runtime_round18

round18-bench: bench_worker_runtime_round18

# Round 25: memory-domain sharding, immutable session affinity and
# worker-local ingress/completion rings.
round25-test: round24-test test_worker_runtime_round18 test_domain_runtime_round25
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_worker_runtime_round18
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_domain_runtime_round25

round25-bench: bench_domain_runtime_round25

round25-autotune: bench_domain_runtime_round25
	python3 ./autotune_round25.py --binary ./bench_domain_runtime_round25 --batches $${BATCHES:-2048} --repeats $${REPEATS:-7} --output $${OUTPUT:-round25_autotune.csv} --summary-output $${SUMMARY_OUTPUT:-round25_autotune_summary.csv}

# Round 26: synchronized start, weighted session placement, jitter telemetry,
# overload admission and domain resource-capacity snapshots.
round26-test: round25-test test_domain_runtime_round26
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_domain_runtime_round26

round26-bench: bench_domain_runtime_round26

round26-autotune: bench_domain_runtime_round26
	python3 ./autotune_round26.py --binary ./bench_domain_runtime_round26 --base-batches $${BATCHES:-128} --repeats $${REPEATS:-7} --output $${OUTPUT:-round26_autotune.csv} --summary-output $${SUMMARY_OUTPUT:-round26_autotune_summary.csv}


# Round 27: explicit CPU semantics, work-aware predictive admission, optional
# NUMA binding and replay-jitter instrumentation.
round27-test: round26-test test_domain_runtime_round27
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_domain_runtime_round27

round27-bench: bench_domain_runtime_round27 bench_admission_round27

round27-calibrate: bench_domain_runtime_round27
	python3 ./calibrate_round27_capacity.py --binary ./bench_domain_runtime_round27 --cpus $${CPUS:-0} --batches $${BATCHES:-1024} --repeats $${REPEATS:-7} --output $${OUTPUT:-round27_capacity_profile.csv}

# Round 28: rolling host-health observer and health-aware predictive admission.
round28-tools-test:
	python3 -m py_compile ../tools/validate_round28_result.py ../tools/validate_capacity_profile.py ../tools/soak_round28.py ../tools/analyze_round28_soak.py ./calibrate_round28_capacity.py ../interop/run_4x4.py
	python3 ../tools/validate_round28_result.py ../validation/round28/policy/valid_example.json
	! python3 ../tools/validate_round28_result.py ../validation/round28/policy/invalid_short_ab_example.json
	../tools/capture_host_fingerprint.sh >/dev/null

round28-test: round27-test test_domain_runtime_round28 round28-tools-test
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./test_domain_runtime_round28

round28-bench: bench_domain_runtime_round28

round28-calibrate: bench_domain_runtime_round28
	python3 ./calibrate_round28_capacity.py --binary ./bench_domain_runtime_round28 --cpus $${CPUS:-0} --batches $${BATCHES:-4096} --repeats $${REPEATS:-20} --output $${OUTPUT:-round28_capacity_profile.csv} --profile-output $${PROFILE_OUTPUT:-round28_capacity_profile.json}

# Round 29 composes the official CPU-accelerated Batch32/VAES receiver with
# immutable session ownership, NUMA/domain routing, predictive admission and
# bounded ordered overflow/reinject. Wire/crypto/interop remain unchanged.
round29-test: cpu-standard-test test_overflow_lane test_cpu_gateway_round29
	./test_overflow_lane
	./test_cpu_gateway_round29

round29-bench: round29-test bench_cpu_gateway_round29
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./bench_cpu_gateway_round29 $${WORKERS:-4} $${BATCHES:-1024}

round30-test: round29-test test_runtime_sync_round30
	./test_runtime_sync_round30

round30-release-test:
	cd .. && python3 tools/run_round30_release_gate.py

# Round 31 adds exact-prefix full receive and a deadline-driven dynamic
# Batch1/4/8/16/32 coalescer while preserving the Round 30 runtime guards.
round32-source-test:
	python3 ../tools/check_release_sources_round32.py ..

round31-test: round30-test round32-source-test test_dynamic_receive_round31 test_dynamic_gateway_round31 test_dynamic_multiworker_round31
	./test_dynamic_receive_round31
	./test_dynamic_gateway_round31
	./test_dynamic_multiworker_round31

round31-bench: round31-test bench_dynamic_receive_round31
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./bench_dynamic_receive_round31 $${GROUPS:-8192} $${REPEATS:-5}

round31-release-test:
	cd .. && python3 tools/run_round31_release_gate.py

round32-release-test:
	cd .. && python3 tools/run_round32_release_gate.py

# Round 33 adds a measurement-only full-gateway scaling gate. It uses AUTO
# dispatch and records the resolved backend; it does not change wire/crypto.
round33-source-test:
	python3 ../tools/check_release_sources_round33.py ..

round33-test: round31-test round33-source-test bench_gateway_scale_round33
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./bench_gateway_scale_round33 1 8 | grep -q '^ROUND33_GATEWAY_JSON '

round33-bench: round33-test
	python3 ../tools/run_round33_gateway_scale.py --root .. --workers $${WORKERS:-1,2,4,6,8} --batches $${BATCHES:-2048} --repeats $${REPEATS:-9} --warmups $${WARMUPS:-1} --order interleaved --settle-ms $${SETTLE_MS:-100} --output $${OUTPUT:-validation/round33/gateway_scale.json}

# Acceptance-grade entry point for a native AVX-512F/BW/VL + VAES/VPCLMUL
# host. It fails closed if even one worker resolves to a fallback backend.
round33-native-bench: round33-test
	python3 ../tools/run_round33_gateway_scale.py --root .. --workers $${WORKERS:-1,2,4,6,8,12,16} --batches $${BATCHES:-4096} --repeats $${REPEATS:-9} --warmups $${WARMUPS:-1} --order interleaved --settle-ms $${SETTLE_MS:-100} --require-native-avx512 --output $${OUTPUT:-validation/round33/gateway_scale_native_avx512.json}

# Round 34: exact-32 full-receiver hot path. The OpenSSL fallback remains
# fail-closed but no longer materializes diagnostic results or commits replay
# state one packet at a time in the count-only production API.
round34-source-test:
	python3 ../tools/check_release_sources_round34.py ..

round34-test: round33-test round34-source-test test_block240_round34
	./test_block240_round34

round34-bench: round34-test bench_cpu_standard_receiver bench_gateway_scale_round33
	python3 ../tools/run_round34_receiver_bench.py --root .. --single-packets $${SINGLE_PACKETS:-8192} --batches $${BATCHES:-4096} --repeats $${REPEATS:-9} --warmups $${WARMUPS:-1} --settle-ms $${SETTLE_MS:-100} --output $${RECEIVER_OUTPUT:-validation/round34/direct_receiver.json}
	python3 ../tools/run_round33_gateway_scale.py --root .. --workers $${WORKERS:-1} --batches $${GATEWAY_BATCHES:-2048} --repeats $${REPEATS:-9} --warmups $${WARMUPS:-1} --order interleaved --settle-ms $${SETTLE_MS:-100} --output $${GATEWAY_OUTPUT:-validation/round34/gateway_scale.json}

# Round 35: correct finite-run shutdown ordering and stable 1-16 worker scale.
round35-source-test:
	python3 ../tools/check_release_sources_round35.py ..

round35-test: round34-test round35-source-test bench_gateway_scale_round35
	DP_ENABLE_AVX512BW_SHUFFLE=1 DP_ENABLE_VAES_MB16=1 ./bench_gateway_scale_round35 4 64 1 0 | grep -q '^ROUND35_GATEWAY_JSON '

round35-bench: round35-test
	python3 ../tools/run_round35_gateway_scale.py --root .. --workers $${WORKERS:-1,2,4,6,8,12,16} --batches $${BATCHES:-1024} --prefetch $${PREFETCH:-1} --domain-size 0 --repeats $${REPEATS:-5} --warmups $${WARMUPS:-0} --timeout $${TIMEOUT:-120} --settle-ms $${SETTLE_MS:-100} --output $${OUTPUT:-validation/round35/gateway_scale.json}

# Round 36: 16-56 worker locality-domain/NUMA acceptance framework.
round36-source-test:
	python3 ../tools/check_release_sources_round36.py ..

round36-test: round35-test round36-source-test test_worker_drain_exit_round36
	./test_worker_drain_exit_round36
	python3 ../tools/run_round36_domain_scale.py --root .. --workers 16 --batches 64 --domain-size 4 --repeats 1 --warmups 0 --settle-ms 0 --output validation/round36/contract.json

round36-bench: round36-test
	python3 ../tools/run_round36_domain_scale.py --root .. --workers $${WORKERS:-16,24,32,40,48,56} --batches $${BATCHES:-512} --domain-size $${DOMAIN_SIZE:-8} --prefetch $${PREFETCH:-1} --repeats $${REPEATS:-3} --warmups $${WARMUPS:-0} --timeout $${TIMEOUT:-180} --settle-ms $${SETTLE_MS:-150} --output $${OUTPUT:-validation/round36/domain_scale.json}

round36-numa-bench: round36-test
	python3 ../tools/run_round36_domain_scale.py --root .. --workers $${WORKERS:-16,24,32,40,48,56} --batches $${BATCHES:-512} --domain-size $${DOMAIN_SIZE:-8} --prefetch $${PREFETCH:-1} --repeats $${REPEATS:-5} --warmups $${WARMUPS:-1} --timeout $${TIMEOUT:-240} --settle-ms $${SETTLE_MS:-150} --require-hardware-numa --output $${OUTPUT:-validation/round36/domain_scale_hardware_numa.json}

round37-source-test:
	python3 ../tools/check_release_sources_round37.py ..

round37-test: round36-test round37-source-test test_round37_native_evp_mixed
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round37_native_evp_mixed

round37-bench: round37-test bench_round37_hmac_stages bench_round15_stream_components bench_cpu_standard_receiver bench_gateway_scale_round33
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_round37_hmac_stages $${STAGE_ITERS:-150000}
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_round15_stream_components $${STREAM_BATCHES:-8192} $${REPEATS:-5}

round38-source-test:
	python3 ../tools/check_release_sources_round38.py ..

round38-test: round37-test round38-source-test bench_cpu_processing_round38
	DP_R38_REQUIRE_NATIVE=1 DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_cpu_processing_round38 1 64 batch32 1 64 direct
	python3 ../tools/run_round38_cpu_processing.py --bench ./bench_cpu_processing_round38 --workers 1,2 --batches 64 --span 64 --repeats 2 --settle-ms 10 --require-native --output ../validation/round38/round38_contract.json

round38-bench: round38-test bench_cpu_processing_round38
	python3 ../tools/run_round38_cpu_processing.py --bench ./bench_cpu_processing_round38 --workers $${WORKERS:-1,2,4,8} --batches $${BATCHES:-2048} --span $${SPAN:-512} --repeats $${REPEATS:-9} --settle-ms $${SETTLE_MS:-250} --require-native --output ../validation/round38/cpu_processing_burst.json

# Round 39: native Batch32 half-pipeline timing correction.  Replay remains a
# single final 32-lane commit; provisional plaintext is never published early.
round39-source-test:
	python3 ../tools/check_release_sources_round39.py ..

round39-test: round37-test round39-source-test bench_cpu_processing_round38 test_round39_half_pipeline
	DP_R38_REQUIRE_NATIVE=1 DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_cpu_processing_round38 1 64 batch32 1 64 direct
	python3 ../tools/run_round38_cpu_processing.py --bench ./bench_cpu_processing_round38 --workers 1,2 --batches 64 --span 64 --repeats 2 --settle-ms 10 --require-native --output ../validation/round39/round38_measurement_contract.json
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round39_half_pipeline

round39-bench: round39-test bench_round39_timing_balance bench_round39_schedule_ab bench_round15_stream_components bench_cpu_processing_round38
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_round39_timing_balance $${BATCHES:-4096} $${REPEATS:-7}
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_round39_schedule_ab $${BATCHES:-8192} $${REPEATS:-11}

round40-source-test:
	python3 ../tools/check_release_sources_round40.py ..

round40-test: round37-test round40-source-test bench_cpu_processing_round38 test_round39_half_pipeline test_round40_cross_batch_pipeline test_round40_worker_lifecycle test_worker_runtime_round18 test_worker_drain_exit_round36
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round39_half_pipeline
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round40_cross_batch_pipeline
	./test_round40_worker_lifecycle
	./test_worker_runtime_round18
	./test_worker_drain_exit_round36
	DP_R38_REQUIRE_NATIVE=1 DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_cpu_processing_round38 1 64 batch32 1 64 direct | grep -q '^ROUND38_CPU_PROCESSING '

round40-bench: round40-test bench_round40_cross_batch_ab
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_round40_cross_batch_ab $${BATCHES:-8192} $${REPEATS:-9}

# Round 42: exact replay forward-path hardening.
round42-source-test:
	python3 ../tools/check_release_sources_round42.py ..

round42-test: round37-test round42-source-test bench_cpu_processing_round38 test_round39_half_pipeline test_round40_cross_batch_pipeline test_round40_worker_lifecycle test_worker_runtime_round18 test_worker_drain_exit_round36 test_round42_replay_forward test_round42_block240_replay
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round39_half_pipeline
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_round40_cross_batch_pipeline
	./test_round40_worker_lifecycle
	./test_worker_runtime_round18
	./test_worker_drain_exit_round36
	DP_R38_REQUIRE_NATIVE=1 DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./bench_cpu_processing_round38 1 64 batch32 1 64 direct | grep -q '^ROUND38_CPU_PROCESSING '
	./test_round42_replay_forward
	./test_round42_block240_replay

round42-bench: round42-test bench_replay_round42
	./bench_replay_round42 $${ITERATIONS:-500000}


# Target-first build profiles -------------------------------------------------
# portable: scalar 338-byte prefilter + single-session runtime. No OpenSSL,
# x86 SIMD, pthread, heap allocation or gateway runtime is linked.
portable: $(PORTABLE_LIB) $(PORTABLE_TEST) $(PORTABLE_BENCH) $(PORTABLE_REPLAY_BENCH)

portable-test: $(PORTABLE_TEST) portable-audit
	./$(PORTABLE_TEST)

portable-audit: $(PORTABLE_LIB)
	python3 ../tools/audit_portable_archive.py ./$(PORTABLE_LIB)

portable-bench: $(PORTABLE_BENCH) $(PORTABLE_REPLAY_BENCH)
	./$(PORTABLE_BENCH) --json ../validation/target_first/portable_benchmark.json
	./$(PORTABLE_REPLAY_BENCH) --json ../validation/target_first/portable_replay_benchmark.json

portable-scale-bench: $(PORTABLE_SCALE_BENCH)
	python3 ../tools/run_portable_scale.py --binary ./$(PORTABLE_SCALE_BENCH)

# CI gate for the new product definition. The development profile validates
# tooling only; a product claim must use --require-approved separately.
target-first-test: portable-test $(PORTABLE_DIFFERENTIAL_TEST) portable-bench
	./$(PORTABLE_DIFFERENTIAL_TEST)
	python3 ../tools/validate_target_profile.py ../target_profiles/template.json
	python3 ../tools/validate_target_profile.py ../target_profiles/development_x86_64.json
	python3 ../tools/validate_target_capacity.py --allow-development --profile ../target_profiles/development_x86_64.json --benchmark ../validation/target_first/portable_benchmark.json

# DualSwitch CPU-standard profiles. portable_scalar remains a separately
# testable baseline, while cpu_accelerated is the official x86 performance
# profile. Runtime dispatch still fails safely to narrower backends when a
# feature is unavailable; every result must record the resolved backend.
cpu-standard: portable x86 gateway-build $(CPU_STANDARD_RECEIVER_BENCH) $(CPU_STANDARD_SCALE_BENCH)

cpu-standard-test: portable-test x86 gateway-build $(CPU_STANDARD_RECEIVER_BENCH) test_gcm_mb test_block240_round21 test_domain_runtime_round28 test_isa_dispatch_round32
	python3 ../tools/validate_cpu_standard_profiles.py ../standard_profiles
	./accel_check
	./test_sha256_core
	./test_hmac_multibuf
	./test_batch_verify
	./test_multiblock
	./test_block240_fastpath
	./test_isa_dispatch_round32
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_gcm_mb
	DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1 ./test_block240_round21
	./test_domain_runtime_round28

# Produces one normative report with portable scalar, SHA-NI, AVX2/AVX-512,
# Batch16/Batch32, replay-only, VAES-GCM and full receiver metrics separated.
cpu-standard-bench: cpu-standard-test bench_hot_batch32 bench_gcm_round9 $(CPU_STANDARD_RECEIVER_BENCH)
	python3 ../tools/run_cpu_standard_benchmarks.py --root ..

# Isolated lockless Batch32 scaling. This measures the accelerated prefilter,
# not the full receiver or NIC throughput.
cpu-standard-scale-bench: cpu-standard-test $(CPU_STANDARD_SCALE_BENCH)
	python3 ../tools/run_cpu_standard_scale.py --root ..

cpu-standard-report: cpu-standard-bench cpu-standard-scale-bench

# x86 is the accelerated crypto/prefilter build, not an optional substitute
# for the CPU-standard performance path.
x86: multibuf bench_hot_batch32 bench_gcm_round9

gateway-build: test_domain_runtime_round28 bench_domain_runtime_round28

$(PORTABLE_LIB): $(PORTABLE_OBJS)
	$(AR) rcs $@ $^

$(PORTABLE_TEST): $(PORTABLE_LIB) portable/test_portable_verify.portable.o
	$(CC) $(PORTABLE_CFLAGS) $(LDFLAGS) -o $@ portable/test_portable_verify.portable.o $(PORTABLE_LIB)

$(PORTABLE_DIFFERENTIAL_TEST): $(PORTABLE_LIB) dp_packet.o portable/test_portable_differential.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ portable/test_portable_differential.o dp_packet.o $(PORTABLE_LIB) $(LDLIBS)

$(PORTABLE_BENCH): $(PORTABLE_LIB) portable/bench_target_verify.portable.o
	$(CC) $(PORTABLE_CFLAGS) $(LDFLAGS) -o $@ portable/bench_target_verify.portable.o $(PORTABLE_LIB)

$(PORTABLE_REPLAY_BENCH): $(PORTABLE_LIB) portable/bench_target_replay.portable.o
	$(CC) $(PORTABLE_CFLAGS) $(LDFLAGS) -o $@ portable/bench_target_replay.portable.o $(PORTABLE_LIB)

$(PORTABLE_SCALE_BENCH): $(PORTABLE_LIB) portable/bench_target_scale.scale.o
	$(CC) $(PORTABLE_CFLAGS) -pthread $(LDFLAGS) -o $@ portable/bench_target_scale.scale.o $(PORTABLE_LIB) -pthread -lm

dp_sha256_core.portable.o: dp_sha256_core.c dp_sha256_core.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

portable/dp_portable_verify.portable.o: portable/dp_portable_verify.c portable/dp_portable_verify.h dp_sha256_core.h dp_packet.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

runtime/single/dp_single_runtime.portable.o: runtime/single/dp_single_runtime.c runtime/single/dp_single_runtime.h portable/dp_portable_verify.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

portable/test_portable_verify.portable.o: portable/test_portable_verify.c portable/dp_portable_verify.h runtime/single/dp_single_runtime.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

portable/test_portable_differential.o: portable/test_portable_differential.c portable/dp_portable_verify.h dp_packet.h
	$(CC) $(CFLAGS) -c -o $@ $<

portable/bench_target_verify.portable.o: portable/bench_target_verify.c portable/dp_portable_verify.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

portable/bench_target_replay.portable.o: portable/bench_target_replay.c portable/dp_portable_verify.h
	$(CC) $(PORTABLE_CFLAGS) -c -o $@ $<

portable/bench_target_scale.scale.o: portable/bench_target_scale.c portable/dp_portable_verify.h
	$(CC) $(PORTABLE_CFLAGS) -pthread -c -o $@ $<

multibuf: accel_check test_sha256_core test_hmac_multibuf test_batch_verify test_multiblock test_block240_fastpath bench_multibuf


accel_check: $(CORE_OBJS) dp_gcm_mb.o accel_check.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

demo: $(OBJS) $(BLOCK240_ACCEL_OBJS) demo.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

interop: $(OBJS) $(BLOCK240_ACCEL_OBJS) interop.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Multithreaded throughput benchmark (pthreads). Requires -pthread,
# already in CFLAGS/LDLIBS above -- added specifically for this target
# and for dp_nonce_set.c's mutex / dp_fast_verify.c's thread-local scratch.
bench_concurrent: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_concurrent.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# HMAC-A/HMAC-B component breakdown, isolating dp_crypto.c's one-shot
# OpenSSL HMAC() "monitor" path (distinct from dp_fast_verify.c's
# precomputed HMAC_CTX-copy "fast verify" path, already in bench.c).
bench_hmac_components: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_hmac_components.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Race-condition correctness test: many threads verifying the same
# packet concurrently must produce exactly one final nonce-commit winner.
race_test: $(OBJS) $(BLOCK240_ACCEL_OBJS) race_test.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# DualSwitch v6 standalone fixed-block profile: 240-byte payload, AES-GCM,
# commitment-HMAC prefilter, post-authentication replay commit.
test_block240_profile: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_profile.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# ---- Multi-buffer SHA-256/HMAC module (OpenSSL-free) ----

# NIST vectors + Python-hashlib-generated fuzz vectors vs scalar/AVX2/
# SHA-NI backends. No dp_nonce_set dependency, so only CORE_OBJS.
test_sha256_core: $(CORE_OBJS) test_sha256_core.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Batched (8-lane) and scalar HMAC vs Python-hmac-generated vectors.
test_hmac_multibuf: $(CORE_OBJS) test_hmac_multibuf.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Multi-block multi-buffer SHA-256 (dp_sha256_multiblock.c, used to
# vectorize the v6 commitment hash) vs the scalar streaming reference.
test_multiblock: $(CORE_OBJS) test_multiblock.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_block240_fastpath: $(CORE_OBJS) test_block240_fastpath.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_packet_pool: dp_packet_pool.o test_packet_pool.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_prefilter_stream: $(CORE_OBJS) $(BATCH_OBJS) $(RUNTIME_OBJS) test_prefilter_stream.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_prefilter_cache: $(CORE_OBJS) $(BATCH_OBJS) dp_packet_pool.o dp_prefilter_cache.o test_prefilter_cache.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Batched 4-packet verifier vs a sequential scalar verifier, including
# within-batch replay-detection equivalence. Needs dp_nonce_set.c.
test_batch_verify: $(CORE_OBJS) $(BATCH_OBJS) test_batch_verify.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Throughput: sequential scalar HMAC vs AVX2 batched-4 verify.
bench_multibuf: $(CORE_OBJS) $(BATCH_OBJS) bench_multibuf.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Multithreaded sweep for the AVX-512 batch16 prefilter -- see file
# header comment for why this isolates hardware-level (frequency/SMT)
# effects from the software bugs fixed elsewhere in this pass.
bench_multibuf_concurrent: $(CORE_OBJS) $(BATCH_OBJS) bench_multibuf_concurrent.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

bench_prefilter_stage: $(CORE_OBJS) $(BATCH_OBJS) dp_packet_pool.o bench_prefilter_stage.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

bench_prefilter_backends: $(CORE_OBJS) $(BATCH_OBJS) dp_packet_pool.o bench_prefilter_backends.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

bench_prefilter_cache: $(CORE_OBJS) $(BATCH_OBJS) dp_packet_pool.o dp_prefilter_cache.o bench_prefilter_cache.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

bench_hot_batch32: $(CORE_OBJS) $(BATCH_OBJS) bench_hot_batch32.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

$(CPU_STANDARD_RECEIVER_BENCH): $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_cpu_standard_receiver.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(CPU_STANDARD_SCALE_BENCH): $(CORE_OBJS) $(BATCH_OBJS) bench_cpu_standard_scale.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread -lm

# Bounded per-worker pipeline overflow lane (wire-format independent).
test_overflow_lane: dp_overflow_lane.o test_overflow_lane.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

bench_overflow_lane: dp_overflow_lane.o bench_overflow_lane.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Full receive / full transaction throughput (shared-session vs
# sharded-per-worker-session), Block240 profile. See file header comment
# for why both architectures are benchmarked side by side.
bench_full_pipeline: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_full_pipeline.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_replay_window: dp_replay_window.o test_replay_window.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_round42_replay_forward: dp_replay_window.o test_round42_replay_forward.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_round42_block240_replay: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_round42_block240_replay.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_replay_round42: dp_replay_window.o bench_replay_round42.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

test_block240_batch: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_batch.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_block240_round9: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round9.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_gcm_mb: dp_gcm_mb.o test_gcm_mb.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_gcm_round9: dp_gcm_mb.o bench_gcm_round9.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round8: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round8.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round9: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round9.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


# Round 18/25 orchestration runtimes.
test_worker_runtime_round18: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) test_worker_runtime_round18.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_worker_runtime_round18: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) bench_worker_runtime_round18.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_domain_runtime_round25: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) test_domain_runtime_round25.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_domain_runtime_round25: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) bench_domain_runtime_round25.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_domain_runtime_round26: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) test_domain_runtime_round26.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_domain_runtime_round26: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) bench_domain_runtime_round26.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_domain_runtime_round27: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) test_domain_runtime_round27.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_domain_runtime_round27: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) bench_domain_runtime_round27.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_admission_round27: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) bench_admission_round27.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_domain_runtime_round28: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) test_domain_runtime_round28.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_cpu_gateway_round29: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) test_cpu_gateway_round29.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_runtime_sync_round30: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) test_runtime_sync_round30.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Round 32 focused ISA policy/probe regression.
test_isa_dispatch_round32: dp_gcm_mb.o dp_avx512_transpose.o dp_sha256_core.o test_isa_dispatch_round32.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_dynamic_receive_round31: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_dynamic_receive_round31.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_dynamic_gateway_round31: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) test_dynamic_gateway_round31.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_dynamic_multiworker_round31: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) test_dynamic_multiworker_round31.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_dynamic_receive_round31: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_dynamic_receive_round31.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_cpu_gateway_round29: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) bench_cpu_gateway_round29.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_gateway_scale_round33: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) bench_gateway_scale_round33.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_gateway_scale_round35: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) $(CPU_GATEWAY_OBJS) bench_gateway_scale_round35.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


test_block240_round34: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round34.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Round 36 drain/shutdown regression: a permanently drained worker must exit
# its loop before dp_worker_pool_destroy() sets pool->stop.
test_worker_drain_exit_round36: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) test_worker_drain_exit_round36.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_domain_runtime_round28: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(DOMAIN_RUNTIME_OBJS) bench_domain_runtime_round28.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f test_udp_fixed_round66
	rm -f test_udp_send_round63 test_udp_send_round63.o
	rm -f bench_worker_round62 bench_worker_round62.o
	rm -f udp_lab.o test_reject_stress_round52 test_reject_stress_round52.o test_session_isolation_round54 test_session_isolation_round54.o udp_bridge_round55 udp_bridge_round55.o udp_bridge_handshake_round56 udp_bridge_handshake_round56.o
	rm -f $(PORTABLE_OBJS) $(PORTABLE_LIB) $(PORTABLE_TEST) $(PORTABLE_DIFFERENTIAL_TEST) $(PORTABLE_BENCH) $(PORTABLE_REPLAY_BENCH) $(PORTABLE_SCALE_BENCH) $(CPU_STANDARD_RECEIVER_BENCH) $(CPU_STANDARD_SCALE_BENCH) \
	      portable/test_portable_verify.portable.o portable/test_portable_differential.o portable/bench_target_verify.portable.o portable/bench_target_replay.portable.o portable/bench_target_scale.scale.o \
	      $(OBJS) accel_check.o accel_check demo.o demo benchmark.o benchmark bench.o bench interop.o interop \
	      bench_concurrent.o bench_concurrent race_test.o race_test \
	      bench_hmac_components.o bench_hmac_components \
	      $(CORE_OBJS) $(BATCH_OBJS) \
	      test_sha256_core.o test_sha256_core \
	      test_hmac_multibuf.o test_hmac_multibuf \
	      test_multiblock.o test_multiblock \
              test_block240_fastpath.o test_block240_fastpath \
	      dp_packet_pool.o dp_prefilter_stream.o dp_prefilter_cache.o \
	      test_packet_pool.o test_packet_pool \
	      test_prefilter_stream.o test_prefilter_stream \
	      test_prefilter_cache.o test_prefilter_cache \
	      test_batch_verify.o test_batch_verify \
	      bench_multibuf.o bench_multibuf bench_hot_batch32.o bench_hot_batch32 bench_cpu_standard_receiver.o bench_cpu_standard_scale.o \
	      test_block240_profile.o test_block240_profile \
      dp_overflow_lane.o test_overflow_lane.o test_overflow_lane \
      bench_overflow_lane.o bench_overflow_lane \
      bench_full_pipeline.o bench_full_pipeline \
      test_replay_window.o test_replay_window \
      test_round42_replay_forward.o test_round42_replay_forward \
      test_round42_block240_replay.o test_round42_block240_replay \
      bench_replay_round42.o bench_replay_round42 \
      test_block240_batch.o test_block240_batch \
      test_block240_round9.o test_block240_round9 \
      test_gcm_mb.o test_gcm_mb \
      bench_gcm_round9.o bench_gcm_round9 \
      bench_pipeline_round8.o bench_pipeline_round8 \
      bench_pipeline_round9.o bench_pipeline_round9 \
	      bench_multibuf_concurrent.o bench_multibuf_concurrent \
	      bench_prefilter_stage.o bench_prefilter_stage \
	      bench_prefilter_backends.o bench_prefilter_backends \
	      bench_prefilter_cache.o bench_prefilter_cache \
	      bench_hot_batch32.o bench_hot_batch32 \
	      bench_signature_round10.o bench_signature_round10 \
	      bench_builder_round10.o bench_builder_round10 \
	      test_block240_round10.o test_block240_round10 \
	      bench_pipeline_round10.o bench_pipeline_round10 \
	      test_block240_round11.o test_block240_round11 \
	      bench_pipeline_round11.o bench_pipeline_round11 \
	      bench_tx_stage_pipeline_round11.o bench_tx_stage_pipeline_round11 \
	      bench_tx_commit_pipeline_round11.o bench_tx_commit_pipeline_round11 \
	      test_block240_round12.o test_block240_round12 \
	      test_block240_round12_b16.o test_block240_round12_b16 \
	      bench_pipeline_round12.o bench_pipeline_round12 \
	      test_block240_round15.o test_block240_round15 \
	      test_block240_round17.o test_block240_round17 \
	      test_block240_round21.o test_block240_round21 \
	      bench_round21_reject_path.o bench_round21_reject_path \
	      bench_pipeline_round15.o bench_pipeline_round15 \
	      bench_pipeline_round16.o bench_pipeline_round16 \
	      bench_round15_stream_components.o bench_round15_stream_components \
	      dp_worker_runtime.o test_worker_runtime_round18.o test_worker_runtime_round18 \
	      bench_worker_runtime_round18.o bench_worker_runtime_round18 \
	      dp_host_health.o dp_domain_runtime.o test_domain_runtime_round25.o test_domain_runtime_round25 \
	      bench_domain_runtime_round25.o bench_domain_runtime_round25 \
	      test_domain_runtime_round26.o test_domain_runtime_round26 \
	      bench_domain_runtime_round26.o bench_domain_runtime_round26 \
	      test_domain_runtime_round27.o test_domain_runtime_round27 \
	      bench_domain_runtime_round27.o bench_domain_runtime_round27 \
	      bench_admission_round27.o bench_admission_round27 \
	      test_domain_runtime_round28.o test_domain_runtime_round28 \
	      bench_domain_runtime_round28.o bench_domain_runtime_round28 \
	      dp_cpu_gateway.o test_cpu_gateway_round29.o test_cpu_gateway_round29 \
          test_runtime_sync_round30.o test_runtime_sync_round30 \
          test_dynamic_receive_round31.o test_dynamic_receive_round31 \
          test_dynamic_gateway_round31.o test_dynamic_gateway_round31 \
          test_dynamic_multiworker_round31.o test_dynamic_multiworker_round31 \
          test_isa_dispatch_round32.o test_isa_dispatch_round32 \
          bench_dynamic_receive_round31.o bench_dynamic_receive_round31 \
	      bench_cpu_gateway_round29.o bench_cpu_gateway_round29 \
	      bench_gateway_scale_round33.o bench_gateway_scale_round33 \
	      bench_gateway_scale_round35.o bench_gateway_scale_round35 \
          test_block240_round34.o test_block240_round34 \
          test_worker_drain_exit_round36.o test_worker_drain_exit_round36 \
          test_round37_native_evp_mixed.o test_round37_native_evp_mixed \
          bench_round37_hmac_stages.o bench_round37_hmac_stages \
          bench_cpu_processing_round38.o bench_cpu_processing_round38 \
          test_round39_half_pipeline.o test_round39_half_pipeline \
          bench_round39_timing_balance.o bench_round39_timing_balance \
          bench_round39_schedule_ab.o bench_round39_schedule_ab \
          test_round40_cross_batch_pipeline.o test_round40_cross_batch_pipeline \
          bench_round40_cross_batch_ab.o bench_round40_cross_batch_ab \
          test_round40_worker_lifecycle.o test_round40_worker_lifecycle


# Round 10 fused commitment -> HMAC A/B -> state-to-wire validation/benchmark.
test_block240_round10: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round10.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round10: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round10.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_builder_round10: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_builder_round10.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_signature_round10: $(CORE_OBJS) bench_signature_round10.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lpthread

# Round 11 exact-byte/safety test and endpoint benchmark.
test_block240_round11: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round11.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round11: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round11.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_tx_stage_pipeline_round11: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_tx_stage_pipeline_round11.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_tx_commit_pipeline_round11: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_tx_commit_pipeline_round11.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


test_block240_round12: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round12.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round12: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round12.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_block240_round12_b16: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round12_b16.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_block240_round15: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round15.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_block240_round17: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round17.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_block240_round21: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_block240_round21.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_round21_reject_path: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round21_reject_path.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_entrypoint_ab_round22: dp_sha256_core.o dp_sha256_shani.o dp_sha256_avx2.o dp_sha256_avx512.o dp_sha256_multiblock.o dp_hmac_multibuf.o dp_avx512_transpose.o dp_fast_verify_batch.o dp_nonce_set.o dp_packet.o bench_entrypoint_ab_round22.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_topology_bandwidth_round23: bench_topology_bandwidth_round23.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round15: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round15.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pipeline_round16: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_pipeline_round16.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_round15_stream_components: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round15_stream_components.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


bench_prefilter_repeat: $(CORE_OBJS) $(BATCH_OBJS) dp_packet_pool.o bench_prefilter_repeat.o
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

bench_round37_hmac_stages: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round37_hmac_stages.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_cpu_processing_round38: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) bench_cpu_processing_round38.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


test_round37_native_evp_mixed: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_round37_native_evp_mixed.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_round39_half_pipeline: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_round39_half_pipeline.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_round39_timing_balance: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round39_timing_balance.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_round39_schedule_ab: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round39_schedule_ab.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


test_round40_cross_batch_pipeline: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_round40_cross_batch_pipeline.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_round40_cross_batch_ab: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_round40_cross_batch_ab.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)


test_round40_worker_lifecycle: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) test_round40_worker_lifecycle.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_full_pipeline_round43: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_full_pipeline_round43.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

round43-bench: bench_full_pipeline_round43
	./bench_full_pipeline_round43

bench_prefilter_stream_round44: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_prefilter_stream_round44.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_batch_width_round46: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_batch_width_round46.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_bare_memory_round47: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_bare_memory_round47.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_handshake_round48: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_handshake_round48.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_handshake_round49: dp_handshake.o test_handshake_round49.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_pool_session_scale_round50: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) bench_pool_session_scale_round50.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

bench_variable_width_round51: $(OBJS) $(BLOCK240_ACCEL_OBJS) bench_variable_width_round51.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Recovered Round 52–56 target
dp_block240.o test_reject_stress_round52.o test_session_isolation_round54.o interop.o: dp_block240.h
dp_handshake.o interop.o test_handshake_round49.o bench_handshake_round48.o: dp_handshake.h
test_session_isolation_round54.o: dp_worker_runtime.h

test_reject_stress_round52: $(OBJS) $(BLOCK240_ACCEL_OBJS) test_reject_stress_round52.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Recovered Round 52–56 target
test_session_isolation_round54: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(RUNTIME_OBJS) test_session_isolation_round54.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# Round 61: lab UDP adapters, no embedded keys.
udp_bridge_round55.o udp_bridge_handshake_round56.o udp_lab.o: udp_lab.h dp_block240.h
udp_lab.o: udp_fixed.h
udp_bridge_round55: $(OBJS) $(BLOCK240_ACCEL_OBJS) udp_lab.o udp_bridge_round55.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

udp_bridge_handshake_round56: $(OBJS) $(BLOCK240_ACCEL_OBJS) udp_lab.o udp_bridge_handshake_round56.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lssl $(LDLIBS)

.PHONY: round61-test round61-loopback
round61-test: test_handshake_round49 test_reject_stress_round52 test_session_isolation_round54 test_worker_runtime_round18 test_dynamic_receive_round31 test_round42_block240_replay
	./test_handshake_round49
	./test_reject_stress_round52
	./test_session_isolation_round54
	./test_worker_runtime_round18
	./test_dynamic_receive_round31
	./test_round42_block240_replay

round61-loopback: udp_bridge_round55 udp_bridge_handshake_round56
	python3 -B ../tests/udp_round61.py

bench_worker_round62.o: dp_block240.h dp_worker_runtime.h
bench_worker_round62: $(OBJS) $(BLOCK240_ACCEL_OBJS) $(WORKER_RUNTIME_OBJS) $(RUNTIME_OBJS) bench_worker_round62.o
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test_udp_send_round63: $(OBJS) $(BLOCK240_ACCEL_OBJS) udp_lab.o udp_bridge_round55.o test_udp_send_round63.o
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--wrap=sendmmsg -o $@ $^ $(LDLIBS)

.PHONY: round63-loopback round63-bench
round63-loopback: round61-loopback test_udp_send_round63
	python3 -B ../tests/udp_round63.py

round63-bench: udp_bridge_round55 bench_worker_round62
	./bench_worker_round62
	python3 -B ../tests/bench_udp_round63.py

.PHONY: round64-loopback round64-bench
round64-loopback: round63-loopback
	python3 -B ../tests/udp_round64.py

round64-bench: udp_bridge_round55
	python3 -B ../tests/bench_udp_round64.py

.PHONY: round65-loopback round65-bench round65-sweep
round65-loopback: round64-loopback
	python3 -B ../tests/udp_round65.py

round65-bench: udp_bridge_round55
	python3 -B ../tests/bench_udp_round65.py

round65-sweep: udp_bridge_round55
	python3 -B ../tests/bench_udp_round65.py --sweep

test_udp_fixed_round66: ../tests/test_udp_fixed_round66.c udp_fixed.h
	$(CC) $(CFLAGS) $(LDFLAGS) -I. $< -o $@

.PHONY: round66-loopback round66-bench
round66-loopback: round65-loopback test_udp_fixed_round66
	./test_udp_fixed_round66
	python3 -B ../tests/udp_round66.py

round66-bench: udp_bridge_round55
	python3 -B ../tests/bench_udp_round66.py
