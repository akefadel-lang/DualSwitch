#!/bin/sh
# Manual only. Use a clean build directory on a 12-thread Linux test host.
set -eu
if [ "$#" != 1 ] || [ "$1" != "--run-10min-and-benchmarks" ]; then
    echo "Usage: sh run_round66_performance.sh --run-10min-and-benchmarks" >&2
    exit 2
fi
cd "$(dirname "$0")"
set -x
export CFLAGS='-std=c11 -O3 -flto -Wall -Wextra -Wno-deprecated-declarations -pthread'
export DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1
make -s -j4 bench_cpu_standard_scale bench_full_pipeline_round43 bench_prefilter_stream_round44 bench_bare_memory_round47 bench_handshake_round48 bench_pool_session_scale_round50
timeout 690 ./bench_bare_memory_round47 --workers 12 --duration-ms 600000 --sample-ms 1000
timeout 110 ./bench_full_pipeline_round43 --threads 12 --duration-ms 5000 --repeats 7 --mode batch32
timeout 90 ./bench_prefilter_stream_round44 --threads 12 --duration-ms 5000 --repeats 5
for run in 1 2 3 4 5; do
    timeout 25 ./bench_cpu_standard_scale --threads 12 --duration-ms 5000
done
timeout 50 ./bench_handshake_round48 --latency-count 5000 --threads 12 --throughput-sec 15
for sessions in 1000 5000 10000; do
    timeout 30 ./bench_pool_session_scale_round50 --single 12 "$sessions"
done
timeout 60 ./bench_pool_session_scale_round50 --repeat-check 12 5000 5
