#!/usr/bin/env bash
# Round 44 prefetch sweep for the streaming prefilter benchmark.
# Usage: ./run_round44_prefetch_sweep.sh [threads] [duration_ms] [repeats]
# Defaults: threads=12, duration_ms=5000, repeats=5
#
# Phase 0 establishes the streaming baseline (prefetch off) plus the
# hot-cache reference at the same thread count. Phase 1 sweeps
# DP_PREFETCH_DIST at hint 1. Phase 2 re-runs the best distance at the
# other hints. Everything lands in one timestamped log; grep '^csv,' for
# machine-readable rows.

set -u
THREADS="${1:-12}"
DUR="${2:-5000}"
REPS="${3:-5}"
STAMP=$(date +%Y%m%d_%H%M%S)
LOG="round44_sweep_${STAMP}.log"

export DP_ENABLE_VAES_MB16=1
export DP_ENABLE_AVX512BW_SHUFFLE=1

{
echo "### Round 44 prefetch sweep | threads=$THREADS duration=${DUR}ms repeats=$REPS"
echo "### host: $(uname -r) | $(date -Is)"

echo
echo "### Phase 0a: hot-cache reference (bench_cpu_standard_scale)"
./bench_cpu_standard_scale --threads "$THREADS" --duration-ms "$DUR"

echo
echo "### Phase 0b: streaming baseline (DP_PREFETCH_DIST=0)"
DP_PREFETCH_DIST=0 ./bench_prefilter_stream_round44 \
    --threads "$THREADS" --duration-ms "$DUR" --repeats "$REPS"

echo
echo "### Phase 1: distance sweep at hint 1"
for DIST in 1 2 4 8 16; do
    echo "--- DP_PREFETCH_DIST=$DIST ---"
    DP_PREFETCH_DIST=$DIST DP_PREFETCH_HINT=1 \
        ./bench_prefilter_stream_round44 \
        --threads "$THREADS" --duration-ms "$DUR" --repeats "$REPS"
done

echo
echo "### Phase 2: hint sweep (run manually at the best distance), e.g.:"
echo "###   for H in 0 2 3; do DP_PREFETCH_DIST=<best> DP_PREFETCH_HINT=\$H \\"
echo "###     ./bench_prefilter_stream_round44 --threads $THREADS \\"
echo "###     --duration-ms $DUR --repeats $REPS; done"
} 2>&1 | tee "$LOG"

echo
echo "log: $LOG"
echo "machine-readable rows: grep '^csv,' $LOG"
