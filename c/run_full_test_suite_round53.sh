#!/usr/bin/env bash
# Round 53: koko testi-/mittaussarjan iso ajopaketti.
#
# Ajaa jarjestyksessa kaiken mita tassa projektissa on rakennettu ja
# mitattu Round 43:sta Round 52:een: regressio, korrektiuustestit,
# HMAC-komponenttiaika, handshake, koko putki (single/batch32, 6-core
# pinnattu + 12t HT), streaming- ja hot-cache-prefilter, batch32 vs
# batch64, muuttuvan leveyden sweep (1..32 + 9-15-tayte), muisti
# (paljas moottori + pool-session-skaalaus), RNG-diagnostiikkaprobet,
# ja hylkaysreittien stressitesti seka normaalisti etta ASan+UBSan
# alla.
#
# Kaikki lokit tallennetaan yhteen aikaleimattuun hakemistoon.
# Lopussa tulostetaan koonti jonka voi liimata suoraan takaisin.
#
# Kaytto:
#   ./run_full_test_suite_round53.sh            # taysi (~35-45 min,
#                                                 # sis. 10 min muisti-
#                                                 # soak)
#   ./run_full_test_suite_round53.sh quick       # lyhennetty (~10 min,
#                                                 # muistisoak 60 s)
#
# Aja PUHTAALLA hostilla (selain kiinni, virransaasto pois) vertailu-
# kelpoisia lukuja varten, sama kuri kuin Round 43:n virallisissa ajoissa.

set -u
MODE="${1:-full}"
STAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR="round53_full_suite_${STAMP}"
mkdir -p "$OUTDIR"

if [ "$MODE" = "quick" ]; then
    PIPELINE_DUR=3000; PIPELINE_REP=5
    STREAM_DUR=3000; STREAM_REP=5
    WIDTH_DUR=3000; WIDTH_REP=5
    MEMORY_SOAK_MS=60000
    HANDSHAKE_LAT=1000; HANDSHAKE_SEC=5
    POOL_REPEAT_N=3
else
    PIPELINE_DUR=5000; PIPELINE_REP=7
    STREAM_DUR=5000; STREAM_REP=5
    WIDTH_DUR=5000; WIDTH_REP=7
    MEMORY_SOAK_MS=600000
    HANDSHAKE_LAT=5000; HANDSHAKE_SEC=15
    POOL_REPEAT_N=5
fi

export DP_ENABLE_VAES_MB16=1
export DP_ENABLE_AVX512BW_SHUFFLE=1

NPROC=$(nproc)
log() { echo "### $(date -Is) : $*"; }

run_step() {
    local name="$1"; shift
    local logfile="$OUTDIR/${name}.log"
    log "START $name" | tee -a "$OUTDIR/_manifest.log"
    { echo "=== $name ==="; echo "cmd: $*"; echo; "$@"; echo; echo "exit: $?"; } \
        > "$logfile" 2>&1
    local rc
    rc=$(tail -1 "$logfile" | grep -o '[0-9]*')
    log "DONE  $name (exit=$rc) -> $logfile" | tee -a "$OUTDIR/_manifest.log"
}

echo "=================================================================="
echo " Round 53: TAYSI TESTISARJA ($MODE-tila)"
echo " host: $(uname -r) | CPUs: $NPROC | $(date -Is)"
echo " lokit: $OUTDIR/"
echo "=================================================================="

# ---------------------------------------------------------------
# 0. Buildit (varmistetaan etta kaikki on kaannetty normaalisti)
# ---------------------------------------------------------------
log "Building all targets (normal -O3)"
rm -f ./*.o
make bench_hmac_components bench_handshake_round48 test_handshake_round49 \
    bench_full_pipeline_round43 bench_prefilter_stream_round44 \
    bench_cpu_standard_scale bench_batch_width_round46 \
    bench_bare_memory_round47 bench_pool_session_scale_round50 \
    bench_variable_width_round51 test_reject_stress_round52 \
    > "$OUTDIR/_build_normal.log" 2>&1
BUILD_RC=$?
log "Normal build exit=$BUILD_RC (see $OUTDIR/_build_normal.log)"

# ---------------------------------------------------------------
# 1. Regressio
# ---------------------------------------------------------------
run_step "01_regression" make round42-test

# ---------------------------------------------------------------
# 2. Korrektiuustestit
# ---------------------------------------------------------------
run_step "02_handshake_correctness" ./test_handshake_round49
run_step "03_reject_stress_normal" ./test_reject_stress_round52

# ---------------------------------------------------------------
# 3. HMAC A/B -komponenttiaika
# ---------------------------------------------------------------
run_step "04_hmac_components" ./bench_hmac_components

# ---------------------------------------------------------------
# 4. Handshake: latenssi + lapaisy
# ---------------------------------------------------------------
run_step "05_handshake_bench" ./bench_handshake_round48 \
    --latency-count "$HANDSHAKE_LAT" --threads "$NPROC" \
    --throughput-sec "$HANDSHAKE_SEC"

# ---------------------------------------------------------------
# 5. Full pipeline: 6 pinnattua fyysista + N-threads HT
# ---------------------------------------------------------------
PHYS_LIST="0,2,4,6,8,10"
run_step "06_pipeline_6core_pinned" env DP_CPU_LIST="$PHYS_LIST" \
    ./bench_full_pipeline_round43 --duration-ms "$PIPELINE_DUR" \
    --repeats "$PIPELINE_REP"
run_step "07_pipeline_ht_full" ./bench_full_pipeline_round43 \
    --threads "$NPROC" --duration-ms "$PIPELINE_DUR" --repeats "$PIPELINE_REP"

# ---------------------------------------------------------------
# 6. Prefilter: streaming + hot-cache
# ---------------------------------------------------------------
run_step "08_streaming_prefilter" ./bench_prefilter_stream_round44 \
    --threads "$NPROC" --duration-ms "$STREAM_DUR" --repeats "$STREAM_REP"
run_step "09_hotcache_prefilter" ./bench_cpu_standard_scale \
    --threads "$NPROC" --duration-ms "$STREAM_DUR"

# ---------------------------------------------------------------
# 7. batch32 vs batch64
# ---------------------------------------------------------------
run_step "10_batch_width_ht" ./bench_batch_width_round46 \
    --threads "$NPROC" --duration-ms "$PIPELINE_DUR" --repeats "$PIPELINE_REP"
run_step "11_batch_width_6core" env DP_CPU_LIST="$PHYS_LIST" \
    ./bench_batch_width_round46 --threads 6 --duration-ms "$PIPELINE_DUR" \
    --repeats "$PIPELINE_REP"

# ---------------------------------------------------------------
# 8. Muuttuvan leveyden sweep (taysi 1..32 + 9-15-tayte)
# ---------------------------------------------------------------
run_step "12_variable_width_full" ./bench_variable_width_round51 \
    --threads "$NPROC" --duration-ms "$WIDTH_DUR" --repeats "$WIDTH_REP"
run_step "13_variable_width_gap" ./bench_variable_width_round51 \
    --widths 9,10,12,14,15,16 --threads "$NPROC" --duration-ms "$WIDTH_DUR" \
    --repeats "$WIDTH_REP"

# ---------------------------------------------------------------
# 9. Muisti: paljas moottori + pool-session-skaalaus
# ---------------------------------------------------------------
run_step "14_bare_memory" ./bench_bare_memory_round47 \
    --workers "$NPROC" --duration-ms "$MEMORY_SOAK_MS" --sample-ms 1000
run_step "15_pool_repeat_check" ./bench_pool_session_scale_round50 \
    --repeat-check "$NPROC" 5000 "$POOL_REPEAT_N"
run_step "16_pool_single_1k" ./bench_pool_session_scale_round50 \
    --single "$NPROC" 1000
run_step "17_pool_single_10k" ./bench_pool_session_scale_round50 \
    --single "$NPROC" 10000
run_step "18_pool_sweep" ./bench_pool_session_scale_round50 \
    "$NPROC" 100 1000 10000

# ---------------------------------------------------------------
# 10. RNG-diagnostiikka (jos probet on kaannetty erikseen c/-kansioon)
# ---------------------------------------------------------------
if [ -f round49_rng_probe.c ]; then
    cc -std=c11 -O3 -pthread -o /tmp/r49_rng_probe round49_rng_probe.c \
        -lcrypto 2>>"$OUTDIR/_build_normal.log"
    run_step "19_rng_probe" /tmp/r49_rng_probe "$NPROC" 3.0
fi
if [ -f round49_fetch_probe.c ]; then
    cc -std=c11 -O3 -pthread -o /tmp/r49_fetch_probe round49_fetch_probe.c \
        -lcrypto 2>>"$OUTDIR/_build_normal.log"
    run_step "20_fetch_probe" /tmp/r49_fetch_probe "$NPROC" 3.0
fi

# ---------------------------------------------------------------
# 11. Hylkaysreitit ASan+UBSan alla (erillinen sanitizer-kaannos)
# ---------------------------------------------------------------
log "Rebuilding test_reject_stress_round52 under ASan+UBSan"
rm -f test_reject_stress_round52.o test_reject_stress_round52
make CFLAGS="-std=c11 -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-deprecated-declarations -pthread" \
    test_reject_stress_round52 > "$OUTDIR/_build_sanitizer.log" 2>&1
run_step "21_reject_stress_sanitizer" env ASAN_OPTIONS=detect_leaks=1:strict_string_checks=1 \
    ./test_reject_stress_round52

# palauta normaali -O3-binaari seuraaviin ajoihin
log "Rebuilding test_reject_stress_round52 back to -O3 (cleanup)"
rm -f test_reject_stress_round52.o test_reject_stress_round52
make test_reject_stress_round52 >> "$OUTDIR/_build_normal.log" 2>&1

# ---------------------------------------------------------------
# Koonti
# ---------------------------------------------------------------
{
echo "=================================================================="
echo " Round 53 KOONTI -- $STAMP"
echo "=================================================================="
for f in "$OUTDIR"/[0-9]*.log; do
    echo
    echo "---- $(basename "$f") ----"
    # tulosta viimeiset ~15 riviä per loki (yleensä tulostaulukko + exit)
    tail -n 15 "$f"
done
} > "$OUTDIR/_SUMMARY.log"

echo
echo "=================================================================="
echo " VALMIS. Kaikki lokit: $OUTDIR/"
echo " Koonti: $OUTDIR/_SUMMARY.log"
echo " Manifesti (start/done-jarjestys): $OUTDIR/_manifest.log"
echo "=================================================================="
echo
echo "Liimaa takaisin: cat $OUTDIR/_SUMMARY.log"
