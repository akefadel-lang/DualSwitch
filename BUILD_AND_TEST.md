# Build and test Round 66

Use a disposable Linux x86-64 checkout with only loopback available during tests. Prepare dependencies beforehand. Run each section separately at the repository root unless a command changes directories. Use a fresh copy for timing runs. The interop helper cleans C build products.

## Local UDP bridge

Install GCC, GNU Make, OpenSSL 3 development headers and libraries, and Python 3.11. The launcher builds under `/tmp`, creates temporary credentials and saves a local log under `tulokset/`. Output is in Finnish.

```sh
sh kaynnista.sh pika
```

A successful run ends with `PASS`. Check the sent and accepted counts, socket drops, worker failures and queue counters. For the [recorded launcher settings](docs/measurements.md), choose one line at a time. Arguments are total packets/s and worker pairs.

```sh
sh udp_1min.sh 300000 2
sh udp_5min.sh 240000 4
sh udp_10min.sh 360000 6
```

Omitting both arguments selects 240,000 packets/s and two pairs for each timed launcher. The quick mode uses 2,000 packets/s total. No privileged configuration change is required.

## Cross-language checks

Also prepare Go 1.21, the pinned Rust 1.79.0 toolchain, Python packages `cryptography` and `pytest`, and GNU coreutils. Populate Cargo’s cache with `cargo fetch --locked --manifest-path rust/Cargo.toml` before going offline. The interop helper uses `--frozen`.

```sh
python3 -B -m pytest -q tests/test_standalone_contracts.py
python3 -B interop/run_4x4.py --strict --extended
sha256sum interop/generated/*.bin
```

For changes, save the two interop commands together in a log before editing and repeat after editing. This Bash function stops on a failed exchange. Use separate log names outside the checkout.

```bash
check_interop() {
  (python3 -B interop/run_4x4.py --strict --extended &&
   sha256sum interop/generated/*.bin) > "$1" 2>&1
}
check_interop ../before.log
# After the change, in the same shell
check_interop ../after.log
python3 -B tools/compare_interop_logs.py ../before.log ../after.log
```

Require successful exit codes, 16/16 golden and 16/16 fresh exchanges, and matching digests. Both matrices include same-language pairs.

## C regression and performance tests

```sh
cd c
make clean
make -j4 round61-test
make -j4 round66-loopback
```

For the recorded accelerated series use a compatible guest with 12 available logical CPUs and the [reported instruction support and setup](docs/hardware.md). From a clean copy run the following in sequence.

```sh
cd c
export DP_ENABLE_VAES_MB16=1 DP_ENABLE_AVX512BW_SHUFFLE=1
make -j4 round66-bench
python3 -B ../tests/bench_udp_round66.py --confirm
```

The next command uses a separate clean checkout. It runs a 600-second in-memory soak followed by additional CPU benchmarks. Total runtime exceeds ten minutes.

```sh
cd c
sh run_round66_performance.sh --run-10min-and-benchmarks
```

The archived C benchmark flags were `-std=c11 -O3 -flto -Wall -Wextra -Wno-deprecated-declarations -pthread`. The bridge comparison also used `-Werror`. Historical release helpers may require private archives or older validation data. The commands above target Round 66.
