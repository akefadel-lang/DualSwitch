# Benchmark methodology

## Environment

The accepted Round53 run took place on 22 September 2026 using an Intel Core i5-11400F with six physical cores and twelve logical threads. The host had about 11.9 GiB of RAM. The tests ran in Ubuntu 24.04 under WSL2, with twelve logical CPUs visible and about 5.7 GiB of memory allocated to WSL. GCC 13.3.0 was used for the C benchmarks. The Windows power plan was set to Best performance before the run.

The C benchmark build used an optimized native target with `-O3`, link time optimization and `-march=native`. This makes the measurements specific to the host processor. The workload was performed in memory. No NIC or physical network datapath was part of the benchmark.

## Throughput calculation

The fixed record is 338 bytes. Throughput in Gbit/s is a wire equivalent calculated from the measured record rate:

`Gbit/s = records_per_second × 338 × 8 / 1,000,000,000`

This unit is useful for comparing processing rates, but it is not an observed link speed. The complete receive path includes the prefilter, authenticated decryption and replay commit. The streaming prefilter omits decryption and replay work; the hot cache prefilter isolates the prefilter further. Those three measurements should not be treated as interchangeable.

## Run procedure

The full pipeline used twelve threads, a 500 ms warm up, a 16,384 record ring per thread, seven repeats and a 5,000 ms measurement interval per repeat. The published Batch32 figure is the median of those repeats. The streaming prefilter used the same thread count, warm up and ring size with five 5,000 ms repeats. The hot cache prefilter was one 5,000 ms scaling measurement.

The full validation suite ran 21 steps. It included a 600 second memory soak and a reject stress test built with address and undefined behavior sanitizers. All steps returned exit code zero. C, Python, Go and Rust interoperability passed all 16 available pairs.

The source of the public figures is the accepted private Round53 evidence set. Its summary log has SHA-256 `31f5d08c0989007c772d3b4c4e00187d7e1bb631ce32b794bde0174711114345`; the full raw log manifest has SHA-256 `4b3251104643ab1e2e2c73752c423975efcbdadd86d155cee92a3cdc8197baf3`. The raw logs are retained privately because they contain local paths and internal implementation detail.
