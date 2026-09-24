# Round53 benchmark results

The results below are from a single accepted run on 22 September 2026. They are measured in memory processing rates for 338 byte records; no NIC or physical network datapath was involved. The methodology and host configuration are described in [benchmark methodology](benchmark-methodology.md).

This report uses English number formatting: a period separates decimals and a comma groups thousands. For example, 126.89 Gbit/s is approximately 127 Gbit/s. Displayed throughput figures are rounded to two decimal places from the measured values.

| Workload | Threads | Result | Repeat basis |
|---|---:|---:|---|
| Complete receive path, Batch32 | 12 | 84.83 Gbit/s | Median of 7 runs |
| Complete receive path, Batch32, six core pinned | 6 | 61.65 Gbit/s | Median of 7 runs |
| Streaming prefilter | 12 | 111.51 Gbit/s | Median of 5 runs |
| Isolated hot cache prefilter | 12 | 126.89 Gbit/s | One 5 second measurement |

The complete 12 thread Batch32 result corresponds to 31.372 million records per second. The streaming prefilter corresponds to 41.239 million records per second. The hot cache prefilter corresponds to 46.927 million records per second. Each Gbit/s value was calculated from the record rate and the 338 byte record size.

The validation suite passed 21 of 21 steps with zero reported failures. The strict four language interoperability matrix passed 16 of 16 builder and verifier pairs. The measured host selected a SHA instruction backend for single records and an AVX-512 batch backend; scalar, SHA instruction, AVX2 and AVX-512 outputs matched their references.

A separate 600 second memory soak processed 18,670,604,032 records at an average 31.118 million records per second. The reported resident memory range during the soak was 80 KiB, or 0.93 percent. A five cycle session pool check was classified as bounded by its heuristic, but five cycles do not establish leak freedom.

For traceability, the private complete receive log has SHA-256 `898965194055e0033c900e77487eb6b3c910578d2c91017f68c75983cc476fae`; the streaming log has `5bdf4c7ed79a9d5e099f0b5d83864e82079901aa447c83ac8c6024b22b530d74`; and the hot cache log has `d5d9009e8001c268b1c7b0480171d7e58c9d81e119433ba8dafc913c955c89d6`.
