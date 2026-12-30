# Round 66 measurements

The CPU experiments count 338-byte records in memory. The bridge tests send UDP datagrams over Linux loopback. A physical NIC was outside the scope of both series. All values below come from archived runs.

## In-memory processing

| Path | Median Gbit/s | Samples | Work per record |
|---|---:|---|---|
| Batch32 receive | 91.12 | 7 × 5 s | Prefilter, AES-256-GCM decryption and replay update |
| Streaming prefilter | 120.83 | 5 × 5 s | Prefilter over a rotating input set |
| Hot-cache prefilter | 131.28 | 5 × 5 s | Prefilter with a cache-resident working set |

The receiver processed 33.697 million records/s at the median. Multiply records/s by 338 × 8 and divide by 1,000,000,000 for equivalent Gbit/s. Each record carries 240 payload bytes. IP, UDP and link overhead are excluded.

The separate 600 s memory test processed 18,626,890,784 records and reported `failed=no`. Resident set size (RSS) rose from 7,100 to 8,388 KiB, a range of 18.14% relative to the minimum. The last sample was 8,088 KiB. This observation alone cannot diagnose a leak. The subsequent Round 67 RSS changes are outside this snapshot.

## Fixed pacing in the UDP bridge

The same Round 66 implementation ran with fixed pacing disabled and enabled. A worker pair owns one session. Predefined limits govern the sending budget. The operating system still determines when the threads run. The two modes alternated across repeated one- and two-second tests.

| Mode | Runs | Sent | Missing | Runs without loss |
|---|---:|---:|---:|---:|
| Previous pacing, `--fixed 0` | 78 | 25,920,000 | 22,865 | 21 |
| Fixed pacing, `--fixed 1` | 78 | 25,920,000 | 2,183 | 61 |

Aggregate missing records fell by 90.45% in this set. With two pairs targeting 240,000 records/s total, all 2,160,000 records were accepted across six fixed runs. Some higher loads lost records. The guest reported a 425,984-byte receive buffer per socket. See the [one-second sweep](../evidence/2026-12-29_round66/sweep.csv) and [two-second confirmation](../evidence/2026-12-29_round66/confirm.csv).

## Separate launcher runs

Each row below is one local run with the handshake bridge, DTLS 1.2 and fixed pacing. The six-pair run reported 8,388,608 bytes of receive buffer per socket. The launch conditions differ from the short sweep. These three samples cannot establish a scaling curve or a guaranteed lossless rate.

| Duration | Pairs | Total records/s | Accepted / sent | Socket drops | Equivalent Mbit/s | Reported p99 |
|---|---:|---:|---:|---:|---:|---:|
| 1 min | 2 | 300,000 | 18,000,000 / 18,000,000 | 0 | 811.20 | 63 µs |
| 5 min | 4 | 240,000 | 72,000,000 / 72,000,000 | 0 | 648.96 | 39 µs |
| 10 min | 6 | 360,000 | 216,000,000 / 216,000,000 | 0 | 973.44 | 45 µs |

The latency counter covers receiver-side processing from the kernel receive timestamp. It excludes sender pacing and physical network transit. [Numeric launcher summaries](../evidence/launcher-runs.csv) omit local file paths.

## Interoperability

The archived tests before and after the Round 66 changes passed all 16 sender/receiver pairs with the golden packet and all 16 with fresh exchanges. This verifies the tested cases across C, Python, Go and Rust. It does not establish complete implementation equivalence or provide a security audit.

[Build and test commands](../BUILD_AND_TEST.md) · [Hardware and guest](hardware.md) · [Source provenance](../provenance/RELEASE_PROVENANCE.md)
