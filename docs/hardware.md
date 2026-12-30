# Hardware behind the measurements

The physical host and the test guest expose different resources. The host inventory below comes from Windows CIM and CPU-Z 3.02.1 x64 screenshots supplied by the author. These are configuration observations. There was no synchronized voltage or clock trace from the benchmark runs.

| Component | Observation |
|---|---|
| CPU | Intel Core i5-11400F, Rocket Lake, 6 cores / 12 threads, 2.60 GHz base, 12 MiB L3 |
| Clock sample | Core 0 at 4,400 MHz, 100 MHz × 44. This matches the [Intel maximum turbo specification](https://www.intel.com/content/www/us/en/products/sku/212271/intel-core-i511400f-processor-12m-cache-up-to-4-40-ghz/specifications.html). Sustained all-core frequency was not recorded. |
| Board | MSI MEG Z490I UNIFY (MS-7C77), Intel Z490 |
| Firmware | American Megatrends 1.60, 2021-02-03 per Windows |
| Memory | DDR4, 12 GiB total, 8 + 4 GiB. CPU-Z reports 2 × 64-bit channels. Unequal capacities limit what can be inferred about interleaving across the full address space. |
| Memory clock | DRAM and controller both 1,732.9 MHz, consistent with Gear 1. DDR transfers twice per clock, giving 3,465.8 MT/s. Windows reports 3,467 MT/s. |
| Active timings | CL16, tRCD 18, tRP 18, tRAS 39, tRFC 607, command rate 2T |

## Module profiles and active settings

| CPU-Z slot label | Kingston part | Capacity | DRAM vendor | Example stored XMP profile |
|---|---|---:|---|---|
| #1 | KHX2666C16/8G | 8 GiB | Nanya | 2,666 MT/s at 1.20 V, 16-18-18-39 |
| #3 | KHX3200C16D4/4GX | 4 GiB | SK Hynix | 3,200 MT/s at 1.35 V, 16-18-18-36 |

The slot numbers follow CPU-Z. They do not establish the physical socket numbering. The active rate exceeds both listed profiles and Intel’s published DDR4-3200 specification. This records the author’s test setup and offers no tuning recommendation.

## Which voltage was measured?

| Reading | Source | Interpretation |
|---|---|---|
| 0.804 V | CPU-Z Core Voltage | One sample. It cannot establish the peak or the configured voltage. |
| Approx. 1.28–1.32 V | Owner’s estimate of maximum CPU voltage | Unverified. No BIOS screen or load telemetry was supplied to confirm the range. |
| 1.400 V | Windows firmware inventory, both modules | Configured DRAM voltage reported as 1,400 mV. No direct electrical measurement was taken. |

The [author’s account](About_this_project.md) describes the tuning process and recalls earlier operation at 2,400. The 8 GiB module’s stored 2,666 profile cannot establish its earlier running speed. The screenshots support the current clock ratio but cannot establish long-term stability or isolate the effect of memory tuning on throughput.

CPU-Z also lists AES, SHA, AVX2 and AVX-512 on the host. The archived accelerated benchmarks enabled VAES MB16 and AVX-512BW shuffle. Check the features exposed inside the guest before repeating those runs.

## Test guest

The archived Round 66 benchmark series ran under QEMU/WHPX on Linux 6.1 with 5,120 MiB of guest memory and loopback only. Performance runs used 12 vCPUs. Functional and interop runs used four. The environment used GCC 12.2, OpenSSL 3.0.20, Python 3.11.2, Go 1.21.13 and Rust 1.79.0. The separate [launcher runs](measurements.md) have their own socket settings.
