# DualSwitch v6 · Round 66

DualSwitch is a user-space experiment in processing fixed-size authenticated records on a commodity CPU. The project began with a question. How much work can a desktop processor do before memory traffic, scheduling or the network stack takes over?

[The story behind DualSwitch](docs/About_this_project.md) · [Hardware](docs/hardware.md) · [Measurements](docs/measurements.md) · [Build and test](BUILD_AND_TEST.md) · [Suomeksi](docs/ALOITA_FI.md)

**[v6.0.0](https://github.com/akefadel-lang/DualSwitch/releases/tag/v6.0.0) · [GNU GPL v3.0 only](LICENSE) · [Round 53 documentation](https://github.com/akefadel-lang/DualSwitch/tree/round-53-docs)**

Use an isolated test environment. This is an experimental implementation. Review the [security guidance](SECURITY.md) before testing.

## What runs where

A 338-byte record carries a 240-byte payload. The receiver checks two HMACs over a commitment, authenticates and decrypts with AES-256-GCM, then commits the sequence to the replay window. See the [packet contract](PROTOCOL.md) and [overflow lane](OVERFLOW_LANE.md).

The C implementation includes a Linux UDP test bridge. Each worker pair handles a separate session. Round 66 adds optional fixed pacing with preset limits. The protocol runs in user space without a custom kernel module. The bridge still uses kernel UDP sockets, queues and scheduling. It only handles traffic sent to its sockets.

## Try a local exchange

On Linux x86-64 with GCC, GNU Make, OpenSSL 3 development files and Python 3, run this from the repository root in a clean checkout.

```sh
sh kaynnista.sh pika
```

The launcher builds a temporary copy and runs a five-second loopback test with two worker pairs. Check the sent and accepted counts, socket drops and final status. Logs under `tulokset/` can contain local paths. Keep them private.

## Two different measurements

| Test | Result | Scope |
|---|---:|---|
| Batch32 receive | 91.12 Gbit/s | Median of seven 5 s runs in memory, 12 vCPUs |
| UDP bridge | 360,000 records/s | 216,000,000 accepted in one 600 s loopback run, six pairs |

Neither test measured a physical network link. [Results and limitations](docs/measurements.md) include the RSS change seen during the Round 66 memory test.

## Repository map

| Location | Contents |
|---|---|
| [c](c/), [go](go/), [python](python/), [rust](rust/) | Implementations of the shared packet format. The accelerated benchmarks and UDP bridge are in C. |
| [interop](interop/) | Golden packet and sender-by-receiver matrix |
| [tests](tests/), [tools](tools/) | Regression tests, comparison scripts and historical experiments |
| [standard_profiles](standard_profiles/), [target_profiles](target_profiles/) | Example CPU and deployment profiles |
| [evidence](evidence/) | Selected numeric results with local paths removed from launcher summaries |

Read [how to contribute](CONTRIBUTING.md) and [how to report a security issue](SECURITY.md) before sharing findings.
## License

Copyright © 2026 Adel Akef. DualSwitch is free software under the [GNU General Public License, version 3 only](LICENSE) (SPDX `GPL-3.0-only`). It is distributed without warranty to the extent permitted by applicable law. See the [notice](NOTICE.md) for scope and dependencies.
