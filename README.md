# DualSwitch v6 · Round 66

**DualSwitch is an experimental protocol for sending and receiving encrypted packets.** I built it to find out how many packets an ordinary desktop CPU can check and decrypt every second. My test machine is a six-core Intel Core i5-11400F with two mismatched sticks of DDR4.

## What does DualSwitch actually do?

Imagine you send a message saying “add one point to my score.” Someone records the encrypted packet and sends an identical copy a second later. The copy is genuine, right down to the last byte. Should you get two points?

That’s where replay protection comes in. DualSwitch keeps track of which packets it has already accepted in each session. Even if both copies arrive at the same time, only one can get through.

The part that got me hooked was figuring out how much work the CPU could skip. If someone changes the contents of a packet, can we catch it before we spend time decrypting it? DualSwitch uses two authentication checks to reject invalid packets early. Anything that passes still has to go through authenticated decryption and the replay check.

I wrote implementations in C, Go, Python and Rust so I could test whether a packet sent by one could be read by the others. All 16 sender and receiver combinations passed the [interoperability tests](docs/measurements.md#interoperability).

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
