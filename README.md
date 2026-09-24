# DualSwitch

DualSwitch is a CPU based project for processing fixed size records. Its work focuses on cache behavior, predictable rejection paths, bounded memory use and practical throughput on commodity processors.

This public snapshot documents the architecture and measurements of a private implementation. It does not contain a buildable source release. Code may be added later after a separate review of ownership, security and publication scope.

## What was measured

On an Intel Core i5-11400F with 12 logical threads, the accepted Round53 run measured 84.83 Gbit/s for the complete Batch32 receive path. The streaming prefilter measured 111.51 Gbit/s, and an isolated hot cache prefilter measured 126.89 Gbit/s. A period marks the decimal part throughout this repository: 126.89 Gbit/s is approximately 127 Gbit/s.

These figures describe in memory processing of 338 byte records using a wire equivalent calculation. No network interface or physical network path was involved.

The measurements, environment and limitations are in [benchmark results](docs/benchmark-results.md) and [benchmark methodology](docs/benchmark-methodology.md). [Architecture](docs/architecture.md) describes the system at a high level.

## Publication scope

This snapshot contains documentation and provenance only. It does not provide the private implementation, internal test corpus or complete raw benchmark logs. The [publication scope](docs/publication-scope.md) and [limitations](docs/limitations.md) explain what can and cannot be concluded from the published material.

## Rights

Copyright (c) 2026 Adel Akef. All rights reserved. The material is available for inspection under the terms in [LICENSE](LICENSE.md). No general permission to run, modify or redistribute the project is granted. This is not an open source release.
