# Portable target-first core

This directory contains the architecture-neutral, single-packet DualSwitch
prefilter. It intentionally has no OpenSSL, heap, pthread, worker-pool, NUMA or
x86 SIMD dependency.

The portable verifier authenticates the fixed 338-byte wire packet and exposes
a caller-owned bounded replay window. Authentication and replay commit remain
separate so later AES-GCM/schema checks can complete before sequence state is
mutated.

Build and test from `c/`:

```sh
make portable
make portable-test
make portable-bench
```
