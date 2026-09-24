# Limitations

The benchmarks measure CPU and memory processing under a synthetic, in memory workload. They do not include a network interface, packet transport, operating system networking costs or a deployed service. Reported Gbit/s values are calculated from the number of 338 byte records processed, not measured on a wire.

The full receive, streaming prefilter and hot cache prefilter workloads perform different amounts of work. Their rates are presented separately. Results depend on the host CPU, memory, compiler, thermal state, scheduling and WSL configuration. One accepted run does not establish a distribution across machines or dates.

The published snapshot does not contain the private implementation or full raw logs. The reported hashes identify the retained evidence, but independent reproduction of the source build is not possible from this snapshot alone. The private working tree used for the run contained changes beyond its last committed baseline; the baseline commit by itself does not identify the exact tested source state.

The 600 second memory soak observed a narrow resident memory range in that workload. The five cycle session pool test does not prove absence of a memory leak over longer lifetimes or other allocation patterns. No general security certification or deployment guarantee is implied by the passing tests.
