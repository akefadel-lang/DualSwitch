# Architecture overview

DualSwitch processes fixed size records in a CPU resident pipeline. The evaluated receive path first checks record integrity, then performs authenticated decryption and updates replay state for accepted records. The processing model keeps worker ownership explicit so that concurrent work can avoid unnecessary sharing.

The project has C, Python, Go and Rust implementations. A strict interoperability check built the same 338 byte record in each language and verified all 16 builder and verifier pairs. The public snapshot reports that outcome; it does not include the complete protocol implementation or test vectors.

The measured C path can select processor specific acceleration when the host supports it. On the measured machine, SHA instructions, AVX2, AVX-512 and the relevant AES acceleration paths were exercised. The published numbers describe that specific configuration and should not be assumed for other CPUs.

This is a behavioral overview. Internal data structures, security sensitive implementation details and optimization code remain outside this snapshot.
