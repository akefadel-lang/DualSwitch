# Optional x86 acceleration backends

The existing SHA-NI, AVX2, AVX-512, VAES and VPCLMUL sources remain in the
parent `c/` directory for compatibility with the historical Round 9-27 build.
They are optional acceleration backends, not dependencies of `make portable`.

A later mechanical move may place those translation units here after all
include paths and historical patches are frozen. The target-first build
boundary is already enforced by the Makefile now; no x86 object is linked into
`libdoublepulse_portable.a`.
