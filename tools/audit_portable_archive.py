#!/usr/bin/env python3
"""Fail if the portable archive accidentally links platform/runtime dependencies."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys

DENIED_MEMBER = re.compile(r"(avx|shani|gcm|openssl|worker|domain|host_health)", re.I)
DENIED_SYMBOL = re.compile(
    r"\b(EVP_|HMAC_|CRYPTO_|OPENSSL_|pthread_|malloc|calloc|realloc|free|"
    r"__cpu_indicator_init|__cpu_model|__get_cpuid)"
)
DENIED_DISASSEMBLY = re.compile(
    r"\b(sha256rnds2|sha256msg1|sha256msg2|ymm[0-9]+|zmm[0-9]+|"
    r"vzeroupper|vp[a-z0-9]+|vmov[a-z0-9]+)", re.I
)


def run(*args: str) -> str:
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE).stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        members = [line.strip() for line in run("ar", "t", str(args.archive)).splitlines() if line.strip()]
        undefined = run("nm", "-u", str(args.archive))
        disassembly = run("objdump", "-d", str(args.archive))
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"PORTABLE ARCHIVE AUDIT FAIL: {exc}", file=sys.stderr)
        return 1
    bad_members = [member for member in members if DENIED_MEMBER.search(member)]
    bad_symbols = sorted(set(DENIED_SYMBOL.findall(undefined)))
    bad_instructions = sorted(set(DENIED_DISASSEMBLY.findall(disassembly)))
    if bad_members or bad_symbols or bad_instructions:
        if bad_members:
            print("denied archive members: " + ", ".join(bad_members), file=sys.stderr)
        if bad_symbols:
            print("denied undefined symbols: " + ", ".join(bad_symbols), file=sys.stderr)
        if bad_instructions:
            print("denied accelerated instructions/registers: " + ", ".join(bad_instructions), file=sys.stderr)
        print("PORTABLE ARCHIVE AUDIT FAIL", file=sys.stderr)
        return 1
    print(f"PORTABLE ARCHIVE AUDIT PASS: {len(members)} objects; no OpenSSL/pthread/heap/x86 backend or AVX/SHA-NI instruction dependency")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
