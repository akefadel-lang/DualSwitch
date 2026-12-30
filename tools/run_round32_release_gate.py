#!/usr/bin/env python3
"""Independent release gate for the Round 32 ISA-dispatch recovery.

The gate deliberately rebuilds historical and current C tests from separate
clean states, then validates language implementations and interop. Every
external command has an explicit timeout so an unavailable toolchain or a
stalled child cannot leave the release job running indefinitely.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
C_DIR = ROOT / "c"
CFLAGS_WERROR = (
    "-std=c11 -O2 -Wall -Wextra -Werror "
    "-Wno-deprecated-declarations -pthread"
)


def run(command: list[str], cwd: Path, timeout: int, env: dict[str, str]) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True, timeout=timeout, env=env)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--strict-interop",
        action="store_true",
        help="require C, Python, Go and Rust (16/16)",
    )
    parser.add_argument(
        "--skip-historical",
        action="store_true",
        help="skip the separate Round 9-28 regression chain",
    )
    args = parser.parse_args()

    env = os.environ.copy()
    env["CFLAGS"] = CFLAGS_WERROR
    env.setdefault("GOTOOLCHAIN", "local")
    env.setdefault("GOPROXY", "off")

    run([sys.executable, "tools/check_release_sources_round32.py", "."],
        ROOT, 120, env)

    if not args.skip_historical:
        run(["make", "clean"], C_DIR, 120, env)
        run(["make", "-j2", "round28-test"], C_DIR, 900, env)

    run(["make", "clean"], C_DIR, 120, env)
    run(["make", "-j2", "round31-test"], C_DIR, 900, env)
    run([sys.executable, "-m", "pytest", "-q"], ROOT / "python", 180, env)
    run(["go", "test", "-count=1", "-timeout=60s", "./..."],
        ROOT / "go", 120, env)
    run(["go", "test", "-race", "-count=1", "-timeout=60s", "./..."],
        ROOT / "go", 180, env)

    run(["make", "clean"], C_DIR, 120, env)
    interop = [sys.executable, "interop/run_4x4.py"]
    if args.strict_interop:
        interop.append("--strict")
    run(interop, ROOT, 300, env)

    if not args.strict_interop and shutil.which("cargo") is None:
        print(
            "ROUND32 RELEASE GATE: PASS "
            "(Rust toolchain unavailable; 9/9 available interop)"
        )
    else:
        print("ROUND32 RELEASE GATE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
