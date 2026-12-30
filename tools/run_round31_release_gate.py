#!/usr/bin/env python3
"""Run the Round 31 release gate from independent clean build states."""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
C_DIR = ROOT / "c"


def run(command: list[str], cwd: Path) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--strict-interop",
        action="store_true",
        help="require C, Python, Go and Rust (16/16)",
    )
    args = parser.parse_args()

    run(["make", "clean"], C_DIR)
    run(["make", "round31-test"], C_DIR)
    run([sys.executable, "-m", "pytest", "-q"], ROOT / "python")
    run(["go", "test", "./..."], ROOT / "go")
    run(["go", "test", "-race", "./..."], ROOT / "go")

    # Deliberately rebuild interop from a second clean state so sanitizer or
    # alternate-compiler objects cannot leak into the normal release link.
    run(["make", "clean"], C_DIR)
    interop = [sys.executable, "interop/run_4x4.py"]
    if args.strict_interop:
        interop.append("--strict")
    run(interop, ROOT)

    if not args.strict_interop and shutil.which("cargo") is None:
        print("ROUND31 RELEASE GATE: PASS "
              "(Rust toolchain unavailable; 9/9 available interop)")
    else:
        print("ROUND31 RELEASE GATE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
