#!/usr/bin/env python3
"""Run the Round 30 release gate from clean build states.

The C correctness gate and the cross-language matrix are intentionally built
from separate clean states. This prevents ASan/UBSan or alternate compiler
objects from leaking into a normal interop link.
"""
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
    run(["make", "round30-test"], C_DIR)
    run([sys.executable, "-m", "pytest", "-q"], ROOT / "python")
    run(["go", "test", "./..."], ROOT / "go")
    run(["go", "test", "-race", "./..."], ROOT / "go")

    interop = [sys.executable, "interop/run_4x4.py"]
    if args.strict_interop:
        interop.append("--strict")
    run(interop, ROOT)

    if not args.strict_interop and shutil.which("cargo") is None:
        print("ROUND30 RELEASE GATE: PASS (Rust toolchain unavailable; 9/9 available interop)")
    else:
        print("ROUND30 RELEASE GATE: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
