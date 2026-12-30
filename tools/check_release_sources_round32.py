#!/usr/bin/env python3
"""Fail closed when a DualSwitch source release is incomplete.

Round 31 was shipped without several tools still referenced by its Makefile,
release gates and provenance manifests. This checker validates the operational
source surface without generating bytecode or build artifacts.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
from pathlib import Path
import subprocess
import sys

HISTORICAL_HASHES = {
    "c/autotune_round15.py": "b38e06f1433c345d530dc33121d39f48da3114f4c95e51a5f89c1a4b15c08fe7",
    "c/autotune_round16.py": "7f0eed9ecfd74cf625710e5704bba923e80a61f45092a03ef14cf30040b47ff7",
    "c/autotune_round18.py": "4da8bd331279eaafa0d7b9dfa7a4b0bba7614378511e08be36991c29a8815b10",
    "c/autotune_round18_per_worker.py": "2397e20dee212f96f21d60985e8d9b50caaaf6fadaf128bca32b69492d9882dc",
    "c/autotune_round25.py": "0f6d8c161aa0daef427e342fb56d08d2a273896eed30ca025ead65d4e8c457dd",
    "c/autotune_round26.py": "5782ef9dbdd88150c06df7a9468a039a66b817d5765162c9c16f49be6549f7c4",
    "c/calibrate_round27_capacity.py": "dea54cba6a9c1c8df7bac09e6747c7074039855bdab5362c652996dddfbb1d21",
    "c/calibrate_round28_capacity.py": "a8b6c40319724808182fd9fe4dea9c4fae2c73aacdf4e2569e00875ce1354e00",
    "ci/run_round28_ci.sh": "a6272a2356292fa730a08cea169911760e89a220980d94fe75b6ef5d988c1817",
}

REQUIRED_CURRENT = (
    "c/Makefile",
    "c/test_isa_dispatch_round32.c",
    "interop/run_4x4.py",
    "tools/run_round30_release_gate.py",
    "tools/run_round31_release_gate.py",
    "tools/run_round32_release_gate.py",
    "tools/check_release_sources_round32.py",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = Path(args.root).resolve()
    errors: list[str] = []

    for relative in (*HISTORICAL_HASHES, *REQUIRED_CURRENT):
        if not (root / relative).is_file():
            errors.append(f"missing required source: {relative}")

    for relative, expected in HISTORICAL_HASHES.items():
        path = root / relative
        if path.is_file():
            actual = sha256(path)
            if actual != expected:
                errors.append(
                    f"historical source hash mismatch: {relative}: "
                    f"expected={expected} actual={actual}"
                )

    for base in (root / "c", root / "tools", root / "interop"):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (OSError, UnicodeError, SyntaxError) as exc:
                errors.append(f"Python syntax/read failure: {path.relative_to(root)}: {exc}")

    for base in (root / "ci", root / "tools"):
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.sh")):
            result = subprocess.run(
                ["bash", "-n", str(path)], text=True, capture_output=True
            )
            if result.returncode != 0:
                detail = (result.stderr or result.stdout).strip()
                errors.append(f"shell syntax failure: {path.relative_to(root)}: {detail}")

    if errors:
        print("ROUND32 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print(
        "ROUND32 RELEASE SOURCE CHECK: PASS "
        f"({len(HISTORICAL_HASHES)} historical hashes; Python/shell syntax)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
