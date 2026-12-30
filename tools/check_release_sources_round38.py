#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
import hashlib
import subprocess
import sys
from pathlib import Path

REQUIRED = (
    "tools/check_release_sources_round38.py",
    "tools/run_round38_cpu_processing.py",
    "c/bench_cpu_processing_round38.c",
    "CHANGES_ROUND38_FI.md",
    "RESULTS_ROUND38_FI.md",
    "SECURITY_ROUND38_FI.md",
    "ROUND38_NEXT_STEP_FI.md",
)

ROUND37_CRITICAL_HASHES = {
    "c/dp_block240.c": "93961d72c3cd3940e813a7033731541441a18479868cfbdbbb69082f1d332e67",
    "c/dp_fast_verify_batch.c": "c57fd6e99a05402ba35dd4d271f16af737fb04904ad3350df95409958fdbfa8a",
    "c/dp_sha256_avx512.c": "b0a2fd94cc8e5d5484bf7497c6efc5522d8c16b23e03b1ebe516f3a34b4cf2ff",
    "c/dp_hmac_multibuf.c": "d8fbd55bd472a658a1c2ed32056b6c98090c465a7c0288f807badf63246ed6e7",
    "c/dp_worker_runtime.c": "190434524399af628c1e9b1d0879b300cdeab9c0e308b516ea272d620b178e48",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "root", nargs="?",
        default=Path(__file__).resolve().parents[1],
    )
    root = Path(parser.parse_args().root).resolve()
    errors: list[str] = []

    base = subprocess.run(
        [sys.executable, str(root / "tools/check_release_sources_round37.py"), str(root)],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if base.returncode:
        errors.append(
            "Round37 source gate failed: "
            + (base.stderr.strip() or base.stdout.strip())
        )

    for relative in REQUIRED:
        if not (root / relative).is_file():
            errors.append("missing required source: " + relative)

    for relative, expected in ROUND37_CRITICAL_HASHES.items():
        path = root / relative
        if not path.is_file():
            errors.append("missing critical Round37 source: " + relative)
        elif sha256(path) != expected:
            errors.append("critical Round37 source changed: " + relative)

    for script in (
        root / "tools/check_release_sources_round38.py",
        root / "tools/run_round38_cpu_processing.py",
    ):
        try:
            ast.parse(script.read_text())
        except Exception as exc:
            errors.append(f"Python syntax/read failure {script.name}: {exc}")

    makefile = (root / "c/Makefile").read_text() if (root / "c/Makefile").is_file() else ""
    for token in (
        "round38-source-test", "round38-test", "round38-bench",
        "bench_cpu_processing_round38",
    ):
        if token not in makefile:
            errors.append("Makefile missing Round38 token: " + token)

    benchmark = (root / "c/bench_cpu_processing_round38.c").read_text()
    for token in (
        "ROUND38_CPU_PROCESSING", "resolved_batch32",
        "resolved_vaes_mb16", "projected_worker_capacity_gbps",
        "DP_R38_REQUIRE_NATIVE",
    ):
        if token not in benchmark:
            errors.append("Round38 benchmark missing token: " + token)

    if errors:
        print("ROUND38 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print("- " + error, file=sys.stderr)
        return 1

    print(
        "ROUND38 RELEASE SOURCE CHECK: PASS "
        "(Round37 crypto/runtime locked + CPU-processing measurement only)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
