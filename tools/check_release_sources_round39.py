#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
import hashlib
import subprocess
import sys
from pathlib import Path

REQUIRED = (
    "tools/check_release_sources_round39.py",
    "tools/run_round38_cpu_processing.py",
    "c/test_round39_half_pipeline.c",
    "c/bench_round39_timing_balance.c",
    "c/bench_round39_schedule_ab.c",
    "c/bench_cpu_processing_round38.c",
    "CHANGES_ROUND39_FI.md",
    "RESULTS_ROUND39_FI.md",
    "SECURITY_ROUND39_FI.md",
    "ROUND39_NEXT_STEP_FI.md",
)

# Round 39 is allowed to change dp_block240.c, the Makefile and add focused
# tests/benchmarks/docs.  All lower crypto primitives, replay and worker
# runtime must remain byte-identical to the trusted Round 38 checkpoint.
ROUND38_LOCKED_HASHES = {
    "c/dp_fast_verify_batch.c": "c57fd6e99a05402ba35dd4d271f16af737fb04904ad3350df95409958fdbfa8a",
    "c/dp_sha256_avx512.c": "b0a2fd94cc8e5d5484bf7497c6efc5522d8c16b23e03b1ebe516f3a34b4cf2ff",
    "c/dp_hmac_multibuf.c": "d8fbd55bd472a658a1c2ed32056b6c98090c465a7c0288f807badf63246ed6e7",
    "c/dp_worker_runtime.c": "190434524399af628c1e9b1d0879b300cdeab9c0e308b516ea272d620b178e48",
    "c/dp_gcm_mb.c": "54a0018696f3d37d018ad9e9de608024809e584800c639b7c5d50494f916cf09",
    "c/dp_replay_window.c": "0d2b5fffeb7c9812ed4a9a2bde82bd7c3ad976e4245d918cde3d6a3c7a45798a",
    "c/bench_cpu_processing_round38.c": "c6d1539fae91139ecbf9228ce4adbe276f427c1da8f38685328ae6decddd4cf4",
    "tools/run_round38_cpu_processing.py": "0274ba2f4b3c7208b1758a76cbb8ec2a58da8fb4ea5398c9cead30d0f83b1895",
}

ROUND39_HASHES = {
    "c/dp_block240.c": "c8546f5f5a9678325e5b9ad1a59a5fd54dacc060c2d82144c0b854102b2e2e25",
    "c/test_round39_half_pipeline.c": "249b6c51632a56492aeea67130adfa756a9a6687a13abefb9f26cca3989ab8e0",
    "c/bench_round39_timing_balance.c": "8ac8aa10b2632712624b43bc4deba1b8af24f7c758911bd0a7f6d3214772a869",
    "c/bench_round39_schedule_ab.c": "88952155d0cacfb616e75b8389dfcff6a3e333f320320d6c6b7c76afcabcca3f",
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
        "root", nargs="?", default=Path(__file__).resolve().parents[1]
    )
    root = Path(parser.parse_args().root).resolve()
    errors: list[str] = []

    # Round 38's own gate intentionally hash-locks dp_block240.c and therefore
    # cannot be reused after this controlled hot-path change.  Validate the
    # complete Round 37 chain, then lock Round 38 measurement/runtime sources
    # explicitly below.
    base = subprocess.run(
        [sys.executable, str(root / "tools/check_release_sources_round37.py"), str(root)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if base.returncode:
        errors.append(
            "Round37 source gate failed: "
            + (base.stderr.strip() or base.stdout.strip())
        )

    for relative in REQUIRED:
        if not (root / relative).is_file():
            errors.append("missing required source: " + relative)

    for relative, expected in ROUND38_LOCKED_HASHES.items():
        path = root / relative
        if not path.is_file():
            errors.append("missing locked Round38 source: " + relative)
        elif sha256(path) != expected:
            errors.append("locked Round38 source changed: " + relative)

    for relative, expected in ROUND39_HASHES.items():
        path = root / relative
        if not path.is_file():
            errors.append("missing Round39 source: " + relative)
        elif sha256(path) != expected:
            errors.append("Round39 source hash mismatch: " + relative)

    try:
        ast.parse((root / "tools/check_release_sources_round39.py").read_text())
    except Exception as exc:
        errors.append("Round39 checker syntax/read failure: " + str(exc))

    makefile = (root / "c/Makefile").read_text() if (root / "c/Makefile").is_file() else ""
    for token in (
        "round39-source-test", "round39-test", "round39-bench",
        "test_round39_half_pipeline", "bench_round39_timing_balance",
        "bench_round39_schedule_ab", "round38_measurement_contract.json",
    ):
        if token not in makefile:
            errors.append("Makefile missing Round39 token: " + token)

    block = (root / "c/dp_block240.c").read_text() if (root / "c/dp_block240.c").is_file() else ""
    for token in (
        "Round 39 native Batch32 half-pipeline",
        "low prefilter -> low GCM -> high prefilter -> high GCM -> replay32",
        "provisional bytes",
        "Fetch the two high-half cache lines",
    ):
        if token not in block:
            errors.append("Round39 half-pipeline token missing: " + token)

    test = (root / "c/test_round39_half_pipeline.c").read_text() if (root / "c/test_round39_half_pipeline.c").is_file() else ""
    for token in (
        "native half-pipeline", "mixed rejects", "wrong AES key",
        "replay and cleansing",
    ):
        if token not in test:
            errors.append("Round39 regression token missing: " + token)

    if errors:
        print("ROUND39 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print("- " + error, file=sys.stderr)
        return 1

    print(
        "ROUND39 RELEASE SOURCE CHECK: PASS "
        "(Round37 chain + locked Round38 runtime/measurement + native half-pipeline only)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
