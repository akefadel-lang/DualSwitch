#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ast
import hashlib
import subprocess
import sys
from pathlib import Path

REQUIRED = (
    "tools/check_release_sources_round40.py",
    "c/test_round40_cross_batch_pipeline.c",
    "c/test_round40_worker_lifecycle.c",
    "c/bench_round40_cross_batch_ab.c",
    "CHANGES_ROUND40_FI.md",
    "RESULTS_ROUND40_FI.md",
    "SECURITY_ROUND40_FI.md",
    "ROUND40_NEXT_STEP_FI.md",
    "validation/round40/cross_batch_ab_8192x9.log",
    "validation/round40/prefetch_line_matrix.json",
)

LOCKED_HASHES = {
    "c/dp_fast_verify_batch.c": "c57fd6e99a05402ba35dd4d271f16af737fb04904ad3350df95409958fdbfa8a",
    "c/dp_sha256_avx512.c": "b0a2fd94cc8e5d5484bf7497c6efc5522d8c16b23e03b1ebe516f3a34b4cf2ff",
    "c/dp_hmac_multibuf.c": "d8fbd55bd472a658a1c2ed32056b6c98090c465a7c0288f807badf63246ed6e7",
    "c/dp_gcm_mb.c": "54a0018696f3d37d018ad9e9de608024809e584800c639b7c5d50494f916cf09",
    "c/dp_replay_window.c": "0d2b5fffeb7c9812ed4a9a2bde82bd7c3ad976e4245d918cde3d6a3c7a45798a",
    "c/test_round39_half_pipeline.c": "249b6c51632a56492aeea67130adfa756a9a6687a13abefb9f26cca3989ab8e0",
    "c/bench_round39_timing_balance.c": "8ac8aa10b2632712624b43bc4deba1b8af24f7c758911bd0a7f6d3214772a869",
    "c/bench_round39_schedule_ab.c": "88952155d0cacfb616e75b8389dfcff6a3e333f320320d6c6b7c76afcabcca3f",
}

ROUND40_HASHES = {
    "c/dp_block240.c": "b049267afdf2a7ff4a08799c6ba32e4e4c6986f123a9219ff9bcae2d22a7770c",
    "c/dp_block240.h": "d917e240014f75d83368ff3703c5b9a01f426ff07330286fdb69a2067b0ed8aa",
    "c/dp_worker_runtime.c": "3c91e6bbee209a4f43dddecec34a276d6a16dcf79a4437e05f51586292b39dba",
    "c/test_round40_cross_batch_pipeline.c": "d15b646f7e409ecf2ec11244ce92a3b2ddeb75f6f35e9a6fbe6ca2281c3d4337",
    "c/test_round40_worker_lifecycle.c": "9b670de590962e0097978844d82365df9d70a4f0db6c1e871aac4c26754bcef1",
    "c/bench_round40_cross_batch_ab.c": "fe793dc7f8448eee5a807511fcc805f1cb57ee34e07c32bba05ee8c4f5fee03f",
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
            errors.append("missing required Round40 source: " + relative)

    for group_name, hashes in (
        ("locked", LOCKED_HASHES),
        ("Round40", ROUND40_HASHES),
    ):
        for relative, expected in hashes.items():
            path = root / relative
            if not path.is_file():
                errors.append(f"missing {group_name} source: {relative}")
            else:
                actual = sha256(path)
                if actual != expected:
                    errors.append(
                        f"{group_name} source hash mismatch: {relative}: "
                        f"expected {expected}, got {actual}"
                    )

    try:
        ast.parse((root / "tools/check_release_sources_round40.py").read_text())
    except Exception as exc:
        errors.append("Round40 checker syntax/read failure: " + str(exc))

    makefile = (root / "c/Makefile").read_text() if (root / "c/Makefile").is_file() else ""
    for token in (
        "round40-source-test",
        "round40-test",
        "round40-bench",
        "test_round40_cross_batch_pipeline",
        "test_round40_worker_lifecycle",
        "bench_round40_cross_batch_ab",
    ):
        if token not in makefile:
            errors.append("Makefile missing Round40 token: " + token)

    block = (root / "c/dp_block240.c").read_text() if (root / "c/dp_block240.c").is_file() else ""
    for token in (
        "Round 40 cross-batch software pipeline",
        "next batch is immutable",
        "DP_ROUND40_NEXT_PREFETCH_LINES 2",
        "dp_b240_receive_packed32_owned_count_prefetch_next",
    ):
        if token not in block:
            errors.append("Round40 block240 token missing: " + token)

    worker = (root / "c/dp_worker_runtime.c").read_text() if (root / "c/dp_worker_runtime.c").is_file() else ""
    for token in (
        "prefetch_distance == 1u",
        "park_drained_worker_until_stop",
        "Direct-owned workers publish drained",
    ):
        if token not in worker:
            errors.append("Round40 worker token missing: " + token)

    if errors:
        print("ROUND40 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print("- " + error, file=sys.stderr)
        return 1

    print(
        "ROUND40 RELEASE SOURCE CHECK: PASS "
        "(Round37 chain + locked crypto/Round39 timing + cross-batch hint + direct lifecycle)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
