#!/usr/bin/env python3
"""Run the Round 33 measured full-gateway scaling sweep.

This driver never multiplies a single-worker result. Every point is a separate
synchronized multi-worker execution of the full static-Batch32 gateway path.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import time
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PREFIX = "ROUND33_GATEWAY_JSON "


def parse_workers(text: str) -> list[int]:
    values: list[int] = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        value = int(item)
        if value <= 0:
            raise argparse.ArgumentTypeError("worker counts must be positive")
        if value not in values:
            values.append(value)
    if not values:
        raise argparse.ArgumentTypeError("at least one worker count is required")
    return values


def percentile_nearest_rank(values: list[float], fraction: float) -> float:
    if not values:
        raise ValueError("empty percentile input")
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def population_cv(values: list[float]) -> float:
    mean = statistics.fmean(values)
    if mean == 0.0:
        return 0.0
    return statistics.pstdev(values) / mean


def run_command(command: list[str], cwd: Path, env: dict[str, str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


def run_once(binary: Path, c_dir: Path, workers: int, batches: int, timeout: int) -> dict[str, Any]:
    env = os.environ.copy()
    # These are opt-in permissions, not feature overrides. Round 32 dispatch
    # still requires CPUID, XCR0/OS state and the isolated exact probe.
    env["DP_ENABLE_VAES_MB16"] = "1"
    env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
    completed = run_command(
        [str(binary), str(workers), str(batches)], c_dir, env, timeout
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"benchmark failed workers={workers} rc={completed.returncode}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    payload_line = next(
        (line[len(PREFIX) :] for line in completed.stdout.splitlines() if line.startswith(PREFIX)),
        None,
    )
    if payload_line is None:
        raise RuntimeError(
            f"benchmark emitted no {PREFIX.strip()} line\nstdout:\n{completed.stdout}"
        )
    record = json.loads(payload_line)
    expected_packets = workers * batches * 32
    invariants = {
        "mode": record.get("mode") == "full_gateway_static_batch32",
        "workers": record.get("workers") == workers,
        "batches": record.get("batches_per_worker") == batches,
        "packets": record.get("packets") == expected_packets,
        "accepted": record.get("accepted") == expected_packets,
        "rejected": record.get("rejected") == 0,
        "span": int(record.get("active_span_ns", 0)) > 0,
        "overflow": record.get("overflow_pending") == 0,
        "self_tests": record.get("startup_self_test_workers") == workers,
    }
    failed = [name for name, ok in invariants.items() if not ok]
    if failed:
        raise RuntimeError(
            f"benchmark invariant failure workers={workers}: {', '.join(failed)}\n"
            f"record={json.dumps(record, sort_keys=True)}"
        )
    record["worker_lines"] = [
        line for line in completed.stdout.splitlines() if line.startswith("ROUND33_WORKER ")
    ]
    return record


def collect_host(root: Path) -> dict[str, Any]:
    host: dict[str, Any] = {
        "python": sys.version.split()[0],
        "logical_cpus": os.cpu_count(),
    }
    accel = root / "c" / "accel_check"
    if accel.exists():
        env = os.environ.copy()
        env["DP_ENABLE_VAES_MB16"] = "1"
        env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
        completed = run_command([str(accel)], root / "c", env, 30)
        host["accel_check_rc"] = completed.returncode
        host["accel_check"] = completed.stdout.strip().splitlines()
    return host


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    wire = [float(item["wire_gbps"]) for item in records]
    effective = [float(item["effective_cores"]) for item in records]
    start_skew = [float(item["start_skew_ns"]) for item in records]
    finish_skew = [float(item["finish_skew_ns"]) for item in records]
    active_span = [float(item["active_span_ns"]) for item in records]
    return {
        "runs": len(records),
        "wire_gbps_p20": percentile_nearest_rank(wire, 0.20),
        "wire_gbps_median": statistics.median(wire),
        "wire_gbps_max": max(wire),
        "wire_gbps_cv": population_cv(wire),
        "effective_cores_median": statistics.median(effective),
        "start_skew_ns_median": statistics.median(start_skew),
        "finish_skew_ns_median": statistics.median(finish_skew),
        "active_span_ns_median": statistics.median(active_span),
        "resolved_backends": {
            "batch16_workers": records[0]["batch16_workers"],
            "batch32_workers": records[0]["batch32_workers"],
            "sha_ni_workers": records[0]["sha_ni_workers"],
            "scalar_workers": records[0]["scalar_workers"],
            "openssl_evp_workers": records[0]["openssl_evp_workers"],
            "vaes_mb16_workers": records[0]["vaes_mb16_workers"],
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--workers", type=parse_workers, default=parse_workers("1,2,4,6,8"))
    parser.add_argument("--batches", type=int, default=2048)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--order", choices=("interleaved", "grouped"), default="interleaved")
    parser.add_argument("--settle-ms", type=int, default=100)
    parser.add_argument("--require-native-avx512", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    root = args.root.resolve()
    c_dir = root / "c"
    binary = (args.binary or c_dir / "bench_gateway_scale_round33").resolve()
    if args.batches <= 0 or args.repeats <= 0 or args.warmups < 0 or args.settle_ms < 0:
        parser.error("batches/repeats must be positive; warmups/settle-ms non-negative")
    if not binary.exists():
        parser.error(f"benchmark binary not found: {binary}")

    output = args.output or root / "validation" / "round33" / "gateway_scale.json"
    if not output.is_absolute():
        output = root / output
    output.parent.mkdir(parents=True, exist_ok=True)

    result: dict[str, Any] = {
        "schema": "doublepulse.round33.gateway-scale.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification": {
            "path": "full_gateway_static_batch32",
            "includes": [
                "commitment/prefilter",
                "HMAC A",
                "HMAC B",
                "AES-256-GCM/AAD",
                "replay check and commit",
                "worker runtime and gateway routing",
            ],
            "excludes": [
                "NIC/transport I/O",
                "dynamic packet coalescer copy/deadline",
                "calculated worker multiplication",
            ],
        },
        "parameters": {
            "workers": args.workers,
            "batches_per_worker": args.batches,
            "packets_per_batch": 32,
            "repeats": args.repeats,
            "warmups": args.warmups,
            "order": args.order,
            "settle_ms": args.settle_ms,
            "require_native_avx512": args.require_native_avx512,
        },
        "host": collect_host(root),
        "points": [],
    }

    records_by_workers: dict[int, list[dict[str, Any]]] = {
        workers: [] for workers in args.workers
    }

    for workers in args.workers:
        for _ in range(args.warmups):
            run_once(binary, c_dir, workers, args.batches, args.timeout)
            if args.settle_ms:
                time.sleep(args.settle_ms / 1000.0)

    if args.order == "grouped":
        schedule = [
            workers
            for workers in args.workers
            for _ in range(args.repeats)
        ]
    else:
        schedule = []
        for repeat in range(args.repeats):
            offset = repeat % len(args.workers)
            schedule.extend(args.workers[offset:] + args.workers[:offset])

    for workers in schedule:
        record = run_once(binary, c_dir, workers, args.batches, args.timeout)
        if args.require_native_avx512 and (
            record["batch32_workers"] != workers
            or record["vaes_mb16_workers"] != workers
        ):
            raise RuntimeError(
                "native AVX-512 acceptance requested but resolved backends "
                f"were batch32={record['batch32_workers']}/{workers} "
                f"vaes_mb16={record['vaes_mb16_workers']}/{workers}"
            )
        records_by_workers[workers].append(record)
        if args.settle_ms:
            time.sleep(args.settle_ms / 1000.0)

    print("Round 33 full-gateway measured scale")
    print("workers  p20_Gbps  median_Gbps  max_Gbps  CV       eff_cores  backend")
    for workers in args.workers:
        records = records_by_workers[workers]
        summary = summarize(records)
        point = {"workers": workers, "summary": summary, "runs": records}
        result["points"].append(point)
        backend = summary["resolved_backends"]
        backend_text = (
            f"b16={backend['batch16_workers']} b32={backend['batch32_workers']} "
            f"evp={backend['openssl_evp_workers']} vaes={backend['vaes_mb16_workers']}"
        )
        print(
            f"{workers:7d}  {summary['wire_gbps_p20']:9.3f}  "
            f"{summary['wire_gbps_median']:11.3f}  {summary['wire_gbps_max']:8.3f}  "
            f"{summary['wire_gbps_cv']:7.4f}  "
            f"{summary['effective_cores_median']:9.3f}  {backend_text}"
        )

    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print(f"ROUND33 GATE: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
