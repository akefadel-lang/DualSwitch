#!/usr/bin/env python3
"""Measure the Round 34 direct full receiver without worker multiplication."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import time
from typing import Any


def nearest_rank(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def cv(values: list[float]) -> float:
    mean = statistics.fmean(values)
    return statistics.pstdev(values) / mean if mean else 0.0


def parse_kv(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for token in line.split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        result[key] = value
    return result


def run_once(binary: Path, c_dir: Path, single_packets: int, batches: int,
             timeout: int) -> dict[str, Any]:
    env = os.environ.copy()
    env["DP_ENABLE_VAES_MB16"] = "1"
    env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
    completed = subprocess.run(
        [str(binary), str(single_packets), str(batches)],
        cwd=c_dir,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"receiver benchmark failed rc={completed.returncode}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    single_line = next(
        (line for line in completed.stdout.splitlines()
         if "metric=single_packet_receive" in line), None
    )
    batch_line = next(
        (line for line in completed.stdout.splitlines()
         if "metric=batch32_full_receiver" in line), None
    )
    if single_line is None or batch_line is None:
        raise RuntimeError(f"missing benchmark result line\n{completed.stdout}")
    single = parse_kv(single_line)
    batch = parse_kv(batch_line)
    expected = batches * 32
    if int(batch["packets"]) != expected:
        raise RuntimeError(
            f"packet invariant failed: got={batch['packets']} expected={expected}"
        )
    return {
        "single": {
            "wire_gbps": float(single["wire_gbps"]),
            "mpps": float(single["mpps"]),
            "p50_ns": int(single["p50_ns"]),
            "p95_ns": int(single["p95_ns"]),
            "p99_ns": int(single["p99_ns"]),
            "prefilter": single["prefilter"],
            "gcm": single["gcm"],
        },
        "batch32": {
            "wire_gbps": float(batch["wire_gbps"]),
            "mpps": float(batch["mpps"]),
            "batch_p50_ns": int(batch["batch_p50_ns"]),
            "batch_p95_ns": int(batch["batch_p95_ns"]),
            "batch_p99_ns": int(batch["batch_p99_ns"]),
            "prefilter": batch["prefilter"],
            "gcm": batch["gcm"],
        },
    }


def summarize(records: list[dict[str, Any]], key: str) -> dict[str, Any]:
    rows = [record[key] for record in records]
    wire = [float(row["wire_gbps"]) for row in rows]
    result: dict[str, Any] = {
        "runs": len(rows),
        "wire_gbps_p20": nearest_rank(wire, 0.20),
        "wire_gbps_median": statistics.median(wire),
        "wire_gbps_max": max(wire),
        "wire_gbps_cv": cv(wire),
        "prefilter": rows[0]["prefilter"],
        "gcm": rows[0]["gcm"],
    }
    if key == "batch32":
        result["batch_p50_ns_median"] = statistics.median(
            int(row["batch_p50_ns"]) for row in rows
        )
        result["batch_p95_ns_median"] = statistics.median(
            int(row["batch_p95_ns"]) for row in rows
        )
        result["batch_p99_ns_median"] = statistics.median(
            int(row["batch_p99_ns"]) for row in rows
        )
    else:
        result["p50_ns_median"] = statistics.median(
            int(row["p50_ns"]) for row in rows
        )
        result["p95_ns_median"] = statistics.median(
            int(row["p95_ns"]) for row in rows
        )
        result["p99_ns_median"] = statistics.median(
            int(row["p99_ns"]) for row in rows
        )
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path,
                        default=Path(__file__).resolve().parents[1])
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--single-packets", type=int, default=8192)
    parser.add_argument("--batches", type=int, default=4096)
    parser.add_argument("--repeats", type=int, default=9)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--settle-ms", type=int, default=100)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if min(args.single_packets, args.batches, args.repeats) <= 0 or \
       args.warmups < 0 or args.settle_ms < 0:
        parser.error("counts/repeats must be positive; warmups/settle non-negative")
    root = args.root.resolve()
    c_dir = root / "c"
    binary = (args.binary or c_dir / "bench_cpu_standard_receiver").resolve()
    if not binary.is_file():
        parser.error(f"benchmark binary not found: {binary}")
    output = args.output or root / "validation" / "round34" / "direct_receiver.json"
    if not output.is_absolute():
        output = root / output
    output.parent.mkdir(parents=True, exist_ok=True)

    for _ in range(args.warmups):
        run_once(binary, c_dir, args.single_packets, args.batches, args.timeout)
        if args.settle_ms:
            time.sleep(args.settle_ms / 1000.0)

    records: list[dict[str, Any]] = []
    for _ in range(args.repeats):
        records.append(run_once(
            binary, c_dir, args.single_packets, args.batches, args.timeout
        ))
        if args.settle_ms:
            time.sleep(args.settle_ms / 1000.0)

    result = {
        "schema": "doublepulse.round34.direct-receiver.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification": {
            "path": "direct_full_receiver",
            "includes": [
                "commitment/prefilter", "HMAC A", "HMAC B",
                "AES-256-GCM/AAD", "owned replay batch commit",
            ],
            "excludes": [
                "gateway routing", "worker scheduler", "NIC/transport I/O",
                "calculated worker multiplication",
            ],
        },
        "parameters": {
            "single_packets": args.single_packets,
            "batch32_groups": args.batches,
            "repeats": args.repeats,
            "warmups": args.warmups,
            "settle_ms": args.settle_ms,
        },
        "summary": {
            "single": summarize(records, "single"),
            "batch32": summarize(records, "batch32"),
        },
        "runs": records,
    }
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    print(json.dumps(result["summary"], indent=2, sort_keys=True))
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print(f"ROUND34 RECEIVER GATE: FAIL: {exc}", file=os.sys.stderr)
        raise SystemExit(1)
