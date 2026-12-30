#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

PREFIX = "ROUND38_CPU_PROCESSING "


def parse_workers(value: str) -> list[int]:
    workers = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        number = int(item)
        if number < 1:
            raise ValueError("worker counts must be positive")
        workers.append(number)
    if not workers:
        raise ValueError("at least one worker count is required")
    return workers


def parse_line(line: str) -> dict[str, object]:
    if not line.startswith(PREFIX):
        raise ValueError("missing Round38 output prefix")
    fields: dict[str, object] = {}
    integer_keys = {
        "workers", "sessions", "batches_per_worker", "span", "prefetch",
        "pinned", "resolved_batch16", "resolved_batch32", "resolved_evp",
        "resolved_vaes_mb16", "startup_self_test", "packets", "records",
        "accepted", "rejected", "descriptors", "max_queue_depth",
        "queue_full",
    }
    for token in line[len(PREFIX):].strip().split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if "/" in value and key in {"pinned", "startup_self_test"}:
            value = value.split("/", 1)[0]
        if key in integer_keys:
            fields[key] = int(value)
        else:
            try:
                fields[key] = float(value)
            except ValueError:
                fields[key] = value
    required = {
        "workers", "records", "accepted", "rejected", "measured_s",
        "measured_ms", "mrecords_s", "ns_record", "us_batch32",
        "wall_gbps", "cpu_gbps_per_core",
        "projected_worker_capacity_gbps", "resolved_batch32",
        "resolved_vaes_mb16", "startup_self_test",
    }
    missing = sorted(required - fields.keys())
    if missing:
        raise ValueError("missing fields: " + ", ".join(missing))
    return fields


def percentile_nearest_rank(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[index]


def cv_percent(values: list[float]) -> float:
    mean = statistics.mean(values)
    return statistics.pstdev(values) / mean * 100.0 if mean else 0.0


def summarize(runs: list[dict[str, object]]) -> dict[str, object]:
    wall = [float(run["wall_gbps"]) for run in runs]
    ns_record = [float(run["ns_record"]) for run in runs]
    us_batch = [float(run["us_batch32"]) for run in runs]
    active_ms = [float(run["measured_ms"]) for run in runs]
    mrecords = [float(run["mrecords_s"]) for run in runs]
    cpu_core = [float(run["cpu_gbps_per_core"]) for run in runs]
    cpu_capacity = [float(run["projected_worker_capacity_gbps"]) for run in runs]
    thread_cpu_s = [float(run.get("thread_cpu_s", 0.0)) for run in runs]
    workers = int(runs[0]["workers"])
    per_worker_cpu_ms = [value * 1000.0 / workers for value in thread_cpu_s]
    return {
        "runs": len(runs),
        "wall_gbps": {
            "values": wall,
            "p20": percentile_nearest_rank(wall, 0.20),
            "median": statistics.median(wall),
            "maximum": max(wall),
            "cv_percent": cv_percent(wall),
        },
        "mrecords_s": {
            "p20": percentile_nearest_rank(mrecords, 0.20),
            "median": statistics.median(mrecords),
            "maximum": max(mrecords),
        },
        "ns_record": {
            "p80": percentile_nearest_rank(ns_record, 0.80),
            "median": statistics.median(ns_record),
            "minimum": min(ns_record),
        },
        "us_batch32": {
            "p80": percentile_nearest_rank(us_batch, 0.80),
            "median": statistics.median(us_batch),
            "minimum": min(us_batch),
        },
        "active_ms": {
            "median": statistics.median(active_ms),
            "minimum": min(active_ms),
            "maximum": max(active_ms),
        },
        "cpu_gbps_per_core": {
            "p20": percentile_nearest_rank(cpu_core, 0.20),
            "median": statistics.median(cpu_core),
            "maximum": max(cpu_core),
            "cv_percent": cv_percent(cpu_core),
        },
        "projected_worker_capacity_gbps": {
            "p20": percentile_nearest_rank(cpu_capacity, 0.20),
            "median": statistics.median(cpu_capacity),
            "maximum": max(cpu_capacity),
            "cv_percent": cv_percent(cpu_capacity),
        },
        "thread_cpu_s": {
            "median": statistics.median(thread_cpu_s),
            "minimum": min(thread_cpu_s),
            "maximum": max(thread_cpu_s),
        },
        "per_worker_cpu_ms": {
            "median": statistics.median(per_worker_cpu_ms),
            "minimum": min(per_worker_cpu_ms),
            "maximum": max(per_worker_cpu_ms),
        },
        "cpu_time_metric_reliable": min(per_worker_cpu_ms) >= 20.0,
        "native_workers_all_runs": all(
            int(run["resolved_batch32"]) == int(run["workers"])
            and int(run["resolved_vaes_mb16"]) == int(run["workers"])
            and int(run["startup_self_test"]) == int(run["workers"])
            for run in runs
        ),
        "all_records_accepted": all(
            int(run["accepted"]) == int(run["records"])
            and int(run["rejected"]) == 0
            for run in runs
        ),
    }


def run_once(args: argparse.Namespace, workers: int, run_index: int) -> dict[str, object]:
    env = os.environ.copy()
    env["DP_ENABLE_VAES_MB16"] = "1"
    env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
    if args.require_native:
        env["DP_R38_REQUIRE_NATIVE"] = "1"
    command = [
        str(args.bench), str(workers), str(args.batches), args.backend,
        str(args.prefetch), str(args.span), args.ingress,
    ]
    completed = subprocess.run(
        command,
        cwd=args.bench.parent,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=args.timeout_seconds,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"benchmark failed workers={workers} run={run_index} "
            f"rc={completed.returncode}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    matching = [line for line in completed.stdout.splitlines()
                if line.startswith(PREFIX)]
    if not matching:
        raise RuntimeError("benchmark did not produce Round38 output")
    parsed = parse_line(matching[-1])
    parsed["run_index"] = run_index
    parsed["raw_line"] = matching[-1]
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Repeat and summarize DualSwitch Round38 CPU processing runs."
    )
    parser.add_argument("--bench", type=Path, required=True)
    parser.add_argument("--workers", default="1,2,4,8")
    parser.add_argument("--batches", type=int, default=2048)
    parser.add_argument("--span", type=int, default=512)
    parser.add_argument("--prefetch", type=int, default=1)
    parser.add_argument("--backend", default="batch32")
    parser.add_argument("--ingress", choices=("direct", "queue"), default="direct")
    parser.add_argument("--repeats", type=int, default=9)
    parser.add_argument("--settle-ms", type=int, default=250)
    parser.add_argument("--timeout-seconds", type=float, default=180.0)
    parser.add_argument("--require-native", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    args.bench = args.bench.resolve()
    if not args.bench.is_file():
        parser.error(f"benchmark not found: {args.bench}")
    if args.batches < 1 or args.span < 1 or args.span > args.batches:
        parser.error("batches/span must satisfy batches >= span >= 1")
    if args.repeats < 1:
        parser.error("repeats must be positive")
    workers_list = parse_workers(args.workers)

    raw: dict[str, list[dict[str, object]]] = {str(w): [] for w in workers_list}
    # Rotate worker-count order so no point always runs in the same thermal slot.
    for repeat in range(args.repeats):
        offset = repeat % len(workers_list)
        order = workers_list[offset:] + workers_list[:offset]
        for workers in order:
            result = run_once(args, workers, repeat)
            raw[str(workers)].append(result)
            print(
                f"workers={workers} run={repeat} "
                f"wall={float(result['wall_gbps']):.6f} Gbps "
                f"time={float(result['measured_ms']):.3f} ms "
                f"record={float(result['ns_record']):.3f} ns",
                flush=True,
            )
            if args.settle_ms:
                time.sleep(args.settle_ms / 1000.0)

    summaries = {key: summarize(value) for key, value in raw.items()}
    output = {
        "schema": "doublepulse.round38.cpu-processing.v1",
        "configuration": {
            "workers": workers_list,
            "batches_per_worker": args.batches,
            "span": args.span,
            "prefetch": args.prefetch,
            "backend": args.backend,
            "ingress": args.ingress,
            "repeats": args.repeats,
            "settle_ms": args.settle_ms,
            "require_native": args.require_native,
            "record_bytes": 338,
            "batch_records": 32,
        },
        "summaries": summaries,
        "runs": raw,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, indent=2) + "\n")
    print(json.dumps(summaries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
