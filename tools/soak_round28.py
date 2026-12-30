#!/usr/bin/env python3
"""Run a timestamped Round 28 stability soak and preserve every sample."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def topology_document(script: Path) -> str:
    proc = subprocess.run([str(script)], text=True, capture_output=True, check=False)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(proc.stderr or "host fingerprint script failed")
    return proc.stdout


def parse_summary(stdout: str) -> dict[str, str]:
    line = next((line for line in stdout.splitlines() if line.startswith("round28 ")), "")
    if not line:
        return {}
    result: dict[str, str] = {}
    for token in shlex.split(line)[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            result[key] = value
    return result


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--batches", type=int, default=4096)
    parser.add_argument(
        "--mode",
        choices=("uniform", "skewed-unaware", "skewed-aware"),
        default="uniform",
    )
    parser.add_argument("--duration-seconds", type=float, default=3600.0)
    parser.add_argument("--interval-seconds", type=float, default=300.0)
    parser.add_argument(
        "--max-runs",
        type=int,
        default=0,
        help="0 means duration only; useful for deterministic CI smoke runs",
    )
    parser.add_argument("--output-prefix", type=Path, default=Path("round28_soak"))
    parser.add_argument("--topology-verified", action="store_true")
    parser.add_argument("--cpu-list", help="DP_CPU_LIST override")
    parser.add_argument("--fingerprint-script", type=Path)
    args = parser.parse_args()

    if not args.binary.is_file() or args.workers <= 0 or args.batches <= 0:
        parser.error("valid binary, positive workers and positive batches required")
    if args.duration_seconds <= 0 or args.interval_seconds < 0 or args.max_runs < 0:
        parser.error("invalid duration, interval or max-runs")

    binary = args.binary.resolve()
    fingerprint_script = args.fingerprint_script or (
        Path(__file__).resolve().parent / "capture_host_fingerprint.sh"
    )
    if not fingerprint_script.is_file():
        parser.error("host fingerprint script does not exist")
    try:
        topology_text = topology_document(fingerprint_script.resolve())
    except RuntimeError as exc:
        parser.error(str(exc))
    topology_fingerprint = hashlib.sha256(topology_text.encode("utf-8")).hexdigest()
    binary_sha256 = sha256_file(binary)

    prefix = args.output_prefix
    prefix.parent.mkdir(parents=True, exist_ok=True)
    json_path = prefix.with_suffix(".json")
    csv_path = prefix.with_suffix(".csv")
    raw_dir = prefix.parent / f"{prefix.name}_raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    start = time.monotonic()
    next_start = start
    run = 0
    while True:
        now = time.monotonic()
        if now - start >= args.duration_seconds and run > 0:
            break
        if args.max_runs and run >= args.max_runs:
            break
        if now < next_start:
            time.sleep(next_start - now)

        run += 1
        launched = time.monotonic()
        started_at_utc = utc_now()
        env = os.environ.copy()
        env.update(
            {
                "DP_R28_RESULT_CLASS": "sustained" if args.batches >= 4096 else "ab_short",
                "DP_R28_TOPOLOGY_VERIFIED": "1" if args.topology_verified else "0",
                "DP_R28_HEALTH_AUTO": "1",
                "DP_R28_REPLAY_METRICS": "1",
            }
        )
        if args.cpu_list:
            env["DP_CPU_LIST"] = args.cpu_list
        proc = subprocess.run(
            [str(binary), str(args.workers), str(args.batches), args.mode],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        completed = time.monotonic()
        fields = parse_summary(proc.stdout)

        raw_text_path = raw_dir / f"run_{run:04d}.txt"
        raw_text_path.write_text(
            proc.stdout + ("\n--- STDERR ---\n" + proc.stderr if proc.stderr else ""),
            encoding="utf-8",
        )
        raw_json_path = raw_dir / f"run_{run:04d}.json"
        try:
            parsed_gbps = float(fields.get("Gbps", "nan"))
            gbps = parsed_gbps if math.isfinite(parsed_gbps) else None
            batches_per_worker = int(fields.get("batches_per_worker", "0"))
        except ValueError:
            gbps = None
            batches_per_worker = 0
        raw_run = {
            "schema_version": 1,
            "run": run,
            "result_class": fields.get("class", "missing"),
            "batches_per_worker": batches_per_worker,
            "gbps": gbps,
            "topology_verified": args.topology_verified,
            "benchmark_exit_code": proc.returncode,
            "excluded": False,
            "binary_sha256": binary_sha256,
            "topology_fingerprint": topology_fingerprint,
            "started_at_utc": started_at_utc,
            "runtime_s": completed - launched,
            "stdout_file": raw_text_path.name,
            "summary": fields,
        }
        raw_json_path.write_text(
            json.dumps(raw_run, indent=2, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        record: dict[str, Any] = {
            "run": run,
            "started_at_utc": started_at_utc,
            "elapsed_from_start_s": launched - start,
            "runtime_s": completed - launched,
            "returncode": proc.returncode,
            "raw_result": str(raw_json_path),
            "raw_stdout": str(raw_text_path),
        }
        record.update(fields)
        records.append(record)
        json_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "benchmark": str(binary),
                    "binary_sha256": binary_sha256,
                    "topology_fingerprint": topology_fingerprint,
                    "topology_document": topology_text,
                    "workers": args.workers,
                    "batches": args.batches,
                    "mode": args.mode,
                    "topology_verified": args.topology_verified,
                    "started_at_utc": records[0]["started_at_utc"],
                    "records": records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        fieldnames: list[str] = []
        for item in records:
            for key in item:
                if key not in fieldnames:
                    fieldnames.append(key)
        with csv_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(records)

        status = fields.get("Gbps", "missing")
        print(
            f"run={run} rc={proc.returncode} Gbps={status} raw={raw_json_path}",
            flush=True,
        )
        if proc.returncode != 0 or not fields or gbps is None:
            print(
                "SOAK_ABORTED: benchmark failure or missing Round 28 summary",
                file=sys.stderr,
            )
            return 1
        next_start = start + run * args.interval_seconds

    print(f"SOAK_COMPLETE runs={len(records)} csv={csv_path} json={json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
