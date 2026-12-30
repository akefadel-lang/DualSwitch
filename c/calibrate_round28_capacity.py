#!/usr/bin/env python3
"""Create a conservative, provenance-bound Round 28 capacity profile."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import platform
import shlex
import statistics
import subprocess
from pathlib import Path
from typing import Any


def percentile(values: list[float], q: float) -> float:
    if not values:
        raise ValueError("no values")
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    fraction = position - low
    return ordered[low] * (1.0 - fraction) + ordered[high] * fraction


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_kv_line(stdout: str) -> dict[str, str]:
    line = next((line for line in stdout.splitlines() if line.startswith("round28 ")), "")
    if not line:
        raise ValueError("Round 28 summary line missing")
    fields: dict[str, str] = {}
    for token in shlex.split(line)[1:]:
        if "=" in token:
            key, value = token.split("=", 1)
            fields[key] = value
    return fields


def local_topology_document(script: Path | None) -> str:
    if script and script.is_file():
        proc = subprocess.run([str(script)], text=True, capture_output=True, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout
    return "\n".join([
        "schema=doublepulse-host-fingerprint-v1-fallback",
        f"system={platform.system()}",
        f"release={platform.release()}",
        f"machine={platform.machine()}",
        f"processor={platform.processor()}",
        f"cpu_count={os.cpu_count()}",
    ]) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--cpus", required=True, help="comma-separated logical CPU IDs")
    parser.add_argument("--batches", type=int, default=4096)
    parser.add_argument("--repeats", type=int, default=20)
    parser.add_argument("--output", type=Path, default=Path("round28_capacity_profile.csv"))
    parser.add_argument("--profile-output", type=Path, default=Path("round28_capacity_profile.json"))
    parser.add_argument("--fingerprint-script", type=Path)
    parser.add_argument("--topology-verified", action="store_true")
    args = parser.parse_args()

    cpus = [int(value) for value in args.cpus.split(",") if value.strip()]
    if not args.binary.is_file():
        parser.error("benchmark binary does not exist")
    if not cpus or len(set(cpus)) != len(cpus):
        parser.error("cpus must be a non-empty unique list")
    if args.batches < 4096:
        parser.error("Round 28 calibration requires at least 4096 batches")
    if args.repeats < 10:
        parser.error("Round 28 calibration requires at least 10 repeats")

    script = args.fingerprint_script
    if script is None:
        candidate = Path(__file__).resolve().parents[1] / "tools" / "capture_host_fingerprint.sh"
        script = candidate if candidate.is_file() else None
    topology_document = local_topology_document(script)
    topology_fingerprint = hashlib.sha256(topology_document.encode("utf-8")).hexdigest()

    rows: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    for cpu in cpus:
        gbps_samples: list[float] = []
        service_samples: list[float] = []
        for run in range(1, args.repeats + 1):
            env = os.environ.copy()
            env.update({
                "DP_CPU_LIST": str(cpu),
                "DP_R28_RESULT_CLASS": "sustained",
                "DP_R28_TOPOLOGY_VERIFIED": "1" if args.topology_verified else "0",
                "DP_R28_DESCRIPTOR_HIGH_WATER_PERCENT": "0",
                "DP_R28_SOFT_WAIT_NS": "0",
                "DP_R28_HARD_WAIT_NS": "0",
            })
            proc = subprocess.run(
                [str(args.binary), "1", str(args.batches), "uniform"],
                env=env, text=True, capture_output=True, check=False,
            )
            if proc.returncode != 0:
                raise SystemExit(f"CPU {cpu} run {run} failed:\n{proc.stderr or proc.stdout}")
            fields = parse_kv_line(proc.stdout)
            try:
                gbps = float(fields["Gbps"])
                service_ns = float(fields["base_service_ns"])
            except (KeyError, ValueError) as exc:
                raise SystemExit(f"CPU {cpu} run {run}: malformed summary: {exc}") from exc
            gbps_samples.append(gbps)
            service_samples.append(service_ns)
            rows.append({
                "cpu": cpu, "run": run, "gbps": gbps,
                "base_service_ns": service_ns,
                "health_ratio": fields.get("health_ratio", ""),
                "effective_cores": fields.get("effective_cores", ""),
            })
        summaries.append({
            "cpu": cpu,
            "p20_gbps": percentile(gbps_samples, 0.20),
            "median_gbps": statistics.median(gbps_samples),
            "p80_service_ns": percentile(service_samples, 0.80),
            "median_service_ns": statistics.median(service_samples),
            "samples": args.repeats,
        })

    best_p20 = max(float(row["p20_gbps"]) for row in summaries)
    for row in summaries:
        row["capacity_units"] = max(1, round(100.0 * float(row["p20_gbps"]) / best_p20))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary_path = args.output.with_name(args.output.stem + "_summary.csv")
    with summary_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)

    now = dt.datetime.now(dt.timezone.utc)
    profile = {
        "schema_version": 2,
        "profile_type": "doublepulse_round28_capacity",
        "created_at_utc": now.isoformat(),
        "expires_at_utc": (now + dt.timedelta(hours=24)).isoformat(),
        "binary_path": str(args.binary.resolve()),
        "binary_sha256": sha256_file(args.binary),
        "topology_verified": args.topology_verified,
        "topology_fingerprint": topology_fingerprint,
        "topology_document": topology_document,
        "benchmark": {
            "result_class": "sustained",
            "batches_per_worker": args.batches,
            "repeats_per_cpu": args.repeats,
            "mode": "uniform",
        },
        "cpus": cpus,
        "workers": summaries,
        "capacity_units": [int(row["capacity_units"]) for row in summaries],
        "activation_policy": "drain_rebuild_epoch_only",
    }
    args.profile_output.parent.mkdir(parents=True, exist_ok=True)
    args.profile_output.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")

    print("DP_R28_CAPACITY_UNITS=" + ",".join(str(value) for value in profile["capacity_units"]))
    print(f"raw={args.output}")
    print(f"summary={summary_path}")
    print(f"profile={args.profile_output}")
    print(f"topology_fingerprint={topology_fingerprint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
