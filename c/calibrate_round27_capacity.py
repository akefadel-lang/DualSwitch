#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import os
import re
import statistics
import subprocess
from pathlib import Path

GBPS_RE = re.compile(r"Gbps=([0-9.]+)")


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("no values")
    index = (len(ordered) - 1) * q
    lo = int(index)
    hi = min(lo + 1, len(ordered) - 1)
    fraction = index - lo
    return ordered[lo] * (1.0 - fraction) + ordered[hi] * fraction


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Calibrate Round 27 worker capacity units from long p20 throughput"
    )
    parser.add_argument("--binary", required=True)
    parser.add_argument("--cpus", required=True, help="comma-separated CPU IDs")
    parser.add_argument("--batches", type=int, default=1024)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--output", default="round27_capacity_profile.csv")
    args = parser.parse_args()

    cpus = [int(value) for value in args.cpus.split(",") if value.strip()]
    if not cpus or args.batches <= 0 or args.repeats < 3:
        parser.error("need CPUs, positive batches and at least 3 repeats")

    rows: list[dict[str, float | int]] = []
    p20_by_cpu: dict[int, float] = {}
    for cpu in cpus:
        samples: list[float] = []
        for run in range(1, args.repeats + 1):
            env = os.environ.copy()
            env["DP_CPU_LIST"] = str(cpu)
            env["DP_R27_DESCRIPTOR_HIGH_WATER_PERCENT"] = "0"
            env["DP_R27_SOFT_WAIT_NS"] = "0"
            env["DP_R27_HARD_WAIT_NS"] = "0"
            proc = subprocess.run(
                [args.binary, "1", str(args.batches), "uniform"],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise SystemExit(
                    f"CPU {cpu} run {run} failed: {proc.stderr or proc.stdout}"
                )
            match = GBPS_RE.search(proc.stdout)
            if not match:
                raise SystemExit(f"CPU {cpu} run {run}: Gbps missing")
            gbps = float(match.group(1))
            samples.append(gbps)
            rows.append({"cpu": cpu, "run": run, "gbps": gbps})
        p20_by_cpu[cpu] = percentile(samples, 0.20)

    best = max(p20_by_cpu.values())
    units = {
        cpu: max(1, round(100.0 * p20 / best))
        for cpu, p20 in p20_by_cpu.items()
    }

    output = Path(args.output)
    with output.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["cpu", "run", "gbps"])
        writer.writeheader()
        writer.writerows(rows)

    summary_path = output.with_name(output.stem + "_summary.csv")
    with summary_path.open("w", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["cpu", "p20_gbps", "capacity_units"],
        )
        writer.writeheader()
        for cpu in cpus:
            writer.writerow(
                {
                    "cpu": cpu,
                    "p20_gbps": f"{p20_by_cpu[cpu]:.6f}",
                    "capacity_units": units[cpu],
                }
            )

    print("DP_R27_CAPACITY_UNITS=" + ",".join(str(units[cpu]) for cpu in cpus))
    print(f"raw={output}")
    print(f"summary={summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
