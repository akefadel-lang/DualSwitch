#!/usr/bin/env python3
"""Round 18 per-worker backend/prefetch tuner.

Each CPU is benchmarked as a one-worker owner with its own immutable crypto
context. The selected backend/prefetch lists are then validated together with
the final worker set. Selection is p20-first to avoid choosing a single lucky
scheduler window.
"""
from __future__ import annotations

import argparse
import csv
import math
import os
import re
import statistics
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

FIELD_RE = re.compile(r"(?:^|\s)([a-zA-Z_]+)=([^\s]+)")


@dataclass(frozen=True)
class Candidate:
    backend: str
    prefetch: int


@dataclass
class Row:
    phase: str
    cpu: str
    backend: str
    prefetch: str
    run: int
    gbps: float
    effective_cores: float
    output: str


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1,
                       math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def summary(rows: list[Row]) -> dict[str, float]:
    values = [row.gbps for row in rows]
    median = statistics.median(values)
    p20 = percentile(values, 0.20)
    return {
        "runs": len(values),
        "median_gbps": median,
        "p20_gbps": p20,
        "min_gbps": min(values),
        "max_gbps": max(values),
        "stability": p20 / median if median > 0.0 else 0.0,
    }


def run_once(binary: Path, cpus: list[int], batches: int, span: int,
             backend: str, prefetch: int, run: int, phase: str,
             timeout: float, hugepages: int,
             backend_list: list[str] | None = None,
             prefetch_list: list[int] | None = None) -> Row:
    workers = len(cpus)
    env = os.environ.copy()
    env.update({
        "DP_ENABLE_AVX512BW_SHUFFLE": "1",
        "DP_ENABLE_VAES_MB16": "1",
        "DP_R18_HUGEPAGES": str(hugepages),
        "DP_R18_CPU_LIST": ",".join(map(str, cpus)),
    })
    if backend_list is not None:
        env["DP_R18_BACKEND_LIST"] = ",".join(backend_list)
    if prefetch_list is not None:
        env["DP_R18_PREFETCH_LIST"] = ",".join(map(str, prefetch_list))
    command = [str(binary), str(workers), str(batches), backend,
               str(prefetch), str(span), "direct"]
    result = subprocess.run(command, env=env, text=True,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, check=False,
                            timeout=timeout)
    output = result.stdout.strip()
    if result.returncode != 0:
        raise RuntimeError(f"benchmark failed ({result.returncode}): {output}")
    line = next((item for item in reversed(output.splitlines())
                 if "round18 worker-runtime" in item), "")
    fields = {match.group(1): match.group(2)
              for match in FIELD_RE.finditer(line)}
    try:
        if int(fields["accepted"]) != int(fields["packets"]) or \
                int(fields["rejected"]) != 0:
            raise ValueError("packet accounting mismatch")
        return Row(
            phase=phase,
            cpu=",".join(map(str, cpus)),
            backend=fields.get("backend_profile", backend),
            prefetch=fields.get("prefetch_profile", str(prefetch)),
            run=run,
            gbps=float(fields["Gbps"]),
            effective_cores=float(fields["effective_cores"]),
            output=line,
        )
    except (KeyError, ValueError) as error:
        raise RuntimeError(f"cannot parse benchmark output: {line}") from error


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_worker_runtime_round18")
    parser.add_argument("--cpu-list", required=True,
                        help="comma-separated physical/vCPU IDs")
    parser.add_argument("--backends", default="batch16,batch32")
    parser.add_argument("--prefetch", default="0,1")
    parser.add_argument("--span", type=int, default=128)
    parser.add_argument("--hugepages", type=int, choices=(0, 1), default=0)
    parser.add_argument("--probe-batches", type=int, default=2048)
    parser.add_argument("--probe-runs", type=int, default=5)
    parser.add_argument("--validation-batches", type=int, default=8192)
    parser.add_argument("--validation-runs", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--output-dir", default="round18_per_worker_autotune")
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.exists():
        parser.error(f"benchmark binary does not exist: {binary}")
    cpus = [int(value.strip()) for value in args.cpu_list.split(",")
            if value.strip()]
    if not cpus or len(cpus) != len(set(cpus)):
        parser.error("--cpu-list must contain unique CPU IDs")
    candidates = [Candidate(backend, int(prefetch))
                  for backend in args.backends.split(",") if backend
                  for prefetch in args.prefetch.split(",") if prefetch]
    if not candidates:
        parser.error("no backend/prefetch candidates")

    outdir = Path(args.output_dir)
    outdir.mkdir(parents=True, exist_ok=True)
    rows: list[Row] = []
    selected: list[Candidate] = []
    summary_rows: list[dict[str, object]] = []

    for cpu in cpus:
        per_candidate: dict[Candidate, list[Row]] = {}
        for candidate in candidates:
            samples: list[Row] = []
            for run in range(1, args.probe_runs + 1):
                row = run_once(binary, [cpu], args.probe_batches, args.span,
                               candidate.backend, candidate.prefetch, run,
                               "probe", args.timeout, args.hugepages)
                samples.append(row)
                rows.append(row)
                print(row.output, flush=True)
            per_candidate[candidate] = samples
            summary_rows.append({
                "phase": "probe",
                "cpu": str(cpu),
                "backend": candidate.backend,
                "prefetch": candidate.prefetch,
                **summary(samples),
            })
        winner = max(candidates,
                     key=lambda item: (summary(per_candidate[item])["p20_gbps"],
                                       summary(per_candidate[item])["median_gbps"]))
        selected.append(winner)

    backend_list = [candidate.backend for candidate in selected]
    prefetch_list = [candidate.prefetch for candidate in selected]
    validation: list[Row] = []
    for run in range(1, args.validation_runs + 1):
        row = run_once(binary, cpus, args.validation_batches, args.span,
                       "batch32", 1, run, "validation", args.timeout,
                       args.hugepages, backend_list, prefetch_list)
        validation.append(row)
        rows.append(row)
        print(row.output, flush=True)
    validation_summary = summary(validation)
    summary_rows.append({
        "phase": "validation",
        "cpu": ",".join(map(str, cpus)),
        "backend": ",".join(backend_list),
        "prefetch": ",".join(map(str, prefetch_list)),
        **validation_summary,
    })

    with (outdir / "round18_per_worker_raw.csv").open("w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["phase", "cpu", "backend", "prefetch", "run",
                         "gbps", "effective_cores"])
        for row in rows:
            writer.writerow([row.phase, row.cpu, row.backend, row.prefetch,
                             row.run, f"{row.gbps:.6f}",
                             f"{row.effective_cores:.6f}"])

    with (outdir / "round18_per_worker_summary.csv").open("w", newline="") as file:
        fields = ["phase", "cpu", "backend", "prefetch", "runs",
                  "median_gbps", "p20_gbps", "min_gbps", "max_gbps",
                  "stability"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(summary_rows)

    with (outdir / "ROUND18_WORKER_PROFILE.env").open("w") as file:
        file.write("export DP_R18_CPU_LIST=" + ",".join(map(str, cpus)) + "\n")
        file.write("export DP_R18_BACKEND_LIST=" + ",".join(backend_list) + "\n")
        file.write("export DP_R18_PREFETCH_LIST=" +
                   ",".join(map(str, prefetch_list)) + "\n")
        file.write(f"export DP_R18_HUGEPAGES={args.hugepages}\n")

    print("Per-worker selections:")
    for cpu, candidate in zip(cpus, selected):
        print(f"  cpu={cpu} backend={candidate.backend} "
              f"prefetch={candidate.prefetch}")
    print("Validation:", validation_summary)
    stable_50 = (validation_summary["median_gbps"] >= 50.0 and
                 validation_summary["p20_gbps"] >= 50.0)
    print("sustained_50_gate=", "PASS" if stable_50 else "FAIL", sep="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
