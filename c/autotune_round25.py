#!/usr/bin/env python3
"""Round 25 memory-domain/worker p20 autotuner with checkpoints.

A larger topology is accepted only when p20 improves by the configured minimum
amount. Every valid run is appended immediately, so an interrupted campaign can
resume without repeating completed measurements. Peak-only wins are ignored.
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import statistics
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Result:
    domains: int
    workers_per_domain: int
    repeat: int
    gbps: float
    active_concurrency: float
    elapsed: float


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    fraction = pos - lo
    return ordered[lo] * (1.0 - fraction) + ordered[hi] * fraction


def parse_output(text: str) -> tuple[float, float, float]:
    def value(name: str) -> float:
        match = re.search(rf"\b{name}=([0-9.]+)", text)
        if not match:
            raise RuntimeError(f"missing {name} in output: {text}")
        return float(match.group(1))

    return value("Gbps"), value("active_concurrency"), value("elapsed")


def read_existing(path: Path) -> list[Result]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    with path.open(newline="") as handle:
        return [
            Result(
                domains=int(row["domains"]),
                workers_per_domain=int(row["workers_per_domain"]),
                repeat=int(row["repeat"]),
                gbps=float(row["gbps"]),
                active_concurrency=float(row["active_concurrency"]),
                elapsed=float(row["elapsed"]),
            )
            for row in csv.DictReader(handle)
        ]


def append_checkpoint(path: Path, result: Result) -> None:
    new_file = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(Result.__annotations__))
        if new_file:
            writer.writeheader()
        writer.writerow(result.__dict__)
        handle.flush()
        os.fsync(handle.fileno())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_domain_runtime_round25")
    parser.add_argument("--batches", type=int, default=2048)
    parser.add_argument("--sessions-per-worker", type=int, default=2)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--domain-counts", default="1,2")
    parser.add_argument("--workers-per-domain", default="1,2,4,6")
    parser.add_argument("--minimum-p20-gain", type=float, default=3.0)
    parser.add_argument("--output", default="round25_autotune.csv")
    parser.add_argument("--summary-output", default="round25_autotune_summary.csv")
    parser.add_argument("--fresh", action="store_true",
                        help="discard an existing checkpoint instead of resuming")
    args = parser.parse_args()

    domain_counts = [int(x) for x in args.domain_counts.split(",") if x]
    workers = [int(x) for x in args.workers_per_domain.split(",") if x]
    output_path = Path(args.output)
    if args.fresh and output_path.exists():
        output_path.unlink()
    results = read_existing(output_path)
    completed = {(r.domains, r.workers_per_domain, r.repeat) for r in results}

    env = os.environ.copy()
    env.setdefault("DP_R25_PREFILTER", "batch32")
    env.setdefault("DP_R25_PREFETCH", "1")

    for domains in domain_counts:
        for per_domain in workers:
            for repeat in range(1, args.repeats + 1):
                key = (domains, per_domain, repeat)
                if key in completed:
                    continue
                command = [
                    args.binary,
                    str(domains),
                    str(per_domain),
                    str(args.batches),
                    str(args.sessions_per_worker),
                ]
                completed_process = subprocess.run(
                    command,
                    env=env,
                    check=True,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                )
                gbps, concurrency, elapsed = parse_output(completed_process.stdout)
                result = Result(domains, per_domain, repeat, gbps,
                                concurrency, elapsed)
                append_checkpoint(output_path, result)
                results.append(result)
                completed.add(key)
                print(completed_process.stdout.strip(), flush=True)

    summaries: list[dict[str, float | int | str]] = []
    for domains in domain_counts:
        for per_domain in workers:
            subset = [
                r for r in results
                if r.domains == domains and r.workers_per_domain == per_domain
                and r.repeat <= args.repeats
            ]
            if len(subset) != args.repeats:
                raise RuntimeError(
                    f"incomplete checkpoint for {domains}x{per_domain}: "
                    f"{len(subset)}/{args.repeats}"
                )
            values = [r.gbps for r in subset]
            summaries.append({
                "domains": domains,
                "workers_per_domain": per_domain,
                "total_workers": domains * per_domain,
                "median_gbps": statistics.median(values),
                "p20_gbps": percentile(values, 0.20),
                "min_gbps": min(values),
                "max_gbps": max(values),
                "median_active_concurrency": statistics.median(
                    r.active_concurrency for r in subset
                ),
                "accepted_by_p20_gate": "pending",
            })

    # Compare increasing total-worker configurations. A larger topology is
    # accepted only when p20 improves by at least the requested percentage.
    ordered = sorted(
        summaries,
        key=lambda row: (int(row["total_workers"]), int(row["domains"])),
    )
    selected = ordered[0]
    selected["accepted_by_p20_gate"] = "yes-baseline"
    for candidate in ordered[1:]:
        required = float(selected["p20_gbps"]) * (
            1.0 + args.minimum_p20_gain / 100.0
        )
        if float(candidate["p20_gbps"]) >= required:
            candidate["accepted_by_p20_gate"] = "yes"
            selected = candidate
        else:
            candidate["accepted_by_p20_gate"] = "no"

    summary_path = Path(args.summary_output)
    with summary_path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)

    print(
        "SELECTED "
        f"domains={selected['domains']} "
        f"workers_per_domain={selected['workers_per_domain']} "
        f"total_workers={selected['total_workers']} "
        f"median={float(selected['median_gbps']):.3f}Gbps "
        f"p20={float(selected['p20_gbps']):.3f}Gbps"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
