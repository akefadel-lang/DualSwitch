#!/usr/bin/env python3
"""Select the Round 15 C RX prefilter backend for a specific host/worker count.

The tool runs the corrected end-to-end packed RX benchmark in alternating order,
compares batch16 and batch32 by median and lower-tail throughput, and prints the
environment assignment to persist for production startup.
"""

from __future__ import annotations

import argparse
import os
import re
import statistics
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

GBPS_RE = re.compile(r"\bGbps=([0-9]+(?:\.[0-9]+)?)")
CORES_RE = re.compile(r"\beffective_cores=([0-9]+(?:\.[0-9]+)?)")


@dataclass(frozen=True)
class Sample:
    backend: str
    gbps: float
    effective_cores: float
    raw: str


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def run_once(binary: Path, backend: str, workers: int, batches: int) -> Sample:
    env = os.environ.copy()
    env["DP_R15_PREFILTER"] = backend
    proc = subprocess.run(
        [str(binary), str(workers), str(batches), "receive", "direct"],
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    output = proc.stdout.strip()
    if proc.returncode != 0:
        raise RuntimeError(
            f"benchmark failed for {backend} (exit {proc.returncode}):\n{output}"
        )
    g = GBPS_RE.search(output)
    c = CORES_RE.search(output)
    if not g or not c:
        raise RuntimeError(f"could not parse benchmark output:\n{output}")
    return Sample(backend, float(g.group(1)), float(c.group(1)), output)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_pipeline_round15")
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--batches", type=int, default=8192)
    parser.add_argument("--repeats", type=int, default=9)
    parser.add_argument(
        "--min-median-gain",
        type=float,
        default=0.03,
        help="minimum relative median gain required to replace batch32",
    )
    parser.add_argument(
        "--max-tail-regression",
        type=float,
        default=0.01,
        help="maximum tolerated p20 regression versus batch32",
    )
    args = parser.parse_args()

    if args.workers < 1 or args.batches < 1 or args.repeats < 3:
        parser.error("workers/batches must be positive and repeats must be >= 3")

    binary = Path(args.binary).resolve()
    if not binary.is_file():
        parser.error(f"benchmark binary not found: {binary}")

    samples: dict[str, list[Sample]] = {"batch16": [], "batch32": []}
    for rep in range(args.repeats):
        order = ("batch32", "batch16") if rep % 2 == 0 else ("batch16", "batch32")
        for backend in order:
            sample = run_once(binary, backend, args.workers, args.batches)
            samples[backend].append(sample)
            print(sample.raw, flush=True)

    summary: dict[str, dict[str, float]] = {}
    for backend, rows in samples.items():
        rates = [r.gbps for r in rows]
        cores = [r.effective_cores for r in rows]
        summary[backend] = {
            "median": statistics.median(rates),
            "p20": percentile(rates, 0.20),
            "min": min(rates),
            "max": max(rates),
            "effective_cores_median": statistics.median(cores),
        }

    b16 = summary["batch16"]
    b32 = summary["batch32"]
    median_gain = b16["median"] / b32["median"] - 1.0 if b32["median"] else -1.0
    tail_regression = 1.0 - b16["p20"] / b32["p20"] if b32["p20"] else 1.0
    choose_b16 = (
        median_gain >= args.min_median_gain
        and tail_regression <= args.max_tail_regression
    )
    selected = "batch16" if choose_b16 else "batch32"

    print("\nRound 15 autotune summary")
    for backend in ("batch16", "batch32"):
        s = summary[backend]
        print(
            f"  {backend}: median={s['median']:.3f} Gbps "
            f"p20={s['p20']:.3f} min={s['min']:.3f} max={s['max']:.3f} "
            f"effective_cores_median={s['effective_cores_median']:.3f}"
        )
    print(f"  batch16 median gain vs batch32: {median_gain * 100.0:+.2f}%")
    print(f"  batch16 p20 regression vs batch32: {tail_regression * 100.0:+.2f}%")
    print(f"SELECTED={selected}")
    print(f"export DP_R15_PREFILTER={selected}")
    if max(b16["median"], b32["median"]) < 50.0:
        print(
            "NOTE: median stayed below 50 Gbps; inspect effective_cores and host "
            "CPU-ready/steal before changing cryptographic work.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
