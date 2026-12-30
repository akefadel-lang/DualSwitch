#!/usr/bin/env python3
"""Round 26 p20/jitter/load/capacity autotuner with checkpoints."""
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
    workers: int
    mode: str
    repeat: int
    gbps: float
    effective_cores: float
    start_skew_us: float
    finish_skew_ms: float
    queue_wait_max_us: float
    service_jitter_max_ms: float
    load_cv: float
    processed_load_cv: float
    max_queue_util: float
    cpu_util: float


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    fraction = pos - lo
    return ordered[lo] * (1.0 - fraction) + ordered[hi] * fraction


def value(text: str, name: str) -> float:
    match = re.search(rf"\b{name}=([0-9.]+)", text)
    if not match:
        raise RuntimeError(f"missing {name}: {text}")
    return float(match.group(1))


def read_existing(path: Path) -> list[Result]:
    if not path.exists() or path.stat().st_size == 0:
        return []
    with path.open(newline="") as handle:
        return [Result(**{
            "workers": int(row["workers"]),
            "mode": row["mode"],
            "repeat": int(row["repeat"]),
            **{k: float(row[k]) for k in Result.__annotations__
               if k not in {"workers", "mode", "repeat"}},
        }) for row in csv.DictReader(handle)]


def append(path: Path, row: Result) -> None:
    fresh = not path.exists() or path.stat().st_size == 0
    with path.open("a", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(Result.__annotations__))
        if fresh:
            writer.writeheader()
        writer.writerow(row.__dict__)
        handle.flush()
        os.fsync(handle.fileno())


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_domain_runtime_round26")
    parser.add_argument("--workers", default="4,6,8")
    parser.add_argument("--modes", default="uniform,skewed-unaware,skewed-aware")
    parser.add_argument("--base-batches", type=int, default=128)
    parser.add_argument("--repeats", type=int, default=7)
    parser.add_argument("--minimum-p20-gain", type=float, default=3.0)
    parser.add_argument("--maximum-finish-skew-ms", type=float, default=100.0)
    parser.add_argument("--output", default="round26_autotune.csv")
    parser.add_argument("--summary-output", default="round26_autotune_summary.csv")
    parser.add_argument("--fresh", action="store_true")
    args = parser.parse_args()

    workers = [int(x) for x in args.workers.split(",") if x]
    modes = [x for x in args.modes.split(",") if x]
    output = Path(args.output)
    if args.fresh and output.exists():
        output.unlink()
    rows = read_existing(output)
    done = {(r.workers, r.mode, r.repeat) for r in rows}
    env = os.environ.copy()
    env.setdefault("DP_R26_PREFILTER", "batch32")
    env.setdefault("DP_R26_PREFETCH", "1")

    for worker_count in workers:
        for mode in modes:
            for repeat in range(1, args.repeats + 1):
                key = (worker_count, mode, repeat)
                if key in done:
                    continue
                proc = subprocess.run(
                    [args.binary, str(worker_count), str(args.base_batches), mode],
                    env=env, check=True, text=True,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                )
                first = next(line for line in proc.stdout.splitlines()
                             if line.startswith("round26 "))
                row = Result(
                    workers=worker_count,
                    mode=mode,
                    repeat=repeat,
                    gbps=value(first, "Gbps"),
                    effective_cores=value(first, "effective_cores"),
                    start_skew_us=value(first, "start_skew_us"),
                    finish_skew_ms=value(first, "finish_skew_ms"),
                    queue_wait_max_us=value(first, "queue_wait_max_us"),
                    service_jitter_max_ms=value(first, "service_jitter_max_ms"),
                    load_cv=value(first, "load_cv"),
                    processed_load_cv=value(first, "processed_load_cv"),
                    max_queue_util=value(first, "max_queue_util"),
                    cpu_util=value(first, "cpu_util"),
                )
                append(output, row)
                rows.append(row)
                done.add(key)
                print(first, flush=True)

    summaries: list[dict[str, float | int | str]] = []
    for worker_count in workers:
        for mode in modes:
            subset = [r for r in rows if r.workers == worker_count and
                      r.mode == mode and r.repeat <= args.repeats]
            if len(subset) != args.repeats:
                raise RuntimeError(f"incomplete {worker_count}/{mode}")
            gbps = [r.gbps for r in subset]
            finish = [r.finish_skew_ms for r in subset]
            summaries.append({
                "workers": worker_count,
                "mode": mode,
                "median_gbps": statistics.median(gbps),
                "p20_gbps": percentile(gbps, 0.20),
                "min_gbps": min(gbps),
                "max_gbps": max(gbps),
                "median_finish_skew_ms": statistics.median(finish),
                "p80_finish_skew_ms": percentile(finish, 0.80),
                "median_start_skew_us": statistics.median(r.start_skew_us for r in subset),
                "median_load_cv": statistics.median(r.load_cv for r in subset),
                "median_processed_load_cv": statistics.median(
                    r.processed_load_cv for r in subset),
                "median_cpu_util": statistics.median(r.cpu_util for r in subset),
                "accepted": "pending",
            })

    candidates = sorted(summaries, key=lambda r: (int(r["workers"]), str(r["mode"])))
    selected = candidates[0]
    selected["accepted"] = "yes-baseline"
    for candidate in candidates[1:]:
        p20_ok = float(candidate["p20_gbps"]) >= float(selected["p20_gbps"]) * (
            1.0 + args.minimum_p20_gain / 100.0
        )
        jitter_ok = float(candidate["p80_finish_skew_ms"]) <= args.maximum_finish_skew_ms
        load_ok = str(candidate["mode"]) != "skewed-aware" or float(candidate["median_processed_load_cv"]) <= 0.20
        if p20_ok and jitter_ok and load_ok:
            candidate["accepted"] = "yes"
            selected = candidate
        else:
            candidate["accepted"] = "no"

    with Path(args.summary_output).open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    print("SELECTED " + " ".join(f"{k}={v}" for k, v in selected.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
