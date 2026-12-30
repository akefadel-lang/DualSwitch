#!/usr/bin/env python3
"""Round 16 sustained RX autotuner.

Compares the safe production backends with/without transparent-hugepage advice
and a small set of validated prefetch distances. Selection is based on p20 and
median, not the best single run. No wire, cryptographic or replay setting is
changed.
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

LINE_RE = re.compile(
    r"round16 .*prefilter=(?P<prefilter>\S+) .*hugepages=(?P<hugepages>\S+) "
    r"prefetch=(?P<prefetch>\S+) .*effective_cores=(?P<cores>[0-9.]+) "
    r"efficiency=(?P<efficiency>[0-9.]+) Gbps=(?P<gbps>[0-9.]+)"
)


@dataclass(frozen=True)
class Case:
    prefilter: str
    hugepages: int
    prefetch: int

    @property
    def name(self) -> str:
        return f"{self.prefilter}/hp{self.hugepages}/pf{self.prefetch}"


def percentile_nearest(values: list[float], q: float) -> float:
    if not values:
        return math.nan
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(q * len(ordered)) - 1))
    return ordered[idx]


def run_once(binary: Path, workers: int, batches: int, case: Case) -> tuple[float, float, float, str]:
    env = os.environ.copy()
    env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
    env["DP_ENABLE_VAES_MB16"] = "1"
    env["DP_R15_PREFILTER"] = case.prefilter
    env["DP_R16_HUGEPAGES"] = str(case.hugepages)
    env["DP_R16_PREFETCH_DISTANCE"] = str(case.prefetch)
    proc = subprocess.run(
        [str(binary), str(workers), str(batches), "receive", "direct"],
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"case {case.name} failed ({proc.returncode}):\n{proc.stdout}")
    match = LINE_RE.search(proc.stdout)
    if not match:
        raise RuntimeError(f"could not parse {case.name}:\n{proc.stdout}")
    return (
        float(match.group("gbps")),
        float(match.group("cores")),
        float(match.group("efficiency")),
        proc.stdout.strip(),
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="./bench_pipeline_round16")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--batches", type=int, default=8192)
    ap.add_argument("--repeats", type=int, default=9)
    ap.add_argument("--prefetch", default="0,1", help="comma-separated distances")
    ap.add_argument("--output", default="round16_autotune.csv")
    ap.add_argument("--summary-output", default="round16_autotune_summary.csv")
    ap.add_argument("--target-gbps", type=float, default=50.0)
    ap.add_argument("--stability-floor", type=float, default=0.90)
    ap.add_argument("--require-pass", action="store_true")
    args = ap.parse_args()
    if args.workers < 1 or args.batches < 1 or args.repeats < 3:
        ap.error("workers/batches must be positive and repeats >= 3")
    if args.target_gbps <= 0.0:
        ap.error("target-gbps must be positive")
    if not 0.0 < args.stability_floor <= 1.0:
        ap.error("stability-floor must be in (0, 1]")
    binary = Path(args.binary).resolve()
    if not binary.exists():
        ap.error(f"binary not found: {binary}")
    prefetches = [int(x) for x in args.prefetch.split(",") if x.strip()]
    cases = [
        Case(backend, hp, pd)
        for backend in ("sha-ni", "batch16", "batch32")
        for hp in (0, 1)
        for pd in prefetches
    ]

    rows: list[dict[str, object]] = []
    summaries: list[dict[str, object]] = []
    for case in cases:
        gbps_values: list[float] = []
        core_values: list[float] = []
        efficiency_values: list[float] = []
        for rep in range(args.repeats):
            gbps, cores, efficiency, raw = run_once(
                binary, args.workers, args.batches, case
            )
            gbps_values.append(gbps)
            core_values.append(cores)
            efficiency_values.append(efficiency)
            rows.append(
                {
                    "case": case.name,
                    "prefilter": case.prefilter,
                    "hugepages": case.hugepages,
                    "prefetch": case.prefetch,
                    "repeat": rep,
                    "gbps": gbps,
                    "effective_cores": cores,
                    "efficiency": efficiency,
                    "raw": raw,
                }
            )
        median = statistics.median(gbps_values)
        p20 = percentile_nearest(gbps_values, 0.20)
        minimum = min(gbps_values)
        maximum = max(gbps_values)
        stability = p20 / median if median else 0.0
        summaries.append(
            {
                "case": case,
                "median": median,
                "p20": p20,
                "min": minimum,
                "max": maximum,
                "stability": stability,
                "effective_cores_median": statistics.median(core_values),
                "efficiency_median": statistics.median(efficiency_values),
            }
        )
        print(
            f"{case.name:22s} median={median:8.3f} p20={p20:8.3f} "
            f"min={minimum:8.3f} max={maximum:8.3f} stability={stability:5.3f}"
        )

    # Stable tail first, median second. Cases below the requested stability
    # floor are penalized because they reproduce the VM's bimodal spikes.
    eligible = [
        s for s in summaries
        if float(s["stability"]) >= args.stability_floor
    ]
    pool = eligible or summaries
    winner = max(pool, key=lambda s: (float(s["p20"]), float(s["median"])))
    case = winner["case"]
    assert isinstance(case, Case)

    out = Path(args.output)
    with out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    summary_out = Path(args.summary_output)
    summary_rows: list[dict[str, object]] = []
    for item in summaries:
        item_case = item["case"]
        assert isinstance(item_case, Case)
        summary_rows.append(
            {
                "case": item_case.name,
                "prefilter": item_case.prefilter,
                "hugepages": item_case.hugepages,
                "prefetch": item_case.prefetch,
                "median_gbps": item["median"],
                "p20_gbps": item["p20"],
                "min_gbps": item["min"],
                "max_gbps": item["max"],
                "stability": item["stability"],
                "effective_cores_median": item["effective_cores_median"],
                "efficiency_median": item["efficiency_median"],
                "selected": int(item is winner),
            }
        )
    with summary_out.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    gate_pass = (
        float(winner["median"]) >= args.target_gbps
        and float(winner["p20"]) >= args.target_gbps * args.stability_floor
        and float(winner["stability"]) >= args.stability_floor
    )

    print("\nSelected sustained profile:")
    print(f"  export DP_R15_PREFILTER={case.prefilter}")
    print(f"  export DP_R16_HUGEPAGES={case.hugepages}")
    print(f"  export DP_R16_PREFETCH_DISTANCE={case.prefetch}")
    print(
        f"  median={winner['median']:.3f} Gbps p20={winner['p20']:.3f} "
        f"stability={winner['stability']:.3f}"
    )
    print(f"Raw CSV: {out}")
    print(f"Summary CSV: {summary_out}")
    print(
        f"ROUND16_GATE={'PASS' if gate_pass else 'FAIL'} "
        f"target={args.target_gbps:.3f}Gbps "
        f"required_p20={args.target_gbps * args.stability_floor:.3f}Gbps "
        f"stability_floor={args.stability_floor:.3f}"
    )
    if args.require_pass and not gate_pass:
        return 3
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        raise SystemExit(1)
