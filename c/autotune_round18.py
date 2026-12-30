#!/usr/bin/env python3
"""Round 18 worker-per-core sustained autotuner.

Profiles immutable per-worker crypto contexts, backend, prefetch distance and
source span. Selection is tail-aware: the short-list is ranked by p20 first,
then median, and the final worker-count recommendation only grows when the
validated p20 improves by the requested threshold.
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
from typing import Iterable

LINE_RE = re.compile(r"(?:^|\s)([a-zA-Z_]+)=([^\s]+)")


@dataclass(frozen=True)
class Profile:
    backend: str
    prefetch: int
    span: int
    hugepages: int = 0
    ingress: str = "direct"
    cpu_list: str = ""


@dataclass
class Sample:
    workers: int
    phase: str
    profile: Profile
    run: int
    gbps: float
    effective_cores: float
    efficiency: float
    measured: float
    worker_active_max: float
    output: str


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return math.nan
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(fraction * len(ordered)) - 1))
    return ordered[index]


def parse_line(line: str) -> dict[str, str]:
    return {match.group(1): match.group(2) for match in LINE_RE.finditer(line)}


def run_once(binary: Path, workers: int, batches: int, profile: Profile,
             run: int, phase: str, timeout: float) -> Sample:
    env = os.environ.copy()
    env["DP_ENABLE_AVX512BW_SHUFFLE"] = "1"
    env["DP_ENABLE_VAES_MB16"] = "1"
    env["DP_R18_HUGEPAGES"] = str(profile.hugepages)
    if profile.cpu_list:
        env["DP_R18_CPU_LIST"] = profile.cpu_list
    command = [str(binary), str(workers), str(batches), profile.backend,
               str(profile.prefetch), str(profile.span), profile.ingress]
    completed = subprocess.run(command, env=env, text=True,
                               stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=timeout,
                               check=False)
    output = completed.stdout.strip()
    if completed.returncode != 0:
        raise RuntimeError(f"benchmark failed ({completed.returncode}): {output}")
    line = next((item for item in reversed(output.splitlines())
                 if "round18 worker-runtime" in item), "")
    fields = parse_line(line)
    try:
        accepted = int(fields["accepted"])
        rejected = int(fields["rejected"])
        packets = int(fields["packets"])
        if rejected != 0 or accepted != packets:
            raise ValueError("packet accounting mismatch")
        return Sample(
            workers=workers,
            phase=phase,
            profile=profile,
            run=run,
            gbps=float(fields["Gbps"]),
            effective_cores=float(fields["effective_cores"]),
            efficiency=float(fields["efficiency"]),
            measured=float(fields["measured"]),
            worker_active_max=float(fields.get("worker_active_max", "0")),
            output=line,
        )
    except (KeyError, ValueError) as error:
        raise RuntimeError(f"cannot parse benchmark output: {line}") from error


def summarize(samples: Iterable[Sample]) -> dict[str, float]:
    rows = list(samples)
    gbps = [row.gbps for row in rows]
    cores = [row.effective_cores for row in rows]
    median = statistics.median(gbps)
    p20 = percentile(gbps, 0.20)
    return {
        "runs": len(rows),
        "median_gbps": median,
        "p20_gbps": p20,
        "min_gbps": min(gbps),
        "max_gbps": max(gbps),
        "stability": p20 / median if median > 0 else 0.0,
        "median_effective_cores": statistics.median(cores),
    }


def profile_key(profile: Profile) -> str:
    cpus = profile.cpu_list if profile.cpu_list else "auto"
    return (f"{profile.backend}:hp{profile.hugepages}:p{profile.prefetch}:"
            f"s{profile.span}:{profile.ingress}:cpus={cpus}")


def write_raw(path: Path, samples: list[Sample]) -> None:
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["phase", "workers", "backend", "hugepages",
                         "prefetch", "span", "ingress", "cpu_list", "run", "gbps", "effective_cores",
                         "efficiency", "measured_s", "worker_active_max_s"])
        for row in samples:
            writer.writerow([row.phase, row.workers, row.profile.backend,
                             row.profile.hugepages, row.profile.prefetch, row.profile.span,
                             row.profile.ingress, row.profile.cpu_list or "auto", row.run,
                             f"{row.gbps:.6f}",
                             f"{row.effective_cores:.6f}",
                             f"{row.efficiency:.6f}",
                             f"{row.measured:.9f}",
                             f"{row.worker_active_max:.9f}"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_worker_runtime_round18")
    parser.add_argument("--workers", default="6,8,12,16")
    parser.add_argument("--backends", default="batch16,batch32")
    parser.add_argument("--hugepages", default="0,1")
    parser.add_argument("--prefetch", default="0,1")
    parser.add_argument("--spans", default="8,128,512")
    parser.add_argument("--ingress", default="direct")
    parser.add_argument(
        "--cpu-list", default="",
        help=("comma-separated CPU IDs passed through DP_R18_CPU_LIST; "
              "use one worker count per invocation when this is set"),
    )
    parser.add_argument("--short-batches", type=int, default=1024)
    parser.add_argument("--short-runs", type=int, default=3)
    parser.add_argument("--long-batches", type=int, default=8192)
    parser.add_argument("--long-runs", type=int, default=20)
    parser.add_argument("--top", type=int, default=2,
                        help="short-list profiles validated in the long phase")
    parser.add_argument("--min-p20-gain", type=float, default=0.03)
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--output-dir", default="round18_autotune")
    args = parser.parse_args()

    binary = Path(args.binary).resolve()
    if not binary.exists():
        parser.error(f"benchmark binary does not exist: {binary}")
    workers = [int(value) for value in args.workers.split(",") if value]
    cpu_list = args.cpu_list.strip()
    if cpu_list and len(workers) != 1:
        parser.error("--cpu-list requires exactly one --workers value")
    if cpu_list:
        cpu_count = len([value for value in cpu_list.split(",") if value.strip()])
        if cpu_count != workers[0]:
            parser.error("--cpu-list must contain exactly workers CPU IDs")
    profiles = [
        Profile(backend, int(prefetch), int(span), int(hugepages),
                args.ingress, cpu_list)
        for backend in args.backends.split(",") if backend
        for hugepages in args.hugepages.split(",") if hugepages
        for prefetch in args.prefetch.split(",") if prefetch
        for span in args.spans.split(",") if span
    ]
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    samples: list[Sample] = []
    selected: dict[int, Profile] = {}
    summaries: list[dict[str, object]] = []

    for count in workers:
        short_by_profile: dict[Profile, list[Sample]] = {}
        for profile in profiles:
            rows = []
            for run in range(1, args.short_runs + 1):
                sample = run_once(binary, count, args.short_batches, profile,
                                  run, "short", args.timeout)
                rows.append(sample)
                samples.append(sample)
                print(sample.output, flush=True)
            short_by_profile[profile] = rows
        ranking = sorted(
            short_by_profile,
            key=lambda profile: (
                summarize(short_by_profile[profile])["p20_gbps"],
                summarize(short_by_profile[profile])["median_gbps"],
            ),
            reverse=True,
        )
        finalists = ranking[:max(1, args.top)]
        long_by_profile: dict[Profile, list[Sample]] = {}
        for profile in finalists:
            rows = []
            for run in range(1, args.long_runs + 1):
                sample = run_once(binary, count, args.long_batches, profile,
                                  run, "long", args.timeout)
                rows.append(sample)
                samples.append(sample)
                print(sample.output, flush=True)
            long_by_profile[profile] = rows
        winner = max(
            finalists,
            key=lambda profile: (
                summarize(long_by_profile[profile])["p20_gbps"],
                summarize(long_by_profile[profile])["median_gbps"],
            ),
        )
        selected[count] = winner
        for phase, mapping in (("short", short_by_profile),
                               ("long", long_by_profile)):
            for profile, rows in mapping.items():
                summary = summarize(rows)
                summaries.append({"phase": phase, "workers": count,
                                  "profile": profile_key(profile), **summary})

    accepted_workers: list[int] = []
    previous_p20 = 0.0
    for count in workers:
        profile = selected[count]
        long_rows = [row for row in samples
                     if row.phase == "long" and row.workers == count
                     and row.profile == profile]
        p20 = summarize(long_rows)["p20_gbps"]
        if not accepted_workers or p20 >= previous_p20 * (1.0 + args.min_p20_gain):
            accepted_workers.append(count)
            previous_p20 = p20

    write_raw(output_dir / "round18_autotune_raw.csv", samples)
    with (output_dir / "round18_autotune_summary.csv").open("w", newline="") as handle:
        fieldnames = ["phase", "workers", "profile", "runs", "median_gbps",
                      "p20_gbps", "min_gbps", "max_gbps", "stability",
                      "median_effective_cores"]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(summaries)

    with (output_dir / "ROUND18_SELECTED_PROFILES.txt").open("w") as handle:
        for count in workers:
            profile = selected[count]
            handle.write(
                f"workers={count} backend={profile.backend} "
                f"hugepages={profile.hugepages} prefetch={profile.prefetch} span={profile.span} "
                f"ingress={profile.ingress}\n"
            )
        handle.write("accepted_worker_counts=" + ",".join(map(str, accepted_workers)) + "\n")
        if accepted_workers:
            handle.write(f"recommended_workers={accepted_workers[-1]}\n")

    print("Selected profiles:")
    for count in workers:
        print(f"  {count}: {profile_key(selected[count])}")
    print("Tail-approved worker counts:", accepted_workers)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
