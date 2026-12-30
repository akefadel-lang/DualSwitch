#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import subprocess
from pathlib import Path


def pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    pos = q * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] * (hi - pos) + ordered[hi] * (pos - lo)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--threads", default="1,2,4,6,8,12,16,24,32,40,48,56")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--duration-ms", type=int, default=500)
    parser.add_argument("--warmup-ms", type=int, default=100)
    parser.add_argument("--batch-groups", type=int, default=32)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    cdir = root / "c"
    outdir = root / "validation" / "cpu_standard" / "scale"
    outdir.mkdir(parents=True, exist_ok=True)
    points = [int(x) for x in args.threads.split(",") if x]
    raw: list[str] = []
    rows: list[dict] = []

    for threads in points:
        samples: list[dict] = []
        for run_index in range(args.runs):
            path = outdir / f"threads_{threads:02d}_run_{run_index + 1:02d}.json"
            cmd = ["./bench_cpu_standard_scale", "--threads", str(threads),
                   "--duration-ms", str(args.duration_ms),
                   "--warmup-ms", str(args.warmup_ms),
                   "--batch-groups", str(args.batch_groups),
                   "--json", str(path)]
            if args.resume and path.exists():
                samples.append(json.loads(path.read_text(encoding="utf-8")))
                raw.append(f"# threads={threads} run={run_index + 1} resumed from {path.name}")
                continue
            proc = subprocess.run(cmd, cwd=cdir, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            raw.append(f"# threads={threads} run={run_index + 1}\n{proc.stdout}")
            if proc.returncode != 0:
                raise SystemExit(f"scale command failed: {' '.join(cmd)}")
            samples.append(json.loads(path.read_text(encoding="utf-8")))
        mpps = [s["mpps"] for s in samples]
        gbps = [s["wire_gbps"] for s in samples]
        cores = [s["effective_cores"] for s in samples]
        cvs = [s["thread_cv"] for s in samples]
        rows.append({
            "threads": threads,
            "backend": samples[0]["backend"],
            "p20_mpps": pct(mpps, 0.20),
            "median_mpps": statistics.median(mpps),
            "p95_mpps": pct(mpps, 0.95),
            "p20_gbps": pct(gbps, 0.20),
            "median_gbps": statistics.median(gbps),
            "p95_gbps": pct(gbps, 0.95),
            "median_effective_cores": statistics.median(cores),
            "median_thread_cv": statistics.median(cvs),
        })

    one = next(row for row in rows if row["threads"] == 1)
    baseline = one["median_mpps"]
    for row in rows:
        row["scaling_efficiency"] = row["median_mpps"] / (baseline * row["threads"])
        row["median_mpps_per_thread"] = row["median_mpps"] / row["threads"]

    (outdir / "cpu_standard_scale_raw.log").write_text("\n".join(raw), encoding="utf-8")
    (outdir / "cpu_standard_scale_summary.json").write_text(
        json.dumps({"format": "doublepulse-cpu-standard-scale-summary-v1",
                    "profile": "cpu_accelerated", "runs_per_point": args.runs,
                    "duration_ms": args.duration_ms, "rows": rows}, indent=2) + "\n",
        encoding="utf-8")
    with (outdir / "cpu_standard_scale_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader(); writer.writerows(rows)

    lines = [
        "# DualSwitch CPU-standard – Batch32 1–56 vCPU -skaalaus",
        "",
        "Virallinen profiili: `cpu_accelerated`. Jokaisella säikeellä on oma verifier-konteksti; hot pathissa ei ole yhteistä replay-tilaa, jonoa tai lukkoa.",
        "",
        "| vCPU | p20 Mpps | Mediaani Mpps | p95 Mpps | p20 Gbps | Mediaani Gbps | Skaalaustehokkuus | Effective cores | Thread CV |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    ]
    for row in rows:
        lines.append(
            f"| {row['threads']} | {row['p20_mpps']:.3f} | {row['median_mpps']:.3f} | {row['p95_mpps']:.3f} | "
            f"{row['p20_gbps']:.3f} | {row['median_gbps']:.3f} | {row['scaling_efficiency']*100:.1f} % | "
            f"{row['median_effective_cores']:.2f} | {row['median_thread_cv']:.3f} |")
    lines += [
        "",
        "Affinity pinnaa säikeet guestin sallittuihin vCPU:ihin. Se ei todista fyysistä core-pinnausta eikä poista hypervisorin scheduler-stalleja.",
        "Gbps on 338 tavun wire-ekvivalentti CPU-prefilter-nopeus; se ei ole NIC-throughput eikä full AES-GCM receiver -tulos."
    ]
    text = "\n".join(lines) + "\n"
    (outdir / "CPU_STANDARD_SCALE_RESULTS_FI.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
