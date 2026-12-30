#!/usr/bin/env python3
"""Run reproducible 1..N isolated portable-verifier scaling measurements."""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import platform
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_POINTS = "1,2,4,6,8,12,16,24,32,40,48,56"


def percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("empty percentile input")
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1.0 - weight) + ordered[upper] * weight


def parse_points(text: str) -> list[int]:
    values = sorted({int(item.strip()) for item in text.split(",") if item.strip()})
    if not values or values[0] <= 0:
        raise argparse.ArgumentTypeError("points must contain positive integers")
    return values


def run_command(command: list[str], cwd: Path) -> str:
    completed = subprocess.run(
        command,
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return completed.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="./bench_target_scale")
    parser.add_argument("--packet", default="../interop/block240_v6_packet.bin")
    parser.add_argument("--points", type=parse_points, default=parse_points(DEFAULT_POINTS))
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--duration-ms", type=int, default=1000)
    parser.add_argument("--warmup-ms", type=int, default=200)
    parser.add_argument("--batch", type=int, default=64)
    parser.add_argument("--output-dir", default="../validation/target_first/portable_scale")
    parser.add_argument("--resume", action="store_true", help="reuse existing raw JSON files")
    args = parser.parse_args()

    if args.runs < 3 or args.duration_ms <= 0 or args.warmup_ms <= 0 or args.batch <= 0:
        parser.error("runs >= 3 and positive timing/batch values are required")

    cwd = Path.cwd()
    binary = Path(args.binary)
    if not binary.is_absolute():
        binary = (cwd / binary).resolve()
    packet = Path(args.packet)
    if not packet.is_absolute():
        packet = (cwd / packet).resolve()
    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = (cwd / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    allowed = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 1)
    points = [point for point in args.points if point <= allowed]
    skipped = [point for point in args.points if point > allowed]
    if not points:
        raise SystemExit("no requested point fits the allowed CPU set")

    raw_rows: list[dict[str, Any]] = []
    for threads in points:
        for run_index in range(1, args.runs + 1):
            raw_path = output_dir / f"raw_{threads:02d}t_run{run_index}.json"
            text_path = output_dir / f"raw_{threads:02d}t_run{run_index}.txt"
            if args.resume and raw_path.exists():
                data = json.loads(raw_path.read_text(encoding="utf-8"))
                output = text_path.read_text(encoding="utf-8") if text_path.exists() else ""
                reused = True
            else:
                command = [
                    str(binary),
                    "--packet", str(packet),
                    "--threads", str(threads),
                    "--duration-ms", str(args.duration_ms),
                    "--warmup-ms", str(args.warmup_ms),
                    "--batch", str(args.batch),
                    "--json", str(raw_path),
                ]
                output = run_command(command, cwd)
                data = json.loads(raw_path.read_text(encoding="utf-8"))
                text_path.write_text(output, encoding="utf-8")
                reused = False
            data["run"] = run_index
            raw_rows.append(data)
            print(
                f"threads={threads:2d} run={run_index}/{args.runs} "
                f"{data['aggregate_packets_per_second'] / 1e6:8.3f} Mpps "
                f"{data['wire_gbps']:8.3f} Gbps "
                f"thread_cv={data['thread_packet_cv']:.4f}"
                f"{' reused' if reused else ''}",
                flush=True,
            )

    one_thread = [
        row["aggregate_packets_per_second"] for row in raw_rows if row["threads"] == 1
    ]
    if not one_thread:
        raise SystemExit("1-thread point is required for scaling efficiency")
    baseline_pps = statistics.median(one_thread)

    summary_rows: list[dict[str, Any]] = []
    for threads in points:
        rows = [row for row in raw_rows if row["threads"] == threads]
        pps_values = [float(row["aggregate_packets_per_second"]) for row in rows]
        gbps_values = [float(row["wire_gbps"]) for row in rows]
        per_thread_values = [float(row["per_thread_packets_per_second"]) for row in rows]
        imbalance_values = [float(row["thread_packet_cv"]) for row in rows]
        effective_core_values = [float(row["effective_cores"]) for row in rows]
        cpu_ns_values = [float(row["cpu_ns_per_packet"]) for row in rows]
        finish_lag_values = [float(row["finish_lag_ms"]) for row in rows]
        zero_thread_values = [int(row["zero_packet_threads"]) for row in rows]
        median_pps = statistics.median(pps_values)
        mean_pps = statistics.mean(pps_values)
        run_cv = statistics.pstdev(pps_values) / mean_pps if mean_pps else 0.0
        summary_rows.append(
            {
                "threads": threads,
                "runs": len(rows),
                "p20_mpps": percentile(pps_values, 0.20) / 1e6,
                "median_mpps": median_pps / 1e6,
                "p80_mpps": percentile(pps_values, 0.80) / 1e6,
                "min_mpps": min(pps_values) / 1e6,
                "max_mpps": max(pps_values) / 1e6,
                "p20_gbps": percentile(gbps_values, 0.20),
                "median_gbps": statistics.median(gbps_values),
                "p80_gbps": percentile(gbps_values, 0.80),
                "median_per_core_kpps": statistics.median(per_thread_values) / 1e3,
                "scaling_efficiency_percent": median_pps / (baseline_pps * threads) * 100.0,
                "run_cv_percent": run_cv * 100.0,
                "median_thread_imbalance_cv_percent": statistics.median(imbalance_values) * 100.0,
                "median_effective_cores": statistics.median(effective_core_values),
                "median_cpu_ns_per_packet": statistics.median(cpu_ns_values),
                "median_finish_lag_ms": statistics.median(finish_lag_values),
                "max_zero_packet_threads": max(zero_thread_values),
            }
        )

    metadata = {
        "format": "doublepulse-portable-scale-summary-v1",
        "measurement_scope": "isolated portable scalar prefilter; no gateway runtime",
        "wire_bytes": 338,
        "runs_per_point": args.runs,
        "duration_ms": args.duration_ms,
        "warmup_ms": args.warmup_ms,
        "batch": args.batch,
        "allowed_cpu_count": allowed,
        "measured_points": points,
        "skipped_points": skipped,
        "one_thread_baseline_packets_per_second": baseline_pps,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "rows": summary_rows,
    }
    (output_dir / "portable_scale_summary.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )

    fieldnames = list(summary_rows[0].keys())
    with (output_dir / "portable_scale_summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(summary_rows)

    lines = [
        "# DualSwitch portable scalar – 1–56 vCPU scaling",
        "",
        "> Mitattu isolated portable prefilter -polulla. Ei gateway-jonoja, session routingia,",
        "> domain-runtimea, NUMA-ohjausta tai x86-SIMD-backendia. Gbps on 338 tavun wire-paketista johdettu.",
        "",
        f"Ajoja/piste: **{args.runs}**, sustained-ikkuna: **{args.duration_ms} ms**, "
        f"käytettävissä olevat vCPU:t: **{allowed}**.",
        "",
        "| vCPU | p20 Mpps | mediaani Mpps | mediaani Gbps | per-core kpps | tehokkuus | effective cores | CPU ns/pkt | run CV | thread CV |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary_rows:
        lines.append(
            f"| {row['threads']} | {row['p20_mpps']:.3f} | {row['median_mpps']:.3f} | "
            f"{row['median_gbps']:.3f} | {row['median_per_core_kpps']:.1f} | "
            f"{row['scaling_efficiency_percent']:.1f}% | {row['median_effective_cores']:.2f} | "
            f"{row['median_cpu_ns_per_packet']:.1f} | {row['run_cv_percent']:.2f}% | "
            f"{row['median_thread_imbalance_cv_percent']:.2f}% |"
        )
    lines += [
        "",
        "## Tulkinta",
        "",
        "- `tehokkuus` = mitattu mediaani / (1 vCPU:n mediaani × vCPU-määrä).",
        "- `run CV` kuvaa viiden erillisen ajon vaihtelua samassa pisteessä.",
        "- `thread CV` kuvaa yhden ajon sisäistä työmäärän epätasapainoa säikeiden välillä.",
        "- `effective cores` perustuu säikeiden yhteenlaskettuun CPU-aikaan ja yhteiseen wall-ikkunaan.",
        "- `CPU ns/pkt` mittaa varsinaisen verifier-laskennan kuluttamaa thread-CPU-aikaa pakettia kohti.",
        "- Tulokset ovat tämän Microsoft-hypervisor-VM:n mittauksia, eivät bare-metal- tai kohdelaitelupaus.",
    ]
    (output_dir / "PORTABLE_SCALE_RESULTS_FI.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"summary={output_dir / 'portable_scale_summary.json'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(exc.stdout or str(exc), file=sys.stderr)
        raise
