#!/usr/bin/env python3
"""Run and report the normative DualSwitch CPU-standard benchmark groups."""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any

WIRE_BYTES = 338


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(cmd, cwd=cwd, env=merged, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if proc.returncode != 0:
        print(proc.stdout, file=sys.stderr)
        raise SystemExit(f"command failed ({proc.returncode}): {' '.join(cmd)}")
    return proc.stdout


def pct(values: list[float], q: float) -> float:
    if not values:
        return math.nan
    ordered = sorted(values)
    pos = q * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def summarize(values: list[float]) -> dict[str, float]:
    return {
        "min": min(values),
        "p20": pct(values, 0.20),
        "median": statistics.median(values),
        "p95": pct(values, 0.95),
        "max": max(values),
        "cv": statistics.pstdev(values) / statistics.mean(values) if len(values) > 1 else 0.0,
    }


def parse_multibuf(text: str) -> dict[str, float]:
    patterns = {
        "prefilter_scalar": r"sequential \(scalar HMAC per packet\):.*?->\s+([0-9]+) ops/s",
        "prefilter_sha_ni_single": r"sequential \(SHA-NI single-packet\s*\):.*?->\s+([0-9]+) ops/s",
        "prefilter_avx2_batch4": r"batched x4\s+\(AVX2 8-way multi-buffer\):.*?->\s+([0-9]+) ops/s",
        "prefilter_batch8": r"batched x8\s+\(.*?\):.*?->\s+([0-9]+) ops/s",
        "prefilter_batch16": r"batched x16 \(.*?\):.*?->\s+([0-9]+) ops/s",
    }
    out: dict[str, float] = {}
    for name, pattern in patterns.items():
        match = re.search(pattern, text)
        if not match:
            raise ValueError(f"missing multibuf metric {name}")
        out[name] = float(match.group(1))
    return out


def parse_hot_batch32(text: str) -> dict[str, float]:
    match = re.search(r"ops/s=([0-9]+).*?wire_gbps=([0-9.]+)", text)
    if not match:
        raise ValueError("missing batch32 metric")
    return {"ops_per_second": float(match.group(1)), "wire_gbps": float(match.group(2))}


def parse_gcm(text: str) -> dict[str, float]:
    match = re.search(r"op=decrypt backend=mb16 .*?mpps=([0-9.]+) payload_gbps=([0-9.]+)", text)
    if not match:
        raise ValueError("missing VAES/MB16 decrypt metric")
    return {"mpps": float(match.group(1)), "payload_gbps": float(match.group(2))}


def parse_kv_line(line: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for token in line.strip().split():
        if "=" in token:
            key, value = token.split("=", 1)
            result[key] = value
    return result


def parse_receiver(text: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        if not line.startswith("profile=cpu_accelerated metric="):
            continue
        fields = parse_kv_line(line)
        metric = fields["metric"]
        out[metric] = fields
    if "single_packet_receive" not in out or "batch32_full_receiver" not in out:
        raise ValueError("receiver benchmark did not emit both metrics")
    return out


def metric_record(name: str, profile: str, unit: str, values: list[float], note: str = "") -> dict[str, Any]:
    return {"metric": name, "profile": profile, "unit": unit,
            "summary": summarize(values), "runs": values, "note": note}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--hot-iters", type=int, default=100000)
    parser.add_argument("--gcm-batches", type=int, default=10000)
    parser.add_argument("--single-packets", type=int, default=4096)
    parser.add_argument("--receiver-batches", type=int, default=512)
    args = parser.parse_args()
    if args.runs < 3:
        raise SystemExit("--runs must be at least 3")

    root = args.root.resolve()
    cdir = root / "c"
    outdir = root / "validation" / "cpu_standard"
    outdir.mkdir(parents=True, exist_ok=True)

    profile_check = run([sys.executable, str(root / "tools" / "validate_cpu_standard_profiles.py"),
                         str(root / "standard_profiles")], root)
    accel = run(["./accel_check"], cdir)

    portable_path = root / "validation" / "target_first" / "portable_benchmark.json"
    replay_path = root / "validation" / "target_first" / "portable_replay_benchmark.json"
    if not portable_path.exists() or not replay_path.exists():
        run(["./bench_target_verify", "--json", str(portable_path)], cdir)
        run(["./bench_target_replay", "--json", str(replay_path)], cdir)
    portable = json.loads(portable_path.read_text(encoding="utf-8"))
    replay = json.loads(replay_path.read_text(encoding="utf-8"))

    raw_sections = ["# profile validation\n" + profile_check, "# acceleration\n" + accel]
    series: dict[str, list[float]] = {}
    receiver_meta: dict[str, str] = {}

    for index in range(args.runs):
        multibuf_text = run(["./bench_multibuf"], cdir)
        hot_text = run(["./bench_hot_batch32", str(args.hot_iters)], cdir)
        gcm_text = run(["./bench_gcm_round9", str(args.gcm_batches)], cdir,
                       {"DP_ENABLE_VAES_MB16": "1", "DP_ENABLE_AVX512BW_SHUFFLE": "1"})
        receiver_text = run(["./bench_cpu_standard_receiver", str(args.single_packets),
                             str(args.receiver_batches)], cdir,
                            {"DP_ENABLE_VAES_MB16": "1", "DP_ENABLE_AVX512BW_SHUFFLE": "1"})
        raw_sections.append(f"\n# run {index + 1}: multibuf\n{multibuf_text}")
        raw_sections.append(f"\n# run {index + 1}: batch32\n{hot_text}")
        raw_sections.append(f"\n# run {index + 1}: gcm\n{gcm_text}")
        raw_sections.append(f"\n# run {index + 1}: receiver\n{receiver_text}")

        multibuf = parse_multibuf(multibuf_text)
        for name, ops in multibuf.items():
            series.setdefault(name + "_mpps", []).append(ops / 1e6)
            series.setdefault(name + "_wire_gbps", []).append(ops * WIRE_BYTES * 8.0 / 1e9)

        hot = parse_hot_batch32(hot_text)
        series.setdefault("prefilter_batch32_mpps", []).append(hot["ops_per_second"] / 1e6)
        series.setdefault("prefilter_batch32_wire_gbps", []).append(hot["wire_gbps"])

        gcm = parse_gcm(gcm_text)
        series.setdefault("aes_gcm_mb16_decrypt_mpps", []).append(gcm["mpps"])
        series.setdefault("aes_gcm_mb16_payload_gbps", []).append(gcm["payload_gbps"])

        receiver = parse_receiver(receiver_text)
        single = receiver["single_packet_receive"]
        batch = receiver["batch32_full_receiver"]
        receiver_meta = {
            "single_prefilter": single["prefilter"], "single_gcm": single["gcm"],
            "batch_prefilter": batch["prefilter"], "batch_gcm": batch["gcm"],
            "affinity": batch["affinity"]
        }
        for prefix, fields in (("single_packet_receive", single), ("batch32_full_receiver", batch)):
            series.setdefault(prefix + "_mpps", []).append(float(fields["mpps"]))
            series.setdefault(prefix + "_wire_gbps", []).append(float(fields["wire_gbps"]))
        series.setdefault("single_packet_receive_p99_ns", []).append(float(single["p99_ns"]))
        series.setdefault("batch32_full_receiver_packet_p99_ns", []).append(float(batch["derived_packet_p99_ns"]))

    valid = portable["cases"]["valid"]
    records: list[dict[str, Any]] = [
        metric_record("portable_scalar_prefilter_mpps", "portable_scalar", "Mpps",
                      [valid["p95_packets_per_second"] / 1e6], "single benchmark p95 capacity"),
        metric_record("portable_scalar_prefilter_wire_gbps", "portable_scalar", "Gbps",
                      [valid["p95_packets_per_second"] * WIRE_BYTES * 8.0 / 1e9], "338-byte wire equivalent"),
        metric_record("portable_scalar_prefilter_p99_ns", "portable_scalar", "ns/packet",
                      [valid["p99_ns_per_packet"]]),
        metric_record("replay_new_commit_ns", "shared_invariant", "ns/op",
                      [replay["new_commit_ns_per_operation"]]),
        metric_record("replay_reject_ns", "shared_invariant", "ns/op",
                      [replay["replay_reject_ns_per_operation"]]),
    ]
    for name, values in series.items():
        unit = "Gbps" if name.endswith("gbps") else "ns/packet" if name.endswith("ns") else "Mpps"
        records.append(metric_record(name, "cpu_accelerated", unit, values))

    report = {
        "format": "doublepulse-cpu-standard-results-v1",
        "official_performance_profile": "cpu_accelerated",
        "portable_profile_role": "baseline_only",
        "wire_bytes": WIRE_BYTES,
        "runs": args.runs,
        "acceleration_report": accel.strip().splitlines(),
        "resolved_receiver_backends": receiver_meta,
        "metrics": records,
        "notes": [
            "Commitment and independent HMAC A/B verification are mandatory in every prefilter result.",
            "portable_scalar is a fallback/reference baseline, not the CPU-standard performance promise.",
            "Affinity can reduce guest thread migration but cannot remove hypervisor scheduler stalls.",
            "NUMA claims require an exposed and verified physical topology.",
            "Gbps values are 338-byte wire-equivalent CPU processing rates unless a payload_gbps unit is named."
        ]
    }
    (outdir / "cpu_standard_results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (outdir / "cpu_standard_raw.log").write_text("\n".join(raw_sections), encoding="utf-8")

    with (outdir / "cpu_standard_results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["profile", "metric", "unit", "min", "p20", "median", "p95", "max", "cv"])
        for rec in records:
            s = rec["summary"]
            writer.writerow([rec["profile"], rec["metric"], rec["unit"],
                             s["min"], s["p20"], s["median"], s["p95"], s["max"], s["cv"]])

    by_name = {rec["metric"]: rec for rec in records}
    def med(name: str) -> float:
        return by_name[name]["summary"]["median"]
    def p20(name: str) -> float:
        return by_name[name]["summary"]["p20"]
    def p95(name: str) -> float:
        return by_name[name]["summary"]["p95"]

    md = f"""# DualSwitch CPU-standard – mittausraportti

Virallinen suorituskykyprofiili: **cpu_accelerated**  
Portable scalar: **baseline/fallback, ei suorituskykylupaus**

## CPU-prefilter

| Polku | p20 Mpps | Mediaani Mpps | p95 Mpps | Mediaani wire Gbps |
|---|---:|---:|---:|---:|
| portable scalar baseline | {med('portable_scalar_prefilter_mpps'):.3f} | {med('portable_scalar_prefilter_mpps'):.3f} | {p95('portable_scalar_prefilter_mpps'):.3f} | {med('portable_scalar_prefilter_wire_gbps'):.3f} |
| SHA-NI single | {p20('prefilter_sha_ni_single_mpps'):.3f} | {med('prefilter_sha_ni_single_mpps'):.3f} | {p95('prefilter_sha_ni_single_mpps'):.3f} | {med('prefilter_sha_ni_single_wire_gbps'):.3f} |
| AVX2 batch4 | {p20('prefilter_avx2_batch4_mpps'):.3f} | {med('prefilter_avx2_batch4_mpps'):.3f} | {p95('prefilter_avx2_batch4_mpps'):.3f} | {med('prefilter_avx2_batch4_wire_gbps'):.3f} |
| SIMD batch8 | {p20('prefilter_batch8_mpps'):.3f} | {med('prefilter_batch8_mpps'):.3f} | {p95('prefilter_batch8_mpps'):.3f} | {med('prefilter_batch8_wire_gbps'):.3f} |
| AVX-512 batch16 | {p20('prefilter_batch16_mpps'):.3f} | {med('prefilter_batch16_mpps'):.3f} | {p95('prefilter_batch16_mpps'):.3f} | {med('prefilter_batch16_wire_gbps'):.3f} |
| CPU-standard batch32 hot path | {p20('prefilter_batch32_mpps'):.3f} | {med('prefilter_batch32_mpps'):.3f} | {p95('prefilter_batch32_mpps'):.3f} | {med('prefilter_batch32_wire_gbps'):.3f} |

Kaikki prefilter-polut tarkistavat commitmentin sekä itsenäiset HMAC A- ja HMAC B -pulssit.

## AES-GCM ja täysi receiver

| Mittari | p20 | Mediaani | p95 |
|---|---:|---:|---:|
| VAES/MB16 decrypt Mpps | {p20('aes_gcm_mb16_decrypt_mpps'):.3f} | {med('aes_gcm_mb16_decrypt_mpps'):.3f} | {p95('aes_gcm_mb16_decrypt_mpps'):.3f} |
| VAES/MB16 payload Gbps | {p20('aes_gcm_mb16_payload_gbps'):.3f} | {med('aes_gcm_mb16_payload_gbps'):.3f} | {p95('aes_gcm_mb16_payload_gbps'):.3f} |
| Single-packet full receive Mpps | {p20('single_packet_receive_mpps'):.3f} | {med('single_packet_receive_mpps'):.3f} | {p95('single_packet_receive_mpps'):.3f} |
| Single-packet full receive wire Gbps | {p20('single_packet_receive_wire_gbps'):.3f} | {med('single_packet_receive_wire_gbps'):.3f} | {p95('single_packet_receive_wire_gbps'):.3f} |
| Batch32 full receiver Mpps | {p20('batch32_full_receiver_mpps'):.3f} | {med('batch32_full_receiver_mpps'):.3f} | {p95('batch32_full_receiver_mpps'):.3f} |
| Batch32 full receiver wire Gbps | {p20('batch32_full_receiver_wire_gbps'):.3f} | {med('batch32_full_receiver_wire_gbps'):.3f} | {p95('batch32_full_receiver_wire_gbps'):.3f} |

Single-packet receiver p99: **{p95('single_packet_receive_p99_ns'):.0f} ns** across run-level p95.  
Batch32 receiver derived packet p99: **{p95('batch32_full_receiver_packet_p99_ns'):.1f} ns** across run-level p95.

Resolved batch receiver: prefilter=`{receiver_meta.get('batch_prefilter', 'unknown')}`, GCM=`{receiver_meta.get('batch_gcm', 'unknown')}`, affinity=`{receiver_meta.get('affinity', 'unknown')}`.

## Replay-only

- uusi commit: **{med('replay_new_commit_ns'):.3f} ns/op**
- replay-hylkäys: **{med('replay_reject_ns'):.3f} ns/op**

## Tulkintasääntö

> CPU-standardin virallinen suorituskyky mitataan `cpu_accelerated`-profiililla. `portable_scalar` on arkkitehtuuririippumaton baseline, ei suorituskykylupaus.

Affinity ja NUMA-aware routing säilyvät gateway-profiilissa. Ne voivat vähentää
migration- ja cross-domain-kustannusta, mutta ohjelmakoodi ei voi poistaa
hypervisorin scheduler-stalleja. NUMA-vakaus voidaan todistaa vain hostilla,
joka paljastaa ja vahvistaa fyysisen topologian.
"""
    (outdir / "CPU_STANDARD_RESULTS_FI.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
