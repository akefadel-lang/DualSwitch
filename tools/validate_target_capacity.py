#!/usr/bin/env python3
"""Validate portable single-packet capacity against an explicit target profile."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--benchmark", required=True, type=Path)
    parser.add_argument("--allow-development", action="store_true")
    args = parser.parse_args()

    try:
        profile = json.loads(args.profile.read_text(encoding="utf-8"))
        benchmark = json.loads(args.benchmark.read_text(encoding="utf-8"))
        if profile.get("format") != "doublepulse-target-profile-v1":
            raise ValueError("invalid target profile format")
        if benchmark.get("format") != "doublepulse-target-benchmark-v1":
            raise ValueError("invalid benchmark format")
        status = profile.get("status")
        if status != "approved_target" and not args.allow_development:
            raise ValueError("capacity acceptance requires approved_target")
        valid = benchmark["cases"]["valid"]
        p95_ns = float(valid["p95_ns_per_packet"])
        p99_ns = float(valid["p99_ns_per_packet"])
        measured_pps = 1_000_000_000.0 / p95_ns
        peak_pps = float(profile["bus"]["peak_doublepulse_packets_per_second"])
        required_margin = float(profile["required_capacity_margin"])
        actual_margin = measured_pps / peak_pps
        p99_limit_ns = float(profile["latency"]["maximum_acceptable_p99_us"]) * 1000.0
        capacity_ok = actual_margin >= required_margin
        latency_ok = p99_ns <= p99_limit_ns
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError, ZeroDivisionError) as exc:
        print(f"TARGET CAPACITY FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"p95 verification capacity : {measured_pps:,.0f} packets/s")
    print(f"target peak packet rate   : {peak_pps:,.0f} packets/s")
    print(f"actual capacity margin    : {actual_margin:.2f}x")
    print(f"required capacity margin  : {required_margin:.2f}x")
    print(f"p99 verification latency  : {p99_ns / 1000.0:.3f} us")
    print(f"p99 latency limit         : {p99_limit_ns / 1000.0:.3f} us")
    if capacity_ok and latency_ok:
        print("TARGET CAPACITY PASS")
        return 0
    if not capacity_ok:
        print("TARGET CAPACITY FAIL: insufficient packet-rate margin", file=sys.stderr)
    if not latency_ok:
        print("TARGET CAPACITY FAIL: p99 latency exceeds target", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
