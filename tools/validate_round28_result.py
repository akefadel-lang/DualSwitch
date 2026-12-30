#!/usr/bin/env python3
"""Fail-closed validator for Round 28 stable-throughput claims.

The validator recomputes p20 from the referenced raw JSON runs. A summary
cannot promote a short A/B number by merely writing a different p20 value.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path
from typing import Any

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    fraction = position - low
    return ordered[low] * (1.0 - fraction) + ordered[high] * fraction


def _integer(data: dict[str, Any], key: str) -> int:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{key}: integer required")
    return value


def _number(data: dict[str, Any], key: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key}: finite number required")
    value = float(value)
    if not math.isfinite(value):
        raise ValueError(f"{key}: finite number required")
    return value


def validate_raw_runs(
    data: dict[str, Any], base_dir: Path, errors: list[str]
) -> list[float]:
    raw = data.get("raw_results")
    runs = data.get("runs")
    if not isinstance(raw, list) or not all(
        isinstance(item, str) and item.strip() for item in raw
    ):
        errors.append("raw_results must be a list of non-empty relative paths")
        return []
    if len(set(raw)) != len(raw):
        errors.append("raw_results must not contain duplicate paths")
    if isinstance(runs, int) and not isinstance(runs, bool) and len(raw) != runs:
        errors.append("raw_results count must equal runs")
    if len(raw) < 10:
        errors.append("raw_results must contain at least 10 runs")

    expected_binary = data.get("binary_sha256")
    expected_topology = data.get("topology_fingerprint")
    gbps_values: list[float] = []
    seen_run_ids: set[int] = set()
    for index, relative in enumerate(raw, start=1):
        path = (base_dir / relative).resolve()
        try:
            path.relative_to(base_dir.resolve())
        except ValueError:
            errors.append(f"raw_results[{index}]: path escapes the report directory")
            continue
        try:
            run = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"raw_results[{index}]: cannot read {relative}: {exc}")
            continue
        if not isinstance(run, dict):
            errors.append(f"raw_results[{index}]: top-level value must be an object")
            continue
        run_id = run.get("run")
        if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
            errors.append(f"raw_results[{index}]: positive integer run required")
        elif run_id in seen_run_ids:
            errors.append(f"raw_results[{index}]: duplicate run id {run_id}")
        else:
            seen_run_ids.add(run_id)
        if run.get("result_class") != "sustained":
            errors.append(f"raw_results[{index}]: result_class must be sustained")
        try:
            if _integer(run, "batches_per_worker") < 4096:
                errors.append(f"raw_results[{index}]: batches_per_worker must be >= 4096")
        except ValueError as exc:
            errors.append(f"raw_results[{index}]: {exc}")
        try:
            gbps_values.append(_number(run, "gbps"))
        except ValueError as exc:
            errors.append(f"raw_results[{index}]: {exc}")
        if run.get("topology_verified") is not True:
            errors.append(f"raw_results[{index}]: topology_verified must be true")
        if run.get("benchmark_exit_code") != 0:
            errors.append(f"raw_results[{index}]: benchmark_exit_code must be 0")
        if run.get("excluded") is not False:
            errors.append(f"raw_results[{index}]: excluded must be false")
        if run.get("binary_sha256") != expected_binary:
            errors.append(f"raw_results[{index}]: binary SHA-256 mismatch")
        if run.get("topology_fingerprint") != expected_topology:
            errors.append(f"raw_results[{index}]: topology fingerprint mismatch")
    return gbps_values


def validate(data: dict[str, Any], base_dir: Path) -> list[str]:
    errors: list[str] = []
    if data.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if data.get("claim") != "stable_50_gbps":
        errors.append("claim must be stable_50_gbps")
    if data.get("result_class") != "sustained":
        errors.append("result_class must be sustained")

    try:
        if _integer(data, "runs") < 10:
            errors.append("runs must be >= 10")
    except ValueError as exc:
        errors.append(str(exc))
    try:
        if _integer(data, "batches_per_worker") < 4096:
            errors.append("batches_per_worker must be >= 4096")
    except ValueError as exc:
        errors.append(str(exc))
    try:
        claimed_p20 = _number(data, "p20_gbps")
        if claimed_p20 < 50.0:
            errors.append("p20_gbps must be >= 50.0")
    except ValueError as exc:
        errors.append(str(exc))
        claimed_p20 = math.nan
    try:
        if _integer(data, "excluded_runs") != 0:
            errors.append("excluded_runs must be 0")
    except ValueError as exc:
        errors.append(str(exc))

    for key in ("topology_verified", "correctness_pass", "interop_16_16"):
        if data.get(key) is not True:
            errors.append(f"{key} must be true")

    for key in ("binary_sha256", "topology_fingerprint"):
        value = data.get(key)
        if not isinstance(value, str) or not HEX64.fullmatch(value):
            errors.append(f"{key} must be a 64-character SHA-256 hex string")

    raw_gbps = validate_raw_runs(data, base_dir, errors)
    if raw_gbps:
        measured_p20 = percentile(raw_gbps, 0.20)
        if not math.isfinite(claimed_p20) or abs(measured_p20 - claimed_p20) > 1e-6:
            errors.append(
                f"p20_gbps does not match raw runs: claimed={claimed_p20!r}, "
                f"computed={measured_p20:.6f}"
            )
        if measured_p20 < 50.0:
            errors.append(f"raw-run p20 must be >= 50.0 (computed {measured_p20:.6f})")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    try:
        payload = json.loads(args.result.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: cannot read JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(payload, dict):
        print("FAIL: top-level JSON value must be an object", file=sys.stderr)
        return 2
    errors = validate(payload, args.result.parent)
    if errors:
        print("ROUND28_RESULT_REJECTED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("ROUND28_RESULT_ACCEPTED: raw-run p20 contract verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
