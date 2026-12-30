#!/usr/bin/env python3
"""Analyze Round 28 soak CSV without promoting VM data to a stability claim."""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from pathlib import Path
from typing import Any


def percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    f = position - low
    return ordered[low] * (1.0 - f) + ordered[high] * f


def numbers(rows: list[dict[str, str]], key: str) -> list[float]:
    result: list[float] = []
    for row in rows:
        try:
            value = float(row.get(key, ""))
        except ValueError:
            continue
        if math.isfinite(value):
            result.append(value)
    return result


def paired(rows: list[dict[str, str]], a: str, b: str) -> tuple[list[float], list[float]]:
    xs: list[float] = []
    ys: list[float] = []
    for row in rows:
        try:
            x, y = float(row.get(a, "")), float(row.get(b, ""))
        except ValueError:
            continue
        if math.isfinite(x) and math.isfinite(y):
            xs.append(x); ys.append(y)
    return xs, ys


def pearson(xs: list[float], ys: list[float]) -> float | None:
    if len(xs) < 3 or len(xs) != len(ys):
        return None
    mx, my = statistics.mean(xs), statistics.mean(ys)
    dx = [x - mx for x in xs]
    dy = [y - my for y in ys]
    den = math.sqrt(sum(x*x for x in dx) * sum(y*y for y in dy))
    return None if den == 0 else sum(x*y for x, y in zip(dx, dy)) / den


def linear_slope(values: list[float]) -> float | None:
    if len(values) < 3:
        return None
    xs = list(range(len(values)))
    mx, my = statistics.mean(xs), statistics.mean(values)
    den = sum((x - mx) ** 2 for x in xs)
    return None if den == 0 else sum((x-mx)*(y-my) for x, y in zip(xs, values)) / den


def autocorrelation(values: list[float], lag: int) -> float | None:
    if lag <= 0 or len(values) < lag + 4:
        return None
    return pearson(values[:-lag], values[lag:])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--output-prefix", type=Path)
    args = parser.parse_args()
    with args.csv.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    valid_rows = [row for row in rows if row.get("returncode") in ("0", 0)]
    gbps = numbers(valid_rows, "Gbps")
    if not gbps:
        raise SystemExit("no successful Gbps samples")
    prefix = args.output_prefix or args.csv.with_suffix("")
    json_path = prefix.with_name(prefix.name + "_analysis.json")
    md_path = prefix.with_name(prefix.name + "_analysis.md")

    summary: dict[str, Any] = {
        "schema_version": 1,
        "runs_total": len(rows),
        "runs_successful": len(valid_rows),
        "p20_gbps": percentile(gbps, 0.20),
        "median_gbps": statistics.median(gbps),
        "minimum_gbps": min(gbps),
        "maximum_gbps": max(gbps),
        "mean_gbps": statistics.mean(gbps),
        "cv_gbps": statistics.pstdev(gbps) / statistics.mean(gbps) if len(gbps) > 1 and statistics.mean(gbps) else 0.0,
        "trend_gbps_per_sample": linear_slope(gbps),
        "topology_verified_all": all(row.get("topology_verified") == "1" for row in valid_rows),
        "result_classes": sorted(set(row.get("class", "") for row in valid_rows)),
        "correlations": {},
        "autocorrelation": {},
    }
    for key in ("health_ratio", "effective_cores", "guest_cpu_share", "worker_run_ratio", "queue_wait_max_us", "service_jitter_max_ms"):
        xs, ys = paired(valid_rows, "Gbps", key)
        summary["correlations"][f"Gbps_vs_{key}"] = pearson(xs, ys)
    for lag in range(1, min(12, len(gbps) // 2) + 1):
        summary["autocorrelation"][str(lag)] = autocorrelation(gbps, lag)
    candidate_lags = {
        lag: value for lag, value in summary["autocorrelation"].items()
        if value is not None and abs(value) >= 0.5
    }
    summary["possible_cycle_lags"] = candidate_lags
    summary["stable_50_claim_allowed"] = bool(
        len(gbps) >= 10 and min(numbers(valid_rows, "batches_per_worker") or [0]) >= 4096
        and summary["p20_gbps"] >= 50.0 and summary["topology_verified_all"]
        and set(summary["result_classes"]) == {"sustained"}
    )
    summary["claim_note"] = (
        "Performance-only prerequisites satisfied; correctness and 16/16 interop still require the result validator."
        if summary["stable_50_claim_allowed"] else
        "This soak does not qualify as a stable +50 Gbps acceptance result."
    )
    json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    correlations = "\n".join(
        f"- `{key}`: {value:.4f}" if value is not None else f"- `{key}`: insufficient/constant data"
        for key, value in summary["correlations"].items()
    )
    cycles = "\n".join(f"- lag {lag}: {value:.4f}" for lag, value in candidate_lags.items()) or "- Ei vahvaa autokorrelaatiokandidaattia tässä otoksessa."
    md_path.write_text(f"""# Round 28 soak-analyysi

- Ajoja yhteensä: **{summary['runs_total']}**
- Onnistuneita: **{summary['runs_successful']}**
- p20: **{summary['p20_gbps']:.3f} Gbps**
- Mediaani: **{summary['median_gbps']:.3f} Gbps**
- Min–max: **{summary['minimum_gbps']:.3f}–{summary['maximum_gbps']:.3f} Gbps**
- CV: **{summary['cv_gbps']:.6f}**
- Topologia vahvistettu kaikissa ajoissa: **{summary['topology_verified_all']}**
- +50 Gbps -suorituskykyportin esiehdot: **{summary['stable_50_claim_allowed']}**

{summary['claim_note']}

## Korrelaatiot

{correlations}

## Mahdollinen syklisyys

{cycles}

Autokorrelaatio on vain seulontasignaali. Pieni otos ei todista vuorokausi- tai tenanttisykliä.
""", encoding="utf-8")
    print(f"analysis_json={json_path}")
    print(f"analysis_md={md_path}")
    print(f"p20_gbps={summary['p20_gbps']:.3f}")
    print(f"stable_50_claim_allowed={int(summary['stable_50_claim_allowed'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
