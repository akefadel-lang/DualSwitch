#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_round35_gateway_scale as r35


def topology() -> dict[str, Any]:
    allowed = set(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else set(range(os.cpu_count() or 0))
    result: dict[str, Any] = {
        "hardware_numa_nodes": [],
        "physical_cores": [],
        "rows": [],
        "allowed_cpus": sorted(allowed),
    }
    cp = subprocess.run(
        ["lscpu", "-p=CPU,CORE,SOCKET,NODE,ONLINE"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=10,
    )
    physical: set[tuple[int, int]] = set()
    nodes: set[int] = set()
    for line in cp.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(",")
        if len(parts) < 5 or parts[4] != "Y":
            continue
        cpu, core, socket, node = parts[:4]
        cpu_id = int(cpu)
        if cpu_id not in allowed:
            continue
        node_id = int(node) if node not in ("", "-") else None
        row = {
            "cpu": cpu_id,
            "core": int(core),
            "socket": int(socket),
            "node": node_id,
        }
        result["rows"].append(row)
        physical.add((row["socket"], row["core"]))
        if node_id is not None:  # node 0 is a valid hardware NUMA node.
            nodes.add(node_id)
    result["rows"].sort(key=lambda row: (row["node"] is None, row["node"] if row["node"] is not None else -1, row["socket"], row["core"], row["cpu"]))
    result["physical_cores"] = sorted([list(item) for item in physical])
    result["hardware_numa_nodes"] = sorted(nodes)
    result["physical_core_count"] = len(physical)
    result["hardware_numa_node_count"] = len(nodes)
    return result


def _node_cpu_lists(topo: dict[str, Any]) -> dict[int, list[int]]:
    by_node: dict[int, list[dict[str, int]]] = {}
    for row in topo["rows"]:
        if row["node"] is None:
            continue
        by_node.setdefault(int(row["node"]), []).append(row)
    result: dict[int, list[int]] = {}
    for node, rows in sorted(by_node.items()):
        # Physical-core-first ordering. SMT siblings are appended only after one
        # CPU from every visible core in the node has been selected.
        primary: list[int] = []
        siblings: list[int] = []
        seen: set[tuple[int, int]] = set()
        for row in sorted(rows, key=lambda r: (r["socket"], r["core"], r["cpu"])):
            key = (int(row["socket"]), int(row["core"]))
            if key in seen:
                siblings.append(int(row["cpu"]))
            else:
                seen.add(key)
                primary.append(int(row["cpu"]))
        result[node] = primary + siblings
    return result


def _balanced_quotas(capacities: dict[int, int], workers: int) -> dict[int, int]:
    nodes = sorted(capacities)
    if not nodes or sum(capacities.values()) < workers:
        raise RuntimeError(f"insufficient NUMA CPU capacity for workers={workers}")
    quotas = {node: 0 for node in nodes}
    remaining = workers
    while remaining:
        progressed = False
        for node in nodes:
            if remaining == 0:
                break
            if quotas[node] < capacities[node]:
                quotas[node] += 1
                remaining -= 1
                progressed = True
        if not progressed:
            raise RuntimeError(f"cannot distribute workers={workers} across NUMA nodes")
    return quotas


def _largest_common_domain_size(quotas: list[int], requested: int) -> int:
    nonzero = [value for value in quotas if value > 0]
    common = nonzero[0]
    for value in nonzero[1:]:
        common = math.gcd(common, value)
    return max(1, min(requested, max(divisor for divisor in range(1, common + 1) if common % divisor == 0 and divisor <= requested)))


def plan_for_workers(topo: dict[str, Any], workers: int, requested_domain_size: int, force_logical: bool) -> dict[str, Any]:
    hardware = topo["hardware_numa_node_count"] >= 2 and not force_logical
    if not hardware:
        cpus = topo["allowed_cpus"][:workers]
        if len(cpus) != workers:
            raise RuntimeError(f"workers={workers} exceeds allowed CPUs")
        domain_size = min(requested_domain_size, workers)
        return {
            "mode": "logical_locality_domains_only",
            "cpu_order": cpus,
            "domain_size": domain_size,
            "domain_nodes": [],
            "node_quotas": {},
        }

    by_node = _node_cpu_lists(topo)
    quotas = _balanced_quotas({node: len(cpus) for node, cpus in by_node.items()}, workers)
    domain_size = _largest_common_domain_size(list(quotas.values()), min(requested_domain_size, workers))
    cpu_order: list[int] = []
    domain_nodes: list[int] = []
    for node in sorted(by_node):
        quota = quotas[node]
        cpu_order.extend(by_node[node][:quota])
        if quota % domain_size != 0:
            raise RuntimeError(f"NUMA quota {quota} is not divisible by domain_size={domain_size}")
        domain_nodes.extend([node] * (quota // domain_size))
    return {
        "mode": "hardware_numa",
        "cpu_order": cpu_order,
        "domain_size": domain_size,
        "domain_nodes": domain_nodes,
        "node_quotas": {str(node): quota for node, quota in quotas.items()},
    }


def run_record(binary: Path, cdir: Path, workers: int, batches: int, prefetch: int,
               timeout: int, plan: dict[str, Any], require_numa: bool) -> dict[str, Any]:
    extra_env = {
        "DP_SCALE_CPU_ORDER": ",".join(map(str, plan["cpu_order"])),
    }
    if plan["domain_nodes"]:
        extra_env["DP_SCALE_NUMA_NODES"] = ",".join(map(str, plan["domain_nodes"]))
    if require_numa:
        extra_env["DP_SCALE_REQUIRE_NUMA"] = "1"
    rec = r35.run_once(
        binary, cdir, workers, batches, prefetch,
        int(plan["domain_size"]), timeout, extra_env=extra_env,
    )
    rec["round36_plan"] = plan
    if plan["mode"] == "hardware_numa":
        configured = int(rec.get("numa_configured_workers", 0))
        policy_ok = int(rec.get("numa_policy_ok_workers", 0))
        rec["hardware_numa_worker_validation"] = {
            "configured": configured,
            "policy_ok": policy_ok,
            "passed": configured == workers and policy_ok == workers,
        }
        if require_numa and not rec["hardware_numa_worker_validation"]["passed"]:
            raise RuntimeError(f"hardware NUMA worker validation failed workers={workers}: {rec}")
    else:
        rec["hardware_numa_worker_validation"] = {
            "configured": 0,
            "policy_ok": 0,
            "passed": False,
        }
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    root_default = Path(__file__).resolve().parents[1]
    ap.add_argument("--root", type=Path, default=root_default)
    ap.add_argument("--workers", type=r35.parse_workers, default=r35.parse_workers("16,24,32,40,48,56"))
    ap.add_argument("--batches", type=int, default=1024)
    ap.add_argument("--domain-size", type=int, default=8)
    ap.add_argument("--prefetch", type=int, default=1)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--warmups", type=int, default=0)
    ap.add_argument("--timeout", type=int, default=240)
    ap.add_argument("--settle-ms", type=int, default=150)
    ap.add_argument("--require-hardware-numa", action="store_true")
    ap.add_argument("--force-logical-domains", action="store_true")
    ap.add_argument("--output", type=Path)
    a = ap.parse_args()

    root = a.root.resolve()
    cdir = root / "c"
    binary = (cdir / "bench_gateway_scale_round35").resolve()
    if not binary.is_file():
        ap.error(f"binary missing: {binary}")
    topo = topology()
    if max(a.workers) > len(topo["allowed_cpus"]):
        ap.error("requested workers exceed allowed CPUs")
    if a.require_hardware_numa and topo["hardware_numa_node_count"] < 2:
        ap.error("hardware NUMA required but fewer than two nodes are visible")
    if a.require_hardware_numa and a.force_logical_domains:
        ap.error("--require-hardware-numa conflicts with --force-logical-domains")

    output = a.output or root / "validation/round36/domain_scale.json"
    output = output if output.is_absolute() else root / output
    output.parent.mkdir(parents=True, exist_ok=True)
    plans = {workers: plan_for_workers(topo, workers, a.domain_size, a.force_logical_domains) for workers in a.workers}
    rows: dict[int, list[dict[str, Any]]] = {workers: [] for workers in a.workers}

    for workers in a.workers:
        for index in range(a.warmups):
            print(f"warmup workers={workers} {index + 1}/{a.warmups}", flush=True)
            run_record(binary, cdir, workers, a.batches, a.prefetch, a.timeout,
                       plans[workers], a.require_hardware_numa)
    for repeat in range(a.repeats):
        order = a.workers[repeat % len(a.workers):] + a.workers[:repeat % len(a.workers)]
        for workers in order:
            print(f"run workers={workers} repeat={len(rows[workers]) + 1}/{a.repeats}", flush=True)
            rows[workers].append(
                run_record(binary, cdir, workers, a.batches, a.prefetch,
                           a.timeout, plans[workers], a.require_hardware_numa)
            )
            if a.settle_ms:
                time.sleep(a.settle_ms / 1000.0)

    data: dict[str, Any] = {
        "schema": "doublepulse.round36.domain-scale.v2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "parameters": {
            "root": str(root),
            "workers": a.workers,
            "batches": a.batches,
            "requested_domain_size": a.domain_size,
            "prefetch": a.prefetch,
            "repeats": a.repeats,
            "warmups": a.warmups,
            "timeout": a.timeout,
            "settle_ms": a.settle_ms,
            "require_hardware_numa": a.require_hardware_numa,
            "force_logical_domains": a.force_logical_domains,
            "output": str(output),
        },
        "topology": topo,
        "classification": {
            "path": "full_gateway_static_batch32",
            "calculated_worker_multiplication": False,
            "domain_type": "hardware_numa" if topo["hardware_numa_node_count"] >= 2 and not a.force_logical_domains else "logical_locality_domains_only",
            "hardware_numa_visible": topo["hardware_numa_node_count"] >= 2,
            "hardware_numa_required": a.require_hardware_numa,
            "hardware_numa_validated": False,
        },
        "points": [],
    }

    all_numa_valid = topo["hardware_numa_node_count"] >= 2 and not a.force_logical_domains
    print("workers p20 median max CV fairnessCV finishSkew runRatio status")
    for workers in a.workers:
        summary = r35.summarize(rows[workers])
        plan = plans[workers]
        point_numa_valid = plan["mode"] == "hardware_numa" and all(
            run["hardware_numa_worker_validation"]["passed"] for run in rows[workers]
        )
        all_numa_valid = all_numa_valid and point_numa_valid
        data["points"].append({
            "workers": workers,
            "plan": plan,
            "hardware_numa_validated": point_numa_valid,
            "summary": summary,
            "runs": rows[workers],
        })
        status = "stable" if summary["stable"] else ("host-limited" if summary["host_scheduler_limited"] else "unstable")
        print(
            f"{workers:7d} {summary['wire_gbps_p20']:6.2f} "
            f"{summary['wire_gbps_median']:6.2f} {summary['wire_gbps_max']:6.2f} "
            f"{summary['wire_gbps_cv']:.3f} {summary['worker_gbps_cv_median']:.3f} "
            f"{summary['finish_skew_ratio_median']:.3f} "
            f"{summary['worker_run_ratio_median']:.3f} {status}"
        )
    data["classification"]["hardware_numa_validated"] = all_numa_valid
    output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(
        f"Round36 topology: physical_cores={topo['physical_core_count']} "
        f"hardware_numa_nodes={topo['hardware_numa_node_count']} "
        f"hardware_numa_validated={all_numa_valid}"
    )
    print(f"wrote {output}")
    if a.require_hardware_numa and not all_numa_valid:
        raise RuntimeError("hardware NUMA was required but worker-level validation did not pass")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"ROUND36 GATE: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
