#!/usr/bin/env python3
"""Validate the two normative DualSwitch CPU-standard profiles."""
from __future__ import annotations

import json
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"CPU-STANDARD PROFILE FAIL: {message}")


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"{path}: {exc}")


def validate_profile(data: dict, expected_name: str) -> None:
    if data.get("format") != "doublepulse-cpu-standard-profile-v1":
        fail(f"{expected_name}: invalid format")
    if data.get("name") != expected_name:
        fail(f"{expected_name}: wrong name")
    pf = data.get("prefilter", {})
    if pf.get("dual_hmac_required") is not True or pf.get("commitment_required") is not True:
        fail(f"{expected_name}: commitment and dual HMAC must be mandatory")
    metrics = set(data.get("reporting", {}).get("required_metrics", []))
    if not metrics:
        fail(f"{expected_name}: required metrics missing")
    invariants = data.get("invariants", {})
    if invariants.get("wire_bytes") != 338:
        fail(f"{expected_name}: wire format must remain 338 bytes")
    if invariants.get("transport_independent") is not True or invariants.get("algorithm_locked") is not True:
        fail(f"{expected_name}: transport independence and algorithm lock are mandatory")
    if invariants.get("interop_languages") != ["c", "python", "go", "rust"] or invariants.get("strict_interop_pairs") != 16:
        fail(f"{expected_name}: strict 4x4 interop invariant missing")
    if invariants.get("dual_hmac_required") is not True or invariants.get("replay_commit_after_auth") is not True:
        fail(f"{expected_name}: dual HMAC and post-auth replay commit are mandatory")

    if expected_name == "portable_scalar":
        if data.get("official_performance_profile") is not False:
            fail("portable_scalar must not be the official performance profile")
        if data.get("batching", {}).get("hot_path_width") != 1:
            fail("portable_scalar hot path must be width 1")
        if data.get("gateway", {}).get("enabled") is not False:
            fail("portable_scalar gateway must be disabled")
    else:
        if data.get("official_performance_profile") is not True:
            fail("cpu_accelerated must be the official performance profile")
        backends = set(pf.get("backends", []))
        required = {"sha_ni_single", "avx2_multibuffer", "avx512_multibuffer", "batch16", "batch32"}
        if not required.issubset(backends):
            fail(f"cpu_accelerated missing prefilter backends: {sorted(required - backends)}")
        if pf.get("dispatch_order", [])[:3] != ["batch32", "batch16", "sha_ni_single"]:
            fail("cpu_accelerated dispatch order must prefer batch32, batch16, then SHA-NI")
        gcm_backends = set(data.get("gcm", {}).get("backends", []))
        if "vaes_vpclmul_mb16" not in gcm_backends:
            fail("cpu_accelerated must include VAES/VPCLMUL MB16")
        gateway = data.get("gateway", {})
        for key in (
            "enabled", "lockless_owned_worker", "session_ownership",
            "affinity", "numa_aware", "predictive_admission",
            "bounded_overflow", "ordered_reinject", "host_health_observer",
            "require_cpu_affinity", "require_resolved_acceleration",
            "startup_dispatch_report"
        ):
            if gateway.get(key) is not True:
                fail(f"cpu_accelerated gateway.{key} must be true")
        required_metrics = {
            "portable_scalar_mpps", "sha_ni_single_mpps", "batch16_mpps", "batch32_mpps",
            "replay_only_ns_per_op", "aes_gcm_receiver_mpps", "single_packet_receive_mpps",
            "cpu_accelerated_p95_mpps_per_core", "cpu_accelerated_p99_latency_ns",
            "gateway_runtime_overhead_percent", "sustained_p20_gbps",
            "overflow_expired_jobs", "overflow_dropped_jobs"
        }
        if not required_metrics.issubset(metrics):
            fail(f"cpu_accelerated missing metrics: {sorted(required_metrics - metrics)}")


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "standard_profiles")
    validate_profile(load(root / "portable_scalar.json"), "portable_scalar")
    validate_profile(load(root / "cpu_accelerated.json"), "cpu_accelerated")
    print("CPU-STANDARD PROFILE PASS: portable_scalar + cpu_accelerated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
