#!/usr/bin/env python3
"""Validate a Round 28 capacity profile before a drain/rebuild epoch."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def parse_time(value: Any, key: str, errors: list[str]) -> dt.datetime | None:
    if not isinstance(value, str):
        errors.append(f"{key} missing")
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        errors.append(f"{key} invalid")
        return None
    if parsed.tzinfo is None:
        errors.append(f"{key} must include timezone")
        return None
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--fingerprint-script", type=Path)
    parser.add_argument("--require-topology-verified", action="store_true")
    args = parser.parse_args()
    try:
        data = json.loads(args.profile.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"PROFILE_REJECTED: {exc}", file=sys.stderr)
        return 2
    errors: list[str] = []
    if not isinstance(data, dict) or data.get("schema_version") != 2:
        errors.append("schema_version must be 2")
    if data.get("profile_type") != "doublepulse_round28_capacity":
        errors.append("profile_type mismatch")
    if data.get("activation_policy") != "drain_rebuild_epoch_only":
        errors.append("unsafe activation policy")
    created = parse_time(data.get("created_at_utc"), "created_at_utc", errors)
    expires = parse_time(data.get("expires_at_utc"), "expires_at_utc", errors)
    now = dt.datetime.now(dt.timezone.utc)
    if created and created > now + dt.timedelta(minutes=5):
        errors.append("profile creation time is in the future")
    if expires and expires <= now:
        errors.append("profile has expired")
    if args.require_topology_verified and data.get("topology_verified") is not True:
        errors.append("topology_verified must be true")
    cpus = data.get("cpus")
    units = data.get("capacity_units")
    workers = data.get("workers")
    if not isinstance(cpus, list) or not cpus or len(set(cpus)) != len(cpus):
        errors.append("cpus must be a unique non-empty list")
    if not isinstance(units, list) or not units or not all(isinstance(x, int) and x > 0 for x in units):
        errors.append("capacity_units must be positive integers")
    if isinstance(cpus, list) and isinstance(units, list) and len(cpus) != len(units):
        errors.append("capacity_units length must match cpus")
    if not isinstance(workers, list) or (isinstance(cpus, list) and len(workers) != len(cpus)):
        errors.append("workers length must match cpus")
    if args.binary:
        if not args.binary.is_file():
            errors.append("binary does not exist")
        elif digest(args.binary) != data.get("binary_sha256"):
            errors.append("binary SHA-256 mismatch")
    if args.fingerprint_script:
        proc = subprocess.run([str(args.fingerprint_script)], text=True, capture_output=True, check=False)
        if proc.returncode != 0:
            errors.append("fingerprint script failed")
        else:
            current = hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()
            if current != data.get("topology_fingerprint"):
                errors.append("topology fingerprint mismatch")
    if errors:
        print("PROFILE_REJECTED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("PROFILE_ACCEPTED: safe for the next drain/rebuild epoch")
    print("DP_R28_CAPACITY_UNITS=" + ",".join(str(x) for x in units))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
