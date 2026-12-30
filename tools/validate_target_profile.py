#!/usr/bin/env python3
"""Validate DualSwitch target-profile invariants without third-party modules."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any


def fail(message: str) -> None:
    raise ValueError(message)


def require_type(value: Any, expected: type, path: str) -> None:
    if expected is bool:
        if type(value) is not bool:  # bool is an int subclass
            fail(f"{path}: expected boolean")
    elif not isinstance(value, expected):
        fail(f"{path}: expected {expected.__name__}")


def positive_number(value: Any, path: str, *, allow_zero: bool = False) -> None:
    if type(value) not in (int, float):
        fail(f"{path}: expected number")
    if allow_zero:
        if value < 0:
            fail(f"{path}: must be >= 0")
    elif value <= 0:
        fail(f"{path}: must be > 0")


def is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def validate(profile: dict[str, Any], require_approved: bool) -> None:
    if profile.get("format") != "doublepulse-target-profile-v1":
        fail("format: expected doublepulse-target-profile-v1")
    status = profile.get("status")
    if status not in {"template", "development_only", "approved_target"}:
        fail("status: unsupported value")
    if require_approved and status != "approved_target":
        fail("status: target acceptance requires approved_target")

    for key in (
        "architecture", "cpu", "execution", "memory", "crypto", "sessions",
        "bus", "latency", "replay", "required_capacity_margin",
    ):
        if key not in profile:
            fail(f"missing required field: {key}")

    require_type(profile["architecture"], str, "architecture")
    if not profile["architecture"].strip():
        fail("architecture: empty")

    cpu = profile["cpu"]
    require_type(cpu, dict, "cpu")
    require_type(cpu.get("model"), str, "cpu.model")
    positive_number(cpu.get("core_count"), "cpu.core_count")
    positive_number(cpu.get("clock_min_hz"), "cpu.clock_min_hz", allow_zero=True)
    positive_number(cpu.get("clock_max_hz"), "cpu.clock_max_hz", allow_zero=True)
    if cpu["clock_max_hz"] and cpu["clock_min_hz"] > cpu["clock_max_hz"]:
        fail("cpu: clock_min_hz exceeds clock_max_hz")
    require_type(cpu.get("isa_extensions"), list, "cpu.isa_extensions")
    if not all(isinstance(item, str) for item in cpu["isa_extensions"]):
        fail("cpu.isa_extensions: every item must be a string")

    execution = profile["execution"]
    require_type(execution, dict, "execution")
    if execution.get("environment") not in {
        "bare_metal", "rtos", "linux", "windows", "other_os", "virtual_machine"
    }:
        fail("execution.environment: unsupported value")
    require_type(execution.get("operating_system"), str, "execution.operating_system")
    positive_number(execution.get("threads_available"), "execution.threads_available")
    require_type(execution.get("dynamic_allocation_allowed"), bool,
                 "execution.dynamic_allocation_allowed")

    memory = profile["memory"]
    require_type(memory, dict, "memory")
    positive_number(memory.get("available_ram_bytes"), "memory.available_ram_bytes")
    positive_number(memory.get("maximum_code_size_bytes"),
                    "memory.maximum_code_size_bytes")

    crypto = profile["crypto"]
    require_type(crypto, dict, "crypto")
    require_type(crypto.get("library"), str, "crypto.library")
    require_type(crypto.get("hardware_sha256"), bool, "crypto.hardware_sha256")
    require_type(crypto.get("hardware_aes_gcm"), bool, "crypto.hardware_aes_gcm")

    sessions = profile["sessions"]
    require_type(sessions, dict, "sessions")
    positive_number(sessions.get("normal"), "sessions.normal")
    positive_number(sessions.get("maximum"), "sessions.maximum")
    if sessions["normal"] > sessions["maximum"]:
        fail("sessions.normal exceeds sessions.maximum")

    bus = profile["bus"]
    require_type(bus, dict, "bus")
    require_type(bus.get("type"), str, "bus.type")
    positive_number(bus.get("payload_bytes_per_frame"), "bus.payload_bytes_per_frame")
    positive_number(bus.get("peak_frames_per_second"), "bus.peak_frames_per_second")
    positive_number(bus.get("expected_doublepulse_packets_per_second"),
                    "bus.expected_doublepulse_packets_per_second", allow_zero=True)
    positive_number(bus.get("peak_doublepulse_packets_per_second"),
                    "bus.peak_doublepulse_packets_per_second")
    positive_number(bus.get("maximum_burst_packets"), "bus.maximum_burst_packets")
    if (bus["expected_doublepulse_packets_per_second"] >
            bus["peak_doublepulse_packets_per_second"]):
        fail("bus expected packet rate exceeds peak packet rate")

    latency = profile["latency"]
    require_type(latency, dict, "latency")
    positive_number(latency.get("maximum_acceptable_p99_us"),
                    "latency.maximum_acceptable_p99_us")

    replay = profile["replay"]
    require_type(replay, dict, "replay")
    window_size = replay.get("window_size")
    positive_number(window_size, "replay.window_size")
    if not isinstance(window_size, int) or window_size < 64 or not is_power_of_two(window_size):
        fail("replay.window_size must be a power of two and >= 64")
    require_type(replay.get("single_owner"), bool, "replay.single_owner")

    positive_number(profile["required_capacity_margin"], "required_capacity_margin")

    if status == "approved_target":
        placeholder_tokens = {"REPLACE_ME", "UNKNOWN", "TBD"}
        serialized = json.dumps(profile).upper()
        if any(token in serialized for token in placeholder_tokens):
            fail("approved_target contains placeholder values")
        if cpu["clock_max_hz"] <= 0:
            fail("approved_target requires a non-zero cpu.clock_max_hz")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", type=Path)
    parser.add_argument("--require-approved", action="store_true")
    args = parser.parse_args()
    try:
        data = json.loads(args.profile.read_text(encoding="utf-8"))
        require_type(data, dict, "root")
        validate(data, args.require_approved)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"TARGET PROFILE FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"TARGET PROFILE PASS: {args.profile} status={data['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
