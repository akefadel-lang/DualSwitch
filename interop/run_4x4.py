#!/usr/bin/env python3
"""Build/verify the canonical Block240 packet across C/Python/Go/Rust.

Each native helper is compiled once per run. Default mode exercises every
available toolchain and reports missing ports. --strict requires all 16 pairs.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "interop" / "generated"
EXPECTED_SHA256 = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0"


def run(command: list[str], cwd: Path) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, check=True)


def check_exchange(sender, receiver) -> None:
    """Pipe the receiver public key to the sender, then relay public data only."""
    tx, tx_dir = sender
    rx, rx_dir = receiver
    with subprocess.Popen(rx + ["receive"], cwd=rx_dir, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc:
        try:
            stream = subprocess.run(tx + ["send"], cwd=tx_dir, stdin=proc.stdout,
                                    stdout=subprocess.PIPE, timeout=15, check=True).stdout
            if len(stream) != 32 + 6 * 338:
                raise RuntimeError("invalid exchange length")
            pub = stream[:32]
            frames = [stream[i:i + 338] for i in range(32, len(stream), 338)]
            seqs = [4097, 1, 2, 1 << 63, (1 << 64) - 1, 3]
            for i, frame in enumerate(frames):
                if frame[:16] != seqs[i].to_bytes(8, "little") + i.to_bytes(8, "little"):
                    raise RuntimeError("unexpected sequence or timestamp")
            # Rejected frames must not consume the first authentic sequence.
            cases = []
            for offset in (16, 17, 18, 274, 306):
                changed = bytearray(frames[0])
                changed[offset] ^= 1
                cases.append(bytes(changed))
            # 1 is stale after 4097, 2 is still in the window. Repeat 2.
            # Frame 5 has a different receiver ID in its GCM context.
            cases.extend([frames[5], *frames[:3], frames[2], *frames[3:5]])
            statuses, _ = proc.communicate(pub + b"".join(cases), timeout=15)
            # Common port statuses: accepted=0, prefilter=2, GCM=3, replay/stale=4.
            if proc.returncode or statuses != bytes([2] * 5 + [3, 0, 4, 0, 4, 0, 0]):
                raise RuntimeError(f"unexpected receiver status {proc.returncode}, {statuses!r}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--strict",
        action="store_true",
        help="require C, Python, Go and Rust (16/16)",
    )
    parser.add_argument("--extended", action="store_true",
                        help="also test fresh handshakes, malformed frames and replay")
    args = parser.parse_args()
    WORK.mkdir(exist_ok=True)

    available = {
        "c": shutil.which("cc") is not None and shutil.which("make") is not None,
        "python": shutil.which("python3") is not None,
        "go": shutil.which("go") is not None,
        "rust": shutil.which("cargo") is not None,
    }
    missing = [name for name, ok in available.items() if not ok]
    if missing:
        print("SKIP missing toolchains:", ", ".join(missing), flush=True)
        if args.strict:
            return 2

    helpers: dict[str, tuple[list[str], Path]] = {}
    if available["c"]:
        # Interop must never reuse objects from a sanitizer or alternate-flag
        # build. A clean C rebuild keeps the wire-matrix independent of the
        # previous test target and prevents instrumented-object link leakage.
        run(["make", "clean"], ROOT / "c")
        run(["make", "interop"], ROOT / "c")
        helpers["c"] = ([str(ROOT / "c" / "interop")], ROOT)
    if available["python"]:
        helpers["python"] = ([sys.executable, "-B", "interop.py"], ROOT / "python")
    if available["go"]:
        go_helper = WORK / "go_interop"
        run(["go", "build", "-o", str(go_helper), "./interop"], ROOT / "go")
        helpers["go"] = ([str(go_helper)], ROOT)
    if available["rust"]:
        run(["cargo", "build", "--frozen", "--release", "--quiet", "--bin", "interop"], ROOT / "rust")
        target = Path(os.environ.get("CARGO_TARGET_DIR", "target"))
        rust_helper = ROOT / "rust" / target / "release" / "interop"
        helpers["rust"] = ([str(rust_helper)], ROOT)

    outputs: dict[str, Path] = {}
    for name, (prefix, cwd) in helpers.items():
        output = WORK / f"{name}.bin"
        run(prefix + ["build", str(output)], cwd)
        data = output.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != 338 or digest != EXPECTED_SHA256:
            raise SystemExit(f"{name}: golden mismatch len={len(data)} sha256={digest}")
        outputs[name] = output

    if not outputs:
        raise SystemExit("no interop builder available")
    reference = next(iter(outputs.values())).read_bytes()
    for name, path in outputs.items():
        if path.read_bytes() != reference:
            raise SystemExit(f"{name}: packet differs byte-for-byte")

    pairs = 0
    for builder_name, packet in outputs.items():
        for verifier_name, (prefix, cwd) in helpers.items():
            run(prefix + ["verify", str(packet)], cwd)
            pairs += 1
            print(f"PASS {builder_name} -> {verifier_name}", flush=True)

    expected_pairs = 16 if args.strict else len(outputs) * len(helpers)
    if pairs != expected_pairs:
        raise SystemExit(f"pair count mismatch: {pairs} != {expected_pairs}")
    print(f"INTEROP PASS: {pairs}/{expected_pairs} available pairs, byte-for-byte golden match")
    if args.extended:
        for name, (prefix, cwd) in helpers.items():
            for kind, data in (("short", reference[:-1]), ("long", reference + b"x")):
                path = WORK / f"{kind}.bin"
                path.write_bytes(data)
                result = subprocess.run(prefix + ["verify", str(path)], cwd=cwd,
                                        capture_output=True, timeout=15)
                if result.returncode != 1:
                    raise SystemExit(f"{name}: {kind} input did not reject cleanly")
        for a, sender in helpers.items():
            for b, receiver in helpers.items():
                check_exchange(sender, receiver)
                print(f"EXCHANGE PASS {a} -> {b}", flush=True)
        print(f"EXTENDED PASS: {pairs}/{expected_pairs} fresh exchanges")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
