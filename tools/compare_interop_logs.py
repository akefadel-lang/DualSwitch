"""Verify the two complete 4x4 runs recorded in the handoff logs.

Each log should contain one successful run of run_4x4.py --strict --extended
followed by sha256sum interop/generated/*.bin. Check process exits separately.
"""
import argparse
from collections import Counter
from itertools import product
from pathlib import Path
import re

LANGUAGES = ("c", "python", "go", "rust")
EXPECTED = "d412a1602eca932c15148c4ea94561bbda91516f4c124a9f5da2094f5c68dca0"


def check(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    for prefix, summary in (
        ("PASS ", "INTEROP PASS: 16/16 available pairs, byte-for-byte golden match"),
        ("EXCHANGE PASS ", "EXTENDED PASS: 16/16 fresh exchanges"),
    ):
        want = Counter(f"{prefix}{a} -> {b}" for a, b in product(LANGUAGES, repeat=2))
        got = Counter(s for s in lines if s.startswith(prefix) and " -> " in s)
        if got != want or lines.count(summary) != 1:
            raise ValueError(f"{path}: incomplete or duplicate matrix for {prefix.strip()}")
    hashes = {}
    for line in lines:
        match = re.fullmatch(r"([a-f0-9]{64})\s+\*?interop/generated/([a-z]+)\.bin", line)
        if match:
            digest, name = match.groups()
            if name in hashes:
                raise ValueError(f"{path}: duplicate digest for {name}")
            hashes[name] = digest
    if any(hashes.get(name) != EXPECTED for name in LANGUAGES):
        raise ValueError(f"{path}: missing or changed 338-byte reference digest")
    if not {"short", "long"} <= hashes.keys():
        raise ValueError(f"{path}: missing length test digests")
    return hashes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    args = parser.parse_args()
    if args.before.samefile(args.after):
        parser.error("supply two different log files")
    try:
        if check(args.before) != check(args.after):
            parser.error("generated file digests differ")
    except ValueError as exc:
        parser.error(str(exc))
    print("PASS both runs: 16/16 golden, 16/16 fresh exchanges, matching file digests")


if __name__ == "__main__":
    main()
