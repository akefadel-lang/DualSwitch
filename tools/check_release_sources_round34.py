#!/usr/bin/env python3
"""Round 34 release-source completeness check."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
import subprocess
import sys

REQUIRED = (
    "c/test_block240_round34.c",
    "tools/run_round34_receiver_bench.py",
    "tools/check_release_sources_round34.py",
    "CHANGES_ROUND34_FI.md",
    "RESULTS_ROUND34_FI.md",
    "SECURITY_ROUND34_FI.md",
    "ROUND34_NEXT_STEP_FI.md",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = Path(args.root).resolve()
    errors: list[str] = []

    base = subprocess.run(
        [sys.executable, str(root / "tools" / "check_release_sources_round33.py"), str(root)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if base.returncode != 0:
        errors.append(
            "Round 33 source gate failed: "
            + (base.stderr.strip() or base.stdout.strip() or f"rc={base.returncode}")
        )

    for relative in REQUIRED:
        if not (root / relative).is_file():
            errors.append(f"missing required source: {relative}")

    for relative in (
        "tools/run_round34_receiver_bench.py",
        "tools/check_release_sources_round34.py",
    ):
        path = root / relative
        if not path.is_file():
            continue
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as exc:
            errors.append(f"Python syntax/read failure: {relative}: {exc}")

    makefile = root / "c" / "Makefile"
    if makefile.is_file():
        text = makefile.read_text(encoding="utf-8")
        for token in (
            "test_block240_round34",
            "round34-source-test",
            "round34-test",
            "round34-bench",
            "run_round34_receiver_bench.py",
        ):
            if token not in text:
                errors.append(f"Makefile missing Round 34 token: {token}")

    if errors:
        print("ROUND34 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print("ROUND34 RELEASE SOURCE CHECK: PASS (Round33 base + hot-path sources)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
