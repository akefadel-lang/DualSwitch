#!/usr/bin/env python3
"""Round 33 release-source completeness check."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
import subprocess
import sys

REQUIRED = (
    "c/bench_gateway_scale_round33.c",
    "tools/run_round33_gateway_scale.py",
    "tools/check_release_sources_round33.py",
    "CHANGES_ROUND33_FI.md",
    "RESULTS_ROUND33_FI.md",
    "ROUND33_NEXT_STEP_FI.md",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", nargs="?", default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    root = Path(args.root).resolve()
    errors: list[str] = []

    base = subprocess.run(
        [sys.executable, str(root / "tools" / "check_release_sources_round32.py"), str(root)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if base.returncode != 0:
        errors.append(
            "Round 32 source gate failed: "
            + (base.stderr.strip() or base.stdout.strip() or f"rc={base.returncode}")
        )

    for relative in REQUIRED:
        path = root / relative
        if not path.is_file():
            errors.append(f"missing required source: {relative}")

    for relative in ("tools/run_round33_gateway_scale.py", "tools/check_release_sources_round33.py"):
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
            "bench_gateway_scale_round33",
            "round33-source-test",
            "round33-test",
            "round33-bench",
            "round33-native-bench",
        ):
            if token not in text:
                errors.append(f"Makefile missing Round 33 token: {token}")

    if errors:
        print("ROUND33 RELEASE SOURCE CHECK: FAIL", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1

    print("ROUND33 RELEASE SOURCE CHECK: PASS (Round32 base + measurement sources)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
