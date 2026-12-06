#!/usr/bin/env python3
# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT
"""Parallel unittest runner for AIOS (stdlib-only, per-module isolation)."""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
import os
from pathlib import Path
import re
import subprocess
import sys
import time


REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_module(test_file: str) -> tuple[str, int, float, int, int, str]:
    start = time.monotonic()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    mod_name = f"tests.{Path(test_file).stem}"
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", mod_name],
        cwd="/tmp",
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - start
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    m_ran = re.search(r"Ran (\d+) test", combined)
    ran = int(m_ran.group(1)) if m_ran else 0
    m_skip = re.search(r"skipped=(\d+)", combined)
    skipped = int(m_skip.group(1)) if m_skip else 0
    return test_file, proc.returncode, elapsed, ran, skipped, combined


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AIOS unittest modules in parallel.")
    parser.add_argument(
        "--workers",
        type=int,
        default=min(6, max(1, (os.cpu_count() or 2))),
        help="Max parallel worker processes.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Optional specific test file paths; defaults to all tests/test_*.py.",
    )
    args = parser.parse_args()

    if args.files:
        test_files = [str(Path(f).resolve()) for f in args.files]
    else:
        test_files = sorted(str(p) for p in (REPO_ROOT / "tests").glob("test_*.py"))

    if not test_files:
        print("No test files found.", file=sys.stderr)
        return 1

    t0 = time.monotonic()
    total_ran = 0
    total_skipped = 0
    failures: list[tuple[str, int, str]] = []
    results: list[tuple[str, int, float, int, int]] = []

    with ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futs = {pool.submit(_run_module, tf): tf for tf in test_files}
        for fut in as_completed(futs):
            tf, rc, elapsed, ran, skipped, output = fut.result()
            rel = Path(tf).name
            total_ran += ran
            total_skipped += skipped
            results.append((rel, rc, elapsed, ran, skipped))
            status = "PASS" if rc == 0 else "FAIL"
            skip_note = f" ({skipped} skipped)" if skipped else ""
            print(f"[{status}] {rel:<42} {ran:>3} tests{skip_note} in {elapsed:5.2f}s", flush=True)
            if rc != 0:
                failures.append((rel, rc, output))

    wall = time.monotonic() - t0
    print("-" * 72)
    print(
        f"Summary: {len(test_files)} modules, {total_ran} tests "
        f"({total_skipped} skipped), {len(failures)} failed modules in {wall:.2f}s wall time"
    )
    if failures:
        for rel, rc, output in failures:
            print(f"\n=== FAILURE: {rel} (exit {rc}) ===")
            print(output[-4000:])
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
