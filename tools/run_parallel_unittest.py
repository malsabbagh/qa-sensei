#!/usr/bin/env python3
"""Run standalone unittest files concurrently in isolated subprocesses.

Each ``test_*.py`` module executes under ``python -I -m unittest discover`` from
the caller's current working directory so wheel installation and standalone
isolation boundaries match serial discovery. Pass ``--strip-pythonpath`` when
callers also want ``PYTHONPATH`` removed from subprocess environments.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def _discover_files(root: Path, pattern: str) -> list[tuple[Path, int]]:
    files = sorted(path for path in root.glob(pattern) if path.is_file())
    if not files:
        raise ValueError(f"No test files matching {pattern!r} found in {root}")
    # Order larger files first (by line count heuristic without importing modules).
    scored = []
    for path in files:
        try:
            weight = len(path.read_bytes().splitlines())
        except OSError:
            weight = 0
        scored.append((path, weight))
    scored.sort(key=lambda item: (-item[1], item[0].name))
    return scored


def _run_file(root: Path, path: Path, *, env: dict[str, str], isolated: bool) -> dict:
    started = time.monotonic()
    cmd = [sys.executable]
    if isolated:
        cmd.append("-I")
    cmd.extend(["-m", "unittest", "discover", "-s", str(root), "-p", path.name, "-v"])
    proc = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return {
        "file": path.name,
        "returncode": proc.returncode,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "output": proc.stdout,
    }


def run_parallel(
    root: Path,
    *,
    pattern: str = "test_*.py",
    workers: int | None = None,
    isolated: bool = True,
    strip_pythonpath: bool = False,
) -> dict:
    resolved = root.resolve()
    files = _discover_files(resolved, pattern)
    pool_size = min(max(os.cpu_count() or 2, 2), 4) if workers is None else max(1, workers)
    env = dict(os.environ)
    if strip_pythonpath:
        env.pop("PYTHONPATH", None)
    started = time.monotonic()
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=pool_size) as pool:
        futures = {
            pool.submit(_run_file, resolved, path, env=env, isolated=isolated): path.name
            for path, _weight in files
        }
        for future in as_completed(futures):
            row = future.result()
            results.append(row)
            status = "ok" if row["returncode"] == 0 else f"FAIL(exit={row['returncode']})"
            print(f"[{status}] {row['file']} ({row['elapsed_seconds']:.1f}s)", flush=True)
            if row["returncode"] != 0:
                print(row["output"], flush=True)
    executed = {r["file"] for r in results}
    expected = {path.name for path, _weight in files}
    if executed != expected:
        raise ValueError("Executed test file set differs from discovered files")
    failures = [
        {
            "file": r["file"],
            "returncode": r["returncode"],
            "elapsed_seconds": r["elapsed_seconds"],
            "output": r["output"][-2000:],
        }
        for r in sorted(results, key=lambda item: item["file"])
        if r["returncode"] != 0
    ]
    summary = {
        "kind": "parallel_unittest_run",
        "ok": not failures,
        "workers": pool_size,
        "files": len(files),
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "failures": failures,
        "slowest": [
            {"file": r["file"], "elapsed_seconds": r["elapsed_seconds"]}
            for r in sorted(results, key=lambda item: -item["elapsed_seconds"])[:10]
        ],
    }
    print(json.dumps(summary, sort_keys=True), flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Directory containing test_*.py files")
    parser.add_argument("--pattern", default="test_*.py", help="Test file glob pattern")
    parser.add_argument("--workers", type=int, default=None, help="Maximum concurrent subprocesses")
    parser.add_argument("--no-isolated", action="store_true", help="Do not pass -I to test subprocesses")
    parser.add_argument("--strip-pythonpath", action="store_true", help="Remove PYTHONPATH from subprocess env")
    args = parser.parse_args(argv)
    summary = run_parallel(
        args.root,
        pattern=args.pattern,
        workers=args.workers,
        isolated=not args.no_isolated,
        strip_pythonpath=args.strip_pythonpath,
    )
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
