#!/usr/bin/env python3
"""Single-command Stage 1 stdlib verification suite & world_1.py benchmark.

Usage:
    python3 /home/ubuntu/dark-factory-oci/project/stage-1/tests/run_stage1_tests.py

Zero external dependencies (pure Python 3.12 stdlib). Automatically starts
stage-1/app.py on an ephemeral localhost port with a fresh temp DATA_DIR unless
--base-url is passed. Always runs SIGKILL crash-restart durability against an
isolated subprocess so 0 tests are skipped.
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time
import traceback
from typing import Any

# Ensure stage-1/tests/ is importable regardless of current working directory.
TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from http_client import DEFAULT_APP_PATH, ServiceProcess  # noqa: E402
from test_benchmark import make_benchmark_tests  # noqa: E402
from test_contract import CONTRACT_TESTS  # noqa: E402
from test_resilience import (  # noqa: E402
    test_resilience_01_50_concurrent_in_flight,
    test_resilience_02_sigkill_crash_restart_durability,
    test_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
)
from test_sample_flows import SAMPLE_TESTS  # noqa: E402


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Stage 1 stdlib verification suite and world_1.py benchmark."
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Target an already-running service URL (e.g. http://127.0.0.1:8080). "
        "If omitted, starts stage-1/app.py automatically on a free port.",
    )
    parser.add_argument(
        "--app-path",
        default=str(DEFAULT_APP_PATH),
        help=f"Path to Stage 1 app.py (default: {DEFAULT_APP_PATH}).",
    )
    parser.add_argument(
        "--suite",
        choices=("all", "sample", "contract", "resilience", "benchmark"),
        default="all",
        help="Subset of tests to run (default: all).",
    )
    parser.add_argument(
        "--seeds",
        default="1,2,3,4,5",
        help="Comma-separated world_1.make_quarter seeds for benchmark (default: 1,2,3,4,5).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    app_path = pathlib.Path(args.app_path).resolve()
    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]

    benchmark_rows: list[dict[str, Any]] = []
    latency_tracker: dict[str, Any] = {
        "slowest": 0.0,
        "slowest_endpoint": "",
        "slowest_admin": 0.0,
    }

    resilience_tests = [
        ("resilience/01_50_concurrent_in_flight", test_resilience_01_50_concurrent_in_flight),
        (
            "resilience/02_sigkill_crash_restart_durability",
            lambda url, lt: test_resilience_02_sigkill_crash_restart_durability(
                url, lt, app_path=app_path
            ),
        ),
        (
            "resilience/03_export_import_roundtrip_and_invalid",
            test_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
        ),
    ]
    benchmark_tests = make_benchmark_tests(seeds, benchmark_rows)

    selected: list[tuple[str, Any]] = []
    if args.suite in ("all", "sample"):
        selected.extend(SAMPLE_TESTS)
    if args.suite in ("all", "contract"):
        selected.extend(CONTRACT_TESTS)
    if args.suite in ("all", "resilience"):
        selected.extend(resilience_tests)
    if args.suite in ("all", "benchmark"):
        selected.extend(benchmark_tests)

    managed_proc: ServiceProcess | None = None
    base_url = args.base_url
    suite_started = time.monotonic()

    try:
        if base_url is None:
            managed_proc = ServiceProcess(app_path=app_path)
            print(
                f"Starting Stage 1 service: {app_path} "
                f"(PORT={managed_proc.port}, DATA_DIR={managed_proc.data_dir})",
                flush=True,
            )
            managed_proc.start(ready_timeout=60.0)
            base_url = managed_proc.base_url
            print(f"Service healthy at {base_url}", flush=True)
        else:
            print(f"Targeting external Stage 1 service at {base_url}", flush=True)

        passed = 0
        failed = 0
        failures: list[tuple[str, str]] = []

        print(f"\nRunning {len(selected)} Stage 1 test(s)...", flush=True)
        for name, fn in selected:
            t0 = time.monotonic()
            try:
                fn(base_url, latency_tracker)
                dt = time.monotonic() - t0
                passed += 1
                print(f"  [PASS] {name} ({dt:.2f}s)", flush=True)
            except Exception:  # pylint: disable=broad-exception-caught
                dt = time.monotonic() - t0
                failed += 1
                tb = traceback.format_exc()
                failures.append((name, tb))
                print(f"  [FAIL] {name} ({dt:.2f}s)", flush=True)
                for line in tb.strip().splitlines()[-4:]:
                    print(f"         {line}", flush=True)

        total_elapsed = time.monotonic() - suite_started
        print("\n=== Stage 1 Verification Summary ===", flush=True)
        print(
            f"TOTAL: {passed + failed} | PASSED: {passed} | FAILED: {failed} | SKIPPED: 0 "
            f"| ELAPSED: {total_elapsed:.2f}s",
            flush=True,
        )
        print(
            f"SLOWEST REQUEST: {latency_tracker['slowest']:.4f}s "
            f"(limit 1.0000s, endpoint={latency_tracker['slowest_endpoint'] or 'n/a'})",
            flush=True,
        )
        if latency_tracker["slowest_admin"] > 0:
            print(
                f"SLOWEST ADMIN (reset/import): {latency_tracker['slowest_admin']:.4f}s "
                f"(limit 10.0000s)",
                flush=True,
            )

        if benchmark_rows:
            print("\n=== world_1.py Benchmark (vs §14 Starting Policy) ===", flush=True)
            print(
                f"{'Quarter':<10} {'Days':>4} {'Loss':>12} {'StartLoss':>12} "
                f"{'Score':>7} {'Calls':>7} {'Slowest':>9} {'Time':>7} {'Audit':>6}",
                flush=True,
            )
            for r in benchmark_rows:
                print(
                    f"{r['name']:<10} {r['days']:>4} {r['loss']:>12} {r['start_loss']:>12} "
                    f"{r['quarter_score']:>7.1f} {r['calls']:>7} {r['slowest_seconds']:>8.4f}s "
                    f"{r['elapsed_seconds']:>6.2f}s {r['audit']:>6}",
                    flush=True,
                )
            seed_scores = [r["quarter_score"] for r in benchmark_rows if r["name"].startswith("seed-")]
            if seed_scores:
                avg_score = round(sum(seed_scores) / len(seed_scores), 1)
                print(f"SEED 1-{len(seed_scores)} AVERAGE QUARTER SCORE: {avg_score:.1f}", flush=True)

        if failures:
            print("\n=== Failure Details ===", flush=True)
            for name, tb in failures:
                print(f"--- {name} ---\n{tb}", flush=True)
            return 1
        return 0
    finally:
        if managed_proc is not None:
            managed_proc.cleanup()


if __name__ == "__main__":
    sys.exit(main())
