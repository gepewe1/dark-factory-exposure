#!/usr/bin/env python3
"""Single-command Stage 4 stdlib verification suite, live S3->S4 upgrade & 4-profile world_4 benchmark.

Usage:
    python3 /home/ubuntu/dark-factory-oci/project/stage-4/tests/run_stage4_tests.py

Zero external dependencies (pure Python 3.12 stdlib). Automatically starts
stage-4/app.py on an ephemeral localhost port with a fresh temp DATA_DIR unless
--base-url is passed. Always runs live Stage 3 -> Stage 4 upgrade and SIGKILL
durability against isolated subprocesses so 0 tests are skipped.
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time
import traceback
from typing import Any

TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from http_client import DEFAULT_APP_PATH, STAGE3_APP_PATH, ServiceProcess  # noqa: E402
from test_s123_regression import S123_REGRESSION_TESTS  # noqa: E402
from test_s4_benchmark import make_s4_benchmark_tests  # noqa: E402
from test_s4_contract import S4_CONTRACT_TESTS  # noqa: E402
from test_s4_sample import S4_SAMPLE_TESTS  # noqa: E402
from test_s4_upgrade_resilience import (  # noqa: E402
    test_s4_resilience_01_50_concurrent_in_flight,
    test_s4_resilience_02_sigkill_durability,
    test_s4_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
    test_s4_upgrade_01_live_stage3_to_stage4,
)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Stage 4 stdlib verification suite, S3->S4 upgrade & 4-profile world_4 benchmark."
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Target an already-running Stage 4 service URL. If omitted, starts stage-4/app.py automatically.",
    )
    parser.add_argument(
        "--app-path",
        default=str(DEFAULT_APP_PATH),
        help=f"Path to Stage 4 app.py (default: {DEFAULT_APP_PATH}).",
    )
    parser.add_argument(
        "--stage3-app-path",
        default=str(STAGE3_APP_PATH),
        help=f"Path to frozen Stage 3 app.py for S3->S4 upgrade test (default: {STAGE3_APP_PATH}).",
    )
    parser.add_argument(
        "--suite",
        choices=(
            "all",
            "s123_regression",
            "s4_sample",
            "s4_contract",
            "upgrade",
            "resilience",
            "benchmark",
        ),
        default="all",
        help="Subset of tests to run (default: all).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    app_path = pathlib.Path(args.app_path).resolve()
    stage3_app_path = pathlib.Path(args.stage3_app_path).resolve()

    benchmark_rows: list[dict[str, Any]] = []
    latency_tracker: dict[str, Any] = {
        "slowest": 0.0,
        "slowest_endpoint": "",
        "slowest_admin": 0.0,
    }

    upgrade_tests = [
        (
            "upgrade/01_live_stage3_to_stage4",
            lambda url, lt: test_s4_upgrade_01_live_stage3_to_stage4(
                url, lt, stage3_app_path=stage3_app_path
            ),
        ),
    ]
    resilience_tests = [
        ("resilience/01_50_concurrent_in_flight", test_s4_resilience_01_50_concurrent_in_flight),
        (
            "resilience/02_sigkill_durability",
            lambda url, lt: test_s4_resilience_02_sigkill_durability(url, lt, app_path=app_path),
        ),
        (
            "resilience/03_export_import_roundtrip_and_invalid",
            test_s4_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
        ),
    ]
    benchmark_tests = make_s4_benchmark_tests(benchmark_rows)

    groups = [
        ("s123_regression", S123_REGRESSION_TESTS),
        ("s4_sample", S4_SAMPLE_TESTS),
        ("s4_contract", S4_CONTRACT_TESTS),
        ("upgrade", upgrade_tests),
        ("resilience", resilience_tests),
        ("benchmark", benchmark_tests),
    ]

    selected: list[tuple[str, str, Any]] = []
    for gname, gtests in groups:
        if args.suite in ("all", gname):
            for tname, fn in gtests:
                selected.append((gname, tname, fn))

    managed_proc: ServiceProcess | None = None
    base_url = args.base_url
    suite_started = time.monotonic()

    try:
        if base_url is None:
            managed_proc = ServiceProcess(app_path=app_path)
            print(
                f"Starting Stage 4 service: {app_path} "
                f"(PORT={managed_proc.port}, DATA_DIR={managed_proc.data_dir})",
                flush=True,
            )
            managed_proc.start(ready_timeout=60.0)
            base_url = managed_proc.base_url
            print(f"Service healthy at {base_url}", flush=True)
        else:
            print(f"Targeting external Stage 4 service at {base_url}", flush=True)

        passed = 0
        failed = 0
        group_counts: dict[str, list[int]] = {}
        failures: list[tuple[str, str]] = []

        print(f"\nRunning {len(selected)} Stage 4 test(s)...", flush=True)
        for gname, name, fn in selected:
            group_counts.setdefault(gname, [0, 0])
            t0 = time.monotonic()
            try:
                fn(base_url, latency_tracker)
                dt = time.monotonic() - t0
                passed += 1
                group_counts[gname][0] += 1
                print(f"  [PASS] {name} ({dt:.2f}s)", flush=True)
            except Exception:  # pylint: disable=broad-exception-caught
                dt = time.monotonic() - t0
                failed += 1
                group_counts[gname][1] += 1
                tb = traceback.format_exc()
                failures.append((name, tb))
                print(f"  [FAIL] {name} ({dt:.2f}s)", flush=True)
                for line in tb.strip().splitlines()[-4:]:
                    print(f"         {line}", flush=True)

        def _gstatus(g: str) -> str:
            if g not in group_counts:
                return "NOT_RUN"
            p, f = group_counts[g]
            return f"PASS ({p}/{p + f})" if f == 0 else f"FAIL ({p}/{p + f})"

        total_elapsed = time.monotonic() - suite_started
        print("\n=== Stage 4 Verification Summary ===", flush=True)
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
        print(
            f"SLOWEST ADMIN (reset/import): {latency_tracker['slowest_admin']:.4f}s "
            f"(limit 10.0000s)",
            flush=True,
        )
        print(f"STAGE 1+2+3 REGRESSION: {_gstatus('s123_regression')}", flush=True)
        print(f"STAGE 3 -> STAGE 4 UPGRADE: {_gstatus('upgrade')}", flush=True)

        if benchmark_rows:
            print("\n=== world_4.py 4-Profile Benchmark (vs Stage 4 Starting Policy) ===", flush=True)
            print(
                f"{'Quarter':<15} {'Profile':<12} {'Days':>4} {'Loss':>12} {'StartLoss':>12} "
                f"{'Score':>7} {'Calls':>7} {'Slowest':>9} {'Time':>7} {'Audit':>6}",
                flush=True,
            )
            for r in benchmark_rows:
                print(
                    f"{r['name']:<15} {r['profile']:<12} {r['days']:>4} {r['loss']:>12} {r['start_loss']:>12} "
                    f"{r['quarter_score']:>7.1f} {r['calls']:>7} {r['slowest_seconds']:>8.4f}s "
                    f"{r['elapsed_seconds']:>6.2f}s {r['audit']:>6}",
                    flush=True,
                )
            for prof in ("standard", "shared", "staggered", "interrupted"):
                ps = [r["quarter_score"] for r in benchmark_rows if r["name"].startswith(f"{prof}-")]
                if ps:
                    print(f"PROFILE {prof.upper()} AVG SCORE: {round(sum(ps) / len(ps), 1):.1f}", flush=True)
            all_scores = [r["quarter_score"] for r in benchmark_rows]
            print(
                f"OVERALL AVERAGE QUARTER SCORE ({len(all_scores)} quarters): "
                f"{round(sum(all_scores) / len(all_scores), 1):.1f}",
                flush=True,
            )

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
