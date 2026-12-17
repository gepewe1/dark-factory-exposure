#!/usr/bin/env python3
"""Single-command Stage 2 stdlib verification suite, S1->S2 upgrade test, dashboard audit & world_2 benchmark.

Usage:
    python3 /home/ubuntu/dark-factory-oci/project/stage-2/tests/run_stage2_tests.py

Zero external dependencies (pure Python 3.12 stdlib). Automatically starts
stage-2/app.py on an ephemeral localhost port with a fresh temp DATA_DIR unless
--base-url is passed. Always runs live Stage 1 -> Stage 2 upgrade and SIGKILL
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

from http_client import DEFAULT_APP_PATH, STAGE1_APP_PATH, ServiceProcess  # noqa: E402
from test_s1_regression import S1_REGRESSION_TESTS  # noqa: E402
from test_s2_benchmark import make_s2_benchmark_tests  # noqa: E402
from test_s2_contract import S2_CONTRACT_TESTS  # noqa: E402
from test_s2_sample import S2_SAMPLE_TESTS  # noqa: E402
from test_s2_upgrade_resilience_dashboard import (  # noqa: E402
    test_s2_dashboard_01_http_html_dom_js_and_api_audit,
    test_s2_resilience_01_50_concurrent_in_flight,
    test_s2_resilience_02_sigkill_durability,
    test_s2_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
    test_s2_upgrade_01_live_stage1_to_stage2,
)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Stage 2 stdlib verification suite, S1->S2 upgrade, dashboard audit & world_2 benchmark."
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Target an already-running Stage 2 service URL. If omitted, starts stage-2/app.py automatically.",
    )
    parser.add_argument(
        "--app-path",
        default=str(DEFAULT_APP_PATH),
        help=f"Path to Stage 2 app.py (default: {DEFAULT_APP_PATH}).",
    )
    parser.add_argument(
        "--stage1-app-path",
        default=str(STAGE1_APP_PATH),
        help=f"Path to frozen Stage 1 app.py for S1->S2 upgrade test (default: {STAGE1_APP_PATH}).",
    )
    parser.add_argument(
        "--suite",
        choices=(
            "all",
            "s1_regression",
            "s2_sample",
            "s2_contract",
            "upgrade",
            "resilience",
            "dashboard",
            "benchmark",
        ),
        default="all",
        help="Subset of tests to run (default: all).",
    )
    parser.add_argument(
        "--seeds",
        default="1,2,3,4,5",
        help="Comma-separated world_2.make_quarter seeds for benchmark (default: 1,2,3,4,5).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    app_path = pathlib.Path(args.app_path).resolve()
    stage1_app_path = pathlib.Path(args.stage1_app_path).resolve()
    seeds = [int(s.strip()) for s in args.seeds.split(",") if s.strip()]

    benchmark_rows: list[dict[str, Any]] = []
    latency_tracker: dict[str, Any] = {
        "slowest": 0.0,
        "slowest_endpoint": "",
        "slowest_admin": 0.0,
    }

    upgrade_tests = [
        (
            "upgrade/01_live_stage1_to_stage2",
            lambda url, lt: test_s2_upgrade_01_live_stage1_to_stage2(
                url, lt, stage1_app_path=stage1_app_path
            ),
        ),
    ]
    resilience_tests = [
        ("resilience/01_50_concurrent_in_flight", test_s2_resilience_01_50_concurrent_in_flight),
        (
            "resilience/02_sigkill_durability",
            lambda url, lt: test_s2_resilience_02_sigkill_durability(url, lt, app_path=app_path),
        ),
        (
            "resilience/03_export_import_roundtrip_and_invalid",
            test_s2_resilience_03_export_import_roundtrip_and_invalid_no_mutation,
        ),
    ]
    dashboard_tests = [
        ("dashboard/01_http_html_dom_js_and_api_audit", test_s2_dashboard_01_http_html_dom_js_and_api_audit),
    ]
    benchmark_tests = make_s2_benchmark_tests(seeds, benchmark_rows)

    groups = [
        ("s1_regression", S1_REGRESSION_TESTS),
        ("s2_sample", S2_SAMPLE_TESTS),
        ("s2_contract", S2_CONTRACT_TESTS),
        ("upgrade", upgrade_tests),
        ("resilience", resilience_tests),
        ("dashboard", dashboard_tests),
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
                f"Starting Stage 2 service: {app_path} "
                f"(PORT={managed_proc.port}, DATA_DIR={managed_proc.data_dir})",
                flush=True,
            )
            managed_proc.start(ready_timeout=60.0)
            base_url = managed_proc.base_url
            print(f"Service healthy at {base_url}", flush=True)
        else:
            print(f"Targeting external Stage 2 service at {base_url}", flush=True)

        passed = 0
        failed = 0
        group_counts: dict[str, list[int]] = {}
        failures: list[tuple[str, str]] = []

        print(f"\nRunning {len(selected)} Stage 2 test(s)...", flush=True)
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
        print("\n=== Stage 2 Verification Summary ===", flush=True)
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
        print(f"STAGE 1 REGRESSION: {_gstatus('s1_regression')}", flush=True)
        print(f"STAGE 1 -> STAGE 2 UPGRADE: {_gstatus('upgrade')}", flush=True)
        print(f"DASHBOARD AUDIT: {_gstatus('dashboard')}", flush=True)

        if benchmark_rows:
            print("\n=== world_2.py Benchmark (vs Stage 2 Starting Policy) ===", flush=True)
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
