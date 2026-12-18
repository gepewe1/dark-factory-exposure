"""Stage 4 live S3->S4 upgrade test, 50-way concurrency (with POST /plans), SIGKILL durability, and S4 export/import."""
from __future__ import annotations

import concurrent.futures
import copy
import pathlib
import threading
from typing import Any

from http_client import (
    DEFAULT_APP_PATH,
    STAGE3_APP_PATH,
    HttpClient,
    ServiceProcess,
    assert_error,
    assert_status,
    load_challenge_modules,
    make_fleet_clients,
    new_key,
    record_client_latency,
)


def _post(caller: HttpClient, path: str, body: dict, key: str | None = None):
    return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)


def _record_latency(tracker: dict[str, Any], elapsed: float, endpoint: str) -> None:
    if elapsed > tracker.get("slowest", 0.0):
        tracker["slowest"] = elapsed
        tracker["slowest_endpoint"] = endpoint


# ---------------------------------------------------------------------------
# 1. Live Stage 3 -> Stage 4 Upgrade Test
# ---------------------------------------------------------------------------

def test_s4_upgrade_01_live_stage3_to_stage4(
    base_url: str,
    latency_tracker: dict[str, Any],
    stage3_app_path: pathlib.Path = STAGE3_APP_PATH,
) -> None:
    """Play half a world_3 quarter on frozen stage-3/, export -> import into stage-4/,
    verify replay_last() verbatim, verify preserved min_as_of_day (down to 0),
    min_late_scan_day == imported_day, min_known_day == imported_day, finish world_3 + audit,
    run Stage 4 ops, and verify Stage 4 export/import preserves imported bounds."""
    _, _, sim3, _, _, _ = load_challenge_modules()
    quarter = sim3.make_quarter(
        7, deployments=20, teams=4, packages=10, advisories=30, days=20, profile="shared"
    )

    s3_proc = ServiceProcess(app_path=stage3_app_path)
    s3_http = None
    s4_http = None
    try:
        s3_proc.start(ready_timeout=60.0)
        s3_http = sim3.Http(s3_proc.base_url)
        played = sim3.World(quarter, s3_http, stage=3)
        for _ in range(10):
            played.step()

        imported_day = played.accepted
        assert imported_day >= 9, f"Expected imported_day >= 9, got {imported_day}"

        # Snapshot Stage 3 state before export (including historical as_of=0 AND as_of=imported_day!)
        s3_ops = HttpClient(s3_proc.base_url, timeout=1.0, token=played.ops)
        s3_admin = HttpClient(s3_proc.base_url, timeout=10.0)
        try:
            s3_summary_0 = assert_status(s3_ops.get("/summary", params={"as_of": 0}), 200).json()
            s3_summary_imp = assert_status(
                s3_ops.get("/summary", params={"as_of": imported_day}), 200
            ).json()
            s3_deployments_imp = {
                d: assert_status(s3_ops.get(f"/deployments/{d}", params={"as_of": imported_day}), 200).json()[
                    "deployment"
                ]
                for d in sorted(played.deployments)
            }
            s3_export = assert_status(
                s3_admin.get("/_test/export", timeout=10.0), 200, "Stage 3 GET /_test/export"
            ).json()
        finally:
            s3_ops.close()
            s3_admin.close()

        s3_http.close()
        s3_http = None
        s3_proc.stop()

        # Import Stage 3 export directly into Stage 4
        s4_admin = HttpClient(base_url, timeout=10.0)
        try:
            imp_resp = s4_admin.post("/_test/import", json=s3_export, timeout=10.0)
            assert_status(imp_resp, 204, "Stage 4 POST /_test/import of Stage 3 export")
            assert imp_resp.elapsed < 10.0, f"S3->S4 import took {imp_resp.elapsed:.3f}s >= 10s"
            if imp_resp.elapsed > latency_tracker.get("slowest_admin", 0.0):
                latency_tracker["slowest_admin"] = imp_resp.elapsed
        finally:
            s4_admin.close()

        # Switch world_3 simulator onto Stage 4
        s4_http = sim3.Http(base_url)
        played.service = s4_http

        # 1. Pre-upgrade Stage 3 response MUST replay verbatim!
        played.replay_last()

        # 2. Verify Stage 3 -> Stage 4 bounds and fields
        s4_ops = HttpClient(base_url, timeout=1.0, token=played.ops)
        s4_scanner = HttpClient(base_url, timeout=1.0, token=played.scanner)
        try:
            sample_dep = sorted(played.deployments)[0]
            # as_of STILL works back to Stage 3 min_as_of_day (0)!
            assert (
                assert_status(s4_ops.get("/summary", params={"as_of": 0}), 200).json()
                == s3_summary_0
            )
            assert (
                assert_status(s4_ops.get("/summary", params={"as_of": imported_day}), 200).json()
                == s3_summary_imp
            )
            exps_0 = assert_status(
                s4_ops.get("/exposures", params={"as_of": 0, "limit": 500}), 200
            ).json()["exposures"]
            assert all(e["accepted_until"] is None for e in exps_0), exps_0[:3]

            # Deployment snapshots match identically at as_of == imported_day
            for d, want_dep in s3_deployments_imp.items():
                got_dep = assert_status(
                    s4_ops.get(f"/deployments/{d}", params={"as_of": imported_day}), 200
                ).json()["deployment"]
                assert got_dep == want_dep, (d, got_dep, want_dep)

            # Imported advisories show amended_day=None & withdrawn_day=None
            sample_adv = sorted(played.advisories)[0]
            adv_row = assert_status(s4_ops.get(f"/advisories/{sample_adv}"), 200).json()["advisory"]
            assert adv_row["amended_day"] is None and adv_row["withdrawn_day"] is None, adv_row

            # Scan dated before imported_day -> 409 stale_time (even though within 14 days!)
            assert_error(
                _post(
                    s4_scanner,
                    f"/deployments/{sample_dep}/scans",
                    {"day": imported_day - 1, "packages": []},
                ),
                409,
                "stale_time",
            )

            # known < imported_day -> 422; known == imported_day -> 200!
            for earlier_k in (0, imported_day - 1):
                assert_error(
                    s4_ops.get("/summary", params={"as_of": 0, "known": earlier_k}),
                    422,
                    "validation_failed",
                )
                assert_error(
                    s4_ops.get("/exposures", params={"as_of": 0, "known": earlier_k}),
                    422,
                    "validation_failed",
                )
            assert (
                assert_status(
                    s4_ops.get("/summary", params={"as_of": 0, "known": imported_day}), 200
                ).json()
                == s3_summary_0
            )
            assert (
                assert_status(
                    s4_ops.get("/summary", params={"as_of": imported_day, "known": imported_day}), 200
                ).json()
                == s3_summary_imp
            )
        finally:
            s4_ops.close()
            s4_scanner.close()

        # 3. Finish remaining 10 days on Stage 4 and pass unmodified world_3.audit()
        played.play()
        sim3.audit(played)
        _record_latency(latency_tracker, s4_http.slowest, "s4_upgrade/world_3_continued")
        assert s4_http.slowest < 1.0, f"Slowest request {s4_http.slowest:.3f}s >= 1.0s"

        # 4. Run Stage 4 operations on migrated service (amendment, withdrawal, acceptance, late scan >= imported_day)
        ops = HttpClient(base_url, timeout=1.0, token=played.ops)
        feed = HttpClient(base_url, timeout=1.0, token=played.feed)
        scanner = HttpClient(base_url, timeout=1.0, token=played.scanner)
        try:
            d_next = played.accepted + 1
            assert_status(
                _post(
                    feed,
                    "/releases",
                    {"ecosystem": "wren", "package": "mig4-lib", "version": "1.0.0", "day": d_next},
                ),
                201,
            )
            assert_status(
                _post(
                    feed,
                    "/advisories",
                    {
                        "advisory_id": "ADV-MIG-S4",
                        "ecosystem": "wren",
                        "package": "mig4-lib",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": d_next,
                    },
                ),
                201,
            )
            dep0 = sorted(played.deployments)[0]
            assert_status(
                _post(
                    scanner,
                    f"/deployments/{dep0}/scans",
                    {
                        "day": d_next,
                        "packages": [{"ecosystem": "wren", "package": "mig4-lib", "version": "1.0.0"}],
                    },
                ),
                200,
            )
            amd = assert_status(
                _post(feed, "/advisories/ADV-MIG-S4/amendments", {"day": d_next, "severity": 85}),
                200,
            ).json()["advisory"]
            assert amd["amended_day"] == d_next and amd["severity"] == 85
            acc = assert_status(
                _post(
                    ops,
                    "/acceptances",
                    {"deployment_id": dep0, "advisory_id": "ADV-MIG-S4", "until": d_next + 10, "day": d_next},
                ),
                201,
            ).json()["acceptance"]
            assert acc["from"] == d_next and acc["until"] == d_next + 10
            # Late scan >= max(imported_day, d_next - 14) succeeds
            late_day = max(imported_day, d_next - 14)
            assert_status(
                _post(
                    scanner,
                    f"/deployments/{dep0}/scans",
                    {
                        "day": late_day,
                        "packages": [{"ecosystem": "wren", "package": "mig4-lib", "version": "1.0.0"}],
                    },
                ),
                200,
            )
            wd = assert_status(
                _post(feed, "/advisories/ADV-MIG-S4/withdrawal", {"day": d_next + 1}), 200
            ).json()["advisory"]
            assert wd["withdrawn_day"] == d_next + 1

            # 5. Stage 4 export -> re-import preserves min_as_of_day (0), min_known_day (imported_day), min_late_scan_day (imported_day)
            s4_admin2 = HttpClient(base_url, timeout=10.0)
            try:
                s4_doc = assert_status(s4_admin2.get("/_test/export", timeout=10.0), 200).json()
                imp2 = s4_admin2.post("/_test/import", json=s4_doc, timeout=10.0)
                assert_status(imp2, 204)
                if imp2.elapsed > latency_tracker.get("slowest_admin", 0.0):
                    latency_tracker["slowest_admin"] = imp2.elapsed
            finally:
                s4_admin2.close()

            assert assert_status(ops.get("/summary", params={"as_of": 0}), 200).json() == s3_summary_0
            assert assert_status(
                ops.get("/summary", params={"as_of": 0, "known": imported_day}), 200
            ).json() == s3_summary_0
            assert_error(
                ops.get("/summary", params={"as_of": 0, "known": imported_day - 1}),
                422,
                "validation_failed",
            )
            assert_error(
                _post(scanner, f"/deployments/{dep0}/scans", {"day": imported_day - 1, "packages": []}),
                409,
                "stale_time",
            )
            record_client_latency(latency_tracker, [ops, feed, scanner])
        finally:
            ops.close()
            feed.close()
            scanner.close()
    finally:
        if s3_http is not None:
            s3_http.close()
        if s4_http is not None:
            s4_http.close()
        s3_proc.cleanup()


# ---------------------------------------------------------------------------
# 2. 50-Way Concurrency (amendments, late scans, acceptances, POST /plans, as_of+known reads)
# ---------------------------------------------------------------------------

def test_s4_resilience_01_50_concurrent_in_flight(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """50 simultaneous in-flight Stage 4 requests: amendments, late scans, acceptances, concurrent POST /plans, and as_of+known reads."""
    _, _, _, _, _, fx = load_challenge_modules()
    fleet_body = fx.fleet(deployments=20, teams=4)
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0 baseline:
        # - base-lib 1.0.0, 1.5.0, 2.0.0; base-app 1.0.0 requires base-lib [1.0.0, 2.0.0) -> 1.5.0 valid, 2.0.0 forbidden
        # - side-pkg 1.0.0 (no newer release -> never interferes with day-10 POST /plans!)
        for ver in ("1.0.0", "1.5.0", "2.0.0"):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": "wren", "package": "base-lib", "version": ver, "day": 0},
                ),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {
                    "ecosystem": "wren",
                    "package": "base-app",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [{"package": "base-lib", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "side-pkg", "version": "1.0.0", "day": 0},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A-PLAN",
                    "ecosystem": "wren",
                    "package": "base-lib",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A-ACC",
                    "ecosystem": "wren",
                    "package": "side-pkg",
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        for aid in [f"A-AMD-{i}" for i in range(8)] + ["A-AMD-SHARED"]:
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": aid,
                        "ecosystem": "wren",
                        "package": "side-pkg",
                        "ranges": [{"introduced": "1.0.0", "fixed": None}],
                        "severity": 40,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                201,
            )
        # Scan d3 (windows=0..6 -> windowed on day 10) with base-app + base-lib 1.0.0
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "base-app", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "base-lib", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        # Scan d11..d16 with side-pkg 1.0.0 (ready for concurrent acceptances on A-ACC)
        for dep_num in range(11, 17):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/d{dep_num}/scans",
                    {
                        "day": 0,
                        "packages": [{"ecosystem": "wren", "package": "side-pkg", "version": "1.0.0"}],
                    },
                ),
                200,
            )
        # Advance highest accepted day to 9, then 10, so known=9 is a deterministic pre-barrier cutoff
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "clock", "version": "1.0.0", "day": 9},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "clock", "version": "1.1.0", "day": 10},
            ),
            201,
        )

        late_scan_deps = ["d1", "d4", "d7", "d10", "d17", "d18", "d19", "d20"]
        barrier = threading.Barrier(50, timeout=15.0)
        results: list[tuple[str, int, Any, float]] = []
        errors: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                if idx < 8:
                    # 8 unique advisory amendments (day=10)
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"amd-{idx}"
                    barrier.wait()
                    resp = c.post(
                        f"/advisories/A-AMD-{idx}/amendments",
                        json={"day": 10, "severity": 55},
                        idempotency_key=f"k-s4-amd-{idx}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 14:
                    # 6 simultaneous identical amendment retries
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"amd-shared-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/advisories/A-AMD-SHARED/amendments",
                        json={"day": 10, "severity": 65},
                        idempotency_key="k-s4-amd-shared",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 22:
                    # 8 late scans dated day=5 (within 14-day window of both day 9 and day 10!)
                    dep_id = late_scan_deps[idx - 14]
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["scanner_token"])
                    label = f"latescan-{dep_id}"
                    barrier.wait()
                    resp = c.post(
                        f"/deployments/{dep_id}/scans",
                        json={
                            "day": 5,
                            "packages": [{"ecosystem": "wren", "package": "side-pkg", "version": "1.0.0"}],
                        },
                        idempotency_key=f"k-s4-ls-{dep_id}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 28:
                    # 6 concurrent acceptances on d11..d16 for A-ACC
                    dep_num = 11 + (idx - 22)
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    label = f"acc-d{dep_num}"
                    barrier.wait()
                    resp = c.post(
                        "/acceptances",
                        json={
                            "deployment_id": f"d{dep_num}",
                            "advisory_id": "A-ACC",
                            "until": 30,
                            "day": 10,
                        },
                        idempotency_key=f"k-s4-acc-d{dep_num}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 34:
                    # 6 concurrent POST /plans calls (shared key) exercising requires constraints under contention
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    label = f"plan-d10-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/plans",
                        json={"day": 10, "slots": 4},
                        idempotency_key="k-s4-plan-d10",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                else:
                    # 16 concurrent GET reads (as_of+known, as_of, live)
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    sub = (idx - 34) % 4
                    req_specs = [
                        ("/exposures", {"as_of": 5, "known": 9}),
                        ("/summary", {"as_of": 5, "known": 9}),
                        ("/exposures", {"as_of": 5}),
                        ("/summary", None),
                    ]
                    p, prm = req_specs[sub]
                    label = f"read-{idx}-{p}"
                    barrier.wait()
                    resp = c.get(p, params=prm)
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
            except Exception as exc:  # pylint: disable=broad-exception-caught
                with lock:
                    errors.append(f"worker {idx}: {type(exc).__name__}: {exc}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            for fut in [pool.submit(worker, i) for i in range(50)]:
                fut.result()

        assert not errors, f"Concurrent errors: {errors[:5]}"
        assert len(results) == 50

        amd_shared_bodies = []
        plan_bodies = []
        for label, status, body, elapsed in results:
            _record_latency(latency_tracker, elapsed, f"s4_concurrent:{label}")
            assert elapsed < 1.0, f"{label} took {elapsed:.3f}s >= 1.0s"
            if label.startswith("acc-"):
                assert status == 201, (label, status, body)
            elif label.startswith("plan-"):
                assert status == 201, (label, status, body)
                plan_bodies.append(body)
            elif label.startswith("amd-shared-"):
                assert status == 200, (label, status, body)
                amd_shared_bodies.append(body)
            else:
                assert status == 200, (label, status, body)

        assert len(amd_shared_bodies) == 6 and all(b == amd_shared_bodies[0] for b in amd_shared_bodies)
        assert len(plan_bodies) == 6 and all(b == plan_bodies[0] for b in plan_bodies), plan_bodies
        plan = plan_bodies[0].get("plan")
        assert isinstance(plan, dict) and plan.get("day") == 10 and plan.get("slots") == 4, plan
        assert plan.get("upgrades") == [
            {"deployment_id": "d3", "ecosystem": "wren", "package": "base-lib", "version": "1.5.0"}
        ], plan

        # Fresh key for day 10 plan -> 409 already_planned
        assert_error(_post(callers["ops"], "/plans", {"day": 10, "slots": 4}), 409, "already_planned")

        # Verify acceptances on d11..d16 took effect
        for dep_num in range(11, 17):
            rows = assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": f"d{dep_num}"}), 200
            ).json()["exposures"]
            acc_rows = [r for r in rows if r["advisory_id"] == "A-ACC"]
            assert len(acc_rows) == 1 and acc_rows[0]["accepted_until"] == 30, acc_rows

        # Verify late scans arrived on day 10: as_of=5&known=10 sees d1, while as_of=5&known=9 does not!
        d1_k9 = assert_status(
            callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 5, "known": 9}),
            200,
        ).json()["exposures"]
        assert d1_k9 == [], d1_k9
        d1_k10 = assert_status(
            callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 5, "known": 10}),
            200,
        ).json()["exposures"]
        assert len(d1_k10) >= 1, d1_k10

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


# ---------------------------------------------------------------------------
# 3. SIGKILL Durability & Stage 4 Export/Import Round-Trip
# ---------------------------------------------------------------------------

def _populate_rich_s4_state(base_url: str, fx) -> dict[str, Any]:
    fleet_body = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0: releases with requires, advisories A1 (to amend & late-exploit & accept) & A2 (to withdraw)
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": ver, "day": 0},
                ),
                201,
            )
        rel_api_body = {
            "ecosystem": "wren",
            "package": "api",
            "version": "1.0.0",
            "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        }
        rel_api_resp = assert_status(
            _post(callers["feed"], "/releases", rel_api_body, "k-s4-api-d0"), 201
        ).json()
        for aid, sev in (("A1", 50), ("A2", 80)):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": aid,
                        "ecosystem": "wren",
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                        "severity": sev,
                        "likelihood": 100,
                        "day": 0,
                    },
                ),
                201,
            )
        # Day 1: scan d3 (api + libz 1.0.0) and d2 (libz 1.0.0)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {
                    "day": 1,
                    "packages": [
                        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        # Day 4: amend A1 severity 50->90, withdraw A2, accept d2/A1 until 20
        assert_status(_post(callers["feed"], "/advisories/A1/amendments", {"day": 4, "severity": 90}), 200)
        assert_status(_post(callers["feed"], "/advisories/A2/withdrawal", {"day": 4}), 200)
        assert_status(
            _post(
                callers["team:t2"],
                "/acceptances",
                {"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 4},
            ),
            201,
        )
        # Day 7: late exploit A1 since day 2, late scan d1 dated day 3 (libz 1.0.0), rotate feed token, cached 409 withdrawn
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 7, "since": 2}), 200)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s4-rot", "day": 7}),
            200,
        )
        feed_rot = HttpClient(base_url, timeout=1.0, token="feed-s4-rot")
        all_clients.append(feed_rot)
        ref_wd_body = {"day": 7, "severity": 60}
        ref_wd_resp = assert_error(
            _post(feed_rot, "/advisories/A2/amendments", ref_wd_body, "k-s4-ref-wd"),
            409,
            "withdrawn",
        )

        # Snapshot live, as_of, and (as_of, known) points
        snaps: dict[str, Any] = {
            "live_summary": assert_status(callers["ops"].get("/summary"), 200).json(),
            "live_exps": assert_status(callers["ops"].get("/exposures"), 200).json(),
            "adv_A1": assert_status(callers["ops"].get("/advisories/A1"), 200).json(),
            "adv_A2": assert_status(callers["ops"].get("/advisories/A2"), 200).json(),
            "known_pairs": {},
        }
        for as_of, known in ((1, 3), (3, 6), (3, 7), (4, 6), (4, 7), (7, 7)):
            snaps["known_pairs"][(as_of, known)] = {
                "summary": assert_status(
                    callers["ops"].get("/summary", params={"as_of": as_of, "known": known}), 200
                ).json(),
                "exposures": assert_status(
                    callers["ops"].get("/exposures", params={"as_of": as_of, "known": known}), 200
                ).json(),
            }
        return {
            "fleet_body": fleet_body,
            "rel_api_body": rel_api_body,
            "rel_api_resp": rel_api_resp,
            "ref_wd_body": ref_wd_body,
            "ref_wd_resp": ref_wd_resp,
            "snaps": snaps,
        }
    finally:
        for c in all_clients:
            c.close()


def _verify_rich_s4_state(base_url: str, saved: dict[str, Any], latency_tracker: dict[str, Any]) -> None:
    fb = saved["fleet_body"]
    ops = HttpClient(base_url, timeout=1.0, token=fb["ops_token"])
    old_feed = HttpClient(base_url, timeout=1.0, token=fb["feed_token"])
    new_feed = HttpClient(base_url, timeout=1.0, token="feed-s4-rot")
    clients = [ops, old_feed, new_feed]
    try:
        snaps = saved["snaps"]
        assert assert_status(ops.get("/summary"), 200).json() == snaps["live_summary"]
        assert assert_status(ops.get("/exposures"), 200).json() == snaps["live_exps"]
        assert assert_status(ops.get("/advisories/A1"), 200).json() == snaps["adv_A1"]
        assert assert_status(ops.get("/advisories/A2"), 200).json() == snaps["adv_A2"]

        for (as_of, known), expected in snaps["known_pairs"].items():
            assert (
                assert_status(
                    ops.get("/summary", params={"as_of": as_of, "known": known}), 200
                ).json()
                == expected["summary"]
            ), (as_of, known)
            assert (
                assert_status(
                    ops.get("/exposures", params={"as_of": as_of, "known": known}), 200
                ).json()
                == expected["exposures"]
            ), (as_of, known)

        # Rotated token, pre-rotation idempotency replay, and cached 409 withdrawn survived
        assert_error(
            _post(old_feed, "/releases", {"package": "p", "version": "1.0.0", "day": 7}),
            401,
            "unauthenticated",
        )
        assert (
            assert_status(_post(new_feed, "/releases", saved["rel_api_body"], "k-s4-api-d0"), 201).json()
            == saved["rel_api_resp"]
        )
        assert (
            assert_error(
                _post(new_feed, "/advisories/A2/amendments", saved["ref_wd_body"], "k-s4-ref-wd"),
                409,
                "withdrawn",
            )
            == saved["ref_wd_resp"]
        )

        # Planner on day 8 (only d3 windowed: 8%7==1):
        # A2 is withdrawn, d3 runs api 1.0.0 (requires libz < 2.0.0) + libz 1.0.0 -> MUST upgrade d3 to 1.1.0, NOT 2.0.0!
        p8 = assert_status(_post(ops, "/plans", {"day": 8, "slots": 5}), 201).json()["plan"]
        assert p8["upgrades"] == [
            {"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}
        ], p8

        record_client_latency(latency_tracker, clients)
    finally:
        for c in clients:
            c.close()


def test_s4_resilience_02_sigkill_durability(
    base_url: str,
    latency_tracker: dict[str, Any],
    app_path: pathlib.Path = DEFAULT_APP_PATH,
) -> None:
    """Isolated SIGKILL (kill -9) durability verifying amendments, withdrawals, late scans, acceptances & known history survive."""
    del base_url
    _, _, _, _, _, fx = load_challenge_modules()
    proc = ServiceProcess(app_path=app_path)
    try:
        proc.start(ready_timeout=60.0)
        saved = _populate_rich_s4_state(proc.base_url, fx)
        proc.kill_sigkill()
        proc.start(ready_timeout=60.0)
        _verify_rich_s4_state(proc.base_url, saved, latency_tracker)
    finally:
        proc.cleanup()


def test_s4_resilience_03_export_import_roundtrip_and_invalid_no_mutation(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """Stage 4 export/import round-trip (preserving full history & bounds) + invalid import zero-mutation."""
    _, _, _, _, _, fx = load_challenge_modules()
    saved = _populate_rich_s4_state(base_url, fx)
    admin = HttpClient(base_url, timeout=10.0)
    try:
        exported = assert_status(admin.get("/_test/export", timeout=10.0), 200).json()
        assert isinstance(exported, dict) and exported

        tiny_fleet = {
            "teams": [{"team_id": "tiny-t1", "token": "tiny-t1-tok"}],
            "deployments": [
                {"deployment_id": "tiny-d1", "team_id": "tiny-t1", "criticality": 2, "windows": [0]}
            ],
            "feed_token": "tiny-feed",
            "scanner_token": "tiny-scan",
            "ops_token": "tiny-ops",
        }
        r_rst = admin.post("/_test/reset", json=tiny_fleet, timeout=10.0)
        assert_status(r_rst, 204)
        if r_rst.elapsed > latency_tracker.get("slowest_admin", 0.0):
            latency_tracker["slowest_admin"] = r_rst.elapsed

        tiny_feed = HttpClient(base_url, timeout=1.0, token="tiny-feed")
        tiny_ops = HttpClient(base_url, timeout=1.0, token="tiny-ops")
        try:
            assert_status(
                _post(
                    tiny_feed,
                    "/releases",
                    {"ecosystem": "wren", "package": "tiny", "version": "1.0.0", "day": 1},
                ),
                201,
            )

            # Invalid / foreign / corrupted imports -> 422 & zero mutation
            assert_error(
                admin.post("/_test/import", raw_body=b"{broken", timeout=10.0),
                422,
                "validation_failed",
            )
            for bad_doc in (
                [],
                "nope",
                None,
                {},
                {"format": "foreign-s99", "version": 99},
            ):
                assert_error(
                    admin.post("/_test/import", json=bad_doc, timeout=10.0),
                    422,
                    "validation_failed",
                )
            corrupted = copy.deepcopy(exported)
            for k in list(corrupted.keys()):
                corrupted[k] = {"__bad__": True} if not isinstance(corrupted[k], dict) else 999999
            assert_error(
                admin.post("/_test/import", json=corrupted, timeout=10.0),
                422,
                "validation_failed",
            )
            assert assert_status(tiny_ops.get("/summary"), 200).json()["day"] == 1
        finally:
            tiny_feed.close()
            tiny_ops.close()

        imp = admin.post("/_test/import", json=exported, timeout=10.0)
        assert_status(imp, 204)
        assert imp.elapsed < 10.0
        if imp.elapsed > latency_tracker.get("slowest_admin", 0.0):
            latency_tracker["slowest_admin"] = imp.elapsed

        _verify_rich_s4_state(base_url, saved, latency_tracker)
    finally:
        admin.close()
