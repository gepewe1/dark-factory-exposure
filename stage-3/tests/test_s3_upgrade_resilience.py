"""Stage 3 live S2->S3 upgrade test, 50-way concurrency, SIGKILL durability, and S3 export/import."""
from __future__ import annotations

import concurrent.futures
import copy
import pathlib
import threading
from typing import Any

from http_client import (
    DEFAULT_APP_PATH,
    STAGE2_APP_PATH,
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
# 1. Live Stage 2 -> Stage 3 Upgrade Test
# ---------------------------------------------------------------------------

def test_s3_upgrade_01_live_stage2_to_stage3(
    base_url: str,
    latency_tracker: dict[str, Any],
    stage2_app_path: pathlib.Path = STAGE2_APP_PATH,
) -> None:
    """Play half a world_2 quarter on frozen stage-2/, export -> import into stage-3/,
    verify replay_last() verbatim, verify min_as_of_day & exact last_scan_day, finish
    remaining world_2 days + world_2.audit() + Stage 3 requires/as_of ops."""
    _, sim2, _, _, _ = load_challenge_modules()
    quarter = sim2.make_quarter(7, deployments=20, teams=4, packages=10, advisories=30, days=20)

    s2_proc = ServiceProcess(app_path=stage2_app_path)
    s2_http = None
    s3_http = None
    try:
        s2_proc.start(ready_timeout=60.0)
        s2_http = sim2.Http(s2_proc.base_url)
        played = sim2.World(quarter, s2_http, stage=2)
        for _ in range(10):
            played.step()

        imported_day = played.accepted
        assert imported_day >= 1, f"Expected imported_day >= 1, got {imported_day}"

        # Snapshot Stage 2 state before export (including every deployment's exact last_scan_day!)
        s2_ops = HttpClient(s2_proc.base_url, timeout=1.0, token=played.ops)
        s2_admin = HttpClient(s2_proc.base_url, timeout=10.0)
        try:
            s2_summary = assert_status(s2_ops.get("/summary"), 200).json()
            s2_deployments = {
                d: assert_status(s2_ops.get(f"/deployments/{d}"), 200).json()["deployment"]
                for d in sorted(played.deployments)
            }
            s2_export = assert_status(
                s2_admin.get("/_test/export", timeout=10.0), 200, "Stage 2 GET /_test/export"
            ).json()
        finally:
            s2_ops.close()
            s2_admin.close()

        s2_http.close()
        s2_http = None
        s2_proc.stop()

        # Import Stage 2 export directly into Stage 3
        s3_admin = HttpClient(base_url, timeout=10.0)
        try:
            imp_resp = s3_admin.post("/_test/import", json=s2_export, timeout=10.0)
            assert_status(imp_resp, 204, "Stage 3 POST /_test/import of Stage 2 export")
            assert imp_resp.elapsed < 10.0, f"S2->S3 import took {imp_resp.elapsed:.3f}s >= 10s"
            if imp_resp.elapsed > latency_tracker.get("slowest_admin", 0.0):
                latency_tracker["slowest_admin"] = imp_resp.elapsed
        finally:
            s3_admin.close()

        # Switch world_2 simulator onto Stage 3
        s3_http = sim2.Http(base_url)
        played.service = s3_http

        # 1. Pre-upgrade Stage 2 response MUST replay verbatim!
        played.replay_last()

        # 2. Verify min_as_of_day = imported_day and exact last_scan_day / via / summary at as_of == imported_day
        s3_ops = HttpClient(base_url, timeout=1.0, token=played.ops)
        try:
            sample_dep = sorted(played.deployments)[0]
            for earlier in (0, imported_day - 1):
                assert_error(
                    s3_ops.get("/summary", params={"as_of": earlier}),
                    422,
                    "validation_failed",
                    f"as_of={earlier} < imported_day={imported_day} on /summary",
                )
                assert_error(
                    s3_ops.get("/exposures", params={"as_of": earlier}),
                    422,
                    "validation_failed",
                    f"as_of={earlier} < imported_day={imported_day} on /exposures",
                )
                assert_error(
                    s3_ops.get(f"/deployments/{sample_dep}", params={"as_of": earlier}),
                    422,
                    "validation_failed",
                    f"as_of={earlier} < imported_day={imported_day} on /deployments/{sample_dep}",
                )

            assert (
                assert_status(s3_ops.get("/summary", params={"as_of": imported_day}), 200).json()
                == s2_summary
            )
            exps_at_imp = assert_status(
                s3_ops.get("/exposures", params={"as_of": imported_day, "limit": 500}), 200
            ).json()["exposures"]
            assert all(e.get("via") == [e["package"]] for e in exps_at_imp), exps_at_imp[:3]

            for d, want_dep in s2_deployments.items():
                got_dep = assert_status(
                    s3_ops.get(f"/deployments/{d}", params={"as_of": imported_day}), 200
                ).json()["deployment"]
                assert got_dep == want_dep, (d, got_dep, want_dep)
        finally:
            s3_ops.close()

        # 3. Finish remaining 10 days on Stage 3 and pass unmodified world_2.audit()
        played.play()
        sim2.audit(played)
        _record_latency(latency_tracker, s3_http.slowest, "s3_upgrade/world_2_continued")
        assert s3_http.slowest < 1.0, f"Slowest request {s3_http.slowest:.3f}s >= 1.0s"

        # 4. Run Stage 3-specific requires/via/as_of operations on migrated service
        ops = HttpClient(base_url, timeout=1.0, token=played.ops)
        feed = HttpClient(base_url, timeout=1.0, token=played.feed)
        scanner = HttpClient(base_url, timeout=1.0, token=played.scanner)
        try:
            d_next = played.accepted + 1
            assert_status(
                _post(
                    feed,
                    "/releases",
                    {"ecosystem": "wren", "package": "mig-lib", "version": "1.0.0", "day": d_next},
                ),
                201,
            )
            assert_status(
                _post(
                    feed,
                    "/releases",
                    {
                        "ecosystem": "wren",
                        "package": "mig-app",
                        "version": "1.0.0",
                        "day": d_next,
                        "requires": [
                            {"package": "mig-lib", "range": {"introduced": "1.0.0", "fixed": None}}
                        ],
                    },
                ),
                201,
            )
            assert_status(
                _post(
                    feed,
                    "/advisories",
                    {
                        "advisory_id": "ADV-MIG-S3",
                        "ecosystem": "wren",
                        "package": "mig-lib",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 80,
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
                        "packages": [
                            {"ecosystem": "wren", "package": "mig-app", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "mig-lib", "version": "1.0.0"},
                        ],
                    },
                ),
                200,
            )
            exps_now = assert_status(
                ops.get("/exposures", params={"deployment_id": dep0, "as_of": d_next}), 200
            ).json()["exposures"]
            mig_exp = [e for e in exps_now if e["advisory_id"] == "ADV-MIG-S3"]
            assert len(mig_exp) == 1 and mig_exp[0]["via"] == ["mig-app"], mig_exp
            # Historical read at imported_day STILL works and STILL rejects imported_day - 1
            assert assert_status(ops.get("/summary", params={"as_of": imported_day}), 200).json() == s2_summary
            assert_error(ops.get("/summary", params={"as_of": imported_day - 1}), 422, "validation_failed")
            # Stage 3 export -> reset -> re-import preserves non-zero min_as_of_day == imported_day
            s3_admin2 = HttpClient(base_url, timeout=10.0)
            try:
                s3_doc = assert_status(s3_admin2.get("/_test/export", timeout=10.0), 200).json()
                assert_status(s3_admin2.post("/_test/import", json=s3_doc, timeout=10.0), 204)
            finally:
                s3_admin2.close()
            assert assert_status(ops.get("/summary", params={"as_of": imported_day}), 200).json() == s2_summary
            assert_error(ops.get("/summary", params={"as_of": imported_day - 1}), 422, "validation_failed")
            record_client_latency(latency_tracker, [ops, feed, scanner])
        finally:
            ops.close()
            feed.close()
            scanner.close()
    finally:
        if s2_http is not None:
            s2_http.close()
        if s3_http is not None:
            s3_http.close()
        s2_proc.cleanup()


# ---------------------------------------------------------------------------
# 2. 50-Way Concurrency (requires, scans, plans, as_of reads)
# ---------------------------------------------------------------------------

def test_s3_resilience_01_50_concurrent_in_flight(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """50 simultaneous in-flight Stage 3 requests (requires releases, scans, plans, and as_of reads)."""
    _, _, _, _, fx = load_challenge_modules()
    fleet_body = fx.fleet(deployments=20, teams=4)
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0 baseline:
        # - base-lib released at 1.0.0, 1.5.0, 2.0.0
        # - base-app 1.0.0 requires base-lib in [1.0.0, 2.0.0) (so 1.5.0 is valid, 2.0.0 is forbidden!)
        # - ADV-C0 affects base-lib [1.0.0, 1.5.0)
        # - d3 (windows=0..6, so always windowed on day 1) scanned on day 0 so as_of=0 and day-1 plans are deterministic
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
                "/advisories",
                {
                    "advisory_id": "ADV-C0",
                    "ecosystem": "wren",
                    "package": "base-lib",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}],
                    "severity": 70,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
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

        barrier = threading.Barrier(50, timeout=15.0)
        results: list[tuple[str, int, Any, float]] = []
        errors: list[str] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                if idx < 10:
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"rel-req-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/releases",
                        json={
                            "ecosystem": "wren",
                            "package": f"svc-{idx}",
                            "version": "1.0.0",
                            "day": 1,
                            "requires": [
                                {"package": "base-lib", "range": {"introduced": "1.0.0", "fixed": None}}
                            ],
                        },
                        idempotency_key=f"k-s3-rel-{idx}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 16:
                    # 6 simultaneous identical requires-release retries
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"rel-shared-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/releases",
                        json={
                            "ecosystem": "wren",
                            "package": "svc-shared",
                            "version": "1.0.0",
                            "day": 1,
                            "requires": [
                                {"package": "base-lib", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
                            ],
                        },
                        idempotency_key="k-s3-rel-shared",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 26:
                    dep_num = idx - 16 + 1  # d1..d10
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["scanner_token"])
                    label = f"scan-d{dep_num}"
                    barrier.wait()
                    resp = c.post(
                        f"/deployments/d{dep_num}/scans",
                        json={
                            "day": 1,
                            "packages": [
                                {"ecosystem": "wren", "package": "base-app", "version": "1.0.0"},
                                {"ecosystem": "wren", "package": "base-lib", "version": "1.0.0"},
                            ],
                        },
                        idempotency_key=f"k-s3-scan-{dep_num}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 32:
                    # 6 concurrent POST /plans calls (shared key) exercising requires constraints under contention
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    label = f"plan-d1-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/plans",
                        json={"day": 1, "slots": 4},
                        idempotency_key="k-s3-plan-d1",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                else:
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    sub = (idx - 32) % 4
                    req_specs = [
                        ("/exposures", {"as_of": 0}),
                        ("/summary", {"as_of": 0}),
                        ("/deployments/d3", {"as_of": 0}),
                        ("/exposures", None),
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

        shared_rel_bodies = []
        plan_bodies = []
        for label, status, body, elapsed in results:
            _record_latency(latency_tracker, elapsed, f"s3_concurrent:{label}")
            assert elapsed < 1.0, f"{label} took {elapsed:.3f}s >= 1.0s"
            if label.startswith("rel-"):
                assert status == 201, (label, status, body)
                if label.startswith("rel-shared-"):
                    shared_rel_bodies.append(body)
            elif label.startswith("plan-"):
                assert status == 201, (label, status, body)
                plan_bodies.append(body)
            else:
                assert status == 200, (label, status, body)

        assert len(shared_rel_bodies) == 6 and all(b == shared_rel_bodies[0] for b in shared_rel_bodies)
        assert len(plan_bodies) == 6 and all(b == plan_bodies[0] for b in plan_bodies), plan_bodies
        plan = plan_bodies[0].get("plan")
        assert isinstance(plan, dict) and plan.get("day") == 1 and plan.get("slots") == 4, plan
        upgrades = plan.get("upgrades")
        assert isinstance(upgrades, list) and upgrades, plan
        # d3 is windowed on day 1 and runs base-app 1.0.0 (requires base-lib < 2.0.0) -> MUST upgrade to 1.5.0, NEVER 2.0.0!
        assert {
            "deployment_id": "d3",
            "ecosystem": "wren",
            "package": "base-lib",
            "version": "1.5.0",
        } in upgrades, upgrades
        for u in upgrades:
            assert u["deployment_id"] in {"d3", "d6", "d9"}, u
            assert u["ecosystem"] == "wren" and u["package"] == "base-lib" and u["version"] == "1.5.0", u

        # Day 1 already has a committed plan -> fresh key must return 409 already_planned
        assert_error(
            _post(callers["ops"], "/plans", {"day": 1, "slots": 4}),
            409,
            "already_planned",
        )

        # Historical as_of=0 still has exactly 1 exposure (d3) with via=["base-app"], while live has 10!
        exps_0 = assert_status(callers["ops"].get("/exposures", params={"as_of": 0}), 200).json()["exposures"]
        assert len(exps_0) == 1 and exps_0[0]["deployment_id"] == "d3" and exps_0[0]["via"] == ["base-app"], exps_0
        exps_now = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert len(exps_now) == 10 and all(e["via"] == ["base-app"] for e in exps_now)
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


# ---------------------------------------------------------------------------
# 3. SIGKILL Durability & Stage 3 Export/Import Round-Trip
# ---------------------------------------------------------------------------

def _populate_rich_s3_state(base_url: str, fx) -> dict[str, Any]:
    fleet_body = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0 releases with requires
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
            _post(callers["feed"], "/releases", rel_api_body, "k-s3-api-d0"), 201
        ).json()
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 90,
                    "likelihood": 300,
                    "day": 0,
                },
            ),
            201,
        )

        # Day 1 scan: api + libz 1.0.0 (via=["api"])
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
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
        # Day 3 change d1 criticality 3 -> 5, windows [0] -> [2, 5]; scan d3 running api + libz 1.0.0
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 3, "criticality": 5, "windows": [2, 5]},
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {
                    "day": 3,
                    "packages": [
                        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        # Day 4 scan d1 removing api (via becomes ["libz"])
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 4, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        # Day 5 exploit flag + rotate feed token + yank none (leave 1.1.0 & 2.0.0) + freeze d1 on [6, 7]
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 5}), 200)
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s3-rot", "day": 5}),
            200,
        )
        assert_status(
            _post(
                callers["ops"],
                "/freezes",
                {"deployment_id": "d1", "from": 6, "until": 7, "day": 5},
            ),
            201,
        )
        feed_rot = HttpClient(base_url, timeout=1.0, token="feed-s3-rot")
        all_clients.append(feed_rot)
        # Day 6 advance + cached refusal
        assert_status(
            _post(
                feed_rot,
                "/releases",
                {"ecosystem": "wren", "package": "extra", "version": "1.0.0", "day": 6},
            ),
            201,
        )
        ref_dup_body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 6}
        ref_dup_resp = assert_error(
            _post(feed_rot, "/releases", ref_dup_body, "k-s3-ref-dup"), 409, "already_released"
        )

        history_snaps = {}
        for d in (0, 1, 3, 4, 5, 6):
            history_snaps[d] = {
                "summary": assert_status(callers["ops"].get("/summary", params={"as_of": d}), 200).json(),
                "exposures": assert_status(callers["ops"].get("/exposures", params={"as_of": d}), 200).json(),
                "d1": assert_status(callers["ops"].get("/deployments/d1", params={"as_of": d}), 200).json(),
            }
        return {
            "fleet_body": fleet_body,
            "rel_api_body": rel_api_body,
            "rel_api_resp": rel_api_resp,
            "ref_dup_body": ref_dup_body,
            "ref_dup_resp": ref_dup_resp,
            "history_snaps": history_snaps,
        }
    finally:
        for c in all_clients:
            c.close()


def _verify_rich_s3_state(base_url: str, saved: dict[str, Any], latency_tracker: dict[str, Any]) -> None:
    fb = saved["fleet_body"]
    ops = HttpClient(base_url, timeout=1.0, token=fb["ops_token"])
    old_feed = HttpClient(base_url, timeout=1.0, token=fb["feed_token"])
    new_feed = HttpClient(base_url, timeout=1.0, token="feed-s3-rot")
    clients = [ops, old_feed, new_feed]
    try:
        # 1. Every historical as_of point (0, 1, 3, 4, 5, 6) matches pre-crash/pre-export identically!
        for d, snap in saved["history_snaps"].items():
            assert assert_status(ops.get("/summary", params={"as_of": d}), 200).json() == snap["summary"], d
            assert assert_status(ops.get("/exposures", params={"as_of": d}), 200).json() == snap["exposures"], d
            assert assert_status(ops.get("/deployments/d1", params={"as_of": d}), 200).json() == snap["d1"], d

        # 2. Rotated token & stale_time & pre-rotation idempotency replay & cached refusal survived
        assert_error(
            _post(old_feed, "/releases", {"package": "p", "version": "1.0.0", "day": 6}),
            401,
            "unauthenticated",
        )
        assert (
            assert_status(_post(new_feed, "/releases", saved["rel_api_body"], "k-s3-api-d0"), 201).json()
            == saved["rel_api_resp"]
        )
        assert (
            assert_error(
                _post(new_feed, "/releases", saved["ref_dup_body"], "k-s3-ref-dup"),
                409,
                "already_released",
            )
            == saved["ref_dup_resp"]
        )

        # 3. Persisted `requires` & `freeze` STILL enforced by planner on day 6:
        # d1 is frozen [6, 7]; d3 runs api 1.0.0 (requires libz < 2.0.0) + libz 1.0.0 -> MUST upgrade d3 libz to 1.1.0, NOT 2.0.0!
        p6 = assert_status(_post(ops, "/plans", {"day": 6, "slots": 5}), 201).json()["plan"]
        assert p6["upgrades"] == [
            {"deployment_id": "d3", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}
        ], p6

        record_client_latency(latency_tracker, clients)
    finally:
        for c in clients:
            c.close()


def test_s3_resilience_02_sigkill_durability(
    base_url: str,
    latency_tracker: dict[str, Any],
    app_path: pathlib.Path = DEFAULT_APP_PATH,
) -> None:
    """Isolated SIGKILL (kill -9) durability verifying requires, via, and historical as_of survive."""
    del base_url
    _, _, _, _, fx = load_challenge_modules()
    proc = ServiceProcess(app_path=app_path)
    try:
        proc.start(ready_timeout=60.0)
        saved = _populate_rich_s3_state(proc.base_url, fx)
        proc.kill_sigkill()
        proc.start(ready_timeout=60.0)
        _verify_rich_s3_state(proc.base_url, saved, latency_tracker)
    finally:
        proc.cleanup()


def test_s3_resilience_03_export_import_roundtrip_and_invalid_no_mutation(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """Stage 3 export/import round-trip (preserving full as_of history) + invalid import zero-mutation."""
    _, _, _, _, fx = load_challenge_modules()
    saved = _populate_rich_s3_state(base_url, fx)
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
        assert_status(admin.post("/_test/reset", json=tiny_fleet, timeout=10.0), 204)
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

        _verify_rich_s3_state(base_url, saved, latency_tracker)
    finally:
        admin.close()
