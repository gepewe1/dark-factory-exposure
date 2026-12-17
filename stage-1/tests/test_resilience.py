"""Stage 1 resilience tests: 50-way concurrency, SIGKILL durability, export/import."""
from __future__ import annotations

import concurrent.futures
import copy
import pathlib
import threading

from http_client import (
    DEFAULT_APP_PATH,
    HttpClient,
    ServiceProcess,
    assert_error,
    assert_status,
    load_challenge_modules,
    make_fleet_clients,
    new_key,
)


def _post(caller: HttpClient, path: str, body: dict, key: str | None = None):
    return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)


def _record_latency(tracker: dict, elapsed: float, endpoint: str) -> None:
    if elapsed > tracker.get("slowest", 0.0):
        tracker["slowest"] = elapsed
        tracker["slowest_endpoint"] = endpoint


def test_resilience_01_50_concurrent_in_flight(base_url: str, latency_tracker: dict) -> None:
    """50 simultaneous in-flight mixed reads, writes, and identical-key retries (<1.0s each)."""
    _, _, fx = load_challenge_modules()
    fleet_body = fx.fleet(deployments=20, teams=4)
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Seed baseline releases and advisories on day 0
        for i in range(5):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"package": f"base-{i}", "version": "1.0.0", "day": 0},
                ),
                201,
            )
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": f"ADV-B{i}",
                        "package": f"base-{i}",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 50 + i * 5,
                        "likelihood": 100,
                        "day": 0,
                    },
                ),
                201,
            )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "base-0", "version": "1.0.0"}]},
            ),
            200,
        )

        # Build 50 concurrent tasks synchronized via Barrier(50)
        barrier = threading.Barrier(50, timeout=15.0)
        results: list[tuple[str, int, object, float]] = []
        errors: list[str] = []
        results_lock = threading.Lock()

        def run_worker(idx: int) -> None:
            # Each worker uses its own HttpClient so all 50 requests are genuinely in flight
            try:
                if idx < 15:
                    tok = fleet_body["feed_token"]
                    c = HttpClient(base_url, timeout=1.0, token=tok)
                    label = f"rel-unique-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/releases",
                        json={"package": f"conc-{idx}", "version": "1.0.0", "day": 1},
                        idempotency_key=f"k-conc-rel-{idx}",
                    )
                    c.close()
                    with results_lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 25:
                    # 10 simultaneous identical retries sharing ONE Idempotency-Key
                    tok = fleet_body["feed_token"]
                    c = HttpClient(base_url, timeout=1.0, token=tok)
                    label = f"rel-samekey-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/releases",
                        json={"package": "conc-shared", "version": "1.0.0", "day": 1},
                        idempotency_key="k-conc-shared",
                    )
                    c.close()
                    with results_lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 35:
                    dep_num = idx - 25 + 1  # d1..d10
                    tok = fleet_body["scanner_token"]
                    c = HttpClient(base_url, timeout=1.0, token=tok)
                    label = f"scan-d{dep_num}"
                    pkg = f"base-{dep_num % 5}"
                    barrier.wait()
                    resp = c.post(
                        f"/deployments/d{dep_num}/scans",
                        json={"day": 1, "packages": [{"package": pkg, "version": "1.0.0"}]},
                        idempotency_key=f"k-conc-scan-{dep_num}",
                    )
                    c.close()
                    with results_lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                else:
                    tok = fleet_body["ops_token"]
                    c = HttpClient(base_url, timeout=1.0, token=tok)
                    sub = (idx - 35) % 3
                    path = ("/summary", "/exposures", "/deployments/d1")[sub]
                    label = f"read-{idx}-{path}"
                    barrier.wait()
                    resp = c.get(path)
                    c.close()
                    with results_lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
            except Exception as exc:  # pylint: disable=broad-exception-caught
                with results_lock:
                    errors.append(f"worker {idx}: {type(exc).__name__}: {exc}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            futs = [pool.submit(run_worker, i) for i in range(50)]
            for fut in futs:
                fut.result()

        assert not errors, f"Concurrent request errors: {errors[:5]}"
        assert len(results) == 50, f"Expected 50 results, got {len(results)}"

        shared_bodies = []
        for label, status, body, elapsed in results:
            _record_latency(latency_tracker, elapsed, f"concurrent:{label}")
            assert elapsed < 1.0, f"{label} took {elapsed:.3f}s >= 1.0s"
            if label.startswith("rel-unique-"):
                assert status == 201, f"{label} got {status}: {body}"
            elif label.startswith("rel-samekey-"):
                assert status == 201, f"{label} got {status}: {body}"
                shared_bodies.append(body)
            elif label.startswith("scan-"):
                assert status == 200, f"{label} got {status}: {body}"
            else:
                assert status == 200, f"{label} got {status}: {body}"

        assert len(shared_bodies) == 10
        assert all(b == shared_bodies[0] for b in shared_bodies), shared_bodies

        # Post-burst consistency verification
        for idx in range(15):
            assert_error(
                _post(
                    callers["feed"],
                    "/releases",
                    {"package": f"conc-{idx}", "version": "1.0.0", "day": 1},
                ),
                409,
                "already_released",
            )
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "conc-shared", "version": "1.0.0", "day": 1},
            ),
            409,
            "already_released",
        )
        for dep_num in range(1, 11):
            dep = assert_status(callers["ops"].get(f"/deployments/d{dep_num}"), 200).json()[
                "deployment"
            ]
            assert dep["last_scan_day"] == 1, dep
            assert dep["packages"] == [{"package": f"base-{dep_num % 5}", "version": "1.0.0"}], dep

        summary = assert_status(callers["ops"].get("/summary"), 200).json()
        assert summary["day"] == 1 and summary["open_exposures"] == 10, summary
    finally:
        for c in all_clients:
            c.close()


def _populate_rich_state(base_url: str, fx) -> dict:
    """Populate all Stage 1 state surfaces and return snapshots + keys for verification."""
    fleet_body = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0 releases (save key k-rel-d0 for post-rotation & post-crash replay)
        rel_d0_body = {"package": "libz", "version": "1.0.0", "day": 0}
        rel_d0_resp = assert_status(
            _post(callers["feed"], "/releases", rel_d0_body, "k-rel-d0"), 201
        ).json()
        for pkg, ver in (("libz", "1.2.0"), ("libq", "2.0.0"), ("libq", "2.1.0")):
            assert_status(
                _post(callers["feed"], "/releases", {"package": pkg, "version": ver, "day": 0}),
                201,
            )

        # Day 1 advisories
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 92,
                    "likelihood": 300,
                    "day": 1,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A2",
                    "package": "libq",
                    "ranges": [{"introduced": None, "fixed": "2.1.0"}],
                    "severity": 75,
                    "likelihood": 100,
                    "day": 1,
                },
            ),
            201,
        )

        # Day 2 scans
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {
                    "day": 2,
                    "packages": [
                        {"package": "libq", "version": "2.0.0"},
                        {"package": "libz", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )

        # Day 3 exploit flag
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 3}), 200)

        # Day 4 deployment change (criticality & windows)
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 4, "criticality": 5, "windows": [1, 4]},
            ),
            200,
        )

        # Day 5 plan (save key k-plan-d5 for replay after day advances to 10)
        plan_d5_body = {"day": 5, "slots": 2}
        plan_d5_resp = assert_status(
            _post(callers["ops"], "/plans", plan_d5_body, "k-plan-d5"), 201
        ).json()

        # Day 6 token rotations (feed & team t1)
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-rot-1", "day": 6}),
            200,
        )
        assert_status(
            _post(callers["ops"], "/tokens", {"team_id": "t1", "token": "t1-rot-1", "day": 6}),
            200,
        )
        feed_rot = HttpClient(base_url, timeout=1.0, token="feed-rot-1")
        all_clients.append(feed_rot)

        # Day 10 release + Day 10 plan (advances highest accepted day to 10; d1 A1 fix_by=9 is now overdue!)
        assert_status(
            _post(feed_rot, "/releases", {"package": "libz", "version": "1.3.0", "day": 10}), 201
        )
        assert_status(
            _post(callers["ops"], "/plans", {"day": 10, "slots": 1}, "k-plan-d10"), 201
        )

        # Cached post-step-5 refusals
        refusal_dup_body = {"package": "libz", "version": "1.0.0", "day": 10}
        refusal_dup_resp = assert_error(
            _post(feed_rot, "/releases", refusal_dup_body, "k-ref-dup"), 409, "already_released"
        )
        refusal_stale_body = {"package": "libz", "version": "1.4.0", "day": 2}
        refusal_stale_resp = assert_error(
            _post(feed_rot, "/releases", refusal_stale_body, "k-ref-stale"), 409, "stale_time"
        )
        refusal_tok404_body = {"team_id": "missing-team", "token": "tok-miss", "day": 10}
        refusal_tok404_resp = assert_error(
            _post(callers["ops"], "/tokens", refusal_tok404_body, "k-ref-tok404"), 404, "not_found"
        )

        snapshots = {
            "summary": assert_status(callers["ops"].get("/summary"), 200).json(),
            "exposures": assert_status(callers["ops"].get("/exposures"), 200).json(),
            "d1": assert_status(callers["ops"].get("/deployments/d1"), 200).json(),
            "d2": assert_status(callers["ops"].get("/deployments/d2"), 200).json(),
            "A1": assert_status(callers["ops"].get("/advisories/A1"), 200).json(),
            "A2": assert_status(callers["ops"].get("/advisories/A2"), 200).json(),
        }
        return {
            "fleet_body": fleet_body,
            "rel_d0_body": rel_d0_body,
            "rel_d0_resp": rel_d0_resp,
            "plan_d5_body": plan_d5_body,
            "plan_d5_resp": plan_d5_resp,
            "refusal_dup_body": refusal_dup_body,
            "refusal_dup_resp": refusal_dup_resp,
            "refusal_stale_body": refusal_stale_body,
            "refusal_stale_resp": refusal_stale_resp,
            "refusal_tok404_body": refusal_tok404_body,
            "refusal_tok404_resp": refusal_tok404_resp,
            "snapshots": snapshots,
        }
    finally:
        for c in all_clients:
            c.close()


def _verify_rich_state(base_url: str, saved: dict, latency_tracker: dict) -> None:
    """Verify every committed fact, rotated token, day, plan, and idempotency replay."""
    fb = saved["fleet_body"]
    ops = HttpClient(base_url, timeout=1.0, token=fb["ops_token"])
    old_feed = HttpClient(base_url, timeout=1.0, token=fb["feed_token"])
    new_feed = HttpClient(base_url, timeout=1.0, token="feed-rot-1")
    old_t1 = HttpClient(base_url, timeout=1.0, token=fb["teams"][0]["token"])
    new_t1 = HttpClient(base_url, timeout=1.0, token="t1-rot-1")
    clients = [ops, old_feed, new_feed, old_t1, new_t1]
    try:
        # 1. Exact GET snapshots preserved
        assert assert_status(ops.get("/summary"), 200).json() == saved["snapshots"]["summary"]
        assert assert_status(ops.get("/exposures"), 200).json() == saved["snapshots"]["exposures"]
        assert assert_status(ops.get("/deployments/d1"), 200).json() == saved["snapshots"]["d1"]
        assert assert_status(ops.get("/deployments/d2"), 200).json() == saved["snapshots"]["d2"]
        assert assert_status(ops.get("/advisories/A1"), 200).json() == saved["snapshots"]["A1"]
        assert assert_status(ops.get("/advisories/A2"), 200).json() == saved["snapshots"]["A2"]

        # 2. Rotated tokens work; old tokens are 401; historical & current tokens are 409 token_taken
        assert_status(new_t1.get("/deployments/d1"), 200)
        assert_error(old_t1.get("/deployments/d1"), 401, "unauthenticated")
        assert_error(
            _post(old_feed, "/releases", {"package": "libz", "version": "1.9.0", "day": 10}),
            401,
            "unauthenticated",
        )
        for reused_tok in (fb["feed_token"], "feed-rot-1", fb["teams"][0]["token"], "t1-rot-1"):
            assert_error(
                _post(ops, "/tokens", {"role": "feed", "token": reused_tok, "day": 10}),
                409,
                "token_taken",
                f"token_taken after restore/restart for {reused_tok}",
            )

        # 3. Highest accepted day == 10 (day 9 -> stale_time) and day 10 plan -> already_planned
        assert_error(
            _post(new_feed, "/releases", {"package": "libz", "version": "1.8.0", "day": 9}),
            409,
            "stale_time",
        )
        assert_error(
            _post(ops, "/plans", {"day": 10, "slots": 1}),
            409,
            "already_planned",
        )

        # 4. Pre-rotation idempotency key (day 0) replays under NEW feed token (beating stale_time!)
        replayed_rel = assert_status(
            _post(new_feed, "/releases", saved["rel_d0_body"], "k-rel-d0"), 201
        ).json()
        assert replayed_rel == saved["rel_d0_resp"], (replayed_rel, saved["rel_d0_resp"])
        assert_error(
            _post(
                new_feed,
                "/releases",
                {"package": "libz", "version": "9.9.9", "day": 10},
                "k-rel-d0",
            ),
            409,
            "idempotency_key_reuse",
        )

        # 5. Earlier day-5 plan replays with exact 201 response (beating stale_time!)
        replayed_plan = assert_status(
            _post(ops, "/plans", saved["plan_d5_body"], "k-plan-d5"), 201
        ).json()
        assert replayed_plan == saved["plan_d5_resp"], (replayed_plan, saved["plan_d5_resp"])

        # 6. Cached post-step-5 refusals replay identically and block key reuse
        assert (
            assert_error(
                _post(new_feed, "/releases", saved["refusal_dup_body"], "k-ref-dup"),
                409,
                "already_released",
            )
            == saved["refusal_dup_resp"]
        )
        assert (
            assert_error(
                _post(new_feed, "/releases", saved["refusal_stale_body"], "k-ref-stale"),
                409,
                "stale_time",
            )
            == saved["refusal_stale_resp"]
        )
        assert (
            assert_error(
                _post(ops, "/tokens", saved["refusal_tok404_body"], "k-ref-tok404"),
                404,
                "not_found",
            )
            == saved["refusal_tok404_resp"]
        )
        assert_error(
            _post(
                ops,
                "/tokens",
                {"team_id": "t2", "token": "brand-new-tok", "day": 10},
                "k-ref-tok404",
            ),
            409,
            "idempotency_key_reuse",
        )

        # 7. New writes continue cleanly after restart/import
        assert_status(
            _post(new_feed, "/releases", {"package": "libz", "version": "1.5.0", "day": 11}), 201
        )
        assert assert_status(ops.get("/summary"), 200).json()["day"] == 11

        for c in clients:
            _record_latency(latency_tracker, c.slowest, c.slowest_endpoint or "resilience")
    finally:
        for c in clients:
            c.close()


def test_resilience_02_sigkill_crash_restart_durability(
    base_url: str, latency_tracker: dict, app_path: pathlib.Path = DEFAULT_APP_PATH
) -> None:
    """Start isolated python3 -u app.py, commit state, kill -9 (SIGKILL), restart, verify 0 loss."""
    del base_url  # Always spawns its own isolated subprocess so SIGKILL never skips
    _, _, fx = load_challenge_modules()
    proc = ServiceProcess(app_path=app_path)
    try:
        proc.start(ready_timeout=60.0)
        saved = _populate_rich_state(proc.base_url, fx)

        # Abrupt SIGKILL (no graceful shutdown!)
        proc.kill_sigkill()

        # Restart on same DATA_DIR and verify every committed response survived
        proc.start(ready_timeout=60.0)
        _verify_rich_state(proc.base_url, saved, latency_tracker)
    finally:
        proc.cleanup()


def test_resilience_03_export_import_roundtrip_and_invalid_no_mutation(
    base_url: str, latency_tracker: dict
) -> None:
    """Export complete state, verify invalid/foreign imports return 422 without mutation, then restore."""
    _, _, fx = load_challenge_modules()
    saved = _populate_rich_state(base_url, fx)

    admin = HttpClient(base_url, timeout=10.0)
    try:
        exp_resp = assert_status(admin.get("/_test/export", timeout=10.0), 200, "GET /_test/export")
        exported = exp_resp.json()
        assert isinstance(exported, dict) and exported, "export must be non-empty JSON object"

        # Reset service to a completely separate tiny fleet
        tiny_fleet = {
            "teams": [{"team_id": "tiny-t1", "token": "tiny-team-tok"}],
            "deployments": [
                {
                    "deployment_id": "tiny-d1",
                    "team_id": "tiny-t1",
                    "criticality": 2,
                    "windows": [0],
                }
            ],
            "feed_token": "tiny-feed-tok",
            "scanner_token": "tiny-scan-tok",
            "ops_token": "tiny-ops-tok",
        }
        assert_status(admin.post("/_test/reset", json=tiny_fleet, timeout=10.0), 204)
        tiny_feed = HttpClient(base_url, timeout=1.0, token="tiny-feed-tok")
        tiny_ops = HttpClient(base_url, timeout=1.0, token="tiny-ops-tok")
        orig_ops = HttpClient(base_url, timeout=1.0, token=saved["fleet_body"]["ops_token"])
        try:
            assert_status(
                _post(tiny_feed, "/releases", {"package": "tiny-pkg", "version": "1.0.0", "day": 1}),
                201,
            )

            # Invalid / foreign import documents -> 422 validation_failed & ZERO state mutation
            assert_error(
                admin.post("/_test/import", raw_body=b"{not-valid-json", timeout=10.0),
                422,
                "validation_failed",
                "malformed JSON import",
            )
            for label, bad_doc in (
                ("non-object list", []),
                ("non-object string", "not-an-export"),
                ("non-object null", None),
                ("empty object", {}),
                (
                    "foreign format document",
                    {
                        "format": "foreign-service-v999",
                        "version": 999,
                        "teams": [],
                        "deployments": [],
                    },
                ),
            ):
                assert_error(
                    admin.post("/_test/import", json=bad_doc, timeout=10.0),
                    422,
                    "validation_failed",
                    f"invalid import: {label}",
                )

            # Corrupted copy of exported document (break types/values of all top-level keys)
            corrupted = copy.deepcopy(exported)
            for k in list(corrupted.keys()):
                corrupted[k] = {"__corrupted__": True} if not isinstance(corrupted[k], dict) else 999999
            assert_error(
                admin.post("/_test/import", json=corrupted, timeout=10.0),
                422,
                "validation_failed",
                "corrupted copy of exported document",
            )

            # Verify tiny fleet was NOT mutated by any failed import!
            assert assert_status(tiny_ops.get("/summary"), 200).json()["day"] == 1
            assert assert_status(tiny_ops.get("/deployments/tiny-d1"), 200).json()["deployment"][
                "deployment_id"
            ] == "tiny-d1"
            assert_error(
                _post(tiny_feed, "/releases", {"package": "tiny-pkg", "version": "1.0.0", "day": 1}),
                409,
                "already_released",
            )
            assert_error(orig_ops.get("/summary"), 401, "unauthenticated")
        finally:
            tiny_feed.close()
            tiny_ops.close()
            orig_ops.close()

        # Valid import restores complete state atomically (204)
        imp_resp = admin.post("/_test/import", json=exported, timeout=10.0)
        assert_status(imp_resp, 204, "POST /_test/import")
        assert imp_resp.elapsed < 10.0, f"POST /_test/import took {imp_resp.elapsed:.3f}s >= 10s"

        # Verify restored service behaves identically to the exporting one
        _verify_rich_state(base_url, saved, latency_tracker)
    finally:
        admin.close()


RESILIENCE_TESTS = [
    ("resilience/01_50_concurrent_in_flight", test_resilience_01_50_concurrent_in_flight),
    ("resilience/02_sigkill_crash_restart_durability", test_resilience_02_sigkill_crash_restart_durability),
    ("resilience/03_export_import_roundtrip_and_invalid", test_resilience_03_export_import_roundtrip_and_invalid_no_mutation),
]
