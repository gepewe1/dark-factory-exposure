"""Stage 2 live S1->S2 upgrade, 50-way concurrency, SIGKILL durability, export/import & dashboard audit."""
from __future__ import annotations

import concurrent.futures
import copy
import html.parser
import pathlib
import re
import threading
from typing import Any

from http_client import (
    DEFAULT_APP_PATH,
    STAGE1_APP_PATH,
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
# 1. Live Stage 1 -> Stage 2 upgrade test
# ---------------------------------------------------------------------------

def test_s2_upgrade_01_live_stage1_to_stage2(
    base_url: str,
    latency_tracker: dict[str, Any],
    stage1_app_path: pathlib.Path = STAGE1_APP_PATH,
) -> None:
    """Play half a world_1 quarter on frozen stage-1/, export -> import into stage-2/,
    verify replay_last() verbatim, finish quarter + world_1.audit(), then run Stage 2 ops."""
    sim1, _, _, _ = load_challenge_modules()
    quarter = sim1.make_quarter(7, deployments=20, teams=4, packages=10, advisories=30, days=20)

    s1_proc = ServiceProcess(app_path=stage1_app_path)
    s1_http = None
    s2_http = None
    try:
        s1_proc.start(ready_timeout=60.0)
        s1_http = sim1.Http(s1_proc.base_url)
        played = sim1.World(quarter, s1_http, stage=1)
        for _ in range(10):
            played.step()

        # Export from Stage 1
        s1_admin = HttpClient(s1_proc.base_url, timeout=10.0)
        try:
            exp_resp = assert_status(
                s1_admin.get("/_test/export", timeout=10.0), 200, "Stage 1 GET /_test/export"
            )
            s1_export = exp_resp.json()
        finally:
            s1_admin.close()
        s1_http.close()
        s1_http = None
        s1_proc.stop()

        # Import Stage 1 document into Stage 2
        s2_admin = HttpClient(base_url, timeout=10.0)
        try:
            imp_resp = s2_admin.post("/_test/import", json=s1_export, timeout=10.0)
            assert_status(imp_resp, 204, "Stage 2 POST /_test/import of Stage 1 export")
            assert imp_resp.elapsed < 10.0, f"S1->S2 import took {imp_resp.elapsed:.3f}s >= 10s"
            if imp_resp.elapsed > latency_tracker.get("slowest_admin", 0.0):
                latency_tracker["slowest_admin"] = imp_resp.elapsed
        finally:
            s2_admin.close()

        # Switch world_1 simulator onto Stage 2
        s2_http = sim1.Http(base_url)
        played.service = s2_http

        # Pre-upgrade Stage 1 response MUST replay verbatim!
        played.replay_last()

        # Finish remaining 10 days on Stage 2 and pass full world_1.audit()
        played.play()
        sim1.audit(played)
        _record_latency(latency_tracker, s2_http.slowest, "s2_upgrade/world_1_continued")
        assert s2_http.slowest < 1.0, f"Slowest request {s2_http.slowest:.3f}s >= 1.0s"

        # Verify migrated packages are in ecosystem "plain" and Stage 2 operations work seamlessly
        ops = HttpClient(base_url, timeout=1.0, token=played.ops)
        feed = HttpClient(base_url, timeout=1.0, token=played.feed)
        try:
            dep_id = sorted(played.deployments)[0]
            dep = assert_status(ops.get(f"/deployments/{dep_id}"), 200).json()["deployment"]
            assert all(p.get("ecosystem") == "plain" for p in dep["packages"]), dep["packages"]

            exps_plain = assert_status(
                ops.get("/exposures", params={"ecosystem": "plain"}), 200
            ).json()["exposures"]
            assert all(e.get("ecosystem") == "plain" for e in exps_plain)

            next_day = played.accepted
            # Release a new wren package on the migrated Stage 2 service
            assert_status(
                _post(
                    feed,
                    "/releases",
                    {"ecosystem": "wren", "package": "post-mig", "version": "1.0.0-rc.1", "day": next_day},
                ),
                201,
            )
            # Yank a migrated plain release
            sample_pkg = next(iter(played.releases))
            sample_ver = next(iter(played.releases[sample_pkg]))
            yank_resp = assert_status(
                _post(
                    feed,
                    "/yanks",
                    {"package": sample_pkg, "version": sample_ver, "day": next_day},
                ),
                200,
            ).json()["yank"]
            assert yank_resp["ecosystem"] == "plain" and yank_resp["package"] == sample_pkg

            # Create a freeze on a migrated deployment
            assert_status(
                _post(
                    ops,
                    "/freezes",
                    {"deployment_id": dep_id, "from": next_day, "until": next_day + 2, "day": next_day},
                ),
                201,
            )
            record_client_latency(latency_tracker, [ops, feed])
        finally:
            ops.close()
            feed.close()
    finally:
        if s1_http is not None:
            s1_http.close()
        if s2_http is not None:
            s2_http.close()
        s1_proc.cleanup()


# ---------------------------------------------------------------------------
# 2. 50-way concurrency (ecosystems, yanks, freezes, scans, reads)
# ---------------------------------------------------------------------------

def test_s2_resilience_01_50_concurrent_in_flight(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """50 simultaneous in-flight Stage 2 requests (multi-eco releases, identical-key yanks, freezes, scans, reads)."""
    _, _, _, fx = load_challenge_modules()
    fleet_body = fx.fleet(deployments=20, teams=4)
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Seed baseline releases across ecosystems
        for eco, pkg, ver in (
            ("heron", "hpkg", "1.0"),
            ("heron", "hpkg", "2.0"),
            ("wren", "wpkg", "1.0.0"),
            ("crane", "cpkg", "1.0-1"),
            ("plain", "ppkg", "1.0.0"),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
                ),
                201,
            )

        barrier = threading.Barrier(50, timeout=15.0)
        results: list[tuple[str, int, Any, float]] = []
        errors: list[str] = []
        lock = threading.Lock()
        ecos = ("plain", "wren", "heron", "crane")

        def worker(idx: int) -> None:
            try:
                if idx < 12:
                    eco = ecos[idx % 4]
                    ver = {"plain": "1.0.0", "wren": "1.0.0-rc.1", "heron": "1.0", "crane": "1.0-1"}[eco]
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"rel-{eco}-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/releases",
                        json={"ecosystem": eco, "package": f"c{idx}", "version": ver, "day": 1},
                        idempotency_key=f"k-s2-rel-{idx}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 20:
                    # 8 simultaneous identical yanks sharing ONE Idempotency-Key (alternate spelling 2.0.0 -> 2.0)
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["feed_token"])
                    label = f"yank-shared-{idx}"
                    barrier.wait()
                    resp = c.post(
                        "/yanks",
                        json={"ecosystem": "heron", "package": "hpkg", "version": "2.0.0", "day": 1},
                        idempotency_key="k-s2-yank-shared",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 30:
                    dep_num = idx - 20 + 1  # d1..d10
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                    label = f"freeze-d{dep_num}"
                    barrier.wait()
                    resp = c.post(
                        "/freezes",
                        json={"deployment_id": f"d{dep_num}", "from": 2, "until": 4, "day": 1},
                        idempotency_key=f"k-s2-frz-{dep_num}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                elif idx < 40:
                    dep_num = idx - 30 + 1  # d1..d10
                    c = HttpClient(base_url, timeout=1.0, token=fleet_body["scanner_token"])
                    label = f"scan-d{dep_num}"
                    barrier.wait()
                    resp = c.post(
                        f"/deployments/d{dep_num}/scans",
                        json={
                            "day": 1,
                            "packages": [
                                {"ecosystem": "heron", "package": "hpkg", "version": "0!1.0.0"},
                                {"ecosystem": "crane", "package": "cpkg", "version": "0:1.0-1"},
                            ],
                        },
                        idempotency_key=f"k-s2-scan-{dep_num}",
                    )
                    c.close()
                    with lock:
                        results.append((label, resp.status_code, resp.json(), resp.elapsed))
                else:
                    sub = (idx - 40) % 4
                    if sub == 3:
                        c = HttpClient(base_url, timeout=1.0)
                        label = f"read-{idx}-/dashboard"
                        barrier.wait()
                        resp = c.get("/dashboard")
                        c.close()
                        with lock:
                            results.append((label, resp.status_code, len(resp.content), resp.elapsed))
                    else:
                        c = HttpClient(base_url, timeout=1.0, token=fleet_body["ops_token"])
                        paths = [
                            ("/summary", None),
                            ("/exposures", {"ecosystem": "heron"}),
                            ("/deployments/d1", None),
                        ]
                        p, prm = paths[sub]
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

        yank_bodies = []
        for label, status, body, elapsed in results:
            _record_latency(latency_tracker, elapsed, f"s2_concurrent:{label}")
            assert elapsed < 1.0, f"{label} took {elapsed:.3f}s >= 1.0s"
            if label.startswith("rel-") or label.startswith("freeze-"):
                assert status == 201, (label, status, body)
            elif label.startswith("yank-"):
                assert status == 200, (label, status, body)
                yank_bodies.append(body)
            else:
                assert status == 200, (label, status, body)

        assert len(yank_bodies) == 8
        assert all(b == yank_bodies[0] for b in yank_bodies), yank_bodies
        assert yank_bodies[0]["yank"]["version"] == "2.0", yank_bodies[0]

        # Post-burst verification: yank is committed
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"ecosystem": "heron", "package": "hpkg", "version": "2.0", "day": 1},
            ),
            409,
            "already_yanked",
        )
    finally:
        for c in all_clients:
            c.close()


# ---------------------------------------------------------------------------
# 3. SIGKILL crash-restart durability & Stage 2 export/import round-trip
# ---------------------------------------------------------------------------

def _populate_rich_s2_state(base_url: str, fx) -> dict[str, Any]:
    fleet_body = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Day 0 multi-ecosystem releases
        rel_h_body = {"ecosystem": "heron", "package": "libh", "version": "2.0", "day": 0}
        rel_h_resp = assert_status(
            _post(callers["feed"], "/releases", rel_h_body, "k-s2-rel-d0"), 201
        ).json()
        for eco, pkg, ver in (
            ("heron", "libh", "3.0"),
            ("heron", "libh", "4.0"),
            ("wren", "libw", "1.0.0-alpha"),
            ("wren", "libw", "1.0.0-1"),
            ("crane", "libc", "1.0-1"),
            ("crane", "libc", "1.0-2"),
            ("plain", "libp", "1.0.0"),
            ("plain", "libp", "1.1.0"),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
                ),
                201,
            )

        # Day 1 advisories
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AH1",
                    "ecosystem": "heron",
                    "package": "libh",
                    "ranges": [{"introduced": "2.0.0", "fixed": "3.0.0"}],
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
                    "advisory_id": "AW1",
                    "ecosystem": "wren",
                    "package": "libw",
                    "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0-1"}],
                    "severity": 75,
                    "likelihood": 100,
                    "day": 1,
                },
            ),
            201,
        )

        # Day 2 scans with alternate spellings
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 2,
                    "packages": [
                        {"ecosystem": "heron", "package": "libh", "version": "0!2.0.0"},
                        {"ecosystem": "wren", "package": "libw", "version": "1.0.0-alpha+scan"},
                    ],
                },
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {
                    "day": 2,
                    "packages": [{"ecosystem": "heron", "package": "libh", "version": "2.0"}],
                },
            ),
            200,
        )

        # Day 3 exploit flag + Day 4 change
        assert_status(_post(callers["feed"], "/advisories/AH1/exploited", {"day": 3}), 200)
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 4, "criticality": 5, "windows": [1, 4]},
            ),
            200,
        )

        # Day 5 yank heron 3.0 via alternate spelling "3.0.0" + freeze d3 for [10, 12]
        yank_d5_body = {"ecosystem": "heron", "package": "libh", "version": "3.0.0", "day": 5}
        yank_d5_resp = assert_status(
            _post(callers["feed"], "/yanks", yank_d5_body, "k-s2-yank-d5"), 200
        ).json()
        assert yank_d5_resp["yank"]["version"] == "3.0"

        frz_d5_body = {"deployment_id": "d3", "from": 10, "until": 12, "day": 5}
        frz_d5_resp = assert_status(
            _post(callers["team:t1"], "/freezes", frz_d5_body, "k-s2-frz-d5"), 201
        ).json()

        # Day 5 plan + Day 6 token rotations
        plan_d5_body = {"day": 5, "slots": 1}
        plan_d5_resp = assert_status(
            _post(callers["ops"], "/plans", plan_d5_body, "k-s2-plan-d5"), 201
        ).json()

        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s2-rot", "day": 6}),
            200,
        )
        assert_status(
            _post(callers["ops"], "/tokens", {"team_id": "t1", "token": "t1-s2-rot", "day": 6}),
            200,
        )
        feed_rot = HttpClient(base_url, timeout=1.0, token="feed-s2-rot")
        t1_rot = HttpClient(base_url, timeout=1.0, token="t1-s2-rot")
        all_clients.extend([feed_rot, t1_rot])

        # Day 10 release + Day 10 plan (advances highest accepted day to 10)
        assert_status(
            _post(
                feed_rot,
                "/releases",
                {"ecosystem": "plain", "package": "libp", "version": "1.2.0", "day": 10},
            ),
            201,
        )
        assert_status(_post(callers["ops"], "/plans", {"day": 10, "slots": 2}), 201)

        # Cached post-step-5 refusals
        ref_yank_body = {"ecosystem": "heron", "package": "libh", "version": "3.0", "day": 10}
        ref_yank_resp = assert_error(
            _post(feed_rot, "/yanks", ref_yank_body, "k-s2-ref-yank"), 409, "already_yanked"
        )
        ref_frz404_body = {"deployment_id": "d2", "from": 10, "until": 11, "day": 10}
        ref_frz404_resp = assert_error(
            _post(t1_rot, "/freezes", ref_frz404_body, "k-s2-ref-frz404"), 404, "not_found"
        )

        snapshots = {
            "summary": assert_status(callers["ops"].get("/summary"), 200).json(),
            "exposures": assert_status(callers["ops"].get("/exposures"), 200).json(),
            "exposures_heron": assert_status(
                callers["ops"].get("/exposures", params={"ecosystem": "heron"}), 200
            ).json(),
            "d1": assert_status(callers["ops"].get("/deployments/d1"), 200).json(),
            "d3": assert_status(callers["ops"].get("/deployments/d3"), 200).json(),
            "AH1": assert_status(callers["ops"].get("/advisories/AH1"), 200).json(),
        }
        return {
            "fleet_body": fleet_body,
            "rel_h_body": rel_h_body,
            "rel_h_resp": rel_h_resp,
            "yank_d5_body": yank_d5_body,
            "yank_d5_resp": yank_d5_resp,
            "frz_d5_body": frz_d5_body,
            "frz_d5_resp": frz_d5_resp,
            "plan_d5_body": plan_d5_body,
            "plan_d5_resp": plan_d5_resp,
            "ref_yank_body": ref_yank_body,
            "ref_yank_resp": ref_yank_resp,
            "ref_frz404_body": ref_frz404_body,
            "ref_frz404_resp": ref_frz404_resp,
            "snapshots": snapshots,
        }
    finally:
        for c in all_clients:
            c.close()


def _verify_rich_s2_state(base_url: str, saved: dict[str, Any], latency_tracker: dict[str, Any]) -> None:
    fb = saved["fleet_body"]
    ops = HttpClient(base_url, timeout=1.0, token=fb["ops_token"])
    old_feed = HttpClient(base_url, timeout=1.0, token=fb["feed_token"])
    new_feed = HttpClient(base_url, timeout=1.0, token="feed-s2-rot")
    old_t1 = HttpClient(base_url, timeout=1.0, token=fb["teams"][0]["token"])
    new_t1 = HttpClient(base_url, timeout=1.0, token="t1-s2-rot")
    clients = [ops, old_feed, new_feed, old_t1, new_t1]
    try:
        # 1. Exact GET snapshots
        assert assert_status(ops.get("/summary"), 200).json() == saved["snapshots"]["summary"]
        assert assert_status(ops.get("/exposures"), 200).json() == saved["snapshots"]["exposures"]
        assert (
            assert_status(ops.get("/exposures", params={"ecosystem": "heron"}), 200).json()
            == saved["snapshots"]["exposures_heron"]
        )
        assert assert_status(ops.get("/deployments/d1"), 200).json() == saved["snapshots"]["d1"]
        assert assert_status(ops.get("/deployments/d3"), 200).json() == saved["snapshots"]["d3"]
        assert assert_status(ops.get("/advisories/AH1"), 200).json() == saved["snapshots"]["AH1"]

        # 2. Rotated tokens & token history preserved
        assert_status(new_t1.get("/deployments/d1"), 200)
        assert_error(old_t1.get("/deployments/d1"), 401, "unauthenticated")
        assert_error(
            _post(old_feed, "/releases", {"package": "libp", "version": "2.0.0", "day": 10}),
            401,
            "unauthenticated",
        )
        assert_error(
            _post(ops, "/tokens", {"role": "feed", "token": fb["feed_token"], "day": 10}),
            409,
            "token_taken",
        )

        # 3. Highest day=10, already_planned on day 10, yank & freeze persisted!
        assert_error(
            _post(new_feed, "/releases", {"package": "libp", "version": "2.0.0", "day": 9}),
            409,
            "stale_time",
        )
        assert_error(_post(ops, "/plans", {"day": 10, "slots": 1}), 409, "already_planned")
        assert_error(
            _post(
                new_feed,
                "/yanks",
                {"ecosystem": "heron", "package": "libh", "version": "0!3.0.0", "day": 10},
            ),
            409,
            "already_yanked",
        )

        # Day 11 plan (11 % 7 == 4): d1 has window [1, 4] -> MUST upgrade heron libh to "4.0" (skipping yanked "3.0"!),
        # and d3 (windows 0..6) is FROZEN on [10, 12] -> MUST NOT be upgraded!
        p11 = assert_status(_post(ops, "/plans", {"day": 11, "slots": 5}), 201).json()["plan"]
        assert all(u["deployment_id"] != "d3" for u in p11["upgrades"]), f"d3 frozen on day 11: {p11}"
        heron_upgs = [
            u for u in p11["upgrades"] if u["deployment_id"] == "d1" and u["ecosystem"] == "heron"
        ]
        assert heron_upgs == [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libh", "version": "4.0"}
        ], p11

        # 4. Pre-crash & pre-rotation idempotency replays (beating stale_time!)
        assert (
            assert_status(_post(new_feed, "/releases", saved["rel_h_body"], "k-s2-rel-d0"), 201).json()
            == saved["rel_h_resp"]
        )
        assert (
            assert_status(_post(new_feed, "/yanks", saved["yank_d5_body"], "k-s2-yank-d5"), 200).json()
            == saved["yank_d5_resp"]
        )
        assert (
            assert_status(_post(new_t1, "/freezes", saved["frz_d5_body"], "k-s2-frz-d5"), 201).json()
            == saved["frz_d5_resp"]
        )
        assert (
            assert_status(_post(ops, "/plans", saved["plan_d5_body"], "k-s2-plan-d5"), 201).json()
            == saved["plan_d5_resp"]
        )

        # 5. Cached post-step-5 refusals replay identically
        assert (
            assert_error(
                _post(new_feed, "/yanks", saved["ref_yank_body"], "k-s2-ref-yank"),
                409,
                "already_yanked",
            )
            == saved["ref_yank_resp"]
        )
        assert (
            assert_error(
                _post(new_t1, "/freezes", saved["ref_frz404_body"], "k-s2-ref-frz404"),
                404,
                "not_found",
            )
            == saved["ref_frz404_resp"]
        )

        record_client_latency(latency_tracker, clients)
    finally:
        for c in clients:
            c.close()


def test_s2_resilience_02_sigkill_durability(
    base_url: str,
    latency_tracker: dict[str, Any],
    app_path: pathlib.Path = DEFAULT_APP_PATH,
) -> None:
    """Isolated SIGKILL (kill -9) crash-restart durability for Stage 2 state."""
    del base_url
    _, _, _, fx = load_challenge_modules()
    proc = ServiceProcess(app_path=app_path)
    try:
        proc.start(ready_timeout=60.0)
        saved = _populate_rich_s2_state(proc.base_url, fx)
        proc.kill_sigkill()
        proc.start(ready_timeout=60.0)
        _verify_rich_s2_state(proc.base_url, saved, latency_tracker)
    finally:
        proc.cleanup()


def test_s2_resilience_03_export_import_roundtrip_and_invalid_no_mutation(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """Stage 2 export/import round-trip plus malformed/foreign/corrupted import 422 zero-mutation."""
    _, _, _, fx = load_challenge_modules()
    saved = _populate_rich_s2_state(base_url, fx)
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
                {"format": "foreign-v99", "version": 99, "teams": []},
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

            # Verify tiny fleet untouched
            assert assert_status(tiny_ops.get("/summary"), 200).json()["day"] == 1
            assert_error(
                _post(
                    tiny_feed,
                    "/releases",
                    {"ecosystem": "wren", "package": "tiny", "version": "1.0.0", "day": 1},
                ),
                409,
                "already_released",
            )
        finally:
            tiny_feed.close()
            tiny_ops.close()

        # Valid Stage 2 import restores complete state
        imp = admin.post("/_test/import", json=exported, timeout=10.0)
        assert_status(imp, 204)
        assert imp.elapsed < 10.0
        if imp.elapsed > latency_tracker.get("slowest_admin", 0.0):
            latency_tracker["slowest_admin"] = imp.elapsed

        _verify_rich_s2_state(base_url, saved, latency_tracker)
    finally:
        admin.close()


# ---------------------------------------------------------------------------
# 4. Dashboard HTTP / HTML / DOM / JS & Backing API Audit
# ---------------------------------------------------------------------------

class _DashboardParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.testids: dict[str, dict[str, Any]] = {}
        self.select_options: dict[str, list[str]] = {}
        self.external_urls: list[str] = []
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self._stack: list[tuple[str, dict[str, str | None]]] = []
        self._in_script = False
        self._in_style = False
        self._cur_select_testid: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self._stack.append((tag, attr_map))

        for k in ("src", "href", "action", "poster", "data"):
            val = attr_map.get(k)
            if val and re.match(r"^\s*(?:https?:|//)", val, re.IGNORECASE):
                self.external_urls.append(f"{tag}[{k}]={val}")

        tid = attr_map.get("data-testid")
        if tid:
            ancestors = [(t, dict(a)) for t, a in self._stack]
            self.testids[tid] = {
                "tag": tag,
                "attrs": attr_map,
                "ancestors": ancestors,
            }
            if tag == "select":
                self._cur_select_testid = tid
                self.select_options[tid] = []

        if tag == "option" and self._cur_select_testid is not None:
            val = attr_map.get("value")
            self.select_options[self._cur_select_testid].append("" if val is None else val)

        if tag == "script":
            self._in_script = True
        elif tag == "style":
            self._in_style = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "style":
            self._in_style = False
        if tag == "select":
            self._cur_select_testid = None
        if self._stack:
            for idx in range(len(self._stack) - 1, -1, -1):
                if self._stack[idx][0] == tag:
                    del self._stack[idx:]
                    break

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append(data)
        elif self._in_style:
            self.styles.append(data)


def test_s2_dashboard_01_http_html_dom_js_and_api_audit(
    base_url: str, latency_tracker: dict[str, Any]
) -> None:
    """Audit GET /dashboard HTTP/HTML/DOM/JS contract (stdlib-only) + live backing API."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # 1. GET /dashboard requires NO Authorization header, returns 200 text/html < 1.0s
        resp = callers["anon"].get("/dashboard")
        assert_status(resp, 200, "GET /dashboard without token")
        assert resp.elapsed < 1.0, f"GET /dashboard took {resp.elapsed:.3f}s >= 1.0s"
        ctype = resp.headers.get("content-type", "").lower()
        assert "text/html" in ctype, f"Expected text/html Content-Type, got {ctype!r}"
        html_text = resp.text
        assert len(html_text) > 200, "Dashboard HTML unexpectedly short"

        parser = _DashboardParser()
        parser.feed(html_text)

        # 2. Zero external host loads in HTML attributes, CSS, or JS
        assert not parser.external_urls, f"External URLs found in HTML: {parser.external_urls}"
        css_text = "\n".join(parser.styles)
        js_text = "\n".join(parser.scripts)
        ext_in_css = re.findall(r"url\(\s*['\"]?(?:https?:|//)[^)]+\)|@import\s+['\"]?(?:https?:|//)", css_text, re.I)
        assert not ext_in_css, f"External CSS resource loads forbidden: {ext_in_css}"
        ext_in_js = re.findall(r"fetch\(\s*['\"`](?:https?:|//)", js_text, re.I)
        assert not ext_in_js, f"External JS fetch calls forbidden: {ext_in_js}"

        # 3. Static required data-testid elements
        assert "dashboard-token" in parser.testids, "Missing data-testid=dashboard-token"
        assert parser.testids["dashboard-token"]["tag"] == "input", parser.testids["dashboard-token"]
        assert "dashboard-open" in parser.testids, "Missing data-testid=dashboard-open"
        assert "dashboard-refresh" in parser.testids, "Missing data-testid=dashboard-refresh"
        assert "exposures-ecosystem" in parser.testids, "Missing data-testid=exposures-ecosystem"
        assert parser.testids["exposures-ecosystem"]["tag"] == "select"
        assert "exposures" in parser.testids, "Missing data-testid=exposures"

        # Exact 5 <option> values in exposures-ecosystem select
        opt_vals = parser.select_options.get("exposures-ecosystem", [])
        assert len(opt_vals) == 5, f"Expected 5 ecosystem <option>s, got {opt_vals}"
        assert set(opt_vals) == {"", "plain", "wren", "heron", "crane"}, opt_vals

        def _is_hidden_initially(entry: dict[str, Any]) -> bool:
            for _, attrs in entry["ancestors"]:
                if "hidden" in attrs:
                    return True
                style = (attrs.get("style") or "").replace(" ", "").lower()
                if "display:none" in style or "visibility:hidden" in style:
                    return True
                classes = (attrs.get("class") or "").split()
                if any(c in ("hidden", "is-hidden", "d-none") for c in classes):
                    return True
                # Check CSS rules in <style> that set display: none for matching #id, .class, or [data-testid]
                el_id = attrs.get("id")
                el_tid = attrs.get("data-testid")
                selectors = []
                if el_id:
                    selectors.append(rf"#{re.escape(el_id)}\b")
                for cls in classes:
                    selectors.append(rf"\.{re.escape(cls)}\b")
                if el_tid:
                    selectors.append(rf'\[data-testid=["\']?{re.escape(el_tid)}["\']?\]')
                for sel in selectors:
                    if re.search(rf"{sel}[^{{}}]*\{{[^{{}}]*display\s*:\s*none", css_text, re.I):
                        return True
            return False

        # All 5 summary-* testids exist and are NOT initially visible before dashboard-open
        summary_tids = (
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
        )
        for stid in summary_tids:
            assert stid in parser.testids or stid in js_text, f"Missing {stid}"
            if stid in parser.testids:
                assert _is_hidden_initially(parser.testids[stid]), (
                    f"{stid} must be hidden before dashboard-open succeeds"
                )

        # dashboard-error must exist (static hidden or dynamically constructed)
        assert "dashboard-error" in parser.testids or "dashboard-error" in js_text
        if "dashboard-error" in parser.testids:
            assert _is_hidden_initially(parser.testids["dashboard-error"]), (
                "dashboard-error must be hidden initially"
            )

        # Dynamic exposure row testids & behaviour checks in inline JS
        assert js_text.strip(), "Dashboard must include inline script for interactive open/refresh/filter"
        for marker in ("-package", "-version", "-due", "-state", "exposure-"):
            assert marker in js_text, f"Missing exposure row testid pattern {marker!r} in dashboard JS"
        assert "/summary" in js_text and "/exposures" in js_text, "Dashboard JS must query /summary and /exposures"
        assert "50" in js_text and "limit" in js_text, "Dashboard JS must request limit=50 exposures"
        assert "ecosystem" in js_text, "Dashboard JS must pass ecosystem filter parameter"
        assert "Authorization" in js_text and "Bearer" in js_text, "Dashboard JS must send Bearer token"
        assert "exploited" in js_text and "overdue" in js_text and "open" in js_text
        assert "textContent" in js_text, "Dashboard JS should use safe textContent DOM updates"
        assert "toLocaleString" not in js_text, (
            "Dashboard JS must render summary/due integers as plain decimal integers, not locale-formatted"
        )

        # 4. Live backing API verification across all 3 exposure states (exploited, overdue, open)
        for eco, pkg, ver in (
            ("wren", "libw", "1.0.0"),
            ("heron", "libh", "1.0"),
            ("crane", "libc", "1.0-1"),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
                ),
                201,
            )
        # A-EXP: exploited on day 1; A-DUE: sev 95 opened day 0 (fix_by=7 -> overdue on day 8); A-OPEN: sev 50 (fix_by=90)
        for adv_id, eco, pkg, sev in (
            ("A-EXP", "wren", "libw", 75),
            ("A-DUE", "heron", "libh", 95),
            ("A-OPEN", "crane", "libc", 50),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": sev,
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
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "libw", "version": "1.0.0"},
                        {"ecosystem": "heron", "package": "libh", "version": "1.0"},
                        {"ecosystem": "crane", "package": "libc", "version": "1.0-1"},
                    ],
                },
            ),
            200,
        )
        assert_status(_post(callers["feed"], "/advisories/A-EXP/exploited", {"day": 8}), 200)

        # Verify ops summary & filtered /exposures?limit=50 match dashboard expectations
        summary = assert_status(callers["ops"].get("/summary"), 200).json()
        assert summary["day"] == 8 and summary["open_exposures"] == 3, summary
        assert summary["exploited_open"] == 1 and summary["overdue"] == 1, summary

        exps_all = assert_status(
            callers["ops"].get("/exposures", params={"limit": 50}), 200
        ).json()["exposures"]
        by_id = {e["advisory_id"]: e for e in exps_all}
        assert by_id["A-EXP"]["exploited"] is True and by_id["A-EXP"]["overdue"] is False
        assert by_id["A-DUE"]["exploited"] is False and by_id["A-DUE"]["overdue"] is True
        assert by_id["A-OPEN"]["exploited"] is False and by_id["A-OPEN"]["overdue"] is False

        exps_wren = assert_status(
            callers["ops"].get("/exposures", params={"limit": 50, "ecosystem": "wren"}), 200
        ).json()["exposures"]
        assert [e["advisory_id"] for e in exps_wren] == ["A-EXP"]

        # Verify invalid & non-ops tokens fail /summary with 401/403 so dashboard triggers dashboard-error
        assert_error(callers["anon"].get("/summary"), 401, "unauthenticated")
        for non_ops in ("team:t1", "feed", "scanner"):
            assert_error(callers[non_ops].get("/summary"), 403, "forbidden")

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()
