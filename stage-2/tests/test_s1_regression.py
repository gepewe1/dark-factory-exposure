"""Cumulative Stage 1 core regression suite executed against Stage 2 service.

Uses fx.named-compatible assertions so Stage 2 records carrying `"ecosystem": "plain"`
alongside `"package"` pass cleanly while verifying zero regression in Stage 1 §1-§13.
"""
from __future__ import annotations

from http_client import (
    HttpClient,
    assert_error,
    assert_status,
    load_challenge_modules,
    make_fleet_clients,
    new_key,
    record_client_latency,
)


A1 = {
    "advisory_id": "A1",
    "package": "libz",
    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
    "severity": 75,
    "likelihood": 100,
    "day": 0,
}


def _post(caller: HttpClient, path: str, body: dict, key: str | None = None):
    return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)


def test_s1_reg_01_core_sample_flows(base_url: str, latency_tracker: dict) -> None:
    """All Stage 1 sample flows (health, scan/exposure, plan+scan close, summary, team 404, change, token)."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(callers["anon"].get("/health"), 200)

        for version in ("1.0.0", "1.2.0"):
            rel = assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": version, "day": 0}),
                201,
            ).json()["release"]
            assert fx.named(rel, {"ecosystem": "plain", "package": "libz", "version": version, "day": 0}) == {
                "ecosystem": "plain",
                "package": "libz",
                "version": version,
                "day": 0,
            }

        adv = assert_status(_post(callers["feed"], "/advisories", A1), 201).json()["advisory"]
        assert adv["ecosystem"] == "plain" and adv["published_day"] == 0 and adv["exploited_day"] is None

        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        listed = assert_status(callers["ops"].get("/exposures"), 200).json()
        assert listed["has_more"] is False and len(listed["exposures"]) == 1
        want_exp = {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "ecosystem": "plain",
            "package": "libz",
            "version": "1.0.0",
            "opened_day": 0,
            "fix_by": 30,
            "exploited": False,
            "overdue": False,
        }
        assert fx.named(listed["exposures"][0], want_exp) == want_exp

        # Summary & exploited 10x
        assert assert_status(callers["ops"].get("/summary"), 200).json()["risk"] == 3 * 75
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 1}), 200)
        summary = assert_status(callers["ops"].get("/summary"), 200).json()
        assert summary["day"] == 1 and summary["exploited_open"] == 1 and summary["risk"] == 3 * 75 * 10

        # Team visibility isolation
        assert_status(callers["team:t1"].get("/deployments/d1"), 200)
        assert_error(callers["team:t2"].get("/deployments/d1"), 404, "not_found")

        # Deployment change
        got_dep = assert_status(
            _post(callers["ops"], "/deployments/d1/changes", {"criticality": 5, "day": 2}), 200
        ).json()["deployment"]
        assert (got_dep["deployment_id"], got_dep["criticality"]) == ("d1", 5)

        # Plan on day 7 (window 0) upgrades d1 plain libz -> 1.2.0; exposure stays open until scan
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 7, "slots": 1}), 201).json()["plan"]
        want_upg = {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}
        assert [fx.named(u, want_upg) for u in plan["upgrades"]] == [want_upg], plan
        assert len(assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]) == 1
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 7, "packages": [{"package": "libz", "version": "1.2.0"}]},
            ),
            200,
        )
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []

        # Token rotation
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s1-reg", "day": 7}),
            200,
        )
        feed2 = HttpClient(base_url, timeout=1.0, token="feed-s1-reg")
        all_clients.append(feed2)
        assert_status(
            _post(feed2, "/releases", {"package": "libz", "version": "1.3.0", "day": 7}), 201
        )
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.4.0", "day": 7}),
            401,
            "unauthenticated",
        )

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s1_reg_02_precedence_idempotency_and_overdue(base_url: str, latency_tracker: dict) -> None:
    """Stage 1 §4 7-step precedence, idempotency replay across rotation/stale_time, fix_by/overdue."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Day 5 release with saved key
        rel_body = {"package": "libz", "version": "1.0.0", "day": 5}
        first = assert_status(_post(callers["feed"], "/releases", rel_body, "k-s1-rel"), 201).json()
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 5}),
            201,
        )

        # Pre-step-5 failures (401/403/404-path/422) do not consume keys
        assert_error(
            callers["anon"].post("/releases", raw_body=b"{bad", idempotency_key="k-s1-pre"),
            401,
            "unauthenticated",
        )
        assert_error(
            callers["scanner"].post("/releases", raw_body=b"{bad", idempotency_key="k-s1-pre"),
            403,
            "forbidden",
        )
        assert_error(
            callers["scanner"].post(
                "/deployments/no-such/scans", raw_body=b"{bad", idempotency_key="k-s1-pre"
            ),
            404,
            "not_found",
        )
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": True}, "k-s1-pre"),
            422,
            "validation_failed",
        )
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.2.0", "day": 5}, "k-s1-pre"),
            201,
        )

        # Open sev=95 exposure on day 5 (fix_by=12)
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A95",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 95,
                    "likelihood": 50,
                    "day": 5,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        # In-range change on day 8 preserves opened_day=5, fix_by=12
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 8, "packages": [{"package": "libz", "version": "1.1.0"}]},
            ),
            200,
        )
        # Day == 12 -> NOT overdue; Day == 13 -> overdue (5x)
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.3.0", "day": 12}),
            201,
        )
        assert assert_status(callers["ops"].get("/summary"), 200).json()["overdue"] == 0
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.4.0", "day": 13}),
            201,
        )
        s13 = assert_status(callers["ops"].get("/summary"), 200).json()
        assert s13["overdue"] == 1 and s13["risk"] == 3 * 95 * 5, s13

        # Rotate feed token and replay day-5 key k-s1-rel (beats stale_time & survives rotation)
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s1-rot", "day": 13}),
            200,
        )
        feed_rot = HttpClient(base_url, timeout=1.0, token="feed-s1-rot")
        all_clients.append(feed_rot)
        assert assert_status(_post(feed_rot, "/releases", rel_body, "k-s1-rel"), 201).json() == first
        assert_error(
            _post(
                feed_rot,
                "/releases",
                {"package": "libz", "version": "2.0.0", "day": 13},
                "k-s1-rel",
            ),
            409,
            "idempotency_key_reuse",
        )

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s1_reg_03_world1_small_quarter(base_url: str, latency_tracker: dict) -> None:
    """Unmodified world_1.World + world_1.audit() small 14-day quarter against Stage 2 service."""
    sim1, _, _, fx = load_challenge_modules()
    releases = [
        {"package": p, "version": v, "day": 0}
        for p, v in (
            ("libz", "1.0.0"),
            ("libz", "1.1.0"),
            ("libz", "1.2.0"),
            ("libq", "2.0.0"),
            ("libq", "2.1.0"),
        )
    ]
    days = {
        0: {"releases": releases},
        2: {"advisories": [{**A1, "severity": 80, "likelihood": 200, "day": 2}]},
        3: {
            "advisories": [
                {
                    "advisory_id": "A2",
                    "package": "libq",
                    "ranges": [{"introduced": None, "fixed": "2.1.0"}],
                    "severity": 95,
                    "likelihood": 50,
                    "day": 3,
                }
            ]
        },
        5: {"exploited": ["A1"]},
        6: {"deploys": [{"deployment_id": "d3", "packages": {"libq": "2.1.0"}}]},
    }
    initial = {
        "d1": {"libz": "1.0.0"},
        "d2": {"libz": "1.1.0", "libq": "2.0.0"},
        "d3": {"libq": "2.0.0"},
    }
    svc = sim1.Http(base_url)
    try:
        played = sim1.World(fx.quarter(days, initial, length=14), svc, stage=1)
        played.play()
        sim1.audit(played)
        if svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = svc.slowest
            latency_tracker["slowest_endpoint"] = "s1_reg/world_1_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S1_REGRESSION_TESTS = [
    ("s1_regression/01_core_sample_flows", test_s1_reg_01_core_sample_flows),
    ("s1_regression/02_precedence_idempotency_overdue", test_s1_reg_02_precedence_idempotency_and_overdue),
    ("s1_regression/03_world1_small_quarter", test_s1_reg_03_world1_small_quarter),
]
