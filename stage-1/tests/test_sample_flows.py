"""All 8 shipped stage_1/test_sample.py scenarios adapted for stdlib runner."""
from __future__ import annotations

from http_client import (
    HttpClient,
    assert_status,
    load_challenge_modules,
    make_fleet_clients,
    new_key,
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


def _setup_libz(callers: dict[str, HttpClient]) -> None:
    for version in ("1.0.0", "1.2.0"):
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": version, "day": 0}),
            201,
        )
    assert_status(_post(callers["feed"], "/advisories", A1), 201)
    assert_status(
        _post(
            callers["scanner"],
            "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ),
        200,
    )


def test_sample_01_health(base_url: str, latency_tracker: dict) -> None:
    client = HttpClient(base_url, timeout=1.0)
    try:
        assert_status(client.get("/health"), 200, "GET /health")
        _record_latency(latency_tracker, client)
    finally:
        client.close()


def test_sample_02_a_scan_opens_an_exposure(base_url: str, latency_tracker: dict) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _setup_libz(callers)
        listed = assert_status(callers["ops"].get("/exposures"), 200).json()
        assert listed["has_more"] is False and len(listed["exposures"]) == 1, listed
        want = {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "package": "libz",
            "version": "1.0.0",
            "opened_day": 0,
            "fix_by": 30,
            "exploited": False,
            "overdue": False,
        }
        assert fx.named(listed["exposures"][0], want) == want, listed["exposures"][0]
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_03_a_plan_closes_it_after_the_next_scan(
    base_url: str, latency_tracker: dict
) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _setup_libz(callers)
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()[
            "plan"
        ]
        want = {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}
        assert [fx.named(u, want) for u in plan["upgrades"]] == [want], plan
        assert len(assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]) == 1
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.2.0"}]},
            ),
            200,
        )
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_04_summary_weighs_risk(base_url: str, latency_tracker: dict) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _setup_libz(callers)
        assert assert_status(callers["ops"].get("/summary"), 200).json()["risk"] == 3 * 75
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 1}), 200)
        summary = assert_status(callers["ops"].get("/summary"), 200).json()
        assert summary["day"] == 1 and summary["exploited_open"] == 1, summary
        assert summary["risk"] == 3 * 75 * 10, summary
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_05_another_team_cannot_see_a_deployment(
    base_url: str, latency_tracker: dict
) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(callers["team:t1"].get("/deployments/d1"), 200)
        assert_status(callers["team:t2"].get("/deployments/d1"), 404)
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_06_a_change_gives_a_deployment_new_criticality(
    base_url: str, latency_tracker: dict
) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        got = assert_status(
            _post(callers["ops"], "/deployments/d1/changes", {"criticality": 5, "day": 2}), 200
        ).json()["deployment"]
        assert (got["deployment_id"], got["criticality"]) == ("d1", 5), got
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_07_a_new_token_replaces_the_feeds(base_url: str, latency_tracker: dict) -> None:
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    feed2 = HttpClient(base_url, timeout=1.0, token="feed-2")
    all_clients.append(feed2)
    try:
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-2", "day": 0}), 200
        )
        assert_status(
            _post(feed2, "/releases", {"package": "libz", "version": "1.0.0", "day": 0}), 201
        )
        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_sample_08_a_small_quarter_adds_up(base_url: str, latency_tracker: dict) -> None:
    sim, _, fx = load_challenge_modules()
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
    svc = sim.Http(base_url)
    try:
        played = sim.World(fx.quarter(days, initial, length=14), svc)
        played.play()
        sim.audit(played)
        if svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = svc.slowest
            latency_tracker["slowest_endpoint"] = "sample_08_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


def _record_latency(tracker: dict, client: HttpClient) -> None:
    if client.slowest > tracker.get("slowest", 0.0):
        tracker["slowest"] = client.slowest
        tracker["slowest_endpoint"] = client.slowest_endpoint
    if client.slowest_admin > tracker.get("slowest_admin", 0.0):
        tracker["slowest_admin"] = client.slowest_admin


def _record_many(tracker: dict, clients: list[HttpClient]) -> None:
    for c in clients:
        _record_latency(tracker, c)


SAMPLE_TESTS = [
    ("sample/01_health", test_sample_01_health),
    ("sample/02_scan_opens_exposure", test_sample_02_a_scan_opens_an_exposure),
    ("sample/03_plan_closes_after_scan", test_sample_03_a_plan_closes_it_after_the_next_scan),
    ("sample/04_summary_weighs_risk", test_sample_04_summary_weighs_risk),
    ("sample/05_team_cannot_see_other_deployment", test_sample_05_another_team_cannot_see_a_deployment),
    ("sample/06_change_criticality", test_sample_06_a_change_gives_a_deployment_new_criticality),
    ("sample/07_new_token_replaces_feed", test_sample_07_a_new_token_replaces_the_feeds),
    ("sample/08_small_quarter_adds_up", test_sample_08_a_small_quarter_adds_up),
]
