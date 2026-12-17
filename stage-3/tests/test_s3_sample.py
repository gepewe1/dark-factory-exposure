"""All 6 shipped stage_3/test_sample.py scenarios adapted for stdlib runner."""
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


def _post(caller: HttpClient, path: str, body: dict, key: str | None = None):
    return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)


def _release(callers, package: str, version: str, *requires, day: int = 0):
    return _post(
        callers["feed"],
        "/releases",
        {
            "ecosystem": "wren",
            "package": package,
            "version": version,
            "day": day,
            "requires": [
                {"package": p, "range": {"introduced": i, "fixed": f}} for p, i, f in requires
            ],
        },
    )


def _scan(callers, deployment_id: str, day: int, **running: str):
    return _post(
        callers["scanner"],
        f"/deployments/{deployment_id}/scans",
        {
            "day": day,
            "packages": [
                {"ecosystem": "wren", "package": p, "version": v} for p, v in sorted(running.items())
            ],
        },
    )


def _advise(callers, fixed: str, day: int = 0):
    return _post(
        callers["feed"],
        "/advisories",
        {
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "ranges": [{"introduced": None, "fixed": fixed}],
            "severity": 80,
            "likelihood": 100,
            "day": day,
        },
    )


def test_s3_sample_01_release_shows_requires(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        made = assert_status(
            _release(callers, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")), 201
        ).json()["release"]
        want = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]
        assert fx.named(made["requires"], want) == want, made
        plain = assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            ),
            201,
        ).json()
        assert plain["release"]["requires"] == [], plain
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_sample_02_via_names_top_level_packages(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for ver in ("1.0.0", "1.1.0"):
            assert_status(_release(callers, "libz", ver), 201)
        assert_status(_release(callers, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")), 201)
        assert_status(_release(callers, "worker", "1.0.0", ("libz", "1.0.0", None)), 201)
        assert_status(_advise(callers, "1.1.0"), 201)
        assert_status(_scan(callers, "d3", 0, api="1.0.0", worker="1.0.0", libz="1.0.0"), 200)
        listed = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert [(e["package"], e["via"]) for e in listed] == [("libz", ["api", "worker"])], listed
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_sample_03_upgrade_keeps_clients_working(base_url: str, latency_tracker: dict) -> None:
    _, _, sim3, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            assert_status(_release(callers, "libz", ver), 201)
        assert_status(_release(callers, "api", "1.0.0", ("libz", "1.0.0", "2.0.0")), 201)
        assert_status(_advise(callers, "1.1.0"), 201)
        assert_status(_scan(callers, "d3", 0, api="1.0.0", libz="1.0.0"), 200)
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()[
            "plan"
        ]
        want = [{"deployment_id": "d3", "ecosystem": "wren", "package": "libz"}]
        assert fx.named(plan["upgrades"], want) == want, plan
        assert sim3.same("wren", plan["upgrades"][0]["version"], "1.1.0"), plan
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_sample_04_exposures_read_as_of(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for ver in ("1.0.0", "1.1.0"):
            assert_status(_release(callers, "libz", ver), 201)
        assert_status(_advise(callers, "1.1.0"), 201)
        assert_status(_scan(callers, "d3", 0, libz="1.0.0"), 200)
        assert_status(_scan(callers, "d3", 2, libz="1.1.0"), 200)
        past = assert_status(callers["ops"].get("/exposures", params={"as_of": 1}), 200).json()
        assert [(e["deployment_id"], e["version"]) for e in past["exposures"]] == [("d3", "1.0.0")]
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []
        summary = assert_status(callers["ops"].get("/summary", params={"as_of": 1}), 200).json()
        assert summary["day"] == 1 and summary["open_exposures"] == 1 and summary["risk"] == 80
        assert_error(callers["ops"].get("/summary", params={"as_of": 3}), 422, "validation_failed")
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_sample_05_deployment_read_as_of(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(_release(callers, "libz", "1.0.0"), 201)
        assert_status(_scan(callers, "d3", 0, libz="1.0.0"), 200)
        assert_status(
            _post(callers["ops"], "/deployments/d3/changes", {"criticality": 4, "day": 2}), 200
        )
        past = assert_status(
            callers["ops"].get("/deployments/d3", params={"as_of": 1}), 200
        ).json()
        want = {"deployment_id": "d3", "criticality": 1, "last_scan_day": 0}
        assert fx.named(past["deployment"], want) == want, past
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_sample_06_small_quarter_with_requirements(
    base_url: str, latency_tracker: dict
) -> None:
    _, _, sim3, _, fx = load_challenge_modules()
    releases = [
        {
            "ecosystem": "wren",
            "package": p,
            "version": v,
            "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": i, "fixed": f}}] if i else [],
        }
        for p, v, i, f in (
            ("libz", "1.0.0", None, None),
            ("libz", "1.1.0", None, None),
            ("api", "1.0.0", "1.0.0", "1.2.0"),
            ("cli", "3.0.0", "1.0.0", None),
        )
    ]
    days = {
        0: {"releases": releases},
        1: {
            "advisories": [
                {
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                    "severity": 90,
                    "likelihood": 300,
                    "day": 1,
                }
            ]
        },
        3: {
            "releases": [
                {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 3, "requires": []},
                {
                    "ecosystem": "wren",
                    "package": "api",
                    "version": "1.1.0",
                    "day": 3,
                    "requires": [{"package": "libz", "range": {"introduced": "1.2.0", "fixed": None}}],
                },
            ]
        },
        6: {"exploited": ["A1"]},
    }
    initial = {
        "d1": {"wren/api": "1.0.0", "wren/libz": "1.0.0"},
        "d2": {"wren/cli": "3.0.0", "wren/libz": "1.1.0"},
        "d3": {"wren/api": "1.0.0", "wren/cli": "3.0.0", "wren/libz": "1.0.0+b1"},
    }
    svc = sim3.Http(base_url)
    try:
        played = sim3.World(fx.quarter(days, initial, length=14, slots=2), svc, stage=3)
        played.play()
        sim3.audit(played)
        if svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = svc.slowest
            latency_tracker["slowest_endpoint"] = "s3_sample/06_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S3_SAMPLE_TESTS = [
    ("s3_sample/01_release_shows_requires", test_s3_sample_01_release_shows_requires),
    ("s3_sample/02_via_names_top_level_packages", test_s3_sample_02_via_names_top_level_packages),
    ("s3_sample/03_upgrade_keeps_clients_working", test_s3_sample_03_upgrade_keeps_clients_working),
    ("s3_sample/04_exposures_read_as_of", test_s3_sample_04_exposures_read_as_of),
    ("s3_sample/05_deployment_read_as_of", test_s3_sample_05_deployment_read_as_of),
    ("s3_sample/06_small_quarter_with_requirements", test_s3_sample_06_small_quarter_with_requirements),
]
