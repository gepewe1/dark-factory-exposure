"""All 6 shipped stage_4/test_sample.py scenarios adapted for stdlib runner."""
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


def _setup_libz(base_url: str, fx):
    """libz 1.0.0-1.2.0 in plain, A1 (severity 50) covering < 1.1.0, d3 running 1.0.0 from day 0."""
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": version, "day": 0}),
            201,
        )
    assert_status(
        _post(
            callers["feed"],
            "/advisories",
            {
                "advisory_id": "A1",
                "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                "severity": 50,
                "likelihood": 10,
                "day": 0,
            },
        ),
        201,
    )
    assert_status(
        _post(
            callers["scanner"],
            "/deployments/d3/scans",
            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
        ),
        200,
    )
    return callers, all_clients


def _listed(callers, **params):
    return assert_status(callers["ops"].get("/exposures", params=params or None), 200).json()[
        "exposures"
    ]


def test_s4_sample_01_amendment_changes_coverage(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = _setup_libz(base_url, fx)
    try:
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]},
            ),
            200,
        )
        amended = assert_status(
            _post(
                callers["feed"],
                "/advisories/A1/amendments",
                {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]},
            ),
            200,
        ).json()["advisory"]
        assert amended["amended_day"] == 3 and amended["withdrawn_day"] is None, amended
        assert [(e["deployment_id"], e["opened_day"]) for e in _listed(callers)] == [
            ("d1", 3),
            ("d3", 0),
        ]
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_sample_02_withdrawal_closes_exposures(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = _setup_libz(base_url, fx)
    try:
        withdrawn = assert_status(
            _post(callers["feed"], "/advisories/A1/withdrawal", {"day": 4}), 200
        ).json()["advisory"]
        assert withdrawn["withdrawn_day"] == 4, withdrawn
        assert _listed(callers) == []
        assert len(_listed(callers, as_of=3)) == 1
        assert_error(_post(callers["feed"], "/advisories/A1/exploited", {"day": 4}), 409, "withdrawn")
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_sample_03_late_scan_rewrites_days(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = _setup_libz(base_url, fx)
    try:
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libq", "version": "1.0.0", "day": 20}),
            201,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        want = {"deployment_id": "d1", "opened_day": 6, "fix_by": 96}
        assert [fx.named(e, want) for e in _listed(callers, deployment_id="d1")] == [want]
        assert [e["deployment_id"] for e in _listed(callers, as_of=6)] == ["d1", "d3"]
        assert [e["deployment_id"] for e in _listed(callers, as_of=5)] == ["d3"]
        assert_error(
            _post(callers["scanner"], "/deployments/d2/scans", {"day": 5, "packages": []}),
            409,
            "stale_time",
        )
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_sample_04_accepted_exposure_weighs_nothing(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = _setup_libz(base_url, fx)
    try:
        accepted = assert_status(
            _post(
                callers["team:t1"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5},
            ),
            201,
        ).json()
        want = {"deployment_id": "d3", "advisory_id": "A1", "from": 5, "until": 20}
        assert fx.named(accepted["acceptance"], want) == want, accepted
        assert _listed(callers)[0]["accepted_until"] == 20
        assert assert_status(callers["ops"].get("/summary"), 200).json()["risk"] == 0
        assert assert_status(callers["ops"].get("/summary", params={"as_of": 4}), 200).json()["risk"] == 50
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_sample_05_exploit_flag_since(base_url: str, latency_tracker: dict) -> None:
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = _setup_libz(base_url, fx)
    try:
        got = assert_status(
            _post(callers["feed"], "/advisories/A1/exploited", {"day": 5, "since": 2}), 200
        ).json()["advisory"]
        assert got["exploited_day"] == 2, got
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_sample_06_small_quarter_with_revisions_audit_all(
    base_url: str, latency_tracker: dict
) -> None:
    _, _, _, sim4, _, _ = load_challenge_modules()
    svc = sim4.Http(base_url)
    try:
        quarter = sim4.make_quarter(5, deployments=24, teams=3, packages=14, advisories=50, days=28)
        played = sim4.World(quarter, svc, stage=4)
        played.play()
        sim4.audit(played, days="all")
        if svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = svc.slowest
            latency_tracker["slowest_endpoint"] = "s4_sample/06_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S4_SAMPLE_TESTS = [
    ("s4_sample/01_amendment_changes_coverage", test_s4_sample_01_amendment_changes_coverage),
    ("s4_sample/02_withdrawal_closes_exposures", test_s4_sample_02_withdrawal_closes_exposures),
    ("s4_sample/03_late_scan_rewrites_days", test_s4_sample_03_late_scan_rewrites_days),
    ("s4_sample/04_accepted_exposure_weighs_nothing", test_s4_sample_04_accepted_exposure_weighs_nothing),
    ("s4_sample/05_exploit_flag_since", test_s4_sample_05_exploit_flag_since),
    ("s4_sample/06_small_quarter_with_revisions_audit_all", test_s4_sample_06_small_quarter_with_revisions_audit_all),
]
