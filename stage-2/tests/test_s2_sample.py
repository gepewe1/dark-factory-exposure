"""All shipped stage_2/test_sample.py scenarios adapted for stdlib runner."""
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


def _release(callers: dict[str, HttpClient], ecosystem: str, package: str, *versions: str) -> None:
    for version in versions:
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": ecosystem, "package": package, "version": version, "day": 0},
            ),
            201,
        )


def _scan(callers: dict[str, HttpClient], deployment_id: str, *running: tuple[str, str, str]):
    return _post(
        callers["scanner"],
        f"/deployments/{deployment_id}/scans",
        {
            "day": 0,
            "packages": [
                {"ecosystem": e, "package": p, "version": v} for e, p, v in running
            ],
        },
    )


def test_s2_sample_01_package_is_ecosystem_and_name(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _release(callers, "wren", "libz", "1.0.0", "1.1.0")
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 75,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        assert_status(
            _scan(callers, "d1", ("wren", "libz", "1.0.0"), ("plain", "libz", "1.0.0")), 200
        )
        deployment = assert_status(callers["ops"].get("/deployments/d1"), 200).json()["deployment"]
        want_pkgs = [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ]
        assert [fx.named(p, w) for p, w in zip(deployment["packages"], want_pkgs)] == want_pkgs
        assert len(deployment["packages"]) == 2
        listed = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        want_exp = {
            "deployment_id": "d1",
            "advisory_id": "A1",
            "ecosystem": "wren",
            "package": "libz",
            "version": "1.0.0",
        }
        assert [fx.named(e, want_exp) for e in listed] == [want_exp]
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_02_versions_compare_in_ecosystem(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    cases = [
        ("plain", "1.9.0", "1.10.0"),
        ("wren", "2.0.0-rc.1", "2.0.0"),
        ("heron", "9.0", "1!0.1"),
        ("crane", "1.0~rc1-1", "1.0-1"),
    ]
    for ecosystem, older, newer in cases:
        callers, all_clients = make_fleet_clients(base_url, fx.fleet())
        try:
            _release(callers, ecosystem, "libz", older, newer)
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": "A1",
                        "ecosystem": ecosystem,
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": newer}],
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                201,
            )
            assert_status(_scan(callers, "d1", (ecosystem, "libz", older)), 200)
            assert_status(_scan(callers, "d3", (ecosystem, "libz", newer)), 200)
            listed = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
            assert [e["deployment_id"] for e in listed] == ["d1"], (ecosystem, listed)
            record_client_latency(latency_tracker, all_clients)
        finally:
            for c in all_clients:
                c.close()


def test_s2_sample_03_one_version_written_two_ways(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _release(callers, "heron", "libz", "2.0")
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0},
            ),
            409,
            "already_released",
        )
        got = assert_status(_scan(callers, "d1", ("heron", "libz", "2.0.0")), 200).json()
        assert got["deployment"]["packages"][0]["version"] == "2.0.0", got
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_04_unknown_ecosystem_is_422(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "pip", "package": "libz", "version": "1.0.0", "day": 0},
            ),
            422,
            "validation_failed",
        )
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_05_upgrades_share_a_slot(base_url: str, latency_tracker: dict) -> None:
    _, sim2, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _release(callers, "crane", "libq", "1.0-1", "1.0-2")
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "ecosystem": "crane",
                    "package": "libq",
                    "ranges": [{"introduced": None, "fixed": "1.0-2"}],
                    "severity": 50,
                    "likelihood": 10,
                    "day": 0,
                },
            ),
            201,
        )
        for dep in ("d1", "d2", "d3"):
            assert_status(_scan(callers, dep, ("crane", "libq", "1.0-1")), 200)
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 2}), 201).json()[
            "plan"
        ]
        assert sorted(
            (u["deployment_id"], u["ecosystem"], u["package"]) for u in plan["upgrades"]
        ) == [(d, "crane", "libq") for d in ("d1", "d2", "d3")], plan
        assert all(sim2.same("crane", u["version"], "1.0-2") for u in plan["upgrades"]), plan
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_06_yanked_release_never_planned(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        _release(callers, "wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 50,
                    "likelihood": 10,
                    "day": 0,
                },
            ),
            201,
        )
        assert_status(_scan(callers, "d3", ("wren", "libz", "1.0.0")), 200)
        assert_status(
            _post(
                callers["feed"],
                "/yanks",
                {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0},
            ),
            200,
        )
        upgrades = assert_status(
            _post(callers["ops"], "/plans", {"day": 0, "slots": 2}), 201
        ).json()["plan"]["upgrades"]
        assert [(u["deployment_id"], u["version"]) for u in upgrades] == [("d3", "1.2.0")], upgrades
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_07_freeze_answers_what_it_freezes(base_url: str, latency_tracker: dict) -> None:
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
        got = assert_status(_post(callers["team:t1"], "/freezes", body), 201).json()["freeze"]
        assert fx.named(got, body) == body, got
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_sample_08_small_quarter_four_ecosystems(base_url: str, latency_tracker: dict) -> None:
    _, sim2, _, fx = load_challenge_modules()
    releases = [
        {"ecosystem": e, "package": p, "version": v, "day": 0}
        for e, p, v in (
            ("wren", "libz", "1.0.0"),
            ("wren", "libz", "1.1.0-rc.1"),
            ("wren", "libz", "1.1.0"),
            ("heron", "libz", "2.0"),
            ("heron", "libz", "2.1"),
            ("heron", "libz", "1!0.1"),
            ("crane", "libq", "1.0-1"),
            ("crane", "libq", "1.0-2"),
            ("plain", "libp", "3.0.0"),
            ("plain", "libp", "3.0.1"),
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
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 80,
                    "likelihood": 200,
                    "day": 1,
                }
            ]
        },
        2: {
            "advisories": [
                {
                    "advisory_id": "A2",
                    "ecosystem": "heron",
                    "package": "libz",
                    "ranges": [{"introduced": "2.0.0", "fixed": "1!0"}],
                    "severity": 95,
                    "likelihood": 50,
                    "day": 2,
                }
            ]
        },
        3: {
            "advisories": [
                {
                    "advisory_id": "A3",
                    "ecosystem": "crane",
                    "package": "libq",
                    "ranges": [{"introduced": "0:1.0", "fixed": "1.0-2"}],
                    "severity": 60,
                    "likelihood": 300,
                    "day": 3,
                }
            ]
        },
        4: {"deploys": [{"deployment_id": "d2", "packages": {"heron/libz": "2.1.0"}}]},
        5: {"exploited": ["A2"]},
    }
    initial = {
        "d1": {"wren/libz": "1.0.0", "heron/libz": "2.0", "plain/libp": "3.0.0"},
        "d2": {"heron/libz": "2.0.0", "crane/libq": "0:1.0-1"},
        "d3": {"wren/libz": "1.1.0-rc.1", "crane/libq": "1.0-1"},
    }
    svc = sim2.Http(base_url)
    try:
        played = sim2.World(fx.quarter(days, initial, length=14), svc, stage=2)
        played.play()
        sim2.audit(played)
        if svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = svc.slowest
            latency_tracker["slowest_endpoint"] = "s2_sample/08_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S2_SAMPLE_TESTS = [
    ("s2_sample/01_package_is_ecosystem_and_name", test_s2_sample_01_package_is_ecosystem_and_name),
    ("s2_sample/02_versions_compare_in_ecosystem", test_s2_sample_02_versions_compare_in_ecosystem),
    ("s2_sample/03_one_version_written_two_ways", test_s2_sample_03_one_version_written_two_ways),
    ("s2_sample/04_unknown_ecosystem_is_422", test_s2_sample_04_unknown_ecosystem_is_422),
    ("s2_sample/05_upgrades_share_a_slot", test_s2_sample_05_upgrades_share_a_slot),
    ("s2_sample/06_yanked_release_never_planned", test_s2_sample_06_yanked_release_never_planned),
    ("s2_sample/07_freeze_answers_what_it_freezes", test_s2_sample_07_freeze_answers_what_it_freezes),
    ("s2_sample/08_small_quarter_four_ecosystems", test_s2_sample_08_small_quarter_four_ecosystems),
]
