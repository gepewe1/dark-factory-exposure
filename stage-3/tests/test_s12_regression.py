"""Cumulative Stage 1 + Stage 2 regression tests executed against Stage 3 service."""
from __future__ import annotations

import re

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


def test_s12_reg_01_stage1_and_stage2_core_flows(base_url: str, latency_tracker: dict) -> None:
    """Verify Stage 1 core flows, 4 ecosystems, yanks, freezes, shared slots, and /dashboard."""
    _, sim2, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(callers["anon"].get("/health"), 200)

        # Dashboard smoke check: 200 text/html without token, zero external URLs, key testids present
        dash = assert_status(callers["anon"].get("/dashboard"), 200, "GET /dashboard")
        assert "text/html" in dash.headers.get("content-type", "").lower()
        assert not re.search(r'(?:src|href)\s*=\s*["\'](?:https?:|//)', dash.text, re.I)
        for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem", "exposures"):
            assert tid in dash.text, f"Missing {tid} in /dashboard"

        # Multi-ecosystem releases, cross-spelling conflict, yanks, freezes, token rotation
        for eco, pkg, ver in (
            ("plain", "libp", "1.0.0"),
            ("plain", "libp", "1.1.0"),
            ("wren", "libw", "1.0.0-alpha"),
            ("wren", "libw", "1.0.0-1"),
            ("heron", "libh", "2.0"),
            ("heron", "libh", "3.0"),
            ("heron", "libh", "4.0"),
            ("crane", "libc", "1.0~rc1-1"),
            ("crane", "libc", "1.0-1"),
        ):
            r = assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
                ),
                201,
            ).json()["release"]
            assert r["requires"] == [], r

        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "heron", "package": "libh", "version": "0!2.0.0", "day": 0},
            ),
            409,
            "already_released",
        )
        y = assert_status(
            _post(
                callers["feed"],
                "/yanks",
                {"ecosystem": "heron", "package": "libh", "version": "3.0.0", "day": 0},
            ),
            200,
        ).json()["yank"]
        assert y["version"] == "3.0", y

        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AH1",
                    "ecosystem": "heron",
                    "package": "libh",
                    "ranges": [{"introduced": "2.0", "fixed": "3.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        for dep in ("d1", "d2", "d3"):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/{dep}/scans",
                    {"day": 0, "packages": [{"ecosystem": "heron", "package": "libh", "version": "2.0.0"}]},
                ),
                200,
            )

        # Freeze d2 on day 0 -> d1 & d3 share 1 slot upgrading heron libh -> 4.0 (skipping yanked 3.0)
        assert_status(
            _post(
                callers["team:t2"],
                "/freezes",
                {"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            ),
            201,
        )
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 1}), 201).json()[
            "plan"
        ]
        assert sorted(u["deployment_id"] for u in plan["upgrades"]) == ["d1", "d3"], plan
        assert all(
            u["ecosystem"] == "heron" and u["package"] == "libh" and sim2.same("heron", u["version"], "4.0")
            for u in plan["upgrades"]
        ), plan

        # Token isolation & rotation
        assert_error(callers["team:t2"].get("/deployments/d1"), 404, "not_found")
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s12-rot", "day": 1}),
            200,
        )
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libp", "version": "2.0.0", "day": 1}),
            401,
            "unauthenticated",
        )
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s12_reg_02_world2_small_quarter(base_url: str, latency_tracker: dict) -> None:
    """Unmodified world_2.World + world_2.audit() 14-day 4-ecosystem quarter on Stage 3."""
    _, sim2, _, _, fx = load_challenge_modules()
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
            latency_tracker["slowest_endpoint"] = "s12_reg/world_2_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S12_REGRESSION_TESTS = [
    ("s12_regression/01_stage1_stage2_core_and_dashboard", test_s12_reg_01_stage1_and_stage2_core_flows),
    ("s12_regression/02_world2_small_quarter", test_s12_reg_02_world2_small_quarter),
]
