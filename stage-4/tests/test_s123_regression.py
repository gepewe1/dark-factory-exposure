"""Cumulative Stage 1 + Stage 2 + Stage 3 regression tests executed against Stage 4 service."""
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


def test_s123_reg_01_stage1_2_3_core_and_dashboard(base_url: str, latency_tracker: dict) -> None:
    """Verify Stage 1-3 core flows, 4 ecosystems, yanks, freezes, requires, via, as_of, and /dashboard."""
    _, _, sim3, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(callers["anon"].get("/health"), 200)

        # Dashboard static/testid/zero-external-resource audit
        dash = assert_status(callers["anon"].get("/dashboard"), 200, "GET /dashboard")
        assert "text/html" in dash.headers.get("content-type", "").lower()
        assert not re.search(r'(?:src|href|url\()\s*["\']?(?:https?:|//)', dash.text, re.I), (
            "External URL found in /dashboard"
        )
        for tid in (
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "dashboard-error",
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
            "exposures-ecosystem",
            "exposures",
        ):
            assert tid in dash.text, f"Missing data-testid {tid!r} in /dashboard"
        for suffix in ("-package", "-version", "-due", "-state"):
            assert suffix in dash.text, f"Missing exposure row suffix {suffix!r} in /dashboard"
        for eco_val in ("", "plain", "wren", "heron", "crane"):
            assert re.search(rf'value\s*=\s*["\']{re.escape(eco_val)}["\']', dash.text), (
                f"Missing ecosystem option {eco_val!r} in /dashboard"
            )

        # Multi-ecosystem releases with requires, cross-spelling conflict, yanks, freezes
        for eco, pkg, ver, reqs in (
            ("plain", "libp", "1.0.0", []),
            ("plain", "libp", "1.1.0", []),
            ("wren", "libw", "1.0.0", []),
            ("wren", "libw", "1.1.0", []),
            ("wren", "libw", "2.0.0", []),
            (
                "wren",
                "appw",
                "1.0.0",
                [{"package": "libw", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            ),
            ("heron", "libh", "2.0", []),
            ("heron", "libh", "3.0", []),
            ("heron", "libh", "4.0", []),
            ("crane", "libc", "1.0~rc1-1", []),
            ("crane", "libc", "1.0-1", []),
        ):
            r = assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
                ),
                201,
            ).json()["release"]
            assert r["requires"] == reqs, r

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

        adv_w = assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AW1",
                    "ecosystem": "wren",
                    "package": "libw",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        ).json()["advisory"]
        assert adv_w["amended_day"] is None and adv_w["withdrawn_day"] is None, adv_w

        adv_h = assert_status(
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
        ).json()["advisory"]
        assert adv_h["amended_day"] is None and adv_h["withdrawn_day"] is None, adv_h

        for dep in ("d1", "d2", "d3"):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/{dep}/scans",
                    {
                        "day": 0,
                        "packages": [
                            {"ecosystem": "heron", "package": "libh", "version": "2.0.0"},
                            {"ecosystem": "wren", "package": "appw", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libw", "version": "1.0.0"},
                        ],
                    },
                ),
                200,
            )

        # Verify via + accepted_until=None on live exposures
        exps = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        by_key = {(e["deployment_id"], e["advisory_id"]): e for e in exps}
        assert by_key[("d1", "AW1")]["via"] == ["appw"]
        assert by_key[("d1", "AH1")]["via"] == ["libh"]
        assert all(e["accepted_until"] is None for e in exps), exps

        # Freeze d2 on day 0 -> d1 & d3 share 2 slots (1 for heron libh->4.0 skipping yanked 3.0, 1 for wren libw->1.1.0 respecting appw < 2.0.0)
        assert_status(
            _post(
                callers["team:t2"],
                "/freezes",
                {"deployment_id": "d2", "from": 0, "until": 0, "day": 0},
            ),
            201,
        )
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 2}), 201).json()[
            "plan"
        ]
        got_u = {(u["deployment_id"], u["ecosystem"], u["package"]): u["version"] for u in plan["upgrades"]}
        assert ("d2", "heron", "libh") not in got_u and ("d2", "wren", "libw") not in got_u, plan
        for dep in ("d1", "d3"):
            assert sim3.same("heron", got_u[(dep, "heron", "libh")], "4.0"), plan
            assert sim3.same("wren", got_u[(dep, "wren", "libw")], "1.1.0"), plan

        # as_of read + team isolation + token rotation
        assert_status(
            _post(callers["ops"], "/deployments/d1/changes", {"criticality": 5, "day": 2}), 200
        )
        d1_past = assert_status(
            callers["ops"].get("/deployments/d1", params={"as_of": 0}), 200
        ).json()["deployment"]
        assert d1_past["criticality"] == 3 and d1_past["last_scan_day"] == 0, d1_past
        assert_error(callers["team:t2"].get("/deployments/d1"), 404, "not_found")
        assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-s123-rot", "day": 2}),
            200,
        )
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libp", "version": "2.0.0", "day": 2}),
            401,
            "unauthenticated",
        )
        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s123_reg_02_world3_small_quarter(base_url: str, latency_tracker: dict) -> None:
    """Unmodified world_3.World + world_3.audit() (including past() as_of checks) 14-day quarter on Stage 4."""
    _, _, sim3, _, _, fx = load_challenge_modules()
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
            latency_tracker["slowest_endpoint"] = "s123_reg/world_3_small_quarter"
        assert svc.slowest < 1.0, f"Slowest request {svc.slowest:.3f}s >= 1.0s"
    finally:
        svc.close()


S123_REGRESSION_TESTS = [
    ("s123_regression/01_stage1_2_3_core_and_dashboard", test_s123_reg_01_stage1_2_3_core_and_dashboard),
    ("s123_regression/02_world3_small_quarter", test_s123_reg_02_world3_small_quarter),
]
