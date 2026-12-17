"""Exhaustive Stage 3 contract tests: requires, via graphs, Rules 3/4 bundles, and as_of history."""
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


def test_s3_contract_01_requires_validation_and_version_equivalence(
    base_url: str, latency_tracker: dict
) -> None:
    """requires validation bounds/duplicates/self/ecosystem-ranges + version-equivalence lookup."""
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Omitted requires -> [], explicit [] -> [], 10 items -> 201 (target packages need not exist!)
        r_omit = assert_status(
            _post(callers["feed"], "/releases", {"package": "base", "version": "1.0.0", "day": 0}),
            201,
        ).json()["release"]
        assert r_omit["requires"] == [], r_omit

        r_10 = assert_status(
            _post(
                callers["feed"],
                "/releases",
                {
                    "ecosystem": "wren",
                    "package": "mega",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [
                        {"package": f"dep-{i}", "range": {"introduced": "1.0.0", "fixed": None}}
                        for i in range(10)
                    ],
                },
            ),
            201,
        ).json()["release"]
        assert len(r_10["requires"]) == 10

        # Invalid requires payloads -> 422
        bad_requires_cases = [
            # 11 items
            [{"package": f"dep-{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)],
            # Non-list types
            None,
            {},
            "libz",
            123,
            # Self-require
            [{"package": "badpkg", "range": {"introduced": None, "fixed": None}}],
            # Duplicate target package
            [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}},
            ],
            # Extra field in requirement object
            [{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}],
            # Extra field in range object
            [{"package": "libz", "range": {"introduced": None, "fixed": None, "extra": 1}}],
            # Missing package or missing range
            [{"range": {"introduced": None, "fixed": None}}],
            [{"package": "libz"}],
            # Invalid package name
            [{"package": "BAD_NAME", "range": {"introduced": None, "fixed": None}}],
            # Range bounds invalid in wren order (numeric > alphanumeric, or equal build metadata)
            [{"package": "libz", "range": {"introduced": "1.0.0-1", "fixed": "1.0.0-alpha"}}],
            [{"package": "libz", "range": {"introduced": "1.0.0+a", "fixed": "1.0.0+b"}}],
            # Wrong ecosystem syntax (heron version in wren release)
            [{"package": "libz", "range": {"introduced": "1!0.1", "fixed": None}}],
        ]
        for idx, bad_req in enumerate(bad_requires_cases):
            assert_error(
                _post(
                    callers["feed"],
                    "/releases",
                    {
                        "ecosystem": "wren",
                        "package": "badpkg",
                        "version": f"1.0.{idx}",
                        "day": 0,
                        "requires": bad_req,
                    },
                ),
                422,
                "validation_failed",
                f"invalid requires case #{idx}: {bad_req!r}",
            )

        # Cross-spelling equal bounds in heron requires -> 422
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {
                    "ecosystem": "heron",
                    "package": "hbad",
                    "version": "1.0",
                    "day": 0,
                    "requires": [{"package": "libh", "range": {"introduced": "2.0", "fixed": "2.0.0"}}],
                },
            ),
            422,
            "validation_failed",
            "heron equal bounds in requires",
        )

        # Version-equivalence requirement lookup:
        # Release heron api 1.0 requiring libh [1.0, 2.0); scan api at alternate spelling "0!1.0.0"!
        for ver in ("1.0", "1.5", "2.0"):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": "heron", "package": "libh", "version": ver, "day": 0},
                ),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {
                    "ecosystem": "heron",
                    "package": "api",
                    "version": "1.0",
                    "day": 0,
                    "requires": [{"package": "libh", "range": {"introduced": "1.0", "fixed": "2.0"}}],
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AH-EQ",
                    "ecosystem": "heron",
                    "package": "libh",
                    "ranges": [{"introduced": "1.0", "fixed": "1.5"}],
                    "severity": 80,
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
                        {"ecosystem": "heron", "package": "api", "version": "0!1.0.0"},
                        {"ecosystem": "heron", "package": "libh", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        exps = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert len(exps) == 1 and exps[0]["via"] == ["api"], exps
        # Plan must respect api 1.0's requirement [1.0, 2.0) even though api was scanned as 0!1.0.0 -> pick 1.5, NOT 2.0!
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 2}), 201).json()[
            "plan"
        ]
        assert plan["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libh", "version": "1.5"}
        ], plan

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_contract_02_via_graph_edge_cases(base_url: str, latency_tracker: dict) -> None:
    """via graph: self, chain, diamond, pure cycle -> [], reachable cycle, cross-eco isolation, broken-range edge."""
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        def rel(eco, pkg, ver, reqs=()):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "day": 0,
                        "requires": [
                            {"package": p, "range": {"introduced": lo, "fixed": hi}}
                            for p, lo, hi in reqs
                        ],
                    },
                ),
                201,
            )

        def adv(aid, eco, pkg):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": aid,
                        "ecosystem": eco,
                        "package": pkg,
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                201,
            )

        # 1. Chain & diamond: top -> mid-a -> leaf, top -> mid-b -> leaf, solo (top-level self)
        rel("wren", "leaf", "1.0.0")
        rel("wren", "mid-a", "1.0.0", [("leaf", None, None)])
        rel("wren", "mid-b", "1.0.0", [("leaf", None, None)])
        rel("wren", "top", "1.0.0", [("mid-a", None, None), ("mid-b", None, None)])
        rel("wren", "solo", "1.0.0")
        # 2. Pure cycle (cyc-a <-> cyc-b) and reachable cycle (root -> rcyc-a <-> rcyc-b)
        rel("wren", "cyc-a", "1.0.0", [("cyc-b", None, None)])
        rel("wren", "cyc-b", "1.0.0", [("cyc-a", None, None)])
        rel("wren", "rcyc-a", "1.0.0", [("rcyc-b", None, None)])
        rel("wren", "rcyc-b", "1.0.0", [("rcyc-a", None, None)])
        rel("wren", "root", "1.0.0", [("rcyc-a", None, None)])
        # 3. Cross-ecosystem isolation: plain/leaf vs wren/top -> mid -> leaf
        rel("plain", "leaf", "1.0.0")
        # 4. Broken-range edge STILL counts for top-level / via!
        rel("wren", "broken-target", "1.0.0")
        rel("wren", "broken-holder", "1.0.0", [("broken-target", "2.0.0", "3.0.0")])

        for aid, eco, pkg in (
            ("A-LEAF", "wren", "leaf"),
            ("A-SOLO", "wren", "solo"),
            ("A-CYC", "wren", "cyc-a"),
            ("A-RCYC", "wren", "rcyc-b"),
            ("A-PLEAF", "plain", "leaf"),
            ("A-BROKEN", "wren", "broken-target"),
        ):
            adv(aid, eco, pkg)

        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "top", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "mid-a", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "mid-b", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "leaf", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "solo", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "root", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "rcyc-a", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "rcyc-b", "version": "1.0.0"},
                        {"ecosystem": "plain", "package": "leaf", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "broken-holder", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "broken-target", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )

        by_adv = {
            e["advisory_id"]: e["via"]
            for e in assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        }
        assert by_adv == {
            "A-BROKEN": ["broken-holder"],  # broken range still forms a requires edge!
            "A-CYC": [],                    # pure cycle has no top-level root
            "A-LEAF": ["top"],              # diamond deduplicated to ["top"]
            "A-PLEAF": ["leaf"],            # plain/leaf isolated from wren/mid-*
            "A-RCYC": ["root"],             # cycle reachable from top-level root
            "A-SOLO": ["solo"],             # top-level includes self
        }, by_adv

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_contract_03_bundles_missing_pkg_untouched_broken_and_cohort(
    base_url: str, latency_tracker: dict
) -> None:
    """Stage 3 Rules 3 & 4: 3-pkg bundle (2-slot skip vs 3-slot fit), missing req, untouched broken, cohort sharing."""
    _, _, sim3, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        def rel(pkg, ver, reqs=(), day=0):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {
                        "ecosystem": "wren",
                        "package": pkg,
                        "version": ver,
                        "day": day,
                        "requires": [
                            {"package": p, "range": {"introduced": lo, "fixed": hi}}
                            for p, lo, hi in reqs
                        ],
                    },
                ),
                201,
            )

        # Spec example: libz (1.0.0, 1.1.0, 2.0.0), api (1.0.0 -> <1.1.0; 2.0.0 -> >=1.1.0),
        # worker (1.0.0 -> <1.1.0; 2.0.0 -> [1.1.0, 2.0.0))
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            rel("libz", ver)
        rel("api", "1.0.0", [("libz", None, "1.1.0")])
        rel("api", "2.0.0", [("libz", "1.1.0", None)])
        rel("worker", "1.0.0", [("libz", None, "1.1.0")])
        rel("worker", "2.0.0", [("libz", "1.1.0", "2.0.0")])
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A-LIBZ",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 90,
                    "likelihood": 300,
                    "day": 0,
                },
            ),
            201,
        )

        # Scan d3 (windows=0..6) with the 3-package bundle
        for dep in ("d1", "d2", "d3"):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/{dep}/scans",
                    {
                        "day": 0,
                        "packages": [
                            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                        ],
                    },
                ),
                200,
            )

        # Day 1 (only d3 windowed): with slots=2, NO valid 3-package bundle fits -> empty upgrades!
        p1 = assert_status(_post(callers["ops"], "/plans", {"day": 1, "slots": 2}), 201).json()[
            "plan"
        ]
        assert p1["upgrades"] == [], f"2 slots cannot fit 3-package bundle: {p1}"

        # Day 2 (only d3 windowed): with slots=3, MUST move d3 to {libz: 1.1.0, api: 2.0.0, worker: 2.0.0}!
        p2 = assert_status(_post(callers["ops"], "/plans", {"day": 2, "slots": 3}), 201).json()[
            "plan"
        ]
        got_d3 = {(u["deployment_id"], u["package"]): u["version"] for u in p2["upgrades"]}
        assert got_d3 == {
            ("d3", "api"): "2.0.0",
            ("d3", "libz"): "1.1.0",
            ("d3", "worker"): "2.0.0",
        }, p2

        # Day 7 (7%7==0: d1, d2, d3 ALL windowed!): with slots=3, shared slots allow upgrading ALL THREE deployments!
        p7 = assert_status(_post(callers["ops"], "/plans", {"day": 7, "slots": 3}), 201).json()[
            "plan"
        ]
        groups7 = {
            (u["ecosystem"], u["package"], sim3.order(u["ecosystem"], u["version"]))
            for u in p7["upgrades"]
        }
        assert len(groups7) <= 3, p7
        # At least one cohort deployment (and optimally all 3!) must be upgraded with libz=1.1.0, api=2.0.0, worker=2.0.0
        by_dep7: dict[str, dict[str, str]] = {}
        for u in p7["upgrades"]:
            by_dep7.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
        assert by_dep7, p7
        for dep, mapping in by_dep7.items():
            assert mapping == {"api": "2.0.0", "libz": "1.1.0", "worker": "2.0.0"}, (dep, mapping)

        # --- Missing required package blocked; untouched broken requirement allowed ---
        rel("libm", "1.0.0", day=8)
        rel("libm", "1.1.0", [("ghost", "1.0.0", None)], day=8)  # ghost not on deployment!
        rel("broken-app", "1.0.0", [("ghost", "1.0.0", None)], day=8)  # pre-existing broken req!
        rel("clean-lib", "1.0.0", day=8)
        rel("clean-lib", "1.1.0", day=8)
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A-MISSING",
                    "ecosystem": "wren",
                    "package": "libm",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 95,
                    "likelihood": 100,
                    "day": 8,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A-CLEAN",
                    "ecosystem": "wren",
                    "package": "clean-lib",
                    "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 8,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {
                    "day": 8,
                    "packages": [
                        {"ecosystem": "wren", "package": "broken-app", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "clean-lib", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "libm", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        # Day 8 (only d3 windowed): libm -> 1.1.0 FORBIDDEN (missing ghost); clean-lib -> 1.1.0 REQUIRED (broken-app untouched)!
        p8 = assert_status(_post(callers["ops"], "/plans", {"day": 8, "slots": 5}), 201).json()[
            "plan"
        ]
        assert p8["upgrades"] == [
            {"deployment_id": "d3", "ecosystem": "wren", "package": "clean-lib", "version": "1.1.0"}
        ], p8

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s3_contract_04_as_of_history_and_precedence(
    base_url: str, latency_tracker: dict
) -> None:
    """as_of validation precedence, same-day open+close, in-range version/via change, reopen, change, overdue, exploited, team isolation."""
    _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Day 0 setup
        for ver in ("1.0.0", "1.1.0", "2.0.0"):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": ver, "day": 0},
                ),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {
                    "ecosystem": "wren",
                    "package": "api",
                    "version": "1.0.0",
                    "day": 0,
                    "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
                },
            ),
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
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 90,  # fix_by = opened_day + 7
                    "likelihood": 200,
                    "day": 0,
                },
            ),
            201,
        )
        # d3 scanned on day 0 (crit=1, fix_by=7) stays open through day 9 to test overdue (d=7 vs d=8) & exploited (d=8 vs d=9)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # Day 1: d1 opens A1 with api + libz 1.0.0; d2 opens AND closes A1 on the SAME day 1!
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
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )

        # Day 3: d1 in-range version change (1.0.0 -> 1.1.0) & removes api (via changes ["api"] -> ["libz"])
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 3, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}]},
            ),
            200,
        )

        # Day 4: d1 criticality 3 -> 5, windows [0] -> [2, 5]
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 4, "criticality": 5, "windows": [2, 5]},
            ),
            200,
        )

        # Day 5: d1 closes A1 (2.0.0)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )

        # Day 6: d1 reopens NEW A1 (opened_day=6, fix_by=13)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 6, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # Day 9: exploit A1 + scan d2 (team t2) running libz 1.0.0
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 9}), 200)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 9, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # --- Validation precedence & invalid as_of checks ---
        # Path 404 (and team ownership 404) beats invalid as_of!
        assert_error(
            callers["ops"].get("/deployments/no-such", params={"as_of": -1}), 404, "not_found"
        )
        assert_error(
            callers["team:t2"].get("/deployments/d1", params={"as_of": -1}), 404, "not_found"
        )
        for bad_as_of in ("-1", "10", "abc", "", "1.5", "true"):
            assert_error(
                callers["ops"].get("/summary", params={"as_of": bad_as_of}),
                422,
                "validation_failed",
                f"/summary bad as_of={bad_as_of!r}",
            )
            assert_error(
                callers["ops"].get("/exposures", params={"as_of": bad_as_of}),
                422,
                "validation_failed",
                f"/exposures bad as_of={bad_as_of!r}",
            )
            assert_error(
                callers["ops"].get("/deployments/d1", params={"as_of": bad_as_of}),
                422,
                "validation_failed",
                f"/deployments/d1 bad as_of={bad_as_of!r}",
            )
        assert_error(
            callers["ops"].get("/exposures", params={"limit": 999, "as_of": 999}),
            422,
            "validation_failed",
        )
        assert_error(
            callers["ops"].get("/exposures", params={"after": "bad", "as_of": 999}),
            422,
            "validation_failed",
        )

        # --- Verify every historical point ---
        # as_of=0: d1 never scanned, only d3 exposed (crit=1, sev=90 -> risk=90)
        d1_0 = assert_status(callers["ops"].get("/deployments/d1", params={"as_of": 0}), 200).json()["deployment"]
        assert d1_0["last_scan_day"] is None and d1_0["packages"] == [] and d1_0["criticality"] == 3, d1_0
        s0 = assert_status(callers["ops"].get("/summary", params={"as_of": 0}), 200).json()
        assert s0 == {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 90}, s0

        # as_of=2: d1 open with version=1.0.0, via=["api"], opened_day=1, fix_by=8; d2 NOT exposed (same-day open+close!)
        e2 = {
            r["deployment_id"]: r
            for r in assert_status(callers["ops"].get("/exposures", params={"as_of": 2}), 200).json()["exposures"]
        }
        assert set(e2) == {"d1", "d3"}, e2
        assert e2["d1"]["version"] == "1.0.0" and e2["d1"]["via"] == ["api"] and e2["d1"]["opened_day"] == 1 and e2["d1"]["fix_by"] == 8

        # as_of=3: d1 updated in-range to version=1.1.0, via=["libz"], still opened_day=1, fix_by=8, crit=3
        e3 = {
            r["deployment_id"]: r
            for r in assert_status(callers["ops"].get("/exposures", params={"as_of": 3}), 200).json()["exposures"]
        }
        assert e3["d1"]["version"] == "1.1.0" and e3["d1"]["via"] == ["libz"] and e3["d1"]["opened_day"] == 1 and e3["d1"]["fix_by"] == 8
        s3 = assert_status(callers["ops"].get("/summary", params={"as_of": 3}), 200).json()
        assert s3["risk"] == (3 + 1) * 90, s3

        # as_of=4: d1 criticality=5, windows=[2,5] -> risk=(5+1)*90 = 540
        d1_4 = assert_status(callers["ops"].get("/deployments/d1", params={"as_of": 4}), 200).json()["deployment"]
        assert d1_4["criticality"] == 5 and d1_4["windows"] == [2, 5] and d1_4["last_scan_day"] == 3, d1_4
        assert assert_status(callers["ops"].get("/summary", params={"as_of": 4}), 200).json()["risk"] == 6 * 90

        # as_of=5: d1 closed A1; only d3 open
        e5 = assert_status(callers["ops"].get("/exposures", params={"as_of": 5}), 200).json()["exposures"]
        assert [r["deployment_id"] for r in e5] == ["d3"], e5

        # as_of=7: d1 reopened (opened=6, fix_by=13); d3 fix_by=7 == as_of -> NOT overdue!
        s7 = assert_status(callers["ops"].get("/summary", params={"as_of": 7}), 200).json()
        assert s7 == {"day": 7, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": (5 + 1) * 90}, s7

        # as_of=8: d3 now overdue (8 > 7 -> 5x!), NOT exploited yet (exploited_day=9)
        s8 = assert_status(callers["ops"].get("/summary", params={"as_of": 8}), 200).json()
        assert s8 == {"day": 8, "open_exposures": 2, "overdue": 1, "exploited_open": 0, "risk": 5 * 90 + 1 * 90 * 5}, s8

        # as_of=9: exploited (10x) on all 3 (d1 crit=5, d2 crit=5, d3 crit=1 & overdue 5x -> 50x!)
        s9 = assert_status(callers["ops"].get("/summary", params={"as_of": 9}), 200).json()
        assert s9 == {
            "day": 9,
            "open_exposures": 3,
            "overdue": 1,
            "exploited_open": 3,
            "risk": 5 * 90 * 10 + 5 * 90 * 10 + 1 * 90 * 50,
        }, s9

        # Team isolation with as_of
        t1_9 = assert_status(callers["team:t1"].get("/exposures", params={"as_of": 9}), 200).json()["exposures"]
        t2_9 = assert_status(callers["team:t2"].get("/exposures", params={"as_of": 9}), 200).json()["exposures"]
        assert [r["deployment_id"] for r in t1_9] == ["d1", "d3"], t1_9
        assert [r["deployment_id"] for r in t2_9] == ["d2"], t2_9

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


S3_CONTRACT_TESTS = [
    ("s3_contract/01_requires_validation_and_equivalence", test_s3_contract_01_requires_validation_and_version_equivalence),
    ("s3_contract/02_via_graph_edge_cases", test_s3_contract_02_via_graph_edge_cases),
    ("s3_contract/03_bundles_missing_pkg_untouched_cohort", test_s3_contract_03_bundles_missing_pkg_untouched_broken_and_cohort),
    ("s3_contract/04_as_of_history_and_precedence", test_s3_contract_04_as_of_history_and_precedence),
]
