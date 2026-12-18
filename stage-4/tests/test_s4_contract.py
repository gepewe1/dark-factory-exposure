"""Exhaustive Stage 4 contract tests: amendments, withdrawals, late exploits, late scans, known, acceptances."""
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


def test_s4_contract_01_amendments_withdrawals_precedence_and_dynamic_fix_by(
    base_url: str, latency_tracker: dict
) -> None:
    """§4 precedence on /amendments & /withdrawal, dynamic Rule 5 fix_by, withdrawal closing & 409 withdrawn."""
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": "wren", "package": "libz", "version": v, "day": 0},
                ),
                201,
            )
        adv0 = assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "ecosystem": "wren",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 50,  # +90d -> fix_by = 90
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        ).json()["advisory"]
        assert adv0["amended_day"] is None and adv0["withdrawn_day"] is None, adv0

        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 0, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # --- §4 precedence on POST /advisories/{id}/amendments (pre-step-5 MUST NOT consume key!) ---
        k_amd = "k-s4-amd-pre"
        # 1. 401 unauthenticated
        assert_error(
            _post(callers["anon"], "/advisories/A1/amendments", {"day": 10, "severity": 90}, k_amd),
            401,
            "unauthenticated",
        )
        # 2. 403 forbidden (ops, scanner, team)
        for role in ("ops", "scanner", "team:t1"):
            assert_error(
                _post(callers[role], "/advisories/A1/amendments", {"day": 10, "severity": 90}, k_amd),
                403,
                "forbidden",
            )
        # 3. 404 unknown advisory (beats invalid body!)
        assert_error(
            _post(callers["feed"], "/advisories/NO-SUCH/amendments", {"day": -1, "bogus": 1}, k_amd),
            404,
            "not_found",
        )
        # 4. 422 validation (missing key, neither ranges nor severity, extra field, bool-as-int, bad severity, bad range)
        assert_error(
            callers["feed"].post("/advisories/A1/amendments", json={"day": 10, "severity": 90}),
            422,
            "validation_failed",
        )
        for bad_body in (
            {"day": 10},
            {"day": 10, "severity": 90, "extra": 1},
            {"day": True, "severity": 90},
            {"day": 10, "severity": True},
            {"day": 10, "severity": 101},
            {"day": 10, "severity": -1},
            {"day": 10, "ranges": []},
            {"day": 10, "ranges": [{"introduced": "1.2.0", "fixed": "1.1.0"}]},
            {"day": 10, "ranges": [{"introduced": "1.0.0+a", "fixed": "1.0.0+b"}]},
            {"day": 10, "ranges": [{"introduced": "1!0.1", "fixed": None}]},
        ):
            assert_error(
                _post(callers["feed"], "/advisories/A1/amendments", bad_body, k_amd),
                422,
                "validation_failed",
                f"bad amend body {bad_body!r}",
            )

        # Now k_amd MUST still be unconsumed -> succeeds with 200 on day 10 amending severity 50 -> 90 (+7d)
        amd_body = {"day": 10, "severity": 90}
        amd_resp = assert_status(
            _post(callers["feed"], "/advisories/A1/amendments", amd_body, k_amd), 200
        ).json()
        assert amd_resp["advisory"]["severity"] == 90
        assert amd_resp["advisory"]["amended_day"] == 10
        assert amd_resp["advisory"]["withdrawn_day"] is None

        # Step 5 replay & reuse
        assert (
            assert_status(_post(callers["feed"], "/advisories/A1/amendments", amd_body, k_amd), 200).json()
            == amd_resp
        )
        assert_error(
            _post(callers["feed"], "/advisories/A1/amendments", {"day": 10, "severity": 85}, k_amd),
            409,
            "idempotency_key_reuse",
        )

        # Advance to day 12; stale_time (step 6) cached!
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "libz", "version": "1.3.0", "day": 12},
            ),
            201,
        )
        k_stale = "k-s4-amd-stale"
        stale_body = {"day": 11, "severity": 70}
        stale_err = assert_error(
            _post(callers["feed"], "/advisories/A1/amendments", stale_body, k_stale),
            409,
            "stale_time",
        )
        assert (
            assert_error(
                _post(callers["feed"], "/advisories/A1/amendments", stale_body, k_stale),
                409,
                "stale_time",
            )
            == stale_err
        )

        # --- Dynamic Rule 5 fix_by: live (day 12) & as_of=10 vs as_of=9 ---
        e_now = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert len(e_now) == 1 and e_now[0]["fix_by"] == 7 and e_now[0]["overdue"] is True, e_now
        s_10 = assert_status(callers["ops"].get("/summary", params={"as_of": 10}), 200).json()
        assert s_10 == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 0, "risk": 450}, s_10

        e_9 = assert_status(callers["ops"].get("/exposures", params={"as_of": 9}), 200).json()["exposures"]
        assert len(e_9) == 1 and e_9[0]["fix_by"] == 90 and e_9[0]["overdue"] is False, e_9
        s_9 = assert_status(callers["ops"].get("/summary", params={"as_of": 9}), 200).json()
        assert s_9 == {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 50}, s_9

        # --- Withdrawal §4 precedence & 409 withdrawn caching ---
        k_wd = "k-s4-wd-pre"
        assert_error(_post(callers["anon"], "/advisories/A1/withdrawal", {"day": 14}, k_wd), 401, "unauthenticated")
        assert_error(_post(callers["ops"], "/advisories/A1/withdrawal", {"day": 14}, k_wd), 403, "forbidden")
        assert_error(_post(callers["feed"], "/advisories/NO-SUCH/withdrawal", {"bad": 1}, k_wd), 404, "not_found")
        assert_error(_post(callers["feed"], "/advisories/A1/withdrawal", {"day": 14, "extra": 1}, k_wd), 422, "validation_failed")
        assert_error(_post(callers["feed"], "/advisories/A1/withdrawal", {"day": True}, k_wd), 422, "validation_failed")
        assert_error(_post(callers["feed"], "/advisories/A1/withdrawal", {"day": 11}), 409, "stale_time")

        wd_resp = assert_status(
            _post(callers["feed"], "/advisories/A1/withdrawal", {"day": 14}, k_wd), 200
        ).json()
        assert wd_resp["advisory"]["withdrawn_day"] == 14 and wd_resp["advisory"]["amended_day"] == 10, wd_resp

        # Live & as_of=14 closed; as_of=13 still open!
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []
        assert assert_status(callers["ops"].get("/exposures", params={"as_of": 14}), 200).json()["exposures"] == []
        e_13 = assert_status(callers["ops"].get("/exposures", params={"as_of": 13}), 200).json()["exposures"]
        assert len(e_13) == 1 and e_13[0]["fix_by"] == 7 and e_13[0]["overdue"] is True, e_13

        # Post-withdrawal 409 withdrawn on amend, withdraw, exploited (and cached!)
        k_wd_amd = "k-s4-after-wd-amd"
        err_w1 = assert_error(
            _post(callers["feed"], "/advisories/A1/amendments", {"day": 14, "severity": 40}, k_wd_amd),
            409,
            "withdrawn",
        )
        assert (
            assert_error(
                _post(callers["feed"], "/advisories/A1/amendments", {"day": 14, "severity": 40}, k_wd_amd),
                409,
                "withdrawn",
            )
            == err_w1
        )
        assert_error(_post(callers["feed"], "/advisories/A1/withdrawal", {"day": 14}), 409, "withdrawn")
        assert_error(_post(callers["feed"], "/advisories/A1/exploited", {"day": 14}), 409, "withdrawn")

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_contract_02_late_exploits_since_and_known_visibility(
    base_url: str, latency_tracker: dict
) -> None:
    """Late exploit since validation, 409 precedence (withdrawn/already_exploited/before_publication), known visibility."""
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 2}),
            201,
        )
        for aid in ("A1", "A2"):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": aid,
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 50,
                        "likelihood": 100,
                        "day": 2,
                    },
                ),
                201,
            )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        # Withdraw A2 on day 3 -> exploiting A2 returns 409 withdrawn (even with since < published_day!)
        assert_status(_post(callers["feed"], "/advisories/A2/withdrawal", {"day": 3}), 200)
        k_wd_exp = "k-s4-wd-exp"
        e_wd = assert_error(
            _post(callers["feed"], "/advisories/A2/exploited", {"day": 3, "since": 1}, k_wd_exp),
            409,
            "withdrawn",
        )
        assert (
            assert_error(
                _post(callers["feed"], "/advisories/A2/exploited", {"day": 3, "since": 1}, k_wd_exp),
                409,
                "withdrawn",
            )
            == e_wd
        )

        # Advance to day 8
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 8}),
            201,
        )

        # Invalid `since` -> 422 (must NOT consume k_exp)
        k_exp = "k-s4-exp-valid"
        for bad_since in (-1, 9, True, False, "4", 2.5, None):
            assert_error(
                _post(
                    callers["feed"],
                    "/advisories/A1/exploited",
                    {"day": 8, "since": bad_since},
                    k_exp,
                ),
                422,
                "validation_failed",
                f"bad since={bad_since!r}",
            )

        # since < published_day (2) -> 409 before_publication (cached!)
        k_bp = "k-s4-before-pub"
        bp_err = assert_error(
            _post(callers["feed"], "/advisories/A1/exploited", {"day": 8, "since": 1}, k_bp),
            409,
            "before_publication",
        )
        assert (
            assert_error(
                _post(callers["feed"], "/advisories/A1/exploited", {"day": 8, "since": 1}, k_bp),
                409,
                "before_publication",
            )
            == bp_err
        )

        # Day 10: flag A1 exploited since day 4 using k_exp (still unconsumed!)
        exp_resp = assert_status(
            _post(callers["feed"], "/advisories/A1/exploited", {"day": 10, "since": 4}, k_exp),
            200,
        ).json()["advisory"]
        assert exp_resp["exploited_day"] == 4, exp_resp

        # Second flag -> 409 already_exploited (beats before_publication!)
        assert_error(
            _post(callers["feed"], "/advisories/A1/exploited", {"day": 10, "since": 1}),
            409,
            "already_exploited",
        )

        # Visibility: as_of=5 (no known) -> exploited=True (10x); as_of=5&known=8 -> False (1x);
        # as_of=5&known=10 -> True; as_of=3&known=10 -> False; as_of=4&known=10 -> True
        e_5 = assert_status(callers["ops"].get("/exposures", params={"as_of": 5}), 200).json()["exposures"]
        assert len(e_5) == 1 and e_5[0]["exploited"] is True, e_5
        assert assert_status(callers["ops"].get("/summary", params={"as_of": 5}), 200).json()["risk"] == 500

        e_5_k8 = assert_status(
            callers["ops"].get("/exposures", params={"as_of": 5, "known": 8}), 200
        ).json()["exposures"]
        assert len(e_5_k8) == 1 and e_5_k8[0]["exploited"] is False, e_5_k8
        s_5_k8 = assert_status(
            callers["ops"].get("/summary", params={"as_of": 5, "known": 8}), 200
        ).json()
        assert s_5_k8 == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 50}, s_5_k8

        s_5_k10 = assert_status(
            callers["ops"].get("/summary", params={"as_of": 5, "known": 10}), 200
        ).json()
        assert s_5_k10 == {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 500}, s_5_k10

        e_3_k10 = assert_status(
            callers["ops"].get("/exposures", params={"as_of": 3, "known": 10}), 200
        ).json()["exposures"]
        assert len(e_3_k10) == 1 and e_3_k10[0]["exploited"] is False, e_3_k10

        e_4_k10 = assert_status(
            callers["ops"].get("/exposures", params={"as_of": 4, "known": 10}), 200
        ).json()["exposures"]
        assert len(e_4_k10) == 1 and e_4_k10[0]["exploited"] is True, e_4_k10

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_contract_03_late_scans_moment_rebuild_and_last_scan_day(
    base_url: str, latency_tracker: dict
) -> None:
    """14-day late scan window, non-scan stale_time, intervening-day rebuild, retroactive close, same-day open+close."""
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for v in ("1.0.0", "2.0.0"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": v, "day": 0}),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 50,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )

        # Day 2: d1 safe (2.0.0), d2 vulnerable (1.0.0)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        # Day 12: d1 safe (2.0.0) again -> last_scan_day=12
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 12, "packages": [{"package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )
        # Advance to day 20
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "3.0.0", "day": 20}),
            201,
        )

        # Non-scan writes at day 19 (highest - 1) MUST still return 409 stale_time
        assert_error(_post(callers["feed"], "/releases", {"package": "libz", "version": "3.1.0", "day": 19}), 409, "stale_time")
        assert_error(_post(callers["feed"], "/advisories/A1/amendments", {"day": 19, "severity": 60}), 409, "stale_time")
        assert_error(_post(callers["ops"], "/deployments/d1/changes", {"day": 19, "criticality": 2}), 409, "stale_time")
        assert_error(
            _post(callers["ops"], "/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 30, "day": 19}),
            409,
            "stale_time",
        )

        # Late scan at day 5 (20 - 15) -> 409 stale_time (cached!)
        k_ls_stale = "k-s4-ls-stale"
        e_ls = assert_error(
            _post(callers["scanner"], "/deployments/d1/scans", {"day": 5, "packages": []}, k_ls_stale),
            409,
            "stale_time",
        )
        assert (
            assert_error(
                _post(callers["scanner"], "/deployments/d1/scans", {"day": 5, "packages": []}, k_ls_stale),
                409,
                "stale_time",
            )
            == e_ls
        )

        # Late scan at day 6 (20 - 14) on d1 reporting vulnerable 1.0.0:
        # affects ONLY intervening days 6..11 (NOT day 12+, does NOT decrease last_scan_day=12!)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        d1_live = assert_status(callers["ops"].get("/deployments/d1"), 200).json()["deployment"]
        assert d1_live["last_scan_day"] == 12 and d1_live["packages"][0]["version"] == "2.0.0", d1_live
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200).json()["exposures"] == []

        # Check intervening days on d1: as_of=5 safe, as_of=6 & as_of=11 exposed, as_of=12 safe
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 5}), 200).json()["exposures"] == []
        e_d1_6 = assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 6}), 200).json()["exposures"]
        assert len(e_d1_6) == 1 and e_d1_6[0]["opened_day"] == 6 and e_d1_6[0]["version"] == "1.0.0", e_d1_6
        e_d1_11 = assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 11}), 200).json()["exposures"]
        assert len(e_d1_11) == 1 and e_d1_11[0]["opened_day"] == 6, e_d1_11
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 12}), 200).json()["exposures"] == []
        # Before day-20 late scan arrived (known=19), as_of=6 did NOT see d1 exposed!
        assert (
            assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 6, "known": 19}),
                200,
            ).json()["exposures"]
            == []
        )
        assert (
            len(
                assert_status(
                    callers["ops"].get("/exposures", params={"deployment_id": "d1", "as_of": 6, "known": 20}),
                    200,
                ).json()["exposures"]
            )
            == 1
        )

        # Retroactive close on d2: late scan dated day 8 reporting safe 2.0.0 closes exposure from day 8 on!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 8, "packages": [{"package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )
        d2_live = assert_status(callers["ops"].get("/deployments/d2"), 200).json()["deployment"]
        assert d2_live["last_scan_day"] == 8 and d2_live["packages"][0]["version"] == "2.0.0", d2_live
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d2"}), 200).json()["exposures"] == []
        assert len(assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d2", "as_of": 7}), 200).json()["exposures"]) == 1
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d2", "as_of": 8}), 200).json()["exposures"] == []
        # Under known=19 (before day-20 late scan), d2 WAS still exposed on day 8!
        assert (
            len(
                assert_status(
                    callers["ops"].get("/exposures", params={"deployment_id": "d2", "as_of": 8, "known": 19}),
                    200,
                ).json()["exposures"]
            )
            == 1
        )

        # Same-day multi-moment open+close on d3 (day 21)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 21, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 21, "packages": [{"package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )
        assert assert_status(callers["ops"].get("/exposures", params={"deployment_id": "d3", "as_of": 21}), 200).json()["exposures"] == []

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_contract_04_reading_known_validation_and_cutoffs(
    base_url: str, latency_tracker: dict
) -> None:
    """known parameter validation order, -0/non-int/out-of-range/deployments 422, exact cutoffs across all 5 revisions."""
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for v in ("1.0.0", "1.1.0", "2.0.0"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": v, "day": 0}),
                201,
            )
        # Day 0: A1 (sev=50, <1.1.0), A2 (sev=50, <1.1.0), d3 running 1.0.0
        for aid in ("A1", "A2"):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": aid,
                        "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                        "severity": 50,
                        "likelihood": 100,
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

        # Day 5: amend A1 sev 50->90, withdraw A2, flag A1 exploited since day 1, accept d3/A1 until 20, late scan d1 dated day 2!
        assert_status(_post(callers["feed"], "/advisories/A1/amendments", {"day": 5, "severity": 90}), 200)
        assert_status(_post(callers["feed"], "/advisories/A2/withdrawal", {"day": 5}), 200)
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 5, "since": 1}), 200)
        assert_status(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5},
            ),
            201,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # --- Validation checks ---
        # Path/team 404 on /deployments/{id} beats invalid/unsupported `known`
        assert_error(
            callers["ops"].get("/deployments/no-such", params={"as_of": 0, "known": 0}),
            404,
            "not_found",
        )
        assert_error(
            callers["team:t2"].get("/deployments/d1", params={"as_of": 0, "known": 0}),
            404,
            "not_found",
        )
        # `known` on GET /deployments/{id} -> 422
        assert_error(
            callers["ops"].get("/deployments/d3", params={"as_of": 2, "known": 2}),
            422,
            "validation_failed",
        )
        # `known` without `as_of`, known < as_of, known > highest, -0, non-int -> 422 on /exposures & /summary
        for path in ("/exposures", "/summary"):
            assert_error(callers["ops"].get(path, params={"known": 2}), 422, "validation_failed", f"{path} known without as_of")
            assert_error(callers["ops"].get(path, params={"as_of": 3, "known": 2}), 422, "validation_failed", f"{path} known < as_of")
            assert_error(callers["ops"].get(path, params={"as_of": 2, "known": 6}), 422, "validation_failed", f"{path} known > highest")
            for bad_k in ("-0", "-1", "abc", "", "2.5", "true"):
                assert_error(
                    callers["ops"].get(path, params={"as_of": 2, "known": bad_k}),
                    422,
                    "validation_failed",
                    f"{path} bad known={bad_k!r}",
                )
        assert_error(
            callers["ops"].get("/exposures", params={"limit": 999, "as_of": 2, "known": 99}),
            422,
            "validation_failed",
        )

        # --- Exact cutoff comparison: as_of=2 under known=4 vs known=5 ---
        # Under known=4 (strictly before day-5 requests):
        # - d1 late scan (received day 5) NOT known -> only d3 exposed to A1 & A2
        # - A1 late exploit (received day 5, since=1) NOT known -> exploited=False
        # - A1 severity amendment (day 5) NOT known (and wouldn't apply to as_of=2 anyway) -> fix_by=90
        # - A2 still open -> 2 exposures on d3, risk = 1*50 + 1*50 = 100
        e_2_k4 = assert_status(
            callers["ops"].get("/exposures", params={"as_of": 2, "known": 4}), 200
        ).json()["exposures"]
        assert [(e["deployment_id"], e["advisory_id"], e["exploited"], e["accepted_until"]) for e in e_2_k4] == [
            ("d3", "A1", False, None),
            ("d3", "A2", False, None),
        ], e_2_k4
        s_2_k4 = assert_status(
            callers["ops"].get("/summary", params={"as_of": 2, "known": 4}), 200
        ).json()
        assert s_2_k4 == {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 100}, s_2_k4

        # Under known=5 (after day-5 requests arrived):
        # - d1 late scan dated day 2 IS known -> d1 exposed to A1 & A2 on day 2
        # - A1 exploited since day 1 IS known -> exploited=True on day 2 (10x!)
        # - A2 withdrawn on day 5 is still open on day 2; d3/A1 acceptance starts day 5 (not covering day 2)
        # - risk on day 2: d1(crit=3): A1 3*50*10=1500 + A2 3*50=150; d3(crit=1): A1 1*50*10=500 + A2 1*50=50 -> total 2200
        e_2_k5 = assert_status(
            callers["ops"].get("/exposures", params={"as_of": 2, "known": 5}), 200
        ).json()["exposures"]
        assert [(e["deployment_id"], e["advisory_id"], e["exploited"]) for e in e_2_k5] == [
            ("d1", "A1", True),
            ("d1", "A2", False),
            ("d3", "A1", True),
            ("d3", "A2", False),
        ], e_2_k5
        s_2_k5 = assert_status(
            callers["ops"].get("/summary", params={"as_of": 2, "known": 5}), 200
        ).json()
        assert s_2_k5 == {"day": 2, "open_exposures": 4, "overdue": 0, "exploited_open": 2, "risk": 2200}, s_2_k5

        # Under as_of=5&known=5: A2 withdrawn (closed), d3/A1 accepted (risk=0, exploited_open STILL counts!), d1/A1 open & exploited (crit=3, sev=90, 10x = 2700)
        s_5_k5 = assert_status(
            callers["ops"].get("/summary", params={"as_of": 5, "known": 5}), 200
        ).json()
        assert s_5_k5 == {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 2, "risk": 2700}, s_5_k5

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s4_contract_05_accepted_risk_precedence_exploited_rule4_and_expiry(
    base_url: str, latency_tracker: dict
) -> None:
    """POST /acceptances §4 precedence, max(until), exploited+accepted summary/overdue/Rule 4, and day=until+1 expiry."""
    _, _, _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for v in ("1.0.0", "1.1.0"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": v, "day": 0}),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                    "severity": 90,  # fix_by = 0 + 7 = 7
                    "likelihood": 100,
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

        # --- §4 precedence on POST /acceptances ---
        k_acc = "k-s4-acc-pre"
        valid_body = {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 1}
        assert_error(_post(callers["anon"], "/acceptances", valid_body, k_acc), 401, "unauthenticated")
        for role in ("feed", "scanner"):
            assert_error(_post(callers[role], "/acceptances", valid_body, k_acc), 403, "forbidden")
        # Step 4 validation (must NOT consume k_acc!)
        assert_error(callers["team:t1"].post("/acceptances", json=valid_body), 422, "validation_failed")
        for bad_body in (
            {"deployment_id": "d3", "advisory_id": "A1", "until": 0, "day": 1},  # until < day
            {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 1, "extra": 1},
            {"deployment_id": "d3", "advisory_id": "A1", "until": True, "day": 1},
            {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": False},
            {"deployment_id": "d3", "advisory_id": "A1", "day": 1},
        ):
            assert_error(
                _post(callers["team:t1"], "/acceptances", bad_body, k_acc),
                422,
                "validation_failed",
                f"bad acceptance body {bad_body!r}",
            )

        # Now k_acc succeeds for team:t1 (owns d3) -> 201
        acc1 = assert_status(_post(callers["team:t1"], "/acceptances", valid_body, k_acc), 201).json()
        assert acc1 == {
            "acceptance": {"deployment_id": "d3", "advisory_id": "A1", "from": 1, "until": 10}
        }, acc1
        # Replay & reuse
        assert assert_status(_post(callers["team:t1"], "/acceptances", valid_body, k_acc), 201).json() == acc1
        assert_error(
            _post(
                callers["team:t1"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 12, "day": 1},
                k_acc,
            ),
            409,
            "idempotency_key_reuse",
        )

        # Step 6 stale_time (cached) & Step 7 404 not_found (unknown or other team's deployment) & 409 not_exposed (cached)
        assert_error(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 0},
            ),
            409,
            "stale_time",
        )
        k_404 = "k-s4-acc-404"
        e_404 = assert_error(
            _post(
                callers["team:t2"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 1},
                k_404,
            ),
            404,
            "not_found",
        )
        assert (
            assert_error(
                _post(
                    callers["team:t2"],
                    "/acceptances",
                    {"deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 1},
                    k_404,
                ),
                404,
                "not_found",
            )
            == e_404
        )
        assert_error(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "no-such", "advisory_id": "A1", "until": 10, "day": 1},
            ),
            404,
            "not_found",
        )
        k_ne = "k-s4-acc-ne"
        e_ne = assert_error(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 1},
                k_ne,
            ),
            409,
            "not_exposed",
        )
        assert (
            assert_error(
                _post(
                    callers["ops"],
                    "/acceptances",
                    {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 1},
                    k_ne,
                ),
                409,
                "not_exposed",
            )
            == e_ne
        )
        assert_error(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "NO-ADV", "until": 10, "day": 1},
            ),
            409,
            "not_exposed",
        )

        # Overlapping acceptances take max(until): ops accepts until 6 (shorter), then until 15 -> max is 15!
        assert_status(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 6, "day": 2},
            ),
            201,
        )
        assert_status(
            _post(
                callers["ops"],
                "/acceptances",
                {"deployment_id": "d3", "advisory_id": "A1", "until": 15, "day": 2},
            ),
            201,
        )
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"][0]["accepted_until"] == 15

        # --- Exploited + overdue-by-calendar + accepted on day 9 (> fix_by=7, <= until=15) ---
        # CRITICAL PRECISION CHECK:
        # exploited is True, accepted_until is 15, overdue is False, open_exposures=1, exploited_open=1, risk=0,
        # and Rule 4 skips d3 on day 9 so upgrades == []!
        assert_status(_post(callers["feed"], "/advisories/A1/exploited", {"day": 9}), 200)
        e_d9 = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert len(e_d9) == 1
        assert e_d9[0]["exploited"] is True
        assert e_d9[0]["overdue"] is False
        assert e_d9[0]["accepted_until"] == 15
        s_d9 = assert_status(callers["ops"].get("/summary"), 200).json()
        assert s_d9 == {
            "day": 9,
            "open_exposures": 1,
            "overdue": 0,
            "exploited_open": 1,
            "risk": 0,
        }, s_d9
        p_d9 = assert_status(_post(callers["ops"], "/plans", {"day": 9, "slots": 5}), 201).json()["plan"]
        assert p_d9["upgrades"] == [], f"Rule 4 should skip accepted exposure on day 9: {p_d9}"

        # --- Expiry on day = until + 1 = 16 ---
        assert_status(
            _post(callers["feed"], "/releases", {"package": "other", "version": "1.0.0", "day": 16}),
            201,
        )
        e_d16 = assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"]
        assert len(e_d16) == 1
        assert e_d16[0]["accepted_until"] is None
        assert e_d16[0]["overdue"] is True
        assert e_d16[0]["exploited"] is True
        s_d16 = assert_status(callers["ops"].get("/summary"), 200).json()
        assert s_d16 == {
            "day": 16,
            "open_exposures": 1,
            "overdue": 1,
            "exploited_open": 1,
            "risk": 1 * 90 * 10 * 5,
        }, s_d16
        # Rule 4 NOW requires upgrading d3 libz -> 1.1.0!
        p_d16 = assert_status(_post(callers["ops"], "/plans", {"day": 16, "slots": 5}), 201).json()["plan"]
        assert p_d16["upgrades"] == [
            {"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "1.1.0"}
        ], p_d16

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


S4_CONTRACT_TESTS = [
    (
        "s4_contract/01_amendments_withdrawals_precedence_and_dynamic_fix_by",
        test_s4_contract_01_amendments_withdrawals_precedence_and_dynamic_fix_by,
    ),
    (
        "s4_contract/02_late_exploits_since_and_known_visibility",
        test_s4_contract_02_late_exploits_since_and_known_visibility,
    ),
    (
        "s4_contract/03_late_scans_moment_rebuild_and_last_scan_day",
        test_s4_contract_03_late_scans_moment_rebuild_and_last_scan_day,
    ),
    (
        "s4_contract/04_reading_known_validation_and_cutoffs",
        test_s4_contract_04_reading_known_validation_and_cutoffs,
    ),
    (
        "s4_contract/05_accepted_risk_precedence_exploited_rule4_and_expiry",
        test_s4_contract_05_accepted_risk_precedence_exploited_rule4_and_expiry,
    ),
]
