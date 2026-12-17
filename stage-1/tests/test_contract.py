"""Exhaustive Stage 1 §1-§13 contract and edge-case tests."""
from __future__ import annotations

import copy
import json

from http_client import (
    HttpClient,
    assert_error,
    assert_status,
    load_challenge_modules,
    make_fleet_clients,
    new_key,
)


def _record_many(tracker: dict, clients: list[HttpClient]) -> None:
    for c in clients:
        if c.slowest > tracker.get("slowest", 0.0):
            tracker["slowest"] = c.slowest
            tracker["slowest_endpoint"] = c.slowest_endpoint
        if c.slowest_admin > tracker.get("slowest_admin", 0.0):
            tracker["slowest_admin"] = c.slowest_admin


def _post(caller: HttpClient, path: str, body: dict, key: str | None = None):
    return caller.post(path, json=body, idempotency_key=new_key() if key is None else key)


def test_precedence_matrix_and_idempotency_consumption(
    base_url: str, latency_tracker: dict
) -> None:
    """Exact §4 7-step validation precedence and key-consumption boundaries."""
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    bad_tok = HttpClient(base_url, timeout=1.0, token="totally-unknown-token")
    all_clients.append(bad_tok)
    try:
        # Advance highest accepted day to 10 first so stale_time conflicts are live.
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 10}, "k-seed-rel"),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 10,
                },
                "k-seed-adv",
            ),
            201,
        )

        # --- Step 1 (401 unauthenticated) beats Steps 2/3/4/5/6/7 and does NOT consume key ---
        assert_error(
            callers["anon"].post(
                "/deployments/no-such/scans",
                raw_body=b"{not-json",
                headers={"Idempotency-Key": "k-unauth"},
            ),
            401,
            "unauthenticated",
            "missing auth header",
        )
        assert_error(
            callers["anon"].post(
                "/releases",
                raw_body=b"{not-json",
                headers={"Authorization": "Basic abc123", "Idempotency-Key": "k-unauth"},
            ),
            401,
            "unauthenticated",
            "non-Bearer scheme",
        )
        assert_error(
            callers["anon"].post(
                "/releases",
                raw_body=b"{not-json",
                headers={"Authorization": "Bearer ", "Idempotency-Key": "k-unauth"},
            ),
            401,
            "unauthenticated",
            "empty Bearer token",
        )
        assert_error(
            bad_tok.post(
                "/deployments/no-such/scans",
                raw_body=b"{not-json",
                idempotency_key="k-unauth",
            ),
            401,
            "unauthenticated",
            "unknown Bearer token",
        )
        # Key k-unauth must still be unused for valid caller
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.1", "day": 10}, "k-unauth"),
            201,
            "401 must not consume idempotency key",
        )

        # --- Step 2 (403 forbidden) beats Steps 3/4/5/6/7 and does NOT consume key ---
        forbidden_cases = [
            ("team:t1", "POST", "/releases"),
            ("team:t1", "POST", "/advisories"),
            ("team:t1", "POST", "/advisories/no-such/exploited"),
            ("team:t1", "POST", "/deployments/no-such/scans"),
            ("team:t1", "POST", "/deployments/no-such/changes"),
            ("team:t1", "POST", "/plans"),
            ("team:t1", "POST", "/tokens"),
            ("team:t1", "GET", "/summary"),
            ("team:t1", "GET", "/advisories/no-such"),
            ("feed", "POST", "/deployments/no-such/scans"),
            ("feed", "POST", "/deployments/no-such/changes"),
            ("feed", "POST", "/plans"),
            ("feed", "POST", "/tokens"),
            ("feed", "GET", "/summary"),
            ("feed", "GET", "/exposures"),
            ("feed", "GET", "/deployments/no-such"),
            ("feed", "GET", "/advisories/no-such"),
            ("scanner", "POST", "/releases"),
            ("scanner", "POST", "/advisories"),
            ("scanner", "POST", "/advisories/no-such/exploited"),
            ("scanner", "POST", "/deployments/no-such/changes"),
            ("scanner", "POST", "/plans"),
            ("scanner", "POST", "/tokens"),
            ("scanner", "GET", "/summary"),
            ("scanner", "GET", "/exposures"),
            ("scanner", "GET", "/deployments/no-such"),
            ("scanner", "GET", "/advisories/no-such"),
            ("ops", "POST", "/releases"),
            ("ops", "POST", "/advisories"),
            ("ops", "POST", "/advisories/no-such/exploited"),
            ("ops", "POST", "/deployments/no-such/scans"),
        ]
        for role_name, method, path in forbidden_cases:
            if method == "GET":
                resp = callers[role_name].get(path)
            else:
                resp = callers[role_name].post(
                    path,
                    raw_body=b"{bad-json",
                    idempotency_key="k-forbidden-reuse-check",
                )
            assert_error(resp, 403, "forbidden", f"{role_name} {method} {path}")

        # Verify 403 did NOT consume k-forbidden-reuse-check for feed/scanner/ops
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "1.0.2", "day": 10},
                "k-forbidden-reuse-check",
            ),
            201,
            "403 must not consume feed key",
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "k-forbidden-reuse-check",
            ),
            200,
            "403 must not consume scanner key",
        )
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 10, "criticality": 4},
                "k-forbidden-reuse-check",
            ),
            200,
            "403 must not consume ops key",
        )

        # --- Step 3 (404 path id) beats Steps 4/5/6/7 and does NOT consume key ---
        assert_error(
            callers["scanner"].post(
                "/deployments/no-such-dep/scans",
                raw_body=b"{bad",
                idempotency_key="k-path404-scanner",
            ),
            404,
            "not_found",
            "scanner unknown deployment path beats malformed body",
        )
        assert_error(
            callers["scanner"].post(
                "/deployments/no-such-dep/scans",
                json={"day": 0, "packages": []},
                idempotency_key="k-path404-scanner",
            ),
            404,
            "not_found",
            "scanner unknown deployment path beats stale day",
        )
        # k-path404-scanner MUST NOT be consumed!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "k-path404-scanner",
            ),
            200,
            "404 path id must not consume scanner key",
        )

        assert_error(
            callers["ops"].post(
                "/deployments/no-such-dep/changes",
                raw_body=b"{bad",
                idempotency_key="k-path404-ops",
            ),
            404,
            "not_found",
            "ops unknown deployment path beats malformed body",
        )
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 10, "criticality": 3},
                "k-path404-ops",
            ),
            200,
            "404 path id must not consume ops key",
        )

        assert_error(
            callers["feed"].post(
                "/advisories/no-such-adv/exploited",
                raw_body=b"{bad",
                idempotency_key="k-path404-feed",
            ),
            404,
            "not_found",
            "feed unknown advisory path beats malformed body",
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "1.0.3", "day": 10},
                "k-path404-feed",
            ),
            201,
            "404 path id must not consume feed key",
        )

        # --- Step 4 (422 body & Idempotency-Key) beats Steps 5/6/7 and does NOT consume key ---
        # Missing, empty, and 201-char Idempotency-Key -> 422 even with stale day
        assert_error(
            callers["feed"].post("/releases", json={"package": "libz", "version": "1.0.0", "day": 0}),
            422,
            "validation_failed",
            "missing Idempotency-Key beats stale_time & already_released",
        )
        assert_error(
            callers["feed"].post(
                "/releases",
                json={"package": "libz", "version": "1.0.0", "day": 0},
                idempotency_key="",
            ),
            422,
            "validation_failed",
            "empty Idempotency-Key",
        )
        assert_error(
            callers["feed"].post(
                "/releases",
                json={"package": "libz", "version": "1.0.0", "day": 0},
                idempotency_key="x" * 201,
            ),
            422,
            "validation_failed",
            "201-char Idempotency-Key",
        )
        # Boundary lengths 1 and 200 succeed
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.4", "day": 10}, "a"),
            201,
            "1-char Idempotency-Key valid",
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "1.0.5", "day": 10},
                "b" * 200,
            ),
            201,
            "200-char Idempotency-Key valid",
        )

        # Invalid body with fresh key does NOT consume key
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "not-a-ver", "day": 0},
                "k-422-fresh",
            ),
            422,
            "validation_failed",
            "invalid body beats stale_time",
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "1.0.6", "day": 10},
                "k-422-fresh",
            ),
            201,
            "422 must not consume idempotency key",
        )

        # Step 4 beats Step 5: ALREADY-USED key with invalid body -> 422, not 409 reuse
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "bad-ver", "day": 10},
                "k-seed-rel",
            ),
            422,
            "validation_failed",
            "invalid body beats repeated key",
        )

        # --- Step 5 (repeated key) beats Step 6 (stale_time) and Step 7 (state) ---
        # Advance highest accepted day to 15
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.2.0", "day": 15}, "k-day15"),
            201,
        )
        # Replay day-10 release with DIFFERENT JSON key order & whitespace -> exact 201 replay!
        replay_raw = b'{ "day" : 10 , "version" : "1.0.0" , "package" : "libz" }'
        replay_resp = callers["feed"].post(
            "/releases", raw_body=replay_raw, idempotency_key="k-seed-rel"
        )
        assert_status(replay_resp, 201, "replay of older day beats stale_time and already_released")
        assert replay_resp.json() == {
            "release": {"package": "libz", "version": "1.0.0", "day": 10}
        }, replay_resp.json()

        # Reuse k-seed-rel with DIFFERENT body (even stale day 0) -> 409 idempotency_key_reuse
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "9.9.9", "day": 0},
                "k-seed-rel",
            ),
            409,
            "idempotency_key_reuse",
            "different body on same key beats stale_time",
        )
        # Reuse k-seed-rel on DIFFERENT path -> 409 idempotency_key_reuse
        assert_error(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A99",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 50,
                    "likelihood": 10,
                    "day": 15,
                },
                "k-seed-rel",
            ),
            409,
            "idempotency_key_reuse",
            "same key on different path",
        )

        # --- Post-step-5 refusals MUST cache and replay ---
        # (a) Step 6 stale_time refusal caches and replays
        stale_body = {"package": "libz", "version": "2.0.0", "day": 5}
        first_stale = assert_error(
            _post(callers["feed"], "/releases", stale_body, "k-cache-stale"),
            409,
            "stale_time",
            "stale_time first call",
        )
        second_stale = assert_error(
            _post(callers["feed"], "/releases", stale_body, "k-cache-stale"),
            409,
            "stale_time",
            "stale_time replay",
        )
        assert second_stale == first_stale, (first_stale, second_stale)
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "2.0.0", "day": 15},
                "k-cache-stale",
            ),
            409,
            "idempotency_key_reuse",
            "changing body of cached stale_time key",
        )

        # (b) Step 7 unknown team_id (404 in body of POST /tokens) caches and replays!
        tok404_body = {"team_id": "no-such-team", "token": "unused-tok-404", "day": 15}
        first_tok404 = assert_error(
            _post(callers["ops"], "/tokens", tok404_body, "k-cache-tok404"),
            404,
            "not_found",
            "unknown team_id in /tokens",
        )
        second_tok404 = assert_error(
            _post(callers["ops"], "/tokens", tok404_body, "k-cache-tok404"),
            404,
            "not_found",
            "replay cached 404 from /tokens",
        )
        assert second_tok404 == first_tok404
        assert_error(
            _post(
                callers["ops"],
                "/tokens",
                {"team_id": "t1", "token": "unused-tok-404", "day": 15},
                "k-cache-tok404",
            ),
            409,
            "idempotency_key_reuse",
            "changing body of cached 404 /tokens key",
        )

        # (c) Step 7 already_released refusal caches and replays
        dup_rel = {"package": "libz", "version": "1.0.0", "day": 15}
        first_dup = assert_error(
            _post(callers["feed"], "/releases", dup_rel, "k-cache-dup"),
            409,
            "already_released",
        )
        second_dup = assert_error(
            _post(callers["feed"], "/releases", dup_rel, "k-cache-dup"),
            409,
            "already_released",
        )
        assert second_dup == first_dup
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"package": "libz", "version": "2.0.1", "day": 15},
                "k-cache-dup",
            ),
            409,
            "idempotency_key_reuse",
        )

        # --- Step 6 (stale_time) beats Step 7 (state checks) ---
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 14}),
            409,
            "stale_time",
            "stale_time beats already_released",
        )
        assert_error(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 50,
                    "likelihood": 50,
                    "day": 14,
                },
            ),
            409,
            "stale_time",
            "stale_time beats already_exists",
        )
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 14, "packages": [{"package": "libz", "version": "9.9.9"}]},
            ),
            409,
            "stale_time",
            "stale_time beats unknown_release",
        )
        assert_error(
            _post(
                callers["ops"],
                "/tokens",
                {"team_id": "no-such-team", "token": "tok-x", "day": 14},
            ),
            409,
            "stale_time",
            "stale_time beats unknown team_id 404",
        )

        # --- Highest accepted day rises ONLY on 200/201 ---
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 50}),
            409,
            "already_released",
        )
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 50, "packages": [{"package": "libz", "version": "9.9.9"}]},
            ),
            409,
            "unknown_release",
        )
        assert_error(
            _post(callers["ops"], "/tokens", {"team_id": "no-such", "token": "tok-50", "day": 50}),
            404,
            "not_found",
        )
        # Day 16 must still succeed because none of the day-50 refusals raised accepted day
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.3.0", "day": 16}),
            201,
            "failed day=50 requests must not advance highest accepted day",
        )
        assert assert_status(callers["ops"].get("/summary"), 200).json()["day"] == 16

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_strict_body_extra_fields_types_and_reset_atomicity(
    base_url: str, latency_tracker: dict
) -> None:
    """Reject malformed JSON, extra top-level & nested fields, bool-as-int, and bad resets."""
    _, _, fx = load_challenge_modules()
    base_fleet = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, base_fleet)
    admin = HttpClient(base_url, timeout=10.0)
    all_clients.append(admin)
    try:
        # Seed baseline release & advisory so every endpoint has a valid path target
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 1}),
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
                    "severity": 60,
                    "likelihood": 100,
                    "day": 1,
                },
            ),
            201,
        )

        # Malformed & non-object JSON
        for raw in (b"", b"{broken", b"[]", b'"hello"', b"123", b"null"):
            assert_error(
                callers["feed"].post("/releases", raw_body=raw, idempotency_key=new_key()),
                422,
                "validation_failed",
                f"raw body {raw!r}",
            )

        # Extra top-level fields on every mutating endpoint
        extra_cases = [
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": 1, "extra": 1}),
            (
                "feed",
                "/advisories",
                {
                    "advisory_id": "A2",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 60,
                    "likelihood": 100,
                    "day": 1,
                    "extra": True,
                },
            ),
            ("feed", "/advisories/A1/exploited", {"day": 1, "extra": "nope"}),
            (
                "scanner",
                "/deployments/d1/scans",
                {"day": 1, "packages": [], "extra": 0},
            ),
            (
                "ops",
                "/deployments/d1/changes",
                {"day": 1, "criticality": 2, "extra": "x"},
            ),
            (
                "ops",
                "/tokens",
                {"role": "feed", "token": "new-f", "day": 1, "extra": 1},
            ),
            ("ops", "/plans", {"day": 1, "slots": 1, "extra": []}),
        ]
        for role_name, path, body in extra_cases:
            assert_error(
                _post(callers[role_name], path, body),
                422,
                "validation_failed",
                f"extra top-level field on {path}",
            )

        # Extra NESTED fields
        assert_error(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "A3",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0", "extra_nested": 1}],
                    "severity": 60,
                    "likelihood": 100,
                    "day": 1,
                },
            ),
            422,
            "validation_failed",
            "extra nested field in advisory range",
        )
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 1,
                    "packages": [{"package": "libz", "version": "1.0.0", "extra_nested": "x"}],
                },
            ),
            422,
            "validation_failed",
            "extra nested field in scan package",
        )

        # Booleans as integers rejected everywhere (Python bool is subclass of int!)
        bool_cases = [
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": True}),
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": False}),
            (
                "feed",
                "/advisories",
                {
                    "advisory_id": "A4",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": True,
                    "likelihood": 10,
                    "day": 1,
                },
            ),
            (
                "feed",
                "/advisories",
                {
                    "advisory_id": "A5",
                    "package": "libz",
                    "ranges": [{"introduced": None, "fixed": None}],
                    "severity": 50,
                    "likelihood": False,
                    "day": 1,
                },
            ),
            ("feed", "/advisories/A1/exploited", {"day": True}),
            ("scanner", "/deployments/d1/scans", {"day": True, "packages": []}),
            ("ops", "/deployments/d1/changes", {"day": 1, "criticality": True}),
            ("ops", "/deployments/d1/changes", {"day": 1, "windows": [False]}),
            ("ops", "/tokens", {"role": "feed", "token": "f-bool", "day": True}),
            ("ops", "/plans", {"day": 1, "slots": True}),
            ("ops", "/plans", {"day": False, "slots": 1}),
            # Floats and numeric strings as integers
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": 1.0}),
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": "1"}),
            ("ops", "/plans", {"day": 1, "slots": 1.0}),
            ("ops", "/plans", {"day": 1, "slots": "1"}),
            ("feed", "/releases", {"package": "libz", "version": "1.1.0", "day": -1}),
        ]
        for role_name, path, body in bool_cases:
            assert_error(
                _post(callers[role_name], path, body),
                422,
                "validation_failed",
                f"bool/non-int rejected on {path}: {body}",
            )

        # Invalid POST /_test/reset payloads must return 422 and change NOTHING
        bad_resets = []
        # Extra top-level
        r = copy.deepcopy(base_fleet)
        r["extra"] = 1
        bad_resets.append(("extra top-level", r))
        # Extra nested in teams
        r = copy.deepcopy(base_fleet)
        r["teams"][0]["extra"] = 1
        bad_resets.append(("extra nested team", r))
        # Extra nested in deployments
        r = copy.deepcopy(base_fleet)
        r["deployments"][0]["extra"] = 1
        bad_resets.append(("extra nested deployment", r))
        # Duplicate team_id
        r = copy.deepcopy(base_fleet)
        r["teams"].append({"team_id": "t1", "token": "unique-tok"})
        bad_resets.append(("duplicate team_id", r))
        # Duplicate deployment_id
        r = copy.deepcopy(base_fleet)
        r["deployments"].append(
            {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1]}
        )
        bad_resets.append(("duplicate deployment_id", r))
        # Duplicate token across roles
        r = copy.deepcopy(base_fleet)
        r["scanner_token"] = r["feed_token"]
        bad_resets.append(("duplicate token across roles", r))
        # Duplicate token between team and ops
        r = copy.deepcopy(base_fleet)
        r["teams"][0]["token"] = r["ops_token"]
        bad_resets.append(("duplicate token team/ops", r))
        # Empty token
        r = copy.deepcopy(base_fleet)
        r["feed_token"] = ""
        bad_resets.append(("empty feed_token", r))
        # Deployment references unknown team
        r = copy.deepcopy(base_fleet)
        r["deployments"][0]["team_id"] = "no-such-team"
        bad_resets.append(("unknown team_id in deployment", r))
        # Criticality out of range & bool
        for bad_c in (0, 6, True):
            r = copy.deepcopy(base_fleet)
            r["deployments"][0]["criticality"] = bad_c
            bad_resets.append((f"bad criticality {bad_c!r}", r))
        # Windows empty, duplicate, out of range, bool
        for bad_w in ([], [0, 0], [-1], [7], [True]):
            r = copy.deepcopy(base_fleet)
            r["deployments"][0]["windows"] = bad_w
            bad_resets.append((f"bad windows {bad_w!r}", r))
        # Bad team_id / deployment_id regex
        r = copy.deepcopy(base_fleet)
        r["teams"][0]["team_id"] = "bad/team"
        r["deployments"][0]["team_id"] = "bad/team"
        bad_resets.append(("bad team_id char", r))

        for label, payload in bad_resets:
            assert_error(
                admin.post("/_test/reset", json=payload, timeout=10.0),
                422,
                "validation_failed",
                f"reset {label}",
            )

        # Verify state before bad resets is 100% intact (day=1, A1 exists, libz 1.0.0 exists)
        assert assert_status(callers["ops"].get("/summary"), 200).json()["day"] == 1
        assert assert_status(callers["ops"].get("/advisories/A1"), 200).json()["advisory"][
            "advisory_id"
        ] == "A1"
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.0.0", "day": 1}),
            409,
            "already_released",
            "existing release preserved after invalid resets",
        )

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_versions_names_and_range_boundaries(base_url: str, latency_tracker: dict) -> None:
    """Version grammar & numeric ordering, name/id regexes, open/closed/multi/invalid ranges."""
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Valid versions including 0.0.0, 9-digit components, 1.9.0 vs 1.10.0
        for ver in ("0.0.0", "0.9.9", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "999999999.0.999999999"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": ver, "day": 0}),
                201,
                f"valid version {ver}",
            )

        # Invalid versions -> 422
        for bad_ver in (
            "",
            "01.0.0",
            "1.01.0",
            "1.0.00",
            "1000000000.0.0",
            "1.0",
            "1.0.0.0",
            "v1.0.0",
            "1.0.0-rc1",
            " 1.0.0",
            "1.0.0 ",
            "1.0.0\n",
            "-1.0.0",
            "+1.0.0",
            100,
            None,
        ):
            assert_error(
                _post(callers["feed"], "/releases", {"package": "libz", "version": bad_ver, "day": 0}),
                422,
                "validation_failed",
                f"invalid version {bad_ver!r}",
            )

        # Valid package names (boundary 1 and 64 chars)
        for pkg in ("a", "0", "a" + "b" * 63, "lib-z-9"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": pkg, "version": "1.0.0", "day": 0}),
                201,
                f"valid package {pkg}",
            )
        for bad_pkg in ("", "-lib", "Libz", "lib_z", "lib.z", "a" * 65, "lib z"):
            assert_error(
                _post(callers["feed"], "/releases", {"package": bad_pkg, "version": "1.0.0", "day": 0}),
                422,
                "validation_failed",
                f"invalid package {bad_pkg!r}",
            )

        # Advisory ID boundaries & unreleased package allowed
        valid_id_64 = "A_1.:-z" + "x" * 57
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": valid_id_64,
                    "package": "future-pkg",
                    "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                    "severity": 0,
                    "likelihood": 0,
                    "day": 0,
                },
            ),
            201,
            "64-char advisory id, unreleased pkg, sev=0, lik=0",
        )
        for bad_id in ("", "a/b", "a b", "x" * 65):
            assert_error(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": bad_id,
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 50,
                        "likelihood": 50,
                        "day": 0,
                    },
                ),
                422,
                "validation_failed",
                f"invalid advisory_id {bad_id!r}",
            )

        # Invalid severity / likelihood / ranges
        bad_adv_variants = [
            {"severity": -1},
            {"severity": 101},
            {"likelihood": -1},
            {"likelihood": 1001},
            {"ranges": []},
            {"ranges": [{"introduced": f"{i}.0.0", "fixed": f"{i}.1.0"} for i in range(11)]},
            {"ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
            {"ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]},
            {"ranges": [{"introduced": "1.0.0"}]},
            {"ranges": [{"fixed": "1.0.0"}]},
            {"ranges": [{"introduced": "01.0.0", "fixed": "2.0.0"}]},
        ]
        for idx, patch in enumerate(bad_adv_variants):
            body = {
                "advisory_id": f"BAD-{idx}",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50,
                "likelihood": 50,
                "day": 0,
                **patch,
            }
            assert_error(
                _post(callers["feed"], "/advisories", body),
                422,
                "validation_failed",
                f"invalid advisory variant {patch}",
            )

        # Boundary: 10 ranges max, severity=100, likelihood=1000
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "ADV-10R",
                    "package": "libz",
                    "ranges": [{"introduced": f"{i}.0.0", "fixed": f"{i}.0.1"} for i in range(10)],
                    "severity": 100,
                    "likelihood": 1000,
                    "day": 0,
                },
            ),
            201,
            "10 ranges + sev=100 + lik=1000",
        )

        # Closed [1.0.0, 1.10.0), open start (None, 1.0.0), open end [2.0.0, None),
        # doubly open (None, None), and multi-range ([0.0.0, 0.9.9) U [1.9.0, 2.0.0))
        advisories = [
            ("R-CLOSED", [{"introduced": "1.0.0", "fixed": "1.10.0"}]),
            ("R-OPEN-START", [{"introduced": None, "fixed": "1.0.0"}]),
            ("R-OPEN-END", [{"introduced": "2.0.0", "fixed": None}]),
            ("R-ALL", [{"introduced": None, "fixed": None}]),
            (
                "R-MULTI",
                [
                    {"introduced": "0.0.0", "fixed": "0.9.9"},
                    {"introduced": "1.9.0", "fixed": "2.0.0"},
                ],
            ),
        ]
        for adv_id, ranges in advisories:
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": adv_id,
                        "package": "libz",
                        "ranges": ranges,
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                201,
            )

        # Check exact membership for each version!
        expected_by_ver = {
            "0.0.0": {"ADV-10R", "R-OPEN-START", "R-ALL", "R-MULTI"},
            "0.9.9": {"R-OPEN-START", "R-ALL"},  # 0.9.9 == fixed of R-MULTI range 1 -> OUT
            "1.0.0": {"ADV-10R", "R-CLOSED", "R-ALL"},  # 1.0.0 == fixed of R-OPEN-START -> OUT
            "1.9.0": {"R-CLOSED", "R-ALL", "R-MULTI"},  # 1.9.0 < 1.10.0 numerically -> IN
            "1.10.0": {"R-ALL", "R-MULTI"},  # 1.10.0 == fixed of R-CLOSED -> OUT; in R-MULTI range 2
            "2.0.0": {"ADV-10R", "R-OPEN-END", "R-ALL"},  # 2.0.0 == fixed of R-MULTI range 2 -> OUT
            "999999999.0.999999999": {"R-OPEN-END", "R-ALL"},
        }
        day = 0
        for ver, want_ids in expected_by_ver.items():
            assert_status(
                _post(
                    callers["scanner"],
                    "/deployments/d1/scans",
                    {"day": day, "packages": [{"package": "libz", "version": ver}]},
                ),
                200,
            )
            exps = assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
            got_ids = {e["advisory_id"] for e in exps}
            assert got_ids == want_ids, f"version {ver}: got {got_ids}, want {want_ids}"
            day += 1

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_exposures_fix_by_severity_bands_and_overdue(
    base_url: str, latency_tracker: dict
) -> None:
    """All 4 severity bands, fix_by immutability vs close-reopen, and overdue boundary."""
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        for ver in ("1.0.0", "1.1.0", "1.5.0", "2.0.0", "3.0.0"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": ver, "day": 0}),
                201,
            )

        # Scan d1 running 1.0.0 on day 2 BEFORE advisories -> advisories published on day 3 open on day 3
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # Publish advisories hitting every severity band boundary on day 3
        band_cases = [
            ("S100", 100, 7),
            ("S90", 90, 7),
            ("S89", 89, 30),
            ("S70", 70, 30),
            ("S69", 69, 90),
            ("S40", 40, 90),
            ("S39", 39, 180),
            ("S0", 0, 180),
        ]
        for adv_id, sev, offset in band_cases:
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": adv_id,
                        "package": "libz",
                        "ranges": [
                            {"introduced": "1.0.0", "fixed": "1.2.0"},
                            {"introduced": "1.5.0", "fixed": "2.0.0"},
                        ],
                        "severity": sev,
                        "likelihood": 50,
                        "day": 3,
                    },
                ),
                201,
            )

        exps = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        for adv_id, _, offset in band_cases:
            e = exps[adv_id]
            assert e["opened_day"] == 3, e
            assert e["fix_by"] == 3 + offset, (adv_id, e)
            assert e["overdue"] is False, e

        # In-range version change (1.0.0 -> 1.1.0 on day 5) updates version, keeps opened_day & fix_by
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 5, "packages": [{"package": "libz", "version": "1.1.0"}]},
            ),
            200,
        )
        # Jump directly from range 1 (1.1.0) to range 2 (1.5.0) of the SAME advisory on day 6:
        # Rule 2 never stopped holding, so opened_day=3 and fix_by MUST remain unchanged!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 6, "packages": [{"package": "libz", "version": "1.5.0"}]},
            ),
            200,
        )
        # Deployment change (criticality 3 -> 5, windows change) MUST NOT change fix_by!
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 7, "criticality": 5, "windows": [1, 2]},
            ),
            200,
        )
        exps_after = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        for adv_id, _, offset in band_cases:
            e = exps_after[adv_id]
            assert e["version"] == "1.5.0", e
            assert e["opened_day"] == 3 and e["fix_by"] == 3 + offset, (adv_id, e)

        # Overdue boundary: S90 & S100 have fix_by = 3 + 7 = 10.
        # Advance highest accepted day to EXACTLY 10 (d == fix_by -> NOT overdue!).
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "3.1.0", "day": 10}),
            201,
        )
        exps_d10 = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        assert exps_d10["S100"]["overdue"] is False and exps_d10["S90"]["overdue"] is False, exps_d10
        sum_d10 = assert_status(callers["ops"].get("/summary"), 200).json()
        assert sum_d10["day"] == 10 and sum_d10["overdue"] == 0, sum_d10
        base_sev_sum = sum(sev for _, sev, _ in band_cases)
        # d1 criticality was changed to 5 on day 7!
        assert sum_d10["risk"] == 5 * base_sev_sum, (sum_d10, base_sev_sum)

        # Advance highest accepted day to 11 (d > fix_by -> S100 and S90 become overdue = 5x!)
        assert_status(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "3.2.0", "day": 11}),
            201,
        )
        exps_d11 = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        assert exps_d11["S100"]["overdue"] is True and exps_d11["S90"]["overdue"] is True
        assert exps_d11["S89"]["overdue"] is False
        sum_d11 = assert_status(callers["ops"].get("/summary"), 200).json()
        assert sum_d11["day"] == 11 and sum_d11["overdue"] == 2, sum_d11
        want_risk_d11 = 5 * ((100 + 90) * 5 + (base_sev_sum - 190))
        assert sum_d11["risk"] == want_risk_d11, (sum_d11, want_risk_d11)

        # Flag S100 exploited on day 11 -> exploited (10x) AND overdue (5x) = 50x!
        assert_status(_post(callers["feed"], "/advisories/S100/exploited", {"day": 11}), 200)
        sum_exp = assert_status(callers["ops"].get("/summary"), 200).json()
        want_risk_exp = 5 * (100 * 50 + 90 * 5 + (base_sev_sum - 190))
        assert sum_exp["exploited_open"] == 1 and sum_exp["overdue"] == 2, sum_exp
        assert sum_exp["risk"] == want_risk_exp, (sum_exp, want_risk_exp)

        # Close exposures on day 12 (upgrade to 2.0.0), then reopen on day 15 (downgrade to 1.0.0)
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 12, "packages": [{"package": "libz", "version": "2.0.0"}]},
            ),
            200,
        )
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        reopened = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        assert reopened["S100"]["opened_day"] == 15 and reopened["S100"]["fix_by"] == 22, reopened["S100"]
        assert reopened["S100"]["overdue"] is False and reopened["S100"]["exploited"] is True

        # Empty scan closes all exposures; re-adding opens new exposure with new opened_day
        assert_status(
            _post(callers["scanner"], "/deployments/d1/scans", {"day": 16, "packages": []}), 200
        )
        assert assert_status(callers["ops"].get("/exposures"), 200).json()["exposures"] == []
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 18, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )
        reopened2 = {
            e["advisory_id"]: e
            for e in assert_status(
                callers["ops"].get("/exposures", params={"deployment_id": "d1"}), 200
            ).json()["exposures"]
        }
        assert reopened2["S100"]["opened_day"] == 18 and reopened2["S100"]["fix_by"] == 25

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_token_rotation_and_caller_idempotency_scoping(
    base_url: str, latency_tracker: dict
) -> None:
    """Token rotation rules (§5) and caller-scoped idempotency across rotation (§12)."""
    _, _, fx = load_challenge_modules()
    fleet_body = fx.fleet()
    callers, all_clients = make_fleet_clients(base_url, fleet_body)
    try:
        # Invalid POST /tokens bodies -> 422
        for bad_body in (
            {"role": "ops", "token": "ops-new", "day": 0},
            {"role": "admin", "token": "adm-new", "day": 0},
            {"role": "feed", "team_id": "t1", "token": "both-new", "day": 0},
            {"token": "neither-new", "day": 0},
            {"role": "feed", "token": "", "day": 0},
            {"role": "feed", "token": 123, "day": 0},
        ):
            assert_error(
                _post(callers["ops"], "/tokens", bad_body),
                422,
                "validation_failed",
                f"bad /tokens body {bad_body}",
            )

        # Feed executes a request with key k-shared-across-rot before rotation
        rel_body = {"package": "libz", "version": "1.0.0", "day": 1}
        rel_resp = assert_status(
            _post(callers["feed"], "/releases", rel_body, "k-shared-across-rot"), 201
        ).json()

        # Different callers can use the exact same Idempotency-Key independently!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                "k-shared-across-rot",
            ),
            200,
        )
        assert_status(
            _post(
                callers["ops"],
                "/deployments/d1/changes",
                {"day": 1, "criticality": 4},
                "k-shared-across-rot",
            ),
            200,
        )

        # Rotate feed -> feed-v2
        rot_feed = assert_status(
            _post(callers["ops"], "/tokens", {"role": "feed", "token": "feed-v2", "day": 2}), 200
        ).json()
        assert fx.named(rot_feed, {"token": {"role": "feed", "day": 2}}) == {
            "token": {"role": "feed", "day": 2}
        }, rot_feed
        assert "token" not in rot_feed["token"], rot_feed
        assert "feed-v2" not in json.dumps(rot_feed), "response must not echo token value"

        # Old feed token is immediately 401
        assert_error(
            _post(callers["feed"], "/releases", {"package": "libz", "version": "1.1.0", "day": 2}),
            401,
            "unauthenticated",
        )

        feed_v2 = HttpClient(base_url, timeout=1.0, token="feed-v2")
        all_clients.append(feed_v2)

        # Replay pre-rotation key with NEW feed token -> exact 201 replay!
        replayed = assert_status(
            _post(feed_v2, "/releases", rel_body, "k-shared-across-rot"), 201
        ).json()
        assert replayed == rel_resp, (replayed, rel_resp)

        # Reusing pre-rotation key with DIFFERENT body under NEW feed token -> 409 reuse!
        assert_error(
            _post(
                feed_v2,
                "/releases",
                {"package": "libz", "version": "1.1.0", "day": 2},
                "k-shared-across-rot",
            ),
            409,
            "idempotency_key_reuse",
        )

        # Rotate scanner -> scanner-v2 and team t1 -> team-t1-v2
        rot_scan = assert_status(
            _post(callers["ops"], "/tokens", {"role": "scanner", "token": "scanner-v2", "day": 2}),
            200,
        ).json()
        assert fx.named(rot_scan, {"token": {"role": "scanner", "day": 2}}) == {
            "token": {"role": "scanner", "day": 2}
        }, rot_scan
        assert "scanner-v2" not in json.dumps(rot_scan)

        rot_t1 = assert_status(
            _post(callers["ops"], "/tokens", {"team_id": "t1", "token": "team-t1-v2", "day": 2}),
            200,
        ).json()
        assert fx.named(rot_t1, {"token": {"team_id": "t1", "day": 2}}) == {
            "token": {"team_id": "t1", "day": 2}
        }, rot_t1
        assert "team-t1-v2" not in json.dumps(rot_t1)

        # Old scanner & old team t1 tokens -> 401
        assert_error(
            _post(callers["scanner"], "/deployments/d1/scans", {"day": 2, "packages": []}),
            401,
            "unauthenticated",
        )
        assert_error(callers["team:t1"].get("/deployments/d1"), 401, "unauthenticated")

        scanner_v2 = HttpClient(base_url, timeout=1.0, token="scanner-v2")
        t1_v2 = HttpClient(base_url, timeout=1.0, token="team-t1-v2")
        all_clients.extend([scanner_v2, t1_v2])
        assert_status(
            _post(scanner_v2, "/deployments/d1/scans", {"day": 2, "packages": []}), 200
        )
        assert_status(t1_v2.get("/deployments/d1"), 200)

        # Token reuse checks: current token (feed-v2, ops_token) AND historically held token (old feed_token) -> 409 token_taken
        for taken_tok in (
            "feed-v2",
            fleet_body["ops_token"],
            fleet_body["feed_token"],
            fleet_body["scanner_token"],
            fleet_body["teams"][0]["token"],
        ):
            assert_error(
                _post(callers["ops"], "/tokens", {"role": "feed", "token": taken_tok, "day": 2}),
                409,
                "token_taken",
                f"reusing held or historical token {taken_tok}",
            )

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_deployments_scans_changes_advisories_and_pagination(
    base_url: str, latency_tracker: dict
) -> None:
    """Scans ordering/errors, deployment changes, advisory GET, exposures pagination & isolation."""
    reset_body = {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d2", "team_id": "t1", "criticality": 3, "windows": [0]},
            {"deployment_id": "d10", "team_id": "t1", "criticality": 2, "windows": [1]},
            {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [2]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scanner",
        "ops_token": "tok-ops",
    }
    callers, all_clients = make_fleet_clients(base_url, reset_body)
    try:
        # Before first scan: packages=[], last_scan_day=null
        d2_init = assert_status(callers["ops"].get("/deployments/d2"), 200).json()["deployment"]
        assert d2_init["packages"] == [] and d2_init["last_scan_day"] is None, d2_init

        # Release packages
        for pkg in ("pkg-b", "pkg-a", "pkg-c"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": pkg, "version": "1.0.0", "day": 0}),
                201,
            )
            assert_status(
                _post(callers["feed"], "/releases", {"package": pkg, "version": "2.0.0", "day": 0}),
                201,
            )

        # Duplicate package in scan -> 422
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {
                    "day": 0,
                    "packages": [
                        {"package": "pkg-a", "version": "1.0.0"},
                        {"package": "pkg-a", "version": "2.0.0"},
                    ],
                },
            ),
            422,
            "validation_failed",
            "duplicate package in scan",
        )
        # Unreleased version in scan -> 409 unknown_release
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 0, "packages": [{"package": "pkg-a", "version": "9.9.9"}]},
            ),
            409,
            "unknown_release",
        )

        # Submit packages OUT OF ORDER -> response & GET must return sorted package order!
        scan_resp = assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {
                    "day": 0,
                    "packages": [
                        {"package": "pkg-c", "version": "1.0.0"},
                        {"package": "pkg-a", "version": "1.0.0"},
                        {"package": "pkg-b", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        ).json()["deployment"]
        assert [p["package"] for p in scan_resp["packages"]] == ["pkg-a", "pkg-b", "pkg-c"], scan_resp
        assert scan_resp["last_scan_day"] == 0

        # Scan d10 and d3 too
        for dep in ("d10", "d3"):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/{dep}/scans",
                    {
                        "day": 0,
                        "packages": [
                            {"package": "pkg-a", "version": "1.0.0"},
                            {"package": "pkg-b", "version": "1.0.0"},
                        ],
                    },
                ),
                200,
            )

        # Publish advisories A2 and A10 to test ASCII string ordering ("A10" < "A2", "d10" < "d2" < "d3")
        for adv_id, pkg in (("A2", "pkg-a"), ("A10", "pkg-b")):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": adv_id,
                        "package": pkg,
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                201,
            )

        # GET /advisories/{id} and already_exploited
        adv_get = assert_status(callers["ops"].get("/advisories/A2"), 200).json()["advisory"]
        assert adv_get["published_day"] == 0 and adv_get["exploited_day"] is None, adv_get
        assert_status(_post(callers["feed"], "/advisories/A2/exploited", {"day": 1}), 200)
        assert_error(
            _post(callers["feed"], "/advisories/A2/exploited", {"day": 1}),
            409,
            "already_exploited",
        )
        adv_get2 = assert_status(callers["ops"].get("/advisories/A2"), 200).json()["advisory"]
        assert adv_get2["exploited_day"] == 1

        # Exact ASCII order: (d10, A10), (d10, A2), (d2, A10), (d2, A2), (d3, A10), (d3, A2)
        want_order = [
            ("d10", "A10"),
            ("d10", "A2"),
            ("d2", "A10"),
            ("d2", "A2"),
            ("d3", "A10"),
            ("d3", "A2"),
        ]
        full = assert_status(callers["ops"].get("/exposures"), 200).json()
        assert full["has_more"] is False
        assert [(e["deployment_id"], e["advisory_id"]) for e in full["exposures"]] == want_order

        # Paginate with limit=2 (exact multiple of 6 -> last page MUST have has_more=False!)
        collected = []
        after = None
        pages = 0
        while True:
            params = {"limit": 2}
            if after is not None:
                params["after"] = after
            page = assert_status(callers["ops"].get("/exposures", params=params), 200).json()
            pages += 1
            collected.extend((e["deployment_id"], e["advisory_id"]) for e in page["exposures"])
            if not page["has_more"]:
                break
            after = f"{page['exposures'][-1]['deployment_id']}/{page['exposures'][-1]['advisory_id']}"
            assert pages <= 5, "pagination failed to terminate"
        assert pages == 3 and collected == want_order, (pages, collected)

        # Non-existent synthetic cursor works (strictly greater pairs)
        after_synth = assert_status(
            callers["ops"].get("/exposures", params={"after": "d2/A15"}), 200
        ).json()
        assert [(e["deployment_id"], e["advisory_id"]) for e in after_synth["exposures"]] == [
            ("d2", "A2"),
            ("d3", "A10"),
            ("d3", "A2"),
        ]

        # Invalid limit & after query params -> 422
        for bad_params in (
            {"limit": 0},
            {"limit": -1},
            {"limit": 501},
            {"limit": "abc"},
            {"limit": ""},
            {"after": "d2"},
            {"after": "d2/A2/extra"},
            {"after": "d2/"},
            {"after": "/A2"},
            {"after": "bad id/A2"},
        ):
            assert_error(
                callers["ops"].get("/exposures", params=bad_params),
                422,
                "validation_failed",
                f"invalid query params {bad_params}",
            )

        # Team isolation on GET /exposures & deployment_id filter
        t1_exps = assert_status(callers["team:t1"].get("/exposures"), 200).json()
        assert [(e["deployment_id"], e["advisory_id"]) for e in t1_exps["exposures"]] == [
            ("d10", "A10"),
            ("d10", "A2"),
            ("d2", "A10"),
            ("d2", "A2"),
        ]
        t1_d2 = assert_status(
            callers["team:t1"].get("/exposures", params={"deployment_id": "d2"}), 200
        ).json()
        assert [(e["deployment_id"], e["advisory_id"]) for e in t1_d2["exposures"]] == [
            ("d2", "A10"),
            ("d2", "A2"),
        ]
        assert_error(
            callers["team:t1"].get("/exposures", params={"deployment_id": "d3"}),
            404,
            "not_found",
            "team t1 filtering by t2's deployment",
        )
        assert_error(
            callers["ops"].get("/exposures", params={"deployment_id": "no-such"}),
            404,
            "not_found",
            "ops filtering by unknown deployment",
        )

        # Deployment changes validation & window effect on plan
        assert_error(
            _post(callers["ops"], "/deployments/d2/changes", {"day": 2}),
            422,
            "validation_failed",
            "change with neither criticality nor windows",
        )
        # Change d2 windows from [0] to [3] on day 2; d3 has window [2]
        assert_status(
            _post(callers["ops"], "/deployments/d2/changes", {"day": 2, "windows": [3]}), 200
        )
        # Plan on day 3 (3 % 7 == 3): ONLY d2 is windowed now (d10=[1], d3=[2])
        plan_d3 = assert_status(
            _post(callers["ops"], "/plans", {"day": 3, "slots": 10}), 201
        ).json()["plan"]
        assert plan_d3["upgrades"], "d2 must be upgraded on its new window day 3"
        assert all(u["deployment_id"] == "d2" for u in plan_d3["upgrades"]), plan_d3
        assert {"pkg-a", "pkg-b"} <= {u["package"] for u in plan_d3["upgrades"]}, plan_d3

        # Default limit=100 pagination test (create 105 exposures on d2)
        for i in range(105):
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": f"BULK-{i:03}",
                        "package": "pkg-c",
                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                        "severity": 10,
                        "likelihood": 1,
                        "day": 3,
                    },
                ),
                201,
            )
        p1 = assert_status(
            callers["ops"].get("/exposures", params={"deployment_id": "d2"}), 200
        ).json()
        assert len(p1["exposures"]) == 100 and p1["has_more"] is True, (
            len(p1["exposures"]),
            p1["has_more"],
        )
        cursor = f"{p1['exposures'][-1]['deployment_id']}/{p1['exposures'][-1]['advisory_id']}"
        p2 = assert_status(
            callers["ops"].get("/exposures", params={"deployment_id": "d2", "after": cursor}), 200
        ).json()
        # d2 has 2 earlier (A10, A2) + 105 BULK = 107 total -> p2 has 7 rows, has_more=False
        assert len(p2["exposures"]) == 7 and p2["has_more"] is False, (
            len(p2["exposures"]),
            p2["has_more"],
        )

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_plan_rules_and_slot_boundaries(base_url: str, latency_tracker: dict) -> None:
    """§1 Rules 1, 3, 4 and §10 plan slot boundaries & already_planned."""
    _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Invalid slots
        for bad_slots in (-1, 1001):
            assert_error(
                _post(callers["ops"], "/plans", {"day": 0, "slots": bad_slots}),
                422,
                "validation_failed",
            )

        # Releases: libz 1.0.0, 1.2.0; libq 1.0.0 ONLY (no fix available!)
        for pkg, ver in (("libz", "1.0.0"), ("libz", "1.2.0"), ("libq", "1.0.0")):
            assert_status(
                _post(callers["feed"], "/releases", {"package": pkg, "version": ver, "day": 0}),
                201,
            )
        # Two advisories on libz (both fixed by 1.2.0), one on libq (unfixable)
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AZ1",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AZ2",
                    "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 60,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AQ1",
                    "package": "libq",
                    "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 95,
                    "likelihood": 500,
                    "day": 0,
                },
            ),
            201,
        )
        # d1 (windows=[0]) runs libz 1.0.0 and libq 1.0.0; d2 (windows=[0,3]) runs libz 1.0.0
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 0,
                    "packages": [
                        {"package": "libq", "version": "1.0.0"},
                        {"package": "libz", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # Day 0: slots=0 -> empty upgrades
        p0 = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 0}), 201).json()[
            "plan"
        ]
        assert p0 == {"day": 0, "slots": 0, "upgrades": []}, p0
        # Second plan for day 0 -> 409 already_planned
        assert_error(
            _post(callers["ops"], "/plans", {"day": 0, "slots": 1}),
            409,
            "already_planned",
        )

        # Day 3: ONLY d2 (windows=[0,3]) and d3 (windows=0..6, runs nothing) are windowed!
        # d1 (windows=[0]) is NOT windowed on day 3.
        # Asking for slots=1000 MUST upgrade ONLY (d2, libz -> 1.2.0) once (at most 1 per (dep,pkg))
        p3 = assert_status(_post(callers["ops"], "/plans", {"day": 3, "slots": 1000}), 201).json()[
            "plan"
        ]
        assert p3["day"] == 3 and p3["slots"] == 1000
        assert p3["upgrades"] == [
            {"deployment_id": "d2", "package": "libz", "version": "1.2.0"}
        ], p3

        # Day 7 (7 % 7 == 0): d1 and d2 windowed. Both still run 1.0.0 (Rule 1: plan did not mutate).
        # Must upgrade both (d1, libz) and (d2, libz) to 1.2.0, and NEVER touch libq (no newer release).
        p7 = assert_status(_post(callers["ops"], "/plans", {"day": 7, "slots": 10}), 201).json()[
            "plan"
        ]
        pairs = {(u["deployment_id"], u["package"]): u["version"] for u in p7["upgrades"]}
        assert len(pairs) == len(p7["upgrades"]), "duplicate (deployment, package) in plan"
        assert pairs == {("d1", "libz"): "1.2.0", ("d2", "libz"): "1.2.0"}, p7

        _record_many(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


CONTRACT_TESTS = [
    ("contract/01_precedence_and_idempotency_matrix", test_precedence_matrix_and_idempotency_consumption),
    ("contract/02_strict_body_extra_fields_types_reset", test_strict_body_extra_fields_types_and_reset_atomicity),
    ("contract/03_versions_names_and_range_boundaries", test_versions_names_and_range_boundaries),
    ("contract/04_exposures_fix_by_bands_and_overdue", test_exposures_fix_by_severity_bands_and_overdue),
    ("contract/05_token_rotation_and_caller_idempotency", test_token_rotation_and_caller_idempotency_scoping),
    ("contract/06_deployments_scans_changes_pagination", test_deployments_scans_changes_advisories_and_pagination),
    ("contract/07_plan_rules_and_slot_boundaries", test_plan_rules_and_slot_boundaries),
]
