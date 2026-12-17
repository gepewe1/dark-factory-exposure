"""Exhaustive Stage 2 contract & edge-case tests: ecosystems, versions, yanks, freezes, slots."""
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


def test_s2_contract_01_ecosystem_grammars_order_and_ranges(
    base_url: str, latency_tracker: dict
) -> None:
    """All 4 ecosystem version grammars, 64-char/ASCII limits, strict order, and range checks."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Invalid ecosystem values on /releases, /advisories, /scans, /yanks, /exposures
        for bad_eco in ("pip", "", None, 123, "WREN", "Plain", True):
            assert_error(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
                ),
                422,
                "validation_failed",
                f"/releases bad ecosystem {bad_eco!r}",
            )
            assert_error(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": "BAD-ECO",
                        "ecosystem": bad_eco,
                        "package": "libz",
                        "ranges": [{"introduced": None, "fixed": None}],
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                422,
                "validation_failed",
                f"/advisories bad ecosystem {bad_eco!r}",
            )
            assert_error(
                _post(
                    callers["scanner"],
                    "/deployments/d1/scans",
                    {
                        "day": 0,
                        "packages": [{"ecosystem": bad_eco, "package": "libz", "version": "1.0.0"}],
                    },
                ),
                422,
                "validation_failed",
                f"/scans bad ecosystem {bad_eco!r}",
            )
            assert_error(
                _post(
                    callers["feed"],
                    "/yanks",
                    {"ecosystem": bad_eco, "package": "libz", "version": "1.0.0", "day": 0},
                ),
                422,
                "validation_failed",
                f"/yanks bad ecosystem {bad_eco!r}",
            )

        for bad_q in ("pip", "", "WREN", "plain,wren"):
            assert_error(
                callers["ops"].get("/exposures", params={"ecosystem": bad_q}),
                422,
                "validation_failed",
                f"/exposures bad ecosystem query {bad_q!r}",
            )

        # 64-char limit (64 valid, 65 invalid) and non-ASCII rejected
        wren_64 = "1.0.0-" + ("a" * 58)
        wren_65 = "1.0.0-" + ("a" * 59)
        assert len(wren_64) == 64 and len(wren_65) == 65
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "lenpkg", "version": wren_64, "day": 0},
            ),
            201,
            "64-char wren version valid",
        )
        assert_error(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "lenpkg", "version": wren_65, "day": 0},
            ),
            422,
            "validation_failed",
            "65-char wren version invalid",
        )
        for eco, bad_ascii in (
            ("plain", "１.0.0"),
            ("wren", "1.0.0-α"),
            ("heron", "1.0.post１"),
            ("crane", "1.0~α"),
        ):
            assert_error(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": "asciipkg", "version": bad_ascii, "day": 0},
                ),
                422,
                "validation_failed",
                f"non-ASCII rejected in {eco}",
            )

        # --- Invalid grammar checks per ecosystem ---
        invalid_versions = {
            "wren": [
                "1.0",
                "01.0.0",
                "1.0.0-",
                "1.0.0+",
                "1.0.0-01",          # numeric pre-release leading zero
                "1.0.0-1000000000",  # numeric pre-release 10 digits
                "1.0.0-a..b",
                "1.0.0+a..b",
                "1.0.0-a_b",
                "1.0.0+a_b",
                "1.0.0+b1+b2",
            ],
            "heron": [
                "1.2.3.4.5.6",       # 6 release numbers
                "01!1.0",            # leading zero epoch
                "1.01",              # leading zero component
                "1.0a01",            # leading zero suffix
                "1.0a",              # missing suffix number
                "1.0.a1",            # dot before a/b/rc
                "1.0post1",          # missing dot before post
                "1.0dev0",           # missing dot before dev
                "1.0a1.post1",       # two suffixes
                "1!",                # missing release
                "1.0.0.0.0-1",       # invalid char
            ],
            "crane": [
                "a1.0",              # upstream must start with digit
                "~1.0",              # upstream must start with digit
                "01:1.0",            # leading zero epoch
                "1.1234567890-1",    # 10-digit run in upstream
                "1.0-1234567890",    # 10-digit run in revision
                "1.0-",              # empty revision
                "1.0-1-2",           # two hyphens
                "1.0_1",             # underscore forbidden
                "1.0:2",             # colon in upstream
                "1." + ("a" * 63),   # 65 chars
            ],
        }
        for eco, bad_list in invalid_versions.items():
            for bad_v in bad_list:
                assert_error(
                    _post(
                        callers["feed"],
                        "/releases",
                        {"ecosystem": eco, "package": "badgram", "version": bad_v, "day": 0},
                    ),
                    422,
                    "validation_failed",
                    f"{eco} invalid version {bad_v!r}",
                )

        # Valid tricky spellings: wren alphanumeric with leading zero (01a) & build with leading zero (+001)
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "tricky", "version": "1.0.0-01a+001", "day": 0},
            ),
            201,
        )
        # Valid 5-component heron
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "heron", "package": "tricky", "version": "1.2.3.4.5", "day": 0},
            ),
            201,
        )

        # --- Strict ascending order chains verified via advisory ranges [v[i], v[i+1]) ---
        # CRITICAL wren rule: numeric pre-release is NEWER than alphanumeric (alpha < 0 < 1)!
        chains = {
            "wren": [
                "1.0.0-alpha",
                "1.0.0-alpha.beta",
                "1.0.0-alpha.1",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0-0",
                "1.0.0-1",
                "1.0.0-10",
                "1.0.0",
            ],
            "heron": [
                "1.0.dev0",
                "1.0.dev1",
                "1.0a0",
                "1.0b0",
                "1.0rc0",
                "1.0rc1",
                "1.0",
                "1.0.post0",
                "1.0.post1",
                "1.0.1",
                "1!0",
            ],
            "crane": [
                "1.0~~",
                "1.0~",
                "1.0~rc1",
                "1.0",
                "1.0-1",
                "1.0-2",
                "1.0-10",
                "1.0A",
                "1.0Z",
                "1.0a",
                "1.0z",
                "1.0.a",
                "1.0+a",
                "1:0.1-1",
            ],
        }
        for eco, chain in chains.items():
            for i in range(len(chain) - 1):
                lo, hi = chain[i], chain[i + 1]
                # Valid range [lo, hi) MUST succeed (proves lo < hi)
                assert_status(
                    _post(
                        callers["feed"],
                        "/advisories",
                        {
                            "advisory_id": f"ORD-{eco}-{i}",
                            "ecosystem": eco,
                            "package": "ordpkg",
                            "ranges": [{"introduced": lo, "fixed": hi}],
                            "severity": 50,
                            "likelihood": 10,
                            "day": 0,
                        },
                    ),
                    201,
                    f"{eco} order {lo} < {hi}",
                )
                # Reversed range [hi, lo) MUST fail 422 (proves not hi < lo)
                assert_error(
                    _post(
                        callers["feed"],
                        "/advisories",
                        {
                            "advisory_id": f"REV-{eco}-{i}",
                            "ecosystem": eco,
                            "package": "ordpkg",
                            "ranges": [{"introduced": hi, "fixed": lo}],
                            "severity": 50,
                            "likelihood": 10,
                            "day": 0,
                        },
                    ),
                    422,
                    "validation_failed",
                    f"{eco} reversed range {hi} >= {lo}",
                )

        # Cross-spelling equality in range bounds MUST be rejected with 422 (introduced == fixed)
        equal_ranges = [
            ("wren", "1.0.0+a", "1.0.0+b"),
            ("wren", "1.0.0-rc.1+x", "1.0.0-rc.1"),
            ("heron", "2.0", "2.0.0"),
            ("heron", "0!2.0", "2.0.0.0.0"),
            ("heron", "1.0rc1", "0!1.0.0rc1"),
            ("crane", "1.0", "0:1.0"),
            ("crane", "1.0-0", "01.0-00"),
        ]
        for idx, (eco, a, b) in enumerate(equal_ranges):
            assert_error(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": f"EQ-{idx}",
                        "ecosystem": eco,
                        "package": "eqpkg",
                        "ranges": [{"introduced": a, "fixed": b}],
                        "severity": 50,
                        "likelihood": 10,
                        "day": 0,
                    },
                ),
                422,
                "validation_failed",
                f"{eco} equal range {a} == {b}",
            )

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_contract_02_equivalence_spellings_and_ecosystem_filter(
    base_url: str, latency_tracker: dict
) -> None:
    """Same-version release 409, scan spelling preserved, plan uses release spelling, exposures filter."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Release one version per ecosystem with canonical spelling
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "wren", "package": "libx", "version": "1.0.0+orig", "day": 0},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "heron", "package": "libx", "version": "2.0", "day": 0},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "heron", "package": "libx", "version": "3.0", "day": 0},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "crane", "package": "libx", "version": "1.0-0", "day": 0},
            ),
            201,
        )
        assert_status(
            _post(
                callers["feed"],
                "/releases",
                {"ecosystem": "plain", "package": "libx", "version": "1.0.0", "day": 0},
            ),
            201,
        )

        # Duplicate releases in OTHER spellings -> 409 already_released
        for eco, alt in (
            ("wren", "1.0.0+other"),
            ("wren", "1.0.0"),
            ("heron", "2.0.0"),
            ("heron", "0!2"),
            ("crane", "0:1.0"),
            ("crane", "01.0-00"),
        ):
            assert_error(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": "libx", "version": alt, "day": 0},
                ),
                409,
                "already_released",
                f"{eco} alternate spelling {alt}",
            )

        # Duplicate (ecosystem, package) in scan -> 422
        assert_error(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "heron", "package": "libx", "version": "2.0"},
                        {"ecosystem": "heron", "package": "libx", "version": "3.0"},
                    ],
                },
            ),
            422,
            "validation_failed",
            "duplicate (ecosystem, package) in scan",
        )

        # Scan d1 with SAME package name across all 4 ecosystems (out of order!) using alternate spellings
        scan_resp = assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "wren", "package": "libx", "version": "1.0.0+scan"},
                        {"package": "libx", "version": "1.0.0"},  # omitted -> plain
                        {"ecosystem": "heron", "package": "libx", "version": "0!2.0.0"},
                        {"ecosystem": "crane", "package": "libx", "version": "0:01.0"},
                    ],
                },
            ),
            200,
        ).json()["deployment"]

        # Must be sorted by (ecosystem, package): crane < heron < plain < wren, preserving scan spellings!
        assert scan_resp["packages"] == [
            {"ecosystem": "crane", "package": "libx", "version": "0:01.0"},
            {"ecosystem": "heron", "package": "libx", "version": "0!2.0.0"},
            {"ecosystem": "plain", "package": "libx", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libx", "version": "1.0.0+scan"},
        ], scan_resp["packages"]

        # Advisories across all 4 ecosystems
        advs = [
            ("A-CRANE", "crane", [{"introduced": "1.0", "fixed": "2.0"}]),
            ("A-HERON", "heron", [{"introduced": "2.0.0", "fixed": "3.0.0"}]),
            ("A-PLAIN", "plain", [{"introduced": "1.0.0", "fixed": "2.0.0"}]),
            ("A-WREN", "wren", [{"introduced": "1.0.0+adv", "fixed": "2.0.0"}]),
        ]
        for adv_id, eco, ranges in advs:
            assert_status(
                _post(
                    callers["feed"],
                    "/advisories",
                    {
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": "libx",
                        "ranges": ranges,
                        "severity": 60,
                        "likelihood": 100,
                        "day": 0,
                    },
                ),
                201,
            )

        # Verify exposures preserve scan spellings and filter cleanly by ?ecosystem=
        for eco, want_adv, want_ver in (
            ("crane", "A-CRANE", "0:01.0"),
            ("heron", "A-HERON", "0!2.0.0"),
            ("plain", "A-PLAIN", "1.0.0"),
            ("wren", "A-WREN", "1.0.0+scan"),
        ):
            rows = assert_status(
                callers["ops"].get("/exposures", params={"ecosystem": eco}), 200
            ).json()["exposures"]
            assert len(rows) == 1 and rows[0]["advisory_id"] == want_adv, (eco, rows)
            assert rows[0]["ecosystem"] == eco and rows[0]["version"] == want_ver, (eco, rows)

        # Team t1 sees its own filtered exposures; team t2 sees empty list for crane; t2 + d1 -> 404
        assert len(
            assert_status(
                callers["team:t1"].get("/exposures", params={"ecosystem": "heron"}), 200
            ).json()["exposures"]
        ) == 1
        assert (
            assert_status(
                callers["team:t2"].get("/exposures", params={"ecosystem": "heron"}), 200
            ).json()["exposures"]
            == []
        )
        assert_error(
            callers["team:t2"].get(
                "/exposures", params={"deployment_id": "d1", "ecosystem": "heron"}
            ),
            404,
            "not_found",
        )

        # Plan upgrade MUST name the original release spelling ("3.0", NOT "3.0.0" from advisory range)
        plan = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 5}), 201).json()[
            "plan"
        ]
        assert plan["upgrades"] == [
            {"deployment_id": "d1", "ecosystem": "heron", "package": "libx", "version": "3.0"}
        ], plan

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_contract_03_yanks_precedence_spellings_and_planning(
    base_url: str, latency_tracker: dict
) -> None:
    """POST /yanks auth/validation/precedence/idempotency, original spelling return, scan allowed, plan blocked."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Seed releases (day 5)
        for eco, pkg, ver in (
            ("plain", "libp", "1.0.0"),
            ("plain", "libp", "1.1.0"),
            ("heron", "libh", "1.0"),
            ("heron", "libh", "2.0"),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 5},
                ),
                201,
            )

        # Step 1 (401) & Step 2 (403) do NOT consume key
        assert_error(
            callers["anon"].post("/yanks", raw_body=b"{bad", idempotency_key="k-yank-pre"),
            401,
            "unauthenticated",
        )
        for role in ("ops", "scanner", "team:t1"):
            assert_error(
                callers[role].post("/yanks", raw_body=b"{bad", idempotency_key="k-yank-pre"),
                403,
                "forbidden",
                f"{role} cannot yank",
            )
        # Step 4 (422: missing key, bad version, extra field, bool day) beats stale_time & does NOT consume key
        assert_error(
            callers["feed"].post(
                "/yanks", json={"package": "libp", "version": "1.1.0", "day": 0}
            ),
            422,
            "validation_failed",
            "missing Idempotency-Key on /yanks",
        )
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"package": "libp", "version": "1.1.0", "day": 0, "extra": 1},
                "k-yank-pre",
            ),
            422,
            "validation_failed",
            "extra field on /yanks",
        )
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"package": "libp", "version": "1.1.0", "day": True},
                "k-yank-pre",
            ),
            422,
            "validation_failed",
            "bool day on /yanks",
        )

        # Step 6 stale_time beats Step 7 unknown_release
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"package": "libp", "version": "9.9.9", "day": 4},
            ),
            409,
            "stale_time",
            "stale_time beats unknown_release on /yanks",
        )

        # Step 7 unknown_release caches and replays
        unk_body = {"package": "libp", "version": "9.9.9", "day": 5}
        r_unk1 = assert_error(
            _post(callers["feed"], "/yanks", unk_body, "k-yank-unk"), 409, "unknown_release"
        )
        r_unk2 = assert_error(
            _post(callers["feed"], "/yanks", unk_body, "k-yank-unk"), 409, "unknown_release"
        )
        assert r_unk1 == r_unk2
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"package": "libp", "version": "1.1.0", "day": 5},
                "k-yank-unk",
            ),
            409,
            "idempotency_key_reuse",
        )

        # Omitted ecosystem defaults to plain; key k-yank-pre must STILL be unused!
        yank_plain = assert_status(
            _post(
                callers["feed"],
                "/yanks",
                {"package": "libp", "version": "1.1.0", "day": 5},
                "k-yank-pre",
            ),
            200,
        ).json()
        assert yank_plain == {
            "yank": {"ecosystem": "plain", "package": "libp", "version": "1.1.0", "day": 5}
        }, yank_plain

        # Yanking heron 2.0 via alternate spelling "2.0.0" returns original release spelling "2.0"!
        yank_heron_body = {"ecosystem": "heron", "package": "libh", "version": "2.0.0", "day": 5}
        yank_heron = assert_status(
            _post(callers["feed"], "/yanks", yank_heron_body, "k-yank-heron"), 200
        ).json()
        assert yank_heron == {
            "yank": {"ecosystem": "heron", "package": "libh", "version": "2.0", "day": 5}
        }, yank_heron

        # Second yank of heron 2.0 in third spelling "0!2" -> 409 already_yanked
        assert_error(
            _post(
                callers["feed"],
                "/yanks",
                {"ecosystem": "heron", "package": "libh", "version": "0!2", "day": 5},
            ),
            409,
            "already_yanked",
        )

        # Advance day to 7; replay k-yank-heron beats stale_time and already_yanked!
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AH1",
                    "ecosystem": "heron",
                    "package": "libh",
                    "ranges": [{"introduced": "1.0", "fixed": "2.0"}],
                    "severity": 80,
                    "likelihood": 100,
                    "day": 7,
                },
            ),
            201,
        )
        assert (
            assert_status(
                _post(callers["feed"], "/yanks", yank_heron_body, "k-yank-heron"), 200
            ).json()
            == yank_heron
        )

        # Scan MAY still report a yanked release (heron 2.0.0) -> 200!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d2/scans",
                {"day": 7, "packages": [{"ecosystem": "heron", "package": "libh", "version": "2.0.0"}]},
            ),
            200,
        )
        # Scan d1 running vulnerable 1.0: only newer version 2.0 is yanked -> plan MUST NOT upgrade!
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {"day": 7, "packages": [{"ecosystem": "heron", "package": "libh", "version": "1.0"}]},
            ),
            200,
        )
        p7 = assert_status(_post(callers["ops"], "/plans", {"day": 7, "slots": 5}), 201).json()[
            "plan"
        ]
        assert p7["upgrades"] == [], f"yanked release must never be planned: {p7}"

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_contract_04_freezes_precedence_overlap_and_planning(
    base_url: str, latency_tracker: dict
) -> None:
    """POST /freezes auth, day<=from<=until, 7-step precedence, overlapping freezes, planning block."""
    _, _, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet())
    try:
        # Seed release, advisory, scan d3 (windows=0..6) on day 5
        for ver in ("1.0.0", "1.1.0"):
            assert_status(
                _post(callers["feed"], "/releases", {"package": "libz", "version": ver, "day": 5}),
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
                    "severity": 80,
                    "likelihood": 100,
                    "day": 5,
                },
            ),
            201,
        )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d3/scans",
                {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
            ),
            200,
        )

        # Step 1 (401) & Step 2 (403 for feed/scanner) do NOT consume key
        assert_error(
            callers["anon"].post("/freezes", raw_body=b"{bad", idempotency_key="k-frz-pre"),
            401,
            "unauthenticated",
        )
        for role in ("feed", "scanner"):
            assert_error(
                callers[role].post("/freezes", raw_body=b"{bad", idempotency_key="k-frz-pre"),
                403,
                "forbidden",
                f"{role} cannot create freeze",
            )

        # Step 4 (422) beats stale_time & unknown deployment_id, and does NOT consume key
        bad_freezes = [
            {"deployment_id": "no-such", "from": 4, "until": 6, "day": 5},    # from < day
            {"deployment_id": "no-such", "from": 7, "until": 6, "day": 5},    # until < from
            {"deployment_id": "d3", "from": True, "until": 6, "day": 5},      # bool
            {"deployment_id": "d3", "from": 5, "until": 6, "day": 5, "x": 1}, # extra field
        ]
        for body in bad_freezes:
            assert_error(
                _post(callers["ops"], "/freezes", body, "k-frz-pre"),
                422,
                "validation_failed",
                f"invalid freeze {body}",
            )
        assert_error(
            callers["ops"].post(
                "/freezes", json={"deployment_id": "d3", "from": 5, "until": 6, "day": 5}
            ),
            422,
            "validation_failed",
            "missing Idempotency-Key on /freezes",
        )

        # Step 6 stale_time beats Step 7 unknown / other-team deployment_id!
        assert_error(
            _post(
                callers["team:t2"],
                "/freezes",
                {"deployment_id": "d3", "from": 4, "until": 5, "day": 4},
            ),
            409,
            "stale_time",
            "stale_time beats other-team 404 in /freezes body",
        )
        assert_error(
            _post(
                callers["ops"],
                "/freezes",
                {"deployment_id": "no-such", "from": 4, "until": 5, "day": 4},
            ),
            409,
            "stale_time",
            "stale_time beats unknown deployment 404 in /freezes body",
        )

        # Step 7: team t2 freezing t1's deployment d3 -> 404 (NOT 403!) and IS cached/replayed!
        other_body = {"deployment_id": "d3", "from": 5, "until": 6, "day": 5}
        f404_1 = assert_error(
            _post(callers["team:t2"], "/freezes", other_body, "k-frz-404"), 404, "not_found"
        )
        f404_2 = assert_error(
            _post(callers["team:t2"], "/freezes", other_body, "k-frz-404"), 404, "not_found"
        )
        assert f404_1 == f404_2
        assert_error(
            _post(
                callers["team:t2"],
                "/freezes",
                {"deployment_id": "d2", "from": 5, "until": 6, "day": 5},
                "k-frz-404",
            ),
            409,
            "idempotency_key_reuse",
        )
        # ops freezing unknown deployment -> 404
        assert_error(
            _post(
                callers["ops"],
                "/freezes",
                {"deployment_id": "no-such", "from": 5, "until": 6, "day": 5},
            ),
            404,
            "not_found",
        )

        # Overlapping freezes on d3 (owned by t1):
        # (1) Single-day boundary day==from==until (day 5) by ops using k-frz-pre (proves 422 didn't consume it)
        frz1_body = {"deployment_id": "d3", "from": 5, "until": 5, "day": 5}
        frz1 = assert_status(
            _post(callers["ops"], "/freezes", frz1_body, "k-frz-pre"), 201
        ).json()
        assert frz1 == {"freeze": frz1_body}, frz1

        # (2) Team t1 freezes d3 for [6, 7] and ops freezes d3 for [7, 8] -> union is {5, 6, 7, 8}
        assert_status(
            _post(
                callers["team:t1"],
                "/freezes",
                {"deployment_id": "d3", "from": 6, "until": 7, "day": 5},
            ),
            201,
        )
        assert_status(
            _post(
                callers["ops"],
                "/freezes",
                {"deployment_id": "d3", "from": 7, "until": 8, "day": 5},
            ),
            201,
        )

        # Days 5, 6, 7, 8: d3 is frozen -> plans MUST have zero upgrades despite windows=0..6
        for d in (5, 6, 7, 8):
            p = assert_status(_post(callers["ops"], "/plans", {"day": d, "slots": 5}), 201).json()[
                "plan"
            ]
            assert p["upgrades"] == [], f"d3 is frozen on day {d}: {p}"

        # Day 9: freeze ended -> d3 MUST be upgraded!
        p9 = assert_status(_post(callers["ops"], "/plans", {"day": 9, "slots": 5}), 201).json()[
            "plan"
        ]
        assert len(p9["upgrades"]) == 1 and p9["upgrades"][0]["deployment_id"] == "d3", p9

        # Replay day-5 freeze key k-frz-pre on day 9 -> exact 201 replay (beats stale_time!)
        assert (
            assert_status(_post(callers["ops"], "/freezes", frz1_body, "k-frz-pre"), 201).json()
            == frz1
        )

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


def test_s2_contract_05_shared_slots_and_rule34_boundaries(
    base_url: str, latency_tracker: dict
) -> None:
    """Shared slots for wren/heron/crane vs 1-slot-each for plain, Rule 3 & Rule 4 boundaries."""
    _, sim2, _, fx = load_challenge_modules()
    callers, all_clients = make_fleet_clients(base_url, fx.fleet(deployments=4, teams=2))
    try:
        # All 4 deployments: d1=[0], d2=[0,3], d3=[0..6], d4=[0] -> all windowed on day 0!
        # Release crane libq 1.0-1, 1.0-2; plain libp 1.0.0, 1.0.1
        for eco, pkg, ver in (
            ("crane", "libq", "1.0-1"),
            ("crane", "libq", "1.0-2"),
            ("plain", "libp", "1.0.0"),
            ("plain", "libp", "1.0.1"),
        ):
            assert_status(
                _post(
                    callers["feed"],
                    "/releases",
                    {"ecosystem": eco, "package": pkg, "version": ver, "day": 0},
                ),
                201,
            )
        assert_status(
            _post(
                callers["feed"],
                "/advisories",
                {
                    "advisory_id": "AC",
                    "ecosystem": "crane",
                    "package": "libq",
                    "ranges": [{"introduced": "1.0-1", "fixed": "1.0-2"}],
                    "severity": 70,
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
                    "advisory_id": "AP",
                    "ecosystem": "plain",
                    "package": "libp",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.0.1"}],
                    "severity": 95,
                    "likelihood": 100,
                    "day": 0,
                },
            ),
            201,
        )

        # d1, d2, d3 run crane libq 1.0-1; d1 and d4 run plain libp 1.0.0
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d1/scans",
                {
                    "day": 0,
                    "packages": [
                        {"ecosystem": "crane", "package": "libq", "version": "1.0-1"},
                        {"ecosystem": "plain", "package": "libp", "version": "1.0.0"},
                    ],
                },
            ),
            200,
        )
        for dep in ("d2", "d3"):
            assert_status(
                _post(
                    callers["scanner"],
                    f"/deployments/{dep}/scans",
                    {"day": 0, "packages": [{"ecosystem": "crane", "package": "libq", "version": "1.0-1"}]},
                ),
                200,
            )
        assert_status(
            _post(
                callers["scanner"],
                "/deployments/d4/scans",
                {"day": 0, "packages": [{"ecosystem": "plain", "package": "libp", "version": "1.0.0"}]},
            ),
            200,
        )

        # Day 0 with slots=3:
        # 3 crane libq upgrades = 1 slot + 2 plain libp upgrades = 2 slots -> total 3 slots!
        # Rule 4 requires all 5 upgrades (none may be dropped since 3 slots fit all 5).
        p0 = assert_status(_post(callers["ops"], "/plans", {"day": 0, "slots": 3}), 201).json()[
            "plan"
        ]
        upgrades = p0["upgrades"]
        grouped = {
            (u["ecosystem"], u["package"], sim2.order(u["ecosystem"], u["version"]))
            for u in upgrades
            if u["ecosystem"] != "plain"
        }
        slot_cost = len(grouped) + sum(1 for u in upgrades if u["ecosystem"] == "plain")
        assert slot_cost == 3, (slot_cost, upgrades)
        assert len(upgrades) == 5, upgrades

        # Day 7 with slots=1:
        # Either 1 plain upgrade (cost 1) OR 1..3 crane libq upgrades (cost 1) — never cost > 1!
        p7 = assert_status(_post(callers["ops"], "/plans", {"day": 7, "slots": 1}), 201).json()[
            "plan"
        ]
        u7 = p7["upgrades"]
        g7 = {
            (u["ecosystem"], u["package"], sim2.order(u["ecosystem"], u["version"]))
            for u in u7
            if u["ecosystem"] != "plain"
        }
        c7 = len(g7) + sum(1 for u in u7 if u["ecosystem"] == "plain")
        assert c7 == 1, (c7, u7)
        # Verify plain upgrades never share a slot: cannot have 2 plain upgrades with slots=1
        assert sum(1 for u in u7 if u["ecosystem"] == "plain") <= 1, u7

        record_client_latency(latency_tracker, all_clients)
    finally:
        for c in all_clients:
            c.close()


S2_CONTRACT_TESTS = [
    ("s2_contract/01_ecosystem_grammars_order_ranges", test_s2_contract_01_ecosystem_grammars_order_and_ranges),
    ("s2_contract/02_equivalence_spellings_filter", test_s2_contract_02_equivalence_spellings_and_ecosystem_filter),
    ("s2_contract/03_yanks_precedence_spellings_plan", test_s2_contract_03_yanks_precedence_spellings_and_planning),
    ("s2_contract/04_freezes_precedence_overlap_plan", test_s2_contract_04_freezes_precedence_overlap_and_planning),
    ("s2_contract/05_shared_slots_rule34_boundaries", test_s2_contract_05_shared_slots_and_rule34_boundaries),
]
