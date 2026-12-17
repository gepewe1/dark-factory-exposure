"""Validation, parsing, and exact domain arithmetic for Exposure Stage 1."""
from __future__ import annotations

import functools
import json
import re
from typing import Any

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VER_RE = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
INT_STR_RE = re.compile(r"^-?[0-9]+$")

MAX_DAY = (1 << 62)

EXPORT_FORMAT = "exposure-stage1-state"
EXPORT_VERSION = 1

BANDS: tuple[tuple[int, int], ...] = ((90, 7), (70, 30), (40, 90), (0, 180))


class ApiError(Exception):
    """Structured API error mapped directly to an HTTP response."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def validation_error(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def is_strict_int(value: Any) -> bool:
    return type(value) is int


def is_nonempty_str(value: Any) -> bool:
    return type(value) is str and len(value) > 0


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise validation_error(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def _reject_constant(const: str) -> Any:
    raise validation_error(f"invalid JSON constant: {const}")


def parse_json_object(raw: bytes) -> dict[str, Any]:
    """Decode UTF-8 JSON and require a top-level JSON object without duplicate keys."""
    if not raw:
        raise validation_error("empty request body")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_error("request body is not valid UTF-8") from exc
    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except ApiError:
        raise
    except (ValueError, RecursionError) as exc:
        raise validation_error(f"malformed JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise validation_error("request body must be a JSON object")
    return data


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding for idempotency request-body equality."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def require_exact_keys(obj: dict[str, Any], expected: set[str], ctx: str = "body") -> None:
    keys = set(obj.keys())
    extra = keys - expected
    if extra:
        raise validation_error(f"unexpected field(s) in {ctx}: {sorted(extra)}")
    missing = expected - keys
    if missing:
        raise validation_error(f"missing required field(s) in {ctx}: {sorted(missing)}")


def require_allowed_keys(obj: dict[str, Any], allowed: set[str], ctx: str = "body") -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise validation_error(f"unexpected field(s) in {ctx}: {sorted(extra)}")


@functools.lru_cache(maxsize=None)
def parse_version(text: str) -> tuple[int, int, int]:
    """Parse MAJOR.MINOR.PATCH into a 3-tuple of ints or raise validation_error."""
    if type(text) is not str:
        raise validation_error("version must be a string")
    match = VER_RE.fullmatch(text)
    if not match:
        raise validation_error(f"invalid version: {text!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def version_in_ranges(ver_tuple: tuple[int, int, int], compiled_ranges: tuple[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None], ...]) -> bool:
    """Return True if parsed version tuple falls inside any compiled (intro, fixed) range."""
    for intro, fixed in compiled_ranges:
        if (intro is None or ver_tuple >= intro) and (fixed is None or ver_tuple < fixed):
            return True
    return False


def compile_ranges(ranges: list[dict[str, str | None]]) -> tuple[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None], ...]:
    return tuple(
        (
            parse_version(r["introduced"]) if r["introduced"] is not None else None,
            parse_version(r["fixed"]) if r["fixed"] is not None else None,
        )
        for r in ranges
    )


def calc_fix_by(opened_day: int, severity: int) -> int:
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def calc_weight(criticality: int, severity: int, exploited: bool, overdue: bool) -> int:
    w = criticality * severity
    if exploited:
        w *= 10
    if overdue:
        w *= 5
    return w


def validate_id(value: Any, field: str) -> str:
    if type(value) is not str or not ID_RE.fullmatch(value):
        raise validation_error(f"invalid {field}")
    return value


def validate_package_name(value: Any, field: str = "package") -> str:
    if type(value) is not str or not PKG_RE.fullmatch(value):
        raise validation_error(f"invalid {field}")
    return value


def validate_version(value: Any, field: str = "version") -> str:
    if type(value) is not str:
        raise validation_error(f"invalid {field}")
    parse_version(value)
    return value


def validate_day(value: Any, field: str = "day") -> int:
    if not is_strict_int(value) or value < 0 or value > MAX_DAY:
        raise validation_error(f"{field} must be a non-negative integer")
    return value


def validate_criticality(value: Any) -> int:
    if not is_strict_int(value) or not (1 <= value <= 5):
        raise validation_error("criticality must be an integer from 1 to 5")
    return value


def validate_windows(value: Any) -> list[int]:
    if not isinstance(value, list) or len(value) == 0:
        raise validation_error("windows must be a non-empty list of distinct integers 0..6")
    seen: set[int] = set()
    out: list[int] = []
    for item in value:
        if not is_strict_int(item) or not (0 <= item <= 6) or item in seen:
            raise validation_error("windows must contain distinct integers from 0 to 6")
        seen.add(item)
        out.append(item)
    return out


def validate_token(value: Any, field: str = "token") -> str:
    if not is_nonempty_str(value):
        raise validation_error(f"{field} must be a non-empty string")
    return value


def validate_idempotency_key(values: list[str] | None) -> str:
    if not values or len(values) != 1:
        raise validation_error("Idempotency-Key header is required")
    key = values[0]
    if type(key) is not str or not (1 <= len(key) <= 200):
        raise validation_error("Idempotency-Key must be 1 to 200 characters")
    if "\r" in key or "\n" in key or "\x00" in key:
        raise validation_error("Idempotency-Key contains invalid characters")
    return key


def validate_ranges(value: Any) -> list[dict[str, str | None]]:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise validation_error("ranges must be a list of 1 to 10 range objects")
    out: list[dict[str, str | None]] = []
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            raise validation_error(f"ranges[{idx}] must be an object")
        require_exact_keys(item, {"introduced", "fixed"}, f"ranges[{idx}]")
        intro = item["introduced"]
        fixed = item["fixed"]
        if intro is not None:
            intro = validate_version(intro, f"ranges[{idx}].introduced")
        if fixed is not None:
            fixed = validate_version(fixed, f"ranges[{idx}].fixed")
        if intro is not None and fixed is not None:
            if not (parse_version(intro) < parse_version(fixed)):
                raise validation_error(f"ranges[{idx}].introduced must be older than fixed")
        out.append({"introduced": intro, "fixed": fixed})
    return out


# --- Endpoint body validators ----------------------------------------------------------

def validate_reset_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"teams", "deployments", "feed_token", "scanner_token", "ops_token"},
        "reset body",
    )
    feed_token = validate_token(body["feed_token"], "feed_token")
    scanner_token = validate_token(body["scanner_token"], "scanner_token")
    ops_token = validate_token(body["ops_token"], "ops_token")

    tokens_seen: set[str] = set()
    for t_name, t_val in (("feed_token", feed_token), ("scanner_token", scanner_token), ("ops_token", ops_token)):
        if t_val in tokens_seen:
            raise validation_error(f"duplicate token: {t_name}")
        tokens_seen.add(t_val)

    teams_raw = body["teams"]
    if not isinstance(teams_raw, list):
        raise validation_error("teams must be a list")
    team_ids: set[str] = set()
    teams: list[dict[str, str]] = []
    for idx, item in enumerate(teams_raw):
        if not isinstance(item, dict):
            raise validation_error(f"teams[{idx}] must be an object")
        require_exact_keys(item, {"team_id", "token"}, f"teams[{idx}]")
        tid = validate_id(item["team_id"], f"teams[{idx}].team_id")
        tok = validate_token(item["token"], f"teams[{idx}].token")
        if tid in team_ids:
            raise validation_error(f"duplicate team_id: {tid}")
        if tok in tokens_seen:
            raise validation_error(f"duplicate token for team {tid}")
        team_ids.add(tid)
        tokens_seen.add(tok)
        teams.append({"team_id": tid, "token": tok})

    deps_raw = body["deployments"]
    if not isinstance(deps_raw, list):
        raise validation_error("deployments must be a list")
    dep_ids: set[str] = set()
    deployments: list[dict[str, Any]] = []
    for idx, item in enumerate(deps_raw):
        if not isinstance(item, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            item,
            {"deployment_id", "team_id", "criticality", "windows"},
            f"deployments[{idx}]",
        )
        did = validate_id(item["deployment_id"], f"deployments[{idx}].deployment_id")
        tid = validate_id(item["team_id"], f"deployments[{idx}].team_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise validation_error(f"deployments[{idx}].team_id {tid!r} is not a listed team")
        crit = validate_criticality(item["criticality"])
        wins = validate_windows(item["windows"])
        dep_ids.add(did)
        deployments.append({
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": wins,
        })

    return {
        "teams": teams,
        "deployments": deployments,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
    }


def validate_token_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"role", "team_id", "token", "day"}, "token body")
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role == has_team:
        raise validation_error("body must contain exactly one of 'role' or 'team_id'")
    if "token" not in body or "day" not in body:
        raise validation_error("body requires 'token' and 'day'")
    token = validate_token(body["token"], "token")
    day = validate_day(body["day"], "day")
    if has_role:
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise validation_error("role must be 'feed' or 'scanner'")
        return {"role": role, "token": token, "day": day}
    team_id = validate_id(body["team_id"], "team_id")
    return {"team_id": team_id, "token": token, "day": day}


def validate_release_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"package", "version", "day"}, "release body")
    return {
        "package": validate_package_name(body["package"]),
        "version": validate_version(body["version"]),
        "day": validate_day(body["day"]),
    }


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        body,
        {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
        "advisory body",
    )
    severity = body["severity"]
    if not is_strict_int(severity) or not (0 <= severity <= 100):
        raise validation_error("severity must be an integer from 0 to 100")
    likelihood = body["likelihood"]
    if not is_strict_int(likelihood) or not (0 <= likelihood <= 1000):
        raise validation_error("likelihood must be an integer from 0 to 1000")
    return {
        "advisory_id": validate_id(body["advisory_id"], "advisory_id"),
        "package": validate_package_name(body["package"]),
        "ranges": validate_ranges(body["ranges"]),
        "severity": severity,
        "likelihood": likelihood,
        "day": validate_day(body["day"]),
    }


def validate_exploited_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day"}, "exploited body")
    return {"day": validate_day(body["day"])}


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "packages"}, "scan body")
    day = validate_day(body["day"])
    pkgs_raw = body["packages"]
    if not isinstance(pkgs_raw, list):
        raise validation_error("packages must be a list")
    seen: set[str] = set()
    packages: list[dict[str, str]] = []
    for idx, item in enumerate(pkgs_raw):
        if not isinstance(item, dict):
            raise validation_error(f"packages[{idx}] must be an object")
        require_exact_keys(item, {"package", "version"}, f"packages[{idx}]")
        pkg = validate_package_name(item["package"], f"packages[{idx}].package")
        ver = validate_version(item["version"], f"packages[{idx}].version")
        if pkg in seen:
            raise validation_error(f"duplicate package in scan: {pkg}")
        seen.add(pkg)
        packages.append({"package": pkg, "version": ver})
    return {"day": day, "packages": packages}


def validate_change_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"day", "criticality", "windows"}, "change body")
    if "day" not in body:
        raise validation_error("missing required field: day")
    if "criticality" not in body and "windows" not in body:
        raise validation_error("change must include at least one of criticality or windows")
    out: dict[str, Any] = {"day": validate_day(body["day"])}
    if "criticality" in body:
        out["criticality"] = validate_criticality(body["criticality"])
    if "windows" in body:
        out["windows"] = validate_windows(body["windows"])
    return out


def validate_plan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "slots"}, "plan body")
    day = validate_day(body["day"])
    slots = body["slots"]
    if not is_strict_int(slots) or not (0 <= slots <= 1000):
        raise validation_error("slots must be an integer from 0 to 1000")
    return {"day": day, "slots": slots}


def validate_exposures_query(params: dict[str, list[str]]) -> tuple[str | None, int, tuple[str, str] | None]:
    """Validate GET /exposures query parameters. Returns (deployment_id, limit, after_tuple)."""
    allowed = {"deployment_id", "limit", "after"}
    extra = set(params.keys()) - allowed
    if extra:
        raise validation_error(f"unexpected query parameter(s): {sorted(extra)}")
    for k, vals in params.items():
        if len(vals) != 1:
            raise validation_error(f"duplicate query parameter: {k}")

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"][0]
        if not INT_STR_RE.fullmatch(raw_limit):
            raise validation_error("limit must be an integer from 1 to 500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise validation_error("limit must be an integer from 1 to 500")

    after: tuple[str, str] | None = None
    if "after" in params:
        raw_after = params["after"][0]
        parts = raw_after.split("/")
        if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
            raise validation_error("after must be '<deployment_id>/<advisory_id>'")
        after = (parts[0], parts[1])

    deployment_id: str | None = None
    if "deployment_id" in params:
        deployment_id = params["deployment_id"][0]

    return deployment_id, limit, after


def validate_import_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate an exported state document produced by GET /_test/export."""
    require_exact_keys(
        doc,
        {
            "format",
            "version",
            "highest_day",
            "callers",
            "used_tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "plans",
            "idempotency",
        },
        "export document",
    )
    if doc["format"] != EXPORT_FORMAT:
        raise validation_error("unrecognized export format")
    if not is_strict_int(doc["version"]) or doc["version"] != EXPORT_VERSION:
        raise validation_error("unsupported export version")

    highest_day = validate_day(doc["highest_day"], "highest_day")

    used_tokens_raw = doc["used_tokens"]
    if not isinstance(used_tokens_raw, list):
        raise validation_error("used_tokens must be a list")
    used_tokens: set[str] = set()
    for idx, tok in enumerate(used_tokens_raw):
        t = validate_token(tok, f"used_tokens[{idx}]")
        if t in used_tokens:
            raise validation_error(f"duplicate token in used_tokens: {idx}")
        used_tokens.add(t)

    callers_raw = doc["callers"]
    if not isinstance(callers_raw, list):
        raise validation_error("callers must be a list")
    caller_ids: set[str] = set()
    active_tokens: set[str] = set()
    team_ids: set[str] = set()
    callers: list[dict[str, Any]] = []
    for idx, c in enumerate(callers_raw):
        if not isinstance(c, dict):
            raise validation_error(f"callers[{idx}] must be an object")
        require_exact_keys(c, {"caller_id", "role", "team_id", "token"}, f"callers[{idx}]")
        cid = c["caller_id"]
        role = c["role"]
        tid = c["team_id"]
        tok = validate_token(c["token"], f"callers[{idx}].token")
        if role in ("feed", "scanner", "ops"):
            if cid != role or tid is not None:
                raise validation_error(f"callers[{idx}] role/caller_id mismatch")
        elif role == "team":
            tid = validate_id(tid, f"callers[{idx}].team_id")
            if cid != f"team:{tid}":
                raise validation_error(f"callers[{idx}] team caller_id mismatch")
            team_ids.add(tid)
        else:
            raise validation_error(f"callers[{idx}].role invalid")
        if cid in caller_ids:
            raise validation_error(f"duplicate caller_id: {cid}")
        if tok in active_tokens:
            raise validation_error(f"duplicate active token in callers[{idx}]")
        if tok not in used_tokens:
            raise validation_error(f"callers[{idx}].token missing from used_tokens")
        caller_ids.add(cid)
        active_tokens.add(tok)
        callers.append({"caller_id": cid, "role": role, "team_id": tid, "token": tok})

    # If state is initialized (any callers exist), feed/scanner/ops must all be present
    if callers and not {"feed", "scanner", "ops"}.issubset(caller_ids):
        raise validation_error("initialized state must include feed, scanner, and ops callers")

    # Releases
    releases_raw = doc["releases"]
    if not isinstance(releases_raw, list):
        raise validation_error("releases must be a list")
    release_set: set[tuple[str, str]] = set()
    releases: list[dict[str, Any]] = []
    for idx, r in enumerate(releases_raw):
        if not isinstance(r, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(r, {"package", "version", "day"}, f"releases[{idx}]")
        pkg = validate_package_name(r["package"], f"releases[{idx}].package")
        ver = validate_version(r["version"], f"releases[{idx}].version")
        day = validate_day(r["day"], f"releases[{idx}].day")
        if (pkg, ver) in release_set:
            raise validation_error(f"duplicate release ({pkg}, {ver})")
        release_set.add((pkg, ver))
        releases.append({"package": pkg, "version": ver, "day": day})

    # Deployments
    deps_raw = doc["deployments"]
    if not isinstance(deps_raw, list):
        raise validation_error("deployments must be a list")
    dep_ids: set[str] = set()
    deployments: list[dict[str, Any]] = []
    for idx, d in enumerate(deps_raw):
        if not isinstance(d, dict):
            raise validation_error(f"deployments[{idx}] must be an object")
        require_exact_keys(
            d,
            {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"},
            f"deployments[{idx}]",
        )
        did = validate_id(d["deployment_id"], f"deployments[{idx}].deployment_id")
        tid = validate_id(d["team_id"], f"deployments[{idx}].team_id")
        if did in dep_ids:
            raise validation_error(f"duplicate deployment_id: {did}")
        if tid not in team_ids:
            raise validation_error(f"deployments[{idx}].team_id unknown")
        crit = validate_criticality(d["criticality"])
        wins = validate_windows(d["windows"])
        pkgs = d["packages"]
        if not isinstance(pkgs, dict):
            raise validation_error(f"deployments[{idx}].packages must be an object")
        clean_pkgs: dict[str, str] = {}
        for p_name, p_ver in pkgs.items():
            pkg = validate_package_name(p_name, f"deployments[{idx}].packages key")
            ver = validate_version(p_ver, f"deployments[{idx}].packages[{pkg}]")
            if (pkg, ver) not in release_set:
                raise validation_error(f"deployments[{idx}] runs unreleased ({pkg}, {ver})")
            clean_pkgs[pkg] = ver
        lsd = d["last_scan_day"]
        if lsd is not None:
            lsd = validate_day(lsd, f"deployments[{idx}].last_scan_day")
        dep_ids.add(did)
        deployments.append({
            "deployment_id": did,
            "team_id": tid,
            "criticality": crit,
            "windows": wins,
            "packages": clean_pkgs,
            "last_scan_day": lsd,
        })

    # Advisories
    advs_raw = doc["advisories"]
    if not isinstance(advs_raw, list):
        raise validation_error("advisories must be a list")
    adv_ids: set[str] = set()
    advisories: list[dict[str, Any]] = []
    for idx, a in enumerate(advs_raw):
        if not isinstance(a, dict):
            raise validation_error(f"advisories[{idx}] must be an object")
        require_exact_keys(
            a,
            {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day"},
            f"advisories[{idx}]",
        )
        aid = validate_id(a["advisory_id"], f"advisories[{idx}].advisory_id")
        if aid in adv_ids:
            raise validation_error(f"duplicate advisory_id: {aid}")
        pkg = validate_package_name(a["package"], f"advisories[{idx}].package")
        ranges = validate_ranges(a["ranges"])
        sev = a["severity"]
        if not is_strict_int(sev) or not (0 <= sev <= 100):
            raise validation_error(f"advisories[{idx}].severity invalid")
        lik = a["likelihood"]
        if not is_strict_int(lik) or not (0 <= lik <= 1000):
            raise validation_error(f"advisories[{idx}].likelihood invalid")
        pub = validate_day(a["published_day"], f"advisories[{idx}].published_day")
        exp = a["exploited_day"]
        if exp is not None:
            exp = validate_day(exp, f"advisories[{idx}].exploited_day")
        adv_ids.add(aid)
        advisories.append({
            "advisory_id": aid,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp,
        })

    # Exposures
    exps_raw = doc["exposures"]
    if not isinstance(exps_raw, list):
        raise validation_error("exposures must be a list")
    exp_keys: set[tuple[str, str]] = set()
    exposures: list[dict[str, Any]] = []
    for idx, e in enumerate(exps_raw):
        if not isinstance(e, dict):
            raise validation_error(f"exposures[{idx}] must be an object")
        require_exact_keys(
            e,
            {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"},
            f"exposures[{idx}]",
        )
        did = validate_id(e["deployment_id"], f"exposures[{idx}].deployment_id")
        aid = validate_id(e["advisory_id"], f"exposures[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_ids:
            raise validation_error(f"exposures[{idx}] references unknown deployment or advisory")
        if (did, aid) in exp_keys:
            raise validation_error(f"duplicate exposure ({did}, {aid})")
        pkg = validate_package_name(e["package"], f"exposures[{idx}].package")
        ver = validate_version(e["version"], f"exposures[{idx}].version")
        opened = validate_day(e["opened_day"], f"exposures[{idx}].opened_day")
        fby = validate_day(e["fix_by"], f"exposures[{idx}].fix_by")
        exp_keys.add((did, aid))
        exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "package": pkg,
            "version": ver,
            "opened_day": opened,
            "fix_by": fby,
        })

    # Plans
    plans_raw = doc["plans"]
    if not isinstance(plans_raw, list):
        raise validation_error("plans must be a list")
    plan_days: set[int] = set()
    plans: list[dict[str, Any]] = []
    for idx, p in enumerate(plans_raw):
        if not isinstance(p, dict):
            raise validation_error(f"plans[{idx}] must be an object")
        require_exact_keys(p, {"day", "slots", "upgrades"}, f"plans[{idx}]")
        day = validate_day(p["day"], f"plans[{idx}].day")
        if day in plan_days:
            raise validation_error(f"duplicate plan day: {day}")
        slots = p["slots"]
        if not is_strict_int(slots) or not (0 <= slots <= 1000):
            raise validation_error(f"plans[{idx}].slots invalid")
        ups = p["upgrades"]
        if not isinstance(ups, list):
            raise validation_error(f"plans[{idx}].upgrades must be a list")
        clean_ups: list[dict[str, str]] = []
        for uidx, u in enumerate(ups):
            if not isinstance(u, dict):
                raise validation_error(f"plans[{idx}].upgrades[{uidx}] must be an object")
            require_exact_keys(u, {"deployment_id", "package", "version"}, f"plans[{idx}].upgrades[{uidx}]")
            clean_ups.append({
                "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                "package": validate_package_name(u["package"], "package"),
                "version": validate_version(u["version"], "version"),
            })
        plan_days.add(day)
        plans.append({"day": day, "slots": slots, "upgrades": clean_ups})

    # Idempotency
    idem_raw = doc["idempotency"]
    if not isinstance(idem_raw, list):
        raise validation_error("idempotency must be a list")
    idem_keys: set[tuple[str, str]] = set()
    idempotency: list[dict[str, Any]] = []
    for idx, rec in enumerate(idem_raw):
        if not isinstance(rec, dict):
            raise validation_error(f"idempotency[{idx}] must be an object")
        require_exact_keys(
            rec,
            {"caller_id", "key", "path", "body_canonical", "status_code", "response"},
            f"idempotency[{idx}]",
        )
        cid = rec["caller_id"]
        if type(cid) is not str or cid not in caller_ids:
            raise validation_error(f"idempotency[{idx}].caller_id unknown")
        key = rec["key"]
        if type(key) is not str or not (1 <= len(key) <= 200):
            raise validation_error(f"idempotency[{idx}].key invalid")
        if (cid, key) in idem_keys:
            raise validation_error(f"duplicate idempotency key ({cid}, {key})")
        path = rec["path"]
        if type(path) is not str or not path.startswith("/"):
            raise validation_error(f"idempotency[{idx}].path invalid")
        bcanon = rec["body_canonical"]
        if type(bcanon) is not str:
            raise validation_error(f"idempotency[{idx}].body_canonical invalid")
        sc = rec["status_code"]
        if not is_strict_int(sc) or not (100 <= sc <= 599):
            raise validation_error(f"idempotency[{idx}].status_code invalid")
        resp = rec["response"]
        if not isinstance(resp, dict):
            raise validation_error(f"idempotency[{idx}].response must be an object")
        idem_keys.add((cid, key))
        idempotency.append({
            "caller_id": cid,
            "key": key,
            "path": path,
            "body_canonical": bcanon,
            "status_code": sc,
            "response": resp,
        })

    return {
        "format": EXPORT_FORMAT,
        "version": EXPORT_VERSION,
        "highest_day": highest_day,
        "callers": callers,
        "used_tokens": sorted(used_tokens),
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "plans": plans,
        "idempotency": idempotency,
    }
