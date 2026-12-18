"""Validation, parsing, and exact domain arithmetic for Exposure Stage 4."""
from __future__ import annotations

import json
import re
from typing import Any

from versions import (
    ECOSYSTEM_SET,
    compile_ranges,
    version_in_ranges,
    version_order,
)

PKG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
INT_STR_RE = re.compile(r"^-?[0-9]+$")

MAX_DAY = (1 << 62)

EXPORT_FORMAT_S1 = "exposure-stage1-state"
EXPORT_VERSION_S1 = 1
EXPORT_FORMAT_S2 = "exposure-stage2-state"
EXPORT_VERSION_S2 = 2
EXPORT_FORMAT_S3 = "exposure-stage3-state"
EXPORT_VERSION_S3 = 3
EXPORT_FORMAT_S4 = "exposure-stage4-state"
EXPORT_VERSION_S4 = 4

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


def validate_ecosystem(value: Any, field: str = "ecosystem") -> str:
    if type(value) is not str or value not in ECOSYSTEM_SET:
        raise validation_error(f"invalid {field}")
    return value


def validate_version(ecosystem: str, value: Any, field: str = "version") -> str:
    if type(value) is not str:
        raise validation_error(f"invalid {field}")
    try:
        version_order(ecosystem, value)
    except ValueError as exc:
        raise validation_error(str(exc)) from exc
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


def validate_single_range(ecosystem: str, item: Any, ctx: str) -> dict[str, str | None]:
    if not isinstance(item, dict):
        raise validation_error(f"{ctx} must be an object")
    require_exact_keys(item, {"introduced", "fixed"}, ctx)
    intro = item["introduced"]
    fixed = item["fixed"]
    if intro is not None:
        intro = validate_version(ecosystem, intro, f"{ctx}.introduced")
    if fixed is not None:
        fixed = validate_version(ecosystem, fixed, f"{ctx}.fixed")
    if intro is not None and fixed is not None:
        if not (version_order(ecosystem, intro) < version_order(ecosystem, fixed)):
            raise validation_error(f"{ctx}.introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def validate_ranges(ecosystem: str, value: Any) -> list[dict[str, str | None]]:
    if not isinstance(value, list) or not (1 <= len(value) <= 10):
        raise validation_error("ranges must be a list of 1 to 10 range objects")
    return [validate_single_range(ecosystem, item, f"ranges[{idx}]") for idx, item in enumerate(value)]


def validate_requires(ecosystem: str, own_package: str, value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or len(value) > 10:
        raise validation_error("requires must be a list of at most 10 requirement objects")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            raise validation_error(f"requires[{idx}] must be an object")
        require_exact_keys(item, {"package", "range"}, f"requires[{idx}]")
        pkg = validate_package_name(item["package"], f"requires[{idx}].package")
        if pkg == own_package:
            raise validation_error(f"requires[{idx}] cannot require its own package {own_package!r}")
        if pkg in seen:
            raise validation_error(f"duplicate package in requires: {pkg}")
        seen.add(pkg)
        rng = validate_single_range(ecosystem, item["range"], f"requires[{idx}].range")
        out.append({"package": pkg, "range": rng})
    return out


def compile_requires(
    ecosystem: str, requires: list[dict[str, Any]]
) -> tuple[tuple[str, tuple[Any, ...] | None, tuple[Any, ...] | None], ...]:
    out = []
    for req in requires:
        rng = req["range"]
        intro_k = version_order(ecosystem, rng["introduced"]) if rng["introduced"] is not None else None
        fixed_k = version_order(ecosystem, rng["fixed"]) if rng["fixed"] is not None else None
        out.append((req["package"], intro_k, fixed_k))
    return tuple(out)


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
    for t_name, t_val in (
        ("feed_token", feed_token),
        ("scanner_token", scanner_token),
        ("ops_token", ops_token),
    ):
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
    require_allowed_keys(body, {"ecosystem", "package", "version", "day", "requires"}, "release body")
    for req_k in ("package", "version", "day"):
        if req_k not in body:
            raise validation_error(f"missing required field in release body: {req_k}")
    eco = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    pkg = validate_package_name(body["package"])
    ver = validate_version(eco, body["version"])
    day = validate_day(body["day"])
    reqs = validate_requires(eco, pkg, body["requires"]) if "requires" in body else []
    return {
        "ecosystem": eco,
        "package": pkg,
        "version": ver,
        "day": day,
        "requires": reqs,
    }


def validate_yank_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"ecosystem", "package", "version", "day"}, "yank body")
    for req_k in ("package", "version", "day"):
        if req_k not in body:
            raise validation_error(f"missing required field in yank body: {req_k}")
    eco = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    return {
        "ecosystem": eco,
        "package": validate_package_name(body["package"]),
        "version": validate_version(eco, body["version"]),
        "day": validate_day(body["day"]),
    }


def validate_advisory_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(
        body,
        {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"},
        "advisory body",
    )
    for req_k in ("advisory_id", "package", "ranges", "severity", "likelihood", "day"):
        if req_k not in body:
            raise validation_error(f"missing required field in advisory body: {req_k}")
    eco = validate_ecosystem(body["ecosystem"]) if "ecosystem" in body else "plain"
    severity = body["severity"]
    if not is_strict_int(severity) or not (0 <= severity <= 100):
        raise validation_error("severity must be an integer from 0 to 100")
    likelihood = body["likelihood"]
    if not is_strict_int(likelihood) or not (0 <= likelihood <= 1000):
        raise validation_error("likelihood must be an integer from 0 to 1000")
    return {
        "advisory_id": validate_id(body["advisory_id"], "advisory_id"),
        "ecosystem": eco,
        "package": validate_package_name(body["package"]),
        "ranges": validate_ranges(eco, body["ranges"]),
        "severity": severity,
        "likelihood": likelihood,
        "day": validate_day(body["day"]),
    }


def validate_amendment_body(ecosystem: str, body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"day", "ranges", "severity"}, "amendment body")
    if "day" not in body:
        raise validation_error("missing required field in amendment body: day")
    if "ranges" not in body and "severity" not in body:
        raise validation_error("amendment must include at least one of ranges or severity")
    out: dict[str, Any] = {"day": validate_day(body["day"])}
    if "ranges" in body:
        out["ranges"] = validate_ranges(ecosystem, body["ranges"])
    if "severity" in body:
        severity = body["severity"]
        if not is_strict_int(severity) or not (0 <= severity <= 100):
            raise validation_error("severity must be an integer from 0 to 100")
        out["severity"] = severity
    return out


def validate_withdrawal_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day"}, "withdrawal body")
    return {"day": validate_day(body["day"])}


def validate_exploited_body(body: dict[str, Any]) -> dict[str, Any]:
    require_allowed_keys(body, {"day", "since"}, "exploited body")
    if "day" not in body:
        raise validation_error("missing required field in exploited body: day")
    day = validate_day(body["day"])
    if "since" in body:
        since = validate_day(body["since"], "since")
        if since > day:
            raise validation_error("since must not exceed day")
    else:
        since = day
    return {"day": day, "since": since}


def validate_acceptance_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"deployment_id", "advisory_id", "until", "day"}, "acceptance body")
    did = validate_id(body["deployment_id"], "deployment_id")
    aid = validate_id(body["advisory_id"], "advisory_id")
    day = validate_day(body["day"], "day")
    until = validate_day(body["until"], "until")
    if until < day:
        raise validation_error("until must be at least day")
    return {
        "deployment_id": did,
        "advisory_id": aid,
        "until": until,
        "day": day,
    }


def validate_scan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "packages"}, "scan body")
    day = validate_day(body["day"])
    pkgs_raw = body["packages"]
    if not isinstance(pkgs_raw, list):
        raise validation_error("packages must be a list")
    seen: set[tuple[str, str]] = set()
    packages: list[dict[str, str]] = []
    for idx, item in enumerate(pkgs_raw):
        if not isinstance(item, dict):
            raise validation_error(f"packages[{idx}] must be an object")
        require_allowed_keys(item, {"ecosystem", "package", "version"}, f"packages[{idx}]")
        if "package" not in item or "version" not in item:
            raise validation_error(f"packages[{idx}] requires 'package' and 'version'")
        eco = validate_ecosystem(item["ecosystem"], f"packages[{idx}].ecosystem") if "ecosystem" in item else "plain"
        pkg = validate_package_name(item["package"], f"packages[{idx}].package")
        ver = validate_version(eco, item["version"], f"packages[{idx}].version")
        if (eco, pkg) in seen:
            raise validation_error(f"duplicate package in scan: {eco}/{pkg}")
        seen.add((eco, pkg))
        packages.append({"ecosystem": eco, "package": pkg, "version": ver})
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


def validate_freeze_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"deployment_id", "from", "until", "day"}, "freeze body")
    did = validate_id(body["deployment_id"], "deployment_id")
    day = validate_day(body["day"], "day")
    from_day = validate_day(body["from"], "from")
    until_day = validate_day(body["until"], "until")
    if from_day < day:
        raise validation_error("from must be at least day")
    if until_day < from_day:
        raise validation_error("until must be at least from")
    return {
        "deployment_id": did,
        "from": from_day,
        "until": until_day,
        "day": day,
    }


def validate_plan_body(body: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(body, {"day", "slots"}, "plan body")
    day = validate_day(body["day"])
    slots = body["slots"]
    if not is_strict_int(slots) or not (0 <= slots <= 1000):
        raise validation_error("slots must be an integer from 0 to 1000")
    return {"day": day, "slots": slots}


def validate_as_of_param(raw_val: str, min_as_of_day: int, highest_day: int) -> int:
    if not INT_STR_RE.fullmatch(raw_val) or raw_val.startswith("-"):
        raise validation_error("as_of must be an integer")
    val = int(raw_val)
    if val < min_as_of_day or val > highest_day:
        raise validation_error(f"as_of must be between {min_as_of_day} and {highest_day}")
    return val


def validate_known_param(
    raw_val: str, as_of: int, min_known_day: int, highest_day: int
) -> int:
    if not INT_STR_RE.fullmatch(raw_val) or raw_val.startswith("-"):
        raise validation_error("known must be an integer")
    val = int(raw_val)
    lo = max(as_of, min_known_day)
    if val < lo or val > highest_day:
        raise validation_error(f"known must be between {lo} and {highest_day}")
    return val


def validate_as_of_only_query(
    params: dict[str, list[str]], min_as_of_day: int, highest_day: int
) -> int | None:
    allowed = {"as_of"}
    extra = set(params.keys()) - allowed
    if extra:
        raise validation_error(f"unexpected query parameter(s): {sorted(extra)}")
    for k, vals in params.items():
        if len(vals) != 1:
            raise validation_error(f"duplicate query parameter: {k}")
    if "as_of" not in params:
        return None
    return validate_as_of_param(params["as_of"][0], min_as_of_day, highest_day)


def validate_summary_query(
    params: dict[str, list[str]],
    min_as_of_day: int,
    min_known_day: int,
    highest_day: int,
) -> tuple[int | None, int | None]:
    allowed = {"as_of", "known"}
    extra = set(params.keys()) - allowed
    if extra:
        raise validation_error(f"unexpected query parameter(s): {sorted(extra)}")
    for k, vals in params.items():
        if len(vals) != 1:
            raise validation_error(f"duplicate query parameter: {k}")
    as_of: int | None = None
    if "as_of" in params:
        as_of = validate_as_of_param(params["as_of"][0], min_as_of_day, highest_day)
    known: int | None = None
    if "known" in params:
        if as_of is None:
            raise validation_error("known requires as_of")
        known = validate_known_param(params["known"][0], as_of, min_known_day, highest_day)
    return as_of, known


def validate_exposures_query(
    params: dict[str, list[str]],
    min_as_of_day: int,
    min_known_day: int,
    highest_day: int,
) -> tuple[str | None, str | None, int, tuple[str, str] | None, int | None, int | None]:
    """Validate GET /exposures query params -> (deployment_id, ecosystem, limit, after, as_of, known)."""
    allowed = {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"}
    extra = set(params.keys()) - allowed
    if extra:
        raise validation_error(f"unexpected query parameter(s): {sorted(extra)}")
    for k, vals in params.items():
        if len(vals) != 1:
            raise validation_error(f"duplicate query parameter: {k}")

    ecosystem: str | None = None
    if "ecosystem" in params:
        ecosystem = validate_ecosystem(params["ecosystem"][0], "ecosystem")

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

    # Spec: as_of is checked AFTER limit and after; known is checked AFTER as_of
    as_of: int | None = None
    if "as_of" in params:
        as_of = validate_as_of_param(params["as_of"][0], min_as_of_day, highest_day)

    known: int | None = None
    if "known" in params:
        if as_of is None:
            raise validation_error("known requires as_of")
        known = validate_known_param(params["known"][0], as_of, min_known_day, highest_day)

    deployment_id: str | None = None
    if "deployment_id" in params:
        deployment_id = params["deployment_id"][0]

    return deployment_id, ecosystem, limit, after, as_of, known


# --- Export / Import validation (Stage 1, Stage 2, and Stage 3 documents) --------------

def _validate_common_callers_and_tokens(
    doc: dict[str, Any]
) -> tuple[int, list[dict[str, Any]], list[str], set[str], set[str]]:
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

    if callers and not {"feed", "scanner", "ops"}.issubset(caller_ids):
        raise validation_error("initialized state must include feed, scanner, and ops callers")

    return highest_day, callers, sorted(used_tokens), caller_ids, team_ids


def _validate_idempotency_list(
    idem_raw: Any, caller_ids: set[str]
) -> list[dict[str, Any]]:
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
    return idempotency


def _synthesize_upgrade_history(
    highest_day: int,
    deployments: list[dict[str, Any]],
    exposures: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Create exact as_of baseline history at highest_day when importing a Stage 1 or Stage 2 doc."""
    settings_history = [
        {
            "deployment_id": d["deployment_id"],
            "day": highest_day,
            "criticality": d["criticality"],
            "windows": list(d["windows"]),
        }
        for d in deployments
    ]
    scan_history = [
        {
            "deployment_id": d["deployment_id"],
            "recorded_day": highest_day,
            "last_scan_day": d["last_scan_day"],
            "packages": [dict(p) for p in d["packages"]],
        }
        for d in deployments
        if d["last_scan_day"] is not None
    ]
    exposure_intervals = [
        {
            "deployment_id": e["deployment_id"],
            "advisory_id": e["advisory_id"],
            "ecosystem": e["ecosystem"],
            "package": e["package"],
            "opened_day": e["opened_day"],
            "fix_by": e["fix_by"],
            "closed_day": None,
        }
        for e in exposures
    ]
    return settings_history, scan_history, exposure_intervals


def _validate_stage1_import(doc: dict[str, Any]) -> dict[str, Any]:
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
        "stage-1 export document",
    )
    if not is_strict_int(doc["version"]) or doc["version"] != EXPORT_VERSION_S1:
        raise validation_error("unsupported stage-1 export version")

    highest_day, callers, used_tokens, caller_ids, team_ids = _validate_common_callers_and_tokens(doc)

    releases_raw = doc["releases"]
    if not isinstance(releases_raw, list):
        raise validation_error("releases must be a list")
    release_orders: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
    releases: list[dict[str, Any]] = []
    for idx, r in enumerate(releases_raw):
        if not isinstance(r, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(r, {"package", "version", "day"}, f"releases[{idx}]")
        pkg = validate_package_name(r["package"], f"releases[{idx}].package")
        ver = validate_version("plain", r["version"], f"releases[{idx}].version")
        day = validate_day(r["day"], f"releases[{idx}].day")
        okey = version_order("plain", ver)
        oset = release_orders.setdefault(("plain", pkg), set())
        if okey in oset:
            raise validation_error(f"duplicate release (plain, {pkg}, {ver})")
        oset.add(okey)
        releases.append({
            "ecosystem": "plain",
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": None,
            "requires": [],
        })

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
        clean_pkgs: list[dict[str, str]] = []
        for p_name, p_ver in sorted(pkgs.items()):
            pkg = validate_package_name(p_name, f"deployments[{idx}].packages key")
            ver = validate_version("plain", p_ver, f"deployments[{idx}].packages[{pkg}]")
            if version_order("plain", ver) not in release_orders.get(("plain", pkg), ()):
                raise validation_error(f"deployments[{idx}] runs unreleased (plain, {pkg}, {ver})")
            clean_pkgs.append({"ecosystem": "plain", "package": pkg, "version": ver})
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
        ranges = validate_ranges("plain", a["ranges"])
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
            "ecosystem": "plain",
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp,
        })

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
        ver = validate_version("plain", e["version"], f"exposures[{idx}].version")
        opened = validate_day(e["opened_day"], f"exposures[{idx}].opened_day")
        fby = validate_day(e["fix_by"], f"exposures[{idx}].fix_by")
        exp_keys.add((did, aid))
        exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": "plain",
            "package": pkg,
            "version": ver,
            "opened_day": opened,
            "fix_by": fby,
        })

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
                "ecosystem": "plain",
                "package": validate_package_name(u["package"], "package"),
                "version": validate_version("plain", u["version"], "version"),
            })
        plan_days.add(day)
        plans.append({"day": day, "slots": slots, "upgrades": clean_ups})

    idempotency = _validate_idempotency_list(doc["idempotency"], caller_ids)
    settings_history, scan_history, exposure_intervals = _synthesize_upgrade_history(
        highest_day, deployments, exposures
    )

    return {
        "highest_day": highest_day,
        "min_as_of_day": highest_day,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "freezes": [],
        "plans": plans,
        "idempotency": idempotency,
        "settings_history": settings_history,
        "scan_history": scan_history,
        "exposure_intervals": exposure_intervals,
    }


def _validate_stage2_import(doc: dict[str, Any]) -> dict[str, Any]:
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
            "freezes",
            "plans",
            "idempotency",
        },
        "stage-2 export document",
    )
    if not is_strict_int(doc["version"]) or doc["version"] != EXPORT_VERSION_S2:
        raise validation_error("unsupported stage-2 export version")

    highest_day, callers, used_tokens, caller_ids, team_ids = _validate_common_callers_and_tokens(doc)

    releases_raw = doc["releases"]
    if not isinstance(releases_raw, list):
        raise validation_error("releases must be a list")
    release_orders: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
    releases: list[dict[str, Any]] = []
    for idx, r in enumerate(releases_raw):
        if not isinstance(r, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(r, {"ecosystem", "package", "version", "day", "yanked_day"}, f"releases[{idx}]")
        eco = validate_ecosystem(r["ecosystem"], f"releases[{idx}].ecosystem")
        pkg = validate_package_name(r["package"], f"releases[{idx}].package")
        ver = validate_version(eco, r["version"], f"releases[{idx}].version")
        day = validate_day(r["day"], f"releases[{idx}].day")
        yday = r["yanked_day"]
        if yday is not None:
            yday = validate_day(yday, f"releases[{idx}].yanked_day")
        okey = version_order(eco, ver)
        oset = release_orders.setdefault((eco, pkg), set())
        if okey in oset:
            raise validation_error(f"duplicate release ({eco}, {pkg}, {ver})")
        oset.add(okey)
        releases.append({
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": yday,
            "requires": [],
        })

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
        pkgs_raw = d["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        seen_pkgs: set[tuple[str, str]] = set()
        clean_pkgs: list[dict[str, str]] = []
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise validation_error(f"deployments[{idx}].packages[{pidx}] must be an object")
            require_exact_keys(
                pitem, {"ecosystem", "package", "version"}, f"deployments[{idx}].packages[{pidx}]"
            )
            eco = validate_ecosystem(pitem["ecosystem"])
            pkg = validate_package_name(pitem["package"])
            ver = validate_version(eco, pitem["version"])
            if (eco, pkg) in seen_pkgs:
                raise validation_error(f"duplicate package ({eco}, {pkg}) in deployment {did}")
            if version_order(eco, ver) not in release_orders.get((eco, pkg), ()):
                raise validation_error(f"deployments[{idx}] runs unreleased ({eco}, {pkg}, {ver})")
            seen_pkgs.add((eco, pkg))
            clean_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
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
            {
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            f"advisories[{idx}]",
        )
        aid = validate_id(a["advisory_id"], f"advisories[{idx}].advisory_id")
        if aid in adv_ids:
            raise validation_error(f"duplicate advisory_id: {aid}")
        eco = validate_ecosystem(a["ecosystem"], f"advisories[{idx}].ecosystem")
        pkg = validate_package_name(a["package"], f"advisories[{idx}].package")
        ranges = validate_ranges(eco, a["ranges"])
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
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp,
        })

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
            {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"},
            f"exposures[{idx}]",
        )
        did = validate_id(e["deployment_id"], f"exposures[{idx}].deployment_id")
        aid = validate_id(e["advisory_id"], f"exposures[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_ids:
            raise validation_error(f"exposures[{idx}] references unknown deployment or advisory")
        if (did, aid) in exp_keys:
            raise validation_error(f"duplicate exposure ({did}, {aid})")
        eco = validate_ecosystem(e["ecosystem"], f"exposures[{idx}].ecosystem")
        pkg = validate_package_name(e["package"], f"exposures[{idx}].package")
        ver = validate_version(eco, e["version"], f"exposures[{idx}].version")
        opened = validate_day(e["opened_day"], f"exposures[{idx}].opened_day")
        fby = validate_day(e["fix_by"], f"exposures[{idx}].fix_by")
        exp_keys.add((did, aid))
        exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "opened_day": opened,
            "fix_by": fby,
        })

    freezes_raw = doc["freezes"]
    if not isinstance(freezes_raw, list):
        raise validation_error("freezes must be a list")
    freezes: list[dict[str, Any]] = []
    for idx, fz in enumerate(freezes_raw):
        if not isinstance(fz, dict):
            raise validation_error(f"freezes[{idx}] must be an object")
        require_exact_keys(fz, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
        did = validate_id(fz["deployment_id"], f"freezes[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"freezes[{idx}] references unknown deployment")
        day = validate_day(fz["day"], f"freezes[{idx}].day")
        from_d = validate_day(fz["from"], f"freezes[{idx}].from")
        until_d = validate_day(fz["until"], f"freezes[{idx}].until")
        if from_d < day or until_d < from_d:
            raise validation_error(f"freezes[{idx}] invalid day/from/until ordering")
        freezes.append({"deployment_id": did, "from": from_d, "until": until_d, "day": day})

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
            require_exact_keys(
                u, {"deployment_id", "ecosystem", "package", "version"}, f"plans[{idx}].upgrades[{uidx}]"
            )
            eco = validate_ecosystem(u["ecosystem"])
            clean_ups.append({
                "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                "ecosystem": eco,
                "package": validate_package_name(u["package"], "package"),
                "version": validate_version(eco, u["version"], "version"),
            })
        plan_days.add(day)
        plans.append({"day": day, "slots": slots, "upgrades": clean_ups})

    idempotency = _validate_idempotency_list(doc["idempotency"], caller_ids)
    settings_history, scan_history, exposure_intervals = _synthesize_upgrade_history(
        highest_day, deployments, exposures
    )

    return {
        "highest_day": highest_day,
        "min_as_of_day": highest_day,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "freezes": freezes,
        "plans": plans,
        "idempotency": idempotency,
        "settings_history": settings_history,
        "scan_history": scan_history,
        "exposure_intervals": exposure_intervals,
    }


def _validate_stage3_import(doc: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        doc,
        {
            "format",
            "version",
            "highest_day",
            "min_as_of_day",
            "callers",
            "used_tokens",
            "deployments",
            "releases",
            "advisories",
            "exposures",
            "freezes",
            "plans",
            "idempotency",
            "settings_history",
            "scan_history",
            "exposure_intervals",
        },
        "stage-3 export document",
    )
    if not is_strict_int(doc["version"]) or doc["version"] != EXPORT_VERSION_S3:
        raise validation_error("unsupported stage-3 export version")

    highest_day, callers, used_tokens, caller_ids, team_ids = _validate_common_callers_and_tokens(doc)
    min_as_of_day = validate_day(doc["min_as_of_day"], "min_as_of_day")
    if min_as_of_day > highest_day:
        raise validation_error("min_as_of_day cannot exceed highest_day")

    # Releases (with requires)
    releases_raw = doc["releases"]
    if not isinstance(releases_raw, list):
        raise validation_error("releases must be a list")
    release_orders: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
    releases: list[dict[str, Any]] = []
    for idx, r in enumerate(releases_raw):
        if not isinstance(r, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(
            r, {"ecosystem", "package", "version", "day", "yanked_day", "requires"}, f"releases[{idx}]"
        )
        eco = validate_ecosystem(r["ecosystem"], f"releases[{idx}].ecosystem")
        pkg = validate_package_name(r["package"], f"releases[{idx}].package")
        ver = validate_version(eco, r["version"], f"releases[{idx}].version")
        day = validate_day(r["day"], f"releases[{idx}].day")
        yday = r["yanked_day"]
        if yday is not None:
            yday = validate_day(yday, f"releases[{idx}].yanked_day")
        reqs = validate_requires(eco, pkg, r["requires"])
        okey = version_order(eco, ver)
        oset = release_orders.setdefault((eco, pkg), set())
        if okey in oset:
            raise validation_error(f"duplicate release ({eco}, {pkg}, {ver})")
        oset.add(okey)
        releases.append({
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": yday,
            "requires": reqs,
        })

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
        pkgs_raw = d["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        seen_pkgs: set[tuple[str, str]] = set()
        clean_pkgs: list[dict[str, str]] = []
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise validation_error(f"deployments[{idx}].packages[{pidx}] must be an object")
            require_exact_keys(
                pitem, {"ecosystem", "package", "version"}, f"deployments[{idx}].packages[{pidx}]"
            )
            eco = validate_ecosystem(pitem["ecosystem"])
            pkg = validate_package_name(pitem["package"])
            ver = validate_version(eco, pitem["version"])
            if (eco, pkg) in seen_pkgs:
                raise validation_error(f"duplicate package ({eco}, {pkg}) in deployment {did}")
            if version_order(eco, ver) not in release_orders.get((eco, pkg), ()):
                raise validation_error(f"deployments[{idx}] runs unreleased ({eco}, {pkg}, {ver})")
            seen_pkgs.add((eco, pkg))
            clean_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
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
            {
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
            },
            f"advisories[{idx}]",
        )
        aid = validate_id(a["advisory_id"], f"advisories[{idx}].advisory_id")
        if aid in adv_ids:
            raise validation_error(f"duplicate advisory_id: {aid}")
        eco = validate_ecosystem(a["ecosystem"], f"advisories[{idx}].ecosystem")
        pkg = validate_package_name(a["package"], f"advisories[{idx}].package")
        ranges = validate_ranges(eco, a["ranges"])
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
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp,
        })

    # Current exposures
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
            {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by"},
            f"exposures[{idx}]",
        )
        did = validate_id(e["deployment_id"], f"exposures[{idx}].deployment_id")
        aid = validate_id(e["advisory_id"], f"exposures[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_ids:
            raise validation_error(f"exposures[{idx}] references unknown deployment or advisory")
        if (did, aid) in exp_keys:
            raise validation_error(f"duplicate exposure ({did}, {aid})")
        eco = validate_ecosystem(e["ecosystem"], f"exposures[{idx}].ecosystem")
        pkg = validate_package_name(e["package"], f"exposures[{idx}].package")
        ver = validate_version(eco, e["version"], f"exposures[{idx}].version")
        opened = validate_day(e["opened_day"], f"exposures[{idx}].opened_day")
        fby = validate_day(e["fix_by"], f"exposures[{idx}].fix_by")
        exp_keys.add((did, aid))
        exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "opened_day": opened,
            "fix_by": fby,
        })

    # Freezes
    freezes_raw = doc["freezes"]
    if not isinstance(freezes_raw, list):
        raise validation_error("freezes must be a list")
    freezes: list[dict[str, Any]] = []
    for idx, fz in enumerate(freezes_raw):
        if not isinstance(fz, dict):
            raise validation_error(f"freezes[{idx}] must be an object")
        require_exact_keys(fz, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
        did = validate_id(fz["deployment_id"], f"freezes[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"freezes[{idx}] references unknown deployment")
        day = validate_day(fz["day"], f"freezes[{idx}].day")
        from_d = validate_day(fz["from"], f"freezes[{idx}].from")
        until_d = validate_day(fz["until"], f"freezes[{idx}].until")
        if from_d < day or until_d < from_d:
            raise validation_error(f"freezes[{idx}] invalid day/from/until ordering")
        freezes.append({"deployment_id": did, "from": from_d, "until": until_d, "day": day})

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
            require_exact_keys(
                u, {"deployment_id", "ecosystem", "package", "version"}, f"plans[{idx}].upgrades[{uidx}]"
            )
            eco = validate_ecosystem(u["ecosystem"])
            clean_ups.append({
                "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                "ecosystem": eco,
                "package": validate_package_name(u["package"], "package"),
                "version": validate_version(eco, u["version"], "version"),
            })
        plan_days.add(day)
        plans.append({"day": day, "slots": slots, "upgrades": clean_ups})

    # Settings history
    sh_raw = doc["settings_history"]
    if not isinstance(sh_raw, list):
        raise validation_error("settings_history must be a list")
    settings_history: list[dict[str, Any]] = []
    for idx, s in enumerate(sh_raw):
        if not isinstance(s, dict):
            raise validation_error(f"settings_history[{idx}] must be an object")
        require_exact_keys(s, {"deployment_id", "day", "criticality", "windows"}, f"settings_history[{idx}]")
        did = validate_id(s["deployment_id"], f"settings_history[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"settings_history[{idx}] references unknown deployment")
        settings_history.append({
            "deployment_id": did,
            "day": validate_day(s["day"], f"settings_history[{idx}].day"),
            "criticality": validate_criticality(s["criticality"]),
            "windows": validate_windows(s["windows"]),
        })

    # Scan history
    sch_raw = doc["scan_history"]
    if not isinstance(sch_raw, list):
        raise validation_error("scan_history must be a list")
    scan_history: list[dict[str, Any]] = []
    for idx, sc in enumerate(sch_raw):
        if not isinstance(sc, dict):
            raise validation_error(f"scan_history[{idx}] must be an object")
        require_exact_keys(
            sc, {"deployment_id", "recorded_day", "last_scan_day", "packages"}, f"scan_history[{idx}]"
        )
        did = validate_id(sc["deployment_id"], f"scan_history[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"scan_history[{idx}] references unknown deployment")
        rday = validate_day(sc["recorded_day"], f"scan_history[{idx}].recorded_day")
        lsd = sc["last_scan_day"]
        if lsd is not None:
            lsd = validate_day(lsd, f"scan_history[{idx}].last_scan_day")
        pkgs_raw = sc["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error(f"scan_history[{idx}].packages must be a list")
        clean_pkgs: list[dict[str, str]] = []
        seen_pkgs: set[tuple[str, str]] = set()
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise validation_error(f"scan_history[{idx}].packages[{pidx}] must be an object")
            require_exact_keys(
                pitem, {"ecosystem", "package", "version"}, f"scan_history[{idx}].packages[{pidx}]"
            )
            eco = validate_ecosystem(pitem["ecosystem"])
            pkg = validate_package_name(pitem["package"])
            ver = validate_version(eco, pitem["version"])
            if (eco, pkg) in seen_pkgs:
                raise validation_error(f"duplicate package in scan_history[{idx}]")
            if version_order(eco, ver) not in release_orders.get((eco, pkg), ()):
                raise validation_error(f"scan_history[{idx}] runs unreleased ({eco}, {pkg}, {ver})")
            seen_pkgs.add((eco, pkg))
            clean_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
        scan_history.append({
            "deployment_id": did,
            "recorded_day": rday,
            "last_scan_day": lsd,
            "packages": clean_pkgs,
        })

    # Exposure intervals
    ei_raw = doc["exposure_intervals"]
    if not isinstance(ei_raw, list):
        raise validation_error("exposure_intervals must be a list")
    exposure_intervals: list[dict[str, Any]] = []
    for idx, iv in enumerate(ei_raw):
        if not isinstance(iv, dict):
            raise validation_error(f"exposure_intervals[{idx}] must be an object")
        require_exact_keys(
            iv,
            {"deployment_id", "advisory_id", "ecosystem", "package", "opened_day", "fix_by", "closed_day"},
            f"exposure_intervals[{idx}]",
        )
        did = validate_id(iv["deployment_id"], f"exposure_intervals[{idx}].deployment_id")
        aid = validate_id(iv["advisory_id"], f"exposure_intervals[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_ids:
            raise validation_error(f"exposure_intervals[{idx}] references unknown deployment or advisory")
        eco = validate_ecosystem(iv["ecosystem"], f"exposure_intervals[{idx}].ecosystem")
        pkg = validate_package_name(iv["package"], f"exposure_intervals[{idx}].package")
        opened = validate_day(iv["opened_day"], f"exposure_intervals[{idx}].opened_day")
        fby = validate_day(iv["fix_by"], f"exposure_intervals[{idx}].fix_by")
        closed = iv["closed_day"]
        if closed is not None:
            closed = validate_day(closed, f"exposure_intervals[{idx}].closed_day")
            if closed < opened:
                raise validation_error(f"exposure_intervals[{idx}].closed_day < opened_day")
        exposure_intervals.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "opened_day": opened,
            "fix_by": fby,
            "closed_day": closed,
        })

    idempotency = _validate_idempotency_list(doc["idempotency"], caller_ids)

    return {
        "highest_day": highest_day,
        "min_as_of_day": min_as_of_day,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "exposures": exposures,
        "freezes": freezes,
        "plans": plans,
        "idempotency": idempotency,
        "settings_history": settings_history,
        "scan_history": scan_history,
        "exposure_intervals": exposure_intervals,
    }


def _upgrade_s3_snapshot_to_s4(s3_snap: dict[str, Any], from_s12: bool) -> dict[str, Any]:
    """Convert a validated Stage 1/2/3 snapshot into the unified Stage 4 internal snapshot."""
    highest_day = s3_snap["highest_day"]
    min_as_of_day = s3_snap["min_as_of_day"]
    seq = 1

    advisories: list[dict[str, Any]] = []
    advisory_revisions: list[dict[str, Any]] = []
    for a in s3_snap["advisories"]:
        advisories.append({
            "advisory_id": a["advisory_id"],
            "ecosystem": a["ecosystem"],
            "package": a["package"],
            "ranges": a["ranges"],
            "severity": a["severity"],
            "likelihood": a["likelihood"],
            "published_day": a["published_day"],
            "exploited_day": a["exploited_day"],
            "exploited_known_day": a["exploited_day"],
            "amended_day": None,
            "withdrawn_day": None,
            "withdrawn_seq": None,
            "withdrawn_received_day": None,
        })
        advisory_revisions.append({
            "advisory_id": a["advisory_id"],
            "day": a["published_day"],
            "seq": seq,
            "received_day": a["published_day"],
            "ranges": a["ranges"],
            "severity": a["severity"],
        })
        seq += 1

    settings_history: list[dict[str, Any]] = []
    for s in s3_snap["settings_history"]:
        settings_history.append({
            "deployment_id": s["deployment_id"],
            "day": s["day"],
            "seq": seq,
            "received_day": s["day"],
            "criticality": s["criticality"],
            "windows": list(s["windows"]),
        })
        seq += 1

    scan_history: list[dict[str, Any]] = []
    for sc in s3_snap["scan_history"]:
        scan_history.append({
            "deployment_id": sc["deployment_id"],
            "recorded_day": sc["recorded_day"],
            "seq": seq,
            "received_day": sc["recorded_day"],
            "last_scan_day": sc["last_scan_day"],
            "packages": sc["packages"],
        })
        seq += 1

    baseline_exposures: list[dict[str, Any]] = []
    if from_s12:
        for e in s3_snap["exposures"]:
            baseline_exposures.append({
                "deployment_id": e["deployment_id"],
                "advisory_id": e["advisory_id"],
                "ecosystem": e["ecosystem"],
                "package": e["package"],
                "version": e["version"],
                "opened_day": e["opened_day"],
            })
    elif min_as_of_day > 0:
        # Preserve earlier opened_day if a Stage 3 export itself was upgraded from Stage 1/2
        dep_pkg_ver: dict[tuple[str, str, str], str] = {}
        for d in s3_snap["deployments"]:
            for p in d["packages"]:
                dep_pkg_ver[(d["deployment_id"], p["ecosystem"], p["package"])] = p["version"]
        seen_be: set[tuple[str, str]] = set()
        for iv in s3_snap["exposure_intervals"]:
            if iv["opened_day"] < min_as_of_day and (iv["closed_day"] is None or iv["closed_day"] >= min_as_of_day):
                pair = (iv["deployment_id"], iv["advisory_id"])
                if pair not in seen_be:
                    seen_be.add(pair)
                    ver = dep_pkg_ver.get((iv["deployment_id"], iv["ecosystem"], iv["package"]), "")
                    if ver:
                        baseline_exposures.append({
                            "deployment_id": iv["deployment_id"],
                            "advisory_id": iv["advisory_id"],
                            "ecosystem": iv["ecosystem"],
                            "package": iv["package"],
                            "version": ver,
                            "opened_day": iv["opened_day"],
                        })

    return {
        "highest_day": highest_day,
        "min_as_of_day": min_as_of_day,
        "min_known_day": highest_day,
        "min_late_scan_day": highest_day,
        "next_seq": seq,
        "callers": s3_snap["callers"],
        "used_tokens": s3_snap["used_tokens"],
        "deployments": s3_snap["deployments"],
        "releases": s3_snap["releases"],
        "advisories": advisories,
        "advisory_revisions": advisory_revisions,
        "acceptances": [],
        "freezes": s3_snap["freezes"],
        "plans": s3_snap["plans"],
        "settings_history": settings_history,
        "scan_history": scan_history,
        "baseline_exposures": baseline_exposures,
        "idempotency": s3_snap["idempotency"],
    }


def _validate_stage4_import(doc: dict[str, Any]) -> dict[str, Any]:
    require_exact_keys(
        doc,
        {
            "format",
            "version",
            "highest_day",
            "min_as_of_day",
            "min_known_day",
            "min_late_scan_day",
            "next_seq",
            "callers",
            "used_tokens",
            "deployments",
            "releases",
            "advisories",
            "advisory_revisions",
            "acceptances",
            "freezes",
            "plans",
            "settings_history",
            "scan_history",
            "baseline_exposures",
            "idempotency",
        },
        "stage-4 export document",
    )
    if not is_strict_int(doc["version"]) or doc["version"] != EXPORT_VERSION_S4:
        raise validation_error("unsupported stage-4 export version")

    highest_day, callers, used_tokens, caller_ids, team_ids = _validate_common_callers_and_tokens(doc)
    min_as_of_day = validate_day(doc["min_as_of_day"], "min_as_of_day")
    min_known_day = validate_day(doc["min_known_day"], "min_known_day")
    min_late_scan_day = validate_day(doc["min_late_scan_day"], "min_late_scan_day")
    if min_as_of_day > highest_day or min_known_day > highest_day or min_late_scan_day > highest_day:
        raise validation_error("min_*_day cannot exceed highest_day")
    next_seq = doc["next_seq"]
    if not is_strict_int(next_seq) or next_seq < 1:
        raise validation_error("next_seq must be an integer >= 1")

    # Releases (with requires)
    releases_raw = doc["releases"]
    if not isinstance(releases_raw, list):
        raise validation_error("releases must be a list")
    release_orders: dict[tuple[str, str], set[tuple[Any, ...]]] = {}
    releases: list[dict[str, Any]] = []
    for idx, r in enumerate(releases_raw):
        if not isinstance(r, dict):
            raise validation_error(f"releases[{idx}] must be an object")
        require_exact_keys(
            r, {"ecosystem", "package", "version", "day", "yanked_day", "requires"}, f"releases[{idx}]"
        )
        eco = validate_ecosystem(r["ecosystem"], f"releases[{idx}].ecosystem")
        pkg = validate_package_name(r["package"], f"releases[{idx}].package")
        ver = validate_version(eco, r["version"], f"releases[{idx}].version")
        day = validate_day(r["day"], f"releases[{idx}].day")
        yday = r["yanked_day"]
        if yday is not None:
            yday = validate_day(yday, f"releases[{idx}].yanked_day")
        reqs = validate_requires(eco, pkg, r["requires"])
        okey = version_order(eco, ver)
        oset = release_orders.setdefault((eco, pkg), set())
        if okey in oset:
            raise validation_error(f"duplicate release ({eco}, {pkg}, {ver})")
        oset.add(okey)
        releases.append({
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "day": day,
            "yanked_day": yday,
            "requires": reqs,
        })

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
        pkgs_raw = d["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error(f"deployments[{idx}].packages must be a list")
        seen_pkgs: set[tuple[str, str]] = set()
        clean_pkgs: list[dict[str, str]] = []
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise validation_error(f"deployments[{idx}].packages[{pidx}] must be an object")
            require_exact_keys(
                pitem, {"ecosystem", "package", "version"}, f"deployments[{idx}].packages[{pidx}]"
            )
            eco = validate_ecosystem(pitem["ecosystem"])
            pkg = validate_package_name(pitem["package"])
            ver = validate_version(eco, pitem["version"])
            if (eco, pkg) in seen_pkgs:
                raise validation_error(f"duplicate package ({eco}, {pkg}) in deployment {did}")
            if version_order(eco, ver) not in release_orders.get((eco, pkg), ()):
                raise validation_error(f"deployments[{idx}] runs unreleased ({eco}, {pkg}, {ver})")
            seen_pkgs.add((eco, pkg))
            clean_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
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
    adv_eco: dict[str, str] = {}
    advisories: list[dict[str, Any]] = []
    for idx, a in enumerate(advs_raw):
        if not isinstance(a, dict):
            raise validation_error(f"advisories[{idx}] must be an object")
        require_exact_keys(
            a,
            {
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
                "exploited_known_day",
                "amended_day",
                "withdrawn_day",
                "withdrawn_seq",
                "withdrawn_received_day",
            },
            f"advisories[{idx}]",
        )
        aid = validate_id(a["advisory_id"], f"advisories[{idx}].advisory_id")
        if aid in adv_eco:
            raise validation_error(f"duplicate advisory_id: {aid}")
        eco = validate_ecosystem(a["ecosystem"], f"advisories[{idx}].ecosystem")
        pkg = validate_package_name(a["package"], f"advisories[{idx}].package")
        ranges = validate_ranges(eco, a["ranges"])
        sev = a["severity"]
        if not is_strict_int(sev) or not (0 <= sev <= 100):
            raise validation_error(f"advisories[{idx}].severity invalid")
        lik = a["likelihood"]
        if not is_strict_int(lik) or not (0 <= lik <= 1000):
            raise validation_error(f"advisories[{idx}].likelihood invalid")
        pub = validate_day(a["published_day"], f"advisories[{idx}].published_day")
        exp = a["exploited_day"]
        exp_k = a["exploited_known_day"]
        if exp is not None:
            exp = validate_day(exp, f"advisories[{idx}].exploited_day")
            exp_k = validate_day(exp_k, f"advisories[{idx}].exploited_known_day")
            if exp < pub or exp_k < exp:
                raise validation_error(f"advisories[{idx}] invalid exploited_day/exploited_known_day")
        elif exp_k is not None:
            raise validation_error(f"advisories[{idx}].exploited_known_day must be null when unexploited")
        amd = a["amended_day"]
        if amd is not None:
            amd = validate_day(amd, f"advisories[{idx}].amended_day")
        wd = a["withdrawn_day"]
        wseq = a["withdrawn_seq"]
        wrec = a["withdrawn_received_day"]
        if wd is not None:
            wd = validate_day(wd, f"advisories[{idx}].withdrawn_day")
            if not is_strict_int(wseq) or wseq < 0:
                raise validation_error(f"advisories[{idx}].withdrawn_seq invalid")
            wrec = validate_day(wrec, f"advisories[{idx}].withdrawn_received_day")
        elif wseq is not None or wrec is not None:
            raise validation_error(f"advisories[{idx}] withdrawn_seq/received_day must be null when active")
        adv_eco[aid] = eco
        advisories.append({
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "published_day": pub,
            "exploited_day": exp,
            "exploited_known_day": exp_k,
            "amended_day": amd,
            "withdrawn_day": wd,
            "withdrawn_seq": wseq,
            "withdrawn_received_day": wrec,
        })

    # Advisory revisions
    revs_raw = doc["advisory_revisions"]
    if not isinstance(revs_raw, list):
        raise validation_error("advisory_revisions must be a list")
    advisory_revisions: list[dict[str, Any]] = []
    for idx, rev in enumerate(revs_raw):
        if not isinstance(rev, dict):
            raise validation_error(f"advisory_revisions[{idx}] must be an object")
        require_exact_keys(
            rev, {"advisory_id", "day", "seq", "received_day", "ranges", "severity"}, f"advisory_revisions[{idx}]"
        )
        aid = validate_id(rev["advisory_id"], f"advisory_revisions[{idx}].advisory_id")
        if aid not in adv_eco:
            raise validation_error(f"advisory_revisions[{idx}] unknown advisory_id")
        rday = validate_day(rev["day"], f"advisory_revisions[{idx}].day")
        rseq = rev["seq"]
        if not is_strict_int(rseq) or rseq < 0:
            raise validation_error(f"advisory_revisions[{idx}].seq invalid")
        rrec = validate_day(rev["received_day"], f"advisory_revisions[{idx}].received_day")
        rranges = validate_ranges(adv_eco[aid], rev["ranges"])
        rsev = rev["severity"]
        if not is_strict_int(rsev) or not (0 <= rsev <= 100):
            raise validation_error(f"advisory_revisions[{idx}].severity invalid")
        advisory_revisions.append({
            "advisory_id": aid,
            "day": rday,
            "seq": rseq,
            "received_day": rrec,
            "ranges": rranges,
            "severity": rsev,
        })

    # Acceptances
    accs_raw = doc["acceptances"]
    if not isinstance(accs_raw, list):
        raise validation_error("acceptances must be a list")
    acceptances: list[dict[str, Any]] = []
    for idx, acc in enumerate(accs_raw):
        if not isinstance(acc, dict):
            raise validation_error(f"acceptances[{idx}] must be an object")
        require_exact_keys(
            acc, {"deployment_id", "advisory_id", "from", "until", "received_day"}, f"acceptances[{idx}]"
        )
        did = validate_id(acc["deployment_id"], f"acceptances[{idx}].deployment_id")
        aid = validate_id(acc["advisory_id"], f"acceptances[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_eco:
            raise validation_error(f"acceptances[{idx}] references unknown deployment or advisory")
        fday = validate_day(acc["from"], f"acceptances[{idx}].from")
        uday = validate_day(acc["until"], f"acceptances[{idx}].until")
        rday = validate_day(acc["received_day"], f"acceptances[{idx}].received_day")
        if uday < fday:
            raise validation_error(f"acceptances[{idx}].until < from")
        acceptances.append({
            "deployment_id": did,
            "advisory_id": aid,
            "from": fday,
            "until": uday,
            "received_day": rday,
        })

    # Freezes
    freezes_raw = doc["freezes"]
    if not isinstance(freezes_raw, list):
        raise validation_error("freezes must be a list")
    freezes: list[dict[str, Any]] = []
    for idx, fz in enumerate(freezes_raw):
        if not isinstance(fz, dict):
            raise validation_error(f"freezes[{idx}] must be an object")
        require_exact_keys(fz, {"deployment_id", "from", "until", "day"}, f"freezes[{idx}]")
        did = validate_id(fz["deployment_id"], f"freezes[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"freezes[{idx}] references unknown deployment")
        day = validate_day(fz["day"], f"freezes[{idx}].day")
        from_d = validate_day(fz["from"], f"freezes[{idx}].from")
        until_d = validate_day(fz["until"], f"freezes[{idx}].until")
        if from_d < day or until_d < from_d:
            raise validation_error(f"freezes[{idx}] invalid day/from/until ordering")
        freezes.append({"deployment_id": did, "from": from_d, "until": until_d, "day": day})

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
            require_exact_keys(
                u, {"deployment_id", "ecosystem", "package", "version"}, f"plans[{idx}].upgrades[{uidx}]"
            )
            eco = validate_ecosystem(u["ecosystem"])
            clean_ups.append({
                "deployment_id": validate_id(u["deployment_id"], "deployment_id"),
                "ecosystem": eco,
                "package": validate_package_name(u["package"], "package"),
                "version": validate_version(eco, u["version"], "version"),
            })
        plan_days.add(day)
        plans.append({"day": day, "slots": slots, "upgrades": clean_ups})

    # Settings history
    sh_raw = doc["settings_history"]
    if not isinstance(sh_raw, list):
        raise validation_error("settings_history must be a list")
    settings_history: list[dict[str, Any]] = []
    for idx, s in enumerate(sh_raw):
        if not isinstance(s, dict):
            raise validation_error(f"settings_history[{idx}] must be an object")
        require_exact_keys(
            s, {"deployment_id", "day", "seq", "received_day", "criticality", "windows"}, f"settings_history[{idx}]"
        )
        did = validate_id(s["deployment_id"], f"settings_history[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"settings_history[{idx}] references unknown deployment")
        sseq = s["seq"]
        if not is_strict_int(sseq) or sseq < 0:
            raise validation_error(f"settings_history[{idx}].seq invalid")
        settings_history.append({
            "deployment_id": did,
            "day": validate_day(s["day"], f"settings_history[{idx}].day"),
            "seq": sseq,
            "received_day": validate_day(s["received_day"], f"settings_history[{idx}].received_day"),
            "criticality": validate_criticality(s["criticality"]),
            "windows": validate_windows(s["windows"]),
        })

    # Scan history
    sch_raw = doc["scan_history"]
    if not isinstance(sch_raw, list):
        raise validation_error("scan_history must be a list")
    scan_history: list[dict[str, Any]] = []
    for idx, sc in enumerate(sch_raw):
        if not isinstance(sc, dict):
            raise validation_error(f"scan_history[{idx}] must be an object")
        require_exact_keys(
            sc,
            {"deployment_id", "recorded_day", "seq", "received_day", "last_scan_day", "packages"},
            f"scan_history[{idx}]",
        )
        did = validate_id(sc["deployment_id"], f"scan_history[{idx}].deployment_id")
        if did not in dep_ids:
            raise validation_error(f"scan_history[{idx}] references unknown deployment")
        rday = validate_day(sc["recorded_day"], f"scan_history[{idx}].recorded_day")
        sseq = sc["seq"]
        if not is_strict_int(sseq) or sseq < 0:
            raise validation_error(f"scan_history[{idx}].seq invalid")
        rec_day = validate_day(sc["received_day"], f"scan_history[{idx}].received_day")
        lsd = sc["last_scan_day"]
        if lsd is not None:
            lsd = validate_day(lsd, f"scan_history[{idx}].last_scan_day")
        pkgs_raw = sc["packages"]
        if not isinstance(pkgs_raw, list):
            raise validation_error(f"scan_history[{idx}].packages must be a list")
        clean_pkgs: list[dict[str, str]] = []
        seen_pkgs: set[tuple[str, str]] = set()
        for pidx, pitem in enumerate(pkgs_raw):
            if not isinstance(pitem, dict):
                raise validation_error(f"scan_history[{idx}].packages[{pidx}] must be an object")
            require_exact_keys(
                pitem, {"ecosystem", "package", "version"}, f"scan_history[{idx}].packages[{pidx}]"
            )
            eco = validate_ecosystem(pitem["ecosystem"])
            pkg = validate_package_name(pitem["package"])
            ver = validate_version(eco, pitem["version"])
            if (eco, pkg) in seen_pkgs:
                raise validation_error(f"duplicate package in scan_history[{idx}]")
            if version_order(eco, ver) not in release_orders.get((eco, pkg), ()):
                raise validation_error(f"scan_history[{idx}] runs unreleased ({eco}, {pkg}, {ver})")
            seen_pkgs.add((eco, pkg))
            clean_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
        scan_history.append({
            "deployment_id": did,
            "recorded_day": rday,
            "seq": sseq,
            "received_day": rec_day,
            "last_scan_day": lsd,
            "packages": clean_pkgs,
        })

    # Baseline exposures (for S1/S2 upgraded states)
    be_raw = doc["baseline_exposures"]
    if not isinstance(be_raw, list):
        raise validation_error("baseline_exposures must be a list")
    baseline_exposures: list[dict[str, Any]] = []
    for idx, be in enumerate(be_raw):
        if not isinstance(be, dict):
            raise validation_error(f"baseline_exposures[{idx}] must be an object")
        require_exact_keys(
            be,
            {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day"},
            f"baseline_exposures[{idx}]",
        )
        did = validate_id(be["deployment_id"], f"baseline_exposures[{idx}].deployment_id")
        aid = validate_id(be["advisory_id"], f"baseline_exposures[{idx}].advisory_id")
        if did not in dep_ids or aid not in adv_eco:
            raise validation_error(f"baseline_exposures[{idx}] references unknown deployment or advisory")
        eco = validate_ecosystem(be["ecosystem"], f"baseline_exposures[{idx}].ecosystem")
        pkg = validate_package_name(be["package"], f"baseline_exposures[{idx}].package")
        ver = validate_version(eco, be["version"], f"baseline_exposures[{idx}].version")
        opened = validate_day(be["opened_day"], f"baseline_exposures[{idx}].opened_day")
        baseline_exposures.append({
            "deployment_id": did,
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "version": ver,
            "opened_day": opened,
        })

    idempotency = _validate_idempotency_list(doc["idempotency"], caller_ids)

    return {
        "highest_day": highest_day,
        "min_as_of_day": min_as_of_day,
        "min_known_day": min_known_day,
        "min_late_scan_day": min_late_scan_day,
        "next_seq": next_seq,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "advisory_revisions": advisory_revisions,
        "acceptances": acceptances,
        "freezes": freezes,
        "plans": plans,
        "settings_history": settings_history,
        "scan_history": scan_history,
        "baseline_exposures": baseline_exposures,
        "idempotency": idempotency,
    }


def validate_import_document(doc: dict[str, Any]) -> dict[str, Any]:
    """Accept Stage 4, Stage 3, Stage 2, and Stage 1 exported state documents; reject anything else with 422."""
    fmt = doc.get("format")
    if fmt == EXPORT_FORMAT_S4:
        return _validate_stage4_import(doc)
    if fmt == EXPORT_FORMAT_S3:
        return _upgrade_s3_snapshot_to_s4(_validate_stage3_import(doc), from_s12=False)
    if fmt == EXPORT_FORMAT_S2:
        return _upgrade_s3_snapshot_to_s4(_validate_stage2_import(doc), from_s12=True)
    if fmt == EXPORT_FORMAT_S1:
        return _upgrade_s3_snapshot_to_s4(_validate_stage1_import(doc), from_s12=True)
    raise validation_error("unrecognized export format")
