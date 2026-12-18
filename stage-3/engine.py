"""Thread-safe domain engine for Exposure Stage 3."""
from __future__ import annotations

import bisect
import json
import threading
from typing import Any

from planner import build_plan
from storage import Storage
from validation import (
    EXPORT_FORMAT_S3,
    EXPORT_VERSION_S3,
    ApiError,
    calc_fix_by,
    calc_weight,
    canonical_json,
    compile_requires,
    parse_json_object,
    validate_advisory_body,
    validate_as_of_only_query,
    validate_change_body,
    validate_exploited_body,
    validate_exposures_query,
    validate_freeze_body,
    validate_idempotency_key,
    validate_import_document,
    validate_plan_body,
    validate_release_body,
    validate_reset_body,
    validate_scan_body,
    validate_token_body,
    validate_yank_body,
)
from versions import compile_ranges, version_in_ranges, version_order


def _dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


class ExposureEngine:
    """In-memory mirror + crash-safe SQLite backing for Exposure Stages 1, 2, and 3."""

    def __init__(self, data_dir: str):
        self._lock = threading.RLock()
        self._storage = Storage(data_dir)
        self.highest_day: int = 0
        self.min_as_of_day: int = 0
        self.callers: dict[str, dict[str, Any]] = {}
        self.token_to_caller: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        self.sorted_dep_ids: list[str] = []
        # (eco, pkg) -> {order_key: {"ecosystem", "package", "version", "day", "yanked_day", "requires", "compiled_requires"}}
        self.releases_by_order: dict[tuple[str, str], dict[tuple[Any, ...], dict[str, Any]]] = {}
        # (eco, pkg) -> sorted list of (order_key, orig_version_str)
        self.releases_sorted: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisories_by_pkg: dict[tuple[str, str], list[str]] = {}
        self.open_by_dep: dict[str, dict[str, dict[str, Any]]] = {}
        self.freezes: list[dict[str, Any]] = []
        self.freezes_by_dep: dict[str, list[tuple[int, int]]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        # Historical state for exact as_of reads
        self.settings_history_seq: list[dict[str, Any]] = []
        self.settings_history: dict[str, list[dict[str, Any]]] = {}
        self.settings_days: dict[str, list[int]] = {}
        self.scan_history_seq: list[dict[str, Any]] = []
        self.scan_history: dict[str, list[dict[str, Any]]] = {}
        self.scan_days: dict[str, list[int]] = {}
        self.exposure_intervals: list[dict[str, Any]] = []
        self.exposure_intervals_by_dep: dict[str, dict[str, list[dict[str, Any]]]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}
        self._load_from_snapshot(self._storage.load_all())

    def close(self) -> None:
        with self._lock:
            self._storage.close()

    def _load_from_snapshot(self, snap: dict[str, Any]) -> None:
        self.highest_day = snap["highest_day"]
        self.min_as_of_day = snap.get("min_as_of_day", 0)
        self.callers = {}
        self.token_to_caller = {}
        for c in snap["callers"]:
            rec = {
                "caller_id": c["caller_id"],
                "role": c["role"],
                "team_id": c["team_id"],
                "token": c["token"],
            }
            self.callers[c["caller_id"]] = rec
            self.token_to_caller[c["token"]] = c["caller_id"]

        self.used_tokens = set(snap["used_tokens"])

        self.deployments = {}
        self.open_by_dep = {}
        self.settings_history = {}
        self.settings_days = {}
        self.scan_history = {}
        self.scan_days = {}
        self.exposure_intervals_by_dep = {}
        for d in snap["deployments"]:
            did = d["deployment_id"]
            pkg_map: dict[tuple[str, str], str] = {}
            for p in d["packages"]:
                pkg_map[(p["ecosystem"], p["package"])] = p["version"]
            self.deployments[did] = {
                "deployment_id": did,
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "windows_set": frozenset(d["windows"]),
                "packages": pkg_map,
                "last_scan_day": d["last_scan_day"],
                "via_cache": None,
            }
            self.open_by_dep[did] = {}
            self.settings_history[did] = []
            self.settings_days[did] = []
            self.scan_history[did] = []
            self.scan_days[did] = []
            self.exposure_intervals_by_dep[did] = {}
        self.sorted_dep_ids = sorted(self.deployments.keys())

        self.releases_by_order = {}
        self.releases_sorted = {}
        for r in snap["releases"]:
            eco, pkg, ver, day, yday = (
                r["ecosystem"],
                r["package"],
                r["version"],
                r["day"],
                r["yanked_day"],
            )
            reqs = [
                {
                    "package": req["package"],
                    "range": {
                        "introduced": req["range"]["introduced"],
                        "fixed": req["range"]["fixed"],
                    },
                }
                for req in r.get("requires", ())
            ]
            pk = (eco, pkg)
            ok = version_order(eco, ver)
            self.releases_by_order.setdefault(pk, {})[ok] = {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "yanked_day": yday,
                "requires": reqs,
                "compiled_requires": compile_requires(eco, reqs),
            }
            self.releases_sorted.setdefault(pk, []).append((ok, ver))
        for rel_list in self.releases_sorted.values():
            rel_list.sort()

        self.advisories = {}
        self.advisories_by_pkg = {}
        for a in snap["advisories"]:
            aid = a["advisory_id"]
            eco, pkg = a["ecosystem"], a["package"]
            ranges_copy = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in a["ranges"]]
            self.advisories[aid] = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges_copy,
                "compiled_ranges": compile_ranges(eco, ranges_copy),
                "severity": a["severity"],
                "likelihood": a["likelihood"],
                "published_day": a["published_day"],
                "exploited_day": a["exploited_day"],
            }
            self.advisories_by_pkg.setdefault((eco, pkg), []).append(aid)

        for e in snap["exposures"]:
            did, aid = e["deployment_id"], e["advisory_id"]
            self.open_by_dep.setdefault(did, {})[aid] = {
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": e["ecosystem"],
                "package": e["package"],
                "version": e["version"],
                "opened_day": e["opened_day"],
                "fix_by": e["fix_by"],
            }

        self.freezes = []
        self.freezes_by_dep = {}
        for fz in snap.get("freezes", ()):
            rec = {
                "deployment_id": fz["deployment_id"],
                "from": fz["from"],
                "until": fz["until"],
                "day": fz["day"],
            }
            self.freezes.append(rec)
            self.freezes_by_dep.setdefault(rec["deployment_id"], []).append((rec["from"], rec["until"]))

        self.plans = {}
        for p in snap["plans"]:
            self.plans[p["day"]] = {
                "day": p["day"],
                "slots": p["slots"],
                "upgrades": [dict(u) for u in p["upgrades"]],
            }

        self.settings_history_seq = []
        for s in snap.get("settings_history", ()):
            rec = {
                "deployment_id": s["deployment_id"],
                "day": s["day"],
                "criticality": s["criticality"],
                "windows": list(s["windows"]),
            }
            self.settings_history_seq.append(rec)
            self.settings_history.setdefault(rec["deployment_id"], []).append(rec)
        for did, sh_list in self.settings_history.items():
            sh_list.sort(key=lambda item: item["day"])
            self.settings_days[did] = [item["day"] for item in sh_list]

        self.scan_history_seq = []
        for sc in snap.get("scan_history", ()):
            pkgs_copy = [dict(p) for p in sc["packages"]]
            pkg_map = {(p["ecosystem"], p["package"]): p["version"] for p in pkgs_copy}
            rec = {
                "deployment_id": sc["deployment_id"],
                "recorded_day": sc["recorded_day"],
                "last_scan_day": sc["last_scan_day"],
                "packages": pkgs_copy,
                "pkg_map": pkg_map,
            }
            self.scan_history_seq.append(rec)
            self.scan_history.setdefault(rec["deployment_id"], []).append(rec)
        for did, sc_list in self.scan_history.items():
            sc_list.sort(key=lambda item: item["recorded_day"])
            self.scan_days[did] = [item["recorded_day"] for item in sc_list]

        self.exposure_intervals = []
        for iv in snap.get("exposure_intervals", ()):
            rec = {
                "deployment_id": iv["deployment_id"],
                "advisory_id": iv["advisory_id"],
                "ecosystem": iv["ecosystem"],
                "package": iv["package"],
                "opened_day": iv["opened_day"],
                "fix_by": iv["fix_by"],
                "closed_day": iv["closed_day"],
            }
            self.exposure_intervals.append(rec)
            self.exposure_intervals_by_dep.setdefault(rec["deployment_id"], {}).setdefault(
                rec["advisory_id"], []
            ).append(rec)

        self.idempotency = {}
        for rec in snap["idempotency"]:
            self.idempotency[(rec["caller_id"], rec["key"])] = {
                "path": rec["path"],
                "body_canonical": rec["body_canonical"],
                "status_code": rec["status_code"],
                "response_json": _dumps(rec["response"]),
            }

    # --- Helpers -----------------------------------------------------------------------

    def _authenticate(self, auth_header: str | None) -> dict[str, Any]:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise ApiError(401, "unauthenticated", "missing or invalid bearer token")
        token = auth_header[7:]
        caller_id = self.token_to_caller.get(token)
        if caller_id is None:
            raise ApiError(401, "unauthenticated", "unknown token")
        return self.callers[caller_id]

    @staticmethod
    def _require_role(caller: dict[str, Any], allowed: tuple[str, ...]) -> None:
        if caller["role"] not in allowed:
            raise ApiError(403, "forbidden", "caller is not permitted to perform this operation")

    def _require_advisory(self, advisory_id: str) -> dict[str, Any]:
        adv = self.advisories.get(advisory_id)
        if adv is None:
            raise ApiError(404, "not_found", f"advisory not found: {advisory_id}")
        return adv

    def _require_deployment(
        self, deployment_id: str, caller: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        dep = self.deployments.get(deployment_id)
        if dep is None:
            raise ApiError(404, "not_found", f"deployment not found: {deployment_id}")
        if caller is not None and caller["role"] == "team" and dep["team_id"] != caller["team_id"]:
            raise ApiError(404, "not_found", f"deployment not found: {deployment_id}")
        return dep

    def _check_idempotency(
        self, caller_id: str, idem_key: str, path: str, body_canonical: str
    ) -> tuple[int, str] | None:
        existing = self.idempotency.get((caller_id, idem_key))
        if existing is None:
            return None
        if existing["path"] == path and existing["body_canonical"] == body_canonical:
            return (existing["status_code"], existing["response_json"])
        raise ApiError(
            409,
            "idempotency_key_reuse",
            "idempotency key was already used with a different path or body",
        )

    def _cache_refusal(
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        err: ApiError,
    ) -> tuple[int, str]:
        resp_json = _dumps(err.to_dict())
        self._storage.save_idempotency_only(
            caller_id, idem_key, path, body_canonical, err.status, resp_json
        )
        self.idempotency[(caller_id, idem_key)] = {
            "path": path,
            "body_canonical": body_canonical,
            "status_code": err.status,
            "response_json": resp_json,
        }
        return (err.status, resp_json)

    @staticmethod
    def _format_packages_list(pkg_map: dict[tuple[str, str], str]) -> list[dict[str, str]]:
        return [
            {"ecosystem": eco, "package": pkg, "version": ver}
            for (eco, pkg), ver in sorted(pkg_map.items())
        ]

    @classmethod
    def _format_deployment(cls, dep: dict[str, Any]) -> dict[str, Any]:
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": dep["criticality"],
            "windows": list(dep["windows"]),
            "packages": cls._format_packages_list(dep["packages"]),
            "last_scan_day": dep["last_scan_day"],
        }

    @staticmethod
    def _format_advisory(adv: dict[str, Any]) -> dict[str, Any]:
        return {
            "advisory_id": adv["advisory_id"],
            "ecosystem": adv["ecosystem"],
            "package": adv["package"],
            "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in adv["ranges"]],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": adv["published_day"],
            "exploited_day": adv["exploited_day"],
        }

    def _compute_via(self, pkg_map: dict[tuple[str, str], str]) -> dict[tuple[str, str], list[str]]:
        """Compute sorted unique top-level package names reaching each running package."""
        if not pkg_map:
            return {}
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for pk, ver in pkg_map.items():
            eco = pk[0]
            rel = self.releases_by_order.get(pk, {}).get(version_order(eco, ver))
            if rel is None or not rel["requires"]:
                edges[pk] = []
                continue
            dep_edges: list[tuple[str, str]] = []
            for req in rel["requires"]:
                dep_pk = (eco, req["package"])
                if dep_pk in pkg_map:
                    dep_edges.append(dep_pk)
                    required.add(dep_pk)
            edges[pk] = dep_edges

        via_sets: dict[tuple[str, str], set[str]] = {pk: set() for pk in pkg_map}
        for top in sorted(pkg_map.keys() - required):
            top_name = top[1]
            seen: set[tuple[str, str]] = set()
            stack = [top]
            while stack:
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    via_sets[cur].add(top_name)
                    stack.extend(edges[cur])
        return {pk: sorted(names) for pk, names in via_sets.items()}

    def _get_live_via(self, dep: dict[str, Any]) -> dict[tuple[str, str], list[str]]:
        cached = dep["via_cache"]
        if cached is None:
            cached = self._compute_via(dep["packages"])
            dep["via_cache"] = cached
        return cached

    def _settings_at(self, deployment_id: str, as_of: int) -> tuple[int, list[int]]:
        days = self.settings_days.get(deployment_id)
        if days:
            idx = bisect.bisect_right(days, as_of) - 1
            if idx >= 0:
                rec = self.settings_history[deployment_id][idx]
                return rec["criticality"], rec["windows"]
        dep = self.deployments[deployment_id]
        return dep["criticality"], dep["windows"]

    def _scan_at(self, deployment_id: str, as_of: int) -> dict[str, Any] | None:
        days = self.scan_days.get(deployment_id)
        if not days:
            return None
        idx = bisect.bisect_right(days, as_of) - 1
        if idx < 0:
            return None
        return self.scan_history[deployment_id][idx]

    @staticmethod
    def _active_interval_at(iv_list: list[dict[str, Any]], as_of: int) -> dict[str, Any] | None:
        for iv in iv_list:
            if iv["opened_day"] <= as_of and (iv["closed_day"] is None or iv["closed_day"] > as_of):
                return iv
        return None

    # --- Public endpoint handlers ------------------------------------------------------

    def handle_health(self) -> tuple[int, str]:
        return (200, '{"status":"ok"}')

    def handle_reset(self, raw_body: bytes) -> tuple[int, None]:
        parsed = validate_reset_body(parse_json_object(raw_body))
        callers: list[dict[str, Any]] = [
            {"caller_id": "feed", "role": "feed", "team_id": None, "token": parsed["feed_token"]},
            {"caller_id": "scanner", "role": "scanner", "team_id": None, "token": parsed["scanner_token"]},
            {"caller_id": "ops", "role": "ops", "team_id": None, "token": parsed["ops_token"]},
        ]
        used_tokens = [parsed["feed_token"], parsed["scanner_token"], parsed["ops_token"]]
        for t in parsed["teams"]:
            callers.append({
                "caller_id": f"team:{t['team_id']}",
                "role": "team",
                "team_id": t["team_id"],
                "token": t["token"],
            })
            used_tokens.append(t["token"])

        deployments = [
            {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
                "packages": [],
                "last_scan_day": None,
            }
            for d in parsed["deployments"]
        ]

        settings_history = [
            {
                "deployment_id": d["deployment_id"],
                "day": 0,
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
            }
            for d in deployments
        ]

        snapshot = {
            "highest_day": 0,
            "min_as_of_day": 0,
            "callers": callers,
            "used_tokens": sorted(used_tokens),
            "deployments": deployments,
            "releases": [],
            "advisories": [],
            "exposures": [],
            "freezes": [],
            "plans": [],
            "settings_history": settings_history,
            "scan_history": [],
            "exposure_intervals": [],
            "idempotency": [],
        }

        with self._lock:
            self._storage.replace_all(snapshot)
            self._load_from_snapshot(snapshot)
        return (204, None)

    def handle_export(self) -> tuple[int, str]:
        with self._lock:
            releases_out = []
            for pk in sorted(self.releases_by_order.keys()):
                by_ord = self.releases_by_order[pk]
                for ok, _ in self.releases_sorted[pk]:
                    r = by_ord[ok]
                    releases_out.append({
                        "ecosystem": r["ecosystem"],
                        "package": r["package"],
                        "version": r["version"],
                        "day": r["day"],
                        "yanked_day": r["yanked_day"],
                        "requires": [
                            {
                                "package": req["package"],
                                "range": {
                                    "introduced": req["range"]["introduced"],
                                    "fixed": req["range"]["fixed"],
                                },
                            }
                            for req in r["requires"]
                        ],
                    })

            doc = {
                "format": EXPORT_FORMAT_S3,
                "version": EXPORT_VERSION_S3,
                "highest_day": self.highest_day,
                "min_as_of_day": self.min_as_of_day,
                "callers": [
                    {
                        "caller_id": c["caller_id"],
                        "role": c["role"],
                        "team_id": c["team_id"],
                        "token": c["token"],
                    }
                    for _, c in sorted(self.callers.items())
                ],
                "used_tokens": sorted(self.used_tokens),
                "deployments": [
                    {
                        "deployment_id": dep["deployment_id"],
                        "team_id": dep["team_id"],
                        "criticality": dep["criticality"],
                        "windows": list(dep["windows"]),
                        "packages": self._format_packages_list(dep["packages"]),
                        "last_scan_day": dep["last_scan_day"],
                    }
                    for did in self.sorted_dep_ids
                    for dep in (self.deployments[did],)
                ],
                "releases": releases_out,
                "advisories": [
                    self._format_advisory(self.advisories[aid])
                    for aid in sorted(self.advisories.keys())
                ],
                "exposures": [
                    {
                        "deployment_id": e["deployment_id"],
                        "advisory_id": e["advisory_id"],
                        "ecosystem": e["ecosystem"],
                        "package": e["package"],
                        "version": e["version"],
                        "opened_day": e["opened_day"],
                        "fix_by": e["fix_by"],
                    }
                    for did in self.sorted_dep_ids
                    for aid in sorted(self.open_by_dep[did].keys())
                    for e in (self.open_by_dep[did][aid],)
                ],
                "freezes": [dict(f) for f in self.freezes],
                "plans": [
                    {
                        "day": p["day"],
                        "slots": p["slots"],
                        "upgrades": [dict(u) for u in p["upgrades"]],
                    }
                    for _, p in sorted(self.plans.items())
                ],
                "settings_history": [
                    {
                        "deployment_id": s["deployment_id"],
                        "day": s["day"],
                        "criticality": s["criticality"],
                        "windows": list(s["windows"]),
                    }
                    for s in self.settings_history_seq
                ],
                "scan_history": [
                    {
                        "deployment_id": sc["deployment_id"],
                        "recorded_day": sc["recorded_day"],
                        "last_scan_day": sc["last_scan_day"],
                        "packages": [dict(p) for p in sc["packages"]],
                    }
                    for sc in self.scan_history_seq
                ],
                "exposure_intervals": [
                    {
                        "deployment_id": iv["deployment_id"],
                        "advisory_id": iv["advisory_id"],
                        "ecosystem": iv["ecosystem"],
                        "package": iv["package"],
                        "opened_day": iv["opened_day"],
                        "fix_by": iv["fix_by"],
                        "closed_day": iv["closed_day"],
                    }
                    for iv in self.exposure_intervals
                ],
                "idempotency": [
                    {
                        "caller_id": cid,
                        "key": key,
                        "path": rec["path"],
                        "body_canonical": rec["body_canonical"],
                        "status_code": rec["status_code"],
                        "response": json.loads(rec["response_json"]),
                    }
                    for (cid, key), rec in sorted(self.idempotency.items())
                ],
            }
            return (200, _dumps(doc))

    def handle_import(self, raw_body: bytes) -> tuple[int, None]:
        snapshot = validate_import_document(parse_json_object(raw_body))
        with self._lock:
            self._storage.replace_all(snapshot)
            self._load_from_snapshot(snapshot)
        return (204, None)

    def handle_post_tokens(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/tokens"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("ops",))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_token_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            if "role" in body:
                target_cid = body["role"]
            else:
                target_cid = f"team:{body['team_id']}"
                if target_cid not in self.callers:
                    return self._cache_refusal(
                        caller["caller_id"], idem_key, path, body_canon,
                        ApiError(404, "not_found", f"unknown team_id: {body['team_id']}"),
                    )

            new_token = body["token"]
            if new_token in self.used_tokens:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "token_taken", "token is already in use or was previously used"),
                )

            new_highest = max(self.highest_day, day)
            if "role" in body:
                resp_obj = {"token": {"role": body["role"], "day": day}}
            else:
                resp_obj = {"token": {"team_id": body["team_id"], "day": day}}
            resp_json = _dumps(resp_obj)

            self._storage.commit_token_rotation(
                target_cid,
                new_token,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            target_caller = self.callers[target_cid]
            old_token = target_caller["token"]
            self.token_to_caller.pop(old_token, None)
            target_caller["token"] = new_token
            self.token_to_caller[new_token] = target_cid
            self.used_tokens.add(new_token)
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_post_releases(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/releases"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("feed",))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_release_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            eco, pkg, ver, reqs = body["ecosystem"], body["package"], body["version"], body["requires"]
            pk = (eco, pkg)
            ok = version_order(eco, ver)
            if ok in self.releases_by_order.get(pk, ()):
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_released", f"{eco} {pkg} {ver} is already released"),
                )

            new_highest = max(self.highest_day, day)
            resp_json = _dumps({
                "release": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": reqs,
                }
            })

            self._storage.commit_release(
                eco, pkg, ver, day, reqs, new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            self.releases_by_order.setdefault(pk, {})[ok] = {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": day,
                "yanked_day": None,
                "requires": reqs,
                "compiled_requires": compile_requires(eco, reqs),
            }
            rel_list = self.releases_sorted.setdefault(pk, [])
            bisect.insort(rel_list, (ok, ver))
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 201,
                "response_json": resp_json,
            }
            return (201, resp_json)

    def handle_post_yanks(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/yanks"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("feed",))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_yank_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            eco, pkg, ver = body["ecosystem"], body["package"], body["version"]
            pk = (eco, pkg)
            ok = version_order(eco, ver)
            rel = self.releases_by_order.get(pk, {}).get(ok)
            if rel is None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "unknown_release", f"unreleased version: {eco} {pkg} {ver}"),
                )
            if rel["yanked_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_yanked", f"release already yanked: {eco} {pkg} {rel['version']}"),
                )

            orig_ver = rel["version"]
            new_highest = max(self.highest_day, day)
            resp_json = _dumps({
                "yank": {"ecosystem": eco, "package": pkg, "version": orig_ver, "day": day}
            })

            self._storage.commit_yank(
                eco, pkg, orig_ver, day, new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            rel["yanked_day"] = day
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_post_freezes(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/freezes"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("team", "ops"))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_freeze_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            did = body["deployment_id"]
            dep = self.deployments.get(did)
            if dep is None or (caller["role"] == "team" and dep["team_id"] != caller["team_id"]):
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(404, "not_found", f"deployment not found: {did}"),
                )

            from_d, until_d = body["from"], body["until"]
            new_highest = max(self.highest_day, day)
            freeze_obj = {
                "deployment_id": did,
                "from": from_d,
                "until": until_d,
                "day": day,
            }
            resp_json = _dumps({"freeze": freeze_obj})

            self._storage.commit_freeze(
                did, from_d, until_d, day, new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            self.freezes.append(freeze_obj)
            self.freezes_by_dep.setdefault(did, []).append((from_d, until_d))
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 201,
                "response_json": resp_json,
            }
            return (201, resp_json)

    def handle_post_advisories(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/advisories"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("feed",))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_advisory_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            aid = body["advisory_id"]
            if aid in self.advisories:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_exists", f"advisory already exists: {aid}"),
                )

            eco, pkg = body["ecosystem"], body["package"]
            pk = (eco, pkg)
            ranges = body["ranges"]
            compiled = compile_ranges(eco, ranges)
            sev = body["severity"]
            fby = calc_fix_by(day, sev)

            opened_rows: list[tuple[str, str, str, str, str, int, int]] = []
            for did, dep in self.deployments.items():
                running_v = dep["packages"].get(pk)
                if running_v is not None and version_in_ranges(version_order(eco, running_v), compiled):
                    opened_rows.append((did, aid, eco, pkg, running_v, day, fby))

            adv_record = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            new_highest = max(self.highest_day, day)
            resp_json = _dumps({"advisory": adv_record})

            self._storage.commit_advisory(
                adv_record,
                opened_rows,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            self.advisories[aid] = {**adv_record, "compiled_ranges": compiled}
            self.advisories_by_pkg.setdefault(pk, []).append(aid)
            for did, _, _, _, running_v, opened_d, due in opened_rows:
                self.open_by_dep[did][aid] = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": running_v,
                    "opened_day": opened_d,
                    "fix_by": due,
                }
                iv_rec = {
                    "deployment_id": did,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "opened_day": opened_d,
                    "fix_by": due,
                    "closed_day": None,
                }
                self.exposure_intervals.append(iv_rec)
                self.exposure_intervals_by_dep[did].setdefault(aid, []).append(iv_rec)
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 201,
                "response_json": resp_json,
            }
            return (201, resp_json)

    def handle_post_advisory_exploited(
        self,
        advisory_id: str,
        path: str,
        auth_header: str | None,
        idem_headers: list[str] | None,
        raw_body: bytes,
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("feed",))
            adv = self._require_advisory(advisory_id)
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_exploited_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            if adv["exploited_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_exploited", f"advisory already exploited: {advisory_id}"),
                )

            new_highest = max(self.highest_day, day)
            out_adv = self._format_advisory(adv)
            out_adv["exploited_day"] = day
            resp_json = _dumps({"advisory": out_adv})

            self._storage.commit_exploited(
                advisory_id, day, new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            adv["exploited_day"] = day
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_get_advisory(self, advisory_id: str, auth_header: str | None) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("ops",))
            adv = self._require_advisory(advisory_id)
            return (200, _dumps({"advisory": self._format_advisory(adv)}))

    def handle_post_scan(
        self,
        deployment_id: str,
        path: str,
        auth_header: str | None,
        idem_headers: list[str] | None,
        raw_body: bytes,
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("scanner",))
            dep = self._require_deployment(deployment_id)
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_scan_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            new_packages: dict[tuple[str, str], str] = {}
            for item in body["packages"]:
                eco, pkg, ver = item["ecosystem"], item["package"], item["version"]
                pk = (eco, pkg)
                ok = version_order(eco, ver)
                if ok not in self.releases_by_order.get(pk, ()):
                    return self._cache_refusal(
                        caller["caller_id"], idem_key, path, body_canon,
                        ApiError(409, "unknown_release", f"unreleased package version: {eco} {pkg} {ver}"),
                    )
                new_packages[pk] = ver

            # Reconcile exposures for deployment_id (using scan's version spelling)
            holding: dict[str, tuple[str, str, str]] = {}
            for pk, ver in new_packages.items():
                eco, pkg = pk
                ok = version_order(eco, ver)
                for aid in self.advisories_by_pkg.get(pk, ()):
                    adv = self.advisories[aid]
                    if version_in_ranges(ok, adv["compiled_ranges"]):
                        holding[aid] = (eco, pkg, ver)

            current_open = self.open_by_dep[deployment_id]
            closed_aids = [aid for aid in current_open if aid not in holding]
            updated_versions: list[tuple[str, str, str]] = []
            opened_rows: list[tuple[str, str, str, str, str, int, int]] = []

            for aid, (eco, pkg, ver) in holding.items():
                if aid in current_open:
                    if current_open[aid]["version"] != ver:
                        updated_versions.append((ver, deployment_id, aid))
                else:
                    adv = self.advisories[aid]
                    fby = calc_fix_by(day, adv["severity"])
                    opened_rows.append((deployment_id, aid, eco, pkg, ver, day, fby))

            new_highest = max(self.highest_day, day)
            formatted_pkgs = self._format_packages_list(new_packages)
            resp_dep = {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": formatted_pkgs,
                "last_scan_day": day,
            }
            resp_json = _dumps({"deployment": resp_dep})

            self._storage.commit_scan(
                deployment_id,
                formatted_pkgs,
                day,
                closed_aids,
                updated_versions,
                opened_rows,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            dep["packages"] = new_packages
            dep["last_scan_day"] = day
            dep["via_cache"] = None
            scan_rec = {
                "deployment_id": deployment_id,
                "recorded_day": day,
                "last_scan_day": day,
                "packages": formatted_pkgs,
                "pkg_map": new_packages,
            }
            self.scan_history_seq.append(scan_rec)
            self.scan_history[deployment_id].append(scan_rec)
            self.scan_days[deployment_id].append(day)

            dep_ivs = self.exposure_intervals_by_dep[deployment_id]
            for aid in closed_aids:
                del current_open[aid]
                iv_list = dep_ivs.get(aid)
                if iv_list:
                    for iv in reversed(iv_list):
                        if iv["closed_day"] is None:
                            iv["closed_day"] = day
                            break
            for ver, _, aid in updated_versions:
                current_open[aid]["version"] = ver
            for _, aid, eco, pkg, ver, opened_d, due in opened_rows:
                current_open[aid] = {
                    "deployment_id": deployment_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": opened_d,
                    "fix_by": due,
                }
                iv_rec = {
                    "deployment_id": deployment_id,
                    "advisory_id": aid,
                    "ecosystem": eco,
                    "package": pkg,
                    "opened_day": opened_d,
                    "fix_by": due,
                    "closed_day": None,
                }
                self.exposure_intervals.append(iv_rec)
                dep_ivs.setdefault(aid, []).append(iv_rec)
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_get_deployment(
        self,
        deployment_id: str,
        auth_header: str | None,
        query_params: dict[str, list[str]],
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("team", "ops"))
            dep = self._require_deployment(deployment_id, caller)
            as_of = validate_as_of_only_query(query_params, self.min_as_of_day, self.highest_day)
            if as_of is None:
                return (200, _dumps({"deployment": self._format_deployment(dep)}))

            crit, wins = self._settings_at(deployment_id, as_of)
            scan_rec = self._scan_at(deployment_id, as_of)
            return (
                200,
                _dumps({
                    "deployment": {
                        "deployment_id": dep["deployment_id"],
                        "team_id": dep["team_id"],
                        "criticality": crit,
                        "windows": list(wins),
                        "packages": [dict(p) for p in scan_rec["packages"]] if scan_rec is not None else [],
                        "last_scan_day": scan_rec["last_scan_day"] if scan_rec is not None else None,
                    }
                }),
            )

    def handle_post_change(
        self,
        deployment_id: str,
        path: str,
        auth_header: str | None,
        idem_headers: list[str] | None,
        raw_body: bytes,
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("ops",))
            dep = self._require_deployment(deployment_id)
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_change_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            new_crit = body.get("criticality", dep["criticality"])
            new_windows = list(body["windows"]) if "windows" in body else list(dep["windows"])
            new_highest = max(self.highest_day, day)

            resp_dep = {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": new_crit,
                "windows": new_windows,
                "packages": self._format_packages_list(dep["packages"]),
                "last_scan_day": dep["last_scan_day"],
            }
            resp_json = _dumps({"deployment": resp_dep})

            self._storage.commit_change(
                deployment_id,
                new_crit,
                new_windows,
                day,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            dep["criticality"] = new_crit
            dep["windows"] = new_windows
            dep["windows_set"] = frozenset(new_windows)
            sh_rec = {
                "deployment_id": deployment_id,
                "day": day,
                "criticality": new_crit,
                "windows": list(new_windows),
            }
            self.settings_history_seq.append(sh_rec)
            self.settings_history[deployment_id].append(sh_rec)
            self.settings_days[deployment_id].append(day)
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_get_exposures(
        self, auth_header: str | None, query_params: dict[str, list[str]]
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("team", "ops"))
            filter_dep_id, filter_eco, limit, after, as_of = validate_exposures_query(
                query_params, self.min_as_of_day, self.highest_day
            )

            if filter_dep_id is not None:
                self._require_deployment(filter_dep_id, caller)
                dep_ids = [filter_dep_id]
            elif caller["role"] == "team":
                tid = caller["team_id"]
                dep_ids = [did for did in self.sorted_dep_ids if self.deployments[did]["team_id"] == tid]
            else:
                dep_ids = self.sorted_dep_ids

            rows: list[dict[str, Any]] = []
            has_more = False

            if as_of is None:
                highest = self.highest_day
                for did in dep_ids:
                    if after is not None and did < after[0]:
                        continue
                    dep_open = self.open_by_dep.get(did)
                    if not dep_open:
                        continue
                    via_map: dict[tuple[str, str], list[str]] | None = None
                    for aid in sorted(dep_open.keys()):
                        if after is not None and did == after[0] and aid <= after[1]:
                            continue
                        e = dep_open[aid]
                        if filter_eco is not None and e["ecosystem"] != filter_eco:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        if via_map is None:
                            via_map = self._get_live_via(self.deployments[did])
                        adv = self.advisories[aid]
                        pk = (e["ecosystem"], e["package"])
                        rows.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": e["ecosystem"],
                            "package": e["package"],
                            "version": e["version"],
                            "via": via_map.get(pk, []),
                            "opened_day": e["opened_day"],
                            "fix_by": e["fix_by"],
                            "exploited": adv["exploited_day"] is not None,
                            "overdue": highest > e["fix_by"],
                        })
                    if has_more:
                        break
            else:
                for did in dep_ids:
                    if after is not None and did < after[0]:
                        continue
                    scan_rec = self._scan_at(did, as_of)
                    if scan_rec is None:
                        continue
                    dep_ivs = self.exposure_intervals_by_dep.get(did)
                    if not dep_ivs:
                        continue
                    via_map = None
                    pkg_map = scan_rec["pkg_map"]
                    for aid in sorted(dep_ivs.keys()):
                        if after is not None and did == after[0] and aid <= after[1]:
                            continue
                        iv = self._active_interval_at(dep_ivs[aid], as_of)
                        if iv is None:
                            continue
                        if filter_eco is not None and iv["ecosystem"] != filter_eco:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        if via_map is None:
                            via_map = self._compute_via(pkg_map)
                        adv = self.advisories[aid]
                        pk = (iv["ecosystem"], iv["package"])
                        rows.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": iv["ecosystem"],
                            "package": iv["package"],
                            "version": pkg_map[pk],
                            "via": via_map.get(pk, []),
                            "opened_day": iv["opened_day"],
                            "fix_by": iv["fix_by"],
                            "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= as_of,
                            "overdue": as_of > iv["fix_by"],
                        })
                    if has_more:
                        break

            return (200, _dumps({"exposures": rows, "has_more": has_more}))

    def handle_post_plans(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/plans"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("ops",))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_plan_body(raw_obj)
            body_canon = canonical_json(raw_obj)

            replay = self._check_idempotency(caller["caller_id"], idem_key, path, body_canon)
            if replay is not None:
                return replay

            day = body["day"]
            if day < self.highest_day:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "stale_time", f"day {day} is lower than highest accepted day {self.highest_day}"),
                )

            if day in self.plans:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_planned", f"a plan already exists for day {day}"),
                )

            slots = body["slots"]
            upgrades = build_plan(
                day=day,
                slots=slots,
                deployments=self.deployments,
                releases_sorted=self.releases_sorted,
                releases_by_order=self.releases_by_order,
                advisories=self.advisories,
                advisories_by_pkg=self.advisories_by_pkg,
                open_by_dep=self.open_by_dep,
                freezes_by_dep=self.freezes_by_dep,
            )

            new_highest = max(self.highest_day, day)
            plan_obj = {"day": day, "slots": slots, "upgrades": upgrades}
            resp_json = _dumps({"plan": plan_obj})

            self._storage.commit_plan(
                day,
                slots,
                upgrades,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            self.plans[day] = plan_obj
            self.highest_day = new_highest
            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 201,
                "response_json": resp_json,
            }
            return (201, resp_json)

    def handle_get_summary(
        self, auth_header: str | None, query_params: dict[str, list[str]]
    ) -> tuple[int, str]:
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("ops",))
            as_of = validate_as_of_only_query(query_params, self.min_as_of_day, self.highest_day)

            open_count = 0
            overdue_count = 0
            exploited_count = 0
            total_risk = 0

            if as_of is None:
                d = self.highest_day
                for did, dep_open in self.open_by_dep.items():
                    if not dep_open:
                        continue
                    crit = self.deployments[did]["criticality"]
                    for aid, exp in dep_open.items():
                        adv = self.advisories[aid]
                        open_count += 1
                        is_overdue = d > exp["fix_by"]
                        is_exploited_flag = adv["exploited_day"] is not None
                        is_exploited_on_day = is_exploited_flag and adv["exploited_day"] <= d
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited_flag:
                            exploited_count += 1
                        total_risk += calc_weight(crit, adv["severity"], is_exploited_on_day, is_overdue)
            else:
                d = as_of
                for did, dep_ivs in self.exposure_intervals_by_dep.items():
                    if not dep_ivs:
                        continue
                    crit: int | None = None
                    for aid, iv_list in dep_ivs.items():
                        iv = self._active_interval_at(iv_list, d)
                        if iv is None:
                            continue
                        if crit is None:
                            crit, _ = self._settings_at(did, d)
                        adv = self.advisories[aid]
                        open_count += 1
                        is_overdue = d > iv["fix_by"]
                        is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited:
                            exploited_count += 1
                        total_risk += calc_weight(crit, adv["severity"], is_exploited, is_overdue)

            return (
                200,
                _dumps({
                    "day": d,
                    "open_exposures": open_count,
                    "overdue": overdue_count,
                    "exploited_open": exploited_count,
                    "risk": total_risk,
                }),
            )
