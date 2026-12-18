"""Thread-safe domain engine for Exposure Stage 4."""
from __future__ import annotations

import bisect
import json
import threading
from typing import Any

from planner import build_plan
from storage import Storage
from validation import (
    EXPORT_FORMAT_S4,
    EXPORT_VERSION_S4,
    ApiError,
    calc_fix_by,
    calc_weight,
    canonical_json,
    compile_requires,
    parse_json_object,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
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
    validate_summary_query,
    validate_token_body,
    validate_withdrawal_body,
    validate_yank_body,
)
from versions import compile_ranges, version_in_ranges, version_order

LATE_SCAN_WINDOW = 14


def _dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


class ExposureEngine:
    """In-memory mirror + crash-safe SQLite backing for Exposure Stages 1 through 4."""

    def __init__(self, data_dir: str):
        self._lock = threading.RLock()
        self._storage = Storage(data_dir)
        self.highest_day: int = 0
        self.min_as_of_day: int = 0
        self.min_known_day: int = 0
        self.min_late_scan_day: int = 0
        self.next_seq: int = 1
        self.callers: dict[str, dict[str, Any]] = {}
        self.token_to_caller: dict[str, str] = {}
        self.used_tokens: set[str] = set()
        self.deployments: dict[str, dict[str, Any]] = {}
        self.sorted_dep_ids: list[str] = []
        self.releases_by_order: dict[tuple[str, str], dict[tuple[Any, ...], dict[str, Any]]] = {}
        self.releases_sorted: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisories_by_pkg: dict[tuple[str, str], list[str]] = {}
        self.advisory_revisions_seq: list[dict[str, Any]] = []
        self.acceptances_seq: list[dict[str, Any]] = []
        self.acceptances_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self.freezes: list[dict[str, Any]] = []
        self.freezes_by_dep: dict[str, list[tuple[int, int]]] = {}
        self.plans: dict[int, dict[str, Any]] = {}
        self.settings_history_seq: list[dict[str, Any]] = []
        self.settings_history: dict[str, list[dict[str, Any]]] = {}
        self.settings_days: dict[str, list[int]] = {}
        self.scan_history_seq: list[dict[str, Any]] = []
        self.scans_by_dep: dict[str, list[dict[str, Any]]] = {}
        self.scan_days: dict[str, list[int]] = {}
        self.late_scans_by_dep: dict[str, list[dict[str, Any]]] = {}
        self.baseline_exposures_seq: list[dict[str, Any]] = []
        self.baseline_exposures_by_dep: dict[str, dict[str, int]] = {}
        self.dep_timeline: dict[str, dict[str, Any]] = {}
        self._known_timeline_cache: dict[tuple[str, int], list[dict[str, Any]]] = {}
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}
        self._load_from_snapshot(self._storage.load_all())

    def close(self) -> None:
        with self._lock:
            self._storage.close()

    def _load_from_snapshot(self, snap: dict[str, Any]) -> None:
        self.highest_day = snap["highest_day"]
        self.min_as_of_day = snap.get("min_as_of_day", 0)
        self.min_known_day = snap.get("min_known_day", 0)
        self.min_late_scan_day = snap.get("min_late_scan_day", 0)
        self.next_seq = snap.get("next_seq", 1)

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
        self.settings_history = {}
        self.settings_days = {}
        self.scans_by_dep = {}
        self.scan_days = {}
        self.late_scans_by_dep = {}
        self.baseline_exposures_by_dep = {}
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
            }
            self.settings_history[did] = []
            self.settings_days[did] = []
            self.scans_by_dep[did] = []
            self.scan_days[did] = []
            self.late_scans_by_dep[did] = []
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
                "exploited_known_day": a["exploited_known_day"],
                "amended_day": a["amended_day"],
                "withdrawn_day": a["withdrawn_day"],
                "withdrawn_seq": a["withdrawn_seq"],
                "withdrawn_received_day": a["withdrawn_received_day"],
                "revisions": [],
            }
            self.advisories_by_pkg.setdefault((eco, pkg), []).append(aid)

        self.advisory_revisions_seq = []
        for rev in snap.get("advisory_revisions", ()):
            aid = rev["advisory_id"]
            adv = self.advisories[aid]
            eco = adv["ecosystem"]
            ranges_copy = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in rev["ranges"]]
            rec = {
                "advisory_id": aid,
                "day": rev["day"],
                "seq": rev["seq"],
                "received_day": rev["received_day"],
                "ranges": ranges_copy,
                "compiled_ranges": compile_ranges(eco, ranges_copy),
                "severity": rev["severity"],
            }
            self.advisory_revisions_seq.append(rec)
            adv["revisions"].append(rec)
        for adv in self.advisories.values():
            adv["revisions"].sort(key=lambda r: (r["day"], r["seq"]))

        self.acceptances_seq = []
        self.acceptances_by_pair = {}
        for acc in snap.get("acceptances", ()):
            rec = {
                "deployment_id": acc["deployment_id"],
                "advisory_id": acc["advisory_id"],
                "from": acc["from"],
                "until": acc["until"],
                "received_day": acc["received_day"],
            }
            self.acceptances_seq.append(rec)
            self.acceptances_by_pair.setdefault((rec["deployment_id"], rec["advisory_id"]), []).append(rec)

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
                "seq": s["seq"],
                "received_day": s["received_day"],
                "criticality": s["criticality"],
                "windows": list(s["windows"]),
            }
            self.settings_history_seq.append(rec)
            self.settings_history.setdefault(rec["deployment_id"], []).append(rec)
        for did, sh_list in self.settings_history.items():
            sh_list.sort(key=lambda item: (item["day"], item["seq"]))
            self.settings_days[did] = [item["day"] for item in sh_list]

        self.scan_history_seq = []
        for sc in snap.get("scan_history", ()):
            pkgs_copy = [dict(p) for p in sc["packages"]]
            pkg_map = {(p["ecosystem"], p["package"]): p["version"] for p in pkgs_copy}
            rec = {
                "deployment_id": sc["deployment_id"],
                "recorded_day": sc["recorded_day"],
                "seq": sc["seq"],
                "received_day": sc["received_day"],
                "last_scan_day": sc["last_scan_day"],
                "packages": pkgs_copy,
                "pkg_map": pkg_map,
            }
            self.scan_history_seq.append(rec)
            did = rec["deployment_id"]
            self.scans_by_dep.setdefault(did, []).append(rec)
            if rec["recorded_day"] < rec["received_day"]:
                self.late_scans_by_dep.setdefault(did, []).append(rec)
        for did, sc_list in self.scans_by_dep.items():
            sc_list.sort(key=lambda item: (item["recorded_day"], item["seq"]))
            self.scan_days[did] = [item["recorded_day"] for item in sc_list]

        self.baseline_exposures_seq = []
        for be in snap.get("baseline_exposures", ()):
            rec = {
                "deployment_id": be["deployment_id"],
                "advisory_id": be["advisory_id"],
                "ecosystem": be["ecosystem"],
                "package": be["package"],
                "version": be["version"],
                "opened_day": be["opened_day"],
            }
            self.baseline_exposures_seq.append(rec)
            self.baseline_exposures_by_dep.setdefault(rec["deployment_id"], {})[
                rec["advisory_id"]
            ] = rec["opened_day"]

        self.idempotency = {}
        for rec in snap["idempotency"]:
            self.idempotency[(rec["caller_id"], rec["key"])] = {
                "path": rec["path"],
                "body_canonical": rec["body_canonical"],
                "status_code": rec["status_code"],
                "response_json": _dumps(rec["response"]),
            }

        self._known_timeline_cache = {}
        self.dep_timeline = {}
        for did in self.sorted_dep_ids:
            self.dep_timeline[did] = self._build_deployment_timeline(did, known_cutoff=None)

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
            "amended_day": adv["amended_day"],
            "withdrawn_day": adv["withdrawn_day"],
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

    def _advisory_covering_at(
        self, advisory_id: str, day: int, seq: int, known_cutoff: int | None = None
    ) -> tuple[tuple[tuple[Any, ...] | None, tuple[Any, ...] | None], ...] | None:
        adv = self.advisories[advisory_id]
        wd = adv["withdrawn_day"]
        if wd is not None:
            if known_cutoff is None or adv["withdrawn_received_day"] <= known_cutoff:
                if (wd, adv["withdrawn_seq"]) <= (day, seq):
                    return None
        chosen_rev = None
        for rev in adv["revisions"]:
            if known_cutoff is not None and rev["received_day"] > known_cutoff:
                continue
            if (rev["day"], rev["seq"]) <= (day, seq):
                chosen_rev = rev
            else:
                break
        return chosen_rev["compiled_ranges"] if chosen_rev is not None else None

    def _severity_on(self, advisory_id: str, day: int, known_cutoff: int | None = None) -> int:
        adv = self.advisories[advisory_id]
        sev = adv["revisions"][0]["severity"]
        for rev in adv["revisions"]:
            if known_cutoff is not None and rev["received_day"] > known_cutoff:
                continue
            if rev["day"] <= day:
                sev = rev["severity"]
            else:
                break
        return sev

    def _accepted_until(
        self, did: str, aid: str, day: int, known_cutoff: int | None = None
    ) -> int | None:
        best: int | None = None
        for acc in self.acceptances_by_pair.get((did, aid), ()):
            if known_cutoff is not None and acc["received_day"] > known_cutoff:
                continue
            if acc["from"] <= day <= acc["until"]:
                if best is None or acc["until"] > best:
                    best = acc["until"]
        return best

    def _apply_moment_to_state(
        self,
        live: dict[str, Any],
        day: int,
        seq: int,
        running: dict[tuple[str, str], str] | None = None,
        advisory_id: str | None = None,
        known_cutoff: int | None = None,
    ) -> None:
        if running is not None:
            live["running"] = running
            live["via"] = self._compute_via(running)
            check: set[str] = set(live["held"].keys())
            for pk in running:
                for aid in self.advisories_by_pkg.get(pk, ()):
                    check.add(aid)
        else:
            assert advisory_id is not None
            check = {advisory_id}

        for aid in sorted(check):
            adv = self.advisories[aid]
            pk = (adv["ecosystem"], adv["package"])
            v = live["running"].get(pk)
            cov = self._advisory_covering_at(aid, day, seq, known_cutoff)
            rec = live["held"].get(aid)
            if v is None or cov is None or not version_in_ranges(version_order(pk[0], v), cov):
                if rec is not None:
                    rec["closed_day"] = day
                    del live["held"][aid]
                continue
            if rec is None:
                rec = {
                    "advisory_id": aid,
                    "ecosystem": pk[0],
                    "package": pk[1],
                    "opened_day": day,
                    "closed_day": None,
                    "changes": [],
                }
                live["held"][aid] = rec
                live["made"].append(rec)
            via_val = live["via"].get(pk, [])
            changes = rec["changes"]
            if changes and changes[-1][0] == day:
                changes.pop()
            if not changes or changes[-1][1] != v or changes[-1][2] != via_val:
                changes.append([day, v, via_val])

    def _build_deployment_timeline(
        self, did: str, known_cutoff: int | None = None
    ) -> dict[str, Any]:
        live: dict[str, Any] = {"running": {}, "via": {}, "held": {}, "made": []}
        scans = self.scans_by_dep.get(did, ())
        if known_cutoff is not None:
            scans = [sc for sc in scans if sc["received_day"] <= known_cutoff]
        if not scans:
            return live

        ran_pkgs: set[tuple[str, str]] = set()
        moments: list[tuple[int, int, dict[tuple[str, str], str] | None, str | None]] = []
        for sc in scans:
            pm = sc["pkg_map"]
            ran_pkgs.update(pm.keys())
            moments.append((sc["recorded_day"], sc["seq"], pm, None))

        for pk in ran_pkgs:
            for aid in self.advisories_by_pkg.get(pk, ()):
                adv = self.advisories[aid]
                for rev in adv["revisions"]:
                    if known_cutoff is not None and rev["received_day"] > known_cutoff:
                        continue
                    moments.append((rev["day"], rev["seq"], None, aid))
                if adv["withdrawn_day"] is not None:
                    if known_cutoff is None or adv["withdrawn_received_day"] <= known_cutoff:
                        moments.append((adv["withdrawn_day"], adv["withdrawn_seq"], None, aid))

        moments.sort(key=lambda m: (m[0], m[1]))

        be_map = self.baseline_exposures_by_dep.get(did)
        first_scan_applied = False
        has_scan = False
        for m_day, m_seq, running, aid in moments:
            if running is None and not has_scan:
                continue
            if running is not None:
                has_scan = True
            self._apply_moment_to_state(
                live, m_day, m_seq, running=running, advisory_id=aid, known_cutoff=known_cutoff
            )
            if running is not None and not first_scan_applied:
                first_scan_applied = True
                if be_map:
                    for b_aid, b_opened in be_map.items():
                        rec = live["held"].get(b_aid)
                        if rec is not None and b_opened < rec["opened_day"]:
                            rec["opened_day"] = b_opened
                            if rec["changes"]:
                                rec["changes"][0][0] = min(rec["changes"][0][0], b_opened)
        return live

    def _timeline_made_for_read(
        self, did: str, as_of: int, known: int | None
    ) -> list[dict[str, Any]]:
        if known is None:
            return self.dep_timeline[did]["made"]
        # Only rebuild if `did` received a late scan after `known` dated <= `as_of`
        needs_rebuild = False
        for sc in self.late_scans_by_dep.get(did, ()):
            if sc["recorded_day"] <= as_of and sc["received_day"] > known:
                needs_rebuild = True
                break
        if not needs_rebuild:
            return self.dep_timeline[did]["made"]
        ck = (did, known)
        cached = self._known_timeline_cache.get(ck)
        if cached is None:
            cached = self._build_deployment_timeline(did, known_cutoff=known)["made"]
            self._known_timeline_cache[ck] = cached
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
        return self.scans_by_dep[deployment_id][idx]

    @staticmethod
    def _change_at(changes: list[list[Any]], day: int) -> tuple[str, list[str]]:
        chosen = changes[0]
        for c in changes:
            if c[0] <= day:
                chosen = c
            else:
                break
        return chosen[1], chosen[2]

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
                "seq": 0,
                "received_day": 0,
                "criticality": d["criticality"],
                "windows": list(d["windows"]),
            }
            for d in deployments
        ]

        snapshot = {
            "highest_day": 0,
            "min_as_of_day": 0,
            "min_known_day": 0,
            "min_late_scan_day": 0,
            "next_seq": 1,
            "callers": callers,
            "used_tokens": sorted(used_tokens),
            "deployments": deployments,
            "releases": [],
            "advisories": [],
            "advisory_revisions": [],
            "acceptances": [],
            "freezes": [],
            "plans": [],
            "settings_history": settings_history,
            "scan_history": [],
            "baseline_exposures": [],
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

            advisories_out = []
            for aid in sorted(self.advisories.keys()):
                a = self.advisories[aid]
                advisories_out.append({
                    "advisory_id": a["advisory_id"],
                    "ecosystem": a["ecosystem"],
                    "package": a["package"],
                    "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in a["ranges"]],
                    "severity": a["severity"],
                    "likelihood": a["likelihood"],
                    "published_day": a["published_day"],
                    "exploited_day": a["exploited_day"],
                    "exploited_known_day": a["exploited_known_day"],
                    "amended_day": a["amended_day"],
                    "withdrawn_day": a["withdrawn_day"],
                    "withdrawn_seq": a["withdrawn_seq"],
                    "withdrawn_received_day": a["withdrawn_received_day"],
                })

            doc = {
                "format": EXPORT_FORMAT_S4,
                "version": EXPORT_VERSION_S4,
                "highest_day": self.highest_day,
                "min_as_of_day": self.min_as_of_day,
                "min_known_day": self.min_known_day,
                "min_late_scan_day": self.min_late_scan_day,
                "next_seq": self.next_seq,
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
                "advisories": advisories_out,
                "advisory_revisions": [
                    {
                        "advisory_id": rev["advisory_id"],
                        "day": rev["day"],
                        "seq": rev["seq"],
                        "received_day": rev["received_day"],
                        "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in rev["ranges"]],
                        "severity": rev["severity"],
                    }
                    for rev in self.advisory_revisions_seq
                ],
                "acceptances": [
                    {
                        "deployment_id": acc["deployment_id"],
                        "advisory_id": acc["advisory_id"],
                        "from": acc["from"],
                        "until": acc["until"],
                        "received_day": acc["received_day"],
                    }
                    for acc in self.acceptances_seq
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
                        "seq": s["seq"],
                        "received_day": s["received_day"],
                        "criticality": s["criticality"],
                        "windows": list(s["windows"]),
                    }
                    for s in self.settings_history_seq
                ],
                "scan_history": [
                    {
                        "deployment_id": sc["deployment_id"],
                        "recorded_day": sc["recorded_day"],
                        "seq": sc["seq"],
                        "received_day": sc["received_day"],
                        "last_scan_day": sc["last_scan_day"],
                        "packages": [dict(p) for p in sc["packages"]],
                    }
                    for sc in self.scan_history_seq
                ],
                "baseline_exposures": [dict(be) for be in self.baseline_exposures_seq],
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

    def handle_post_acceptances(
        self, auth_header: str | None, idem_headers: list[str] | None, raw_body: bytes
    ) -> tuple[int, str]:
        path = "/acceptances"
        with self._lock:
            caller = self._authenticate(auth_header)
            self._require_role(caller, ("team", "ops"))
            idem_key = validate_idempotency_key(idem_headers)
            raw_obj = parse_json_object(raw_body)
            body = validate_acceptance_body(raw_obj)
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

            aid = body["advisory_id"]
            if aid not in self.dep_timeline[did]["held"]:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "not_exposed", f"deployment {did} has no open exposure to {aid}"),
                )

            until_d = body["until"]
            new_highest = max(self.highest_day, day)
            received_day = new_highest
            acc_out = {
                "deployment_id": did,
                "advisory_id": aid,
                "from": day,
                "until": until_d,
            }
            resp_json = _dumps({"acceptance": acc_out})

            self._storage.commit_acceptance(
                did, aid, day, until_d, received_day, new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            acc_rec = {**acc_out, "received_day": received_day}
            self.acceptances_seq.append(acc_rec)
            self.acceptances_by_pair.setdefault((did, aid), []).append(acc_rec)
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

            seq = self.next_seq
            new_next_seq = seq + 1
            new_highest = max(self.highest_day, day)
            received_day = new_highest

            adv_record = {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": sev,
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }
            resp_json = _dumps({"advisory": adv_record})

            self._storage.commit_advisory(
                adv_record,
                seq,
                received_day,
                new_highest,
                new_next_seq,
                (caller["caller_id"], idem_key, path, body_canon, 201, resp_json),
            )

            rev_rec = {
                "advisory_id": aid,
                "day": day,
                "seq": seq,
                "received_day": received_day,
                "ranges": ranges,
                "compiled_ranges": compiled,
                "severity": sev,
            }
            self.advisories[aid] = {
                **adv_record,
                "compiled_ranges": compiled,
                "exploited_known_day": None,
                "withdrawn_seq": None,
                "withdrawn_received_day": None,
                "revisions": [rev_rec],
            }
            self.advisories_by_pkg.setdefault(pk, []).append(aid)
            self.advisory_revisions_seq.append(rev_rec)
            self.highest_day = new_highest
            self.next_seq = new_next_seq

            for did, live in self.dep_timeline.items():
                if pk in live["running"]:
                    self._apply_moment_to_state(live, day, seq, advisory_id=aid)

            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 201,
                "response_json": resp_json,
            }
            return (201, resp_json)

    def handle_post_advisory_amendment(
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
            body = validate_amendment_body(adv["ecosystem"], raw_obj)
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

            if adv["withdrawn_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "withdrawn", f"advisory already withdrawn: {advisory_id}"),
                )

            new_ranges = body["ranges"] if "ranges" in body else [dict(r) for r in adv["ranges"]]
            new_compiled = compile_ranges(adv["ecosystem"], new_ranges) if "ranges" in body else adv["compiled_ranges"]
            new_sev = body["severity"] if "severity" in body else adv["severity"]

            seq = self.next_seq
            new_next_seq = seq + 1
            new_highest = max(self.highest_day, day)
            received_day = new_highest

            out_adv = self._format_advisory(adv)
            out_adv["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]} for r in new_ranges]
            out_adv["severity"] = new_sev
            out_adv["amended_day"] = day
            resp_json = _dumps({"advisory": out_adv})

            self._storage.commit_amendment(
                advisory_id,
                new_ranges,
                new_sev,
                day,
                seq,
                received_day,
                new_highest,
                new_next_seq,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            rev_rec = {
                "advisory_id": advisory_id,
                "day": day,
                "seq": seq,
                "received_day": received_day,
                "ranges": new_ranges,
                "compiled_ranges": new_compiled,
                "severity": new_sev,
            }
            adv["ranges"] = new_ranges
            adv["compiled_ranges"] = new_compiled
            adv["severity"] = new_sev
            adv["amended_day"] = day
            adv["revisions"].append(rev_rec)
            self.advisory_revisions_seq.append(rev_rec)
            self.highest_day = new_highest
            self.next_seq = new_next_seq

            pk = (adv["ecosystem"], adv["package"])
            for did, live in self.dep_timeline.items():
                if pk in live["running"] or advisory_id in live["held"]:
                    self._apply_moment_to_state(live, day, seq, advisory_id=advisory_id)

            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

    def handle_post_advisory_withdrawal(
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
            body = validate_withdrawal_body(raw_obj)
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

            if adv["withdrawn_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "withdrawn", f"advisory already withdrawn: {advisory_id}"),
                )

            seq = self.next_seq
            new_next_seq = seq + 1
            new_highest = max(self.highest_day, day)
            received_day = new_highest

            out_adv = self._format_advisory(adv)
            out_adv["withdrawn_day"] = day
            resp_json = _dumps({"advisory": out_adv})

            self._storage.commit_withdrawal(
                advisory_id,
                day,
                seq,
                received_day,
                new_highest,
                new_next_seq,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            adv["withdrawn_day"] = day
            adv["withdrawn_seq"] = seq
            adv["withdrawn_received_day"] = received_day
            self.highest_day = new_highest
            self.next_seq = new_next_seq

            for did, live in self.dep_timeline.items():
                if advisory_id in live["held"]:
                    self._apply_moment_to_state(live, day, seq, advisory_id=advisory_id)

            self.idempotency[(caller["caller_id"], idem_key)] = {
                "path": path,
                "body_canonical": body_canon,
                "status_code": 200,
                "response_json": resp_json,
            }
            return (200, resp_json)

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

            if adv["withdrawn_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "withdrawn", f"advisory already withdrawn: {advisory_id}"),
                )

            if adv["exploited_day"] is not None:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(409, "already_exploited", f"advisory already exploited: {advisory_id}"),
                )

            since = body["since"]
            if since < adv["published_day"]:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(
                        409,
                        "before_publication",
                        f"since {since} is earlier than published_day {adv['published_day']}",
                    ),
                )

            new_highest = max(self.highest_day, day)
            known_day = new_highest
            out_adv = self._format_advisory(adv)
            out_adv["exploited_day"] = since
            resp_json = _dumps({"advisory": out_adv})

            self._storage.commit_exploited(
                advisory_id,
                since,
                known_day,
                new_highest,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            adv["exploited_day"] = since
            adv["exploited_known_day"] = known_day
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
            min_allowed = max(self.min_late_scan_day, self.highest_day - LATE_SCAN_WINDOW)
            if day < min_allowed:
                return self._cache_refusal(
                    caller["caller_id"], idem_key, path, body_canon,
                    ApiError(
                        409,
                        "stale_time",
                        f"scan day {day} is lower than minimum allowed day {min_allowed}",
                    ),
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

            old_highest = self.highest_day
            seq = self.next_seq
            new_next_seq = seq + 1
            new_highest = max(old_highest, day)
            received_day = new_highest

            dep_scans = self.scans_by_dep[deployment_id]
            prev_latest_moment = (
                (dep_scans[-1]["recorded_day"], dep_scans[-1]["seq"]) if dep_scans else (-1, -1)
            )
            is_newest_scan = (day, seq) > prev_latest_moment

            scan_pkgs_formatted = self._format_packages_list(new_packages)
            if is_newest_scan:
                latest_packages = new_packages
                latest_pkgs_formatted = scan_pkgs_formatted
            else:
                latest_packages = dep["packages"]
                latest_pkgs_formatted = self._format_packages_list(latest_packages)

            latest_scan_day = (
                day if dep["last_scan_day"] is None else max(dep["last_scan_day"], day)
            )

            resp_dep = {
                "deployment_id": dep["deployment_id"],
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": latest_pkgs_formatted,
                "last_scan_day": latest_scan_day,
            }
            resp_json = _dumps({"deployment": resp_dep})

            self._storage.commit_scan(
                deployment_id,
                scan_pkgs_formatted,
                day,
                seq,
                received_day,
                latest_pkgs_formatted,
                latest_scan_day,
                new_highest,
                new_next_seq,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            dep["packages"] = latest_packages
            dep["last_scan_day"] = latest_scan_day
            self.highest_day = new_highest
            self.next_seq = new_next_seq

            scan_rec = {
                "deployment_id": deployment_id,
                "recorded_day": day,
                "seq": seq,
                "received_day": received_day,
                "last_scan_day": day,
                "packages": scan_pkgs_formatted,
                "pkg_map": new_packages,
            }
            self.scan_history_seq.append(scan_rec)
            if is_newest_scan:
                dep_scans.append(scan_rec)
                self.scan_days[deployment_id].append(day)
            else:
                idx = bisect.bisect_right(self.scan_days[deployment_id], day)
                dep_scans.insert(idx, scan_rec)
                self.scan_days[deployment_id].insert(idx, day)

            if day < old_highest:
                self.late_scans_by_dep[deployment_id].append(scan_rec)
                self._known_timeline_cache.clear()
                self.dep_timeline[deployment_id] = self._build_deployment_timeline(
                    deployment_id, known_cutoff=None
                )
            else:
                self._apply_moment_to_state(
                    self.dep_timeline[deployment_id], day, seq, running=new_packages
                )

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
            seq = self.next_seq
            new_next_seq = seq + 1
            new_highest = max(self.highest_day, day)
            received_day = new_highest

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
                seq,
                received_day,
                new_highest,
                new_next_seq,
                (caller["caller_id"], idem_key, path, body_canon, 200, resp_json),
            )

            dep["criticality"] = new_crit
            dep["windows"] = new_windows
            dep["windows_set"] = frozenset(new_windows)
            sh_rec = {
                "deployment_id": deployment_id,
                "day": day,
                "seq": seq,
                "received_day": received_day,
                "criticality": new_crit,
                "windows": list(new_windows),
            }
            self.settings_history_seq.append(sh_rec)
            self.settings_history[deployment_id].append(sh_rec)
            self.settings_days[deployment_id].append(day)
            self.highest_day = new_highest
            self.next_seq = new_next_seq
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
            filter_dep_id, filter_eco, limit, after, as_of, known = validate_exposures_query(
                query_params, self.min_as_of_day, self.min_known_day, self.highest_day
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
                d = self.highest_day
                for did in dep_ids:
                    if after is not None and did < after[0]:
                        continue
                    held = self.dep_timeline[did]["held"]
                    if not held:
                        continue
                    for aid in sorted(held.keys()):
                        if after is not None and did == after[0] and aid <= after[1]:
                            continue
                        rec = held[aid]
                        if filter_eco is not None and rec["ecosystem"] != filter_eco:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        adv = self.advisories[aid]
                        ver, via = rec["changes"][-1][1], rec["changes"][-1][2]
                        fby = calc_fix_by(rec["opened_day"], adv["severity"])
                        acc_until = self._accepted_until(did, aid, d)
                        rows.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": rec["ecosystem"],
                            "package": rec["package"],
                            "version": ver,
                            "via": via,
                            "opened_day": rec["opened_day"],
                            "fix_by": fby,
                            "exploited": adv["exploited_day"] is not None and adv["exploited_day"] <= d,
                            "overdue": d > fby and acc_until is None,
                            "accepted_until": acc_until,
                        })
                    if has_more:
                        break
            else:
                d = as_of
                for did in dep_ids:
                    if after is not None and did < after[0]:
                        continue
                    made = self._timeline_made_for_read(did, d, known)
                    if not made:
                        continue
                    active = [
                        rec
                        for rec in made
                        if rec["opened_day"] <= d
                        and (rec["closed_day"] is None or rec["closed_day"] > d)
                    ]
                    if not active:
                        continue
                    active.sort(key=lambda r: r["advisory_id"])
                    for rec in active:
                        aid = rec["advisory_id"]
                        if after is not None and did == after[0] and aid <= after[1]:
                            continue
                        if filter_eco is not None and rec["ecosystem"] != filter_eco:
                            continue
                        if len(rows) >= limit:
                            has_more = True
                            break
                        adv = self.advisories[aid]
                        ver, via = self._change_at(rec["changes"], d)
                        sev = self._severity_on(aid, d, known)
                        fby = calc_fix_by(rec["opened_day"], sev)
                        acc_until = self._accepted_until(did, aid, d, known)
                        is_exp = (
                            adv["exploited_day"] is not None
                            and adv["exploited_day"] <= d
                            and (known is None or adv["exploited_known_day"] <= known)
                        )
                        rows.append({
                            "deployment_id": did,
                            "advisory_id": aid,
                            "ecosystem": rec["ecosystem"],
                            "package": rec["package"],
                            "version": ver,
                            "via": via,
                            "opened_day": rec["opened_day"],
                            "fix_by": fby,
                            "exploited": is_exp,
                            "overdue": d > fby and acc_until is None,
                            "accepted_until": acc_until,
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
            open_by_dep = {did: self.dep_timeline[did]["held"] for did in self.sorted_dep_ids}
            upgrades = build_plan(
                day=day,
                slots=slots,
                deployments=self.deployments,
                releases_sorted=self.releases_sorted,
                releases_by_order=self.releases_by_order,
                advisories=self.advisories,
                advisories_by_pkg=self.advisories_by_pkg,
                open_by_dep=open_by_dep,
                freezes_by_dep=self.freezes_by_dep,
                acceptances_by_pair=self.acceptances_by_pair,
                plans=self.plans,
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
            as_of, known = validate_summary_query(
                query_params, self.min_as_of_day, self.min_known_day, self.highest_day
            )

            open_count = 0
            overdue_count = 0
            exploited_count = 0
            total_risk = 0

            if as_of is None:
                d = self.highest_day
                for did in self.sorted_dep_ids:
                    held = self.dep_timeline[did]["held"]
                    if not held:
                        continue
                    crit = self.deployments[did]["criticality"]
                    for aid, rec in held.items():
                        adv = self.advisories[aid]
                        open_count += 1
                        acc_until = self._accepted_until(did, aid, d)
                        sev = adv["severity"]
                        fby = calc_fix_by(rec["opened_day"], sev)
                        is_overdue = (d > fby) and (acc_until is None)
                        is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= d
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited:
                            exploited_count += 1
                        if acc_until is None:
                            total_risk += calc_weight(crit, sev, is_exploited, is_overdue)
            else:
                d = as_of
                for did in self.sorted_dep_ids:
                    made = self._timeline_made_for_read(did, d, known)
                    if not made:
                        continue
                    crit: int | None = None
                    for rec in made:
                        if not (
                            rec["opened_day"] <= d
                            and (rec["closed_day"] is None or rec["closed_day"] > d)
                        ):
                            continue
                        if crit is None:
                            crit, _ = self._settings_at(did, d)
                        aid = rec["advisory_id"]
                        adv = self.advisories[aid]
                        open_count += 1
                        acc_until = self._accepted_until(did, aid, d, known)
                        sev = self._severity_on(aid, d, known)
                        fby = calc_fix_by(rec["opened_day"], sev)
                        is_overdue = (d > fby) and (acc_until is None)
                        is_exploited = (
                            adv["exploited_day"] is not None
                            and adv["exploited_day"] <= d
                            and (known is None or adv["exploited_known_day"] <= known)
                        )
                        if is_overdue:
                            overdue_count += 1
                        if is_exploited:
                            exploited_count += 1
                        if acc_until is None:
                            total_risk += calc_weight(crit, sev, is_exploited, is_overdue)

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
