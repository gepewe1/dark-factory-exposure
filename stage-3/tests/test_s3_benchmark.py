"""Stage 3 unmodified world_3.py & held.py multi-profile benchmark + audited Stage 3 starting-policy baseline."""
from __future__ import annotations

from collections import deque
import time
from typing import Any

from http_client import load_challenge_modules


class ReferenceStage3PolicyService:
    """Independent in-memory reference implementation of Stage 3 'A starting policy'.

    Supports full Stage 3 requirements, `via`, `as_of` history, yanks, freezes, and shared slots,
    and is verified by unmodified world_3.World + world_3.audit() (including past() checks)
    to compute exact ground-truth `start_loss` across all world_3.PROFILES.
    """

    def __init__(self, sim3):
        self.sim3 = sim3
        self._order_cache: dict[tuple[str, str], tuple] = {}
        self._shown_cache: dict[int, list[dict[str, Any]]] = {}
        self.deployments: dict[str, dict[str, Any]] = {}
        self.settings_hist: dict[str, list[tuple[int, int, list[int]]]] = {}
        self.running: dict[str, dict[tuple[str, str], str]] = {}
        self.running_ords: dict[str, dict[tuple[str, str], tuple]] = {}
        self.scan_hist: dict[str, list[tuple[int, dict[tuple[str, str], str]]]] = {}
        self.last_scan_day: dict[str, int | None] = {}
        # (eco, pkg) -> sorted list of (order_key, original_version_str)
        self.releases: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
        self.release_orders: dict[tuple[str, str], dict[tuple, str]] = {}
        # (eco, pkg, order_key) -> list of ((eco, dep_pkg), (lo_ord, hi_ord))
        self.release_reqs: dict[tuple[str, str, tuple], list[tuple[tuple[str, str], tuple[tuple | None, tuple | None]]]] = {}
        self.yanked_orders: dict[tuple[str, str], set[tuple]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisory_ranges: dict[str, list[tuple[tuple | None, tuple | None]]] = {}
        self.by_pkg: dict[tuple[str, str], list[str]] = {}
        # Live open exposures: dep_id -> {adv_id: dict}
        self.open: dict[str, dict[str, dict[str, Any]]] = {}
        # Exposure intervals for as_of: dep_id -> list of (adv_id, eco, pkg, opened_day, fix_by, closed_day_or_None)
        self.exp_intervals: dict[str, list[list[Any]]] = {}
        self.accepted_day: int = 0

    def close(self) -> None:
        pass

    def _ord(self, eco: str, ver: str) -> tuple:
        k = (eco, ver)
        res = self._order_cache.get(k)
        if res is None:
            res = self.sim3.order(eco, ver)
            self._order_cache[k] = res
        return res

    def reset(self, body: dict[str, Any]) -> None:
        self.deployments = {
            d["deployment_id"]: {**d, "windows": list(d["windows"])}
            for d in body["deployments"]
        }
        self.settings_hist = {
            d: [(0, row["criticality"], list(row["windows"]))]
            for d, row in self.deployments.items()
        }
        self.running = {d: {} for d in self.deployments}
        self.running_ords = {d: {} for d in self.deployments}
        self.scan_hist = {d: [] for d in self.deployments}
        self.last_scan_day = dict.fromkeys(self.deployments)
        self.releases = {}
        self.release_orders = {}
        self.release_reqs = {}
        self.yanked_orders = {}
        self.freezes = {}
        self.advisories = {}
        self.advisory_ranges = {}
        self.by_pkg = {}
        self.open = {d: {} for d in self.deployments}
        self.exp_intervals = {d: [] for d in self.deployments}
        self.accepted_day = 0
        self._shown_cache.clear()

    @staticmethod
    def _in_parsed(
        ver_ord: tuple,
        parsed_ranges: list[tuple[tuple | None, tuple | None]],
    ) -> bool:
        for lo, hi in parsed_ranges:
            if (lo is None or ver_ord >= lo) and (hi is None or ver_ord < hi):
                return True
        return False

    @staticmethod
    def _holds_single(ver_ord: tuple | None, rng: tuple[tuple | None, tuple | None]) -> bool:
        if ver_ord is None:
            return False
        lo, hi = rng
        return (lo is None or ver_ord >= lo) and (hi is None or ver_ord < hi)

    def _reqs_of(self, eco: str, pkg: str, ver: str) -> list[tuple[tuple[str, str], tuple[tuple | None, tuple | None]]]:
        return self.release_reqs.get((eco, pkg, self._ord(eco, ver)), [])

    def _compute_via(self, pkgs: dict[tuple[str, str], str]) -> dict[tuple[str, str], list[str]]:
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for (eco, pkg), ver in pkgs.items():
            deps = [dep_key for dep_key, _ in self._reqs_of(eco, pkg, ver) if dep_key in pkgs]
            edges[(eco, pkg)] = deps
            required.update(deps)
        via: dict[tuple[str, str], set[str]] = {k: set() for k in pkgs}
        for top in sorted(set(pkgs) - required):
            seen: set[tuple[str, str]] = set()
            stack = [top]
            top_name = top[1]
            while stack:
                cur = stack.pop()
                if cur not in seen:
                    seen.add(cur)
                    via[cur].add(top_name)
                    stack.extend(edges[cur])
        return {k: sorted(names) for k, names in via.items()}

    def _recompute_deployment(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        ords = self.running_ords[dep_id]
        holding: dict[str, tuple[str, str, str]] = {}
        for (eco, pkg), ver in pkgs.items():
            ver_ord = ords[(eco, pkg)]
            for adv_id in self.by_pkg.get((eco, pkg), ()):
                if self._in_parsed(ver_ord, self.advisory_ranges[adv_id]):
                    holding[adv_id] = (eco, pkg, ver)
        held = self.open[dep_id]
        for adv_id in [a for a in held if a not in holding]:
            interval = held.pop(adv_id)["_interval"]
            interval[5] = day
        for adv_id, (eco, pkg, ver) in holding.items():
            if adv_id in held:
                held[adv_id]["version"] = ver
            else:
                sev = self.advisories[adv_id]["severity"]
                due = self.sim3.fix_by(day, sev)
                interval = [adv_id, eco, pkg, day, due, None]
                self.exp_intervals[dep_id].append(interval)
                held[adv_id] = {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": due,
                    "_interval": interval,
                }

    def _running_at(self, dep_id: str, day: int) -> tuple[dict[tuple[str, str], str], int | None]:
        hist = self.scan_hist[dep_id]
        chosen_pkgs: dict[tuple[str, str], str] = {}
        scan_day: int | None = None
        for d, pkgs in hist:
            if d <= day:
                chosen_pkgs = pkgs
                scan_day = d
            else:
                break
        return chosen_pkgs, scan_day

    def _settings_at(self, dep_id: str, day: int) -> tuple[int, list[int]]:
        crit, wins = self.settings_hist[dep_id][0][1], self.settings_hist[dep_id][0][2]
        for d, c, w in self.settings_hist[dep_id]:
            if d <= day:
                crit, wins = c, w
            else:
                break
        return crit, wins

    def _shown_at(self, as_of: int) -> list[dict[str, Any]]:
        cached = self._shown_cache.get(as_of)
        if cached is not None:
            return cached
        rows = []
        for dep_id in sorted(self.deployments):
            intervals = [
                iv
                for iv in self.exp_intervals[dep_id]
                if iv[3] <= as_of and (iv[5] is None or iv[5] > as_of)
            ]
            if not intervals:
                continue
            pkgs, _ = self._running_at(dep_id, as_of)
            via_map = self._compute_via(pkgs)
            intervals.sort(key=lambda iv: iv[0])
            for adv_id, eco, pkg, opened_day, due, _ in intervals:
                adv = self.advisories[adv_id]
                exp_day = adv["exploited_day"]
                rows.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": pkgs[(eco, pkg)],
                        "via": via_map[(eco, pkg)],
                        "opened_day": opened_day,
                        "fix_by": due,
                        "exploited": exp_day is not None and exp_day <= as_of,
                        "overdue": as_of > due,
                    }
                )
        self._shown_cache[as_of] = rows
        return rows

    def _is_frozen(self, dep_id: str, day: int) -> bool:
        return any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ()))

    def _broken_for_dep(
        self,
        dep_id: str,
        dep_upgrades: dict[tuple[str, str], tuple[tuple, str]],
    ) -> tuple[tuple[str, str], tuple[str, str], tuple[tuple | None, tuple | None]] | None:
        """Return first broken (holder_key, dep_key, wanted_range) on `dep_id` involving any moved pkg, or None."""
        eff_ord = dict(self.running_ords[dep_id])
        for k, (v_ord, _) in dep_upgrades.items():
            eff_ord[k] = v_ord
        release_reqs = self.release_reqs
        for holder_key, h_ord in eff_ord.items():
            reqs = release_reqs.get((holder_key[0], holder_key[1], h_ord))
            if not reqs:
                continue
            holder_moved = holder_key in dep_upgrades
            for dep_key, wanted_rng in reqs:
                if holder_moved or dep_key in dep_upgrades:
                    dep_ord = eff_ord.get(dep_key)
                    if dep_ord is None:
                        return holder_key, dep_key, wanted_rng
                    lo, hi = wanted_rng
                    if (lo is not None and dep_ord < lo) or (hi is not None and dep_ord >= hi):
                        return holder_key, dep_key, wanted_rng
        return None

    def _extra_slots(
        self,
        bundle: dict[tuple[str, str], tuple[tuple, str]],
        shared_groups: set[tuple[str, str, tuple]],
    ) -> int:
        extra = 0
        new_groups: set[tuple[str, str, tuple]] = set()
        for (eco, pkg), (v_ord, _) in bundle.items():
            if eco == "plain":
                extra += 1
            else:
                g = (eco, pkg, v_ord)
                if g not in shared_groups and g not in new_groups:
                    new_groups.add(g)
                    extra += 1
        return extra

    def _min_bundle(
        self,
        dep_id: str,
        start_key: tuple[str, str],
        closers: list[tuple[tuple, str]],
        dep_existing: dict[tuple[str, str], tuple[tuple, str]],
        shared_groups: set[tuple[str, str, tuple]],
        remaining_slots: int,
    ) -> dict[tuple[str, str], tuple[tuple, str]] | None:
        """Exact BFS by number of upgrades in the bundle (returns a valid bundle with fewest upgrades)."""
        base_pkgs = self.running[dep_id]
        base_ords = self.running_ords[dep_id]

        def newer_non_yanked(key: tuple[str, str]) -> list[tuple[tuple, str]]:
            if key not in base_pkgs or key in dep_existing:
                return []
            cur_ord = base_ords[key]
            yanked = self.yanked_orders.get(key, ())
            return [
                (c_ord, c_ver)
                for c_ord, c_ver in self.releases.get(key, ())
                if c_ord > cur_ord and c_ord not in yanked
            ]

        queue: deque[dict[tuple[str, str], tuple[tuple, str]]] = deque()
        seen: set[frozenset] = set()
        for c_ord, c_ver in closers:
            init = {start_key: (c_ord, c_ver)}
            if self._extra_slots(init, shared_groups) <= remaining_slots:
                sig = frozenset((k, v[0]) for k, v in init.items())
                if sig not in seen:
                    seen.add(sig)
                    queue.append(init)

        while queue:
            chosen = queue.popleft()
            merged = {**dep_existing, **chosen}
            problem = self._broken_for_dep(dep_id, merged)
            if problem is None:
                return chosen
            holder_key, dep_key, wanted_rng = problem
            options: list[tuple[tuple[str, str], tuple[tuple, str]]] = []
            if dep_key not in chosen:
                for c_ord, c_ver in newer_non_yanked(dep_key):
                    if self._holds_single(c_ord, wanted_rng):
                        options.append((dep_key, (c_ord, c_ver)))
            if holder_key not in chosen:
                for c_ord, c_ver in newer_non_yanked(holder_key):
                    options.append((holder_key, (c_ord, c_ver)))
            for opt_key, opt_val in options:
                nxt = {**chosen, opt_key: opt_val}
                if self._extra_slots(nxt, shared_groups) > remaining_slots:
                    continue
                sig = frozenset((k, v[0]) for k, v in nxt.items())
                if sig not in seen:
                    seen.add(sig)
                    queue.append(nxt)
        return None

    def _plan_starting_policy(self, day: int, slots: int) -> list[dict[str, str]]:
        """Exact Stage 3 'A starting policy' (two-tier walk: single upgrades then fewest-upgrade bundle)."""
        dow = day % 7
        ranked: list[tuple[int, str, str, tuple[str, str], list[tuple[tuple, str]]]] = []
        for dep_id, held in self.open.items():
            if not held:
                continue
            dep = self.deployments[dep_id]
            if dow not in dep["windows"] or self._is_frozen(dep_id, day):
                continue
            crit = dep["criticality"]
            for adv_id, exp in held.items():
                key = (exp["ecosystem"], exp["package"])
                cur_ord = self._ord(key[0], exp["version"])
                yanked = self.yanked_orders.get(key, ())
                adv = self.advisories[adv_id]
                parsed_ranges = self.advisory_ranges[adv_id]
                closers = [
                    (c_ord, c_ver)
                    for c_ord, c_ver in self.releases.get(key, ())
                    if c_ord > cur_ord
                    and c_ord not in yanked
                    and not self._in_parsed(c_ord, parsed_ranges)
                ]
                if not closers:
                    continue
                w = self.sim3.weight(
                    crit, adv["severity"], adv["exploited_day"], day, exp["fix_by"]
                )
                ranked.append((-w, dep_id, adv_id, key, closers))

        ranked.sort(key=lambda item: (item[0], item[1], item[2]))

        upgrades: list[dict[str, str]] = []
        dep_upgrades: dict[str, dict[tuple[str, str], tuple[tuple, str]]] = {}
        shared_groups: set[tuple[str, str, tuple]] = set()
        taken = 0

        def commit_bundle(dep_id: str, bundle: dict[tuple[str, str], tuple[tuple, str]]) -> None:
            nonlocal taken
            dmap = dep_upgrades.setdefault(dep_id, {})
            for (eco, pkg), (v_ord, v_str) in bundle.items():
                dmap[(eco, pkg)] = (v_ord, v_str)
                if eco == "plain":
                    taken += 1
                else:
                    g = (eco, pkg, v_ord)
                    if g not in shared_groups:
                        shared_groups.add(g)
                        taken += 1
                upgrades.append(
                    {
                        "deployment_id": dep_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": v_str,
                    }
                )

        while True:
            # Tier 1: walk list trying single-upgrade Rule-3-allowed additions; restart if any added
            added_any = False
            for _, dep_id, _, key, closers in ranked:
                dmap = dep_upgrades.get(dep_id, {})
                if key in dmap:
                    continue
                for c_ord, c_ver in closers:
                    cand = {key: (c_ord, c_ver)}
                    extra = self._extra_slots(cand, shared_groups)
                    if taken + extra > slots:
                        continue
                    if self._broken_for_dep(dep_id, {**dmap, **cand}) is None:
                        commit_bundle(dep_id, cand)
                        added_any = True
                        break
            if added_any:
                continue

            # Tier 2: walk added nothing -> take first exposure closable by a valid bundle (fewest upgrades)
            bundle_added = False
            for _, dep_id, _, key, closers in ranked:
                dmap = dep_upgrades.get(dep_id, {})
                if key in dmap:
                    continue
                found = self._min_bundle(
                    dep_id, key, closers, dmap, shared_groups, slots - taken
                )
                if found is not None:
                    commit_bundle(dep_id, found)
                    bundle_added = True
                    break
            if not bundle_added:
                break

        return upgrades

    def get(self, path: str, token: str, **params: Any) -> dict[str, Any]:
        del token
        as_of = int(params["as_of"]) if "as_of" in params and params["as_of"] is not None else self.accepted_day

        if path == "/exposures":
            rows = self._shown_at(as_of)
            eco_filter = params.get("ecosystem")
            if eco_filter:
                rows = [r for r in rows if r["ecosystem"] == eco_filter]
            after = params.get("after")
            if after:
                a_dep, a_adv = after.split("/", 1)
                rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > (a_dep, a_adv)]
            limit = int(params.get("limit", 100))
            page = rows[:limit]
            return {"exposures": page, "has_more": len(rows) > limit}

        if path == "/summary":
            rows = self._shown_at(as_of)
            risk = sum(
                self.sim3.weight(
                    self._settings_at(r["deployment_id"], as_of)[0],
                    self.advisories[r["advisory_id"]]["severity"],
                    self.advisories[r["advisory_id"]]["exploited_day"]
                    if (
                        self.advisories[r["advisory_id"]]["exploited_day"] is not None
                        and self.advisories[r["advisory_id"]]["exploited_day"] <= as_of
                    )
                    else None,
                    as_of,
                    r["fix_by"],
                )
                for r in rows
            )
            return {
                "day": as_of,
                "open_exposures": len(rows),
                "overdue": sum(1 for r in rows if r["overdue"]),
                "exploited_open": sum(1 for r in rows if r["exploited"]),
                "risk": risk,
            }

        if path.startswith("/deployments/"):
            dep_id = path.split("/", 2)[2]
            dep = self.deployments[dep_id]
            crit, wins = self._settings_at(dep_id, as_of)
            pkgs, sday = self._running_at(dep_id, as_of)
            return {
                "deployment": {
                    **dep,
                    "criticality": crit,
                    "windows": list(wins),
                    "packages": [
                        {"ecosystem": e, "package": p, "version": v}
                        for (e, p), v in sorted(pkgs.items())
                    ],
                    "last_scan_day": sday,
                }
            }

        if path.startswith("/advisories/"):
            adv_id = path.split("/", 2)[2]
            return {"advisory": dict(self.advisories[adv_id])}

        raise ValueError(f"Unsupported GET {path}")

    def post(self, path: str, token: str, body: dict[str, Any], key: str) -> tuple[int, dict[str, Any]]:
        del token, key
        self._shown_cache.clear()
        day = body["day"]
        self.accepted_day = max(self.accepted_day, day)

        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pkg, ver = body["package"], body["version"]
            reqs_in = body.get("requires", [])
            ord_k = self._ord(eco, ver)
            omap = self.release_orders.setdefault((eco, pkg), {})
            if ord_k not in omap:
                omap[ord_k] = ver
                rlist = self.releases.setdefault((eco, pkg), [])
                rlist.append((ord_k, ver))
                rlist.sort(key=lambda pair: pair[0])
                parsed_reqs = [
                    (
                        (eco, r["package"]),
                        (
                            None if r["range"]["introduced"] is None else self._ord(eco, r["range"]["introduced"]),
                            None if r["range"]["fixed"] is None else self._ord(eco, r["range"]["fixed"]),
                        ),
                    )
                    for r in reqs_in
                ]
                self.release_reqs[(eco, pkg, ord_k)] = parsed_reqs
            return 201, {
                "release": {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "day": day,
                    "requires": reqs_in,
                }
            }

        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pkg, ver = body["package"], body["version"]
            ord_k = self._ord(eco, ver)
            orig_ver = self.release_orders[(eco, pkg)][ord_k]
            self.yanked_orders.setdefault((eco, pkg), set()).add(ord_k)
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": orig_ver, "day": day}}

        if path == "/freezes":
            dep_id = body["deployment_id"]
            self.freezes.setdefault(dep_id, []).append((body["from"], body["until"]))
            return 201, {
                "freeze": {
                    "deployment_id": dep_id,
                    "from": body["from"],
                    "until": body["until"],
                    "day": day,
                }
            }

        if path == "/advisories":
            adv_id = body["advisory_id"]
            eco = body.get("ecosystem", "plain")
            pkg = body["package"]
            adv = {
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "ranges": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.advisories[adv_id] = adv
            parsed_ranges = [
                (
                    None if r["introduced"] is None else self._ord(eco, r["introduced"]),
                    None if r["fixed"] is None else self._ord(eco, r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.advisory_ranges[adv_id] = parsed_ranges
            self.by_pkg.setdefault((eco, pkg), []).append(adv_id)
            due = self.sim3.fix_by(day, body["severity"])
            for dep_id, pkgs in self.running.items():
                ver = pkgs.get((eco, pkg))
                if ver is not None and self._in_parsed(self.running_ords[dep_id][(eco, pkg)], parsed_ranges):
                    interval = [adv_id, eco, pkg, day, due, None]
                    self.exp_intervals[dep_id].append(interval)
                    self.open[dep_id][adv_id] = {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": due,
                        "_interval": interval,
                    }
            return 201, {"advisory": dict(adv)}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            adv_id = path.split("/")[2]
            self.advisories[adv_id]["exploited_day"] = day
            return 200, {"advisory": dict(self.advisories[adv_id])}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            pkgs = {
                (row.get("ecosystem", "plain"), row["package"]): row["version"]
                for row in body["packages"]
            }
            self.running[dep_id] = pkgs
            self.running_ords[dep_id] = {k: self._ord(k[0], v) for k, v in pkgs.items()}
            self.last_scan_day[dep_id] = day
            self.scan_hist[dep_id].append((day, dict(pkgs)))
            self._recompute_deployment(dep_id, day)
            return 200, self.get(f"/deployments/{dep_id}", "")

        if path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            dep = self.deployments[dep_id]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = list(body["windows"])
            self.settings_hist[dep_id].append((day, dep["criticality"], list(dep["windows"])))
            return 200, self.get(f"/deployments/{dep_id}", "")

        if path == "/tokens":
            out = {"day": day}
            if "role" in body:
                out["role"] = body["role"]
            else:
                out["team_id"] = body["team_id"]
            return 200, {"token": out}

        if path == "/plans":
            upgrades = self._plan_starting_policy(day, body["slots"])
            return 201, {"plan": {"day": day, "slots": body["slots"], "upgrades": upgrades}}

        raise ValueError(f"Unsupported POST {path}")


def compute_reference_s3_start_loss(quarter: dict[str, Any]) -> int:
    """Play `quarter` against the audited Stage 3 starting-policy baseline."""
    _, _, sim3, _, _ = load_challenge_modules()
    ref_svc = ReferenceStage3PolicyService(sim3)
    ref_world = sim3.World(quarter, ref_svc, stage=3)
    ref_world.play()
    sim3.audit(ref_world)
    return ref_world.result.loss


def run_single_s3_quarter_benchmark(
    name: str,
    profile: str,
    quarter: dict[str, Any],
    base_url: str,
    latency_tracker: dict[str, Any],
    benchmark_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run one Stage 3 quarter through unmodified world_3.World + audit() (including past()) + held.quarter_score."""
    _, _, sim3, held, _ = load_challenge_modules()
    start_loss = compute_reference_s3_start_loss(quarter)

    http_svc = sim3.Http(base_url)
    started = time.monotonic()
    try:
        played = sim3.World(quarter, http_svc, stage=3)
        played.play()
        sim3.audit(played)
        elapsed = time.monotonic() - started
        loss = played.result.loss
        q_score = held.quarter_score(loss, start_loss)
        row = {
            "name": name,
            "profile": profile,
            "days": played.result.days,
            "loss": loss,
            "start_loss": start_loss,
            "quarter_score": q_score,
            "calls": http_svc.calls,
            "slowest_seconds": round(http_svc.slowest, 4),
            "elapsed_seconds": round(elapsed, 2),
            "audit": "OK",
        }
        benchmark_rows.append(row)
        if http_svc.slowest > latency_tracker.get("slowest", 0.0):
            latency_tracker["slowest"] = http_svc.slowest
            latency_tracker["slowest_endpoint"] = f"world_3:{name}"

        assert http_svc.slowest < 1.0, (
            f"{name}: slowest request {http_svc.slowest:.4f}s >= 1.0s limit"
        )
        assert q_score > 0.0 and loss < start_loss, (
            f"{name}: planner did not beat Stage 3 starting policy "
            f"(loss={loss}, start_loss={start_loss}, score={q_score})"
        )
        return row
    finally:
        http_svc.close()


def make_s3_benchmark_tests(benchmark_rows: list[dict[str, Any]]):
    """Build benchmark tests across all 3 world_3.PROFILES (seeds 1-2 each) + largest('shared')."""
    tests = []
    for profile in ("standard", "shared", "staggered"):
        for seed in (1, 2):
            def _make(p: str, s: int):
                def _test(base_url: str, latency_tracker: dict[str, Any]) -> None:
                    _, _, sim3, _, _ = load_challenge_modules()
                    quarter = sim3.make_quarter(s, profile=p)
                    run_single_s3_quarter_benchmark(
                        f"{p}-s{s}", p, quarter, base_url, latency_tracker, benchmark_rows
                    )
                return _test

            tests.append((f"benchmark/world_3_{profile}_seed_{seed}", _make(profile, seed)))

    def _test_largest_shared(base_url: str, latency_tracker: dict[str, Any]) -> None:
        _, _, sim3, _, _ = load_challenge_modules()
        quarter = sim3.make_quarter(1, **sim3.largest("shared"), profile="shared")
        run_single_s3_quarter_benchmark(
            "largest-sh", "shared", quarter, base_url, latency_tracker, benchmark_rows
        )

    tests.append(("benchmark/world_3_largest_shared", _test_largest_shared))
    return tests
