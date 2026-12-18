"""Stage 4 unmodified world_4.py & held.py 4-profile benchmark + audited Stage 4 starting-policy baseline."""
from __future__ import annotations

from collections import deque
import time
from typing import Any

from http_client import load_challenge_modules


class ReferenceStage4PolicyService:
    """Independent in-memory reference implementation of Stage 4 'A starting policy'.

    Supports full Stage 4 amendments, withdrawals, late exploits (`since`), late scans &
    moment rebuilding, dynamic Rule 5 `fix_by`, `(as_of, known)` reads, and accepted risk,
    and is verified by unmodified world_4.World + world_4.audit() (including all (known, as_of)
    checks) to compute exact ground-truth `start_loss` across all 4 world_4.PROFILES.
    """

    def __init__(self, sim4):
        self.sim4 = sim4
        self._order_cache: dict[tuple[str, str], tuple] = {}
        self._shown_cache: dict[tuple[int, int | None], list[dict[str, Any]]] = {}
        self.deployments: dict[str, dict[str, Any]] = {}
        self.settings_hist: dict[str, list[tuple[int, int, int, int, list[int]]]] = {}
        # Latest scan by (day, seq) per deployment
        self.latest_scan_key: dict[str, tuple[int, int]] = {}
        self.running: dict[str, dict[tuple[str, str], str]] = {}
        self.running_ords: dict[str, dict[tuple[str, str], tuple]] = {}
        # All scans: dep_id -> list of (day, seq, received_day, pkgs, ords)
        self.scans: dict[str, list[tuple[int, int, int, dict[tuple[str, str], str], dict[tuple[str, str], tuple]]]] = {}
        self.ran: dict[str, set[tuple[str, str]]] = {}
        self.last_scan_day: dict[str, int | None] = {}
        # Releases & requirements
        self.releases: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
        self.release_orders: dict[tuple[str, str], dict[tuple, str]] = {}
        self.release_reqs: dict[
            tuple[str, str, tuple],
            list[tuple[tuple[str, str], tuple[tuple | None, tuple | None]]],
        ] = {}
        self.yanked_orders: dict[tuple[str, str], set[tuple]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        # Advisories, revisions, withdrawals, exploits, acceptances
        self.advisories: dict[str, dict[str, Any]] = {}
        # adv_id -> list of (day, seq, received_day, parsed_ranges, severity)
        self.revisions: dict[str, list[tuple[int, int, int, list[tuple[tuple | None, tuple | None]], int]]] = {}
        # adv_id -> (day, seq, received_day)
        self.gone: dict[str, tuple[int, int, int]] = {}
        # adv_id -> (exploited_day, received_day)
        self.exploited_info: dict[str, tuple[int, int]] = {}
        self.by_pkg: dict[tuple[str, str], list[str]] = {}
        # (dep_id, adv_id) -> list of (from_day, until_day, received_day)
        self.acceptances: dict[tuple[str, str], list[tuple[int, int, int]]] = {}
        # Moment-rebuilt live state per deployment
        self.live: dict[str, dict[str, Any]] = {}
        self.accepted_day: int = 0
        self.seq: int = 0

    def close(self) -> None:
        pass

    def _ord(self, eco: str, ver: str) -> tuple:
        k = (eco, ver)
        res = self._order_cache.get(k)
        if res is None:
            res = self.sim4.order(eco, ver)
            self._order_cache[k] = res
        return res

    def reset(self, body: dict[str, Any]) -> None:
        self.deployments = {
            d["deployment_id"]: {**d, "windows": list(d["windows"])}
            for d in body["deployments"]
        }
        self.settings_hist = {
            d: [(0, 0, 0, row["criticality"], list(row["windows"]))]
            for d, row in self.deployments.items()
        }
        self.latest_scan_key = {d: (-1, -1) for d in self.deployments}
        self.running = {d: {} for d in self.deployments}
        self.running_ords = {d: {} for d in self.deployments}
        self.scans = {d: [] for d in self.deployments}
        self.ran = {d: set() for d in self.deployments}
        self.last_scan_day = dict.fromkeys(self.deployments)
        self.releases = {}
        self.release_orders = {}
        self.release_reqs = {}
        self.yanked_orders = {}
        self.freezes = {}
        self.advisories = {}
        self.revisions = {}
        self.gone = {}
        self.exploited_info = {}
        self.by_pkg = {}
        self.acceptances = {}
        self.live = {}
        self.accepted_day = 0
        self.seq = 0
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

    def _reqs_of(self, eco: str, pkg: str, ver_ord: tuple) -> list[tuple[tuple[str, str], tuple[tuple | None, tuple | None]]]:
        return self.release_reqs.get((eco, pkg, ver_ord), [])

    def _compute_via(
        self, pkgs: dict[tuple[str, str], str], ords: dict[tuple[str, str], tuple]
    ) -> dict[tuple[str, str], list[str]]:
        edges: dict[tuple[str, str], list[tuple[str, str]]] = {}
        required: set[tuple[str, str]] = set()
        for key in pkgs:
            deps = [dep_key for dep_key, _ in self._reqs_of(key[0], key[1], ords[key]) if dep_key in pkgs]
            edges[key] = deps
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

    def _covering(
        self, adv_id: str, at: tuple[int, int], max_recv: int | None = None
    ) -> tuple[list[tuple[tuple | None, tuple | None]], int] | None:
        g = self.gone.get(adv_id)
        if g is not None and (max_recv is None or g[2] <= max_recv) and (g[0], g[1]) <= at:
            return None
        chosen = None
        for r_day, r_seq, r_recv, p_ranges, sev in self.revisions.get(adv_id, ()):
            if (max_recv is None or r_recv <= max_recv) and (r_day, r_seq) <= at:
                chosen = (p_ranges, sev)
        return chosen

    def _severity_on(self, adv_id: str, day: int, max_recv: int | None = None) -> int:
        sev = self.revisions[adv_id][0][4]
        for r_day, _, r_recv, _, r_sev in self.revisions[adv_id]:
            if (max_recv is None or r_recv <= max_recv) and r_day <= day:
                sev = r_sev
        return sev

    def _until(
        self, dep_id: str, adv_id: str, day: int, max_recv: int | None = None
    ) -> int | None:
        best: int | None = None
        for f_day, u_day, recv in self.acceptances.get((dep_id, adv_id), ()):
            if (max_recv is None or recv <= max_recv) and f_day <= day <= u_day:
                if best is None or u_day > best:
                    best = u_day
        return best

    def _apply_moment(
        self,
        live: dict[str, Any],
        day: int,
        seq: int,
        running_pair: tuple[dict[tuple[str, str], str], dict[tuple[str, str], tuple]] | None = None,
        adv_id: str | None = None,
        max_recv: int | None = None,
    ) -> None:
        if running_pair is not None:
            pkgs, ords = running_pair
            live["running"] = pkgs
            live["ords"] = ords
            live["via"] = self._compute_via(pkgs, ords)
            check = {a for key in pkgs for a in self.by_pkg.get(key, ())}
            check |= set(live["held"])
        else:
            check = {adv_id} if adv_id is not None else set()

        for changed in sorted(check):
            adv = self.advisories[changed]
            key = (adv["ecosystem"], adv["package"])
            v = live["running"].get(key)
            then = self._covering(changed, (day, seq), max_recv=max_recv)
            rec = live["held"].get(changed)
            if v is None or then is None or not self._in_parsed(live["ords"][key], then[0]):
                if rec is not None:
                    rec["closed"] = day
                    del live["held"][changed]
                continue
            if rec is None:
                rec = {
                    "advisory_id": changed,
                    "key": key,
                    "opened_day": day,
                    "closed": None,
                    "changes": [],
                }
                live["held"][changed] = rec
                live["made"].append(rec)
            change = (day, v, live["via"][key])
            if rec["changes"] and rec["changes"][-1][0] == day:
                rec["changes"].pop()
            if not rec["changes"] or rec["changes"][-1][1:] != change[1:]:
                rec["changes"].append(change)

    def _build_dep_timeline(self, dep_id: str, max_recv: int | None = None) -> dict[str, Any]:
        live: dict[str, Any] = {"running": {}, "ords": {}, "held": {}, "made": [], "via": {}}
        moments: list[tuple[int, int, Any, str | None]] = []
        ran_keys: set[tuple[str, str]] = set()
        for s_day, s_seq, s_recv, pkgs, ords in self.scans.get(dep_id, ()):
            if max_recv is None or s_recv <= max_recv:
                moments.append((s_day, s_seq, (pkgs, ords), None))
                ran_keys.update(pkgs)
        if not moments:
            return live
        for key in ran_keys:
            for adv_id in self.by_pkg.get(key, ()):
                for r_day, r_seq, r_recv, _, _ in self.revisions.get(adv_id, ()):
                    if max_recv is None or r_recv <= max_recv:
                        moments.append((r_day, r_seq, None, adv_id))
                g = self.gone.get(adv_id)
                if g is not None and (max_recv is None or g[2] <= max_recv):
                    moments.append((g[0], g[1], None, adv_id))
        moments.sort(key=lambda m: (m[0], m[1]))
        started = False
        for m_day, m_seq, running_pair, adv_id in moments:
            if running_pair is not None:
                started = True
                self._apply_moment(live, m_day, m_seq, running_pair=running_pair, max_recv=max_recv)
            elif started:
                self._apply_moment(live, m_day, m_seq, adv_id=adv_id, max_recv=max_recv)
        return live

    def _rebuild_live_dep(self, dep_id: str) -> None:
        self.live[dep_id] = self._build_dep_timeline(dep_id, max_recv=None)

    def _running_at(self, dep_id: str, day: int) -> tuple[dict[tuple[str, str], str], int | None]:
        best_key = (-1, -1)
        chosen: dict[tuple[str, str], str] = {}
        max_scan: int | None = None
        for s_day, s_seq, _, pkgs, _ in self.scans[dep_id]:
            if s_day <= day:
                if max_scan is None or s_day > max_scan:
                    max_scan = s_day
                if (s_day, s_seq) > best_key:
                    best_key = (s_day, s_seq)
                    chosen = pkgs
        return chosen, max_scan

    def _settings_at(self, dep_id: str, day: int) -> tuple[int, list[int]]:
        hist = self.settings_hist[dep_id]
        crit, wins = hist[0][3], hist[0][4]
        for s_day, _, _, c, w in hist:
            if s_day <= day:
                crit, wins = c, w
        return crit, wins

    def _dep_needs_known_rebuild(self, dep_id: str, as_of: int, known: int) -> bool:
        for s_day, _, s_recv, _, _ in self.scans.get(dep_id, ()):
            if s_recv > known and s_day <= as_of:
                return True
        for key in self.ran.get(dep_id, ()):
            for adv_id in self.by_pkg.get(key, ()):
                for r_day, _, r_recv, _, _ in self.revisions.get(adv_id, ()):
                    if r_recv > known and r_day <= as_of:
                        return True
                g = self.gone.get(adv_id)
                if g is not None and g[2] > known and g[0] <= as_of:
                    return True
        return False

    def _shown_at(self, as_of: int, known: int | None = None) -> list[dict[str, Any]]:
        eff_known = None if (known is None or known >= self.accepted_day) else known
        ck = (as_of, eff_known)
        cached = self._shown_cache.get(ck)
        if cached is not None:
            return cached

        rows: list[dict[str, Any]] = []
        for dep_id in sorted(self.deployments):
            if eff_known is None or not self._dep_needs_known_rebuild(dep_id, as_of, eff_known):
                made = self.live.get(dep_id, {"made": []})["made"]
            else:
                made = self._build_dep_timeline(dep_id, max_recv=eff_known)["made"]
            for rec in made:
                if rec["opened_day"] <= as_of and (rec["closed"] is None or rec["closed"] > as_of):
                    v = ""
                    via: list[str] = []
                    for c_day, c_v, c_via in rec["changes"]:
                        if c_day <= as_of:
                            v, via = c_v, c_via
                    adv_id = rec["advisory_id"]
                    eco, pkg = rec["key"]
                    until = self._until(dep_id, adv_id, as_of, max_recv=eff_known)
                    due = self.sim4.fix_by(
                        rec["opened_day"], self._severity_on(adv_id, as_of, max_recv=eff_known)
                    )
                    exp_info = self.exploited_info.get(adv_id)
                    exploited = (
                        exp_info is not None
                        and (eff_known is None or exp_info[1] <= eff_known)
                        and exp_info[0] <= as_of
                    )
                    rows.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": adv_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": v,
                            "via": via,
                            "opened_day": rec["opened_day"],
                            "fix_by": due,
                            "exploited": exploited,
                            "overdue": as_of > due and until is None,
                            "accepted_until": until,
                        }
                    )
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        self._shown_cache[ck] = rows
        return rows

    def _is_frozen(self, dep_id: str, day: int) -> bool:
        return any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ()))

    def _broken_for_dep(
        self,
        dep_id: str,
        dep_upgrades: dict[tuple[str, str], tuple[tuple, str]],
    ) -> tuple[tuple[str, str], tuple[str, str], tuple[tuple | None, tuple | None]] | None:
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
        """Exact Stage 4 'A starting policy': Stage 3 policy leaving off exposures accepted on `day`."""
        dow = day % 7
        ranked: list[tuple[int, str, str, tuple[str, str], list[tuple[tuple, str]]]] = []
        for dep_id, live in self.live.items():
            held = live["held"]
            if not held:
                continue
            dep = self.deployments[dep_id]
            if dow not in dep["windows"] or self._is_frozen(dep_id, day):
                continue
            crit = dep["criticality"]
            ords = self.running_ords[dep_id]
            for adv_id, rec in held.items():
                # Stage 4: leave off open exposures accepted on the plan's day
                if self._until(dep_id, adv_id, day) is not None:
                    continue
                key = rec["key"]
                cur_ord = ords[key]
                yanked = self.yanked_orders.get(key, ())
                parsed_ranges = self.revisions[adv_id][-1][3]
                sev = self.revisions[adv_id][-1][4]
                closers = [
                    (c_ord, c_ver)
                    for c_ord, c_ver in self.releases.get(key, ())
                    if c_ord > cur_ord
                    and c_ord not in yanked
                    and not self._in_parsed(c_ord, parsed_ranges)
                ]
                if not closers:
                    continue
                due = self.sim4.fix_by(rec["opened_day"], sev)
                exp_info = self.exploited_info.get(adv_id)
                exp_day = exp_info[0] if exp_info is not None else None
                w = self.sim4.weight(crit, sev, exp_day, day, due)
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
        known = int(params["known"]) if "known" in params and params["known"] is not None else None
        eff_known = None if (known is None or known >= self.accepted_day) else known

        if path == "/exposures":
            rows = self._shown_at(as_of, eff_known)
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
            rows = self._shown_at(as_of, eff_known)
            risk = 0
            for r in rows:
                if r["accepted_until"] is not None:
                    continue
                adv_id = r["advisory_id"]
                sev = self._severity_on(adv_id, as_of, max_recv=eff_known)
                exp_day = as_of if r["exploited"] else None
                risk += self.sim4.weight(
                    self._settings_at(r["deployment_id"], as_of)[0],
                    sev,
                    exp_day,
                    as_of,
                    r["fix_by"],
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

    def _retell_advisory(self, adv_id: str, day: int, seq: int) -> None:
        adv = self.advisories[adv_id]
        key = (adv["ecosystem"], adv["package"])
        for dep_id, live in self.live.items():
            if key in live["running"]:
                self._apply_moment(live, day, seq, adv_id=adv_id)

    def post(self, path: str, token: str, body: dict[str, Any], key: str) -> tuple[int, dict[str, Any]]:
        del token, key
        self._shown_cache.clear()
        self.seq += 1
        seq = self.seq
        day = body["day"]
        self.accepted_day = max(self.accepted_day, day)
        recv = self.accepted_day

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
                "amended_day": None,
                "withdrawn_day": None,
            }
            self.advisories[adv_id] = adv
            parsed_ranges = [
                (
                    None if r["introduced"] is None else self._ord(eco, r["introduced"]),
                    None if r["fixed"] is None else self._ord(eco, r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.revisions[adv_id] = [(day, seq, recv, parsed_ranges, body["severity"])]
            self.by_pkg.setdefault((eco, pkg), []).append(adv_id)
            self._retell_advisory(adv_id, day, seq)
            return 201, {"advisory": dict(adv)}

        if path.startswith("/advisories/") and path.endswith("/amendments"):
            adv_id = path.split("/")[2]
            adv = self.advisories[adv_id]
            eco = adv["ecosystem"]
            if "ranges" in body:
                adv["ranges"] = body["ranges"]
                parsed_ranges = [
                    (
                        None if r["introduced"] is None else self._ord(eco, r["introduced"]),
                        None if r["fixed"] is None else self._ord(eco, r["fixed"]),
                    )
                    for r in body["ranges"]
                ]
            else:
                parsed_ranges = self.revisions[adv_id][-1][3]
            if "severity" in body:
                adv["severity"] = body["severity"]
            adv["amended_day"] = day
            self.revisions[adv_id].append((day, seq, recv, parsed_ranges, adv["severity"]))
            self._retell_advisory(adv_id, day, seq)
            return 200, {"advisory": dict(adv)}

        if path.startswith("/advisories/") and path.endswith("/withdrawal"):
            adv_id = path.split("/")[2]
            adv = self.advisories[adv_id]
            adv["withdrawn_day"] = day
            self.gone[adv_id] = (day, seq, recv)
            self._retell_advisory(adv_id, day, seq)
            return 200, {"advisory": dict(adv)}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            adv_id = path.split("/")[2]
            since = body.get("since", day)
            self.advisories[adv_id]["exploited_day"] = since
            self.exploited_info[adv_id] = (since, recv)
            return 200, {"advisory": dict(self.advisories[adv_id])}

        if path == "/acceptances":
            dep_id = body["deployment_id"]
            adv_id = body["advisory_id"]
            until = body["until"]
            self.acceptances.setdefault((dep_id, adv_id), []).append((day, until, recv))
            return 201, {
                "acceptance": {
                    "deployment_id": dep_id,
                    "advisory_id": adv_id,
                    "from": day,
                    "until": until,
                }
            }

        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            pkgs = {
                (row.get("ecosystem", "plain"), row["package"]): row["version"]
                for row in body["packages"]
            }
            ords = {k: self._ord(k[0], v) for k, v in pkgs.items()}
            self.scans[dep_id].append((day, seq, recv, pkgs, ords))
            self.ran[dep_id].update(pkgs)
            if (day, seq) > self.latest_scan_key[dep_id]:
                self.latest_scan_key[dep_id] = (day, seq)
                self.running[dep_id] = pkgs
                self.running_ords[dep_id] = ords
            self.last_scan_day[dep_id] = (
                day if self.last_scan_day[dep_id] is None else max(self.last_scan_day[dep_id], day)
            )
            if day < self.accepted_day:
                self._rebuild_live_dep(dep_id)
            else:
                live = self.live.setdefault(
                    dep_id, {"running": {}, "ords": {}, "held": {}, "made": [], "via": {}}
                )
                self._apply_moment(live, day, seq, running_pair=(pkgs, ords))
            return 200, self.get(f"/deployments/{dep_id}", "")

        if path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            dep = self.deployments[dep_id]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = list(body["windows"])
            self.settings_hist[dep_id].append(
                (day, seq, recv, dep["criticality"], list(dep["windows"]))
            )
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


def compute_reference_s4_start_loss(quarter: dict[str, Any]) -> int:
    """Play `quarter` against the audited Stage 4 starting-policy baseline."""
    _, _, _, sim4, _, _ = load_challenge_modules()
    ref_svc = ReferenceStage4PolicyService(sim4)
    ref_world = sim4.World(quarter, ref_svc, stage=4)
    ref_world.play()
    sim4.audit(ref_world)
    return ref_world.result.loss


def run_single_s4_quarter_benchmark(
    name: str,
    profile: str,
    quarter: dict[str, Any],
    base_url: str,
    latency_tracker: dict[str, Any],
    benchmark_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run one Stage 4 quarter through unmodified world_4.World + audit() + held.quarter_score."""
    _, _, _, sim4, held, _ = load_challenge_modules()
    start_loss = compute_reference_s4_start_loss(quarter)

    http_svc = sim4.Http(base_url)
    started = time.monotonic()
    try:
        played = sim4.World(quarter, http_svc, stage=4)
        played.play()
        sim4.audit(played)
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
            latency_tracker["slowest_endpoint"] = f"world_4:{name}"

        assert http_svc.slowest < 1.0, (
            f"{name}: slowest request {http_svc.slowest:.4f}s >= 1.0s limit"
        )
        assert q_score > 0.0 and loss < start_loss, (
            f"{name}: planner did not beat Stage 4 starting policy "
            f"(loss={loss}, start_loss={start_loss}, score={q_score})"
        )
        return row
    finally:
        http_svc.close()


def make_s4_benchmark_tests(benchmark_rows: list[dict[str, Any]]):
    """Build benchmark tests across all 4 world_4.PROFILES (seeds 1-2 each) + largest('shared')."""
    tests = []
    for profile in ("standard", "shared", "staggered", "interrupted"):
        for seed in (1, 2):
            def _make(p: str, s: int):
                def _test(base_url: str, latency_tracker: dict[str, Any]) -> None:
                    _, _, _, sim4, _, _ = load_challenge_modules()
                    quarter = sim4.make_quarter(s, profile=p)
                    run_single_s4_quarter_benchmark(
                        f"{p}-s{s}", p, quarter, base_url, latency_tracker, benchmark_rows
                    )
                return _test

            tests.append((f"benchmark/world_4_{profile}_seed_{seed}", _make(profile, seed)))

    def _test_largest_shared(base_url: str, latency_tracker: dict[str, Any]) -> None:
        _, _, _, sim4, _, _ = load_challenge_modules()
        quarter = sim4.make_quarter(1, **sim4.largest("shared"), profile="shared")
        run_single_s4_quarter_benchmark(
            "largest-sh", "shared", quarter, base_url, latency_tracker, benchmark_rows
        )

    tests.append(("benchmark/world_4_largest_shared", _test_largest_shared))
    return tests
