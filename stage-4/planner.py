"""Dependency-aware, accepted-risk-aware, interrupted-team-adaptive planner for Exposure Stage 4."""
from __future__ import annotations

import bisect
import heapq
import math
from typing import Any

from validation import calc_fix_by
from versions import version_in_ranges, version_order

MAX_GAP_LOOKAHEAD = 35


def is_frozen(day: int, dep_freezes: list[tuple[int, int]]) -> bool:
    for start, until in dep_freezes:
        if start <= day <= until:
            return True
    return False


def next_eligible_gap(
    day: int,
    windows_set: frozenset[int],
    dep_freezes: list[tuple[int, int]],
) -> int:
    """Days (1..MAX_GAP_LOOKAHEAD) until deployment's next non-frozen maintenance window."""
    for offset in range(1, MAX_GAP_LOOKAHEAD + 1):
        t = day + offset
        if (t % 7) in windows_set and not is_frozen(t, dep_freezes):
            return offset
    return MAX_GAP_LOOKAHEAD


def is_accepted_on(
    did: str,
    aid: str,
    day: int,
    acceptances_by_pair: dict[tuple[str, str], list[dict[str, Any]]],
) -> bool:
    for acc in acceptances_by_pair.get((did, aid), ()):
        if acc["from"] <= day <= acc["until"]:
            return True
    return False


def estimate_team_carry_prob(
    day: int,
    deployments: dict[str, dict[str, Any]],
    plans: dict[int, dict[str, Any]],
) -> dict[str, float]:
    """Estimate each team's probability of carrying out upgrades today from recent plan outcomes.

    Detects multi-day team blackouts (e.g. 4-day interruptions) quickly while avoiding
    false positives from isolated 10% individual failures and rebounding cleanly after 4 days.
    """
    teams: set[str] = {d["team_id"] for d in deployments.values()}
    if not plans or day <= 0:
        return {t: 0.90 for t in teams}

    # Collect per-team (plan_day, successes, failures) over the last 4 days
    recent_by_team: dict[str, list[tuple[int, int, int]]] = {t: [] for t in teams}
    start_d = max(0, day - 4)
    for p_day in range(day - 1, start_d - 1, -1):
        plan = plans.get(p_day)
        if not plan or not plan["upgrades"]:
            continue
        counts: dict[str, list[int]] = {}
        for u in plan["upgrades"]:
            did = u["deployment_id"]
            dep = deployments.get(did)
            if dep is None:
                continue
            tid = dep["team_id"]
            eco, pkg, ver = u["ecosystem"], u["package"], u["version"]
            cur_v = dep["packages"].get((eco, pkg))
            c = counts.get(tid)
            if c is None:
                c = [0, 0]
                counts[tid] = c
            if cur_v is not None and version_order(eco, cur_v) >= version_order(eco, ver):
                c[0] += 1
            else:
                c[1] += 1
        for tid, (succ, fail) in counts.items():
            recent_by_team[tid].append((p_day, succ, fail))

    probs: dict[str, float] = {}
    for tid in teams:
        obs = recent_by_team[tid]
        if not obs:
            probs[tid] = 0.90
            continue
        last_d, last_s, last_f = obs[0]
        if last_s > 0:
            probs[tid] = 0.90
            continue

        # Zero-success streak ending at last_d
        first_zero_d = last_d
        total_fails = last_f
        for p_day, s, f in obs[1:]:
            if s > 0:
                break
            first_zero_d = p_day
            total_fails += f

        span = day - first_zero_d
        gap = day - last_d
        if span >= 4:
            # 4-day blackout window has likely ended — rebound quickly
            probs[tid] = 0.75
        elif total_fails >= 3:
            probs[tid] = 0.04 if gap < 3 else 0.25
        elif total_fails == 2:
            probs[tid] = 0.12 if gap < 3 else 0.30
        else:
            probs[tid] = 0.55 if gap < 2 else 0.75

    return probs


def expected_exposure_risk(
    criticality: int,
    severity: int,
    likelihood: int,
    published_day: int,
    exploited_day: int | None,
    fix_by: int,
    day: int,
    gap: int,
) -> float:
    """Expected cumulative risk over [day, day + gap) plus light next-window lookahead."""
    base = float(criticality * severity)
    if base == 0.0:
        return 0.0

    if exploited_day is not None:
        total = 0.0
        for delta in range(gap):
            t = day + delta
            total += base * (50.0 if t > fix_by else 10.0)
        t_next = day + gap
        total += 0.15 * base * (50.0 if t_next > fix_by else 10.0)
        return total

    p = likelihood / 1000.0
    if p <= 0.0:
        p_post = 0.0
    else:
        age = max(0, day - published_day)
        surv = math.exp(-age / 10.0)
        denom = (1.0 - p) + p * surv
        p_post = (p * surv) / denom if denom > 0.0 else 0.0

    total = 0.0
    for delta in range(gap):
        t = day + delta
        exp_mult = 1.0 + 9.0 * p_post * (1.0 - math.exp(-delta / 10.0))
        overdue_mult = 5.0 if t > fix_by else 1.0
        total += base * exp_mult * overdue_mult

    t_next = day + gap
    exp_mult_next = 1.0 + 9.0 * p_post * (1.0 - math.exp(-gap / 10.0))
    overdue_mult_next = 5.0 if t_next > fix_by else 1.0
    total += 0.15 * base * exp_mult_next * overdue_mult_next
    return total


def req_holds(
    dep_ok: tuple[Any, ...] | None,
    intro_k: tuple[Any, ...] | None,
    fixed_k: tuple[Any, ...] | None,
) -> bool:
    if dep_ok is None:
        return False
    if intro_k is not None and dep_ok < intro_k:
        return False
    if fixed_k is not None and dep_ok >= fixed_k:
        return False
    return True


def build_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    releases_sorted: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]],
    releases_by_order: dict[tuple[str, str], dict[tuple[Any, ...], dict[str, Any]]],
    advisories: dict[str, dict[str, Any]],
    advisories_by_pkg: dict[tuple[str, str], list[str]],
    open_by_dep: dict[str, dict[str, dict[str, Any]]],
    freezes_by_dep: dict[str, list[tuple[int, int]]],
    acceptances_by_pair: dict[tuple[str, str], list[dict[str, Any]]],
    plans: dict[int, dict[str, Any]],
) -> list[dict[str, str]]:
    """Compute an optimal Stage 4 patch plan strictly obeying Stage 4 Rules 3 & 4."""
    if slots <= 0:
        return []

    dow = day % 7
    eligible_deps: list[dict[str, Any]] = []
    dep_gap: dict[str, int] = {}
    dep_running_ok: dict[str, dict[tuple[str, str], tuple[Any, ...]]] = {}

    for dep in deployments.values():
        did = dep["deployment_id"]
        if dow not in dep["windows_set"]:
            continue
        fz = freezes_by_dep.get(did, [])
        if is_frozen(day, fz):
            continue
        eligible_deps.append(dep)
        dep_gap[did] = next_eligible_gap(day, dep["windows_set"], fz)
        dep_running_ok[did] = {
            pk: version_order(pk[0], rv) for pk, rv in dep["packages"].items()
        }

    if not eligible_deps:
        return []

    team_carry = estimate_team_carry_prob(day, deployments, plans)

    # Cache non-yanked sorted releases, active (non-withdrawn) advisories, clean checks, and requirements
    avail_rels_cache: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]] = {}
    pkg_adv_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
    clean_cache: dict[tuple[str, str, tuple[Any, ...]], bool] = {}

    def get_avail_rels(pkg_key: tuple[str, str]) -> list[tuple[tuple[Any, ...], str]]:
        res = avail_rels_cache.get(pkg_key)
        if res is None:
            by_ord = releases_by_order.get(pkg_key, {})
            res = [
                (ok, ver_str)
                for ok, ver_str in releases_sorted.get(pkg_key, ())
                if by_ord[ok]["yanked_day"] is None
            ]
            avail_rels_cache[pkg_key] = res
        return res

    def get_pkg_advs(pkg_key: tuple[str, str]) -> list[dict[str, Any]]:
        res = pkg_adv_cache.get(pkg_key)
        if res is None:
            res = [
                advisories[aid]
                for aid in advisories_by_pkg.get(pkg_key, ())
                if advisories[aid]["withdrawn_day"] is None
            ]
            pkg_adv_cache[pkg_key] = res
        return res

    def is_clean(pkg_key: tuple[str, str], ver_ok: tuple[Any, ...]) -> bool:
        ck = (pkg_key[0], pkg_key[1], ver_ok)
        res = clean_cache.get(ck)
        if res is None:
            res = not any(
                version_in_ranges(ver_ok, adv["compiled_ranges"]) for adv in get_pkg_advs(pkg_key)
            )
            clean_cache[ck] = res
        return res

    def get_reqs(
        pkg_key: tuple[str, str], ver_ok: tuple[Any, ...]
    ) -> tuple[tuple[str, tuple[Any, ...] | None, tuple[Any, ...] | None], ...]:
        rel = releases_by_order.get(pkg_key, {}).get(ver_ok)
        if rel is None:
            return ()
        return rel["compiled_requires"]

    def first_broken(
        running_ok: dict[tuple[str, str], tuple[Any, ...]],
        dep_existing: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
        extra: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
    ) -> tuple[tuple[str, str], tuple[str, str], tuple[Any, ...] | None, tuple[Any, ...] | None] | None:
        after_ok = dict(running_ok)
        moved: set[tuple[str, str]] = set()
        for pk, (ok, _) in dep_existing.items():
            after_ok[pk] = ok
            moved.add(pk)
        for pk, (ok, _) in extra.items():
            after_ok[pk] = ok
            moved.add(pk)

        for holder, h_ok in after_ok.items():
            eco = holder[0]
            reqs = get_reqs(holder, h_ok)
            if not reqs:
                continue
            holder_moved = holder in moved
            for req_pkg, intro_k, fixed_k in reqs:
                dep_pk = (eco, req_pkg)
                if holder_moved or dep_pk in moved:
                    if not req_holds(after_ok.get(dep_pk), intro_k, fixed_k):
                        return (holder, dep_pk, intro_k, fixed_k)
        return None

    def marginal_cost(
        bundle: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
        paid_groups: set[tuple[str, str, tuple[Any, ...]]],
    ) -> int:
        cost = 0
        for (eco, pkg), (ok, _) in bundle.items():
            if eco == "plain":
                cost += 1
            elif (eco, pkg, ok) not in paid_groups:
                cost += 1
        return cost

    # Fleet popularity & unaccepted (owed) exposure indices
    pkg_popularity: dict[tuple[str, str], int] = {}
    for dep in deployments.values():
        for pk in dep["packages"]:
            pkg_popularity[pk] = pkg_popularity.get(pk, 0) + 1

    dep_pkg_open: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    owed_by_dep: dict[str, dict[str, dict[str, Any]]] = {}
    accepted_pkg_pairs: set[tuple[str, tuple[str, str]]] = set()
    exposed_triples_by_dep: dict[str, list[tuple[str, str]]] = {}
    all_eligible_by_pkg: dict[tuple[str, str], list[tuple[str, tuple[Any, ...]]]] = {}

    for dep in eligible_deps:
        did = dep["deployment_id"]
        for pk, r_ok in dep_running_ok[did].items():
            all_eligible_by_pkg.setdefault(pk, []).append((did, r_ok))
        dep_open = open_by_dep.get(did)
        if dep_open:
            seen_pks: set[tuple[str, str]] = set()
            dep_owed: dict[str, dict[str, Any]] = {}
            for aid, exp in dep_open.items():
                pk = (exp["ecosystem"], exp["package"])
                if is_accepted_on(did, aid, day, acceptances_by_pair):
                    accepted_pkg_pairs.add((did, pk))
                    continue
                dep_owed[aid] = exp
                dep_pkg_open.setdefault((did, pk[0], pk[1]), []).append(exp)
                if pk not in seen_pks:
                    seen_pks.add(pk)
                    exposed_triples_by_dep.setdefault(did, []).append(pk)
            if dep_owed:
                owed_by_dep[did] = dep_owed

    # Precompute current risk for each unaccepted exposed (did, eco, pkg)
    cur_risk_map: dict[tuple[str, str, str], float] = {}
    for triple, exps in dep_pkg_open.items():
        did = triple[0]
        crit = deployments[did]["criticality"]
        gap = dep_gap[did]
        r = 0.0
        for e in exps:
            adv = advisories[e["advisory_id"]]
            fby = calc_fix_by(e["opened_day"], adv["severity"])
            r += expected_exposure_risk(
                crit,
                adv["severity"],
                adv["likelihood"],
                adv["published_day"],
                adv["exploited_day"],
                fby,
                day,
                gap,
            )
        cur_risk_map[triple] = r

    def pkg_upgrade_net_gain(
        did: str, pkg_key: tuple[str, str], cand_ok: tuple[Any, ...]
    ) -> tuple[float, int]:
        """Return (expected_net_gain, closed_owed_count) of upgrading (did, pkg_key) to cand_ok."""
        triple = (did, pkg_key[0], pkg_key[1])
        exps = dep_pkg_open.get(triple)
        dep = deployments[did]
        crit = dep["criticality"]
        gap = dep_gap[did]
        p_carry = team_carry.get(dep["team_id"], 0.90)
        pkg_advs = get_pkg_advs(pkg_key)

        if not exps:
            if not pkg_advs or is_clean(pkg_key, cand_ok):
                return (0.0, 0)
            new_risk = 0.0
            for adv in pkg_advs:
                if version_in_ranges(cand_ok, adv["compiled_ranges"]):
                    if is_accepted_on(did, adv["advisory_id"], day, acceptances_by_pair):
                        continue
                    fby = calc_fix_by(day, adv["severity"])
                    new_risk += expected_exposure_risk(
                        crit,
                        adv["severity"],
                        adv["likelihood"],
                        adv["published_day"],
                        adv["exploited_day"],
                        fby,
                        day,
                        gap,
                    )
            return (-new_risk * p_carry, 0)

        closed_count = 0
        for e in exps:
            if not version_in_ranges(cand_ok, advisories[e["advisory_id"]]["compiled_ranges"]):
                closed_count += 1
        current_risk = cur_risk_map[triple]
        if is_clean(pkg_key, cand_ok):
            return (current_risk * p_carry, closed_count)

        open_map = {e["advisory_id"]: e for e in exps}
        rem_risk = 0.0
        for adv in pkg_advs:
            if version_in_ranges(cand_ok, adv["compiled_ranges"]):
                if is_accepted_on(did, adv["advisory_id"], day, acceptances_by_pair):
                    continue
                existing = open_map.get(adv["advisory_id"])
                opened = existing["opened_day"] if existing is not None else day
                fby = calc_fix_by(opened, adv["severity"])
                rem_risk += expected_exposure_risk(
                    crit,
                    adv["severity"],
                    adv["likelihood"],
                    adv["published_day"],
                    adv["exploited_day"],
                    fby,
                    day,
                    gap,
                )
        return ((current_risk - rem_risk) * p_carry, closed_count)

    def bundle_net_gain(
        did: str, bundle: dict[tuple[str, str], tuple[tuple[Any, ...], str]]
    ) -> tuple[float, int]:
        total_ng = 0.0
        total_closed = 0
        for pk, (ok, _) in bundle.items():
            ng, cl = pkg_upgrade_net_gain(did, pk, ok)
            total_ng += ng
            total_closed += cl
        return (total_ng, total_closed)

    def solve_bundle_heuristic(
        did: str,
        start_pk: tuple[str, str],
        start_ok: tuple[Any, ...],
        start_ver: str,
        dep_existing: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
        paid_groups: set[tuple[str, str, tuple[Any, ...]]],
        max_slots: int,
        max_depth: int = 6,
        max_nodes: int = 80,
    ) -> dict[tuple[str, str], tuple[tuple[Any, ...], str]] | None:
        """Uniform-cost repair search returning a minimal-slot valid bundle for `did`."""
        running_ok = dep_running_ok[did]
        init: dict[tuple[str, str], tuple[tuple[Any, ...], str]] = {start_pk: (start_ok, start_ver)}
        init_cost = marginal_cost(init, paid_groups)
        if init_cost > max_slots:
            return None

        if first_broken(running_ok, dep_existing, init) is None:
            return init

        tie = 0
        heap: list[tuple[int, int, int, dict[tuple[str, str], tuple[tuple[Any, ...], str]]]] = [
            (init_cost, 1, tie, init)
        ]
        seen: set[frozenset[tuple[tuple[str, str], tuple[Any, ...]]]] = {
            frozenset(((start_pk, start_ok),))
        }
        expanded = 0

        while heap and expanded < max_nodes:
            cost, depth, _, chosen = heapq.heappop(heap)
            expanded += 1
            prob = first_broken(running_ok, dep_existing, chosen)
            if prob is None:
                return chosen
            if depth >= max_depth:
                continue

            holder, dep_pk, intro_k, fixed_k = prob
            after_dep_ok = (
                chosen[dep_pk][0]
                if dep_pk in chosen
                else dep_existing[dep_pk][0]
                if dep_pk in dep_existing
                else running_ok.get(dep_pk)
            )
            dep_locked = dep_pk in chosen or dep_pk in dep_existing or dep_pk not in running_ok

            next_opts: list[tuple[tuple[str, str], tuple[Any, ...], str]] = []

            if not dep_locked:
                avail = get_avail_rels(dep_pk)
                r_ok = running_ok[dep_pk]
                s_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
                paid_cands = []
                clean_cands = []
                other_cands = []
                for ok, v in avail[s_idx:]:
                    if not req_holds(ok, intro_k, fixed_k):
                        continue
                    if dep_pk[0] != "plain" and (dep_pk[0], dep_pk[1], ok) in paid_groups:
                        paid_cands.append((ok, v))
                    elif is_clean(dep_pk, ok):
                        clean_cands.append((ok, v))
                    else:
                        other_cands.append((ok, v))
                picked = (paid_cands[-2:] + clean_cands[-2:] + clean_cands[:1] + other_cands[-1:])
                added_ok: set[tuple[Any, ...]] = set()
                for ok, v in picked:
                    if ok not in added_ok:
                        added_ok.add(ok)
                        next_opts.append((dep_pk, ok, v))

            if holder in running_ok and holder not in dep_existing and holder not in chosen:
                avail_h = get_avail_rels(holder)
                r_ok_h = running_ok[holder]
                s_idx_h = bisect.bisect_right(avail_h, (r_ok_h, "\uffff"))
                paid_h = []
                clean_h = []
                other_h = []
                target_req_name = dep_pk[1]
                for ok, v in avail_h[s_idx_h:]:
                    if dep_locked:
                        ok_for_dep = True
                        for rp, ik, fk in get_reqs(holder, ok):
                            if rp == target_req_name:
                                if not req_holds(after_dep_ok, ik, fk):
                                    ok_for_dep = False
                                break
                        if not ok_for_dep:
                            continue
                    if holder[0] != "plain" and (holder[0], holder[1], ok) in paid_groups:
                        paid_h.append((ok, v))
                    elif is_clean(holder, ok):
                        clean_h.append((ok, v))
                    else:
                        other_h.append((ok, v))
                picked_h = (paid_h[-2:] + clean_h[-2:] + clean_h[:1] + other_h[-1:])
                added_ok_h: set[tuple[Any, ...]] = set()
                for ok, v in picked_h:
                    if ok not in added_ok_h:
                        added_ok_h.add(ok)
                        next_opts.append((holder, ok, v))

            for pk_opt, ok_opt, v_opt in next_opts:
                nxt = {**chosen, pk_opt: (ok_opt, v_opt)}
                sig = frozenset((p, o) for p, (o, _) in nxt.items())
                if sig in seen:
                    continue
                nc = marginal_cost(nxt, paid_groups)
                if nc > max_slots:
                    continue
                seen.add(sig)
                tie += 1
                heapq.heappush(heap, (nc, depth + 1, tie, nxt))

        return None

    def solve_bundles_for_triple(
        did: str,
        pkg_key: tuple[str, str],
        dep_existing: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
        paid_groups: set[tuple[str, str, tuple[Any, ...]]],
        max_slots: int,
    ) -> list[tuple[dict[tuple[str, str], tuple[tuple[Any, ...], str]], float, int]]:
        eco, pkg = pkg_key
        if pkg_key in dep_existing:
            return []
        running_ok = dep_running_ok[did]
        r_ok = running_ok.get(pkg_key)
        if r_ok is None:
            return []
        avail = get_avail_rels(pkg_key)
        s_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
        if s_idx >= len(avail):
            return []

        exps = dep_pkg_open.get((did, eco, pkg), ())
        if not exps:
            return []

        closers: list[tuple[tuple[Any, ...], str, bool]] = []
        for ok, v in avail[s_idx:]:
            if any(not version_in_ranges(ok, advisories[e["advisory_id"]]["compiled_ranges"]) for e in exps):
                closers.append((ok, v, is_clean(pkg_key, ok)))
        if not closers:
            return []

        candidate_targets: list[tuple[tuple[Any, ...], str]] = []
        seen_t: set[tuple[Any, ...]] = set()

        def add_t(ok: tuple[Any, ...], v: str) -> None:
            if ok not in seen_t:
                seen_t.add(ok)
                candidate_targets.append((ok, v))

        for ok, v, _ in reversed(closers):
            if eco != "plain" and (eco, pkg, ok) in paid_groups:
                add_t(ok, v)
        clean_closers = [(ok, v) for ok, v, cl in closers if cl]
        if clean_closers:
            add_t(*clean_closers[-1])
            add_t(*clean_closers[0])
            for ok, v in reversed(clean_closers[1:-1]):
                if len(candidate_targets) >= 6:
                    break
                add_t(ok, v)
        for ok, v, cl in reversed(closers):
            if not cl and len(candidate_targets) < 6:
                add_t(ok, v)

        for ok, v, _ in reversed(closers):
            if ok not in seen_t and first_broken(running_ok, dep_existing, {pkg_key: (ok, v)}) is None:
                add_t(ok, v)
                break

        out: list[tuple[dict[tuple[str, str], tuple[tuple[Any, ...], str]], float, int]] = []
        seen_sigs: set[frozenset[tuple[tuple[str, str], tuple[Any, ...]]]] = set()

        for ok, v in candidate_targets:
            b = solve_bundle_heuristic(did, pkg_key, ok, v, dep_existing, paid_groups, max_slots)
            if b is None:
                continue
            sig = frozenset((p, o) for p, (o, _) in b.items())
            if sig in seen_sigs:
                continue
            seen_sigs.add(sig)
            ng, cl = bundle_net_gain(did, b)
            out.append((b, ng, cl))

        if not out:
            for ok, v, _ in closers:
                if ok in seen_t:
                    continue
                b = solve_bundle_heuristic(did, pkg_key, ok, v, dep_existing, paid_groups, max_slots)
                if b is not None:
                    ng, cl = bundle_net_gain(did, b)
                    out.append((b, ng, cl))
                    break

        return out

    # --- Phase 1: Cohort-aggregated marginal-gain greedy loop --------------------------
    upgrades: list[dict[str, str]] = []
    dep_upgrades: dict[str, dict[tuple[str, str], tuple[tuple[Any, ...], str]]] = {
        d["deployment_id"]: {} for d in eligible_deps
    }
    paid_groups: set[tuple[str, str, tuple[Any, ...]]] = set()
    slots_used = 0

    dep_bundle_cache: dict[str, list[tuple[dict[tuple[str, str], tuple[tuple[Any, ...], str]], float, int]]] = {}

    def refresh_dep_bundles(did: str) -> None:
        rem = slots - slots_used
        if rem <= 0:
            dep_bundle_cache[did] = []
            return
        dep_ex = dep_upgrades[did]
        bundles: list[tuple[dict[tuple[str, str], tuple[tuple[Any, ...], str]], float, int]] = []
        seen_sigs: set[frozenset[tuple[tuple[str, str], tuple[Any, ...]]]] = set()
        for pk in exposed_triples_by_dep.get(did, ()):
            if pk in dep_ex:
                continue
            for b, ng, cl in solve_bundles_for_triple(did, pk, dep_ex, paid_groups, rem):
                sig = frozenset((p, o) for p, (o, _) in b.items())
                if sig not in seen_sigs:
                    seen_sigs.add(sig)
                    bundles.append((b, ng, cl))
        dep_bundle_cache[did] = bundles

    for did in exposed_triples_by_dep:
        refresh_dep_bundles(did)

    def apply_upgrade_bundle(
        did: str,
        bundle: dict[tuple[str, str], tuple[tuple[Any, ...], str]],
    ) -> list[tuple[tuple[str, str], tuple[Any, ...], str]]:
        nonlocal slots_used
        newly_paid: list[tuple[tuple[str, str], tuple[Any, ...], str]] = []
        dep_ex = dep_upgrades[did]
        for pk, (ok, v) in sorted(bundle.items()):
            if pk in dep_ex:
                continue
            dep_ex[pk] = (ok, v)
            eco, pkg = pk
            upgrades.append({
                "deployment_id": did,
                "ecosystem": eco,
                "package": pkg,
                "version": v,
            })
            if eco == "plain":
                slots_used += 1
            else:
                gk = (eco, pkg, ok)
                if gk not in paid_groups:
                    paid_groups.add(gk)
                    slots_used += 1
                    newly_paid.append((pk, ok, v))
        return newly_paid

    def piggyback_newly_paid(
        newly_paid: list[tuple[tuple[str, str], tuple[Any, ...], str]]
    ) -> set[str]:
        """Piggyback other eligible deployments onto newly paid clean non-plain releases for 0 slots."""
        touched_deps: set[str] = set()
        for pk, ok, v in newly_paid:
            if not is_clean(pk, ok):
                continue
            eco, pkg = pk
            for did, r_ok in all_eligible_by_pkg.get(pk, ()):
                if ok <= r_ok:
                    continue
                dep_ex = dep_upgrades[did]
                if pk in dep_ex:
                    continue
                if first_broken(dep_running_ok[did], dep_ex, {pk: (ok, v)}) is not None:
                    continue
                dep_ex[pk] = (ok, v)
                upgrades.append({
                    "deployment_id": did,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": v,
                })
                touched_deps.add(did)
        return touched_deps

    while slots_used < slots:
        rem = slots - slots_used

        cohort_groups: dict[
            frozenset[tuple[tuple[str, str], tuple[Any, ...]]],
            dict[str, Any],
        ] = {}
        best_action_key = None
        best_action_payload = None

        for did, bundles in dep_bundle_cache.items():
            if not bundles:
                continue
            for b, ng, cl in bundles:
                c = marginal_cost(b, paid_groups)
                if c > rem:
                    continue
                if all(pk[0] != "plain" for pk in b):
                    sig = frozenset((pk, ok) for pk, (ok, _) in b.items())
                    grp = cohort_groups.get(sig)
                    if grp is None:
                        cohort_groups[sig] = {
                            "bundle": b,
                            "cost": c,
                            "deps": [(did, ng, cl)],
                            "total_ng": ng,
                            "total_cl": cl,
                        }
                    else:
                        grp["deps"].append((did, ng, cl))
                        grp["total_ng"] += ng
                        grp["total_cl"] += cl
                else:
                    pos_flag = 1 if ng > 0.0 else 0
                    eff = ng / max(0.05, float(c))
                    ak = (pos_flag, eff, ng, cl, -c, 0, did)
                    if best_action_key is None or ak > best_action_key:
                        best_action_key = ak
                        best_action_payload = ("single", did, b)

        for sig, grp in cohort_groups.items():
            c = grp["cost"]
            pos_members = [(did, ng, cl) for did, ng, cl in grp["deps"] if ng > 0.0]
            if pos_members:
                chosen_deps = [did for did, _, _ in pos_members]
                tot_ng = sum(ng for _, ng, _ in pos_members)
                tot_cl = sum(cl for _, _, cl in pos_members)
                pos_flag = 1
            else:
                chosen_deps = [did for did, _, _ in grp["deps"]]
                tot_ng = grp["total_ng"]
                tot_cl = grp["total_cl"]
                pos_flag = 0
            eff = tot_ng / max(0.05, float(c))
            chosen_deps.sort()
            ak = (pos_flag, eff, tot_ng, tot_cl, -c, len(chosen_deps), chosen_deps[0])
            if best_action_key is None or ak > best_action_key:
                best_action_key = ak
                best_action_payload = ("cohort", chosen_deps, grp["bundle"])

        if best_action_payload is None:
            break

        touched_deps: set[str] = set()
        newly_paid_all: list[tuple[tuple[str, str], tuple[Any, ...], str]] = []

        if best_action_payload[0] == "single":
            _, did, b = best_action_payload
            if (
                first_broken(dep_running_ok[did], dep_upgrades[did], b) is None
                and marginal_cost(b, paid_groups) <= slots - slots_used
            ):
                newly_paid_all.extend(apply_upgrade_bundle(did, b))
            touched_deps.add(did)
        else:
            _, dep_list, b = best_action_payload
            for did in dep_list:
                dep_ex = dep_upgrades[did]
                b_rem = {pk: val for pk, val in b.items() if pk not in dep_ex}
                if not b_rem:
                    continue
                if marginal_cost(b_rem, paid_groups) > slots - slots_used:
                    continue
                if first_broken(dep_running_ok[did], dep_ex, b_rem) is not None:
                    continue
                newly_paid_all.extend(apply_upgrade_bundle(did, b_rem))
                touched_deps.add(did)

        if newly_paid_all:
            touched_deps.update(piggyback_newly_paid(newly_paid_all))

        for did in touched_deps:
            if did in exposed_triples_by_dep:
                refresh_dep_bundles(did)

    # --- Layer D: Exact Rule 4 Completeness Pass (owed/unaccepted exposures only) ------
    if slots_used < slots:
        def exact_closing_search(
            did: str,
            start_pk: tuple[str, str],
            closing_targets: list[tuple[tuple[Any, ...], str]],
            rem_slots: int,
        ) -> dict[tuple[str, str], tuple[tuple[Any, ...], str]] | None:
            running_ok = dep_running_ok[did]
            dep_ex = dep_upgrades[did]
            seen_states: set[frozenset[tuple[tuple[str, str], tuple[Any, ...]]]] = set()

            def newer_of(pk: tuple[str, str]) -> list[tuple[tuple[Any, ...], str]]:
                if pk in dep_ex or pk not in running_ok:
                    return []
                avail = get_avail_rels(pk)
                s_idx = bisect.bisect_right(avail, (running_ok[pk], "\uffff"))
                return avail[s_idx:]

            def dfs(
                chosen: dict[tuple[str, str], tuple[tuple[Any, ...], str]]
            ) -> dict[tuple[str, str], tuple[tuple[Any, ...], str]] | None:
                sig = frozenset((p, o) for p, (o, _) in chosen.items())
                if sig in seen_states:
                    return None
                seen_states.add(sig)
                if marginal_cost(chosen, paid_groups) > rem_slots:
                    return None
                prob = first_broken(running_ok, dep_ex, chosen)
                if prob is None:
                    return chosen
                holder, dep_pk, intro_k, fixed_k = prob
                opts: list[tuple[tuple[str, str], tuple[Any, ...], str]] = []
                if dep_pk not in chosen:
                    for ok, v in newer_of(dep_pk):
                        if req_holds(ok, intro_k, fixed_k):
                            opts.append((dep_pk, ok, v))
                if holder not in chosen:
                    for ok, v in newer_of(holder):
                        opts.append((holder, ok, v))
                for pk_o, ok_o, v_o in opts:
                    found = dfs({**chosen, pk_o: (ok_o, v_o)})
                    if found is not None:
                        return found
                return None

            for ok, v in closing_targets:
                found = dfs({start_pk: (ok, v)})
                if found is not None:
                    return found
            return None

        changed = True
        while changed and slots_used < slots:
            changed = False
            for did in sorted(owed_by_dep.keys()):
                if slots_used >= slots:
                    break
                dep_owed = owed_by_dep[did]
                dep_ex = dep_upgrades[did]
                running_ok = dep_running_ok[did]
                for aid in sorted(dep_owed.keys()):
                    if slots_used >= slots:
                        break
                    exp = dep_owed[aid]
                    pk = (exp["ecosystem"], exp["package"])
                    if pk in dep_ex or pk not in running_ok:
                        continue
                    adv = advisories[aid]
                    avail = get_avail_rels(pk)
                    s_idx = bisect.bisect_right(avail, (running_ok[pk], "\uffff"))
                    closers = [
                        (ok, v)
                        for ok, v in avail[s_idx:]
                        if not version_in_ranges(ok, adv["compiled_ranges"])
                    ]
                    if not closers:
                        continue
                    found = exact_closing_search(did, pk, closers, slots - slots_used)
                    if found is not None:
                        newly_paid = apply_upgrade_bundle(did, found)
                        if newly_paid:
                            piggyback_newly_paid(newly_paid)
                        changed = True

    # --- Phase 2: Dependency-safe proactive leftover-slot upgrades ---------------------
    if slots_used >= slots:
        return upgrades

    proactive_actions: list[tuple[float, str, str, tuple[Any, ...], str, list[str]]] = []

    for pkg_key, dep_list in all_eligible_by_pkg.items():
        eco, pkg = pkg_key
        avail = get_avail_rels(pkg_key)
        if not avail:
            continue
        clean_ok = None
        clean_v = None
        for idx in range(len(avail) - 1, -1, -1):
            ok, v_str = avail[idx]
            if is_clean(pkg_key, ok):
                clean_ok, clean_v = ok, v_str
                break
        if clean_ok is None or clean_v is None:
            continue

        pop = float(pkg_popularity.get(pkg_key, 1))
        total_rels = len(avail)

        if eco == "plain":
            for did, r_ok in dep_list:
                dep_ex = dep_upgrades[did]
                if pkg_key in dep_ex or clean_ok <= r_ok or (did, pkg_key) in accepted_pkg_pairs:
                    continue
                if first_broken(dep_running_ok[did], dep_ex, {pkg_key: (clean_ok, clean_v)}) is not None:
                    continue
                dep = deployments[did]
                crit = dep["criticality"]
                gap = dep_gap[did]
                p_carry = team_carry.get(dep["team_id"], 0.90)
                newer_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
                staleness = (total_rels - newer_idx) / total_rels
                sc = float(crit) * (float(gap) + 1.0) * (pop + 1.0) * staleness * p_carry
                proactive_actions.append((sc, eco, pkg, clean_ok, clean_v, [did]))
        else:
            batch_deps: list[str] = []
            batch_score = 0.0
            for did, r_ok in dep_list:
                dep_ex = dep_upgrades[did]
                if pkg_key in dep_ex or clean_ok <= r_ok or (did, pkg_key) in accepted_pkg_pairs:
                    continue
                if first_broken(dep_running_ok[did], dep_ex, {pkg_key: (clean_ok, clean_v)}) is not None:
                    continue
                dep = deployments[did]
                crit = dep["criticality"]
                gap = dep_gap[did]
                p_carry = team_carry.get(dep["team_id"], 0.90)
                newer_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
                staleness = (total_rels - newer_idx) / total_rels
                batch_score += float(crit) * (float(gap) + 1.0) * (pop + 1.0) * staleness * p_carry
                batch_deps.append(did)
            if batch_deps:
                proactive_actions.append((batch_score, eco, pkg, clean_ok, clean_v, sorted(batch_deps)))

    proactive_actions.sort(key=lambda item: (-item[0], item[1], item[2], item[5][0]))
    for _, eco, pkg, clean_ok, clean_v, dep_ids in proactive_actions:
        if slots_used >= slots:
            break
        pk = (eco, pkg)
        cost = 0 if (eco != "plain" and (eco, pkg, clean_ok) in paid_groups) else 1
        if slots_used + cost > slots:
            continue
        added = False
        for did in dep_ids:
            dep_ex = dep_upgrades[did]
            if pk in dep_ex:
                continue
            if first_broken(dep_running_ok[did], dep_ex, {pk: (clean_ok, clean_v)}) is not None:
                continue
            dep_ex[pk] = (clean_ok, clean_v)
            upgrades.append({
                "deployment_id": did,
                "ecosystem": eco,
                "package": pkg,
                "version": clean_v,
            })
            added = True
        if added:
            if eco == "plain":
                slots_used += 1
            elif (eco, pkg, clean_ok) not in paid_groups:
                paid_groups.add((eco, pkg, clean_ok))
                slots_used += 1

    return upgrades
