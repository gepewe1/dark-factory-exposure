"""Shared-slot, freeze-aware, yank-aware daily patch planner for Exposure Stage 2."""
from __future__ import annotations

import bisect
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
) -> list[dict[str, str]]:
    """Compute an optimal Stage 2 patch plan obeying shared-slot Rules 3 & 4."""
    if slots <= 0:
        return []

    dow = day % 7
    eligible_deps: list[dict[str, Any]] = []
    dep_gap: dict[str, int] = {}

    for dep in deployments.values():
        did = dep["deployment_id"]
        if dow not in dep["windows_set"]:
            continue
        fz = freezes_by_dep.get(did, [])
        if is_frozen(day, fz):
            continue
        eligible_deps.append(dep)
        dep_gap[did] = next_eligible_gap(day, dep["windows_set"], fz)

    if not eligible_deps:
        return []

    # Build non-yanked sorted releases per (eco, pkg) on demand
    avail_rels_cache: dict[tuple[str, str], list[tuple[tuple[Any, ...], str]]] = {}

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

    pkg_adv_cache: dict[tuple[str, str], list[dict[str, Any]]] = {}

    def get_pkg_advs(pkg_key: tuple[str, str]) -> list[dict[str, Any]]:
        res = pkg_adv_cache.get(pkg_key)
        if res is None:
            res = [advisories[aid] for aid in advisories_by_pkg.get(pkg_key, ())]
            pkg_adv_cache[pkg_key] = res
        return res

    # Index eligible deployments running each (eco, pkg) + open exposures grouped by (dep, eco, pkg)
    dep_pkg_open: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    exposed_deps_by_pkg: dict[tuple[str, str], list[str]] = {}
    all_eligible_by_pkg: dict[tuple[str, str], list[tuple[str, tuple[Any, ...]]]] = {}
    pkg_popularity: dict[tuple[str, str], int] = {}

    for dep in deployments.values():
        for pkg_key in dep["packages"]:
            pkg_popularity[pkg_key] = pkg_popularity.get(pkg_key, 0) + 1

    for dep in eligible_deps:
        did = dep["deployment_id"]
        for pkg_key, rv in dep["packages"].items():
            eco, pkg = pkg_key
            all_eligible_by_pkg.setdefault(pkg_key, []).append((did, version_order(eco, rv)))
        dep_open = open_by_dep.get(did)
        if dep_open:
            seen_pkg_keys: set[tuple[str, str]] = set()
            for exp in dep_open.values():
                pk = (exp["ecosystem"], exp["package"])
                dep_pkg_open.setdefault((did, pk[0], pk[1]), []).append(exp)
                if pk not in seen_pkg_keys:
                    seen_pkg_keys.add(pk)
                    exposed_deps_by_pkg.setdefault(pk, []).append(did)

    # Helper to compute exposure-closing gain for one deployment moving to cand_ok
    def eval_dep_target(
        did: str,
        pkg_key: tuple[str, str],
        cand_ok: tuple[Any, ...],
        exps: list[dict[str, Any]],
        current_risk: float,
    ) -> tuple[int, float, int]:
        """Returns (closed_count, net_gain, still_covered_count)."""
        dep = deployments[did]
        crit = dep["criticality"]
        gap = dep_gap[did]
        closed_count = 0
        for e in exps:
            adv = advisories[e["advisory_id"]]
            if not version_in_ranges(cand_ok, adv["compiled_ranges"]):
                closed_count += 1
        if closed_count == 0:
            return (0, 0.0, 0)

        pkg_advs = get_pkg_advs(pkg_key)
        open_map = {e["advisory_id"]: e for e in exps}
        rem_risk = 0.0
        still_cov = 0
        for adv in pkg_advs:
            if version_in_ranges(cand_ok, adv["compiled_ranges"]):
                still_cov += 1
                existing = open_map.get(adv["advisory_id"])
                fby = existing["fix_by"] if existing is not None else calc_fix_by(day, adv["severity"])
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
        return (closed_count, current_risk - rem_risk, still_cov)

    # Precompute current_risk for each exposed (did, eco, pkg)
    cur_risk_map: dict[tuple[str, str, str], float] = {}
    for triple, exps in dep_pkg_open.items():
        did = triple[0]
        crit = deployments[did]["criticality"]
        gap = dep_gap[did]
        r = 0.0
        for e in exps:
            adv = advisories[e["advisory_id"]]
            r += expected_exposure_risk(
                crit,
                adv["severity"],
                adv["likelihood"],
                adv["published_day"],
                adv["exploited_day"],
                e["fix_by"],
                day,
                gap,
            )
        cur_risk_map[triple] = r

    # Precompute plain candidates (each plain upgrade is independent, 1 slot)
    # Action representation:
    #   (pos_flag, net_gain, closed_count, proactive_bonus, eco, pkg, target_ok, target_ver, dep_ids)
    plain_actions: list[tuple[int, float, int, float, str, str, tuple[Any, ...], str, list[str]]] = []
    for pkg_key, dep_ids in exposed_deps_by_pkg.items():
        eco, pkg = pkg_key
        if eco != "plain":
            continue
        avail = get_avail_rels(pkg_key)
        if not avail:
            continue
        for did in dep_ids:
            running_v = deployments[did]["packages"].get(pkg_key)
            if running_v is None:
                continue
            running_ok = version_order(eco, running_v)
            start_idx = bisect.bisect_right(avail, (running_ok, "\uffff"))
            if start_idx >= len(avail):
                continue
            exps = dep_pkg_open[(did, eco, pkg)]
            c_risk = cur_risk_map[(did, eco, pkg)]
            best_score = None
            best_choice = None
            for cand_ok, cand_v in avail[start_idx:]:
                closed, ng, still_cov = eval_dep_target(did, pkg_key, cand_ok, exps, c_risk)
                if closed == 0:
                    continue
                k = (ng, closed, -still_cov, cand_ok)
                if best_score is None or k > best_score:
                    best_score = k
                    best_choice = (1 if ng > 0.0 else 0, ng, closed, 0.0, eco, pkg, cand_ok, cand_v, [did])
            if best_choice is not None:
                plain_actions.append(best_choice)

    # Helper to compute best shared-slot batch for ONE non-plain pkg_key given current upgraded_pairs
    def best_shared_action_for_pkg(
        pkg_key: tuple[str, str],
        upgraded_pairs: set[tuple[str, str, str]],
    ) -> tuple[int, float, int, float, str, str, tuple[Any, ...], str, list[str]] | None:
        eco, pkg = pkg_key
        avail = get_avail_rels(pkg_key)
        if not avail:
            return None
        rem_exposed = [
            did for did in exposed_deps_by_pkg.get(pkg_key, ())
            if (did, eco, pkg) not in upgraded_pairs
        ]
        if not rem_exposed:
            return None

        pkg_advs = get_pkg_advs(pkg_key)
        # Precompute running order keys for remaining exposed deps
        exp_running = [
            (did, version_order(eco, deployments[did]["packages"][pkg_key]))
            for did in rem_exposed
        ]
        min_running_ok = min(ok for _, ok in exp_running)
        start_idx = bisect.bisect_right(avail, (min_running_ok, "\uffff"))
        if start_idx >= len(avail):
            return None

        # Precompute unexposed eligible deployments for clean proactive piggybacking
        unexposed_eligible = [
            (did, r_ok)
            for did, r_ok in all_eligible_by_pkg.get(pkg_key, ())
            if (did, eco, pkg) not in upgraded_pairs and (did, eco, pkg) not in dep_pkg_open
        ]
        pop = float(pkg_popularity.get(pkg_key, 1))
        total_rels = max(1, len(avail))

        best_key = None
        best_action = None

        for idx in range(start_idx, len(avail)):
            cand_ok, cand_v = avail[idx]
            cand_is_clean = not any(version_in_ranges(cand_ok, adv["compiled_ranges"]) for adv in pkg_advs)

            pos_deps: list[str] = []
            pos_gain = 0.0
            pos_closed = 0
            fallback_deps: list[str] = []
            fallback_gain = 0.0
            fallback_closed = 0

            for did, r_ok in exp_running:
                if cand_ok <= r_ok:
                    continue
                exps = dep_pkg_open[(did, eco, pkg)]
                c_risk = cur_risk_map[(did, eco, pkg)]
                closed, ng, _ = eval_dep_target(did, pkg_key, cand_ok, exps, c_risk)
                if closed == 0:
                    continue
                if ng > 0.0:
                    pos_deps.append(did)
                    pos_gain += ng
                    pos_closed += closed
                else:
                    fallback_deps.append(did)
                    fallback_gain += ng
                    fallback_closed += closed

            if pos_deps:
                chosen_deps = list(pos_deps)
                total_gain = pos_gain
                total_closed = pos_closed
                pos_flag = 1
            elif fallback_deps:
                chosen_deps = list(fallback_deps)
                total_gain = fallback_gain
                total_closed = fallback_closed
                pos_flag = 0
            else:
                continue

            # Free proactive piggyback on unexposed deployments if target version is completely clean
            proactive_bonus = 0.0
            if cand_is_clean and unexposed_eligible:
                for did, r_ok in unexposed_eligible:
                    if cand_ok > r_ok:
                        chosen_deps.append(did)
                        crit = deployments[did]["criticality"]
                        gap = dep_gap[did]
                        r_pos = bisect.bisect_right(avail, (r_ok, "\uffff"))
                        staleness = (idx + 1 - r_pos) / total_rels
                        proactive_bonus += float(crit) * (float(gap) + 1.0) * (pop + 1.0) * max(0.05, staleness)

            # Sort key maximizes: pos_flag, total_gain, total_closed, clean, proactive_bonus, newest version
            sort_k = (pos_flag, total_gain, total_closed, 1 if cand_is_clean else 0, proactive_bonus, cand_ok)
            if best_key is None or sort_k > best_key:
                best_key = sort_k
                best_action = (
                    pos_flag,
                    total_gain,
                    total_closed,
                    proactive_bonus,
                    eco,
                    pkg,
                    cand_ok,
                    cand_v,
                    chosen_deps,
                )

        return best_action

    # Phase 1: Greedy shared-slot / plain selection until slots full or no closable exposure remains
    upgrades: list[dict[str, str]] = []
    upgraded_pairs: set[tuple[str, str, str]] = set()
    paid_groups: set[tuple[str, str, tuple[Any, ...]]] = set()
    slots_used = 0

    # Maintain current best shared action per non-plain package
    shared_best: dict[tuple[str, str], tuple[int, float, int, float, str, str, tuple[Any, ...], str, list[str]]] = {}
    for pkg_key in exposed_deps_by_pkg:
        if pkg_key[0] == "plain":
            continue
        act = best_shared_action_for_pkg(pkg_key, upgraded_pairs)
        if act is not None:
            shared_best[pkg_key] = act

    # Sort plain actions once descending
    plain_actions.sort(
        key=lambda a: (-a[0], -a[1], -a[2], -a[3], a[4], a[5], a[8][0])
    )
    plain_idx = 0

    while slots_used < slots:
        best_plain = plain_actions[plain_idx] if plain_idx < len(plain_actions) else None
        best_shared = None
        if shared_best:
            best_shared = min(
                shared_best.values(),
                key=lambda a: (-a[0], -a[1], -a[2], -a[3], a[4], a[5], a[8][0]),
            )

        if best_plain is None and best_shared is None:
            break

        pick_plain = False
        if best_plain is not None and best_shared is None:
            pick_plain = True
        elif best_plain is not None and best_shared is not None:
            pk_p = (-best_plain[0], -best_plain[1], -best_plain[2], -best_plain[3], best_plain[4], best_plain[5], best_plain[8][0])
            pk_s = (-best_shared[0], -best_shared[1], -best_shared[2], -best_shared[3], best_shared[4], best_shared[5], best_shared[8][0])
            pick_plain = pk_p < pk_s

        if pick_plain:
            assert best_plain is not None
            plain_idx += 1
            _, _, _, _, eco, pkg, _, ver, dep_ids = best_plain
            did = dep_ids[0]
            if (did, eco, pkg) in upgraded_pairs:
                continue
            upgraded_pairs.add((did, eco, pkg))
            upgrades.append({
                "deployment_id": did,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
            })
            slots_used += 1
        else:
            assert best_shared is not None
            _, _, _, _, eco, pkg, target_ok, ver, dep_ids = best_shared
            pkg_key = (eco, pkg)
            added_any = False
            for did in sorted(set(dep_ids)):
                if (did, eco, pkg) not in upgraded_pairs:
                    upgraded_pairs.add((did, eco, pkg))
                    upgrades.append({
                        "deployment_id": did,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                    })
                    added_any = True
            if added_any:
                group_key = (eco, pkg, target_ok)
                if group_key not in paid_groups:
                    paid_groups.add(group_key)
                    slots_used += 1
            # Re-evaluate this non-plain package in case some deployments remain unclosed
            next_act = best_shared_action_for_pkg(pkg_key, upgraded_pairs)
            if next_act is not None:
                shared_best[pkg_key] = next_act
            else:
                shared_best.pop(pkg_key, None)

    # Phase 2: Safe proactive upgrades on leftover slots (only when no closable open exposure remains)
    remaining_slots = slots - slots_used
    if remaining_slots <= 0:
        return upgrades

    # Find newest completely clean non-yanked release for every package running on eligible deployments
    proactive_actions: list[tuple[float, str, str, str, list[str]]] = []
    # Tuple: (score, eco, pkg, clean_ver, dep_ids)

    for pkg_key, dep_list in all_eligible_by_pkg.items():
        eco, pkg = pkg_key
        avail = get_avail_rels(pkg_key)
        if not avail:
            continue
        pkg_advs = get_pkg_advs(pkg_key)
        clean_ok = None
        clean_v = None
        for idx in range(len(avail) - 1, -1, -1):
            ok, v_str = avail[idx]
            if not any(version_in_ranges(ok, adv["compiled_ranges"]) for adv in pkg_advs):
                clean_ok, clean_v = ok, v_str
                break
        if clean_ok is None or clean_v is None:
            continue

        pop = float(pkg_popularity.get(pkg_key, 1))
        total_rels = len(avail)

        if eco == "plain":
            for did, r_ok in dep_list:
                if (did, eco, pkg) in upgraded_pairs or clean_ok <= r_ok:
                    continue
                crit = deployments[did]["criticality"]
                gap = dep_gap[did]
                newer_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
                staleness = (total_rels - newer_idx) / total_rels
                sc = float(crit) * (float(gap) + 1.0) * (pop + 1.0) * staleness
                proactive_actions.append((sc, eco, pkg, clean_v, [did]))
        else:
            batch_deps: list[str] = []
            batch_score = 0.0
            for did, r_ok in dep_list:
                if (did, eco, pkg) in upgraded_pairs or clean_ok <= r_ok:
                    continue
                crit = deployments[did]["criticality"]
                gap = dep_gap[did]
                newer_idx = bisect.bisect_right(avail, (r_ok, "\uffff"))
                staleness = (total_rels - newer_idx) / total_rels
                batch_score += float(crit) * (float(gap) + 1.0) * (pop + 1.0) * staleness
                batch_deps.append(did)
            if batch_deps:
                proactive_actions.append((batch_score, eco, pkg, clean_v, sorted(batch_deps)))

    proactive_actions.sort(key=lambda item: (-item[0], item[1], item[2], item[4][0]))
    for _, eco, pkg, clean_v, dep_ids in proactive_actions[:remaining_slots]:
        for did in dep_ids:
            if (did, eco, pkg) not in upgraded_pairs:
                upgraded_pairs.add((did, eco, pkg))
                upgrades.append({
                    "deployment_id": did,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": clean_v,
                })

    return upgrades
