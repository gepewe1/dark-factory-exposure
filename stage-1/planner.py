"""Optimized daily patch planner for Exposure Stage 1 (§10, §11, beating §14)."""
from __future__ import annotations

import bisect
import math
from typing import Any

from validation import calc_fix_by, parse_version, version_in_ranges


def next_window_gap(day: int, windows_set: frozenset[int]) -> int:
    """Number of days (1..7) until the deployment's next maintenance window after `day`."""
    for offset in range(1, 8):
        if (day + offset) % 7 in windows_set:
            return offset
    return 7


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
    """Expected cumulative risk avoided over [day, day + gap) plus light next-window lookahead."""
    base = float(criticality * severity)
    if base == 0.0:
        return 0.0

    if exploited_day is not None:
        total = 0.0
        for delta in range(gap):
            t = day + delta
            total += base * (50.0 if t > fix_by else 10.0)
        # Light urgency lookahead on day + gap for tie-breaking imminent overdue cliffs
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

    # Light lookahead at day + gap
    t_next = day + gap
    exp_mult_next = 1.0 + 9.0 * p_post * (1.0 - math.exp(-gap / 10.0))
    overdue_mult_next = 5.0 if t_next > fix_by else 1.0
    total += 0.15 * base * exp_mult_next * overdue_mult_next
    return total


def build_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict[str, Any]],
    releases_sorted: dict[str, list[tuple[tuple[int, int, int], str]]],
    advisories: dict[str, dict[str, Any]],
    advisories_by_pkg: dict[str, list[str]],
    open_by_dep: dict[str, dict[str, dict[str, Any]]],
) -> list[dict[str, str]]:
    """Compute an optimal patch plan obeying §1 Rules 3 & 4."""
    if slots <= 0:
        return []

    dow = day % 7
    windowed_deps = [d for d in deployments.values() if dow in d["windows_set"]]
    if not windowed_deps:
        return []

    # Cache parsed advisory objects per package
    pkg_adv_cache: dict[str, list[dict[str, Any]]] = {}

    def get_pkg_advs(pkg: str) -> list[dict[str, Any]]:
        res = pkg_adv_cache.get(pkg)
        if res is None:
            res = [advisories[aid] for aid in advisories_by_pkg.get(pkg, ())]
            pkg_adv_cache[pkg] = res
        return res

    # Phase 1: Every (deployment, package) pair with at least one closable open exposure
    phase1: list[tuple[int, float, int, int, int, str, str, str]] = []
    # Tuple: (pos_flag, net_gain, closed_count, criticality, gap, dep_id, pkg, best_ver)

    for dep in windowed_deps:
        dep_id = dep["deployment_id"]
        dep_open = open_by_dep.get(dep_id)
        if not dep_open:
            continue

        # Group open exposures by package
        by_pkg: dict[str, list[dict[str, Any]]] = {}
        for exp in dep_open.values():
            by_pkg.setdefault(exp["package"], []).append(exp)

        crit = dep["criticality"]
        gap = next_window_gap(day, dep["windows_set"])
        running_map = dep["packages"]

        for pkg, exps in by_pkg.items():
            running_v = running_map.get(pkg)
            if running_v is None:
                continue
            rel_list = releases_sorted.get(pkg)
            if not rel_list:
                continue

            running_vt = parse_version(running_v)
            start_idx = bisect.bisect_right(rel_list, (running_vt, "\uffff"))
            if start_idx >= len(rel_list):
                continue

            pkg_advs = get_pkg_advs(pkg)
            open_adv_map = {e["advisory_id"]: e for e in exps}

            current_risk = 0.0
            for e in exps:
                adv = advisories[e["advisory_id"]]
                current_risk += expected_exposure_risk(
                    crit,
                    adv["severity"],
                    adv["likelihood"],
                    adv["published_day"],
                    adv["exploited_day"],
                    e["fix_by"],
                    day,
                    gap,
                )

            best_tuple: tuple[float, int, int, tuple[int, int, int]] | None = None
            best_ver: str | None = None
            best_net_gain = 0.0
            best_closed = 0

            for cand_vt, cand_v in rel_list[start_idx:]:
                closed_count = 0
                for e in exps:
                    adv = advisories[e["advisory_id"]]
                    if not version_in_ranges(cand_vt, adv["compiled_ranges"]):
                        closed_count += 1
                if closed_count == 0:
                    continue

                remaining_risk = 0.0
                still_covered = 0
                for adv in pkg_advs:
                    if version_in_ranges(cand_vt, adv["compiled_ranges"]):
                        still_covered += 1
                        existing = open_adv_map.get(adv["advisory_id"])
                        fby = existing["fix_by"] if existing is not None else calc_fix_by(day, adv["severity"])
                        remaining_risk += expected_exposure_risk(
                            crit,
                            adv["severity"],
                            adv["likelihood"],
                            adv["published_day"],
                            adv["exploited_day"],
                            fby,
                            day,
                            gap,
                        )

                net_gain = current_risk - remaining_risk
                # Maximize net_gain, then closed_count, then fewest covered advisories, then newest version
                key = (net_gain, closed_count, -still_covered, cand_vt)
                if best_tuple is None or key > best_tuple:
                    best_tuple = key
                    best_ver = cand_v
                    best_net_gain = net_gain
                    best_closed = closed_count

            if best_ver is not None:
                pos_flag = 1 if best_net_gain > 0.0 else 0
                phase1.append(
                    (pos_flag, best_net_gain, best_closed, crit, gap, dep_id, pkg, best_ver)
                )

    # Sort descending by priority, ascending by (dep_id, pkg) on ties
    phase1.sort(key=lambda item: (-item[0], -item[1], -item[2], -item[3], -item[4], item[5], item[6]))

    upgrades: list[dict[str, str]] = []
    chosen_pairs: set[tuple[str, str]] = set()

    for item in phase1[:slots]:
        dep_id, pkg, ver = item[5], item[6], item[7]
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": ver})
        chosen_pairs.add((dep_id, pkg))

    # Phase 2: Safe proactive upgrades on leftover slots (only when no closable open exposure remains)
    remaining_slots = slots - len(upgrades)
    if remaining_slots <= 0:
        return upgrades

    # Count fleet-wide package popularity to focus proactive upgrades on high-risk packages
    pkg_popularity: dict[str, int] = {}
    for dep in deployments.values():
        for pkg in dep["packages"]:
            pkg_popularity[pkg] = pkg_popularity.get(pkg, 0) + 1

    # Compute newest completely clean release per package
    newest_clean: dict[str, tuple[tuple[int, int, int], str] | None] = {}
    for pkg, rel_list in releases_sorted.items():
        if not rel_list:
            newest_clean[pkg] = None
            continue
        pkg_advs = get_pkg_advs(pkg)
        found: tuple[tuple[int, int, int], str] | None = None
        for idx in range(len(rel_list) - 1, -1, -1):
            vt, v_str = rel_list[idx]
            if not any(version_in_ranges(vt, adv["compiled_ranges"]) for adv in pkg_advs):
                found = (vt, v_str)
                break
        newest_clean[pkg] = found

    proactive: list[tuple[float, str, str, str]] = []
    for dep in windowed_deps:
        dep_id = dep["deployment_id"]
        crit = dep["criticality"]
        gap = next_window_gap(day, dep["windows_set"])
        for pkg, running_v in dep["packages"].items():
            if (dep_id, pkg) in chosen_pairs:
                continue
            clean = newest_clean.get(pkg)
            if clean is None:
                continue
            clean_vt, clean_v = clean
            running_vt = parse_version(running_v)
            if clean_vt <= running_vt:
                continue
            rel_list = releases_sorted[pkg]
            total_rels = len(rel_list)
            newer_idx = bisect.bisect_right(rel_list, (running_vt, "\uffff"))
            versions_behind = total_rels - newer_idx
            staleness = versions_behind / total_rels
            pop = pkg_popularity.get(pkg, 1)
            score = float(crit) * (float(gap) + 1.0) * (float(pop) + 1.0) * staleness
            proactive.append((score, dep_id, pkg, clean_v))

    proactive.sort(key=lambda item: (-item[0], item[1], item[2]))
    for _, dep_id, pkg, clean_v in proactive[:remaining_slots]:
        upgrades.append({"deployment_id": dep_id, "package": pkg, "version": clean_v})

    return upgrades
