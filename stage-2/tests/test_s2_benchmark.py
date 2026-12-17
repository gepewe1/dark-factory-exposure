"""Stage 2 unmodified world_2.py & held.py benchmark + audited Stage 2 starting-policy baseline."""
from __future__ import annotations

import time
from typing import Any

from http_client import load_challenge_modules


class ReferenceStage2PolicyService:
    """Independent in-memory reference implementation of Stage 2 'A starting policy'.

    Played through unmodified world_2.World and verified by unmodified world_2.audit()
    to compute exact ground-truth `start_loss` for any Stage 2 quarter.
    """

    def __init__(self, sim2):
        self.sim2 = sim2
        self.deployments: dict[str, dict[str, Any]] = {}
        self.running: dict[str, dict[tuple[str, str], str]] = {}
        self.last_scan_day: dict[str, int | None] = {}
        # (eco, pkg) -> sorted list of (order_key, original_version_str)
        self.releases: dict[tuple[str, str], list[tuple[tuple, str]]] = {}
        self.release_orders: dict[tuple[str, str], dict[tuple, str]] = {}
        self.yanked_orders: dict[tuple[str, str], set[tuple]] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisory_ranges: dict[str, list[tuple[tuple | None, tuple | None]]] = {}
        self.by_pkg: dict[tuple[str, str], list[str]] = {}
        self.open: dict[str, dict[str, dict[str, Any]]] = {}
        self.accepted_day: int = 0

    def close(self) -> None:
        pass

    def reset(self, body: dict[str, Any]) -> None:
        self.deployments = {
            d["deployment_id"]: {**d, "windows": list(d["windows"])}
            for d in body["deployments"]
        }
        self.running = {d: {} for d in self.deployments}
        self.last_scan_day = dict.fromkeys(self.deployments)
        self.releases = {}
        self.release_orders = {}
        self.yanked_orders = {}
        self.freezes = {}
        self.advisories = {}
        self.advisory_ranges = {}
        self.by_pkg = {}
        self.open = {d: {} for d in self.deployments}
        self.accepted_day = 0

    @staticmethod
    def _in_parsed(
        ver_ord: tuple,
        parsed_ranges: list[tuple[tuple | None, tuple | None]],
    ) -> bool:
        for lo, hi in parsed_ranges:
            if (lo is None or ver_ord >= lo) and (hi is None or ver_ord < hi):
                return True
        return False

    def _recompute_deployment(self, dep_id: str, day: int) -> None:
        pkgs = self.running[dep_id]
        holding: dict[str, tuple[str, str, str]] = {}
        for (eco, pkg), ver in pkgs.items():
            ver_ord = self.sim2.order(eco, ver)
            for adv_id in self.by_pkg.get((eco, pkg), ()):
                if self._in_parsed(ver_ord, self.advisory_ranges[adv_id]):
                    holding[adv_id] = (eco, pkg, ver)
        held = self.open[dep_id]
        for adv_id in [a for a in held if a not in holding]:
            del held[adv_id]
        for adv_id, (eco, pkg, ver) in holding.items():
            if adv_id in held:
                held[adv_id]["version"] = ver
            else:
                sev = self.advisories[adv_id]["severity"]
                held[adv_id] = {
                    "ecosystem": eco,
                    "package": pkg,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": self.sim2.fix_by(day, sev),
                }

    def _shown(self) -> list[dict[str, Any]]:
        rows = []
        for dep_id in sorted(self.open):
            held = self.open[dep_id]
            for adv_id in sorted(held):
                exp = held[adv_id]
                adv = self.advisories[adv_id]
                rows.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": exp["ecosystem"],
                        "package": exp["package"],
                        "version": exp["version"],
                        "opened_day": exp["opened_day"],
                        "fix_by": exp["fix_by"],
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": self.accepted_day > exp["fix_by"],
                    }
                )
        return rows

    def _is_frozen(self, dep_id: str, day: int) -> bool:
        return any(lo <= day <= hi for lo, hi in self.freezes.get(dep_id, ()))

    def _plan_starting_policy(self, day: int, slots: int) -> list[dict[str, str]]:
        """Exact Stage 2 'A starting policy' (shared slots, yanks, freezes, walk to end)."""
        dow = day % 7
        ranked: list[tuple[int, str, str, str, str, tuple, list[tuple[tuple, str]]]] = []
        for dep_id, held in self.open.items():
            if not held:
                continue
            dep = self.deployments[dep_id]
            if dow not in dep["windows"] or self._is_frozen(dep_id, day):
                continue
            crit = dep["criticality"]
            for adv_id, exp in held.items():
                eco, pkg = exp["ecosystem"], exp["package"]
                cur_ord = self.sim2.order(eco, exp["version"])
                yanked = self.yanked_orders.get((eco, pkg), ())
                adv = self.advisories[adv_id]
                parsed_ranges = self.advisory_ranges[adv_id]
                closers = [
                    (cand_ord, cand_ver)
                    for cand_ord, cand_ver in self.releases.get((eco, pkg), ())
                    if cand_ord > cur_ord
                    and cand_ord not in yanked
                    and not self._in_parsed(cand_ord, parsed_ranges)
                ]
                if not closers:
                    continue
                w = self.sim2.weight(
                    crit, adv["severity"], adv["exploited_day"], day, exp["fix_by"]
                )
                ranked.append((-w, dep_id, adv_id, eco, pkg, cur_ord, closers))

        ranked.sort(key=lambda item: (item[0], item[1], item[2]))

        upgrades: list[dict[str, str]] = []
        used_pairs: set[tuple[str, str, str]] = set()
        shared_groups: set[tuple[str, str, tuple]] = set()
        taken = 0

        # Walk to the END of the list even when taken == slots (piggyback upgrades take 0 extra slots!)
        for _, dep_id, _, eco, pkg, _, closers in ranked:
            pair = (dep_id, eco, pkg)
            if pair in used_pairs:
                continue
            chosen: tuple[tuple, str, int] | None = None
            for cand_ord, cand_ver in closers:  # already sorted oldest-first
                if eco == "plain":
                    extra = 1
                else:
                    extra = 0 if (eco, pkg, cand_ord) in shared_groups else 1
                if taken + extra <= slots:
                    chosen = (cand_ord, cand_ver, extra)
                    break
            if chosen is None:
                continue
            cand_ord, cand_ver, extra = chosen
            used_pairs.add(pair)
            if eco != "plain":
                shared_groups.add((eco, pkg, cand_ord))
            taken += extra
            upgrades.append(
                {
                    "deployment_id": dep_id,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": cand_ver,
                }
            )
        return upgrades

    def get(self, path: str, token: str, **params: Any) -> dict[str, Any]:
        del token
        if path == "/exposures":
            rows = self._shown()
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
            rows = self._shown()
            risk = sum(
                self.sim2.weight(
                    self.deployments[r["deployment_id"]]["criticality"],
                    self.advisories[r["advisory_id"]]["severity"],
                    self.advisories[r["advisory_id"]]["exploited_day"],
                    self.accepted_day,
                    r["fix_by"],
                )
                for r in rows
            )
            return {
                "day": self.accepted_day,
                "open_exposures": len(rows),
                "overdue": sum(1 for r in rows if r["overdue"]),
                "exploited_open": sum(1 for r in rows if r["exploited"]),
                "risk": risk,
            }

        if path.startswith("/deployments/"):
            dep_id = path.split("/", 2)[2]
            dep = self.deployments[dep_id]
            return {
                "deployment": {
                    **dep,
                    "packages": [
                        {"ecosystem": e, "package": p, "version": v}
                        for (e, p), v in sorted(self.running[dep_id].items())
                    ],
                    "last_scan_day": self.last_scan_day[dep_id],
                }
            }

        if path.startswith("/advisories/"):
            adv_id = path.split("/", 2)[2]
            return {"advisory": dict(self.advisories[adv_id])}

        raise ValueError(f"Unsupported GET {path}")

    def post(self, path: str, token: str, body: dict[str, Any], key: str) -> tuple[int, dict[str, Any]]:
        del token, key
        day = body["day"]
        self.accepted_day = max(self.accepted_day, day)

        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            pkg, ver = body["package"], body["version"]
            ord_k = self.sim2.order(eco, ver)
            omap = self.release_orders.setdefault((eco, pkg), {})
            if ord_k not in omap:
                omap[ord_k] = ver
                rlist = self.releases.setdefault((eco, pkg), [])
                rlist.append((ord_k, ver))
                rlist.sort(key=lambda pair: pair[0])
            return 201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}}

        if path == "/yanks":
            eco = body.get("ecosystem", "plain")
            pkg, ver = body["package"], body["version"]
            ord_k = self.sim2.order(eco, ver)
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
                    None if r["introduced"] is None else self.sim2.order(eco, r["introduced"]),
                    None if r["fixed"] is None else self.sim2.order(eco, r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.advisory_ranges[adv_id] = parsed_ranges
            self.by_pkg.setdefault((eco, pkg), []).append(adv_id)
            due = self.sim2.fix_by(day, body["severity"])
            for dep_id, pkgs in self.running.items():
                ver = pkgs.get((eco, pkg))
                if ver is not None and self._in_parsed(self.sim2.order(eco, ver), parsed_ranges):
                    self.open[dep_id][adv_id] = {
                        "ecosystem": eco,
                        "package": pkg,
                        "version": ver,
                        "opened_day": day,
                        "fix_by": due,
                    }
            return 201, {"advisory": dict(adv)}

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            adv_id = path.split("/")[2]
            self.advisories[adv_id]["exploited_day"] = day
            return 200, {"advisory": dict(self.advisories[adv_id])}

        if path.startswith("/deployments/") and path.endswith("/scans"):
            dep_id = path.split("/")[2]
            self.running[dep_id] = {
                (row.get("ecosystem", "plain"), row["package"]): row["version"]
                for row in body["packages"]
            }
            self.last_scan_day[dep_id] = day
            self._recompute_deployment(dep_id, day)
            return 200, self.get(f"/deployments/{dep_id}", "")

        if path.startswith("/deployments/") and path.endswith("/changes"):
            dep_id = path.split("/")[2]
            dep = self.deployments[dep_id]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = list(body["windows"])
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


def compute_reference_s2_start_loss(quarter: dict[str, Any]) -> int:
    """Play `quarter` against the audited Stage 2 starting-policy reference baseline."""
    _, sim2, _, _ = load_challenge_modules()
    ref_svc = ReferenceStage2PolicyService(sim2)
    ref_world = sim2.World(quarter, ref_svc, stage=2)
    ref_world.play()
    sim2.audit(ref_world)
    return ref_world.result.loss


def run_single_s2_quarter_benchmark(
    name: str,
    quarter: dict[str, Any],
    base_url: str,
    latency_tracker: dict[str, Any],
    benchmark_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run one Stage 2 quarter via unmodified world_2.World + audit() and held.quarter_score()."""
    _, sim2, held, _ = load_challenge_modules()
    start_loss = compute_reference_s2_start_loss(quarter)

    http_svc = sim2.Http(base_url)
    started = time.monotonic()
    try:
        played = sim2.World(quarter, http_svc, stage=2)
        played.play()
        sim2.audit(played)
        elapsed = time.monotonic() - started
        loss = played.result.loss
        q_score = held.quarter_score(loss, start_loss)
        row = {
            "name": name,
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
            latency_tracker["slowest_endpoint"] = f"world_2:{name}"

        assert http_svc.slowest < 1.0, (
            f"{name}: slowest request {http_svc.slowest:.4f}s >= 1.0s limit"
        )
        assert q_score > 0.0 and loss < start_loss, (
            f"{name}: planner did not beat Stage 2 starting policy "
            f"(loss={loss}, start_loss={start_loss}, score={q_score})"
        )
        return row
    finally:
        http_svc.close()


def make_s2_benchmark_tests(seeds: list[int], benchmark_rows: list[dict[str, Any]]):
    """Build test functions for world_2.make_quarter seeds 1-5 and largest()."""
    tests = []

    for seed in seeds:
        def _make_seed_test(s: int):
            def _test(base_url: str, latency_tracker: dict[str, Any]) -> None:
                _, sim2, _, _ = load_challenge_modules()
                quarter = sim2.make_quarter(s)
                run_single_s2_quarter_benchmark(
                    f"seed-{s}", quarter, base_url, latency_tracker, benchmark_rows
                )
            return _test

        tests.append((f"benchmark/world_2_seed_{seed}", _make_seed_test(seed)))

    def _test_largest(base_url: str, latency_tracker: dict[str, Any]) -> None:
        _, sim2, _, _ = load_challenge_modules()
        quarter = sim2.make_quarter(1, **sim2.largest())
        run_single_s2_quarter_benchmark(
            "largest", quarter, base_url, latency_tracker, benchmark_rows
        )

    tests.append(("benchmark/world_2_largest", _test_largest))
    return tests
