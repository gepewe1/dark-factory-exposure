"""Stage 1 world_1.py simulator benchmark and independent reference §14 baseline."""
from __future__ import annotations

import time
from typing import Any

from http_client import load_challenge_modules


class ReferenceStartingPolicyService:
    """Independent in-memory reference implementation of Stage 1 §14 starting policy.

    Implements the exact world_1.World service interface so unmodified world_1.World
    and world_1.audit() compute the ground-truth §14 `start_loss` for any quarter.
    """

    def __init__(self, sim):
        self.sim = sim
        self.deployments: dict[str, dict[str, Any]] = {}
        self.running: dict[str, dict[str, str]] = {}
        self.last_scan_day: dict[str, int | None] = {}
        self.releases: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
        self.release_sets: dict[str, set[str]] = {}
        self.advisories: dict[str, dict[str, Any]] = {}
        self.advisory_ranges: dict[str, list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]]] = {}
        self.by_package: dict[str, list[str]] = {}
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
        self.release_sets = {}
        self.advisories = {}
        self.advisory_ranges = {}
        self.by_package = {}
        self.open = {d: {} for d in self.deployments}
        self.accepted_day = 0

    @staticmethod
    def _in_parsed(
        ver_t: tuple[int, int, int],
        parsed_ranges: list[tuple[tuple[int, int, int] | None, tuple[int, int, int] | None]],
    ) -> bool:
        for lo, hi in parsed_ranges:
            if (lo is None or ver_t >= lo) and (hi is None or ver_t < hi):
                return True
        return False

    def _recompute_deployment(self, deployment_id: str, day: int) -> None:
        pkgs = self.running[deployment_id]
        holding: dict[str, tuple[str, str]] = {}
        for pkg, ver in pkgs.items():
            ver_t = self.sim.version(ver)
            for adv_id in self.by_package.get(pkg, ()):
                if self._in_parsed(ver_t, self.advisory_ranges[adv_id]):
                    holding[adv_id] = (pkg, ver)
        held = self.open[deployment_id]
        for adv_id in [a for a in held if a not in holding]:
            del held[adv_id]
        for adv_id, (pkg, ver) in holding.items():
            if adv_id in held:
                held[adv_id]["version"] = ver
            else:
                sev = self.advisories[adv_id]["severity"]
                held[adv_id] = {
                    "package": pkg,
                    "version": ver,
                    "opened_day": day,
                    "fix_by": self.sim.fix_by(day, sev),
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
                        "package": exp["package"],
                        "version": exp["version"],
                        "opened_day": exp["opened_day"],
                        "fix_by": exp["fix_by"],
                        "exploited": adv["exploited_day"] is not None,
                        "overdue": self.accepted_day > exp["fix_by"],
                    }
                )
        return rows

    def _plan_starting_policy(self, day: int, slots: int) -> list[dict[str, str]]:
        """Exact Stage 1 §14 starting policy."""
        candidates: list[tuple[int, str, str, str, str]] = []
        dow = day % 7
        for dep_id, held in self.open.items():
            if not held:
                continue
            dep = self.deployments[dep_id]
            if dow not in dep["windows"]:
                continue
            crit = dep["criticality"]
            for adv_id, exp in held.items():
                pkg = exp["package"]
                cur_v = self.sim.version(exp["version"])
                adv = self.advisories[adv_id]
                parsed_ranges = self.advisory_ranges[adv_id]
                # Releases are kept sorted ascending by parsed version
                oldest_closer = None
                for cand_t, cand_v in self.releases.get(pkg, ()):
                    if cand_t > cur_v and not self._in_parsed(cand_t, parsed_ranges):
                        oldest_closer = cand_v
                        break
                if oldest_closer is None:
                    continue
                w = self.sim.weight(crit, adv["severity"], adv["exploited_day"], day, exp["fix_by"])
                candidates.append((-w, dep_id, adv_id, pkg, oldest_closer))

        candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        upgrades: list[dict[str, str]] = []
        used_pairs: set[tuple[str, str]] = set()
        for _, dep_id, _, pkg, target in candidates:
            if len(upgrades) >= slots:
                break
            pair = (dep_id, pkg)
            if pair in used_pairs:
                continue
            used_pairs.add(pair)
            upgrades.append({"deployment_id": dep_id, "package": pkg, "version": target})
        return upgrades

    def get(self, path: str, token: str, **params: Any) -> dict[str, Any]:
        del token
        if path == "/exposures":
            rows = self._shown()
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
                self.sim.weight(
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
                        {"package": p, "version": v} for p, v in sorted(self.running[dep_id].items())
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
            pkg, ver = body["package"], body["version"]
            rset = self.release_sets.setdefault(pkg, set())
            if ver not in rset:
                rset.add(ver)
                rlist = self.releases.setdefault(pkg, [])
                rlist.append((self.sim.version(ver), ver))
                rlist.sort(key=lambda pair: pair[0])
            return 201, {"release": {"package": pkg, "version": ver, "day": day}}

        if path == "/advisories":
            adv_id = body["advisory_id"]
            pkg = body["package"]
            adv = {
                "advisory_id": adv_id,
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
                    None if r["introduced"] is None else self.sim.version(r["introduced"]),
                    None if r["fixed"] is None else self.sim.version(r["fixed"]),
                )
                for r in body["ranges"]
            ]
            self.advisory_ranges[adv_id] = parsed_ranges
            self.by_package.setdefault(pkg, []).append(adv_id)
            due = self.sim.fix_by(day, body["severity"])
            for dep_id, pkgs in self.running.items():
                ver = pkgs.get(pkg)
                if ver is not None and self._in_parsed(self.sim.version(ver), parsed_ranges):
                    self.open[dep_id][adv_id] = {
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
            self.running[dep_id] = {row["package"]: row["version"] for row in body["packages"]}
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


def compute_reference_start_loss(quarter: dict[str, Any]) -> int:
    """Play `quarter` against the independent §14 baseline and audit it."""
    sim, _, _ = load_challenge_modules()
    ref_svc = ReferenceStartingPolicyService(sim)
    ref_world = sim.World(quarter, ref_svc, stage=1)
    ref_world.play()
    sim.audit(ref_world)
    return ref_world.result.loss


def run_single_quarter_benchmark(
    name: str,
    quarter: dict[str, Any],
    base_url: str,
    latency_tracker: dict[str, Any],
    benchmark_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run one quarter through unmodified world_1.World + audit() and score via held.quarter_score."""
    sim, held, _ = load_challenge_modules()
    start_loss = compute_reference_start_loss(quarter)

    http_svc = sim.Http(base_url)
    started = time.monotonic()
    try:
        played = sim.World(quarter, http_svc, stage=1)
        played.play()
        sim.audit(played)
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
            latency_tracker["slowest_endpoint"] = f"world_1:{name}"

        assert http_svc.slowest < 1.0, (
            f"{name}: slowest request {http_svc.slowest:.4f}s >= 1.0s limit"
        )
        assert q_score > 0.0 and loss < start_loss, (
            f"{name}: planner did not beat §14 starting policy "
            f"(loss={loss}, start_loss={start_loss}, score={q_score})"
        )
        return row
    finally:
        http_svc.close()


def make_benchmark_tests(seeds: list[int], benchmark_rows: list[dict[str, Any]]):
    """Build test functions for make_quarter(seed) seeds 1-5 and largest()."""
    tests = []

    for seed in seeds:
        def _make_seed_test(s: int):
            def _test(base_url: str, latency_tracker: dict[str, Any]) -> None:
                sim, _, _ = load_challenge_modules()
                quarter = sim.make_quarter(s)
                run_single_quarter_benchmark(
                    f"seed-{s}", quarter, base_url, latency_tracker, benchmark_rows
                )
            return _test

        tests.append((f"benchmark/world_1_seed_{seed}", _make_seed_test(seed)))

    def _test_largest(base_url: str, latency_tracker: dict[str, Any]) -> None:
        sim, _, _ = load_challenge_modules()
        quarter = sim.make_quarter(1, **sim.largest())
        run_single_quarter_benchmark(
            "largest", quarter, base_url, latency_tracker, benchmark_rows
        )

    tests.append(("benchmark/world_1_largest", _test_largest))
    return tests
