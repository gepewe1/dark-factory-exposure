"""Crash-safe SQLite WAL+FULL persistence for Exposure Stage 3."""
from __future__ import annotations

import json
import os
import sqlite3
from typing import Any


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS callers (
    caller_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    team_id TEXT,
    current_token TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS used_tokens (
    token TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS deployments (
    deployment_id TEXT PRIMARY KEY,
    team_id TEXT NOT NULL,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL,
    packages_json TEXT NOT NULL,
    last_scan_day INTEGER
);

CREATE TABLE IF NOT EXISTS releases (
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    day INTEGER NOT NULL,
    yanked_day INTEGER,
    requires_json TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package, version)
);

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id TEXT PRIMARY KEY,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL,
    likelihood INTEGER NOT NULL,
    published_day INTEGER NOT NULL,
    exploited_day INTEGER
);

CREATE TABLE IF NOT EXISTS exposures (
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    fix_by INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);

CREATE TABLE IF NOT EXISTS freezes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    day INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS plans (
    day INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL,
    upgrades_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    recorded_day INTEGER NOT NULL,
    last_scan_day INTEGER,
    packages_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposure_intervals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    fix_by INTEGER NOT NULL,
    closed_day INTEGER
);

CREATE INDEX IF NOT EXISTS idx_exp_iv_open
    ON exposure_intervals (deployment_id, advisory_id)
    WHERE closed_day IS NULL;

CREATE TABLE IF NOT EXISTS idempotency (
    caller_id TEXT NOT NULL,
    idem_key TEXT NOT NULL,
    path TEXT NOT NULL,
    body_canonical TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    PRIMARY KEY (caller_id, idem_key)
);
"""


class Storage:
    """Durable SQLite storage backed by WAL mode and synchronous=FULL."""

    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.db_path = os.path.join(data_dir, "exposure.db")
        self.conn = sqlite3.connect(
            self.db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=FULL")
        self.conn.execute("PRAGMA busy_timeout=5000")
        self.conn.executescript(SCHEMA_SQL)
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('highest_day', '0')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('min_as_of_day', '0')"
            )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self.conn.close()

    def load_all(self) -> dict[str, Any]:
        """Load complete persisted state from SQLite into plain Python structures."""
        cur = self.conn.cursor()

        row = cur.execute("SELECT value FROM meta WHERE key = 'highest_day'").fetchone()
        highest_day = int(row[0]) if row else 0
        row_min = cur.execute("SELECT value FROM meta WHERE key = 'min_as_of_day'").fetchone()
        min_as_of_day = int(row_min[0]) if row_min else 0

        callers = [
            {
                "caller_id": r[0],
                "role": r[1],
                "team_id": r[2],
                "token": r[3],
            }
            for r in cur.execute(
                "SELECT caller_id, role, team_id, current_token FROM callers ORDER BY caller_id"
            ).fetchall()
        ]

        used_tokens = [
            r[0]
            for r in cur.execute("SELECT token FROM used_tokens ORDER BY token").fetchall()
        ]

        deployments = [
            {
                "deployment_id": r[0],
                "team_id": r[1],
                "criticality": r[2],
                "windows": json.loads(r[3]),
                "packages": json.loads(r[4]),
                "last_scan_day": r[5],
            }
            for r in cur.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day "
                "FROM deployments ORDER BY deployment_id"
            ).fetchall()
        ]

        releases = [
            {
                "ecosystem": r[0],
                "package": r[1],
                "version": r[2],
                "day": r[3],
                "yanked_day": r[4],
                "requires": json.loads(r[5]),
            }
            for r in cur.execute(
                "SELECT ecosystem, package, version, day, yanked_day, requires_json FROM releases "
                "ORDER BY ecosystem, package, version"
            ).fetchall()
        ]

        advisories = [
            {
                "advisory_id": r[0],
                "ecosystem": r[1],
                "package": r[2],
                "ranges": json.loads(r[3]),
                "severity": r[4],
                "likelihood": r[5],
                "published_day": r[6],
                "exploited_day": r[7],
            }
            for r in cur.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day "
                "FROM advisories ORDER BY advisory_id"
            ).fetchall()
        ]

        exposures = [
            {
                "deployment_id": r[0],
                "advisory_id": r[1],
                "ecosystem": r[2],
                "package": r[3],
                "version": r[4],
                "opened_day": r[5],
                "fix_by": r[6],
            }
            for r in cur.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by "
                "FROM exposures ORDER BY deployment_id, advisory_id"
            ).fetchall()
        ]

        freezes = [
            {
                "deployment_id": r[0],
                "from": r[1],
                "until": r[2],
                "day": r[3],
            }
            for r in cur.execute(
                "SELECT deployment_id, from_day, until_day, day FROM freezes ORDER BY id"
            ).fetchall()
        ]

        plans = [
            {"day": r[0], "slots": r[1], "upgrades": json.loads(r[2])}
            for r in cur.execute(
                "SELECT day, slots, upgrades_json FROM plans ORDER BY day"
            ).fetchall()
        ]

        settings_history = [
            {
                "deployment_id": r[0],
                "day": r[1],
                "criticality": r[2],
                "windows": json.loads(r[3]),
            }
            for r in cur.execute(
                "SELECT deployment_id, day, criticality, windows_json FROM settings_history ORDER BY seq"
            ).fetchall()
        ]

        scan_history = [
            {
                "deployment_id": r[0],
                "recorded_day": r[1],
                "last_scan_day": r[2],
                "packages": json.loads(r[3]),
            }
            for r in cur.execute(
                "SELECT deployment_id, recorded_day, last_scan_day, packages_json FROM scan_history ORDER BY seq"
            ).fetchall()
        ]

        exposure_intervals = [
            {
                "deployment_id": r[0],
                "advisory_id": r[1],
                "ecosystem": r[2],
                "package": r[3],
                "opened_day": r[4],
                "fix_by": r[5],
                "closed_day": r[6],
            }
            for r in cur.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, closed_day "
                "FROM exposure_intervals ORDER BY id"
            ).fetchall()
        ]

        idempotency = [
            {
                "caller_id": r[0],
                "key": r[1],
                "path": r[2],
                "body_canonical": r[3],
                "status_code": r[4],
                "response": json.loads(r[5]),
            }
            for r in cur.execute(
                "SELECT caller_id, idem_key, path, body_canonical, status_code, response_json "
                "FROM idempotency ORDER BY caller_id, idem_key"
            ).fetchall()
        ]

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
            "settings_history": settings_history,
            "scan_history": scan_history,
            "exposure_intervals": exposure_intervals,
            "idempotency": idempotency,
        }

    def replace_all(self, snapshot: dict[str, Any]) -> None:
        """Atomically replace all state (used by POST /_test/reset and POST /_test/import)."""
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "idempotency",
                "exposure_intervals",
                "scan_history",
                "settings_history",
                "plans",
                "freezes",
                "exposures",
                "advisories",
                "releases",
                "deployments",
                "used_tokens",
                "callers",
            ):
                cur.execute(f"DELETE FROM {table}")

            cur.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('highest_day', ?)",
                (str(snapshot["highest_day"]),),
            )
            cur.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('min_as_of_day', ?)",
                (str(snapshot["min_as_of_day"]),),
            )

            if snapshot["callers"]:
                cur.executemany(
                    "INSERT INTO callers (caller_id, role, team_id, current_token) VALUES (?, ?, ?, ?)",
                    [
                        (c["caller_id"], c["role"], c["team_id"], c["token"])
                        for c in snapshot["callers"]
                    ],
                )

            if snapshot["used_tokens"]:
                cur.executemany(
                    "INSERT INTO used_tokens (token) VALUES (?)",
                    [(t,) for t in snapshot["used_tokens"]],
                )

            if snapshot["deployments"]:
                cur.executemany(
                    "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, packages_json, last_scan_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            d["deployment_id"],
                            d["team_id"],
                            d["criticality"],
                            json.dumps(d["windows"], separators=(",", ":")),
                            json.dumps(d["packages"], separators=(",", ":")),
                            d["last_scan_day"],
                        )
                        for d in snapshot["deployments"]
                    ],
                )

            if snapshot["releases"]:
                cur.executemany(
                    "INSERT INTO releases (ecosystem, package, version, day, yanked_day, requires_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            r["ecosystem"],
                            r["package"],
                            r["version"],
                            r["day"],
                            r["yanked_day"],
                            json.dumps(r["requires"], separators=(",", ":")),
                        )
                        for r in snapshot["releases"]
                    ],
                )

            if snapshot["advisories"]:
                cur.executemany(
                    "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            a["advisory_id"],
                            a["ecosystem"],
                            a["package"],
                            json.dumps(a["ranges"], separators=(",", ":")),
                            a["severity"],
                            a["likelihood"],
                            a["published_day"],
                            a["exploited_day"],
                        )
                        for a in snapshot["advisories"]
                    ],
                )

            if snapshot["exposures"]:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            e["deployment_id"],
                            e["advisory_id"],
                            e["ecosystem"],
                            e["package"],
                            e["version"],
                            e["opened_day"],
                            e["fix_by"],
                        )
                        for e in snapshot["exposures"]
                    ],
                )

            if snapshot["freezes"]:
                cur.executemany(
                    "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                    [
                        (f["deployment_id"], f["from"], f["until"], f["day"])
                        for f in snapshot["freezes"]
                    ],
                )

            if snapshot["plans"]:
                cur.executemany(
                    "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                    [
                        (p["day"], p["slots"], json.dumps(p["upgrades"], separators=(",", ":")))
                        for p in snapshot["plans"]
                    ],
                )

            if snapshot["settings_history"]:
                cur.executemany(
                    "INSERT INTO settings_history (deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
                    [
                        (
                            s["deployment_id"],
                            s["day"],
                            s["criticality"],
                            json.dumps(s["windows"], separators=(",", ":")),
                        )
                        for s in snapshot["settings_history"]
                    ],
                )

            if snapshot["scan_history"]:
                cur.executemany(
                    "INSERT INTO scan_history (deployment_id, recorded_day, last_scan_day, packages_json) "
                    "VALUES (?, ?, ?, ?)",
                    [
                        (
                            sc["deployment_id"],
                            sc["recorded_day"],
                            sc["last_scan_day"],
                            json.dumps(sc["packages"], separators=(",", ":")),
                        )
                        for sc in snapshot["scan_history"]
                    ],
                )

            if snapshot["exposure_intervals"]:
                cur.executemany(
                    "INSERT INTO exposure_intervals (deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, closed_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [
                        (
                            iv["deployment_id"],
                            iv["advisory_id"],
                            iv["ecosystem"],
                            iv["package"],
                            iv["opened_day"],
                            iv["fix_by"],
                            iv["closed_day"],
                        )
                        for iv in snapshot["exposure_intervals"]
                    ],
                )

            if snapshot["idempotency"]:
                cur.executemany(
                    "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            rec["caller_id"],
                            rec["key"],
                            rec["path"],
                            rec["body_canonical"],
                            rec["status_code"],
                            json.dumps(rec["response"], separators=(",", ":")),
                        )
                        for rec in snapshot["idempotency"]
                    ],
                )

            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def save_idempotency_only(
        self,
        caller_id: str,
        idem_key: str,
        path: str,
        body_canonical: str,
        status_code: int,
        response_json: str,
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (caller_id, idem_key, path, body_canonical, status_code, response_json),
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_token_rotation(
        self,
        target_caller_id: str,
        new_token: str,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE callers SET current_token = ? WHERE caller_id = ?",
                (new_token, target_caller_id),
            )
            cur.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_release(
        self,
        ecosystem: str,
        package: str,
        version: str,
        day: int,
        requires: list[dict[str, Any]],
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO releases (ecosystem, package, version, day, yanked_day, requires_json) "
                "VALUES (?, ?, ?, ?, NULL, ?)",
                (ecosystem, package, version, day, json.dumps(requires, separators=(",", ":"))),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_yank(
        self,
        ecosystem: str,
        package: str,
        orig_version: str,
        day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE releases SET yanked_day = ? WHERE ecosystem = ? AND package = ? AND version = ?",
                (day, ecosystem, package, orig_version),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_freeze(
        self,
        deployment_id: str,
        from_day: int,
        until_day: int,
        day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) VALUES (?, ?, ?, ?)",
                (deployment_id, from_day, until_day, day),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_advisory(
        self,
        advisory: dict[str, Any],
        opened_exposures: list[tuple[str, str, str, str, str, int, int]],
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                (
                    advisory["advisory_id"],
                    advisory["ecosystem"],
                    advisory["package"],
                    json.dumps(advisory["ranges"], separators=(",", ":")),
                    advisory["severity"],
                    advisory["likelihood"],
                    advisory["published_day"],
                ),
            )
            if opened_exposures:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    opened_exposures,
                )
                cur.executemany(
                    "INSERT INTO exposure_intervals (deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, closed_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    [(did, aid, eco, pkg, od, fby) for did, aid, eco, pkg, _, od, fby in opened_exposures],
                )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_exploited(
        self,
        advisory_id: str,
        day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (day, advisory_id),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_scan(
        self,
        deployment_id: str,
        packages_list: list[dict[str, str]],
        day: int,
        closed_advisories: list[str],
        updated_versions: list[tuple[str, str, str]],
        opened_exposures: list[tuple[str, str, str, str, str, int, int]],
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        pkgs_json = json.dumps(packages_list, separators=(",", ":"))
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                (pkgs_json, day, deployment_id),
            )
            cur.execute(
                "INSERT INTO scan_history (deployment_id, recorded_day, last_scan_day, packages_json) "
                "VALUES (?, ?, ?, ?)",
                (deployment_id, day, day, pkgs_json),
            )
            if closed_advisories:
                cur.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(deployment_id, aid) for aid in closed_advisories],
                )
                cur.executemany(
                    "UPDATE exposure_intervals SET closed_day = ? "
                    "WHERE deployment_id = ? AND advisory_id = ? AND closed_day IS NULL",
                    [(day, deployment_id, aid) for aid in closed_advisories],
                )
            if updated_versions:
                cur.executemany(
                    "UPDATE exposures SET version = ? WHERE deployment_id = ? AND advisory_id = ?",
                    updated_versions,
                )
            if opened_exposures:
                cur.executemany(
                    "INSERT INTO exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    opened_exposures,
                )
                cur.executemany(
                    "INSERT INTO exposure_intervals (deployment_id, advisory_id, ecosystem, package, opened_day, fix_by, closed_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    [(did, aid, eco, pkg, od, fby) for did, aid, eco, pkg, _, od, fby in opened_exposures],
                )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_change(
        self,
        deployment_id: str,
        criticality: int,
        windows: list[int],
        day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        win_json = json.dumps(windows, separators=(",", ":"))
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE deployments SET criticality = ?, windows_json = ? WHERE deployment_id = ?",
                (criticality, win_json, deployment_id),
            )
            cur.execute(
                "INSERT INTO settings_history (deployment_id, day, criticality, windows_json) "
                "VALUES (?, ?, ?, ?)",
                (deployment_id, day, criticality, win_json),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise

    def commit_plan(
        self,
        day: int,
        slots: int,
        upgrades: list[dict[str, str]],
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (day, slots, json.dumps(upgrades, separators=(",", ":"))),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "INSERT INTO idempotency (caller_id, idem_key, path, body_canonical, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                idem,
            )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise
