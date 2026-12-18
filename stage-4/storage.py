"""Crash-safe SQLite WAL+FULL persistence for Exposure Stage 4."""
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
    exploited_day INTEGER,
    exploited_known_day INTEGER,
    amended_day INTEGER,
    withdrawn_day INTEGER,
    withdrawn_seq INTEGER,
    withdrawn_received_day INTEGER
);

CREATE TABLE IF NOT EXISTS advisory_revisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    received_day INTEGER NOT NULL,
    ranges_json TEXT NOT NULL,
    severity INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS acceptances (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    from_day INTEGER NOT NULL,
    until_day INTEGER NOT NULL,
    received_day INTEGER NOT NULL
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
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    received_day INTEGER NOT NULL,
    criticality INTEGER NOT NULL,
    windows_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL,
    recorded_day INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    received_day INTEGER NOT NULL,
    last_scan_day INTEGER,
    packages_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline_exposures (
    deployment_id TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    opened_day INTEGER NOT NULL,
    PRIMARY KEY (deployment_id, advisory_id)
);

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
    """Single-connection SQLite storage guarded by ExposureEngine's RLock."""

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
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.conn.execute("PRAGMA busy_timeout=10000")
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for stmt in SCHEMA_SQL.strip().split(";"):
                s = stmt.strip()
                if s:
                    self.conn.execute(s)
            for k, v in (
                ("highest_day", "0"),
                ("min_as_of_day", "0"),
                ("min_known_day", "0"),
                ("min_late_scan_day", "0"),
                ("next_seq", "1"),
            ):
                self.conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (k, v)
                )
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    def close(self) -> None:
        self.conn.close()

    def _get_meta_int(self, cur: sqlite3.Cursor, key: str, default: int) -> int:
        row = cur.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return int(row[0]) if row else default

    def load_all(self) -> dict[str, Any]:
        """Load complete persistent state into memory on startup."""
        cur = self.conn.cursor()

        highest_day = self._get_meta_int(cur, "highest_day", 0)
        min_as_of_day = self._get_meta_int(cur, "min_as_of_day", 0)
        min_known_day = self._get_meta_int(cur, "min_known_day", 0)
        min_late_scan_day = self._get_meta_int(cur, "min_late_scan_day", 0)
        next_seq = self._get_meta_int(cur, "next_seq", 1)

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
                "exploited_known_day": r[8],
                "amended_day": r[9],
                "withdrawn_day": r[10],
                "withdrawn_seq": r[11],
                "withdrawn_received_day": r[12],
            }
            for r in cur.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, exploited_known_day, amended_day, "
                "withdrawn_day, withdrawn_seq, withdrawn_received_day "
                "FROM advisories ORDER BY advisory_id"
            ).fetchall()
        ]

        advisory_revisions = [
            {
                "advisory_id": r[0],
                "day": r[1],
                "seq": r[2],
                "received_day": r[3],
                "ranges": json.loads(r[4]),
                "severity": r[5],
            }
            for r in cur.execute(
                "SELECT advisory_id, day, seq, received_day, ranges_json, severity "
                "FROM advisory_revisions ORDER BY id"
            ).fetchall()
        ]

        acceptances = [
            {
                "deployment_id": r[0],
                "advisory_id": r[1],
                "from": r[2],
                "until": r[3],
                "received_day": r[4],
            }
            for r in cur.execute(
                "SELECT deployment_id, advisory_id, from_day, until_day, received_day "
                "FROM acceptances ORDER BY id"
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
            {
                "day": r[0],
                "slots": r[1],
                "upgrades": json.loads(r[2]),
            }
            for r in cur.execute(
                "SELECT day, slots, upgrades_json FROM plans ORDER BY day"
            ).fetchall()
        ]

        settings_history = [
            {
                "deployment_id": r[0],
                "day": r[1],
                "seq": r[2],
                "received_day": r[3],
                "criticality": r[4],
                "windows": json.loads(r[5]),
            }
            for r in cur.execute(
                "SELECT deployment_id, day, seq, received_day, criticality, windows_json "
                "FROM settings_history ORDER BY id"
            ).fetchall()
        ]

        scan_history = [
            {
                "deployment_id": r[0],
                "recorded_day": r[1],
                "seq": r[2],
                "received_day": r[3],
                "last_scan_day": r[4],
                "packages": json.loads(r[5]),
            }
            for r in cur.execute(
                "SELECT deployment_id, recorded_day, seq, received_day, last_scan_day, packages_json "
                "FROM scan_history ORDER BY id"
            ).fetchall()
        ]

        baseline_exposures = [
            {
                "deployment_id": r[0],
                "advisory_id": r[1],
                "ecosystem": r[2],
                "package": r[3],
                "version": r[4],
                "opened_day": r[5],
            }
            for r in cur.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, version, opened_day "
                "FROM baseline_exposures ORDER BY deployment_id, advisory_id"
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
            "min_known_day": min_known_day,
            "min_late_scan_day": min_late_scan_day,
            "next_seq": next_seq,
            "callers": callers,
            "used_tokens": used_tokens,
            "deployments": deployments,
            "releases": releases,
            "advisories": advisories,
            "advisory_revisions": advisory_revisions,
            "acceptances": acceptances,
            "freezes": freezes,
            "plans": plans,
            "settings_history": settings_history,
            "scan_history": scan_history,
            "baseline_exposures": baseline_exposures,
            "idempotency": idempotency,
        }

    def replace_all(self, snapshot: dict[str, Any]) -> None:
        """Atomically replace all state (used by POST /_test/reset and POST /_test/import)."""
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "idempotency",
                "baseline_exposures",
                "scan_history",
                "settings_history",
                "plans",
                "freezes",
                "acceptances",
                "advisory_revisions",
                "advisories",
                "releases",
                "deployments",
                "used_tokens",
                "callers",
            ):
                cur.execute(f"DELETE FROM {table}")

            for k in ("highest_day", "min_as_of_day", "min_known_day", "min_late_scan_day", "next_seq"):
                cur.execute(
                    "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                    (k, str(snapshot[k])),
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
                    "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                    "published_day, exploited_day, exploited_known_day, amended_day, withdrawn_day, "
                    "withdrawn_seq, withdrawn_received_day) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                            a["exploited_known_day"],
                            a["amended_day"],
                            a["withdrawn_day"],
                            a["withdrawn_seq"],
                            a["withdrawn_received_day"],
                        )
                        for a in snapshot["advisories"]
                    ],
                )

            if snapshot["advisory_revisions"]:
                cur.executemany(
                    "INSERT INTO advisory_revisions (advisory_id, day, seq, received_day, ranges_json, severity) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            rev["advisory_id"],
                            rev["day"],
                            rev["seq"],
                            rev["received_day"],
                            json.dumps(rev["ranges"], separators=(",", ":")),
                            rev["severity"],
                        )
                        for rev in snapshot["advisory_revisions"]
                    ],
                )

            if snapshot["acceptances"]:
                cur.executemany(
                    "INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, received_day) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (
                            acc["deployment_id"],
                            acc["advisory_id"],
                            acc["from"],
                            acc["until"],
                            acc["received_day"],
                        )
                        for acc in snapshot["acceptances"]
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
                    "INSERT INTO settings_history (deployment_id, day, seq, received_day, criticality, windows_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            s["deployment_id"],
                            s["day"],
                            s["seq"],
                            s["received_day"],
                            s["criticality"],
                            json.dumps(s["windows"], separators=(",", ":")),
                        )
                        for s in snapshot["settings_history"]
                    ],
                )

            if snapshot["scan_history"]:
                cur.executemany(
                    "INSERT INTO scan_history (deployment_id, recorded_day, seq, received_day, last_scan_day, packages_json) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            sc["deployment_id"],
                            sc["recorded_day"],
                            sc["seq"],
                            sc["received_day"],
                            sc["last_scan_day"],
                            json.dumps(sc["packages"], separators=(",", ":")),
                        )
                        for sc in snapshot["scan_history"]
                    ],
                )

            if snapshot["baseline_exposures"]:
                cur.executemany(
                    "INSERT INTO baseline_exposures (deployment_id, advisory_id, ecosystem, package, version, opened_day) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    [
                        (
                            be["deployment_id"],
                            be["advisory_id"],
                            be["ecosystem"],
                            be["package"],
                            be["version"],
                            be["opened_day"],
                        )
                        for be in snapshot["baseline_exposures"]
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
        seq: int,
        received_day: int,
        new_highest_day: int,
        new_next_seq: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        ranges_json = json.dumps(advisory["ranges"], separators=(",", ":"))
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO advisories (advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, exploited_known_day, amended_day, withdrawn_day, "
                "withdrawn_seq, withdrawn_received_day) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL)",
                (
                    advisory["advisory_id"],
                    advisory["ecosystem"],
                    advisory["package"],
                    ranges_json,
                    advisory["severity"],
                    advisory["likelihood"],
                    advisory["published_day"],
                ),
            )
            cur.execute(
                "INSERT INTO advisory_revisions (advisory_id, day, seq, received_day, ranges_json, severity) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    advisory["advisory_id"],
                    advisory["published_day"],
                    seq,
                    received_day,
                    ranges_json,
                    advisory["severity"],
                ),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'next_seq'",
                (str(new_next_seq),),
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

    def commit_amendment(
        self,
        advisory_id: str,
        ranges: list[dict[str, str | None]],
        severity: int,
        day: int,
        seq: int,
        received_day: int,
        new_highest_day: int,
        new_next_seq: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        ranges_json = json.dumps(ranges, separators=(",", ":"))
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? WHERE advisory_id = ?",
                (ranges_json, severity, day, advisory_id),
            )
            cur.execute(
                "INSERT INTO advisory_revisions (advisory_id, day, seq, received_day, ranges_json, severity) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (advisory_id, day, seq, received_day, ranges_json, severity),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'next_seq'",
                (str(new_next_seq),),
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

    def commit_withdrawal(
        self,
        advisory_id: str,
        day: int,
        seq: int,
        received_day: int,
        new_highest_day: int,
        new_next_seq: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE advisories SET withdrawn_day = ?, withdrawn_seq = ?, withdrawn_received_day = ? "
                "WHERE advisory_id = ?",
                (day, seq, received_day, advisory_id),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'next_seq'",
                (str(new_next_seq),),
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
        exploited_day: int,
        exploited_known_day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE advisories SET exploited_day = ?, exploited_known_day = ? WHERE advisory_id = ?",
                (exploited_day, exploited_known_day, advisory_id),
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

    def commit_acceptance(
        self,
        deployment_id: str,
        advisory_id: str,
        from_day: int,
        until_day: int,
        received_day: int,
        new_highest_day: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "INSERT INTO acceptances (deployment_id, advisory_id, from_day, until_day, received_day) "
                "VALUES (?, ?, ?, ?, ?)",
                (deployment_id, advisory_id, from_day, until_day, received_day),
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
        scan_packages_list: list[dict[str, str]],
        scan_day: int,
        seq: int,
        received_day: int,
        latest_packages_list: list[dict[str, str]],
        latest_scan_day: int,
        new_highest_day: int,
        new_next_seq: int,
        idem: tuple[str, str, str, str, int, str],
    ) -> None:
        scan_pkgs_json = json.dumps(scan_packages_list, separators=(",", ":"))
        latest_pkgs_json = json.dumps(latest_packages_list, separators=(",", ":"))
        cur = self.conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute(
                "UPDATE deployments SET packages_json = ?, last_scan_day = ? WHERE deployment_id = ?",
                (latest_pkgs_json, latest_scan_day, deployment_id),
            )
            cur.execute(
                "INSERT INTO scan_history (deployment_id, recorded_day, seq, received_day, last_scan_day, packages_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (deployment_id, scan_day, seq, received_day, scan_day, scan_pkgs_json),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'next_seq'",
                (str(new_next_seq),),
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
        seq: int,
        received_day: int,
        new_highest_day: int,
        new_next_seq: int,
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
                "INSERT INTO settings_history (deployment_id, day, seq, received_day, criticality, windows_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (deployment_id, day, seq, received_day, criticality, win_json),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'highest_day'",
                (str(new_highest_day),),
            )
            cur.execute(
                "UPDATE meta SET value = ? WHERE key = 'next_seq'",
                (str(new_next_seq),),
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
