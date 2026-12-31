"""SQLite WAL state store for cooldowns, rules, violation logs, and runtime status."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_MAX_EVENTS = 2000


class StateStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS active_cooldowns (
                    username TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    previous_status TEXT NOT NULL,
                    kicked_at REAL NOT NULL,
                    restore_at REAL NOT NULL,
                    limit_value INTEGER NOT NULL,
                    ip_count INTEGER NOT NULL,
                    ips_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS user_rules (
                    username TEXT PRIMARY KEY,
                    max_ips INTEGER,
                    exempt INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS violation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    username TEXT NOT NULL,
                    user_id INTEGER,
                    limit_value INTEGER,
                    ip_count INTEGER,
                    ips_json TEXT NOT NULL DEFAULT '[]',
                    action TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS ix_violation_events_ts ON violation_events(ts DESC);

                CREATE TABLE IF NOT EXISTS runtime_status (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def add_cooldown(
        self,
        *,
        username: str,
        user_id: int,
        previous_status: str,
        kicked_at: float,
        restore_at: float,
        limit_value: int,
        ip_count: int,
        ips: list[str],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO active_cooldowns
                    (username, user_id, previous_status, kicked_at, restore_at, limit_value, ip_count, ips_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    user_id=excluded.user_id,
                    previous_status=excluded.previous_status,
                    kicked_at=excluded.kicked_at,
                    restore_at=excluded.restore_at,
                    limit_value=excluded.limit_value,
                    ip_count=excluded.ip_count,
                    ips_json=excluded.ips_json
                """,
                (
                    username,
                    int(user_id),
                    previous_status,
                    float(kicked_at),
                    float(restore_at),
                    int(limit_value),
                    int(ip_count),
                    json.dumps(ips),
                ),
            )
            self._conn.commit()

    def remove_cooldown(self, username: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM active_cooldowns WHERE username = ?", (username,))
            self._conn.commit()

    def _row_to_cooldown(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "username": row["username"],
            "user_id": row["user_id"],
            "previous_status": row["previous_status"],
            "kicked_at": row["kicked_at"],
            "restore_at": row["restore_at"],
            "limit_value": row["limit_value"],
            "ip_count": row["ip_count"],
            "ips": json.loads(row["ips_json"] or "[]"),
        }

    def get_all_cooldowns(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM active_cooldowns ORDER BY restore_at ASC"
            ).fetchall()
            return [self._row_to_cooldown(r) for r in rows]

    def get_due_cooldowns(self, now_ts: float) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM active_cooldowns WHERE restore_at <= ? ORDER BY restore_at ASC",
                (float(now_ts),),
            ).fetchall()
            return [self._row_to_cooldown(r) for r in rows]

    def set_user_limit(self, username: str, max_ips: int | None) -> None:
        now = time.time()
        clean = username.strip()
        if not clean:
            raise ValueError("username cannot be empty")
        with self._lock:
            if max_ips is None:
                row = self._conn.execute(
                    "SELECT exempt FROM user_rules WHERE username = ?", (clean,)
                ).fetchone()
                if row and int(row["exempt"]):
                    self._conn.execute(
                        "UPDATE user_rules SET max_ips = NULL, updated_at = ? WHERE username = ?",
                        (now, clean),
                    )
                else:
                    self._conn.execute("DELETE FROM user_rules WHERE username = ?", (clean,))
            else:
                val = max(0, int(max_ips))
                self._conn.execute(
                    """
                    INSERT INTO user_rules (username, max_ips, exempt, updated_at)
                    VALUES (?, ?, 0, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        max_ips=excluded.max_ips,
                        updated_at=excluded.updated_at
                    """,
                    (clean, val, now),
                )
            self._conn.commit()

    def set_user_exempt(self, username: str, exempt: bool) -> None:
        now = time.time()
        clean = username.strip()
        if not clean:
            raise ValueError("username cannot be empty")
        with self._lock:
            if not exempt:
                row = self._conn.execute(
                    "SELECT max_ips FROM user_rules WHERE username = ?", (clean,)
                ).fetchone()
                if row and row["max_ips"] is not None:
                    self._conn.execute(
                        "UPDATE user_rules SET exempt = 0, updated_at = ? WHERE username = ?",
                        (now, clean),
                    )
                else:
                    self._conn.execute("DELETE FROM user_rules WHERE username = ?", (clean,))
            else:
                self._conn.execute(
                    """
                    INSERT INTO user_rules (username, max_ips, exempt, updated_at)
                    VALUES (?, NULL, 1, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        exempt=1,
                        updated_at=excluded.updated_at
                    """,
                    (clean, now),
                )
            self._conn.commit()

    def get_user_rules(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT username, max_ips, exempt, updated_at FROM user_rules").fetchall()
            return {
                r["username"]: {
                    "max_ips": r["max_ips"],
                    "exempt": bool(r["exempt"]),
                    "updated_at": r["updated_at"],
                }
                for r in rows
            }

    def record_event(
        self,
        *,
        username: str,
        action: str,
        user_id: int | None = None,
        limit_value: int | None = None,
        ip_count: int | None = None,
        ips: list[str] | None = None,
        dry_run: bool = False,
        ts: float | None = None,
    ) -> None:
        event_ts = time.time() if ts is None else float(ts)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO violation_events
                    (ts, username, user_id, limit_value, ip_count, ips_json, action, dry_run)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_ts,
                    username,
                    user_id,
                    limit_value,
                    ip_count,
                    json.dumps(ips or []),
                    action,
                    1 if dry_run else 0,
                ),
            )
            self._conn.execute(
                """
                DELETE FROM violation_events
                WHERE id NOT IN (
                    SELECT id FROM violation_events ORDER BY id DESC LIMIT ?
                )
                """,
                (_MAX_EVENTS,),
            )
            self._conn.commit()

    def list_events(self, limit: int = 30) -> list[dict[str, Any]]:
        lim = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, username, user_id, limit_value, ip_count, ips_json, action, dry_run
                FROM violation_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (lim,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "ts": r["ts"],
                    "username": r["username"],
                    "user_id": r["user_id"],
                    "limit_value": r["limit_value"],
                    "ip_count": r["ip_count"],
                    "ips": json.loads(r["ips_json"] or "[]"),
                    "action": r["action"],
                    "dry_run": bool(r["dry_run"]),
                }
                for r in rows
            ]

    def set_status(self, data: dict[str, Any]) -> None:
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO runtime_status (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                [(str(k), json.dumps(v)) for k, v in data.items()],
            )
            self._conn.commit()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value FROM runtime_status").fetchall()
            out: dict[str, Any] = {}
            for r in rows:
                try:
                    out[r["key"]] = json.loads(r["value"])
                except json.JSONDecodeError:
                    out[r["key"]] = r["value"]
            return out
