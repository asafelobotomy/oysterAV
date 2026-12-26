"""SQLite event log and scan history."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from oyst_core.config import data_dir
from oyst_core.events_db import connect, use_wal
from oyst_core.events_history import EventHistoryMixin
from oyst_core.events_jobs import EventJobsMixin

# Raise it when a table or column is added, or files already in use won't get it.
SCHEMA_VERSION = 1

_TABLES = (
    """
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        kind TEXT NOT NULL,
        message TEXT NOT NULL,
        data TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_history (
        job_id TEXT PRIMARY KEY,
        profile TEXT NOT NULL,
        paths TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        clean INTEGER NOT NULL,
        findings_count INTEGER NOT NULL,
        result_json TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS job_lock (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        job_id TEXT,
        started_at TEXT
    )
    """,
    "INSERT OR IGNORE INTO job_lock (id, job_id, started_at) VALUES (1, NULL, NULL)",
)


def _schema_version(conn: sqlite3.Connection) -> int:
    return int(conn.execute("PRAGMA user_version").fetchone()[0])


class EventLog(EventHistoryMixin, EventJobsMixin):
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (data_dir() / "events.db")
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = connect(self.db_path)
        # The log is synced when it is folded back, not at every line: a power cut can lose
        # the last lines, never damage the file. The security audit keeps full syncs.
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _init_db(self) -> None:
        """Create or update the tables, once per file: opening an up-to-date log only reads."""
        with self._connect() as conn:
            use_wal(conn)
            if _schema_version(conn) >= SCHEMA_VERSION:
                return
            conn.execute("BEGIN IMMEDIATE")
            for statement in _TABLES:
                conn.execute(statement)
            self._ensure_cancel_schema(conn)
            self._ensure_job_progress_schema(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
