"""events.db is used by many oysterAV processes at once ("database is locked" crashes)."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from oyst_core import events_db
from oyst_core.events import SCHEMA_VERSION, EventLog
from oyst_core.orchestrator import JobOrchestrator


@pytest.fixture
def writer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # type: ignore[no-untyped-def]
    """Another process holding the write lock for the whole test."""
    monkeypatch.setattr(events_db, "BUSY_TIMEOUT_SEC", 0.1)
    EventLog(db_path=tmp_path / "events.db")
    conn = sqlite3.connect(tmp_path / "events.db", isolation_level=None)
    conn.execute("BEGIN IMMEDIATE")
    yield conn
    conn.close()


def test_opening_and_reading_never_wait_for_a_writer(
    tmp_path: Path, writer: sqlite3.Connection
) -> None:
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.history(limit=1) == []
    assert events.get_job_progress()["active"] is False
    assert events.cancel_requested() is False


def test_a_missed_progress_line_does_not_end_the_scan(
    tmp_path: Path, writer: sqlite3.Connection
) -> None:
    orch = JobOrchestrator(events=EventLog(db_path=tmp_path / "events.db"))
    seen: list[tuple[str, float]] = []
    orch._emit_progress(
        "job",
        pack="clamav",
        message="Running",
        percent=40.0,
        state="running",
        on_progress=lambda message, percent: seen.append((message, percent)),
    )
    assert seen == [("clamav", 40.0)]


def test_an_older_file_is_updated_and_keeps_its_rows(tmp_path: Path) -> None:
    db = tmp_path / "events.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        "CREATE TABLE job_lock (id INTEGER PRIMARY KEY CHECK (id = 1), job_id TEXT,"
        " started_at TEXT);"
        "INSERT INTO job_lock VALUES (1, NULL, NULL);"
        "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,"
        " kind TEXT NOT NULL, message TEXT NOT NULL, data TEXT);"
        "INSERT INTO events (ts, kind, message) VALUES ('2026', 'scan', 'kept');"
    )
    conn.close()
    events = EventLog(db_path=db)
    assert events.acquire_job_lock("job")
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT message FROM events").fetchall() == [("kept",)]
    assert conn.execute("PRAGMA user_version").fetchone() == (SCHEMA_VERSION,)
    assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    conn.close()


def _touched(db: Path) -> tuple[int, int]:
    st = os.stat(db)
    return st.st_mtime_ns, st.st_ctime_ns


def test_the_watched_file_changes_on_writes_and_only_then(tmp_path: Path) -> None:
    """uQ's Security island watches events.db itself and reads the status when it changes:
    a write must reach the file at once, and a read must not touch it (an endless loop)."""
    db = tmp_path / "events.db"
    events = EventLog(db_path=db)
    before = _touched(db)
    events.log("scan", "finished")
    after = _touched(db)
    assert after != before
    assert not (tmp_path / "events.db-wal").exists()
    again = EventLog(db_path=db)
    again.history(limit=1)
    again.get_job_progress()
    assert _touched(db) == after
