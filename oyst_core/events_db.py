"""How ``events.db`` is opened: many oysterAV processes share it at the same time.

The Security island, apps checking what they saved and scheduled scans all use this file.
Reads never wait for a writer (write-ahead log), and writers queue for up to
:data:`BUSY_TIMEOUT_SEC` before giving up with "database is locked".
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Literal

# SQLite's Python default is 5 s, which a slow disk and a few writers use up.
BUSY_TIMEOUT_SEC = 30.0


class _ClosingConnection(sqlite3.Connection):
    """``with conn:`` commits or rolls back as usual, then closes.

    The last connection to close folds the log back into ``events.db``, which is the file
    uQ's Security island watches, so none may be left open."""

    def __exit__(self, *exc: Any) -> Literal[False]:
        try:
            super().__exit__(*exc)
        finally:
            self.close()
        return False


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=BUSY_TIMEOUT_SEC, factory=_ClosingConnection)
    conn.row_factory = sqlite3.Row
    return conn


def use_wal(conn: sqlite3.Connection) -> None:
    """Switch to the write-ahead log; the file remembers it."""
    if conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
        return
    try:
        conn.execute("PRAGMA journal_mode = WAL").fetchone()
    except sqlite3.OperationalError:
        pass  # in use by another process just now: the next start switches it
