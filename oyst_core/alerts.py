"""What oysterAV did or found while nobody was looking, kept until the person has dealt with it.

Two places feed it: this user's own list (``data_dir/alerts.json``, from scans that run as them)
and root's (``/var/lib/oysterav/alerts/UID.json`` for one person, ``all.json`` for the machine),
which real-time protection and the rootkit and integrity checks write even when nobody is signed
in. ``oyst-cli alerts show`` turns new ones into notifications, at once or at the next login.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import system_paths
from oyst_core.config import data_dir
from oyst_core.safe_read import read_small

QUARANTINED = "quarantined"  # a confirmed threat, moved away by oysterAV
FAILED = "failed"  # a confirmed threat that couldn't be moved: still there
HELD = "held"  # a confirmed threat oysterAV left in place on purpose
SUSPICIOUS = "suspicious"  # a rule of thumb matched; never acted on
STOPPED = "stopped"  # a confirmed threat that ran without a file: its process was closed
SYSTEM = "system"  # the rootkit check, integrity check or the guard found something
NEEDS_YOU = frozenset({FAILED, HELD, SUSPICIOUS})

MAX_ALERTS = 200
MAX_FILE = 4 * 1024 * 1024  # far above 90 days of alerts; a file past it is not ours
KEEP = timedelta(days=90)
# The same news isn't told again for this long, so a check that repeats stays quiet.
QUIET = timedelta(days=7)
DESKTOP_UNIT = Path("/usr/lib/systemd/user/oysterav-alerts.path")


def make(kind: str, *, path: str = "", threat: str = "", **extra: Any) -> dict[str, Any]:
    """One alert. ``extra``: why, source, run, entry, stopped, text; ``key`` tells two alerts
    with the same words apart."""
    parts = (extra.pop("key", ""), extra.get("entry"))
    text = str(extra.get("text") or "")
    key = "\0".join((kind, path, threat, re.sub(r"\d+", "#", text), *map(str, parts)))
    row = {
        "id": hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:12],
        "at": datetime.now().isoformat(timespec="seconds"),
        "kind": kind,
        "path": path,
        "threat": threat[:200],
    }
    return row | {k: v for k, v in extra.items() if v not in ("", None)}


def when(row: dict[str, Any], key: str = "at") -> datetime:
    try:
        return datetime.fromisoformat(str(row.get(key))).replace(tzinfo=None)
    except ValueError:
        return datetime.min


def read_file(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(read_small(path, MAX_FILE))
    except (OSError, ValueError):
        return []
    return [r for r in data if isinstance(r, dict) and r.get("id")] if type(data) is list else []


def merged(old: list[dict[str, Any]], new: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``old`` plus ``new``; news told within QUIET keeps its first time, so it stays one alert."""
    now = datetime.now()
    rows = {str(r["id"]): r for r in old if now - when(r) < KEEP}
    for row in new:
        known = rows.get(str(row["id"]))
        # News about the machine stays news once: the checks that find it run every week.
        quiet = KEEP if row.get("kind") == SYSTEM else QUIET
        if known is None or now - when(known) > quiet:
            rows.pop(str(row["id"]), None)
            rows[str(row["id"])] = row
    return list(rows.values())[-MAX_ALERTS:]


@contextlib.contextmanager
def _locked() -> Iterator[Path]:
    folder = data_dir()
    fd = os.open(folder / "alerts.lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield folder
    finally:
        os.close(fd)


def _write(path: Path, data: Any) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def add(rows: list[dict[str, Any]]) -> None:
    """Record alerts for this user."""
    if not rows:
        return
    with _locked() as folder:
        path = folder / "alerts.json"
        _write(path, merged(read_file(path), rows))


def _state(folder: Path) -> dict[str, Any]:
    try:
        data = json.loads((folder / "alerts-state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _root_rows() -> list[dict[str, Any]]:
    folder = system_paths.ALERTS_DIR
    return [
        {**row, "root": True}
        for name in (f"{os.getuid()}.json", "all.json")
        for row in read_file(folder / name)
    ]


def _settled(row: dict[str, Any]) -> bool:
    """The file an alert is about is gone or changed, so there is nothing left to decide."""
    if row.get("kind") not in NEEDS_YOU:
        return False
    try:
        st = os.lstat(str(row.get("path") or ""))
    except FileNotFoundError:
        return True
    except OSError:
        return False
    # A second's grace: the alert is stamped in whole seconds.
    return st.st_ctime > when(row).timestamp() + 1


def listing() -> list[dict[str, Any]]:
    """Every alert, newest first, with ``shown``, ``done`` and ``open`` (it still needs you)."""
    with _locked() as folder:
        state = _state(folder)
        rows = read_file(folder / "alerts.json") + _root_rows()
    out = []
    for row in rows:
        mark = state.get(str(row["id"])) or {}
        same = mark.get("at") == row.get("at")  # told again after QUIET: new news
        done = bool(same and mark.get("done"))
        out.append(
            {
                **row,
                "shown": bool(same and mark.get("shown")),
                "done": done,
                "open": row.get("kind") in NEEDS_YOU and not done and not _settled(row),
            }
        )
    return sorted(out, key=when, reverse=True)


def get(alert_id: str) -> dict[str, Any] | None:
    return next((r for r in listing() if r["id"] == alert_id), None)


def mark(rows: list[dict[str, Any]], **flags: bool) -> None:
    """Remember that these were shown or dealt with (``shown=True``, ``done=True``)."""
    with _locked() as folder:
        state = _state(folder)
        for row in rows:
            old = state.get(str(row["id"])) or {}
            kept = old if old.get("at") == row.get("at") else {}
            state[str(row["id"])] = {**kept, "at": row.get("at"), **flags}
        floor = (datetime.now() - KEEP).isoformat()
        state = {k: v for k, v in state.items() if str(v.get("at") or "") > floor}
        _write(folder / "alerts-state.json", state)


def offer_again(alert_id: str) -> None:
    row = get(alert_id)
    if row is not None and not row["done"]:
        mark([row], shown=False)


def entry_gone(entry_id: int | None) -> None:
    """A quarantined file was put back or deleted elsewhere (None: all of them)."""
    with contextlib.suppress(OSError):
        rows = [
            r
            for r in listing()
            if not r["done"] and r.get("entry") and entry_id in (None, r.get("entry"))
        ]
        if rows:
            mark(rows, done=True, shown=True)


def tells_you() -> bool:
    """True when this install shows alerts itself (its user unit is there), so a desktop that
    watches ``status summary`` need not send a second message about the same thing."""
    return DESKTOP_UNIT.is_file()


__all__ = [
    "FAILED",
    "HELD",
    "NEEDS_YOU",
    "QUARANTINED",
    "STOPPED",
    "SUSPICIOUS",
    "SYSTEM",
    "add",
    "entry_gone",
    "get",
    "listing",
    "make",
    "mark",
    "offer_again",
    "tells_you",
]
