"""Alerts written by root: real-time protection, the guard, the rootkit and integrity checks.

One file per person, readable by that person only, because it names their files; ``all.json``
is for news about the machine and never names a file in someone's home.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import pwd
from typing import Any

from oyst_core import alerts, system_paths
from oyst_core.privileged.safe_write import write_text_nofollow

FIRST_HUMAN_UID = 1000
LAST_HUMAN_UID = 60000


def owner_of(path: str, st_uid: int) -> int | None:
    """Whose news a file is: its owner, else whoever's home it is in, else nobody's."""
    if FIRST_HUMAN_UID <= st_uid <= LAST_HUMAN_UID:
        return st_uid
    for user in pwd.getpwall():
        if FIRST_HUMAN_UID <= user.pw_uid <= LAST_HUMAN_UID and len(user.pw_dir) > 1:
            if path.startswith(user.pw_dir.rstrip("/") + "/"):
                return user.pw_uid
    return None


def tell(rows: list[dict[str, Any]], uid: int | None = None) -> None:
    """Add alerts for one person, or for everyone who signs in (``uid`` None)."""
    if not rows:
        return
    folder = system_paths.ALERTS_DIR
    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    target = folder / ("all.json" if uid is None else f"{uid}.json")
    lock = os.open(
        system_paths.STATE_DIR / "alerts.lock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = alerts.read_file(target)
        new = alerts.merged(old, rows)
        if new == old:
            return
        mode = 0o644 if uid is None else 0o600
        write_text_nofollow(target, json.dumps(new, indent=1) + "\n", mode=mode)
        if uid is not None:
            os.chown(target, uid, -1, follow_symlinks=False)
    finally:
        os.close(lock)


def tell_system(text: str, source: str, *, key: str = "") -> None:
    """News about the machine; never in the way of the check that found it."""
    with contextlib.suppress(OSError):
        tell([alerts.make(alerts.SYSTEM, text=text[:500], source=source, key=key)])


def tell_check(name: str, found: list[str]) -> None:
    """What the monthly or weekly check found that someone should look at."""
    if not found:
        return
    things = "one thing" if len(found) == 1 else f"{len(found)} things"
    more = "" if len(found) <= 3 else "; and more"
    text = f"The {name} found {things} to look at: {'; '.join(found[:3])}{more}."
    tell_system(f"{text} Open Security, then Hardening, to see what each means.", name)


__all__ = ["owner_of", "tell", "tell_check", "tell_system"]
