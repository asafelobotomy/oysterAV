"""The guard's resource upkeep: one signature updater, no virus scanner loaded for nothing.

Both found on a real machine (2026-12-10):

* Three things updated ClamAV's signatures: the freshclam daemon (Bindle's choice), the daily
  ``clamav-freshclam-once.timer`` (oysterAV's choice) and, in full mode, oysterAV's own user
  timer for its private copy. The first two update the same folder and take the same lock. The
  guard now keeps whichever system updater is switched on and turns off a second one.
* The system's clamd (``clamav-daemon``) held about 1 GB of memory all day while nothing used
  it: real-time protection was off and full mode scans with oysterAV's own engine. The guard
  turns it off once, saying so; its socket stays, so anything that asks for it starts it again,
  and turning real-time protection on starts it as before.
"""

from __future__ import annotations

import pwd
import time
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core.policy import Policy
from oyst_core.safe_read import read_small

HOST_DB = Path("/var/lib/clamav")
DAEMON = "clamav-freshclam.service"
UPDATERS = ("clamav-freshclam-once.timer", "clamav-freshclam.timer", DAEMON)


def pick_updater(
    has_unit: Callable[[str], bool], enabled: Callable[[str], bool]
) -> tuple[str, list[str]]:
    """(the updater to keep on, other updaters that are on too)."""
    present = [u for u in UPDATERS if has_unit(u)]
    on = [u for u in present if enabled(u)]
    if DAEMON in on:
        chosen = DAEMON  # the daemon checks every two hours: the freshest of them
    elif on:
        chosen = on[0]
    else:
        chosen = present[0] if present else ""
    return chosen, [u for u in on if u != chosen]


def user_runtime_mode(user: str) -> str:
    """``runtime.mode`` from the scan user's oysterAV config ("" when it can't be read)."""
    try:
        who = pwd.getpwnam(user)
        # Theirs to write, so never trusted: a pipe or an endless file must not hang the guard.
        path = Path(who.pw_dir) / ".config/oysterav/config.toml"
        doc = tomllib.loads(read_small(path, owner=who.pw_uid))
    except (KeyError, OSError, ValueError):
        return ""
    runtime = doc.get("runtime")
    return str(runtime.get("mode", "")) if isinstance(runtime, dict) else ""


def clamd_unused(policy: Policy, mode: str) -> bool:
    """Real-time protection off and scans on oysterAV's own engine: nothing uses clamd."""
    return policy.locked.get("clamonacc.enabled") is not True and mode == "full"


def park_idle_clamd(
    policy: Policy,
    clamd: str,
    state: dict[str, Any],
    previous: dict[str, Any],
    *,
    enabled: Callable[[str], bool],
    disable: Callable[[str], bool],
    note: Callable[[str], None],
    mode: Callable[[str], str] = user_runtime_mode,
) -> None:
    """Turn the unused system clamd off once; ``state["clamd_parked"]`` remembers it."""
    if policy.locked.get("clamonacc.enabled") is True:
        return  # real-time protection needs it; a later switch-off may park it again
    if previous.get("clamd_parked"):
        state["clamd_parked"] = True
        return
    if not clamd or not policy.scan_user or not enabled(clamd):
        return
    if not clamd_unused(policy, mode(policy.scan_user)):
        return
    if disable(clamd):
        state["clamd_parked"] = True
        note(
            f"The system virus scanner ({clamd}) was loaded but unused: real-time protection "
            "is off and scans use oysterAV's own engine. It is off now (about 1 GB of memory "
            "back); turning real-time protection on starts it again."
        )


def _age_hours(folder: Path | None, now: float) -> float | None:
    """Hours since the newest ClamAV database in ``folder`` changed; None when it has none."""
    if folder is None:
        return None
    newest: float | None = None
    for pattern in ("*.cvd", "*.cld"):
        for path in folder.glob(pattern):
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            newest = mtime if newest is None else max(newest, mtime)
    return None if newest is None else max(0.0, now - newest) / 3600.0


def user_db_dir(user: str) -> Path | None:
    """The scan user's own signature folder (oysterAV's runtime copy)."""
    from oyst_core.runtime.manifest import detect_arch

    try:
        home = Path(pwd.getpwnam(user).pw_dir)
    except KeyError:
        return None
    return home / ".local/share/oysterav/runtime" / detect_arch() / "clamav" / "db"


def signature_age(
    policy: Policy,
    *,
    now: float | None = None,
    mode: Callable[[str], str] = user_runtime_mode,
    user_db: Callable[[str], Path | None] = user_db_dir,
    host_db: Path = HOST_DB,
) -> tuple[float | None, bool]:
    """(age in hours of the oldest signatures something loads, whether that is the system copy).

    Scans load the scan user's own copy when it has one, the system copy otherwise; the system
    clamd (lite mode, real-time protection) always loads the system copy. A system copy that
    nothing loads is not judged: on 2026-12-13 its three-day-old copy kept "virus signatures are
    3 days old" in the Security island while the copy every scan used was hours old.
    """
    now = time.time() if now is None else now
    user = policy.scan_user
    user_age = _age_hours(user_db(user), now) if user else None
    host_age = _age_hours(host_db, now)
    host_used = user_age is None or not clamd_unused(policy, mode(user))
    ages = [a for a in (user_age, host_age if host_used else None) if a is not None]
    if not ages:
        return None, host_used
    oldest = max(ages)
    return oldest, host_used and host_age == oldest


__all__ = [
    "UPDATERS",
    "clamd_unused",
    "park_idle_clamd",
    "pick_updater",
    "signature_age",
    "user_db_dir",
    "user_runtime_mode",
]
