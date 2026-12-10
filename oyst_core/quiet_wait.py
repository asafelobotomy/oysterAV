"""Heavy background jobs take turns, and none starts while the computer is still starting.

Timers with ``Persistent=true`` catch up on a missed run as soon as the machine boots, so a
desktop that is off at night ran the scheduled scan, the weekly integrity check, the monthly
rootkit check and the Btrfs scrub in the same minutes as the login. Before its heavy work each
of oysterAV's jobs now waits until the system has been up for ``SETTLE_S`` and the heavy jobs
ahead of it (the distro's Btrfs maintenance, then the scheduled scan) are done. It pauses, it
never gives up its run: after ``max_wait_s`` it goes ahead anyway.

Reading unit states needs no privileges (``systemctl is-active`` over the system bus).
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import shutil
import subprocess
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

SETTLE_S = 600.0
POLL_S = 60.0
# The distro's whole-disk jobs. They wait for nobody, so everything waits for them.
DISK_UNITS = ("btrfs-scrub.service", "btrfs-balance.service", "btrfs-defrag.service")
# The scheduled scan goes first; the root sweeps wait for it (and for each other, through
# ``turn_lock``), so two jobs can never wait for each other.
SCAN_WAITS_FOR = DISK_UNITS
SWEEP_WAITS_FOR = ("oysterav-scan.service", *DISK_UNITS)


def uptime_s() -> float:
    try:
        with open("/proc/uptime", encoding="ascii") as fh:
            return float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return SETTLE_S


def busy_units(units: Iterable[str]) -> list[str]:
    """Which of ``units`` are running right now."""
    names = list(units)
    ctl = shutil.which("systemctl") or "/usr/bin/systemctl"
    if not names or not os.path.exists(ctl):
        return []
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, unit names are constants
            [ctl, "is-active", *names],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    states = proc.stdout.split()
    return [u for u, s in zip(names, states, strict=False) if s in ("active", "activating")]


def wait_for_quiet(
    units: Iterable[str],
    *,
    max_wait_s: float = 3600.0,
    settle_s: float = SETTLE_S,
    sleep: Callable[[float], None] = time.sleep,
    uptime: Callable[[], float] = uptime_s,
    busy: Callable[[], list[str]] | None = None,
) -> str:
    """Block until it is a good time for heavy work. Returns what was waited for ("" = nothing)."""
    names = tuple(units)
    check = busy or (lambda: busy_units(names))
    waited = 0.0
    reasons: list[str] = []
    while waited < max_wait_s:
        up = uptime()
        if up < settle_s:
            step = min(settle_s - up, max_wait_s - waited)
            if "start-up" not in reasons:
                reasons.append("start-up")
            sleep(step)
            waited += step
            continue
        running = check()
        if not running:
            break
        for unit in running:
            if unit not in reasons:
                reasons.append(unit)
        step = min(POLL_S, max_wait_s - waited)
        sleep(step)
        waited += step
    return ", ".join(reasons)


@contextlib.contextmanager
def turn_lock(path: Path) -> Iterator[None]:
    """One root sweep at a time: the second waits here for the first to finish."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


__all__ = [
    "DISK_UNITS",
    "SCAN_WAITS_FOR",
    "SETTLE_S",
    "SWEEP_WAITS_FOR",
    "busy_units",
    "turn_lock",
    "uptime_s",
    "wait_for_quiet",
]
