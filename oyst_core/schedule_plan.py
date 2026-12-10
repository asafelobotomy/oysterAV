"""What the scheduled scan runs today, so the host never pays for more than it needs.

The timer fires daily with the chosen profile (usually ``quick``: the folders new files land
in). Once every ``schedule.full_every_days`` it widens that run to the whole home folder, but
only on mains power; on battery the quick scan runs and the full one waits for the next run
on power (the same rule Windows Defender and macOS XProtect follow). Heavy work never starts
while the machine is under memory or I/O pressure; it is deferred a run instead.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from oyst_core.config_io import data_dir
from oyst_core.models import ScanProfile

_POWER = Path("/sys/class/power_supply")
_PSI = Path("/proc/pressure")
# Some (avg60) above this = the machine is busy; a full scan waits for a calmer run.
PRESSURE_LIMIT = 20.0


def stamp_path() -> Path:
    return data_dir() / "schedule-full.stamp"


def on_ac_power(root: Path = _POWER) -> bool:
    """True on mains power, or when there is no battery at all (desktops)."""
    try:
        supplies = list(root.iterdir())
    except OSError:
        return True
    mains_seen = False
    for dev in supplies:
        try:
            kind = (dev / "type").read_text(encoding="ascii").strip()
        except OSError:
            continue
        if kind == "Mains":
            mains_seen = True
            try:
                if (dev / "online").read_text(encoding="ascii").strip() == "1":
                    return True
            except OSError:
                continue
        elif kind == "Battery" and (dev / "scope").exists():
            continue  # a mouse or keyboard battery says nothing about the computer
    return not mains_seen and not _has_system_battery(supplies)


def _has_system_battery(supplies: list[Path]) -> bool:
    for dev in supplies:
        try:
            kind = (dev / "type").read_text(encoding="ascii").strip()
        except OSError:
            continue
        if kind == "Battery" and not (dev / "scope").exists():
            return True
    return False


def under_pressure(root: Path = _PSI, limit: float = PRESSURE_LIMIT) -> bool:
    """Memory or I/O pressure (PSI ``some avg60``) above ``limit`` percent."""
    for name in ("memory", "io"):
        try:
            first = (root / name).read_text(encoding="ascii").splitlines()[0]
        except (OSError, IndexError):
            continue
        for part in first.split():
            if part.startswith("avg60="):
                try:
                    if float(part.split("=", 1)[1]) > limit:
                        return True
                except ValueError:
                    pass
    return False


def last_full(path: Path | None = None) -> datetime | None:
    target = path or stamp_path()
    try:
        return datetime.fromisoformat(target.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def mark_full(now: datetime | None = None, path: Path | None = None) -> None:
    target = path or stamp_path()
    target.write_text((now or datetime.now()).isoformat(timespec="seconds") + "\n", "utf-8")


def pick_profile(
    profile: ScanProfile,
    every_days: int,
    *,
    now: datetime | None = None,
    last: datetime | None = None,
    ac: bool | None = None,
    busy: bool | None = None,
) -> tuple[ScanProfile, str]:
    """(profile to run, why). Only ``quick`` is ever widened to ``full``."""
    if profile != ScanProfile.QUICK or every_days <= 0:
        return profile, ""
    moment = now or datetime.now()
    if last is not None and moment - last < timedelta(days=every_days):
        return profile, ""
    if not (on_ac_power() if ac is None else ac):
        return profile, "full scan due; waiting for mains power"
    if under_pressure() if busy is None else busy:
        return profile, "full scan due; waiting for a quieter time"
    return ScanProfile.FULL, f"full scan of your home folder (every {every_days} days)"
