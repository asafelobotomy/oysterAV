"""Scheduled scans when the schedule is locked by the protection policy.

The timer is then a system unit (oysterav-scan.timer) that runs the scan as
the user: it works signed out, and nothing in the session can switch it off.
The guard writes the units; this only reports on them.
"""

from __future__ import annotations

from typing import Any

from oyst_core import system_paths
from oyst_core.config import load_config
from oyst_core.policy import load_policy
from oyst_core.privileged.runner import CommandResult, run_command
from oyst_core.schedule_linger import get_linger_status
from oyst_core.schedule_time import build_on_calendar, describe_schedule


def _systemctl(*args: str) -> str:
    try:
        return (run_command(["systemctl", *args], timeout=30).stdout or "").strip()
    except (OSError, ValueError):
        return ""


def system_schedule() -> dict[str, Any] | None:
    """Schedule status from the system timer, or None when the schedule is not locked."""
    policy = load_policy()
    if "schedule.enabled" not in policy.locked:
        return None
    cfg = load_config().schedule
    try:
        on_calendar = build_on_calendar(cfg)
        calendar_error = ""
    except ValueError as exc:
        on_calendar, calendar_error = "", str(exc)
    timer = system_paths.SYSTEMD_DIR / system_paths.SCAN_TIMER
    installed = timer.is_file()
    enabled = installed and _systemctl("is-enabled", system_paths.SCAN_TIMER) == "enabled"
    active = installed and _systemctl("is-active", system_paths.SCAN_TIMER) == "active"
    upcoming = ""
    if installed:
        upcoming = _systemctl(
            "show", system_paths.SCAN_TIMER, "-p", "NextElapseUSecRealtime", "--value"
        )
    if active:
        message = f"A scan will run {describe_schedule(cfg)}, kept on by the protection policy"
    elif cfg.enabled and not policy.on:
        message = "Scheduled scans are paused while protection is off"
    elif cfg.enabled:
        message = "The schedule is saved; the guard starts it within a few minutes"
    else:
        message = "Scheduled scans are off"
    return {
        "ok": not calendar_error,
        "system": True,
        "locked": True,
        "config": cfg.model_dump(),
        "on_calendar": on_calendar,
        "calendar_error": calendar_error,
        "installed": installed,
        "enabled": enabled,
        "active": active,
        "next": upcoming,
        "service": str(system_paths.SYSTEMD_DIR / system_paths.SCAN_SERVICE),
        "timer": str(timer),
        "cli_path": "/usr/bin/oyst-cli",
        "linger": get_linger_status(),
        "message": message,
        "enable_hint": "",
    }


def _user_systemctl_message(res: CommandResult) -> str:
    detail = (res.stderr or res.stdout or "systemctl --user failed").strip()
    lowered = detail.lower()
    if (
        "dbus_session_bus_address" in lowered
        or "xdg_runtime_dir" in lowered
        or "user scope bus" in lowered
    ):
        return (
            "Could not reach your user systemd session (missing session bus). "
            "Sign in to a desktop session and retry, or run: "
            "systemctl --user daemon-reload && systemctl --user enable --now oyst-scan.timer"
        )
    return detail
