"""The system scan timer the guard keeps on: unit texts, from the protection policy."""

from __future__ import annotations

import pwd

from oyst_core.config_models import ScheduleConfig
from oyst_core.policy import Policy


def scan_units(policy: Policy) -> tuple[str, str] | None:
    """Service and timer text for the system scheduled scan, or None when not wanted."""
    if policy.locked.get("schedule.enabled") is not True or not policy.scan_user:
        return None
    try:
        user = pwd.getpwnam(policy.scan_user)
    except KeyError:
        return None
    from oyst_core.schedule_time import build_on_calendar

    fields = {k.split(".", 1)[1]: v for k, v in policy.locked.items() if k.startswith("schedule.")}
    try:
        calendar = build_on_calendar(ScheduleConfig.model_validate(fields))
    except ValueError:
        return None
    runtime = f"/run/user/{user.pw_uid}"
    service = f"""[Unit]
Description=oysterAV scheduled scan (kept on by the protection policy)

[Service]
Type=oneshot
User={user.pw_name}
Environment=XDG_RUNTIME_DIR={runtime}
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus
Environment=OYST_SCAN_BACKGROUND=1
# uQ's background-job settings, as the user-level scan has them: CPU only when nothing else
# wants it, a soft memory budget, first to go when memory runs out.
Slice=background.slice
CPUWeight=idle
Nice=19
IOSchedulingClass=idle
CPUSchedulingPolicy=idle
MemoryHigh=1800M
OOMScoreAdjust=300
TimeoutStartSec=6h
ExecStart=/usr/bin/oyst-cli schedule run --json
"""
    timer = f"""[Unit]
Description=oysterAV scheduled scan timer (kept on by the protection policy)

[Timer]
OnCalendar={calendar}
Persistent=true
RandomizedDelaySec=5min
AccuracySec=15min

[Install]
WantedBy=timers.target
"""
    return service, timer
