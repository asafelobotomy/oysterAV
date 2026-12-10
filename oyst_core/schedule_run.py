"""The scheduled scan itself: the timer's ``oyst-cli schedule run`` target."""

from __future__ import annotations

from typing import Any

from oyst_core.config import load_config
from oyst_core.models import ScanProfile
from oyst_core.schedule_validate import validate_schedule_config


def run_scheduled_scan() -> dict[str, Any]:
    """Execute a scan using ScheduleConfig (timer ExecStart target)."""
    from oyst_core import schedule_plan
    from oyst_core.config import effective_schedule_backend
    from oyst_core.orchestrator import JobOrchestrator

    sched = validate_schedule_config()
    profile, why = schedule_plan.pick_profile(
        ScanProfile(sched.profile), sched.full_every_days, last=schedule_plan.last_full()
    )
    widened = profile != ScanProfile(sched.profile)
    packs = list(sched.packs) if sched.packs else None
    paths = None if widened else (list(sched.paths) if sched.paths else None)
    if sched.quarantine == "on":
        quarantine = True
    elif sched.quarantine == "off":
        quarantine = False
    else:
        quarantine = load_config().quarantine.auto

    orch = JobOrchestrator()
    result, code = orch.run_scan(
        profile=profile,
        paths=paths,
        packs=packs,
        backend=effective_schedule_backend(schedule=sched),
        quarantine=quarantine,
    )
    if widened and int(code) in (0, 1):
        schedule_plan.mark_full()
    try:  # the timer is also what keeps the vault within its keep time and size
        from oyst_core.quarantine import QuarantineVault
        from oyst_core.vaults import open_vault

        open_vault(QuarantineVault).purge()
    except (OSError, ValueError, RuntimeError):
        pass
    return {
        "ok": int(code) in (0, 1),
        "exit_code": int(code),
        "scan": result.model_dump(mode="json"),
        "schedule": sched.model_dump(),
        "ran_profile": profile.value,
        "note": why,
    }


__all__ = ["run_scheduled_scan"]
