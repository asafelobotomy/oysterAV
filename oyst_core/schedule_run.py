"""The scheduled scan itself: the timer's ``oyst-cli schedule run`` target."""

from __future__ import annotations

import os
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
    waited = ""
    if os.environ.get("OYST_SCAN_BACKGROUND") == "1":
        # The timer's run (often a catch-up at start-up): let the login settle and the disk's
        # own maintenance finish first.
        from oyst_core import quiet_wait

        waited = quiet_wait.wait_for_quiet(quiet_wait.SCAN_WAITS_FOR, max_wait_s=3600)
        _tidy_user_units()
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
        "waited_for": waited,
    }


def _tidy_user_units() -> None:
    """Units an older oysterAV left: the user scan the policy's timer replaced, and signature
    update units without the background-job settings. Best effort, never stops the scan."""
    try:
        from oyst_core import signature_timer
        from oyst_core.schedule_system import system_schedule
        from oyst_core.schedule_units import retire_user_scan

        if system_schedule() is not None:
            retire_user_scan()
        signature_timer.refresh_units()
    except Exception:  # noqa: BLE001, S110 - upkeep must never cost the scan
        pass


__all__ = ["run_scheduled_scan"]
