"""Tamper protection as the unprivileged side sees it: state, and how to ask for changes."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core import system_paths
from oyst_core.policy import (
    PROTECTED_KEYS,
    load_policy,
    read_events,
    read_guard_state,
)

GUARD_STALE_MINUTES = 20
_UNIT_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system")
OFF_DETAIL = "Protection is off: nothing checks that the scanners stay on"


class LockedSettingError(PermissionError, ValueError):
    """A locked setting was not changed; callers that expect either error type catch it."""

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "locked setting"


def available() -> bool:
    """True on a packaged install: the guard's unit and the helper are there."""
    from oyst_core.privileged.helper import resolve_helper_path

    has_unit = any((Path(d) / system_paths.GUARD_TIMER).is_file() for d in _UNIT_DIRS)
    return has_unit and resolve_helper_path() is not None


def seed_values() -> dict[str, Any]:
    """Today's values of every protected setting, to lock when protection goes on."""
    from oyst_core.config import load_config

    flat = load_config().model_dump()
    return {key: flat[key.split(".")[0]][key.split(".")[1]] for key in PROTECTED_KEYS}


def _helper(subcommand: str, args: list[str]) -> dict[str, Any]:
    from oyst_core.privileged.helper import run_privileged_helper

    res = run_privileged_helper(subcommand, args, timeout=300)
    lines = [ln for ln in (res.stdout or "").splitlines() if ln.strip().startswith("{")]
    try:
        data = json.loads(lines[-1]) if lines else None
    except ValueError:
        data = None
    if isinstance(data, dict):
        return data
    if res.returncode in (126, 127):
        return {"ok": False, "error": "An administrator's password is needed for this."}
    detail = (res.stderr or res.stdout or "").strip()[:300]
    return {"ok": False, "error": detail or "The protection helper did not answer."}


def set_protection(on: bool, reason: str = "") -> dict[str, Any]:
    if on:
        return _helper("protection", ["on", "--seed", json.dumps(seed_values())])
    return _helper("protection", ["off", "--reason", reason or "no reason given"])


def set_locked(values: dict[str, Any]) -> None:
    """Change locked settings (asks for an administrator). LockedSettingError when refused."""
    reply = _helper("policy-set", [json.dumps(values)])
    if not reply.get("ok"):
        keys = ", ".join(sorted(values))
        raise LockedSettingError(f"{keys} is locked: {reply.get('error') or 'not changed'}")


def _guard_age_minutes(state: dict[str, Any], now: datetime) -> float | None:
    try:
        at = datetime.fromisoformat(str(state.get("at"))).replace(tzinfo=None)
    except ValueError:
        return None
    return (now - at).total_seconds() / 60


def protection_status(*, now: datetime | None = None, events: int = 10) -> dict[str, Any]:
    policy = load_policy()
    guard = read_guard_state()
    moment = now or datetime.now()
    # A guard that has not reported since protection changed gets the same grace.
    age = _guard_age_minutes(guard, moment)
    since_change = _guard_age_minutes({"at": policy.changed_at}, moment)
    if since_change is not None and (age is None or since_change < age):
        age = since_change
    is_available = available()
    state = "on" if policy.on else ("off" if policy.exists else "unset")
    problems = [str(p) for p in guard.get("problems", [])] if policy.on else []
    if policy.on and is_available and (age is None or age > GUARD_STALE_MINUTES):
        problems.insert(0, "the guard has not run lately (oysterav-guard.timer may be off)")
    return {
        "available": is_available,
        "state": state,
        "ok": state == "on" and not problems,
        "locked": sorted(policy.locked),
        "changed_at": policy.changed_at,
        "changed_by": policy.changed_by,
        "off_reason": policy.off_reason,
        "scan_user": policy.scan_user,
        "guard_at": str(guard.get("at") or ""),
        "problems": problems,
        "events": read_events(events),
    }


def protection_check() -> dict[str, Any] | None:
    """A status-summary check, or None when this install has no guard (Flatpak, source)."""
    status = protection_status(events=0)
    if not status["available"]:
        return None
    if status["state"] != "on":
        detail = OFF_DETAIL
        if status["state"] == "off" and status["changed_by"]:
            detail = f"Protection was turned off by {status['changed_by']}"
        return {"id": "protection", "state": "warning", "detail": detail}
    if status["problems"]:
        return {"id": "protection", "state": "warning", "detail": status["problems"][0]}
    return {"id": "protection", "state": "ok", "detail": "Protection is on and guarded"}
