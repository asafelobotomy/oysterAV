"""oysterav-guard: keeps protection as the policy says, and says what it fixed.

Runs as root from a systemd timer, so nothing in a user's session can stop it.
It never hides and never blocks an administrator: ``oyst-cli protection off``
or removing the package ends it, and both are recorded.
"""

from __future__ import annotations

import json
import logging
import pwd
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import system_paths, uq_diag
from oyst_core.config_models import ScheduleConfig
from oyst_core.policy import Policy, load_policy, now_iso, read_guard_state
from oyst_core.privileged import guard_upkeep, root_alerts
from oyst_core.privileged.safe_write import write_text_nofollow
from oyst_core.privileged.tamper_log import record

SYSTEMCTL = "/usr/bin/systemctl"
ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C"}
STALE_SIGNATURE_HOURS = 72
INTEGRITY_EVERY = timedelta(hours=24)
PACKAGES = ("oysterav", "clamav")
# Five tries in five minutes, then systemd gives up and the guard reports it.
RESTART_DROPIN = (
    "[Unit]\nStartLimitIntervalSec=300\nStartLimitBurst=5\n\n"
    "[Service]\nRestart=on-failure\nRestartSec=5\n"
)
LABELS = {
    "clamav-clamonacc.service": "Real-time protection (clamav-clamonacc)",
    "clamav-daemon.service": "The virus scanner (clamav-daemon)",
    "clamd@scan.service": "The virus scanner (clamd@scan)",
    "clamav-freshclam.service": "Signature updates (clamav-freshclam)",
    "clamav-freshclam.timer": "Signature updates (clamav-freshclam)",
    "clamav-freshclam-once.timer": "Signature updates (clamav-freshclam-once)",
    "oysterav-scan.timer": "Scheduled scans (oysterav-scan)",
    "oysterav-rootkit.timer": "Monthly rootkit check (oysterav-rootkit)",
    "oysterav-integrity.timer": "Weekly integrity check (oysterav-integrity)",
}
ROOTKIT_TIMER = "oysterav-rootkit.timer"
INTEGRITY_TIMER = "oysterav-integrity.timer"
_ALTERED_MARKS = ("checksum mismatch", "Size mismatch", "No such file", "UID mismatch")


def _run(argv: list[str], timeout: int = 120) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False, env=ENV
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _sc(*args: str) -> tuple[int, str]:
    return _run([SYSTEMCTL, *args])


# Which unit files exist does not change within one run: asked once each, not four times.
_known: dict[str, bool] | None = None


def _has_unit(unit: str) -> bool:
    if _known is not None and unit in _known:
        return _known[unit]
    code, out = _sc("list-unit-files", "--no-legend", unit)
    found = code == 0 and any(line.split()[:1] == [unit] for line in out.splitlines())
    if _known is not None:
        _known[unit] = found
    return found


def _full(unit: str) -> str:
    return unit if "." in unit else f"{unit}.service"


def _is(unit: str, what: str) -> bool:
    code, out = _sc(what, unit)
    return code == 0 and out.strip() in ("active", "enabled", "static", "alias")


def unit_names() -> dict[str, str]:
    """The units this distro uses; an empty name means it has none."""
    clamd = "clamd@scan.service" if _has_unit("clamd@.service") else "clamav-daemon.service"
    fresh, _ = guard_upkeep.pick_updater(_has_unit, lambda u: _is(u, "is-enabled"))
    onacc = "clamav-clamonacc.service" if _has_unit("clamav-clamonacc.service") else ""
    return {"clamd": clamd if _has_unit(clamd) else "", "clamonacc": onacc, "freshclam": fresh}


def keep_running(unit: str, fixed: list[str], problems: list[str], *, quiet: bool = False) -> None:
    """Enable and start ``unit`` if someone stopped or disabled it."""
    if not unit:
        return
    unit = _full(unit)
    notes: list[str] = []
    if not _is(unit, "is-enabled"):
        code, out = _sc("enable", unit)
        notes.append("switched back on at start-up" if code == 0 else f"enable failed: {out[:120]}")
    if not _is(unit, "is-active"):
        code, out = _sc("start", unit)
        if code != 0:
            problems.append(f"{unit} is not running and could not be started")
            return
        notes.append("started again")
    if notes and not quiet:
        message = f"{LABELS.get(unit, unit)} was off: {', '.join(notes)}"
        fixed.append(message)
        record("guard.fixed", message, unit=unit)


def _restart_dropin(unit: str) -> None:
    """A killed scanner comes back in seconds; a deliberate stop still stops it."""
    path = system_paths.SYSTEMD_DIR / f"{_full(unit)}.d" / "oysterav-guard.conf"
    try:
        if path.read_text(encoding="utf-8") == RESTART_DROPIN:
            return
    except OSError:
        pass
    write_text_nofollow(path, RESTART_DROPIN, mode=0o644)
    _sc("daemon-reload")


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


def _write_if_changed(path: Path, text: str) -> bool:
    try:
        if path.read_text(encoding="utf-8") == text:
            return False
    except OSError:
        pass
    write_text_nofollow(path, text, mode=0o644)
    return True


def _scan_timer(policy: Policy, fixed: list[str], problems: list[str], quiet: bool) -> None:
    timer_path = system_paths.SYSTEMD_DIR / system_paths.SCAN_TIMER
    units = scan_units(policy) if policy.on else None
    if units is None:
        if timer_path.exists():
            _sc("disable", "--now", system_paths.SCAN_TIMER)
            timer_path.unlink(missing_ok=True)
            (system_paths.SYSTEMD_DIR / system_paths.SCAN_SERVICE).unlink(missing_ok=True)
            _sc("daemon-reload")
        return
    changed = _write_if_changed(system_paths.SYSTEMD_DIR / system_paths.SCAN_SERVICE, units[0])
    changed = _write_if_changed(timer_path, units[1]) or changed
    if changed:
        _sc("daemon-reload")
        _sc("restart", system_paths.SCAN_TIMER)
    keep_running(system_paths.SCAN_TIMER, fixed, problems, quiet=quiet or changed)


def enforce(
    policy: Policy, *, apply: bool = False, units: dict[str, str] | None = None
) -> tuple[list[str], list[str]]:
    """Make the machine match the policy. Returns (what was fixed, what could not be).

    ``apply`` is for a change an administrator just made: nothing is reported
    as tampering, and services the policy turned off are stopped.
    """
    fixed: list[str] = []
    problems: list[str] = []
    units = units or unit_names()
    _scan_timer(policy, fixed, problems, apply)
    realtime = policy.locked.get("clamonacc.enabled")
    if not policy.on:
        if apply and units["clamonacc"]:
            _stop(units["clamonacc"])
        return fixed, problems
    keep_running(units["freshclam"], fixed, problems, quiet=apply)
    _one_updater(units["freshclam"], fixed)
    for timer in (ROOTKIT_TIMER, INTEGRITY_TIMER):  # read-only, idle: always on with protection
        if _has_unit(timer):
            keep_running(timer, fixed, problems, quiet=apply)
    if realtime is True:
        for unit in (units["clamd"], units["clamonacc"]):
            if unit:
                _restart_dropin(unit)
            keep_running(unit, fixed, problems, quiet=apply)
        if not units["clamonacc"]:
            problems.append("real-time protection is on in the policy but is not set up")
    elif realtime is False and apply and units["clamonacc"]:
        _stop(units["clamonacc"])
    return fixed, problems


def _one_updater(kept: str, fixed: list[str]) -> None:
    """Two system signature updaters on at once: keep ``kept``, turn the other off."""
    _, extra = guard_upkeep.pick_updater(_has_unit, lambda u: _is(u, "is-enabled"))
    for unit in extra:
        if unit != kept and _sc("disable", "--now", unit)[0] == 0:
            message = f"Two signature updaters were on; kept {kept}, turned off {unit}"
            fixed.append(message)
            record("guard.fixed", message, unit=unit)


def _note_fixed(fixed: list[str], message: str) -> None:
    fixed.append(message)
    record("guard.fixed", message)


def _stop(unit: str) -> None:
    _sc("disable", "--now", unit)
    _sc("reset-failed", unit)  # clamonacc's unit stops with SIGKILL, which reads as a failure


def altered_files() -> list[str]:
    """Package files that no longer match what the package manager installed."""
    out_lines: list[str] = []
    if Path("/usr/bin/pacman").exists():
        _, out = _run(["/usr/bin/pacman", "-Qkk", *PACKAGES], timeout=300)
        for line in out.splitlines():
            if line.startswith("backup file:") or not any(m in line for m in _ALTERED_MARKS):
                continue
            if "No such file" in line and "/usr/share/" in line:
                continue  # documentation left out by NoExtract is not tampering
            out_lines.append(line.strip()[:200])
    elif Path("/usr/bin/dpkg").exists():
        _, out = _run(["/usr/bin/dpkg", "--verify", *PACKAGES], timeout=300)
        out_lines = [
            ln.strip()[:200] for ln in out.splitlines() if "5" in ln[:9] and " c " not in ln
        ]
    elif Path("/usr/bin/rpm").exists():
        _, out = _run(["/usr/bin/rpm", "-V", *PACKAGES], timeout=300)
        out_lines = [
            ln.strip()[:200] for ln in out.splitlines() if "5" in ln[:9] and " c " not in ln
        ]
    return out_lines[:50]


def _signature_problem(units: dict[str, str], policy: Policy) -> str | None:
    try:
        age, host = guard_upkeep.signature_age(policy)
    except Exception:
        return None
    if age is None or age <= STALE_SIGNATURE_HOURS:
        return None
    if host and units["freshclam"]:
        _sc("start", "--no-block", units["freshclam"].replace(".timer", ".service"))
        return f"virus signatures are {int(age // 24)} days old; an update was started"
    return f"virus signatures are {int(age // 24)} days old; update them in oysterAV"


def _tell_new(problems: list[str], previous: dict[str, Any]) -> list[str]:
    """Alert the person about a problem that is still there on the second look, once while it
    lasts. Returns what they have been told."""
    told = [str(p) for p in previous.get("told") or [] if p in problems]
    before = previous.get("problems") or []
    for problem in problems:
        if problem in before and problem not in told:
            text = f"Protection needs a look: {problem}."
            day = f"{datetime.now():%Y-%m-%d}"
            root_alerts.tell_system(text, "protection guard", key=day)
            told.append(problem)
    return told


def run_guard(*, now: datetime | None = None) -> dict[str, Any]:
    global _known
    _known = {}
    try:
        return _run_guard(now or datetime.now())
    finally:
        _known = None


def _run_guard(moment: datetime) -> dict[str, Any]:
    policy = load_policy()
    previous = read_guard_state()
    state: dict[str, Any] = {
        "at": now_iso(),
        "protection": policy.protection if policy.exists else "unset",
        "fixed": [],
        "problems": [],
        "altered": previous.get("altered", []),
        "integrity_at": previous.get("integrity_at", ""),
    }
    if policy.on:
        units = unit_names()
        fixed, problems = enforce(policy, units=units)
        note = _signature_problem(units, policy)
        if note:
            problems.append(note)
        try:
            last = datetime.fromisoformat(str(state["integrity_at"])).replace(tzinfo=None)
        except ValueError:
            last = datetime.min
        if moment - last >= INTEGRITY_EVERY:
            altered = altered_files()
            if altered and altered != state["altered"]:
                record(
                    "guard.altered",
                    f"{len(altered)} oysterAV or ClamAV program files were changed; "
                    "reinstall the packages",
                    files=altered[:10],
                )
            state["altered"] = altered
            state["integrity_at"] = moment.isoformat(timespec="seconds")
        if state["altered"]:
            problems.append(
                f"{len(state['altered'])} oysterAV or ClamAV program files were changed"
            )
        guard_upkeep.park_idle_clamd(
            policy,
            units["clamd"],
            state,
            previous,
            enabled=lambda u: _is(u, "is-enabled"),
            disable=lambda u: _sc("disable", "--now", u)[0] == 0,
            note=lambda m: _note_fixed(fixed, m),
        )
        state["fixed"] = fixed
        state["problems"] = problems
    else:
        enforce(policy)
    try:
        from oyst_core.privileged.vault_store import SystemVaultStore

        if system_paths.VAULT_DIR.is_dir():
            store = SystemVaultStore()
            store.purge()
            store.write_stamp()
    except Exception as exc:  # the vault must never stop the guard
        state["problems"].append(f"quarantine upkeep failed: {exc}"[:200])
    state["told"] = _tell_new(state["problems"], previous)
    state["ok"] = policy.on and not state["problems"]
    write_text_nofollow(system_paths.GUARD_STATE, json.dumps(state, indent=1) + "\n", mode=0o644)
    return state


def main() -> None:
    before = read_guard_state().get("problems") or []
    state = run_guard()
    print(json.dumps(state))
    # Only what is new: the guard runs every few minutes.
    for problem in state["problems"]:
        if problem not in before and uq_diag.is_journal():
            uq_diag.problem("oyst-helper", f"[OYSTERAV-010] {problem}", logging.ERROR)


if __name__ == "__main__":
    main()
