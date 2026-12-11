"""Side checks: small file checks that run while a long oysterAV job holds the job lock.

Apps that save files (hauler, appOFholding, romforge, uQbit, uQexec, GutCheck) ask
``oyst-cli scan PATH... --ndjson`` to look at what they just saved. oysterAV runs one job
at a time, so during an hour-long scheduled scan those checks used to wait five minutes and
give up ("oysterAV stayed busy").

A side check runs beside the long job instead of waiting for it, when it is only a virus
look at named paths: no quarantine request, no privileged or audit scanners. It shares the
long job's warm scan engine and never disturbs it:

- it never restarts the engine (a restart would cut the long scan off mid-file); it reuses
  the running engine when that engine looks at least as deep as the check asks, and
  otherwise checks its paths the slow way (clamscan) once;
- it never changes the engine's CPU weight (a scheduled scan keeps its idle weight);
- it never takes, refreshes or reports through the job lock, and the long job's Cancel does
  not stop it.
"""

from __future__ import annotations

import contextvars

# Packs that only read the named paths, in this user's own processes.
SIDE_CHECK_PACKS = frozenset({"clamav", "yara"})

_ACTIVE: contextvars.ContextVar[bool] = contextvars.ContextVar("oyst_side_check", default=False)

# clamd's own defaults when its conf names no limit (clamconf -g clamd.conf, ClamAV 1.x).
_CLAMD_DEFAULTS = {"MaxFileSize": 100 << 20, "MaxRecursion": 17, "MaxFiles": 10000}
_UNITS = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}


def eligible(
    *,
    paths: list[str] | None,
    quarantine: bool,
    path_packs: list[str],
    audit_packs: list[str],
) -> bool:
    """May this scan run beside a busy job? Only a plain virus look at named paths."""
    return (
        bool(paths)
        and not quarantine
        and not audit_packs
        and bool(path_packs)
        and set(path_packs) <= SIDE_CHECK_PACKS
    )


def active() -> bool:
    return _ACTIVE.get()


def mark(side: bool) -> contextvars.Token[bool]:
    """Mark this scan (thread/context) as a side check, or not; undo with :func:`unmark`."""
    return _ACTIVE.set(side)


def unmark(token: contextvars.Token[bool]) -> None:
    _ACTIVE.reset(token)


def never() -> bool:
    """A side check's cancel test: the long job's Cancel is not meant for it."""
    return False


def _number(value: str) -> int:
    value = value.strip()
    mult = _UNITS.get(value[-1:].upper(), 1)
    digits = value[:-1] if value[-1:].upper() in _UNITS else value
    return int(digits) * mult


def _split(conf: str) -> tuple[dict[str, int], list[str]]:
    limits: dict[str, int] = {}
    rest: list[str] = []
    for line in conf.splitlines():
        key, _, value = line.partition(" ")
        if key in _CLAMD_DEFAULTS:
            try:
                limits[key] = _number(value)
            except ValueError:
                rest.append(line)  # unreadable: must match exactly
        elif line.strip():
            rest.append(line)
    return limits, rest


def covers(running_conf: str, wanted_conf: str) -> bool:
    """True when an engine started with ``running_conf`` looks at least as deep as
    ``wanted_conf`` asks: same settings otherwise, and every size/depth limit as high or off."""
    have, have_rest = _split(running_conf)
    want, want_rest = _split(wanted_conf)
    if have_rest != want_rest:
        return False
    for key, default in _CLAMD_DEFAULTS.items():
        h, w = have.get(key, default), want.get(key, default)
        if h == 0:  # 0 = no limit
            continue
        if w == 0 or h < w:
            return False
    return True
