"""Root side of setup's "Real-time protection" step (one password with the rest of setup).

The user side passes the folders to watch (``--rt-include=``, each re-validated here) and,
when it could read them, the clamd.conf path and clamd's user. On a fresh machine ClamAV is
installed inside the same concert, so both are probed here again. The oysterAV block in
clamd.conf (``OnAccessIncludePath``, ``OnAccessPrevention yes``, ``OnAccessExcludeUname``)
is written by the same code as Real-time > Block (ADR-008: never a wholesale rewrite), then
clamonacc gets ``--fdpass`` and is enabled. Excluding clamd's own user keeps clamonacc from
scanning the scanner's reads (the loop the ClamAV developers warn about).
"""

from __future__ import annotations

import pwd
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from oyst_core.privileged.helper_clamd import (
    _ensure_prevention,
    _parse_flag,
    _parse_multi,
    _validate_conf_path,
    _validate_include,
    _validate_uname,
)
from oyst_core.privileged.helper_clamd_unit import ensure_fdpass_dropin, stays_up
from oyst_core.privileged.helper_harden_reprobe import probe_clamd_conf, probe_clamonacc_unit
from oyst_core.privileged.validators import validate_unit

_USER_RE = re.compile(r"^\s*User\s+(\S+)", re.M)


def wanted(argv: Sequence[str]) -> bool:
    return bool(_parse_multi(argv, "rt-include"))


def _clamd_user(conf: Path) -> str:
    try:
        match = _USER_RE.search(conf.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        match = None
    if match:
        return match.group(1)
    try:
        pwd.getpwnam("clamav")
    except KeyError:
        return ""
    return "clamav"


def prepare(argv: Sequence[str]) -> tuple[Path, str, list[str], str]:
    """(conf, clamd user, folders, clamonacc unit), all validated; raises ValueError."""
    conf_raw = _parse_flag(argv, "rt-conf") or probe_clamd_conf() or ""
    if not conf_raw:
        raise ValueError("ClamAV's clamd.conf was not found")
    conf = _validate_conf_path(conf_raw)
    user = _parse_flag(argv, "rt-user") or _clamd_user(conf)
    if not user:
        raise ValueError("clamd's user is not set in clamd.conf; can't exclude the scanner")
    includes = []
    for raw in _parse_multi(argv, "rt-include"):
        try:
            includes.append(_validate_include(raw))
        except ValueError:
            continue
    if not includes:
        raise ValueError("no folder to watch passed the safety checks")
    unit = _parse_flag(argv, "rt-unit") or probe_clamonacc_unit() or ""
    if not unit:
        raise ValueError("this ClamAV has no clamonacc service")
    return conf, _validate_uname(user), includes, validate_unit(unit)


def apply(
    argv: Sequence[str], run: Callable[[list[str]], tuple[int, str]], enable_argv: Callable
) -> dict[str, Any]:
    """Write the block, add --fdpass, enable clamonacc. Returns one setup step."""
    try:
        conf, user, includes, unit = prepare(argv)
        _ensure_prevention(conf, user, includes)
        ensure_fdpass_dropin(unit)
        rc, detail = run(enable_argv(["enable-now", unit]))
        if rc == 0:  # already running from an earlier setup: pick up the new folders
            rc, detail = run(enable_argv(["restart", unit]))
        if rc == 0 and not stays_up(unit):
            rc = 1
            detail = f"the real-time scanner stops right after it starts (journalctl -u {unit})"
    except (OSError, ValueError) as exc:
        return {"step": "harden-realtime", "ok": False, "message": str(exc), "soft_fail": True}
    ok = rc == 0
    message = f"watching {len(includes)} folder(s), blocking threats" if ok else detail
    out: dict[str, Any] = {"step": "harden-realtime", "ok": ok, "message": message}
    out["includes"] = includes
    if not ok:
        out["soft_fail"] = True
    return out


__all__ = ["apply", "prepare", "wanted"]
