"""Update-all concert: package upgrades + rkhunter update/propupd (one polkit prompt)."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence
from typing import Any

from oyst_core.packs.rkhunter_result import rkhunter_detail, update_ok, update_summary
from oyst_core.privileged.helper_clamd import _parse_flag, _parse_multi
from oyst_core.privileged.helper_repair import reinstall_step
from oyst_core.privileged.helper_setup_harden import _has_bool, _run_cmd, _secure_env, _step
from oyst_core.privileged.helper_validate import (
    _validate_package_name,
    _validate_run_argv,
    resolve_trusted_argv,
)


def _family_upgrade_argv(family: str, packages: list[str]) -> list[str]:
    pkgs = [_validate_package_name(p) for p in packages]
    if not pkgs:
        raise ValueError("no packages to upgrade")
    if family == "arch":
        # -S of the named packages from the current sync db (no -y, which would be a
        # partial upgrade). Refreshing the db is a full `pacman -Syu`: the user's job.
        return _validate_run_argv(["pacman", "-S", "--needed", "--noconfirm", *pkgs])
    if family == "fedora":
        return _validate_run_argv(["dnf", "install", "-y", *pkgs])
    if family in ("debian", "ubuntu"):
        return _validate_run_argv(["apt-get", "install", "-y", *pkgs])
    raise ValueError(f"unsupported upgrade family: {family}")


def _upgrade_packages(argv: Sequence[str]) -> list[dict[str, Any]]:
    family = _parse_flag(argv, "family") or ""
    packages: list[str] = []
    for item in _parse_multi(argv, "upgrade"):
        packages.extend(p.strip() for p in item.split(",") if p.strip())
    if not packages:
        return []
    try:
        cmd = resolve_trusted_argv(_family_upgrade_argv(family, packages))
        rc, detail = _run_cmd(cmd)
        return [
            _step(
                "packages",
                ok=rc == 0,
                message=detail or ("upgraded" if rc == 0 else "failed"),
                soft_fail=rc != 0,
            ),
        ]
    except (OSError, ValueError) as exc:
        return [_step("packages", ok=False, message=str(exc), soft_fail=True)]


def _run_rkhunter(argv_tail: list[str]) -> tuple[int, str]:
    cmd = resolve_trusted_argv(["rkhunter", "--nocolors", *argv_tail])
    proc = subprocess.run(
        cmd,
        check=False,
        capture_output=True,
        text=True,
        env=_secure_env(),
        timeout=900,
    )
    return proc.returncode, rkhunter_detail(proc.stdout or "", proc.stderr or "")


def _rkhunter_step(step_id: str, argv_tail: list[str]) -> dict[str, Any]:
    try:
        rc, detail = _run_rkhunter(argv_tail)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return _step(step_id, ok=False, message=str(exc), soft_fail=True)
    if argv_tail == ["--update"]:
        ok = update_ok(rc)
        message = update_summary(rc, detail)
    else:
        ok = rc == 0
        message = detail or ("ok" if ok else f"exit {rc}")
    return _step(step_id, ok=ok, message=message, soft_fail=not ok)


def _propupd_step() -> dict[str, Any]:
    """Refresh rkhunter's snapshot after an update, but only for files a package vouches for.

    A blanket ``--propupd`` accepted every change on the machine, explained or not: an altered
    program was quietly made the new normal. Now only files that are exactly what their
    repository package ships are refreshed; the rest stay for the next check to report. With
    no snapshot yet (first run) or no pacman, the whole snapshot is taken as before.
    """
    from oyst_core.finding_grade_system import _pacman, official_files
    from oyst_core.packs.rkhunter_resolve_plan import _is_safe_abs_path
    from oyst_core.privileged.rkhunter_settle import refresh_snapshot, snapshot_paths

    step_id = "rkhunter-propupd"
    known = sorted(p for p in snapshot_paths() if _is_safe_abs_path(p))
    if not known or not _pacman():
        return _rkhunter_step(step_id, ["--propupd"])
    try:
        paths = sorted(official_files(known))
        why = refresh_snapshot(paths) if paths else ""
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return _step(step_id, ok=False, message=str(exc)[:200], soft_fail=True)
    if why:
        return _step(step_id, ok=False, message=why, soft_fail=True)
    left = len(known) - len(paths)
    message = f"{len(paths)} files match their packages and were refreshed"
    if left:
        message += f"; {left} are left for the next rootkit check to look at"
    return _step(step_id, ok=True, message=message, soft_fail=False)


def run_update_concert(argv: Sequence[str]) -> int:
    """Execute elevated Update-all steps; print JSON ``{\"steps\": [...]}``."""
    steps: list[dict[str, Any]] = []
    steps.extend(_upgrade_packages(argv))
    if reinstall := _parse_flag(argv, "reinstall"):
        steps.append(reinstall_step(reinstall))
    if _has_bool(argv, "rkh-update"):
        steps.append(_rkhunter_step("rkhunter-update", ["--update"]))
    if _has_bool(argv, "rkh-propupd"):
        steps.append(_propupd_step())
    if not steps:
        print("update-concert: no elevated steps requested", file=sys.stderr)
        return 2
    print(json.dumps({"steps": steps}, separators=(",", ":")))
    hard_fail = [s for s in steps if not s.get("ok") and not s.get("soft_fail")]
    return 1 if hard_fail else 0


__all__ = ["run_update_concert"]
