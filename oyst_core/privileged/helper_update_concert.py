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


def run_update_concert(argv: Sequence[str]) -> int:
    """Execute elevated Update-all steps; print JSON ``{\"steps\": [...]}``."""
    steps: list[dict[str, Any]] = []
    steps.extend(_upgrade_packages(argv))
    if reinstall := _parse_flag(argv, "reinstall"):
        steps.append(reinstall_step(reinstall))
    if _has_bool(argv, "rkh-update"):
        steps.append(_rkhunter_step("rkhunter-update", ["--update"]))
    if _has_bool(argv, "rkh-propupd"):
        steps.append(_rkhunter_step("rkhunter-propupd", ["--propupd"]))
    if not steps:
        print("update-concert: no elevated steps requested", file=sys.stderr)
        return 2
    print(json.dumps({"steps": steps}, separators=(",", ":")))
    hard_fail = [s for s in steps if not s.get("ok") and not s.get("soft_fail")]
    return 1 if hard_fail else 0


__all__ = ["run_update_concert"]
