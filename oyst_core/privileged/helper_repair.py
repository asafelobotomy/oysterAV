"""Put an altered program back by reinstalling its package at the version already installed.

Reached through ``update-concert --reinstall=PACKAGE``, so it always asks for an administrator.
Never a partial upgrade: ``pacman -S`` is used only while the repositories still have the
installed version, otherwise the same version is taken from pacman's own cache. The result is
checked against the package (``pacman -Qkk``) before it is called repaired.
"""

from __future__ import annotations

import re
import subprocess  # nosec B404 - fixed pacman argv, no shell
from pathlib import Path
from typing import Any

from oyst_core.finding_grade_system import REPAIRABLE, altered_files
from oyst_core.privileged.helper_setup_harden import _secure_env, _step
from oyst_core.privileged.helper_validate import resolve_trusted_binary
from oyst_core.privileged.rkhunter_settle import refresh_snapshot, snapshot_paths

CACHE = Path("/var/cache/pacman/pkg")
_NAME = re.compile(r"^[a-z0-9@_+][a-z0-9@._+-]{0,127}$")
_VERSION = re.compile(r"^[A-Za-z0-9:._+~-]{1,128}$")


def _pacman(*args: str, timeout: int = 60) -> tuple[int, str]:
    res = subprocess.run(  # nosec B603  # noqa: S603 - root-owned pacman, checked names
        [resolve_trusted_binary("pacman"), *args],
        capture_output=True,
        text=True,
        env={**_secure_env(), "LC_ALL": "C"},
        timeout=timeout,
        check=False,
    )
    text = res.stdout if res.returncode == 0 else (res.stderr or res.stdout)
    return res.returncode, (text or "").strip()


def cached_file(name: str, version: str) -> Path | None:
    """pacman's cached download of exactly this version."""
    for path in sorted(CACHE.glob(f"{name}-{version}-*.pkg.tar.*")):
        arch = path.name[len(f"{name}-{version}-") :]
        if re.fullmatch(r"[a-z0-9_]+\.pkg\.tar\.(zst|xz|gz)", arch) and not path.is_symlink():
            return path
    return None


def install_args(name: str) -> list[str]:
    """pacman arguments that reinstall ``name`` at its installed version."""
    if not _NAME.fullmatch(name):
        raise ValueError(f"invalid package name: {name}")
    rc, out = _pacman("-Q", "--", name)
    parts = out.split()
    if rc != 0 or len(parts) != 2 or not _VERSION.fullmatch(parts[1]):
        raise ValueError(f"{name} is not installed")
    version = parts[1]
    rc, offered = _pacman("-Sp", "--nodeps", "--nodeps", "--print-format", "%v", "--", name)
    if rc == 0 and offered.split() == [version]:
        return ["-S", "--noconfirm", "--", name]
    cached = cached_file(name, version)
    if cached is not None:
        return ["-U", "--noconfirm", "--", str(cached)]
    if rc == 0:
        raise ValueError(f"a newer {name} is out: update the system, which replaces this file")
    raise ValueError(f"{name} isn't in the repositories: rebuild it with your AUR helper")


def reinstall_step(name: str) -> dict[str, Any]:
    step_id = "reinstall"
    try:
        before, _ = altered_files({name}) if _NAME.fullmatch(name) else ({}, set())
        rc, out = _pacman(*install_args(name), timeout=1800)
        if rc != 0:
            return _step(step_id, ok=False, message=out[-300:] or f"pacman exit {rc}")
        after, checked = altered_files({name})
        # Still absent after a reinstall means pacman is told to leave it out (NoExtract).
        left = {p for p, why in after.items() if "No such file" not in why}
        if name not in checked or any(p.startswith(REPAIRABLE) for p in left & set(before)):
            return _step(
                step_id, ok=False, message=f"{name} still doesn't match after reinstalling"
            )
        known = snapshot_paths()
        fixed = sorted(p for p in before if p in known and p not in after)
        if fixed:
            refresh_snapshot(fixed)
        return _step(step_id, ok=True, message=f"reinstalled {name}")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return _step(step_id, ok=False, message=str(exc)[:300])


__all__ = ["cached_file", "install_args", "reinstall_step"]
