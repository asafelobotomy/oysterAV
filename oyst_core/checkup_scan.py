"""The check-up's virus scan: the programs that matter, through the same engine as every scan.

A running program's file may be gone (malware often deletes itself after it starts) or never
existed (memfd). The kernel still holds its image at ``/proc/PID/exe``, but clamd resolves that
link to ``/path (deleted)`` and fails. So each ``/proc`` program is copied first, into a private
folder (0700) in oysterAV's data folder, which the sandboxed engine can read, and scanned there.
Anything that still can't be scanned is reported, never dropped (a check-up is never "clean"
because a file was skipped).
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from oyst_core.config_io import data_dir

MAX_COPY = 256 * 1024 * 1024


def _copy_proc(target: str, folder: Path, n: int) -> tuple[str | None, str]:
    """(copy path, problem): the live image of ``/proc/PID/exe``."""
    dest = folder / f"program-{n}"
    try:
        with open(target, "rb") as src, open(dest, "xb") as out:  # noqa: PTH123
            copied = 0
            while chunk := src.read(1024 * 1024):
                copied += len(chunk)
                if copied > MAX_COPY:
                    return None, f"{target}: over {MAX_COPY // 2**20} MiB, not fully scanned"
                out.write(chunk)
    except OSError as exc:
        return None, f"{target}: couldn't read it ({exc.strerror or exc})"
    return str(dest), ""


def _yara(paths: list[str], problems: list[str]) -> list:
    """Extra YARA findings when the opt-in rules are on (``oyst-cli yara on``)."""
    from oyst_core import yara_rules
    from oyst_core.config_io import load_config
    from oyst_core.models import PartialScanError
    from oyst_core.packs.yara import YaraPack

    if not (load_config().yara.enabled and yara_rules.ready()):
        return []
    try:
        return YaraPack().scan_list(paths)
    except PartialScanError as exc:
        problems.append(str(exc)[:300])
        return list(exc.findings)


def scan(targets: list[str], labels: dict[str, str] | None = None) -> tuple[dict, list[str]]:
    """({label: threat}, [problems]). ``labels`` names ``/proc`` targets for people."""
    if not targets:
        return {}, []
    from oyst_core.models import PartialScanError
    from oyst_core.packs.clamav import ClamAVPack

    labels = labels or {}
    problems: list[str] = []
    base = data_dir() / "checkup"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    folder = Path(tempfile.mkdtemp(dir=base))
    try:
        paths: list[str] = []
        back: dict[str, str] = {}
        for n, target in enumerate(targets):
            if not target.startswith("/proc/"):
                paths.append(target)
                continue
            copy, problem = _copy_proc(target, folder, n)
            if copy is None:
                problems.append(problem)
                continue
            paths.append(copy)
            back[copy] = labels.get(target, target)
        if not paths:
            return {}, problems
        try:
            found = ClamAVPack().scan_paths(paths, profile="quick")
        except PartialScanError as exc:
            found = exc.findings
            problems.append(str(exc)[:300])
        found += _yara(paths, problems)
        return {back.get(f.path, f.path): f.threat_name for f in found}, problems
    finally:
        shutil.rmtree(folder, ignore_errors=True)


__all__ = ["MAX_COPY", "scan"]
