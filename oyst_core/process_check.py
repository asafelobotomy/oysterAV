"""Running programs that look like malware: one pass over /proc, no password, no scanning.

Flags (``warn``): a program running from a temporary folder, a hidden folder or a cache;
a program whose file was deleted while it runs, unless it lived in a system folder (that is
just an update waiting for a restart: ``info``); a program run from memory only (``memfd:``);
your own processes started with ``LD_PRELOAD``. Only the program files are looked at; the
scan (``files_to_scan``) hands the live binaries (``/proc/PID/exe``, which still opens after
a delete) to the engine.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from oyst_core.startup_rules import hidden_or_temp

SYSTEM_PREFIXES: tuple[str, ...] = ("/usr/", "/opt/", "/bin/", "/sbin/", "/lib", "/snap/")
SYSTEM_PREFIXES += ("/nix/store/", "/app/", "/var/lib/flatpak/")


@dataclass
class Proc:
    pid: int
    name: str
    program: str
    state: str = "ok"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _readlink(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _comm(pid_dir: Path) -> str:
    try:
        return (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return "?"


def _preloaded(pid_dir: Path) -> bool:
    try:
        env = (pid_dir / "environ").read_bytes()
    except OSError:
        return False
    return any(part.startswith(b"LD_PRELOAD=") and len(part) > 11 for part in env.split(b"\0"))


def judge(exe: str, home: Path, *, preload: bool) -> tuple[str, list[str]]:
    reasons: list[str] = []
    state = "ok"
    deleted = exe.endswith(" (deleted)")
    path = exe.removesuffix(" (deleted)")
    if path.startswith("/memfd:"):
        return "warn", ["it runs from memory only, with no file on disk"]
    if deleted:
        if path.startswith(SYSTEM_PREFIXES):
            state, reasons = "info", ["updated while running: restart it to use the new version"]
        else:
            state, reasons = "warn", ["its program file was deleted while it runs"]
    where = hidden_or_temp(path, home)
    if where:
        state = "warn"
        reasons.append(where.replace("its program", "it"))
    if preload:
        state = "warn"
        reasons.append("it was started with a forced library (LD_PRELOAD)")
    return state, reasons


def snapshot(proc: Path = Path("/proc"), home: Path | None = None) -> list[Proc]:
    """Every process whose program we can see (our own, plus others' where /proc allows)."""
    home = home or Path.home()
    me = os.getpid()
    out: list[Proc] = []
    try:
        entries = [e for e in os.scandir(proc) if e.name.isdigit()]
    except OSError:
        return out
    for entry in entries:
        pid = int(entry.name)
        if pid == me:
            continue
        pid_dir = Path(entry.path)
        exe = _readlink(pid_dir / "exe")
        if not exe:
            continue  # kernel thread, or not ours to look at
        state, reasons = judge(exe, home, preload=_preloaded(pid_dir))
        out.append(Proc(pid, _comm(pid_dir), exe.removesuffix(" (deleted)"), state, reasons))
    return out


def flagged(items: list[Proc]) -> list[Proc]:
    return [p for p in items if p.state != "ok"]


def files_to_scan(items: list[Proc], proc: Path = Path("/proc")) -> list[str]:
    """The live program of every flagged process (opens even when its file is gone)."""
    seen: set[str] = set()
    out = []
    for p in items:
        if p.state == "warn" and p.program not in seen:
            seen.add(p.program)
            out.append(str(proc / str(p.pid) / "exe"))
    return out


__all__ = ["Proc", "files_to_scan", "flagged", "judge", "snapshot"]
