"""Which services listen to the network, and how exposed systemd says they are.

Reads ``/proc/net/{tcp,tcp6,udp,udp6}`` for sockets bound to a non-loopback address, maps each
socket to its process through ``/proc/PID/fd`` (only processes the caller may inspect: all of
them as root, your own otherwise) and the process to its systemd unit through
``/proc/PID/cgroup``. ``systemd-analyze security`` then scores each unit once (0 = locked
down, 10 = no sandbox at all). A unit that faces the network and scores above 8 is worth a
look: a hole in it hands an attacker everything the unit can reach.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

PROC = Path("/proc")
EXPOSED = 8.0
_SCORE = re.compile(r"exposure level for (\S+): ([0-9.]+)")
_UNIT = re.compile(r"/([^/]+\.service)(?:/|$)")
_LOOPBACK6 = ("00000000000000000000000001000000",)


@dataclass
class Listener:
    unit: str
    user: bool
    pids: set[int] = field(default_factory=set)
    ports: set[str] = field(default_factory=set)
    program: str = ""
    score: float | None = None


def _public(addr: str) -> bool:
    host = addr.split(":")[0].upper()
    if len(host) == 8:
        return not host.endswith("7F")  # 127.x.x.x, little-endian
    mapped_loopback = host.startswith("0000000000000000FFFF0000") and host.endswith("7F")
    return host not in _LOOPBACK6 and not mapped_loopback


def listening_inodes(proc: Path = PROC) -> dict[str, str]:
    """socket inode -> "tcp/22"-style port, for sockets reachable from the network."""
    out: dict[str, str] = {}
    for name, state in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        try:
            lines = (proc / "net" / name).read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != state or not _public(parts[1]):
                continue
            port = int(parts[1].rsplit(":", 1)[1], 16)
            if port:
                out[parts[9]] = f"{name.rstrip('6')}/{port}"
    return out


def owners(inodes: dict[str, str], proc: Path = PROC) -> dict[int, set[str]]:
    """pid -> ports, for processes whose descriptors we may read."""
    want = {f"socket:[{i}]": port for i, port in inodes.items()}
    out: dict[int, set[str]] = {}
    for entry in os.scandir(proc):
        if not entry.name.isdigit():
            continue
        try:
            with os.scandir(f"{entry.path}/fd") as fds:
                for fd in fds:
                    try:
                        target = os.readlink(fd.path)
                    except OSError:
                        continue
                    if target in want:
                        out.setdefault(int(entry.name), set()).add(want[target])
        except OSError:
            continue
    return out


def unit_of(pid: int, proc: Path = PROC) -> tuple[str, bool] | None:
    """(unit, is a user unit) from the process's cgroup, None outside a service."""
    try:
        text = (proc / str(pid) / "cgroup").read_text(encoding="utf-8")
    except OSError:
        return None
    path = text.strip().splitlines()[-1].split("::", 1)[-1] if text.strip() else ""
    units = _UNIT.findall(path)
    if not units:
        return None
    unit = units[-1]
    user = "/user@" in path and not unit.startswith("user@")
    return (unit, user) if not unit.startswith("user@") else None


def score(unit: str, *, user: bool, timeout: int = 30) -> float | None:
    tool = shutil.which("systemd-analyze")
    if not tool:
        return None
    argv = [tool, *(["--user"] if user else []), "security", "--no-pager", unit]
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _SCORE.search(res.stdout + res.stderr)
    return float(m[2]) if m else None


def listeners(*, user_only: bool = False, proc: Path = PROC) -> list[Listener]:
    """Network-facing services with their score. ``user_only``: your own user units."""
    found: dict[str, Listener] = {}
    for pid, ports in owners(listening_inodes(proc), proc).items():
        where = unit_of(pid, proc)
        if where is None or where[1] != user_only:
            continue
        item = found.setdefault(where[0], Listener(where[0], where[1]))
        item.pids.add(pid)
        item.ports |= ports
        if not item.program:
            try:
                item.program = (proc / str(pid) / "comm").read_text(encoding="utf-8").strip()
            except OSError:
                pass
    for item in found.values():
        item.score = score(item.unit, user=item.user)
    return sorted(found.values(), key=lambda x: x.unit)


__all__ = ["EXPOSED", "Listener", "listeners", "listening_inodes", "owners", "unit_of"]
