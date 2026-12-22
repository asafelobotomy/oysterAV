"""Stop programs that are running from a file oysterAV is about to quarantine.

Moving a file away does not stop what already started from it. A program is matched by the
file itself (device and inode of ``/proc/PID/exe``, which holds even after the file is
deleted), or, for a script, by the script its interpreter was given. The process is held by a
pidfd and checked again before it is killed, so a reused process id is never hit.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
from pathlib import Path

_INTERPRETER = re.compile(
    r"^(python[\d.]*|bash|sh|dash|zsh|fish|ksh|perl[\d.]*|ruby[\d.]*|node|php[\d.]*|lua[\d.]*)$"
)
FileId = tuple[int, int]


def file_id(path: str, *, follow: bool = False) -> FileId | None:
    try:
        st = os.stat(path, follow_symlinks=follow)
    except OSError:
        return None
    return st.st_dev, st.st_ino


# Options whose next argument is their value, not the script (python -W ignore x.py,
# bash -o pipefail x.sh, node -r mod x.js, perl -I lib x.pl).
_TAKES_VALUE = frozenset(
    {"-W", "-X", "-o", "-O", "+o", "+O", "-r", "-I", "--require", "--import", "--loader"}
    | {"--rcfile", "--init-file", "--experimental-loader"}
)


def _script_of(proc: Path) -> str:
    """The script an interpreter runs: its first argument that is not an option or the value
    of one. Later arguments are the script's own and never count: a program that was handed
    the file (a scanner, an editor) is not running it."""
    try:
        if not _INTERPRETER.match(os.path.basename(os.readlink(proc / "exe")).split(" ")[0]):
            return ""
        args = [os.fsdecode(raw) for raw in (proc / "cmdline").read_bytes().split(b"\0")]
        skip = False
        for arg in args[1:]:
            if skip:
                skip = False
            elif arg in ("-c", "-m", "-e", "-p", "--eval", "--print"):
                return ""  # code from the command line, not a file
            elif arg == "--":
                skip = False
            elif arg in _TAKES_VALUE:
                skip = True
            elif arg and not arg.startswith(("-", "+")):
                return os.path.join(os.readlink(proc / "cwd"), arg)
    except OSError:
        pass
    return ""


def _runs(proc: Path, target: FileId) -> bool:
    try:
        st = os.stat(proc / "exe")
    except OSError:
        return False
    if (st.st_dev, st.st_ino) == target:
        return True
    script = _script_of(proc)
    if not script:
        return False
    with contextlib.suppress(OSError):
        st = os.stat(script)
        return (st.st_dev, st.st_ino) == target
    return False


def stop_running(target: FileId | None, *, uid: int | None = None) -> list[int]:
    """Kill every process running ``target``; only ``uid``'s when given. Returns their pids."""
    if target is None or not hasattr(os, "pidfd_open"):
        return []
    stopped: list[int] = []
    keep = {1, os.getpid(), os.getppid()}
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit() or (pid := int(proc.name)) in keep:
            continue
        try:
            if uid is not None and proc.stat().st_uid != uid:
                continue
        except OSError:
            continue
        if not _runs(proc, target):
            continue
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            continue
        try:
            if _runs(proc, target):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                stopped.append(pid)
        except OSError:
            continue
        finally:
            os.close(fd)
    return stopped


__all__ = ["file_id", "stop_running"]
