"""Tell the shared memory of running programs from files hidden under /dev.

rkhunter warns about every regular file it finds in /dev, and programs keep shared memory in
/dev/shm all the time. A file there is explained when it holds plain data (not a program or a
script) and either belongs to a running program that a package installed or is gone already.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

_LISTED = re.compile(r"^(/dev/.+?): (.+)$")
_RUNS = ("elf", "executable", "script", "shared object", "program", "archive", "compressed")


def listed_files(raw_line: str) -> dict[str, str]:
    """{file: what it holds} from the lines rkhunter prints under its warning."""
    rows = (_LISTED.match(line.strip()) for line in raw_line.splitlines()[1:])
    return {m.group(1): m.group(2) for m in rows if m}


def _holds(proc: Path, wanted: set[tuple[int, int]]) -> set[tuple[int, int]]:
    held: set[tuple[int, int]] = set()
    for folder in ("fd", "map_files"):
        try:
            links = list(os.scandir(proc / folder))
        except OSError:
            continue
        for link in links:
            try:
                st = os.stat(link.path)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in wanted:
                held.add((st.st_dev, st.st_ino))
    try:
        text = (proc / "maps").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return held
    if "/dev/" in text:  # map_files needs root; the names in maps don't
        for line in text.splitlines():
            path = line.partition("/dev/")[2]
            if path:
                try:
                    st = os.stat("/dev/" + path)
                except OSError:
                    continue
                if (st.st_dev, st.st_ino) in wanted:
                    held.add((st.st_dev, st.st_ino))
    return held


def users_of(files: list[str], proc_root: Path = Path("/proc")) -> dict[str, set[str]]:
    """{file: programs that have it open}, for the processes this user may look at."""
    ids: dict[tuple[int, int], str] = {}
    for name in files:
        try:
            st = os.lstat(name)
        except OSError:
            continue
        ids[(st.st_dev, st.st_ino)] = name
    users: dict[str, set[str]] = {}
    for proc in proc_root.iterdir() if ids else ():
        if not proc.name.isdigit():
            continue
        try:
            exe = os.readlink(proc / "exe")
        except OSError:
            continue
        for key in _holds(proc, set(ids)):
            users.setdefault(ids[key], set()).add(exe)
    return users


def explain_dev(raw_line: str) -> list[str] | None:
    """The programs behind the files in a /dev warning, or None when something is unexplained."""
    from oyst_core.finding_grade_system import package_owners

    files = listed_files(raw_line)
    if not files or any(word in kind.lower() for kind in files.values() for word in _RUNS):
        return None
    here = [name for name in files if os.path.lexists(name)]
    users = users_of(here)
    exes = sorted({exe for programs in users.values() for exe in programs})
    if set(users) != set(here) or set(package_owners(exes)) != set(exes):
        return None
    return sorted({Path(exe).name for exe in exes})


__all__ = ["explain_dev", "listed_files", "users_of"]
