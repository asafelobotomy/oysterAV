"""Installed AUR packages against the known AUR malware waves, plus the tricks they used.

* Foreign packages (``pacman -Qmq``) are matched against Arch's own published lists
  (``threat_data/aur_campaigns.json``). A match only matters if the package was built while
  the bad version was up, so ``pacman.log`` decides: built inside the attack window is a
  warning, outside it a note, no record a note that says we can't tell.
* Files the June 2026 wave left behind (a fake ``sudo`` in ``~/.local/bin``), and any program
  named like a password prompt (sudo, su, doas, run0, pkexec, passwd, ssh) in a folder you
  can write to that comes before the system ones in ``PATH``.
* The npm/bun packages that carried the payload, in bun's cache (cheap) and, with
  ``deep``, npm's cache index.

No network here; ``aur_online`` asks the AUR itself when the person wants it.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from datetime import date, datetime
from functools import cache
from pathlib import Path
from typing import Any

DATA = Path(__file__).resolve().parent / "threat_data" / "aur_campaigns.json"
PACMAN_LOG = Path("/var/log/pacman.log")
PROMPTS = ("sudo", "su", "doas", "run0", "pkexec", "passwd", "ssh")
_EVENT = re.compile(
    r"^\[(?P<when>[0-9T:+\-]+)\] \[ALPM\] (?:installed|upgraded|reinstalled|downgraded) "
    r"(?P<pkg>\S+) "
)
MAX_NPM_INDEX_BYTES = 200 * 1024 * 1024


@dataclass
class Hit:
    id: str
    title: str
    state: str
    detail: str


@cache
def campaigns() -> dict[str, Any]:
    doc: dict[str, Any] = json.loads(DATA.read_text(encoding="utf-8"))
    return doc


def foreign_packages() -> set[str] | None:
    """Installed packages from outside the repos (AUR and local builds); None without pacman."""
    tool = shutil.which("pacman")
    if not tool:
        return None
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv
            [tool, "-Qmq"], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {line.strip() for line in res.stdout.splitlines() if line.strip()}


def _open_log(path: Path) -> Any:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if path.suffix == ".xz":
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open(encoding="utf-8", errors="replace")


def build_dates(wanted: set[str], log: Path = PACMAN_LOG) -> dict[str, list[date]]:
    """When each wanted package was installed or updated, from pacman.log (and rotations)."""
    out: dict[str, list[date]] = {}
    if not wanted:
        return out
    logs = [log, *sorted(log.parent.glob(log.name + ".*"))]
    for path in logs:
        if path.suffix not in ("", ".log", ".gz", ".xz") and not path.name.endswith(".log.1"):
            continue
        try:
            with _open_log(path) as fh:
                for line in fh:
                    if "[ALPM]" not in line:
                        continue
                    m = _EVENT.match(line)
                    if m and m["pkg"] in wanted:
                        try:
                            day = datetime.fromisoformat(m["when"]).date()
                        except ValueError:
                            continue
                        out.setdefault(m["pkg"], []).append(day)
        except OSError:
            continue
    return out


def package_hits(foreign: set[str], log: Path = PACMAN_LOG) -> list[Hit]:
    hits: list[Hit] = []
    matched: dict[str, dict[str, Any]] = {}
    for camp in campaigns()["campaigns"]:
        for name in foreign & set(camp["packages"]):
            matched[name] = camp
    dates = build_dates(set(matched), log)
    for name, camp in sorted(matched.items()):
        start, end = (date.fromisoformat(d) for d in camp["window"])
        days = dates.get(name, [])
        inside = [d for d in days if start <= d <= end]
        if inside:
            state = "warn"
            detail = (
                f"Built on {inside[-1]}, while the bad version was up ({camp['name']}). "
                "Remove it, change the passwords and keys this account used, and reinstall it "
                "only after reviewing the recipe (bindle review)."
            )
        elif days:
            state = "info"
            detail = (
                f"It was on the list of {camp['name']}, but your copy was built on {days[-1]}, "
                f"outside {start} to {end}."
            )
        else:
            state = "info"
            detail = (
                f"It was on the list of {camp['name']}; pacman's log doesn't say when it was "
                "built, so check it with bindle review."
            )
        hits.append(Hit(f"aur-{name}", name, state, detail))
    return hits


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ioc_hits(home: Path) -> list[Hit]:
    hits: list[Hit] = []
    for ioc in campaigns().get("ioc_files", []):
        path = Path(ioc["path"].replace("~", str(home), 1))
        try:
            if path.is_file() and _sha256(path) == ioc["sha256"].lower():
                hits.append(
                    Hit(f"ioc-{path.name}", str(path), "warn", f"Known malware: {ioc['name']}.")
                )
        except OSError:
            continue
    return hits


def _user_writable(folder: Path, home: Path) -> bool:
    try:
        st = folder.stat()
    except OSError:
        return False
    if folder.is_relative_to(home):
        return True
    mine = st.st_uid == os.getuid() and st.st_uid != 0  # root's own folders are the system's
    return mine or bool(st.st_mode & 0o002)


def prompt_shadows(home: Path, path_env: str | None = None) -> list[Hit]:
    """A program named like a password prompt that runs before the real one."""
    hits: list[Hit] = []
    folders = [Path(p) for p in (path_env or os.environ.get("PATH", "")).split(":") if p]
    for folder in [home / ".local/bin", home / "bin", *folders]:
        if not folder.is_absolute() or not _user_writable(folder, home):
            continue
        for name in PROMPTS:
            prog = folder / name
            if prog.is_file() and not any(h.title == str(prog) for h in hits):
                hits.append(
                    Hit(
                        f"shadow-{name}",
                        str(prog),
                        "warn",
                        f"A program named {name} in a folder you can write to. Password grabbers "
                        f"use this trick so they run instead of the real {name}.",
                    )
                )
    return hits


def npm_hits(home: Path, *, deep: bool = False) -> list[Hit]:
    names = campaigns().get("npm_packages", [])
    hits: list[Hit] = []
    bun = home / ".bun/install/cache"
    try:
        cached = [e.name for e in os.scandir(bun)]
    except OSError:
        cached = []
    for name in names:
        if any(c == name or c.startswith(name + "@") for c in cached):
            hits.append(
                Hit(
                    f"npm-{name}",
                    name,
                    "warn",
                    f"bun's cache holds {name}, which carried the June 2026 AUR malware.",
                )
            )
    if deep:
        hits += _npm_index_hits(home / ".npm/_cacache/index-v5", names)
    return hits


def _npm_index_hits(index: Path, names: list[str]) -> list[Hit]:
    """npm's cache index names every tarball it fetched (``.../NAME/-/NAME-1.0.tgz``)."""
    needles = {n: (f"/{n}/-/".encode(), f'"{n}"'.encode()) for n in names}
    seen: set[str] = set()
    budget = MAX_NPM_INDEX_BYTES
    for root, _dirs, files in os.walk(index):
        for f in files:
            try:
                data = Path(root, f).read_bytes()
            except OSError:
                continue
            budget -= len(data)
            seen.update(n for n, (a, b) in needles.items() if a in data or b in data)
            if budget < 0:
                note = "npm's cache is too big to check fully; not fully checked."
                return [Hit("npm-index", "npm cache", "info", note)]
    note = "npm's cache holds {}, which carried the June 2026 AUR malware."
    return [Hit(f"npm-{n}", n, "warn", note.format(n)) for n in sorted(seen)]


def run(home: Path, *, deep: bool = False) -> dict[str, Any]:
    foreign = foreign_packages()
    hits = package_hits(foreign) if foreign else []
    hits += ioc_hits(home) + prompt_shadows(home) + npm_hits(home, deep=deep)
    return {"foreign": sorted(foreign or []), "supported": foreign is not None, "hits": hits}


__all__ = ["Hit", "build_dates", "campaigns", "package_hits", "prompt_shadows", "run"]
