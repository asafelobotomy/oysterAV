"""Files of yours that others can read or change: keys, secrets and start-up places.

Cheap by design: a fixed list of sensitive places, plus (with ``deep``) a bounded walk for
``.env`` files and world-writable files. Only ``lstat`` calls, never a read. A fix only
removes rights (``chmod``), records the old mode, and ``undo`` puts it back.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from oyst_core.config_io import data_dir
from oyst_core.plan import change, plan_doc, refused
from oyst_core.scan_excludes import REBUILDABLE_DIR_NAMES

PRIVATE_DIRS = (".ssh", ".gnupg", ".local/share/keyrings", ".password-store", ".pki")
WRITABLE_DIRS = (
    ".config",
    ".local/bin",
    ".local/share/applications",
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".config/fish",
)
SECRET_NAMES = (".env", ".netrc", ".pgpass", ".git-credentials", "credentials.json")
WALK_BUDGET = 60_000
SKIP_DIRS = {*REBUILDABLE_DIR_NAMES, ".git", ".cache", ".local/share/Steam", "Steam", ".var"}


@dataclass
class Loose:
    path: str
    mode: int
    want: int
    reason: str

    @property
    def id(self) -> str:
        return hashlib.sha256(self.path.encode()).hexdigest()[:12]


def _mode(path: Path) -> int | None:
    try:
        st = path.lstat()
    except OSError:
        return None
    return None if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode)


def _private(home: Path) -> list[Loose]:
    out = []
    for rel in PRIVATE_DIRS:
        base = home / rel
        mode = _mode(base)
        if mode is not None and mode & 0o077:
            out.append(Loose(str(base), mode, mode & 0o700, "others can look inside"))
        try:
            entries = list(os.scandir(base))
        except OSError:
            continue
        for e in entries[:500]:
            m = _mode(Path(e.path))
            if m is not None and e.is_file(follow_symlinks=False) and m & 0o077:
                if e.name.endswith(".pub") and not m & 0o022:
                    continue  # public keys may be readable
                out.append(Loose(e.path, m, m & 0o700, "others can read it"))
    return out


def _walk(home: Path, deep: bool) -> list[Loose]:
    out: list[Loose] = []
    roots = [home / r for r in WRITABLE_DIRS] + ([home] if deep else [])
    budget = WALK_BUDGET
    seen: set[str] = set()
    for root in roots:
        stack = [root]
        while stack and budget > 0:
            path = stack.pop()
            if str(path) in seen:
                continue
            seen.add(str(path))
            mode = _mode(path)
            if mode is None:
                continue
            budget -= 1
            if path.is_dir():
                if mode & 0o002 and not mode & stat.S_ISVTX:
                    out.append(Loose(str(path), mode, mode & ~0o022, "anyone can add files"))
                if path.name in SKIP_DIRS or (path != root and path.is_symlink()):
                    continue
                try:
                    stack.extend(Path(e.path) for e in os.scandir(path))
                except OSError:
                    pass
                continue
            if mode & 0o002:
                out.append(Loose(str(path), mode, mode & ~0o022, "anyone can change it"))
            elif deep and path.name in SECRET_NAMES and mode & 0o044:
                out.append(Loose(str(path), mode, mode & 0o700, "a secrets file others can read"))
    return out


def scan(home: Path, *, deep: bool = False) -> list[Loose]:
    found = {x.path: x for x in _private(home) + _walk(home, deep)}
    return sorted(found.values(), key=lambda x: x.path)


def _log() -> Path:
    return data_dir() / "perm-fixes.json"


def _load() -> dict[str, Any]:
    try:
        doc = json.loads(_log().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def fixed_list() -> list[dict[str, Any]]:
    return [{"id": k, **v} for k, v in sorted(_load().items())]


def plan(item_id: str, home: Path | None = None, *, undo: bool = False) -> dict[str, Any]:
    if undo:
        rec = _load().get(item_id)
        if not rec:
            return {"ok": False, **refused("Nothing to put back for that id.")}
        line = change(f"{rec['path']}: back to {rec['mode']}", group="Permissions")
        return {"ok": True, **plan_doc("Put the old permissions back", [line])}
    item = next((x for x in scan(home or Path.home(), deep=True) if x.id == item_id), None)
    if item is None:
        return {"ok": False, **refused("That file is fine now (or gone).")}
    line = change(
        f"{item.path}: {item.mode:o} → {item.want:o}", group="Permissions", reversible=True
    )
    return {"ok": True, **plan_doc(f"Tighten {Path(item.path).name}", [line])}


def apply(item_id: str, home: Path | None = None, *, undo: bool = False) -> dict[str, Any]:
    log = _load()
    if undo:
        rec = log.pop(item_id, None)
        if not rec:
            return {"ok": False, "error": "Nothing to put back for that id."}
        os.chmod(rec["path"], int(rec["mode"], 8), follow_symlinks=False)  # noqa: PTH101
    else:
        item = next((x for x in scan(home or Path.home(), deep=True) if x.id == item_id), None)
        if item is None:
            return {"ok": False, "error": "That file is fine now (or gone)."}
        os.chmod(item.path, item.want, follow_symlinks=False)  # noqa: PTH101
        log[item_id] = {"path": item.path, "mode": f"{item.mode:o}"}
    _log().parent.mkdir(parents=True, exist_ok=True)
    _log().write_text(json.dumps(log, indent=1) + "\n", encoding="utf-8")
    return {"ok": True, "message": "Put back." if undo else "Tightened."}


__all__ = ["Loose", "apply", "plan", "scan", "fixed_list"]
