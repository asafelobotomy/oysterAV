"""Flatpak apps that reach outside their sandbox: your whole disk, your home, every device.

Reads each installed app's ``metadata`` and the override files on top (global then per-app,
system then user; ``!x`` takes a right away), the same order Flatpak uses. No ``flatpak``
command runs for the check. The fix takes away only file access (``host``, ``host-os``,
``host-etc``, ``home``) with ``flatpak override --user``; device access stays, because
emulators and games need it for controllers. The old override file is saved for Undo.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from oyst_core.config_io import data_dir
from oyst_core.plan import change, plan_doc, refused

SYSTEM = Path("/var/lib/flatpak")
WIDE_FILES = ("host", "host-os", "host-etc", "home")


@dataclass
class App:
    app_id: str
    scope: str
    files: list[str] = field(default_factory=list)
    devices_all: bool = False
    session_bus: bool = False

    @property
    def id(self) -> str:
        return hashlib.sha256(self.app_id.encode()).hexdigest()[:12]

    @property
    def state(self) -> str:
        return "warn" if {"host", "host-os", "host-etc"} & set(self.files) else "info"

    def reasons(self) -> list[str]:
        out = []
        if self.files:
            out.append("can read and change " + ", ".join(_say(f) for f in self.files))
        if self.devices_all:
            out.append("can use every device (cameras, USB)")
        if self.session_bus:
            out.append("can talk to every app on your session bus")
        return out


def _say(fs: str) -> str:
    return {
        "host": "the whole disk",
        "host-os": "system files",
        "host-etc": "/etc",
        "home": "your home folder",
    }.get(fs, fs)


def _context(path: Path) -> dict[str, list[str]]:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # type: ignore[assignment,method-assign]
    try:
        cp.read_string(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, configparser.Error):
        return {}
    if not cp.has_section("Context"):
        return {}
    return {k: [v for v in val.split(";") if v] for k, val in cp.items("Context")}


def _merge(base: dict[str, set[str]], extra: dict[str, list[str]]) -> None:
    for key, values in extra.items():
        have = base.setdefault(key, set())
        for v in values:
            if v.startswith("!"):
                name = v[1:].split(":")[0]
                have.difference_update({h for h in have if h.split(":")[0] == name})
            else:
                have.add(v)


def _apps(base: Path) -> list[Path]:
    return sorted(p for p in (base / "app").glob("*/current/active/metadata") if p.is_file())


def scan(home: Path, system: Path | None = None) -> list[App]:
    system = SYSTEM if system is None else system
    user = home / ".local/share/flatpak"
    out: list[App] = []
    for scope, base in (("system", system), ("user", user)):
        for meta in _apps(base):
            app_id = meta.parts[-4]
            ctx: dict[str, set[str]] = {}
            _merge(ctx, _context(meta))
            for layer in (system, user):
                for name in ("global", app_id):
                    over = layer / "overrides" / name
                    if over.is_file():
                        _merge(ctx, _context(over))
            files = sorted(
                {f.split(":")[0].rstrip("/") for f in ctx.get("filesystems", set())}
                & {*WIDE_FILES, "~"}
            )
            app = App(
                app_id,
                scope,
                ["home" if f == "~" else f for f in files],
                "all" in ctx.get("devices", set()),
                "session-bus" in ctx.get("sockets", set()),
            )
            if app.files or app.devices_all or app.session_bus:
                out.append(app)
    return out


def _backup_dir() -> Path:
    return data_dir() / "flatpak-overrides"


def plan(item_id: str, home: Path | None = None, *, undo: bool = False) -> dict[str, Any]:
    app = next((a for a in scan(home or Path.home()) if a.id == item_id), None)
    if undo:
        saved = _backup_dir() / f"{item_id}.json"
        if not saved.is_file():
            return {"ok": False, **refused("Nothing to put back for that app.")}
        name = json.loads(saved.read_text(encoding="utf-8"))["app"]
        return {
            "ok": True,
            **plan_doc(
                f"Give {name} its old access back", [change(f"Restore your overrides for {name}")]
            ),
        }
    if app is None or not app.files:
        return {"ok": False, **refused("That app has no wide file access (any more).")}
    lines = [
        change(f"{app.app_id}: no access to {_say(f)}", group="Flatpak", reversible=True)
        for f in app.files
    ]
    return {"ok": True, **plan_doc(f"Tighten {app.app_id}", lines)}


def apply(item_id: str, home: Path | None = None, *, undo: bool = False) -> dict[str, Any]:
    home = home or Path.home()
    tool = shutil.which("flatpak")
    over_dir = home / ".local/share/flatpak/overrides"
    saved = _backup_dir() / f"{item_id}.json"
    if undo:
        if not saved.is_file():
            return {"ok": False, "error": "Nothing to put back for that app."}
        doc = json.loads(saved.read_text(encoding="utf-8"))
        target = over_dir / doc["app"]
        if doc.get("text") is None:
            target.unlink(missing_ok=True)
        else:
            target.write_text(doc["text"], encoding="utf-8")
        saved.unlink()
        return {"ok": True, "message": f"{doc['app']} has its old access back."}
    app = next((a for a in scan(home) if a.id == item_id), None)
    if app is None or not app.files or not tool:
        return {"ok": False, "error": "That app has no wide file access, or flatpak is missing."}
    current = over_dir / app.app_id
    old = current.read_text(encoding="utf-8") if current.is_file() else None
    _backup_dir().mkdir(parents=True, exist_ok=True)
    saved.write_text(json.dumps({"app": app.app_id, "text": old}), encoding="utf-8")
    argv = [tool, "override", "--user", *(f"--nofilesystem={f}" for f in app.files), app.app_id]
    res = subprocess.run(argv, capture_output=True, text=True, timeout=60, check=False)  # noqa: S603
    if res.returncode != 0:
        return {"ok": False, "error": (res.stderr or res.stdout).strip()[:300]}
    return {"ok": True, "message": f"{app.app_id} can no longer reach those files."}


def tightened() -> list[dict[str, Any]]:
    out = []
    for path in sorted(_backup_dir().glob("*.json")) if _backup_dir().is_dir() else []:
        try:
            out.append({"id": path.stem, "app": json.loads(path.read_text())["app"]})
        except (OSError, ValueError, KeyError):
            continue
    return out


__all__ = ["App", "apply", "plan", "scan", "tightened"]
