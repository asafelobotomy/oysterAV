"""Everything that starts on its own at login or boot, read without a password.

One cheap snapshot (a few hundred small files at most): autostart entries, user and system
services and timers, environment files, shell start-up files, cron, preloaded libraries,
udev ``RUN`` rules and SSH keys. Each item is judged by ``startup_rules``; ownership comes
from one batched ``pacman -Qqo`` call. Items in your own folders can be switched off
(``startup_fix``); system ones are reported with how to remove them.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from oyst_core.startup_rules import PRELOAD, SUSPICIOUS, judge, program_of

RECENT_S = 3 * 86400
_EXEC = re.compile(r"^\s*(Exec|ExecStart|ExecStartPre|ExecStartPost|ExecStop)\s*=\s*(.+)$")
_SHELL_FILES: tuple[str, ...] = (
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
)
_SHELL_FILES += (".zshenv", ".xprofile", ".xinitrc", ".config/fish/config.fish")
MAX_FILES = 2000


@dataclass
class Item:
    id: str
    kind: str
    scope: str  # "you" (can be switched off here) | "system"
    source: str
    name: str
    command: str
    program: str
    state: str = "ok"
    reasons: list[str] = field(default_factory=list)
    can_disable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def item_id(source: str, command: str) -> str:
    return hashlib.sha256(f"{source}\0{command}".encode()).hexdigest()[:12]


def _read(path: Path, limit: int = 256 * 1024) -> str:
    try:
        with path.open("rb") as fh:
            return fh.read(limit).decode(errors="replace")
    except OSError:
        return ""


def _files(folder: Path, patterns: tuple[str, ...]) -> list[Path]:
    out: list[Path] = []
    for pattern in patterns:
        try:
            out.extend(p for p in sorted(folder.glob(pattern)) if p.is_file())
        except OSError:
            continue
    return out[:MAX_FILES]


def _desktop(path: Path) -> list[str]:
    text = _read(path)
    if re.search(r"^\s*Hidden\s*=\s*true", text, re.M | re.I):
        return []
    if re.search(r"^\s*X-GNOME-Autostart-enabled\s*=\s*false", text, re.M | re.I):
        return []
    return [m.group(2).strip() for m in map(_EXEC.match, text.splitlines()) if m]


def _display_name(kind: str, source: Path) -> str:
    """The app's own name and its file: malware picks a harmless Name=, so show both."""
    if kind == "cron":
        return "crontab"
    if kind == "autostart":
        m = re.search(r"^\s*Name\s*=\s*(.+)$", _read(source), re.M)
        if m and m.group(1).strip() != source.stem:
            return f"{m.group(1).strip()[:60]} ({source.name})"
    return source.stem


def _unit(path: Path) -> list[str]:
    return [m.group(2).strip() for m in map(_EXEC.match, _read(path).splitlines()) if m]


def _flagged_lines(path: Path) -> list[str]:
    """Lines of a shell or environment file that match a suspicious shape."""
    hits = []
    for line in _read(path).splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if PRELOAD.search(text) or any(p.search(text) for p, _ in SUSPICIOUS):
            hits.append(text[:300])
    return hits[:20]


def collect_raw(home: Path, root: Path = Path("/")) -> list[tuple[str, str, Path, str]]:
    """(kind, scope, source, command) for every start-up entry found."""
    rows: list[tuple[str, str, Path, str]] = []
    cfg = home / ".config"
    for p in _files(cfg / "autostart", ("*.desktop",)):
        rows += [("autostart", "you", p, c) for c in _desktop(p)]
    for p in _files(cfg / "systemd/user", ("*.service", "*.timer", "*.d/*.conf")):
        if not p.is_symlink():
            rows += [("user service", "you", p, c) for c in _unit(p)]
    for p in _files(cfg / "environment.d", ("*.conf",)) + [home / ".pam_environment"]:
        rows += [("environment", "you", p, c) for c in _flagged_lines(p)]
    for rel in _SHELL_FILES:
        rows += [("shell start-up", "you", home / rel, c) for c in _flagged_lines(home / rel)]
    rows += [("cron", "you", Path("crontab"), c) for c in _user_crontab()]
    etc = root / "etc"
    for p in _files(etc / "xdg/autostart", ("*.desktop",)):
        rows += [("autostart", "system", p, c) for c in _desktop(p)]
    for folder in (etc / "systemd/system", etc / "systemd/user"):
        for p in _files(folder, ("*.service", "*.timer")):
            if not p.is_symlink():
                rows += [("system service", "system", p, c) for c in _unit(p)]
    for p in _files(etc / "profile.d", ("*.sh",)) + [etc / "environment"]:
        rows += [("shell start-up", "system", p, c) for c in _flagged_lines(p)]
    for p in _files(etc / "cron.d", ("*",)):
        rows += [("cron", "system", p, c) for c in _cron_lines(p)]
    for p in _files(etc / "udev/rules.d", ("*.rules",)):
        for line in _read(p).splitlines():
            m = re.search(r'RUN\+?=\s*"([^"]+)"', line)
            if m and not line.lstrip().startswith("#"):
                rows.append(("device rule", "system", p, m.group(1)))
    preload = etc / "ld.so.preload"
    for line in _read(preload).splitlines():
        if line.strip() and not line.strip().startswith("#"):
            rows.append(("preloaded library", "system", preload, f"LD_PRELOAD={line.strip()}"))
    keys = home / ".ssh/authorized_keys"
    count = sum(1 for ln in _read(keys).splitlines() if ln.strip() and not ln.startswith("#"))
    if count:
        rows.append(("ssh keys", "you", keys, f"{count} key(s) can log in as you over SSH"))
    return rows


def _cron_lines(path: Path) -> list[str]:
    out = []
    for line in _read(path).splitlines():
        text = line.strip()
        if text and not text.startswith("#") and not re.match(r"^[A-Z_]+=", text):
            out.append(" ".join(text.split()[6:]) or text)
    return out[:50]


def _user_crontab() -> list[str]:
    tool = shutil.which("crontab")
    if not tool:
        return []
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv
            [tool, "-l"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    return [" ".join(ln.split()[5:]) or ln for ln in lines if not ln.startswith("#")][:50]


def unowned(paths: list[str]) -> set[str] | None:
    """Paths no installed package owns (one ``pacman -Qqo`` call); None = can't tell."""
    tool = shutil.which("pacman")
    files = sorted({p for p in paths if p.startswith("/") and os.path.exists(p)})
    if not tool or not files:
        return None if not tool else set()
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv, paths after --
            [tool, "-Qqo", "--", *files], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {f for f in files if f"No package owns {f}" in res.stderr}


def _shadows(kind: str, source: Path, root: Path) -> str:
    if kind == "user service" and source.suffix in (".service", ".timer"):
        for d in ("usr/lib/systemd/user", "etc/systemd/user"):
            if (root / d / source.name).exists():
                return f"service {source.name}"
    return ""


def snapshot(home: Path | None = None, root: Path = Path("/")) -> list[Item]:
    home = home or Path.home()
    raw = collect_raw(home, root)
    programs = {c: program_of(c) for _, _, _, c in raw}
    lookup = [str(s) for _, _, s, _ in raw] + [p for p in programs.values() if p]
    not_owned = unowned(lookup)
    now = time.time()
    items: list[Item] = []
    for kind, scope, source, command in raw:
        prog = programs[command] if kind != "ssh keys" else ""
        try:
            recent = now - source.stat().st_mtime < RECENT_S
        except OSError:
            recent = False
        owned = None if not_owned is None or not prog else prog not in not_owned
        verdict = judge(
            command,
            prog,
            home=home,
            exists=os.path.exists(prog) if prog.startswith("/") else None,
            owned=owned,
            shadows=_shadows(kind, source, root),
            recent=recent,
        )
        if scope == "system" and not_owned is not None and str(source) in not_owned:
            verdict.add("info", "added by hand or by a script, not by a package")
        disable = scope == "you" and kind in ("autostart", "user service")
        name = _display_name(kind, source)
        items.append(
            Item(
                id=item_id(str(source), command),
                kind=kind,
                scope=scope,
                source=str(source),
                name=name,
                command=command[:400],
                program=prog,
                state=verdict.state,
                reasons=verdict.reasons,
                can_disable=disable,
            )
        )
    return items


__all__ = ["Item", "collect_raw", "item_id", "snapshot", "unowned"]
