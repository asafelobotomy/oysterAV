"""How a start-up item is judged: where its program lives and what its command does.

Linux malware stays by adding itself to something that runs at login or boot: an autostart
entry, a user or system service, a timer, cron, a shell start-up file, a preloaded library.
These rules flag the shapes that matter without crying wolf over ordinary set-ups (your own
scripts in ``~/.local/bin`` are normal; a program in ``/tmp`` or a hidden folder is not).
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path

# Places anyone can drop a file; a program that starts from one is suspicious.
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")  # nosec B108 - read-only checks
# Commands that fetch and run code, open shells to the network, or hide what they run.
SUSPICIOUS = (
    (re.compile(r"(curl|wget)\b[^|;&]*\|\s*(ba|z|da)?sh\b"), "downloads and runs a script"),
    (re.compile(r"base64\s+(-d|--decode)"), "decodes hidden data"),
    (re.compile(r"/dev/(tcp|udp)/"), "opens a raw network connection"),
    (re.compile(r"\b(nc|ncat|netcat|socat)\b[^\n]*\s-(e|c)\b"), "connects a shell to the network"),
    (re.compile(r"\bpython[0-9.]*\s+-c\s+[^\n]*\bsocket\b"), "opens a network shell from Python"),
    (re.compile(r"\bmkfifo\b[^\n]*\b(nc|sh)\b"), "builds a network shell"),
    (re.compile(r"chmod\s+\+x\s+(/tmp|/var/tmp|/dev/shm)"), "makes a temp file executable"),
)
PRELOAD = re.compile(r"\b(LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH)\s*=")


@dataclass
class Verdict:
    state: str = "ok"  # ok | info | warn
    reasons: list[str] = field(default_factory=list)

    def add(self, state: str, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)
        order = {"ok": 0, "info": 1, "warn": 2}
        if order[state] > order[self.state]:
            self.state = state


def program_of(command: str) -> str:
    """The program a command line starts (after env assignments, ``env``, ``sh -c``)."""
    try:
        words = shlex.split(command, comments=False, posix=True)
    except ValueError:
        words = command.split()
    while words and ("=" in words[0] and not words[0].startswith("/")):
        words.pop(0)
    if words and Path(words[0]).name == "env":
        words.pop(0)
        while words and (words[0].startswith("-") or "=" in words[0]):
            words.pop(0)
    if not words:
        return ""
    return words[0].lstrip("@-:+!")  # systemd ExecStart prefixes


def hidden_or_temp(path: str, home: Path) -> str:
    """Why a program's location is unusual for something that starts on its own, or ''."""
    if not path.startswith("/"):
        return ""
    try:
        rel = Path(path).relative_to(home)
    except ValueError:
        if path.startswith(TEMP_DIRS):
            return "its program lives in a temporary folder"
        return ""
    parts = rel.parts
    if parts[:1] == (".cache",):
        return "its program lives in a cache folder"
    if parts and parts[-1].startswith("."):
        return "its program is a hidden file"
    inner = parts[2:-1] if parts[:2] == (".local", "share") else parts[1:-1]
    if any(p.startswith(".") for p in inner):
        return "its program sits in a hidden folder"
    if parts[:1] == ("Downloads",):
        return "its program runs straight from Downloads"
    return ""


def judge(
    command: str,
    program: str,
    *,
    home: Path,
    exists: bool | None,
    owned: bool | None,
    shadows: str = "",
    recent: bool = False,
) -> Verdict:
    v = Verdict()
    for pattern, why in SUSPICIOUS:
        if pattern.search(command):
            v.add("warn", f"it {why}")
    if PRELOAD.search(command):
        v.add("warn", "it forces a library into other programs (LD_PRELOAD)")
    where = hidden_or_temp(program, home)
    if where:
        v.add("warn", where)
    if shadows:
        v.add("warn", f"it replaces the installed {shadows}")
    if exists is False and program.startswith("/"):
        v.add("info", "its program is missing, so it does nothing")
    if owned is False and program.startswith("/") and not program.startswith(str(home)):
        v.add("info", "its program doesn't come from any installed package")
    if recent:
        v.add("info", "added in the last 3 days")
    return v


__all__ = ["Verdict", "hidden_or_temp", "judge", "program_of"]
