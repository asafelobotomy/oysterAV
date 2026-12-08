"""Updates that are waiting, how long the system has gone without one, and known security issues.

On a rolling distro a security fix arrives as an ordinary update, so the useful questions are
"what is waiting", "how long since the last full update" and "is any of it security-sensitive".
``checkupdates`` (pacman-contrib) answers the first without root and without touching the real
package database. Arch's security tracker adds named issues where it has them; it is thinly
maintained, so an empty list there is not proof of safety and the page never says so.

Everything is read-only. The result is cached for an hour (``--refresh`` skips the cache) because
``checkupdates`` and the tracker both use the network.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request

from oyst_core.net_util import https_urlopen, read_limited, require_https
from oyst_core.security_news_fetch import cache_dir

TRACKER_URL = "https://security.archlinux.org/issues/all.json"
CACHE_MAX_AGE = timedelta(hours=1)
TRACKER_MAX_AGE = timedelta(hours=12)
MAX_TRACKER_BYTES = 8 * 1024 * 1024
STALE_DAYS = 7
MAX_LISTED = 40

# Packages where a waiting update is most likely to be a security fix, by what they are. A name
# matches when it equals an entry or starts with it followed by ``-`` (linux, linux-zen, qt6-base).
SENSITIVE: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Kernel and firmware", ("linux", "intel-ucode", "amd-ucode")),
    (
        "Web browser",
        (
            "firefox",
            "chromium",
            "brave",
            "brave-bin",
            "google-chrome",
            "vivaldi",
            "librewolf",
            "zen-browser",
            "thunderbird",
            "webkit2gtk",
            "webkitgtk",
            "qt6-webengine",
            "qt5-webengine",
            "electron",
        ),
    ),
    (
        "System core",
        (
            "glibc",
            "systemd",
            "openssl",
            "gnutls",
            "pam",
            "sudo",
            "polkit",
            "dbus",
            "curl",
            "openssh",
            "libxml2",
            "bubblewrap",
            "flatpak",
            "pacman",
        ),
    ),
    (
        "Desktop",
        (
            "hyprland",
            "quickshell",
            "xdg-desktop-portal",
            "qt6",
            "qt5",
            "kio",
            "kcoreaddons",
            "dolphin",
            "ark",
            "uqportal",
            "okular",
            "pipewire",
            "wireplumber",
            "gnome-keyring",
            "networkmanager",
        ),
    ),
    ("Security tools", ("clamav", "oysterav", "ufw", "firewalld", "rkhunter", "lynis")),
)

_PACMAN_LOG_LINE = re.compile(r"^\[(?P<when>[^\]]+)\] \[PACMAN\] starting full system upgrade")
_UPDATE_LINE = re.compile(r"^(?P<name>\S+) (?P<old>\S+) -> (?P<new>\S+)$")


def sensitive_group(name: str) -> str:
    """The group a package belongs to when an update to it is security-sensitive, else ``""``."""
    for group, names in SENSITIVE:
        if any(name == n or name.startswith(n + "-") for n in names):
            return group
    return ""


def parse_updates(text: str) -> list[dict[str, str]]:
    """``checkupdates`` or ``pacman -Qu`` lines (``name old -> new``); other lines are dropped."""
    out: list[dict[str, str]] = []
    for line in text.splitlines():
        m = _UPDATE_LINE.match(line.strip().replace(" [ignored]", ""))
        if m:
            out.append({**m.groupdict(), "group": sensitive_group(m["name"])})
    return out


def last_full_upgrade(log: Path) -> datetime | None:
    """When pacman last started a full system upgrade, from its log."""
    try:
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in reversed(lines):
        m = _PACMAN_LOG_LINE.match(line)
        if not m:
            continue
        try:
            when = datetime.fromisoformat(m["when"])
        except ValueError:
            continue
        return when if when.tzinfo else when.replace(tzinfo=UTC)
    return None


def _run(argv: list[str], timeout: float) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return proc.returncode, proc.stdout


def pending_updates() -> tuple[list[dict[str, str]] | None, str]:
    """Waiting updates and where the list came from; ``None`` when it couldn't be read.

    ``checkupdates`` exits 2 when nothing is waiting and 1 on failure (no network).
    """
    tool = shutil.which("checkupdates")
    if tool:
        code, out = _run([tool], 120)
        if code in (0, 2):
            return parse_updates(out), "checkupdates"
    pacman = shutil.which("pacman")
    if not pacman:
        return None, ""
    code, out = _run([pacman, "-Qu"], 30)
    # 1 with no output is pacman's "nothing to do".
    if code == 0 or (code == 1 and not out.strip()):
        return parse_updates(out), "pacman"
    return None, ""


def installed_versions() -> dict[str, str]:
    pacman = shutil.which("pacman")
    if not pacman:
        return {}
    code, out = _run([pacman, "-Q"], 30)
    if code != 0:
        return {}
    pairs = (line.split(" ", 1) for line in out.splitlines() if " " in line)
    return {name: version.strip() for name, version in pairs}


def _older(a: str, b: str) -> bool:
    """Whether package version ``a`` is older than ``b`` (pacman's own comparison)."""
    tool = shutil.which("vercmp")
    if not tool:
        return False
    code, out = _run([tool, a, b], 5)
    return code == 0 and out.strip().startswith("-")


def _tracker_cache() -> Path:
    return cache_dir() / "arch_security_tracker.json"


def load_tracker(refresh: bool = False) -> list[dict[str, Any]] | None:
    """Arch's security tracker groups, cached for half a day; a stale copy beats none."""
    path = _tracker_cache()
    cached: list[dict[str, Any]] | None = None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        raw = doc["groups"]
        cached = [g for g in raw if isinstance(g, dict)] if isinstance(raw, list) else None
        fresh = datetime.now(UTC) - datetime.fromisoformat(doc["fetched_at"]) < TRACKER_MAX_AGE
        if cached is not None and fresh and not refresh:
            return cached
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    try:
        require_https(TRACKER_URL, "security tracker")
        req = Request(TRACKER_URL, headers={"User-Agent": "oysterAV/updates-check"})
        with https_urlopen(req, timeout=20) as response:
            groups = json.loads(read_limited(response, MAX_TRACKER_BYTES))
    except (OSError, URLError, ValueError):
        return cached
    if not isinstance(groups, list):
        return cached
    groups = [g for g in groups if isinstance(g, dict)]
    try:
        doc = {"fetched_at": datetime.now(UTC).isoformat(), "groups": groups}
        path.write_text(json.dumps(doc), encoding="utf-8")
    except OSError:
        pass
    return groups


def known_issues(groups: list[dict[str, Any]], installed: dict[str, str]) -> list[dict[str, Any]]:
    """Tracker groups marked Fixed whose fixed version is newer than what is installed.

    Groups with no fix are left out: the tracker keeps many of those long after a fix shipped,
    and a warning nobody can act on teaches people to ignore the card.
    """
    out: list[dict[str, Any]] = []
    for g in groups:
        fixed = g.get("fixed")
        if g.get("status") != "Fixed" or not isinstance(fixed, str) or not fixed:
            continue
        for name in g.get("packages") or []:
            have = installed.get(name) if isinstance(name, str) else None
            if have and _older(have, fixed):
                issues = [str(i) for i in (g.get("issues") or [])][:6]
                out.append(
                    {
                        "package": name,
                        "installed": have,
                        "fixed": fixed,
                        "severity": str(g.get("severity") or "Unknown"),
                        "issues": issues,
                        "group": str(g.get("name") or ""),
                    }
                )
    return out[:MAX_LISTED]


def summarise(
    updates: list[dict[str, str]] | None,
    last: datetime | None,
    issues: list[dict[str, Any]],
    now: datetime,
) -> tuple[str, str]:
    """The card's state (ok, info, warn, unknown) and its one-line summary."""
    days = (now - last).days if last else None
    age = "" if days is None else (" The last full update was today." if days == 0 else "")
    if days:
        age = f" The last full update was {days} day{'s' if days != 1 else ''} ago."
    if issues:
        n = len(issues)
        have = "s have" if n != 1 else " has"
        return (
            "warn",
            f"{n} installed package{have} a known security issue that an update fixes.{age}",
        )
    if updates is None:
        return "unknown", f"The list of waiting updates couldn't be read.{age}"
    if not updates:
        return "ok", f"Everything is up to date.{age}"
    n = len(updates)
    sens = sum(1 for u in updates if u["group"])
    text = f"{n} update{'s are' if n != 1 else ' is'} waiting"
    if sens and n == 1:
        text += " and it is security-sensitive"
    elif sens:
        text += f", {sens} of them security-sensitive"
    if sens and (days is None or days >= STALE_DAYS):
        return "warn", f"{text}.{age}"
    return "info", f"{text}.{age}"


def _result_cache() -> Path:
    return cache_dir() / "updates_check.json"


def assess_updates(
    refresh: bool = False, log: Path = Path("/var/log/pacman.log")
) -> dict[str, Any]:
    """The whole check as one JSON-ready dict. Not Arch (no pacman): ``supported`` is false."""
    now = datetime.now(UTC)
    if not shutil.which("pacman"):
        return {"ok": True, "supported": False, "state": "unknown", "summary": ""}
    if not refresh:
        try:
            doc = json.loads(_result_cache().read_text(encoding="utf-8"))
            if now - datetime.fromisoformat(doc["checked_at"]) < CACHE_MAX_AGE:
                return {**doc, "cached": True}
        except (OSError, ValueError, KeyError, TypeError):
            pass
    updates, source = pending_updates()
    last = last_full_upgrade(log)
    groups = load_tracker(refresh)
    issues = known_issues(groups, installed_versions()) if groups else []
    state, summary = summarise(updates, last, issues, now)
    sensitive = [u for u in (updates or []) if u["group"]]
    doc = {
        "ok": True,
        "supported": True,
        "state": state,
        "summary": summary,
        "pending": None if updates is None else len(updates),
        "sensitive": sensitive[:MAX_LISTED],
        "known_issues": issues,
        "last_full_upgrade": last.isoformat() if last else None,
        "days_since_upgrade": (now - last).days if last else None,
        "source": source,
        "tracker": groups is not None,
        "checked_at": now.isoformat(),
        "cached": False,
    }
    try:
        _result_cache().write_text(json.dumps(doc), encoding="utf-8")
    except OSError:
        pass
    return doc


__all__ = ["assess_updates", "known_issues", "parse_updates", "sensitive_group", "summarise"]
