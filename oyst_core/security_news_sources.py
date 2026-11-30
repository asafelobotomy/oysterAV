"""Security news source catalog and severity rules (no network I/O)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

DEFAULT_SOURCE_IDS: tuple[str, ...] = (
    "arch",
    "ubuntu",
    "debian",
    "fedora",
    "opensuse",
    "oss-security",
)

OS_RELEASE = Path("/etc/os-release")
# os-release ID / ID_LIKE token → the feed that covers that system.
_DISTRO_FEEDS: dict[str, str] = {
    "arch": "arch",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "gentoo": "gentoo",
    "fedora": "fedora",
    "rhel": "fedora",
    "centos": "fedora",
    "opensuse": "opensuse",
    "suse": "opensuse",
    "sles": "opensuse",
}


def default_source_ids() -> list[str]:
    """This system's own advisory feed; every default feed when the system is unknown.

    A ticker full of other distributions' advisories is noise, so a fresh install follows only
    the feed that matches ``/etc/os-release`` (``ID`` first, then ``ID_LIKE``).
    """
    try:
        text = OS_RELEASE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return list(DEFAULT_SOURCE_IDS)
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip().strip("\"'").lower()
    tokens = [fields.get("ID", ""), *fields.get("ID_LIKE", "").split()]
    for token in tokens:
        feed = _DISTRO_FEEDS.get(token.split("-")[0])
        if feed == "arch":
            # Arch has published almost no advisories since 2025, so its feed alone leaves
            # the ticker empty; oss-security carries the disclosures a rolling release needs.
            return ["arch", "oss-security"]
        if feed:
            return [feed]
    return list(DEFAULT_SOURCE_IDS)


# Allowed ticker freshness windows (Settings + config).
ALLOWED_MAX_AGE_DAYS: tuple[int, ...] = (7, 14, 30)
DEFAULT_MAX_AGE_DAYS: int = 14

# CISA RSS retired May 2025 — do not add.
# Official / well-known open feeds only (fixed URLs; no user-supplied URLs).


@dataclass(frozen=True)
class NewsSource:
    id: str
    label: str
    url: str


NEWS_SOURCES: dict[str, NewsSource] = {
    "arch": NewsSource(
        "arch",
        "Arch",
        "https://security.archlinux.org/advisory/feed.atom",
    ),
    "ubuntu": NewsSource(
        "ubuntu",
        "Ubuntu",
        "https://ubuntu.com/security/notices/rss.xml",
    ),
    "debian": NewsSource(
        "debian",
        "Debian",
        "https://www.debian.org/security/dsa.rdf",
    ),
    "gentoo": NewsSource(
        "gentoo",
        "Gentoo",
        "https://security.gentoo.org/glsa/feed.rss",
    ),
    "fedora": NewsSource(
        "fedora",
        "Fedora",
        "https://bodhi.fedoraproject.org/rss/updates/?type=security",
    ),
    "opensuse": NewsSource(
        "opensuse",
        "openSUSE",
        "https://lists.opensuse.org/archives/list/security-announce@lists.opensuse.org/feed/",
    ),
    "oss-security": NewsSource(
        "oss-security",
        "oss-security",
        "https://seclists.org/rss/oss-sec.rss",
    ),
}

# Higher score wins. First matching tier applies (ordered critical → low).
SEVERITY_RULES: tuple[tuple[int, str, tuple[str, ...]], ...] = (
    (
        95,
        "critical",
        (
            "critical",
            "urgent",
            "remote code",
            "rce",
            "arbitrary code execution",
            "arbitrary code",
            "arbitrary command",
            "command execution",
            "privilege escalation",
            "code execution",
        ),
    ),
    (
        75,
        "high",
        (
            "important",
            "high",
            "unauthenticated",
            "remote ",
            " remotely",
        ),
    ),
    (
        45,
        "medium",
        (
            "moderate",
            "medium",
            "denial of service",
            " denial-of-service",
            " dos",
            "dos:",
            "vulnerability",
            "vulnerabilities",
            "multiple issues",
            "multiple vulnerabilities",
        ),
    ),
    (
        15,
        "low",
        (
            "low",
            "local ",
            "information disclosure",
            "information leak",
        ),
    ),
)


def normalize_source_ids(raw: Sequence[str] | None) -> list[str]:
    """Return valid unique source ids in catalog order; empty → defaults."""
    if not raw:
        return default_source_ids()
    seen: set[str] = set()
    ordered: list[str] = []
    for token in raw:
        sid = str(token).strip().lower()
        if sid not in NEWS_SOURCES or sid in seen:
            continue
        seen.add(sid)
        ordered.append(sid)
    if not ordered:
        return default_source_ids()
    # Preserve NEWS_SOURCES catalog order for stable cache fingerprints.
    return [sid for sid in NEWS_SOURCES if sid in seen]


def normalize_max_age_days(raw: object) -> int:
    """Return 7|14|30; invalid / missing → DEFAULT_MAX_AGE_DAYS (14)."""
    if isinstance(raw, bool):
        return DEFAULT_MAX_AGE_DAYS
    if isinstance(raw, int):
        days = raw
    elif isinstance(raw, str):
        try:
            days = int(raw.strip())
        except ValueError:
            return DEFAULT_MAX_AGE_DAYS
    else:
        return DEFAULT_MAX_AGE_DAYS
    if days in ALLOWED_MAX_AGE_DAYS:
        return days
    return DEFAULT_MAX_AGE_DAYS
