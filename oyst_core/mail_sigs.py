"""Signatures written for mail filters, kept away from file scans.

Sanesecurity's phishing, spam, scam and "Foxhole" attachment rules (and Porcupine's) are made
for scanning email: they match phishing links in text and zip files whose member names look
like attachments. On a disk they flag browser block lists, saved chats that quote a phishing
mail, compiler caches and extension packages, so a home scan with them quarantined dozens of
harmless files. oysterAV doesn't download them (fangfrisch ``url_<stem> = disabled``), removes
copies left by older versions, and drops any finding they still produce.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterable
from pathlib import Path

# fangfrisch option stem -> file name, for the sanesecurity section.
MAIL_ONLY_SANESECURITY: dict[str, str] = {
    "blurl": "blurl.ndb",
    "bofhland_cracked_url": "bofhland_cracked_URL.ndb",
    "bofhland_malware_url": "bofhland_malware_URL.ndb",
    "bofhland_phishing_url": "bofhland_phishing_URL.ndb",
    "foxhole_filename": "foxhole_filename.cdb",
    "foxhole_generic": "foxhole_generic.cdb",
    "foxhole_js_cdb": "foxhole_js.cdb",
    "foxhole_js_ndb": "foxhole_js.ndb",
    "junk": "junk.ndb",
    "jurlbl": "jurlbl.ndb",
    "jurlbla": "jurlbla.ndb",
    "lott": "lott.ndb",
    "phish": "phish.ndb",
    "phishtank": "phishtank.ndb",
    "porcupine": "porcupine.ndb",
    "scam": "scam.ndb",
    "spamattach": "spamattach.hdb",
    "spamimg": "spamimg.hdb",
    "spear": "spear.ndb",
    "spearl": "spearl.ndb",
    "winnow_extended_malware_links": "winnow_extended_malware_links.ndb",
    "winnow_malware_links": "winnow_malware_links.ndb",
    "winnow_phish_complete_url": "winnow_phish_complete_url.ndb",
    "winnow_spam_complete": "winnow_spam_complete.ndb",
}

# Threat-name families those files use (ClamAV appends ".UNOFFICIAL").
MAIL_ONLY_PREFIXES: tuple[str, ...] = (
    "Sanesecurity.Foxhole.",
    "Sanesecurity.Phishing.",
    "Sanesecurity.Junk.",
    "Sanesecurity.Jurlbl.",
    "Sanesecurity.Lott.",
    "Sanesecurity.Spam",
    "Sanesecurity.Scam",
    "Sanesecurity.Stk.",
    "Sanesecurity.Casino.",
    "Sanesecurity.Blurl.",
    "Porcupine.",
    "phishtank.",
    "winnow.phish",
    "winnow.Phish",
    "winnow.spam",
    "Bofhland.Phishing.",
    "Bofhland.Cracked.",
)


def is_mail_only(threat_name: str | None) -> bool:
    """True for a signature made for mail filters (not for files on disk)."""
    return bool(threat_name) and str(threat_name).strip().startswith(MAIL_ONLY_PREFIXES)


def drop_mail_only[F](findings: Iterable[F]) -> list[F]:
    """Findings without those from mail-filter signatures."""
    return [f for f in findings if not is_mail_only(getattr(f, "threat_name", None))]


def fangfrisch_disabled_lines() -> list[str]:
    return [f"url_{stem} = disabled" for stem in sorted(MAIL_ONLY_SANESECURITY)]


def remove_mail_only_files(db_dir: Path) -> list[str]:
    """Delete mail-only signature files an older oysterAV downloaded; return their names."""
    removed: list[str] = []
    for name in sorted(MAIL_ONLY_SANESECURITY.values()):
        target = db_dir / name
        with contextlib.suppress(OSError):
            if target.is_file() and not target.is_symlink():
                target.unlink()
                removed.append(name)
    return removed


__all__ = [
    "MAIL_ONLY_PREFIXES",
    "MAIL_ONLY_SANESECURITY",
    "drop_mail_only",
    "fangfrisch_disabled_lines",
    "is_mail_only",
    "remove_mail_only_files",
]
