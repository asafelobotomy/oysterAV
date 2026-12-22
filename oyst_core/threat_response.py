"""What oysterAV does by itself about a threat, and what it leaves to the person.

Only a *confirmed* threat is acted on without asking: known malware by name (finding_grade.
is_confirmed). Its programs are stopped and the file goes to quarantine, which can be undone.
Everything that is a judgement call is left where it is and told with choices instead:

- a rule of thumb matched (heuristic, community or YARA rule);
- one signature hits many files at once, which is what a bad signature update looks like;
- the file holds other things of yours (a mailbox, a disk image, a database), so moving it
  would take those too;
- the file belongs to the system: its package has to be reinstalled.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import alerts
from oyst_core.audit import SecurityAudit
from oyst_core.finding_grade import is_confirmed
from oyst_core.finding_status import FILE_PACKS, finding_is_open
from oyst_core.models import Finding
from oyst_core.quarantine_meta import found_context
from oyst_core.threat_procs import file_id, stop_running

_logger = logging.getLogger(__name__)

# One signature on more files than this in one scan is held: real infections on a desktop are a
# file or two, while a bad signature hit 88 harmless files at once (December 2026).
MANY_FILES = 15
BIG_FILE = 1024**3
_HOLDS_OTHERS = (
    (".qcow2", ".vdi", ".vmdk", ".vhd", ".vhdx", ".img", ".raw"),
    (".mbox", ".pst", ".ost"),
    (".sqlite", ".sqlite3", ".db"),
)
_MAIL_FOLDERS = frozenset({".thunderbird", ".mozilla-thunderbird", "Maildir", "ImapMail", "Mail"})
_HEADERS = (b"SQLite format 3\0", b"QFI\xfb", b"From ", b"KDMV")

HELD_MANY = (
    "The same rule matched {n} files at once, which usually means the rule is wrong, "
    "so oysterAV left them where they are"
)
HELD_CONTAINER = (
    "This file holds other things of yours (a mailbox, database or disk image), "
    "so oysterAV left it where it is"
)
HELD_SYSTEM = "This is a system file, so oysterAV left it: reinstall its package"
HELD_OFF = "Automatic quarantine is off, so oysterAV left it where it is"


def named_like_a_container(path: str) -> bool:
    file = Path(path)
    ends = tuple(end for group in _HOLDS_OTHERS for end in group)
    return file.name.lower().endswith(ends) or bool(_MAIL_FOLDERS & set(file.parts[:-1]))


def looks_like_a_container(head: bytes) -> bool:
    return head.startswith(_HEADERS)


def holds_other_things(path: str) -> bool:
    """True when quarantining ``path`` would take the person's own data with it."""
    if named_like_a_container(path):
        return True
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        return os.fstat(fd).st_size > BIG_FILE or looks_like_a_container(os.read(fd, 16))
    except OSError:
        return False
    finally:
        os.close(fd)


def why_hold(path: str) -> str:
    """Why a confirmed threat stays where it is, or "" when oysterAV may move it."""
    from oyst_core.quarantine_guards import quarantine_refuse_reason

    if quarantine_refuse_reason(path):
        return HELD_SYSTEM
    return HELD_CONTAINER if holds_other_things(path) else ""


def _open_vault() -> Any:
    from oyst_core.quarantine import QuarantineVault
    from oyst_core.vaults import open_vault

    return open_vault(QuarantineVault)


def move_away(vault: Any, path: str, threat: str, context: dict[str, str]) -> tuple[Any, int]:
    """(quarantine entry, programs stopped). Never asks for a password."""
    stopped = len(stop_running(file_id(path), uid=os.getuid()))
    extra = {"unattended": True} if getattr(vault, "system", False) else {}
    entry = vault.add(path, threat, context=context, **extra)
    return entry, stopped


def _just_taken(vault: Any, finding: Finding) -> Any:
    """The entry real-time protection made for this file while the scan was running."""
    try:
        since = datetime.now() - timedelta(hours=6)
        for entry in vault.list_entries():
            if entry.original_path == finding.path:
                if entry.quarantined_at.replace(tzinfo=None) > since:
                    return entry
    except (OSError, ValueError, RuntimeError):
        pass
    return None


def respond(
    findings: Iterable[Finding],
    *,
    job_id: str = "",
    act: bool = True,
    unattended: bool = False,
    source: str = "scan",
    vault_factory: Callable[[], Any] = _open_vault,
) -> list[dict[str, Any]]:
    """Act on the confirmed threats in graded ``findings`` and record what to tell the person.

    ``act`` False (automatic quarantine is off) only tells. ``unattended`` says nobody is
    watching this scan, so doubtful matches are told too. Findings are updated in place.
    """
    found = list(findings)
    sure = [f for f in found if is_confirmed(f)]
    told: list[dict[str, Any]] = []
    vault: Any = None

    def tell(kind: str, finding: Finding, **extra: Any) -> None:
        told.append(
            alerts.make(
                kind,
                path=finding.path,
                threat=finding.threat_name,
                source=source,
                run=job_id,
                pack=finding.pack,
                **extra,
            )
        )

    per_rule = Counter(name for name, _ in {(f.threat_name, f.path) for f in sure})
    done: dict[str, Any] = {}
    for finding in sure:
        if finding.path in done:  # a second scanner named the same file
            finding.quarantined = True
            continue
        try:
            if not os.path.lexists(finding.path):
                vault = vault or vault_factory()
                if (entry := _just_taken(vault, finding)) is not None:
                    finding.quarantined = True
                    done[finding.path] = entry
                continue
            why = "" if act else HELD_OFF
            if per_rule[finding.threat_name] > MANY_FILES:
                why = HELD_MANY.format(n=per_rule[finding.threat_name])
            why = why_hold(finding.path) or why
            if why:
                finding.note = f"{why}. {finding.note}"
                tell(alerts.HELD, finding, why=why)
                continue
            vault = vault or vault_factory()
            context = found_context(finding.pack, job_id, source)
            entry, stopped = move_away(vault, finding.path, finding.threat_name, context)
        except (OSError, ValueError, RuntimeError) as exc:
            why = str(exc) or "the file could not be moved"
            _logger.error("[OYSTERAV-013] a confirmed threat could not be quarantined: %s", why)
            SecurityAudit().log(
                "quarantine.failed",
                finding.path,
                success=False,
                data={"reason": why, "threat": finding.threat_name},
            )
            finding.note = f"Couldn't be moved to quarantine: {why}. {finding.note}"
            tell(alerts.FAILED, finding, why=why)
            continue
        finding.quarantined = True
        done[finding.path] = entry
        tell(alerts.QUARANTINED, finding, entry=entry.id, stopped=stopped)
    if unattended:
        for finding in found:
            doubtful = finding.pack in FILE_PACKS and finding not in sure
            if doubtful and finding_is_open(finding) and finding.severity.value != "low":
                tell(alerts.SUSPICIOUS, finding)
    try:
        alerts.add(told)
    except OSError as exc:
        _logger.warning("[OYSTERAV-014] a threat alert could not be recorded: %s", exc)
    return told


__all__ = [
    "holds_other_things",
    "looks_like_a_container",
    "move_away",
    "named_like_a_container",
    "respond",
    "why_hold",
]
