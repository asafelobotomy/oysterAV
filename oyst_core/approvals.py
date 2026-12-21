"""System findings the owner approved as not a threat, remembered until something changes.

Files a virus scanner flagged are approved by SHA-256 in quarantine_allow.py. This list is for
the rest (rkhunter, chkrootkit, unhide, Lynis), which report a state of the system rather than a
file's content. An approval holds for the same finding about the same file, and stops applying
as soon as the file changes. Things that happen once (an account added, a group changed) are
settled for that scan only, so the same change later is reported again.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core.audit import SecurityAudit
from oyst_core.config import data_dir
from oyst_core.finding_status import THREAT_SEVERITIES
from oyst_core.models import Finding
from oyst_core.quarantine_allow import file_sha256

MAX_ROWS = 500
_ONE_TIME = (
    "has been added to",
    "has been removed from",
    "in the group file",
    "in the passwd file",
)
APPROVED_NOTE = "You approved this on {day}. oysterAV asks again if it changes."


def _path() -> Path:
    return data_dir() / "approved.json"


def finding_ref(finding: Mapping[str, Any]) -> str:
    """A short name for a finding that stays the same from one scan to the next."""
    parts = [str(finding.get(k) or "") for k in ("pack", "threat_name", "path", "message")]
    if parts[0] == "rkhunter" and not parts[2].startswith("/"):
        parts.append(str(finding.get("raw_line") or ""))  # what was found, listed under it
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:12]


def file_state(path: str) -> str:
    """What the file is now: its content, or its size and times when only root can read it."""
    if not path.startswith("/"):
        return ""
    sha = file_sha256(path)
    if sha:
        return f"sha256:{sha}"
    try:
        st = os.lstat(path)
    except OSError:
        return "gone"
    return f"stat:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"


def keeps(finding: Mapping[str, Any]) -> bool:
    """Whether approving this finding also covers later scans."""
    text = f"{finding.get('message') or ''}\n{finding.get('raw_line') or ''}"
    if any(words in text for words in _ONE_TIME):
        return False
    threat = str(finding.get("severity") or "") in THREAT_SEVERITIES
    return not threat or str(finding.get("path") or "").startswith("/")


def list_approved() -> list[dict[str, Any]]:
    try:
        rows = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return (
        [r for r in rows if isinstance(r, dict) and r.get("ref")] if isinstance(rows, list) else []
    )


def _save(rows: list[dict[str, Any]]) -> None:
    target = _path()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(rows[:MAX_ROWS], indent=1) + "\n")
    os.replace(tmp, target)


def remember(finding: Mapping[str, Any]) -> bool:
    """Approve a finding for later scans too; False when it only happens once."""
    if not keeps(finding):
        return False
    ref = finding_ref(finding)
    path = str(finding.get("path") or "")
    row = {
        "ref": ref,
        "title": str(finding.get("message") or finding.get("threat_name") or "")[:300],
        "path": path,
        "state": file_state(path),
        "approved_at": datetime.now().isoformat(timespec="seconds"),
    }
    _save([row, *(r for r in list_approved() if r["ref"] != ref)])
    SecurityAudit().log("finding.approve", path or ref, success=True, data={"title": row["title"]})
    return True


def forget(ref: str) -> bool:
    rows = list_approved()
    kept = [r for r in rows if r["ref"] != ref]
    if len(kept) == len(rows):
        return False
    _save(kept)
    SecurityAudit().log("finding.unapprove", ref, success=True)
    return True


def apply_approvals(findings: list[Finding]) -> None:
    """Name every finding, and mark those the owner approved unless the file changed since."""
    rows = {r["ref"]: r for r in list_approved()}
    for finding in findings:
        finding.ref = finding_ref(finding.model_dump(mode="json"))
        row = rows.get(finding.ref)
        if row is None or file_state(finding.path) != row.get("state"):
            continue
        finding.resolved = True
        finding.note = APPROVED_NOTE.format(day=str(row.get("approved_at") or "")[:10])


__all__ = [
    "apply_approvals",
    "file_state",
    "finding_ref",
    "forget",
    "keeps",
    "list_approved",
    "remember",
]
