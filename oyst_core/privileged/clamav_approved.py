"""Approved files in ClamAV's own terms, so real-time protection lets them be opened again.

oysterAV skips approved files when a scanner names them, but clamonacc blocks a file before
anyone can ask. ClamAV reads exact-file exceptions from ``*.sfp`` in its database folder
(``SHA-256:size:name:level``), so root keeps one there with what an administrator approved.
"""

from __future__ import annotations

import contextlib
import subprocess
from pathlib import Path
from typing import Any

from oyst_core.privileged.safe_write import write_text_nofollow
from oyst_core.quarantine_allow import valid_sha

DB_DIR = Path("/var/lib/clamav")
NAME = "oysterav-approved.sfp"
# "*" for the size needs signature level 73 (ClamAV 0.99).
_LINE = "{sha}:*:oysterAV.Approved:73\n"
_RELOAD = ("/usr/bin/clamdscan", "--reload")


def sync(rows: list[dict[str, Any]]) -> None:
    """Best effort: an approval holds in oysterAV even when ClamAV can't be told."""
    if not DB_DIR.is_dir():
        return
    text = "".join(
        _LINE.format(sha=r["sha256"]) for r in rows if valid_sha(str(r.get("sha256") or ""))
    )
    path = DB_DIR / NAME
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        if text:
            write_text_nofollow(path, text, mode=0o644)
        elif path.is_file() and not path.is_symlink():
            path.unlink()
        else:
            return
        if Path(_RELOAD[0]).is_file():
            subprocess.run(_RELOAD, capture_output=True, timeout=30, check=False)


__all__ = ["sync"]
