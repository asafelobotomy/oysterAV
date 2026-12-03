"""Check a quarantined file against today's signatures before it is restored.

Signatures change: a false positive is often fixed within days, and a real
threat stays detected. The file is opened into a private folder inside the
vault (0700, the copy 0600 and never executable), scanned once with clamscan,
and removed again whatever happens.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

RESCAN_DIR = ".rescan"
RESCAN_TIMEOUT_SEC = 300


def _clamscan_argv(target: Path) -> list[str] | None:
    from oyst_core.packs.base import resolve_pack_binary
    from oyst_core.runtime.bundles.clamav import clamscan_database_args

    bin_path, _source = resolve_pack_binary("clamav", "clamscan")
    if not bin_path:
        return None
    return [bin_path, "--no-summary", "--stdout", *clamscan_database_args(), str(target)]


def _threat_from(stdout: str) -> str:
    for line in stdout.splitlines():
        if line.rstrip().endswith(" FOUND") and ": " in line:
            return line.rsplit(": ", 1)[1].removesuffix(" FOUND").strip()
    return "unknown threat"


def rescan_chunks(vault_dir: Path, chunks: Iterable[bytes]) -> dict[str, Any]:
    """Scan plaintext ``chunks``. Returns {checked, threat, note}.

    ``checked`` is False when no scanner could give an answer; the caller
    decides whether an unchecked restore may go ahead.
    """
    folder = vault_dir / RESCAN_DIR
    folder.mkdir(mode=0o700, exist_ok=True)
    folder.chmod(0o700)
    target = folder / f"{uuid.uuid4().hex}.tmp"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags, 0o600)
        try:
            for chunk in chunks:
                view = memoryview(chunk)
                while view:
                    view = view[os.write(fd, view) :]
        finally:
            os.close(fd)
        argv = _clamscan_argv(target)
        if argv is None:
            return {"checked": False, "threat": "", "note": "ClamAV is not installed"}
        try:
            done = subprocess.run(  # noqa: S603 - fixed argv, resolved binary
                argv,
                capture_output=True,
                text=True,
                timeout=RESCAN_TIMEOUT_SEC,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"checked": False, "threat": "", "note": f"the check did not finish: {exc}"}
        if done.returncode == 0:
            return {"checked": True, "threat": "", "note": "clean with today's signatures"}
        if done.returncode == 1:
            return {"checked": True, "threat": _threat_from(done.stdout), "note": "still detected"}
        detail = (done.stderr or done.stdout).strip().splitlines()
        return {
            "checked": False,
            "threat": "",
            "note": (detail[-1] if detail else f"clamscan exit {done.returncode}")[:200],
        }
    finally:
        with contextlib.suppress(OSError):
            target.unlink()
        with contextlib.suppress(OSError):
            folder.rmdir()
