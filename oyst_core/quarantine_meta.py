"""Quarantine entry metadata: what the file was and how it was found.

Restore never widens access: setuid/setgid/sticky, group/other write and every
execute bit are dropped (mask 0o644), so a restored file cannot be run until
its owner says so. Legacy or tampered metadata falls back to 0600. Ownership
is recorded for display only; restore runs unprivileged. Only ``user.*``
extended attributes are put back: ``security.*`` (file capabilities, SELinux
labels) and ``trusted.*`` are recorded but never restored.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import json
import os
import sqlite3
import stat
from typing import Any

RESTORE_MODE_MASK = 0o644
MAX_XATTRS = 32
MAX_XATTR_BYTES = 4096
LEGACY_RESTORE_MODE = 0o600


def _read_xattrs(fd: int) -> dict[str, str]:
    """Extended attributes of an open file, base64 values; bounded and best effort."""
    out: dict[str, str] = {}
    try:
        names = os.listxattr(fd)
    except (OSError, AttributeError):
        return out
    for name in sorted(names)[:MAX_XATTRS]:
        try:
            value = os.getxattr(fd, name)
        except OSError:
            continue
        if len(value) <= MAX_XATTR_BYTES:
            out[name] = base64.b64encode(value).decode("ascii")
    return out


def capture_metadata(
    st: os.stat_result,
    *,
    fd: int | None = None,
    context: dict[str, Any] | None = None,
) -> str:
    """JSON metadata from the fstat of the (no-follow) opened source file.

    ``context`` carries what found the file (pack, scan job, engine version).
    """
    data: dict[str, Any] = {
        "mode": stat.S_IMODE(st.st_mode),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "size": st.st_size,
        "mtime": st.st_mtime,
    }
    if fd is not None:
        xattrs = _read_xattrs(fd)
        if xattrs:
            data["xattrs"] = xattrs
    for key in ("pack", "job_id", "engine", "found_by"):
        value = (context or {}).get(key)
        if isinstance(value, str) and value:
            data[key] = value[:200]
    return json.dumps(data)


def parse_metadata(raw: object) -> dict[str, Any]:
    if not raw or not isinstance(raw, str):
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def read_metadata(conn: sqlite3.Connection, entry_id: int) -> dict[str, Any]:
    row = conn.execute("SELECT metadata FROM entries WHERE id = ?", (entry_id,)).fetchone()
    return parse_metadata(row[0] if row else None)


def restore_mode(meta: dict[str, Any], *, keep_exec: bool = False) -> int:
    """``keep_exec`` leaves the execute bits a program had (never setuid/setgid): only for a
    file whose rule was withdrawn and that today's signatures find clean."""
    mode = meta.get("mode")
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o7777:
        return LEGACY_RESTORE_MODE
    mask = RESTORE_MODE_MASK | (0o111 if keep_exec else 0)
    # Owner must keep read/write so the user can manage the restored file.
    return (mode & mask) | 0o600


def apply_restored_metadata(dest_fd: int, meta: dict[str, Any], *, keep_exec: bool = False) -> None:
    """chmod (masked), user xattrs and mtime on the freshly written restore fd."""
    os.fchmod(dest_fd, restore_mode(meta, keep_exec=keep_exec))
    mtime = meta.get("mtime")
    if isinstance(mtime, (int, float)) and not isinstance(mtime, bool) and mtime >= 0:
        with contextlib.suppress(OSError, OverflowError, ValueError):
            os.utime(dest_fd, (mtime, mtime))
    xattrs = meta.get("xattrs")
    if isinstance(xattrs, dict):
        for name, encoded in list(xattrs.items())[:MAX_XATTRS]:
            if not isinstance(name, str) or not name.startswith("user."):
                continue
            with contextlib.suppress(OSError, ValueError, TypeError, AttributeError):
                os.setxattr(dest_fd, name, base64.b64decode(encoded, validate=True))


@functools.lru_cache(maxsize=1)
def _clamav_engine() -> str:
    from oyst_core.packs.clamav_version import host_clamav_version

    try:
        version = host_clamav_version()
    except (OSError, ValueError, RuntimeError):
        version = None
    return f"ClamAV {version}" if version else ""


def found_context(pack: str = "", job_id: str = "", found_by: str = "") -> dict[str, str]:
    """What found a file, for its quarantine record: pack, scan job, engine version."""
    name = pack or "clamav"
    context = {"pack": name, "job_id": job_id, "found_by": found_by or name}
    # A file you picked by hand was not found by an engine.
    if name in ("clamav", "clamonacc") and context["found_by"] != "you":
        context["engine"] = _clamav_engine()
    return context
