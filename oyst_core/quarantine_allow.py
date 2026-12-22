"""Files the owner approved as not a threat, in place or when restoring them.

Kept by SHA-256 (in the vault database, or in root's /var/lib/oysterav/allowed.json
when the system vault is in use, where only an administrator can add to it), so
it follows the exact file whatever
it is called or wherever it is moved, and stops applying the moment the file
changes by a byte. It works for every engine (clamscan, clamd, real-time
protection, maldet) because the match happens on oysterAV's side, after the
engine reports.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.models import Finding

MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024
_SHA_LEN = 64


def _db_path() -> Path:
    return load_config().vault_path().expanduser() / "vault.db"


def _connect() -> sqlite3.Connection | None:
    path = _db_path()
    if not path.is_file():
        return None
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS allowed ("
        " sha256 TEXT PRIMARY KEY, name TEXT NOT NULL, threat_name TEXT, added_at TEXT NOT NULL)"
    )
    return conn


def valid_sha(sha256: str) -> bool:
    return len(sha256) == _SHA_LEN and all(c in "0123456789abcdef" for c in sha256)


def allow(sha256: str, name: str, threat_name: str = "") -> None:
    if not valid_sha(sha256):
        raise ValueError("not a SHA-256")
    conn = _connect()
    if conn is None:
        raise RuntimeError("quarantine vault not initialised")
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO allowed (sha256, name, threat_name, added_at)"
            " VALUES (?, ?, ?, ?)",
            (sha256, name[:255], threat_name[:200], datetime.now().isoformat()),
        )
    conn.close()
    SecurityAudit().log("quarantine.allow", sha256, success=True, data={"name": name[:255]})


def approve_file(path: str, threat_name: str = "") -> str:
    """Stop flagging exactly this file, where it is; returns its SHA-256."""
    sha = file_sha256(path)
    if sha is None and _system() and os.path.lexists(path):  # real-time protection blocks it
        from oyst_core.sysvault import call_helper

        real = os.path.realpath(path)
        reply = call_helper("vault-admin", ["allow-file", real, "--threat", threat_name])
        if not reply.get("ok"):
            raise ValueError(str(reply.get("error") or "the quarantine helper refused"))
        return str(reply["sha256"])
    if sha is None:
        raise ValueError(f"{path} can't be read")
    name = Path(path).name
    if _system():  # root's list: this asks for an administrator
        from oyst_core.sysvault import call_helper

        reply = call_helper("vault-admin", ["allow", sha, "--name", name, "--threat", threat_name])
        if not reply.get("ok"):
            raise ValueError(str(reply.get("error") or "the quarantine helper refused"))
        return sha
    if not _db_path().is_file():
        from oyst_core.quarantine import QuarantineVault

        QuarantineVault()  # creates the vault and its database
    allow(sha, name, threat_name)
    return sha


def _system() -> bool:
    from oyst_core.sysvault import system_vault_active

    return system_vault_active()


def forget(sha256: str) -> bool:
    if _system():  # the system list is root's: this asks for an administrator
        from oyst_core.sysvault import call_helper

        return bool(call_helper("vault-admin", ["forget", sha256]).get("ok"))
    conn = _connect()
    if conn is None:
        return False
    with conn:
        removed = conn.execute("DELETE FROM allowed WHERE sha256 = ?", (sha256,)).rowcount > 0
    conn.close()
    if removed:
        SecurityAudit().log("quarantine.forget", sha256, success=True)
    return removed


def list_allowed() -> list[dict[str, Any]]:
    if _system():
        from oyst_core.privileged.vault_store import read_allowed

        return read_allowed()
    conn = _connect()
    if conn is None:
        return []
    try:
        rows = conn.execute(
            "SELECT sha256, name, threat_name, added_at FROM allowed ORDER BY added_at DESC"
        ).fetchall()
    finally:
        conn.close()
    return [
        {"sha256": r[0], "name": r[1], "threat_name": r[2] or "", "added_at": r[3]} for r in rows
    ]


def file_sha256(path: str) -> str | None:
    """SHA-256 of a regular file, never through a symlink; None when it can't be read."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_HASH_BYTES:
            return None
        hasher = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


def is_allowed(path: str, known: set[str] | None = None) -> bool:
    hashes = known if known is not None else {row["sha256"] for row in list_allowed()}
    if not hashes:
        return False
    return file_sha256(path) in hashes


def drop_allowed(findings: list[Finding], packs: frozenset[str]) -> list[Finding]:
    """Findings without the files the owner said to stop flagging."""
    hashes = {row["sha256"] for row in list_allowed()}
    if not hashes:
        return findings
    kept: list[Finding] = []
    for finding in findings:
        if finding.pack in packs and finding.path and is_allowed(finding.path, hashes):
            SecurityAudit().log(
                "quarantine.allowed.skip",
                finding.path,
                success=True,
                data={"threat": finding.threat_name, "pack": finding.pack},
            )
            continue
        kept.append(finding)
    return kept
