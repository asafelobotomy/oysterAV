"""Quarantine vault: sealed storage, SHA-256 verification, guarded restore.

Files are sealed on the way in (see quarantine_seal): nothing in the vault can
be run or matches the signature that found it.
"""

from __future__ import annotations

import contextlib
import os
import sqlite3
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.models import QuarantineEntry
from oyst_core.quarantine_allow import allow
from oyst_core.quarantine_io import opened_source, restore_destination, write_restored
from oyst_core.quarantine_meta import (
    capture_metadata,
    parse_metadata,
    read_metadata,
)
from oyst_core.quarantine_rescan import rescan_chunks
from oyst_core.quarantine_seal import SEALED_SUFFIX, SealError, new_key, seal_fd, unseal
from oyst_core.quarantine_upkeep import VaultUpkeep, secure_wipe


class StillDetectedError(ValueError):
    """Restore refused: today's signatures still flag the file."""

    def __init__(self, threat: str) -> None:
        super().__init__(f"still detected as {threat} by today's signatures; not restored")
        self.threat = threat


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _open_dir_nofollow(path: Path) -> int:
    """Open an absolute directory walking each component with O_NOFOLLOW.

    Fails (ELOOP/ENOTDIR) if any component is, or is swapped for, a symlink.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def _fd_dir_path(dir_fd: int, fallback: Path) -> Path:
    """Real path of an open directory fd (what was actually opened), else fallback."""
    try:
        return Path(os.readlink(f"/proc/self/fd/{dir_fd}"))
    except OSError:
        return fallback


class QuarantineVault(VaultUpkeep):
    def __init__(self, vault_dir: Path | None = None) -> None:
        cfg = load_config()
        self.vault_dir = (vault_dir or cfg.vault_path()).expanduser().resolve()
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.vault_dir.chmod(0o700)
        mode = self.vault_dir.stat().st_mode & 0o777
        if mode != 0o700:
            raise RuntimeError(f"quarantine vault must be mode 0700 (got {oct(mode)})")
        self.db_path = self.vault_dir / "vault.db"
        self._init_db()
        self.db_path.chmod(0o600)
        db_mode = self.db_path.stat().st_mode & 0o777
        if db_mode != 0o600:
            raise RuntimeError(f"vault.db must be mode 0600 (got {oct(db_mode)})")
        self.seal_legacy_entries()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        # A deleted entry's key must not linger in free database pages.
        conn.execute("PRAGMA secure_delete = ON")
        return conn

    def _contained_vault_path(self, vault_path: str | Path) -> Path:
        path = Path(vault_path).expanduser().resolve()
        try:
            path.relative_to(self.vault_dir)
        except ValueError as exc:
            raise ValueError(f"quarantine path escapes vault: {path}") from exc
        return path

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    original_path TEXT NOT NULL,
                    vault_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    threat_name TEXT,
                    quarantined_at TEXT NOT NULL,
                    metadata TEXT
                )
                """
            )
            columns = {str(r[1]) for r in conn.execute("PRAGMA table_info(entries)")}
            if "seal_key" not in columns:
                conn.execute("ALTER TABLE entries ADD COLUMN seal_key TEXT")

    def add(
        self,
        source: str,
        threat_name: str = "",
        *,
        context: dict[str, str] | None = None,
    ) -> QuarantineEntry:
        # The parent directory fd and the inode check before unlinking mean a
        # parent swapped for a symlink mid-copy can never make us delete a
        # different file than the one sealed into the vault (TOCTOU).
        try:
            return self._add(source, threat_name, context)
        except PermissionError as exc:
            raise ValueError(f"cannot open quarantine source: {exc}") from exc

    def _add(
        self, source: str, threat_name: str, context: dict[str, str] | None
    ) -> QuarantineEntry:
        dest: Path | None = None
        with opened_source(source, threat_name) as src:
            try:
                dest, sha, key = self._seal_in(src.fd)
                entry_id = self._insert(
                    str(src.path),
                    dest,
                    sha,
                    threat_name,
                    capture_metadata(src.st, fd=src.fd, context=context),
                    key,
                )
                try:
                    src.unlink_if_unchanged()
                except (OSError, ValueError):
                    with self._connect() as conn:
                        conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
                        conn.commit()
                    raise
            except Exception:
                if dest is not None and dest.exists():
                    dest.unlink(missing_ok=True)
                raise
        with contextlib.suppress(OSError, ValueError, KeyError):
            self.purge()
        added = self.get(entry_id)
        if added is None:
            raise RuntimeError("quarantine entry vanished after add")
        return added

    def _seal_in(self, src_fd: int, *, limit: int = 0) -> tuple[Path, str, bytes]:
        """Seal everything readable from ``src_fd`` into a new vault file."""
        ts = datetime.now().strftime("%Y%m%d%H%M%S")
        # Original name lives in the DB only; long names would exceed NAME_MAX.
        dest = self.vault_dir / f"{ts}_{uuid.uuid4().hex}{SEALED_SUFFIX}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        out_fd = os.open(str(dest), flags, 0o600)
        key = new_key()
        written = 0

        def put(fd: int, data: bytes) -> None:
            nonlocal written
            written += len(data)
            if limit and written > limit:
                raise ValueError("file is larger than the quarantine vault allows")
            _write_all(fd, data)  # looked up at call time so a test can hook it

        try:
            try:
                os.fchmod(out_fd, 0o600)
                sha = seal_fd(src_fd, out_fd, key, write=put)
                os.fsync(out_fd)
            finally:
                os.close(out_fd)
            vault_dir_fd = os.open(str(self.vault_dir), os.O_RDONLY)
            try:
                os.fsync(vault_dir_fd)
            finally:
                os.close(vault_dir_fd)
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        return dest, sha, key

    def _insert(
        self,
        original: str,
        dest: Path,
        sha: str,
        threat_name: str,
        metadata: str,
        key: bytes,
        *,
        when: datetime | None = None,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO entries (
                    original_path, vault_path, sha256,
                    threat_name, quarantined_at, metadata, seal_key
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    original,
                    str(dest),
                    sha,
                    threat_name,
                    (when or datetime.now()).isoformat(),
                    metadata,
                    key.hex(),
                ),
            )
            entry_id = int(cur.lastrowid or 0)
            if entry_id == 0:
                raise RuntimeError("failed to insert quarantine entry")
            conn.commit()
        return entry_id

    def _row_entry(self, row: sqlite3.Row) -> QuarantineEntry:
        meta = parse_metadata(row["metadata"])
        when = datetime.fromisoformat(str(row["quarantined_at"]))
        keep_days = load_config().quarantine.keep_days
        size = meta.get("size")
        return QuarantineEntry(
            id=int(row["id"]),
            original_path=str(row["original_path"]),
            vault_path=str(row["vault_path"]),
            sha256=str(row["sha256"]),
            threat_name=str(row["threat_name"] or ""),
            quarantined_at=when,
            size=size if isinstance(size, int) and not isinstance(size, bool) else None,
            sealed=bool(row["seal_key"]),
            expires_at=when + timedelta(days=keep_days) if keep_days > 0 else None,
            found_by=str(meta.get("found_by") or meta.get("pack") or ""),
            engine=str(meta.get("engine") or ""),
        )

    def list_entries(self) -> list[QuarantineEntry]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM entries ORDER BY id DESC").fetchall()
        return [self._row_entry(r) for r in rows]

    def get(self, entry_id: int) -> QuarantineEntry | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
        return self._row_entry(row) if row else None

    def _plain_chunks(self, entry: QuarantineEntry, vault: Path) -> Iterator[bytes]:
        key = self._key(entry.id)
        if key is not None:
            yield from unseal(vault, key)
            return
        with vault.open("rb") as handle:  # entry from before 0.9.0 that could not be sealed
            yield from iter(lambda: handle.read(65536), b"")

    def restore(
        self,
        entry_id: int,
        *,
        to_dir: str | None = None,
        rescan: bool = False,
        allow_detected: bool = False,
        stop_flagging: bool = False,
        keep_exec: bool = False,
    ) -> Path:
        """Put an entry back, to where it was found or into ``to_dir``.

        With ``rescan`` the file is first checked against today's signatures
        and refused (StillDetectedError) while it is still flagged, unless
        ``allow_detected``. ``stop_flagging`` restores it whatever the check
        says and remembers its SHA-256 so no scan reports it again. The
        restored file never has an execute bit, except with ``keep_exec`` when
        that check found it clean (a false alarm going back: see rule_check.py).
        """
        entry = self.get(entry_id)
        if not entry:
            raise KeyError(entry_id)
        vault = self._contained_vault_path(entry.vault_path)
        if not vault.exists():
            raise FileNotFoundError(entry.vault_path)
        try:
            if self._stored_sha256(vault, self._key(entry_id)) != entry.sha256:
                raise ValueError("vault file hash mismatch — possible tampering")
        except SealError as exc:
            raise ValueError(f"vault file hash mismatch — possible tampering ({exc})") from exc
        checked_clean = False
        if rescan and not (allow_detected or stop_flagging):
            verdict = rescan_chunks(self.vault_dir, self._plain_chunks(entry, vault))
            checked_clean = bool(verdict.get("checked")) and not verdict.get("threat")
            if verdict.get("threat"):
                SecurityAudit().log(
                    "quarantine.restore",
                    str(entry_id),
                    success=False,
                    data={"reason": "still detected", "threat": str(verdict["threat"])},
                )
                raise StillDetectedError(str(verdict["threat"]))
        with self._connect() as conn:
            meta = read_metadata(conn, entry_id)
        dest = restore_destination(entry.original_path, to_dir)
        # Nofollow walk of every ancestor; never mkdir from DB-sourced paths.
        restored = write_restored(
            dest,
            self._plain_chunks(entry, vault),
            entry.sha256,
            meta,
            keep_exec=keep_exec and checked_clean,
        )
        vault.unlink()
        with self._connect() as conn:
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        if stop_flagging:
            allow(entry.sha256, restored.name, entry.threat_name)
        forced = allow_detected or stop_flagging
        audit_data = {"dest": str(restored), "rescanned": rescan, "forced": forced}
        SecurityAudit().log("quarantine.restore", str(entry_id), success=True, data=audit_data)
        self._tell_alerts(entry_id)
        return restored

    def delete(self, entry_id: int, *, reason: str = "", wipe: bool = False) -> None:
        """Delete for good. Dropping the row drops the key: what is left is ciphertext.
        ``wipe`` (or quarantine.secure_wipe) also overwrites that ciphertext first."""
        entry = self.get(entry_id)
        if not entry:
            raise KeyError(entry_id)
        vault = self._contained_vault_path(entry.vault_path)
        if vault.exists():
            if wipe or load_config().quarantine.secure_wipe:
                secure_wipe(vault)
            vault.unlink(missing_ok=True)
        with self._connect() as conn:
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        data = {"reason": reason} if reason else None
        SecurityAudit().log("quarantine.delete", str(entry_id), success=True, data=data)
        self._tell_alerts(entry_id)

    def _tell_alerts(self, entry_id: int) -> None:
        """The alert about this file needs nobody any more (root's store tells nobody)."""
        from oyst_core import alerts

        alerts.entry_gone(entry_id)
