"""Quarantine vault: sealed storage, SHA-256 verification, guarded restore.

Files are sealed on the way in (see quarantine_seal): nothing in the vault can
be run or matches the signature that found it.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import stat
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.models import QuarantineEntry
from oyst_core.quarantine_allow import allow
from oyst_core.quarantine_meta import (
    apply_restored_metadata,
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
        from oyst_core.quarantine_guards import quarantine_refuse_reason

        refuse = quarantine_refuse_reason(source)
        if refuse:
            SecurityAudit().log(
                "quarantine.refuse",
                source,
                success=False,
                data={"reason": refuse, "threat": threat_name},
            )
            raise ValueError(refuse)
        src = Path(source).expanduser()
        if src.is_symlink():
            raise ValueError("refuse to quarantine through symlink")
        try:
            resolved = src.resolve(strict=True)
        except FileNotFoundError as exc:
            raise FileNotFoundError(source) from exc
        except OSError as exc:
            raise ValueError(f"cannot resolve quarantine source: {exc}") from exc
        # Work relative to a parent directory fd and verify the inode before
        # unlinking, so a parent swapped for a symlink mid-copy can never make us
        # delete a different file than the one copied into the vault (TOCTOU).
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        try:
            parent_fd = _open_dir_nofollow(resolved.parent)
        except OSError as exc:
            raise ValueError(f"cannot open quarantine source directory: {exc}") from exc
        name = resolved.name
        dest: Path | None = None
        entry_id = 0
        src_fd = -1
        try:
            try:
                src_fd = os.open(name, os.O_RDONLY | nofollow, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise FileNotFoundError(source) from exc
            except OSError as exc:
                raise ValueError(f"cannot open quarantine source: {exc}") from exc
            st = os.fstat(src_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("quarantine add requires a regular file")
            ts = datetime.now().strftime("%Y%m%d%H%M%S")
            # Original name lives in the DB only; long names would exceed NAME_MAX.
            dest = self.vault_dir / f"{ts}_{uuid.uuid4().hex}{SEALED_SUFFIX}"
            out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow
            out_fd = os.open(str(dest), out_flags, 0o600)
            key = new_key()
            try:
                os.fchmod(out_fd, 0o600)
                # Looked up at call time so a test can hook the vault's writes.
                sha = seal_fd(src_fd, out_fd, key, write=lambda fd, data: _write_all(fd, data))
                os.fsync(out_fd)
            finally:
                os.close(out_fd)
            vault_dir_fd = os.open(str(self.vault_dir), os.O_RDONLY)
            try:
                os.fsync(vault_dir_fd)
            finally:
                os.close(vault_dir_fd)
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (st.st_dev, st.st_ino):
                raise ValueError("quarantine source changed during copy; refusing to unlink")
            original = _fd_dir_path(parent_fd, resolved.parent) / name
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
                        str(original),
                        str(dest),
                        sha,
                        threat_name,
                        datetime.now().isoformat(),
                        capture_metadata(st, fd=src_fd, context=context),
                        key.hex(),
                    ),
                )
                entry_id = int(cur.lastrowid or 0)
                if entry_id == 0:
                    raise RuntimeError("failed to insert quarantine entry")
                conn.commit()
            try:
                os.unlink(name, dir_fd=parent_fd)
            except OSError:
                with self._connect() as conn:
                    conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
                    conn.commit()
                raise
            src = original
        except Exception:
            if dest is not None and dest.exists():
                dest.unlink(missing_ok=True)
            raise
        finally:
            for fd in (src_fd, parent_fd):
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)
        with contextlib.suppress(OSError, ValueError, KeyError):
            self.purge()
        added = self.get(entry_id)
        if added is None:
            raise RuntimeError("quarantine entry vanished after add")
        return added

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
    ) -> Path:
        """Put an entry back, to where it was found or into ``to_dir``.

        With ``rescan`` the file is first checked against today's signatures
        and refused (StillDetectedError) while it is still flagged, unless
        ``allow_detected``. ``stop_flagging`` restores it whatever the check
        says and remembers its SHA-256 so no scan reports it again. The
        restored file never has an execute bit.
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
        if rescan and not (allow_detected or stop_flagging):
            verdict = rescan_chunks(self.vault_dir, self._plain_chunks(entry, vault))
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
        original = Path(entry.original_path).expanduser()
        dest = Path(to_dir).expanduser() / original.name if to_dir else original
        if not dest.is_absolute() or dest.name in ("", ".", ".."):
            raise ValueError(f"invalid restore destination: {dest}")
        # Nofollow walk of every ancestor; never mkdir from DB-sourced paths.
        try:
            parent_fd = _open_dir_nofollow(dest.parent)
        except FileNotFoundError as exc:
            raise ValueError(f"restore parent directory missing: {dest.parent}") from exc
        except OSError as exc:
            raise ValueError(f"refuse restore through symlink or bad parent: {exc}") from exc
        name = dest.name
        try:
            if os.fstat(parent_fd).st_uid != os.getuid():
                raise ValueError("restore parent directory not owned by current user")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                dest_fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
            except FileExistsError as exc:
                raise ValueError(f"refuse overwrite of existing path: {dest}") from exc
            try:
                hasher = hashlib.sha256()
                for chunk in self._plain_chunks(entry, vault):
                    hasher.update(chunk)
                    _write_all(dest_fd, chunk)
                if hasher.hexdigest() != entry.sha256:
                    raise ValueError("vault file changed during restore")
                apply_restored_metadata(dest_fd, meta)
                os.fsync(dest_fd)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(name, dir_fd=parent_fd)
                raise
            finally:
                os.close(dest_fd)
            os.fsync(parent_fd)
            restored = _fd_dir_path(parent_fd, dest.parent) / name
        finally:
            os.close(parent_fd)
        vault.unlink()
        with self._connect() as conn:
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        if stop_flagging:
            allow(entry.sha256, restored.name, entry.threat_name)
        forced = allow_detected or stop_flagging
        audit_data = {"dest": str(restored), "rescanned": rescan, "forced": forced}
        SecurityAudit().log("quarantine.restore", str(entry_id), success=True, data=audit_data)
        return restored

    def delete(self, entry_id: int, *, reason: str = "") -> None:
        """Delete for good. Dropping the row drops the key: what is left is ciphertext."""
        entry = self.get(entry_id)
        if not entry:
            raise KeyError(entry_id)
        vault = self._contained_vault_path(entry.vault_path)
        if vault.exists():
            if load_config().quarantine.secure_wipe:
                secure_wipe(vault)
            vault.unlink(missing_ok=True)
        with self._connect() as conn:
            conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        data = {"reason": reason} if reason else None
        SecurityAudit().log("quarantine.delete", str(entry_id), success=True, data=data)
