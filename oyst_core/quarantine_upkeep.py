"""Quarantine vault upkeep: verify, stray files, old-format upgrade, expiry."""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.models import QuarantineEntry
from oyst_core.quarantine_seal import SEALED_SUFFIX, SealError, new_key, plain_sha256, seal_fd

_VAULT_NAME_RE = re.compile(r"^\d{14}_[0-9a-f]{8}(_|[0-9a-f]{24}\.(bin|oyq)$)")
_RESCAN_DIR = ".rescan"


def secure_wipe(path: Path) -> None:
    """Best-effort single-pass overwrite before unlink (not a formal sanitize)."""
    try:
        size = path.stat().st_size
    except OSError:
        return
    try:
        with path.open("r+b", buffering=0) as handle:
            remaining = size
            chunk = b"\0" * min(65536, max(size, 1))
            while remaining > 0:
                written = handle.write(chunk if remaining >= len(chunk) else b"\0" * remaining)
                if written <= 0:
                    break
                remaining -= written
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        return


class VaultUpkeep:
    """Mixin for QuarantineVault: everything that is not add/restore/delete."""

    vault_dir: Path

    def _connect(self) -> sqlite3.Connection:  # pragma: no cover - provided by the vault
        raise NotImplementedError

    def _contained_vault_path(self, vault_path: str | Path) -> Path:  # pragma: no cover
        raise NotImplementedError

    def list_entries(self) -> list[QuarantineEntry]:  # pragma: no cover
        raise NotImplementedError

    def delete(  # pragma: no cover
        self, entry_id: int, *, reason: str = "", wipe: bool = False
    ) -> None:
        raise NotImplementedError

    def delete_all(self, ids: list[int] | None = None) -> dict[str, Any]:
        """Purge: every entry (or ``ids``) overwritten, unlinked and its key dropped, then the
        stray files with no entry. Returns what went and what could not."""
        targets = ids if ids is not None else [e.id for e in self.list_entries()]
        deleted: list[int] = []
        failed: list[int] = []
        for entry_id in targets:
            try:
                self.delete(entry_id, reason="purge all", wipe=True)
                deleted.append(entry_id)
            except (KeyError, OSError, ValueError):
                failed.append(entry_id)
        strays: list[str] = []
        for stray in self.list_orphans():
            with contextlib.suppress(OSError, ValueError):
                path = self._contained_vault_path(Path(stray))
                # A file younger than a minute may be an add that has no row yet.
                if path.is_file() and time.time() - path.stat().st_mtime > 60:
                    secure_wipe(path)
                    path.unlink()
                    strays.append(str(path))
        SecurityAudit().log(
            "quarantine.purge_all",
            str(len(deleted)),
            success=not failed,
            data={"failed": failed, "strays": len(strays)},
        )
        return {"ok": not failed, "deleted": deleted, "failed": failed, "strays": len(strays)}

    def _key(self, entry_id: int) -> bytes | None:
        with self._connect() as conn:
            row = conn.execute("SELECT seal_key FROM entries WHERE id = ?", (entry_id,)).fetchone()
        if not row or not row[0]:
            return None
        try:
            return bytes.fromhex(str(row[0]))
        except ValueError:
            return None

    def _stored_sha256(self, vault: Path, key: bytes | None) -> str:
        """SHA-256 of what the entry holds: the plaintext, sealed or not."""
        if key is not None:
            return plain_sha256(vault, key)
        import hashlib

        hasher = hashlib.sha256()
        with vault.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        return hasher.hexdigest()

    def verify(self) -> list[int]:
        bad: list[int] = []
        for entry in self.list_entries():
            try:
                vault = self._contained_vault_path(entry.vault_path)
                if not vault.exists():
                    bad.append(entry.id)
                elif self._stored_sha256(vault, self._key(entry.id)) != entry.sha256:
                    bad.append(entry.id)
            except (ValueError, OSError):  # SealError is a ValueError
                bad.append(entry.id)
        return bad

    def seal_legacy_entries(self) -> int:
        """Seal entries kept byte-for-byte by oysterAV before 0.9.0. Returns how many."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, vault_path, sha256 FROM entries WHERE seal_key IS NULL OR seal_key = ''"
            ).fetchall()
        done = 0
        for row in rows:
            entry_id = int(row["id"])
            try:
                old = self._contained_vault_path(str(row["vault_path"]))
                if not old.is_file() or old.is_symlink():
                    continue
                new = old.with_suffix(SEALED_SUFFIX)
                key = new_key()
                src_fd = os.open(str(old), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                    out_fd = os.open(str(new), flags, 0o600)
                    try:
                        sha = seal_fd(src_fd, out_fd, key)
                        os.fsync(out_fd)
                    finally:
                        os.close(out_fd)
                finally:
                    os.close(src_fd)
                if sha != str(row["sha256"]):
                    # Already damaged: leave it as it is so verify keeps reporting it.
                    new.unlink(missing_ok=True)
                    continue
                with self._connect() as conn:
                    conn.execute(
                        "UPDATE entries SET vault_path = ?, seal_key = ? WHERE id = ?",
                        (str(new), key.hex(), entry_id),
                    )
                    conn.commit()
                old.unlink(missing_ok=True)
                done += 1
            except (OSError, ValueError, SealError):
                continue
        if done:
            SecurityAudit().log("quarantine.seal", "legacy", success=True, data={"count": done})
        return done

    def purge(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Delete entries past the keep time, then the oldest until under the size cap.

        The newest entry is never removed for size: a file larger than the cap
        still gets quarantined.
        """
        cfg = load_config().quarantine
        moment = now or datetime.now()
        expired: list[int] = []
        over_cap: list[int] = []
        entries = sorted(self.list_entries(), key=lambda e: e.quarantined_at)
        if cfg.keep_days > 0:
            cutoff = moment - timedelta(days=cfg.keep_days)
            expired = [e.id for e in entries if e.quarantined_at < cutoff]
        kept = [e for e in entries if e.id not in expired]
        if cfg.max_mb > 0:
            cap = cfg.max_mb * 1024 * 1024
            sizes = {e.id: _file_size(e.vault_path) for e in kept}
            total = sum(sizes.values())
            for entry in kept[:-1]:
                if total <= cap:
                    break
                over_cap.append(entry.id)
                total -= sizes[entry.id]
        for entry_id in expired:
            with contextlib.suppress(KeyError, OSError, ValueError):
                self.delete(entry_id, reason="expired")
        for entry_id in over_cap:
            with contextlib.suppress(KeyError, OSError, ValueError):
                self.delete(entry_id, reason="size cap")
        return {"ok": True, "expired": expired, "over_cap": over_cap}

    def list_orphans(self) -> list[str]:
        """Vault files matching quarantine naming with no DB row."""
        tracked = {str(Path(e.vault_path).resolve()) for e in self.list_entries()}
        orphans: list[str] = []
        for path in self.vault_dir.iterdir():
            if not path.is_file() or not _VAULT_NAME_RE.match(path.name):
                continue
            try:
                resolved = str(path.resolve())
            except OSError:
                continue
            if resolved not in tracked:
                orphans.append(resolved)
        leftovers = self.vault_dir / _RESCAN_DIR
        if leftovers.is_dir():
            orphans.extend(str(p.resolve()) for p in leftovers.iterdir() if p.is_file())
        return sorted(orphans)

    def reconcile_orphans(self, *, delete: bool = False) -> dict[str, object]:
        orphans = self.list_orphans()
        deleted: list[str] = []
        if delete:
            for path_str in orphans:
                try:
                    contained = self._contained_vault_path(Path(path_str))
                    if contained.is_file():
                        contained.unlink()
                        deleted.append(str(contained))
                except (OSError, ValueError):
                    continue
            if deleted:
                SecurityAudit().log(
                    "quarantine.reconcile",
                    "delete-orphans",
                    success=True,
                    data={"count": len(deleted)},
                )
        return {"orphans": orphans, "deleted": deleted, "ok": True}


def _file_size(path: str) -> int:
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0
