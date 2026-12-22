"""The root-owned quarantine vault (/var/lib/oysterav/quarantine).

Same sealed format as a user's vault, but out of reach of anything running as
that user: malware in the session cannot read, change, delete or put back a
quarantined file. Each entry remembers whose it is, and each user has their
own size cap. Handing a file over needs no password, so it never deletes:
a user whose vault is full is refused until an administrator frees space, or
entries pass their keep time. Otherwise anything running as that user could
push every earlier entry out with junk.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import system_paths
from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.models import QuarantineEntry
from oyst_core.privileged import clamav_approved
from oyst_core.privileged.safe_write import write_text_nofollow
from oyst_core.quarantine import QuarantineVault

UNDO_SECONDS = 120
MAX_META_BYTES = 64 * 1024


def _clean_meta(raw: str) -> str:
    """Caller-supplied metadata, kept only if it is a modest JSON object."""
    if len(raw.encode("utf-8", "replace")) > MAX_META_BYTES:
        return "{}"
    try:
        data = json.loads(raw)
    except ValueError:
        return "{}"
    return json.dumps(data) if isinstance(data, dict) else "{}"


class SystemVaultStore(QuarantineVault):
    def __init__(self, vault_dir: Path | None = None) -> None:
        self.vault_dir = Path(vault_dir or system_paths.VAULT_DIR)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.vault_dir.chmod(0o700)
        self.db_path = self.vault_dir / "vault.db"
        self._init_db()
        self.db_path.chmod(0o600)

    def _init_db(self) -> None:
        super()._init_db()
        with self._connect() as conn:
            columns = {str(r[1]) for r in conn.execute("PRAGMA table_info(entries)")}
            if "owner_uid" not in columns:
                conn.execute("ALTER TABLE entries ADD COLUMN owner_uid INTEGER DEFAULT 0")
            if "undo" not in columns:
                conn.execute("ALTER TABLE entries ADD COLUMN undo TEXT")

    def _limit_bytes(self) -> int:
        return load_config().quarantine.max_mb * 1024 * 1024

    def take_stream(
        self,
        src_fd: int,
        *,
        original: str,
        threat_name: str,
        metadata: str,
        owner_uid: int,
        when: datetime | None = None,
    ) -> dict[str, Any]:
        """Seal what ``src_fd`` holds. The caller removes the original afterwards."""
        self._refuse_when_full(owner_uid)
        dest, sha, key = self._seal_in(src_fd, limit=self._limit_bytes())
        try:
            moment = when if when is not None and when < datetime.now() else None
            entry_id = self._insert(
                original, dest, sha, threat_name, _clean_meta(metadata), key, when=moment
            )
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        token = secrets.token_hex(16)
        with self._connect() as conn:
            conn.execute(
                "UPDATE entries SET owner_uid = ?, undo = ? WHERE id = ?",
                (owner_uid, f"{int(time.time())}:{_digest(token)}", entry_id),
            )
        with contextlib.suppress(OSError, ValueError, KeyError):
            self.purge()
        self.write_stamp()
        return {"id": entry_id, "sha256": sha, "undo": token}

    def set_owner(self, entry_id: int, owner_uid: int) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE entries SET owner_uid = ? WHERE id = ?", (owner_uid, entry_id))
        self.write_stamp()

    def undo(self, entry_id: int, token: str) -> bool:
        """Drop an entry just taken, when its original could not be removed after all."""
        with self._connect() as conn:
            row = conn.execute("SELECT undo FROM entries WHERE id = ?", (entry_id,)).fetchone()
        stamp, _, digest = str(row["undo"] or "").partition(":") if row else ("", "", "")
        if not stamp.isdigit() or time.time() - int(stamp) > UNDO_SECONDS:
            return False
        if not secrets.compare_digest(digest, _digest(token)):
            return False
        self.delete(entry_id, reason="original could not be removed")
        return True

    def owner_of(self, entry_id: int) -> int | None:
        with self._connect() as conn:
            row = conn.execute("SELECT owner_uid FROM entries WHERE id = ?", (entry_id,)).fetchone()
        return int(row["owner_uid"] or 0) if row else None

    def _owners(self) -> dict[int, int]:
        with self._connect() as conn:
            rows = conn.execute("SELECT id, owner_uid FROM entries").fetchall()
        return {int(r["id"]): int(r["owner_uid"] or 0) for r in rows}

    def entries_for(self, uid: int) -> list[QuarantineEntry]:
        """A user's entries; root sees everyone's."""
        owners = self._owners()
        return [e for e in self.list_entries() if uid == 0 or owners.get(e.id) == uid]

    def may_touch(self, entry_id: int, uid: int) -> bool:
        owner = self.owner_of(entry_id)
        return owner is not None and (uid == 0 or owner == uid)

    def delete(self, entry_id: int, *, reason: str = "", wipe: bool = False) -> None:
        super().delete(entry_id, reason=reason, wipe=wipe)
        self.write_stamp()

    def _tell_alerts(self, entry_id: int) -> None:
        del entry_id  # root has no alerts of its own; the user's side closes theirs

    def _refuse_when_full(self, owner_uid: int) -> None:
        cap = load_config().quarantine.max_mb * 1024 * 1024
        if cap <= 0:
            return
        owners = self._owners()
        held = sum(
            _size(e.vault_path) for e in self.list_entries() if owners.get(e.id) == owner_uid
        )
        if held < cap:
            return
        from oyst_core.privileged.tamper_log import record

        record("vault.full", f"Quarantine is full for user {owner_uid}: a file was not taken")
        raise ValueError(
            "quarantine is full: delete entries you no longer need in oysterAV › Quarantine, "
            "or raise the vault size"
        )

    def purge(self, *, now: datetime | None = None, size_cap: bool = False) -> dict[str, Any]:
        """Expiry for everyone. The size cap, each user on their own, only when asked.

        Upkeep and adds run without a password and so only expire by age;
        ``size_cap`` is for a caller an administrator has authorised.
        """
        cfg = load_config().quarantine
        moment = now or datetime.now()
        owners = self._owners()
        entries = sorted(self.list_entries(), key=lambda e: e.quarantined_at)
        expired: list[int] = []
        over_cap: list[int] = []
        if cfg.keep_days > 0:
            cutoff = moment - timedelta(days=cfg.keep_days)
            expired = [e.id for e in entries if e.quarantined_at < cutoff]
        if size_cap and cfg.max_mb > 0:
            cap = cfg.max_mb * 1024 * 1024
            for uid in set(owners.values()):
                kept = [e for e in entries if owners.get(e.id) == uid and e.id not in expired]
                sizes = {e.id: _size(e.vault_path) for e in kept}
                total = sum(sizes.values())
                for entry in kept[:-1]:
                    if total <= cap:
                        break
                    over_cap.append(entry.id)
                    total -= sizes[entry.id]
        for entry_id, reason in [(i, "expired") for i in expired] + [
            (i, "size cap") for i in over_cap
        ]:
            with contextlib.suppress(KeyError, OSError, ValueError):
                self.delete(entry_id, reason=reason)
        return {"ok": True, "expired": expired, "over_cap": over_cap}

    def write_stamp(self) -> None:
        counts: dict[str, int] = {}
        for uid in self._owners().values():
            counts[str(uid)] = counts.get(str(uid), 0) + 1
        body = json.dumps({"gen": time.time_ns(), "counts": counts}, sort_keys=True)
        with contextlib.suppress(OSError):
            write_text_nofollow(system_paths.VAULT_STAMP, body + "\n", mode=0o644)


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _size(path: str) -> int:
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def read_allowed() -> list[dict[str, Any]]:
    try:
        data = json.loads(system_paths.ALLOWED_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def allow_system(sha256: str, name: str, threat_name: str = "") -> None:
    rows = [row for row in read_allowed() if row.get("sha256") != sha256]
    rows.insert(
        0,
        {
            "sha256": sha256,
            "name": name[:255],
            "threat_name": threat_name[:200],
            "added_at": datetime.now().isoformat(),
        },
    )
    write_text_nofollow(system_paths.ALLOWED_FILE, json.dumps(rows, indent=1) + "\n", mode=0o644)
    clamav_approved.sync(rows)
    SecurityAudit().log("quarantine.allow", sha256, success=True, data={"name": name[:255]})


def forget_system(sha256: str) -> bool:
    rows = read_allowed()
    kept = [row for row in rows if row.get("sha256") != sha256]
    if len(kept) == len(rows):
        return False
    write_text_nofollow(system_paths.ALLOWED_FILE, json.dumps(kept, indent=1) + "\n", mode=0o644)
    clamav_approved.sync(kept)
    SecurityAudit().log("quarantine.forget", sha256, success=True)
    return True
