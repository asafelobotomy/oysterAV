"""Which quarantine vault this install uses.

A packaged install has /var/lib/oysterav/quarantine and the polkit helper, so
files go to the root-owned vault. Anything else (Flatpak, a source checkout)
keeps the vault in the user's own data folder.
"""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from oyst_core.sysvault import SystemVault


def open_vault(fallback: Callable[[], Any]) -> Any:
    """The vault to use; ``fallback`` builds the user's own (QuarantineVault)."""
    from oyst_core.sysvault import SystemVault, system_vault_active

    if not system_vault_active():
        return fallback()
    vault = SystemVault()
    with contextlib.suppress(Exception):
        move_user_entries(vault, fallback)
    return vault


def _user_vault_rows() -> int:
    from oyst_core.config import load_config

    db = load_config().vault_path() / "vault.db"
    if not db.is_file():
        return 0
    try:
        conn = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT COUNT(*) FROM entries").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return 0
    return int(row[0]) if row else 0


def move_user_entries(vault: SystemVault, fallback: Callable[[], Any]) -> int:
    """Move what an older oysterAV kept in the user's vault into the system one."""
    if _user_vault_rows() == 0:
        return 0
    from oyst_core.audit import SecurityAudit

    old = fallback()
    moved = 0
    for entry in old.list_entries():
        try:
            path = old._contained_vault_path(entry.vault_path)
            with old._connect() as conn:
                row = conn.execute(
                    "SELECT metadata FROM entries WHERE id = ?", (entry.id,)
                ).fetchone()
            taken = vault.import_stream(
                old._plain_chunks(entry, path),
                original=entry.original_path,
                threat=entry.threat_name,
                meta=str(row[0] or "{}") if row else "{}",
                when=entry.quarantined_at.isoformat(),
            )
            if taken.get("sha256") != entry.sha256:
                continue  # damaged in the old vault: leave it there to be looked at
            old.delete(entry.id, reason="moved to the system vault")
            moved += 1
        except (OSError, ValueError, RuntimeError, KeyError):
            continue
    if moved:
        SecurityAudit().log("quarantine.move", "system vault", success=True, data={"count": moved})
    return moved


def vault_count(user_count: Callable[[], int]) -> int:
    from oyst_core.sysvault import my_count, system_vault_active

    return my_count() if system_vault_active() else user_count()
