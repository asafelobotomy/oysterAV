"""Quarantined files whose rule was withdrawn: mark them, and give them all back in one go.

See rule_check.py for why. Giving back is the ordinary restore, so every file is still
checked against today's signatures first and stays in quarantine if anything flags it. A
file that passes goes back as it was, execute bits included: it was a program caught by a
mistaken rule, and a program that cannot start is still broken.
"""

from __future__ import annotations

from typing import Any

from oyst_core.models import QuarantineEntry
from oyst_core.quarantine_rescan_warm import warm_scanner
from oyst_core.rule_check import withdrawn_rules


def flag_withdrawn(entries: list[QuarantineEntry]) -> list[QuarantineEntry]:
    """Set ``rule_withdrawn`` on each entry in place; returns the same list."""
    gone = withdrawn_rules(e.threat_name for e in entries)
    for entry in entries:
        entry.rule_withdrawn = entry.threat_name in gone
    return entries


def withdrawn_entries(vault: Any) -> list[QuarantineEntry]:
    return [e for e in flag_withdrawn(list(vault.list_entries())) if e.rule_withdrawn]


def _restore_one(vault: Any, entry_id: int) -> dict[str, Any]:
    try:
        dest = vault.restore(entry_id, rescan=True, keep_exec=True)
        return {"id": entry_id, "ok": True, "dest": str(dest)}
    except KeyError:
        return {"id": entry_id, "ok": False, "error": "no such quarantine entry"}
    except (OSError, ValueError, RuntimeError) as exc:
        return {"id": entry_id, "ok": False, "error": str(exc) or type(exc).__name__}


def restore_withdrawn(vault: Any) -> dict[str, Any]:
    """Restore every entry whose rule was withdrawn. {ok, restored, failed: [{id, path, error}]}.

    The system vault does it in one administrator prompt (``restore_many``).
    """
    entries = withdrawn_entries(vault)
    paths = {e.id: e.original_path for e in entries}
    ids = sorted(paths)
    if not ids:
        return {"ok": True, "restored": 0, "failed": [], "entry_id": "withdrawn"}
    many = getattr(vault, "restore_many", None)
    if callable(many):
        results = list(many(ids, keep_exec=True))
    else:
        results = []
        with warm_scanner():  # one loaded scanner checks them all
            for entry_id in ids:
                results.append(_restore_one(vault, entry_id))
    failed = [
        {"id": r["id"], "path": paths.get(r["id"], ""), "error": str(r.get("error") or "failed")}
        for r in results
        if not r.get("ok")
    ]
    return {
        "ok": not failed,
        "restored": sum(1 for r in results if r.get("ok")),
        "failed": failed,
        "entry_id": "withdrawn",
    }


__all__ = ["flag_withdrawn", "restore_withdrawn", "withdrawn_entries"]
