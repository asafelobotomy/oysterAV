"""`oyst-cli quarantine delete all`: empty the quarantine for good, in one step."""

from __future__ import annotations

import click

from oyst_cli.output import emit
from oyst_core.models import ExitCode
from oyst_core.plan import change, plan_doc
from oyst_core.quarantine import QuarantineVault
from oyst_core.vaults import open_vault

_ERRORS = (KeyError, OSError, ValueError, RuntimeError)


def _plan(entries: list[object]) -> dict[str, object]:
    from oyst_cli.commands.quarantine import _vault_size, _where

    changes = []
    for entry in entries:
        name, where = _where(entry)
        changes.append(
            change(
                name,
                group="Deleted for good",
                detail=where,
                size=_vault_size(entry),
                reversible=False,
            )
        )
    count = len(entries)
    summary = (
        f"Delete all {count} quarantined files for good"
        if count != 1
        else "Delete the 1 quarantined file for good"
    )
    return plan_doc(
        summary,
        changes,
        would_refuse=count == 0,
        reason="The quarantine is already empty.",
    )


def _fail(message: str, *, json_mode: bool) -> None:
    if json_mode:
        emit({"ok": False, "entry_id": "all", "error": message}, json_mode=True)
    else:
        click.echo(f"Error: {message}", err=True)
    raise SystemExit(int(ExitCode.ERROR))


def purge_all(*, dry_run: bool, json_mode: bool) -> None:
    """Each file is overwritten, removed and its key dropped; stray vault files go too."""
    try:
        vault = open_vault(QuarantineVault)
        entries = vault.list_entries()
    except _ERRORS as exc:
        _fail(str(exc) or type(exc).__name__, json_mode=json_mode)
        return
    if dry_run:
        payload = {"ok": True, "dry_run": True, "entry_id": "all", **_plan(entries)}
        if json_mode:
            emit(payload, json_mode=True)
        else:
            click.echo(f"Would delete all {len(entries)} quarantined files")
        return
    try:
        result = vault.delete_all()
    except _ERRORS as exc:
        _fail(str(exc) or type(exc).__name__, json_mode=json_mode)
        return
    deleted = len(result.get("deleted") or [])
    failed = list(result.get("failed") or [])
    payload = {
        "ok": not failed,
        "entry_id": "all",
        "deleted": deleted,
        "failed": failed,
        "strays": int(result.get("strays") or 0),
    }
    if failed:
        payload["error"] = f"{len(failed)} could not be deleted: entries {failed}"
    if json_mode:
        emit(payload, json_mode=True)
    else:
        click.echo(f"Deleted {deleted} quarantined files for good")
        if failed:
            click.echo(f"Error: {payload['error']}", err=True)
    if failed:
        raise SystemExit(int(ExitCode.ERROR))


__all__ = ["purge_all"]
