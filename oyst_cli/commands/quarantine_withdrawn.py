"""`oyst-cli quarantine restore withdrawn`: give back every file a withdrawn rule flagged."""

from __future__ import annotations

import click

from oyst_cli.output import emit
from oyst_core.models import ExitCode
from oyst_core.plan import change, plan_doc
from oyst_core.quarantine import QuarantineVault
from oyst_core.quarantine_withdrawn import restore_withdrawn, withdrawn_entries
from oyst_core.vaults import open_vault

_ERRORS = (KeyError, OSError, ValueError, RuntimeError)
TARGET = "withdrawn"


def _plan(entries: list[object]) -> dict[str, object]:
    from oyst_cli.commands.quarantine import _vault_size, _where

    changes = []
    for entry in entries:
        name, where = _where(entry)
        changes.append(
            change(name, group="Back to where it was found", detail=where, size=_vault_size(entry))
        )
    count = len(entries)
    return plan_doc(
        f"Restore {count} file{'s' if count != 1 else ''} flagged by a rule that was withdrawn",
        changes,
        would_refuse=count == 0,
        reason="No quarantined file was flagged by a rule that has since been withdrawn.",
    )


def _fail(message: str, *, json_mode: bool) -> None:
    if json_mode:
        emit({"ok": False, "entry_id": TARGET, "error": message}, json_mode=True)
    else:
        click.echo(f"Error: {message}", err=True)
    raise SystemExit(int(ExitCode.ERROR))


def restore_all_withdrawn(*, dry_run: bool, json_mode: bool) -> None:
    """Each file is checked against today's signatures first; one that is still detected stays."""
    try:
        vault = open_vault(QuarantineVault)
        if dry_run:
            entries: list[object] = list(withdrawn_entries(vault))
            payload = {"ok": True, "dry_run": True, "entry_id": TARGET, **_plan(entries)}
            if json_mode:
                emit(payload, json_mode=True)
            else:
                click.echo(f"Would restore {len(entries)} quarantined files")
            return
        result = restore_withdrawn(vault)
    except _ERRORS as exc:
        _fail(str(exc) or type(exc).__name__, json_mode=json_mode)
        return
    failed = list(result.get("failed") or [])
    if failed:
        first = failed[0]
        result["error"] = (
            f"Restored {result['restored']}; {len(failed)} stayed in quarantine "
            f"(first: {first.get('path')}: {first.get('error')})."
        )
    if json_mode:
        emit(result, json_mode=True)
    else:
        click.echo(result.get("error") or f"Restored {result['restored']} files")
    if failed:
        raise SystemExit(int(ExitCode.ERROR))


__all__ = ["TARGET", "restore_all_withdrawn"]
