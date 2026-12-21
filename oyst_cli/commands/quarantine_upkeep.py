"""Quarantine upkeep: purge, verify and reconcile."""

from __future__ import annotations

from pathlib import Path

import click

# The vault is looked up through the module at call time, where tests patch it.
from oyst_cli.commands import quarantine as _q
from oyst_cli.commands.quarantine import _VAULT_ERRORS, _vault_unreachable, quarantine_group
from oyst_cli.confirm import require_confirm
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.finding_actions import approved_list
from oyst_core.plan import change, plan_doc, refused


@quarantine_group.command("purge")
@json_option
def purge_cmd(json_mode: bool) -> None:
    """Delete entries past the keep time or over the size limit."""
    try:
        payload = _q.open_vault(_q.QuarantineVault).purge()
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    emit(payload, json_mode=json_mode)
    if not json_mode:
        click.echo(
            f"Expired: {len(payload['expired'])}  Over the limit: {len(payload['over_cap'])}"
        )


@quarantine_group.command("verify")
@json_option
def verify_cmd(json_mode: bool) -> None:
    try:
        vault = _q.open_vault(_q.QuarantineVault)
        bad = vault.verify()
        orphans = vault.list_orphans()
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    emit(
        {
            "invalid_entries": bad,
            "orphans": orphans,
            "orphan_count": len(orphans),
            "ok": len(bad) == 0 and len(orphans) == 0,
            "approved": approved_list(),
        },
        json_mode=json_mode,
    )


@quarantine_group.command(
    "reconcile",
    epilog="""
Examples:
  oyst-cli quarantine reconcile --json
  oyst-cli quarantine reconcile --delete-orphans --confirm --json
""",
)
@click.option("--delete-orphans", is_flag=True, help="Delete vault files with no DB row")
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True)
@json_option
def reconcile_cmd(
    delete_orphans: bool,
    confirm: bool,
    dry_run: bool,
    json_mode: bool,
) -> None:
    vault = _q.open_vault(_q.QuarantineVault)
    orphans = vault.list_orphans()
    if delete_orphans:
        require_confirm(
            confirm,
            dry_run=dry_run,
            message="--confirm required to delete quarantine orphans",
        )
        if dry_run:
            payload = {
                "ok": True,
                "dry_run": True,
                "orphans": orphans,
                "deleted": [],
                **(
                    plan_doc(
                        f"Delete {len(orphans)} stray vault file(s)",
                        [
                            change(
                                Path(str(o)).name or str(o),
                                group="Stray vault files",
                                detail=str(o),
                                reversible=False,
                            )
                            for o in orphans
                        ],
                    )
                    if orphans
                    else refused("The vault has no stray files.")
                ),
            }
            emit(payload, json_mode=json_mode)
            if not json_mode:
                click.echo(f"Would delete {len(orphans)} orphan(s)")
            return
        payload = vault.reconcile_orphans(delete=True)
    else:
        payload = {"ok": True, "orphans": orphans, "deleted": []}
    emit(payload, json_mode=json_mode)
    if not json_mode:
        orphans_out = payload.get("orphans") or []
        deleted_out = payload.get("deleted") or []
        assert isinstance(orphans_out, list)
        assert isinstance(deleted_out, list)
        click.echo(f"Orphans: {len(orphans_out)}")
        if deleted_out:
            click.echo(f"Deleted: {len(deleted_out)}")
