"""Quarantine: files restored with "stop flagging this file"."""

from __future__ import annotations

import click

from oyst_cli.commands.quarantine import quarantine_group
from oyst_cli.confirm import require_confirm
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.models import ExitCode
from oyst_core.quarantine_allow import forget, list_allowed


@quarantine_group.command("allowed")
@json_option
def allowed_cmd(json_mode: bool) -> None:
    """List files oysterAV was told to stop flagging."""
    rows = list_allowed()
    if json_mode:
        emit(rows, json_mode=True)
        return
    if not rows:
        click.echo("No files are allowed.")
    for row in rows:
        click.echo(f"{row['sha256'][:16]}…  {row['name']}  ({row['threat_name'] or 'unknown'})")


@quarantine_group.command("forget")
@click.argument("sha256")
@click.option("--confirm", is_flag=True)
@json_option
def forget_cmd(sha256: str, confirm: bool, json_mode: bool) -> None:
    """Flag a file again: take it off the allowed list (full SHA-256 or its start)."""
    require_confirm(confirm, dry_run=False, message="--confirm required to flag a file again")
    wanted = sha256.strip().lower().rstrip("…")
    matches = [r["sha256"] for r in list_allowed() if r["sha256"].startswith(wanted)]
    if len(wanted) < 8 or len(matches) != 1:
        message = "no single allowed file matches that SHA-256"
        if json_mode:
            emit({"ok": False, "error": message}, json_mode=True)
        else:
            click.echo(f"Error: {message}", err=True)
        raise SystemExit(int(ExitCode.ERROR))
    forget(matches[0])
    emit({"ok": True, "sha256": matches[0]}, json_mode=json_mode)
