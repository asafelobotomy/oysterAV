"""Deal with what a scan found: approve, repair or quarantine one finding."""

from __future__ import annotations

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.events import EventLog
from oyst_core.finding_actions import (
    ACTIONS,
    CHECKS,
    THREATS,
    approved_list,
    open_findings,
    plan_action,
    run_action,
)
from oyst_core.models import ExitCode


@click.group("finding")
def finding_group() -> None:
    """Approve, repair or quarantine what the last scan found."""


@finding_group.command("list")
@json_option
def list_cmd(json_mode: bool) -> None:
    """What the last scan left for you, with the name each action needs."""
    last = EventLog().history(limit=1)
    rows = open_findings(str(last[0]["job_id"])) if last else []
    if json_mode:
        emit(rows, json_mode=True)
        return
    if not rows:
        click.echo("Nothing to deal with.")
    for row in rows:
        fix = "repair, " if row["repair_package"] else ""
        fix += "quarantine, " if row["can_quarantine"] else ""
        click.echo(f"{row['ref']}  {row['message'] or row['threat_name']}  ({fix}approve)")
        if row["note"]:
            click.echo(f"              {row['note']}")


@finding_group.command("approved")
@json_option
def approved_cmd(json_mode: bool) -> None:
    """What you approved as not a threat."""
    rows = approved_list()
    if json_mode:
        emit(rows, json_mode=True)
        return
    if not rows:
        click.echo("Nothing is approved.")
    for row in rows:
        click.echo(f"{row['ref']}  {row['path']}  {row['title']}")


@finding_group.command(
    "do",
    epilog=f"""
Examples:
  oyst-cli finding do approve 1a2b3c4d5e6f --dry-run --json
  oyst-cli finding do approve {CHECKS} --confirm      # every "Check" of the last scan
  oyst-cli finding do quarantine {THREATS} --confirm  # every open threat
  oyst-cli finding do undo 1a2b3c4d5e6f --confirm     # put back what oysterAV removed
  oyst-cli finding do repair 1a2b3c4d5e6f --confirm   # reinstall the file's package
  oyst-cli finding do unapprove 1a2b3c4d5e6f --confirm   # report an approved one again
""",
)
@click.argument("action", type=click.Choice(ACTIONS))
@click.argument("ref")
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True)
@json_option
def do_cmd(action: str, ref: str, confirm: bool, dry_run: bool, json_mode: bool) -> None:
    """Deal with the finding named REF (see `finding list` and `alerts list`)."""
    require_confirm(confirm, dry_run=dry_run, message=f"--confirm required to {action} a finding")
    if dry_run:
        plan = plan_action(action, ref)
        if json_mode:
            emit({"ok": True, "dry_run": True, **plan}, json_mode=True)
            return
        click.echo(plan["summary"])
        for item in plan["changes"]:
            click.echo(f"  {item['label']}: {item.get('detail', '')}")
        return
    result = run_action(action, ref)
    if json_mode:
        emit(result, json_mode=True)
    else:
        click.echo(result.get("message") or f"Error: {result.get('error')}", err=not result["ok"])
    if not result["ok"]:
        raise SystemExit(int(ExitCode.ERROR))


__all__ = ["finding_group"]
