"""oyst-cli alerts: what oysterAV did by itself, and what still needs a person."""

from __future__ import annotations

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.output import emit


@click.group("alerts")
def alerts_group() -> None:
    """Threats oysterAV dealt with or found, with the choices for each."""


@alerts_group.command("list")
@click.option("--json", "json_mode", is_flag=True)
def alerts_list_cmd(json_mode: bool) -> None:
    """Every alert of the last 90 days, newest first."""
    from oyst_core import alerts
    from oyst_core.alerts_show import buttons, describe

    rows = []
    for row in alerts.listing():
        title, text = describe(row)
        choices = [key for key, _label in buttons(row)] if not row["done"] else []
        rows.append({**row, "title": title, "text": text, "actions": choices})
    if json_mode:
        emit(rows, json_mode=True)
        return
    for row in rows:
        click.echo(f"{row['at']}  {row['id']}  {row['title']}\n    {row['text']}")
    if not rows:
        click.echo("No alerts.")


@alerts_group.command("show")
@click.option("--wait", "wait_s", type=click.FloatRange(0, 600), default=0, show_default=True)
@click.option("--json", "json_mode", is_flag=True)
def alerts_show_cmd(wait_s: float, json_mode: bool) -> None:
    """Send new alerts as notifications (what the user service runs)."""
    from oyst_core.alerts_show import show

    emit(show(wait_s=wait_s), json_mode=json_mode)


@alerts_group.command("do")
@click.argument(
    "action",
    type=click.Choice(
        ["undo", "delete", "quarantine", "quarantine-all", "approve", "details", "dismiss"]
    ),
)
@click.argument("alert_id")
@click.option("--confirm", is_flag=True, help="Needed for delete without the system vault.")
@click.option("--json", "json_mode", is_flag=True)
def alerts_do_cmd(action: str, alert_id: str, confirm: bool, json_mode: bool) -> None:
    """Do what was picked for an alert, and say how it went.

    undo puts a quarantined file back and asks whether it is safe; delete removes it for good.
    """
    import sys

    from oyst_core import alerts
    from oyst_core.alert_actions import act
    from oyst_core.alerts_show import say, show
    from oyst_core.sysvault import system_vault_active

    if action == "delete" and not system_vault_active():
        require_confirm(confirm, message="--confirm required to delete for good")
    result = act(action, alert_id)
    if not sys.stdout.isatty() and not json_mode and action != "details":
        # Clicked in a notification: the answer goes there too.
        say("Done" if result["ok"] else "Nothing changed", _words(result))
        if not result["ok"]:  # the password was cancelled, say: the choice is still open
            alerts.offer_again(alert_id)
            show()
    emit(result, json_mode=json_mode)
    if not result["ok"]:
        raise SystemExit(2)


def _words(result: dict) -> str:
    return str(result.get("message") or result.get("error") or "")
