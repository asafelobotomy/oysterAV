"""``oyst-cli firewall apps overview|change``: OpenSnitch, the per-app firewall, for uQ Settings.

``overview`` reads as the user (no password); ``change CHANGE`` takes one positional argument
(uQ appends arguments, never options) and ``--dry-run --json`` for the confirmation sheet's plan.
CHANGE is on, off, mode-watch, mode-block, essentials, app-allow:/PATH, app-block:/PATH,
rule-on:NAME, rule-off:NAME or rule-delete:NAME. The work is in ``oyst_core.snitch_change``.
"""

from __future__ import annotations

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.output import emit


def register_apps_commands(firewall_group: click.Group) -> None:
    @firewall_group.group("apps")
    def apps_group() -> None:
        """Which apps may go online (OpenSnitch)."""

    @apps_group.command("overview")
    @click.option("--json", "json_mode", is_flag=True)
    def apps_overview(json_mode: bool) -> None:
        """OpenSnitch's state, rules, recently blocked apps and the essentials check."""
        from oyst_core.snitch_view import snitch_overview

        emit(snitch_overview(), json_mode=json_mode)

    @apps_group.command("change")
    @click.argument("what")
    @click.option("--confirm", is_flag=True)
    @click.option("--dry-run", is_flag=True, help="Print the plan; change nothing")
    @click.option("--json", "json_mode", is_flag=True)
    def apps_change_cmd(what: str, confirm: bool, dry_run: bool, json_mode: bool) -> None:
        """Make one OpenSnitch change (see the module help for CHANGE)."""
        from oyst_core.snitch_change import apps_change

        require_confirm(confirm, dry_run=dry_run, message="--confirm required to change OpenSnitch")
        doc = apps_change(what, dry_run=dry_run)
        if dry_run:
            if json_mode:
                emit({"ok": True, "dry_run": True, **doc}, json_mode=True)
            else:
                click.echo(doc["reason"] if doc.get("would_refuse") else doc["summary"])
            return
        emit(doc, json_mode=json_mode)
        if not doc.get("ok"):
            raise SystemExit(2)
