"""``oyst-cli check``: the threat check-up (start-up items, running programs, rootkit check).

Fixes go through ``oyst-cli hardening set startup-off-ID`` so the uQ page needs no new
commands; ``check startup-on ID`` puts a switched-off item back.
"""

from __future__ import annotations

import click

from oyst_cli.output import emit


@click.group("check")
def check_group() -> None:
    """Threat check-up: what starts on its own, what is running, the last rootkit check."""


@check_group.command(
    "run",
    epilog="""
Examples:
  oyst-cli check run --json
  oyst-cli check run --scan --json
  oyst-cli check run --online --json
""",
)
@click.option("--scan", is_flag=True, help="Also virus-scan the programs that matter")
@click.option("--online", is_flag=True, help="Also ask the AUR who maintains your AUR packages now")
@click.option("--json", "json_mode", is_flag=True)
def check_run_cmd(scan: bool, online: bool, json_mode: bool) -> None:
    """Read start-up items, running programs, packages and browser extensions."""
    from oyst_core.checkup import run

    doc = run(scan=scan, online=online)
    if json_mode:
        emit(doc, json_mode=True)
        return
    click.echo(
        f"{doc['startup_total']} start-up items, {doc['process_total']} programs running, "
        f"{doc['packages_total']} AUR packages, {doc['extensions_total']} browser extensions; "
        f"{doc['counts']['warn']} to look at, {doc['counts']['info']} notes."
    )
    for row in doc["rows"]:
        mark = {"warn": "!", "info": "i"}.get(row["state"], " ")
        click.echo(f" {mark} [{row['group']}] {row['title']}: {row['detail']}")
        if row["action"]:
            click.echo(f"     fix: oyst-cli hardening set {row['action']} --confirm")


@check_group.command("startup-on")
@click.argument("item_id")
@click.option("--json", "json_mode", is_flag=True)
def check_startup_on_cmd(item_id: str, json_mode: bool) -> None:
    """Put back a start-up item oysterAV switched off."""
    from oyst_core.startup_fix import restore

    result = restore(item_id)
    emit(result, json_mode=json_mode)
    if not result.get("ok"):
        raise SystemExit(2)
