"""CLI: tamper protection (the guard, locked settings, the one off switch)."""

from __future__ import annotations

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.models import ExitCode
from oyst_core.protection import protection_status, set_protection

_EPILOG = """
Protection keeps the scanners on, the settings locked and the quarantine out of
reach. Turning it off is one deliberate step: it asks for an administrator's
password and records who did it and why. Removing the package still works as
it always has; oysterAV never blocks an administrator.
"""


@click.group("protection", epilog=_EPILOG)
def protection_group() -> None:
    """Tamper protection: status, on, off."""


@protection_group.command("status")
@json_option
def status_cmd(json_mode: bool) -> None:
    """Show whether protection is on, what is locked and what the guard fixed."""
    status = protection_status()
    if json_mode:
        emit(status, json_mode=True)
        return
    if not status["available"]:
        click.echo("Protection is not available on this install (no system package).")
        return
    line = f"Protection is {status['state'] if status['state'] != 'unset' else 'off'}"
    if status["state"] == "off" and status["changed_by"]:
        line += f" (turned off by {status['changed_by']}: {status['off_reason']})"
    click.echo(line)
    for problem in status["problems"]:
        click.echo(f"  problem: {problem}")
    if status["locked"]:
        click.echo(f"Locked settings: {', '.join(status['locked'])}")
    for event in status["events"]:
        click.echo(f"  {event.get('at', '')}  {event.get('message', '')}")


def _change(on: bool, reason: str, json_mode: bool) -> None:
    result = set_protection(on, reason)
    if json_mode:
        emit(result, json_mode=True)
    elif result.get("ok"):
        click.echo(f"Protection is {'on' if on else 'off'}.")
        for problem in result.get("problems", []):
            click.echo(f"  problem: {problem}")
    else:
        click.echo(f"Error: {result.get('error')}", err=True)
    if not result.get("ok"):
        raise SystemExit(int(ExitCode.ERROR))


@protection_group.command("on")
@json_option
def on_cmd(json_mode: bool) -> None:
    """Turn protection on: start the guard and lock today's protection settings."""
    _change(True, "", json_mode)


@protection_group.command("off")
@click.option("--reason", default="", help="Why; kept in the tamper log.")
@click.option("--confirm", is_flag=True)
@json_option
def off_cmd(reason: str, confirm: bool, json_mode: bool) -> None:
    """Turn protection off (administrator's password; recorded with the reason)."""
    require_confirm(confirm, dry_run=False, message="--confirm required to turn protection off")
    _change(False, reason, json_mode)
