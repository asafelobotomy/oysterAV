"""oyst-cli entry point."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from oyst_cli.cli_group import OystGroup
from oyst_cli.commands import folder_cmd as _folder_cmd  # noqa: F401
from oyst_cli.commands import quarantine_allow as _quarantine_allow  # noqa: F401
from oyst_cli.commands import quarantine_upkeep as _quarantine_upkeep  # noqa: F401
from oyst_cli.commands.alerts_cmd import alerts_group
from oyst_cli.commands.audit_cmd import audit_group
from oyst_cli.commands.auth_cmd import auth_group
from oyst_cli.commands.check_cmd import check_group
from oyst_cli.commands.config_cmd import config_group
from oyst_cli.commands.desktop_cmd import desktop_group
from oyst_cli.commands.doctor import doctor_cmd
from oyst_cli.commands.finding_cmd import finding_group
from oyst_cli.commands.hardening_cmd import hardening_group
from oyst_cli.commands.install_helper_cmd import helper_status_cmd, install_helper_cmd
from oyst_cli.commands.job_cmd import job_group
from oyst_cli.commands.maintenance import maintenance_group
from oyst_cli.commands.news_cmd import news_group
from oyst_cli.commands.pack_install_cmd import packs_group
from oyst_cli.commands.packs import (
    chkrootkit_group,
    clamav_group,
    clamonacc_group,
    fail2ban_group,
    fangfrisch_group,
    firewall_group,
    freshclam_group,
    lynis_group,
    maldet_group,
    rkhunter_group,
    unhide_group,
)
from oyst_cli.commands.protection_cmd import protection_group
from oyst_cli.commands.quarantine import quarantine_group
from oyst_cli.commands.runtime_cmd import runtime_group
from oyst_cli.commands.sandbox_cmd import sandbox_group
from oyst_cli.commands.scan import scan_cmd
from oyst_cli.commands.schedule_cmd import schedule_group
from oyst_cli.commands.services_cmd import services_group
from oyst_cli.commands.setup_cmd import setup_group
from oyst_cli.commands.status import history_group, status_group
from oyst_cli.commands.terminal_cmd import terminal_group
from oyst_cli.commands.updates_cmd import updates_group
from oyst_cli.commands.version_cmd import version_cmd
from oyst_cli.commands.virusevent_cmd import virusevent_group
from oyst_cli.commands.yara_cmd import yara_group
from oyst_core import __version__
from oyst_core.logging_util import log_to_journal, setup_logging
from oyst_core.serve import SCHEMA_VERSION, RpcServer


@click.group(cls=OystGroup)
@click.option("-v", "--verbose", is_flag=True)
@click.version_option(
    __version__, "--version", prog_name="oysterAV", message="%(prog)s %(version)s"
)
@click.pass_context
def cli(ctx: click.Context, verbose: bool) -> None:
    """oyst-cli — Linux security orchestrator backend for oysterAV."""
    ctx.ensure_object(dict)
    ctx.obj["verbose"] = verbose
    setup_logging(verbose)


_SERVE_EPILOG = """
Examples:
  oyst-cli serve
  oyst-cli serve --foreground
  oyst-cli serve --socket /tmp/oyst.sock
"""


@cli.command("serve", epilog=_SERVE_EPILOG)
@click.option("--socket", type=click.Path(), default=None)
@click.option(
    "--schema-version",
    default=SCHEMA_VERSION,
    type=int,
    help=f"Reject if not equal to server schema (currently {SCHEMA_VERSION})",
)
@click.option(
    "--foreground",
    is_flag=True,
    help="Kept for compatibility; serve always runs in the foreground",
)
@click.option(
    "--idle-exit",
    type=click.FloatRange(min=0),
    default=0.0,
    show_default=True,
    help="Exit after this many seconds with no connections and no active job (0 = never)",
)
def serve_cmd(socket: str | None, schema_version: int, foreground: bool, idle_exit: float) -> None:
    """Start JSON-RPC backend for GUI clients (always foreground)."""
    del foreground  # accepted for GUI-contract / docs compatibility
    if schema_version != SCHEMA_VERSION:
        click.echo(
            f"Error: unsupported schema version {schema_version} "
            f"(server schema is {SCHEMA_VERSION})",
            err=True,
        )
        raise SystemExit(2)
    path = Path(socket) if socket else None
    click.echo(f"oyst-cli serve on {path or 'default socket'} (schema v{SCHEMA_VERSION})")
    if not sys.stderr.isatty():
        log_to_journal()
    RpcServer(path, idle_exit=idle_exit).serve_forever()


def _register_commands() -> None:
    cli.add_command(doctor_cmd)
    cli.add_command(alerts_group)
    cli.add_command(version_cmd)
    cli.add_command(status_group)
    cli.add_command(hardening_group)
    cli.add_command(check_group)
    cli.add_command(yara_group)
    cli.add_command(sandbox_group)
    cli.add_command(history_group)
    cli.add_command(finding_group)
    cli.add_command(scan_cmd)
    cli.add_command(job_group)
    cli.add_command(virusevent_group)
    cli.add_command(maintenance_group)
    cli.add_command(quarantine_group)
    cli.add_command(protection_group)
    cli.add_command(config_group)
    cli.add_command(schedule_group)
    cli.add_command(desktop_group)
    cli.add_command(news_group)
    cli.add_command(updates_group)
    cli.add_command(setup_group)
    cli.add_command(audit_group)
    cli.add_command(terminal_group)
    cli.add_command(install_helper_cmd)
    cli.add_command(helper_status_cmd)
    cli.add_command(services_group)
    cli.add_command(auth_group)
    cli.add_command(packs_group)
    cli.add_command(runtime_group)
    for grp in (
        clamav_group,
        freshclam_group,
        fangfrisch_group,
        clamonacc_group,
        rkhunter_group,
        chkrootkit_group,
        lynis_group,
        maldet_group,
        firewall_group,
        fail2ban_group,
        unhide_group,
    ):
        cli.add_command(grp)


_register_commands()


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
