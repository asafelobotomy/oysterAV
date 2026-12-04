"""`oyst-cli status folder`: what oysterAV knows about one folder (for file managers)."""

from __future__ import annotations

import click

from oyst_cli.commands.status import status_group
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.folder_state import folder_state


@status_group.command(
    "folder",
    epilog="""
Examples:
  oyst-cli status folder ~/Downloads --json
""",
)
@click.argument("folder", type=click.Path(file_okay=False))
@json_option
def status_folder_cmd(folder: str, json_mode: bool) -> None:
    """Flagged files in FOLDER, its last scan, and whether it is watched. Starts no scan."""
    data = folder_state(folder)
    if json_mode:
        emit(data, json_mode=True)
        return
    click.echo("Watched as files change" if data["watched"] else "Not watched as files change")
    last = data["last_scan"]
    if last:
        result = "clean" if last["clean"] else "with findings"
        click.echo(f"Last scanned {last['finished_at']} ({result})")
    else:
        click.echo("Never scanned")
    for row in data["flagged"]:
        click.echo(f"  flagged: {row['path']} ({row['threat']})")
