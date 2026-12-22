"""``oyst-cli sandbox``: open a downloaded AppImage, program or script in a sandbox.

``run PATH`` copies the file into oysterAV's sandbox folder, scans the copy (the same
``oyst-cli scan --ndjson`` other apps use: exit 0 clean, 1 threat, anything else unchecked) and
only then starts it under bubblewrap (``oyst_core.app_sandbox``). A flagged or unchecked copy is
deleted and never runs. ``--dry-run`` shows what the app would get. ``clean`` deletes every
sandbox's private home.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

import click

from oyst_cli.output import emit


@click.group("sandbox")
def sandbox_group() -> None:
    """Open downloaded apps and scripts in a sandbox, scanned first."""


def _scan(path: Path) -> tuple[int, str]:
    """(exit code, threat or error) from oyst-cli scan --ndjson on one file."""
    argv = [sys.executable, "-m", "oyst_cli.main", "scan", str(path), "--ndjson"]
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=600, check=False)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 2, str(exc)
    last: dict = {}
    for line in res.stdout.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict) and doc.get("event") == "result":
            last = doc
    names = sorted({str(f.get("threat_name") or "") for f in last.get("findings") or []} - {""})
    errors = [str(e.get("error") or "") for e in last.get("pack_errors") or []]
    return res.returncode, ", ".join(names) or "; ".join(errors)[:200] or res.stderr.strip()[-200:]


def _notify(text: str) -> None:
    tool = shutil.which("notify-send")
    if tool:
        subprocess.run(
            [tool, "-a", "oysterAV", "-i", "oysterav", "oysterAV sandbox", text], check=False
        )  # noqa: S603


@sandbox_group.command("run", context_settings={"ignore_unknown_options": True})
@click.argument("path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("args", nargs=-1, type=click.UNPROCESSED)
@click.option("--network", is_flag=True, help="Let the app reach the network (off by default).")
@click.option("--dry-run", is_flag=True, help="Show what the app would get; run nothing.")
@click.option("--notify", is_flag=True, help="Say why it didn't start in a desktop notification.")
@click.option("--json", "json_mode", is_flag=True)
def sandbox_run_cmd(
    path: Path, args: tuple[str, ...], network: bool, dry_run: bool, notify: bool, json_mode: bool
) -> None:
    """Scan PATH, then start it in a sandbox (ARGS go to the app)."""
    from oyst_core import app_sandbox as sb

    kind = sb.kind_of(path)

    def refuse(message: str, code: int = 2) -> NoReturn:
        if notify:
            _notify(message)
        emit({"ok": False, "error": message, "path": str(path)}, json_mode=json_mode)
        raise SystemExit(code)

    if not kind:
        refuse("That isn't an app or a script (no program header and no #! line).")
    if not shutil.which("bwrap"):
        refuse("bubblewrap isn't installed (pacman -S bubblewrap).")
    name = sb.sandbox_name(path)
    if dry_run:
        emit(
            {
                "ok": True,
                "dry_run": True,
                "path": str(path),
                "kind": kind,
                "sandbox": str(sb.sandbox_dir(name)),
                "gets": sb.what_it_gets(network=network),
            },
            json_mode=json_mode,
        )
        return
    app = sb.stage(path, name)
    code, found = _scan(app)
    if code != 0:
        app.unlink(missing_ok=True)
        if code == 1:
            refuse(f"Not started: oysterAV found {found or 'a threat'} in {path.name}.", 1)
        refuse(f"Not started: {path.name} couldn't be checked ({found or 'scanner busy'}).", 3)
    from oyst_core.wayland_context import Unavailable, restricted_display

    env = dict(os.environ)
    home = sb.sandbox_dir(name) / "home"
    with contextlib.ExitStack() as stack:
        display, note = None, ""
        runtime = env.get("XDG_RUNTIME_DIR", "")
        try:
            display = stack.enter_context(
                restricted_display(runtime, env.get("WAYLAND_DISPLAY", ""), name, Path(runtime))
            )
        except Unavailable as exc:
            if env.get("WAYLAND_DISPLAY"):
                note = f" This desktop can't hold the screen and clipboard back from it ({exc})."
        argv = sb.bwrap_argv(
            app, home, kind, network=network, env=env, args=list(args), display=display
        )
        argv[0] = shutil.which("bwrap") or "bwrap"
        if not json_mode:
            where = sb.sandbox_dir(name)
            click.echo(f"Scanned clean. Starting {path.name} in a sandbox ({where}).{note}")
        rc = subprocess.run(argv, check=False).returncode  # noqa: S603 (argv from fixed parts)
    if json_mode:
        emit({"ok": rc == 0, "path": str(path), "kind": kind, "exit_code": rc}, json_mode=True)
    raise SystemExit(rc)


@sandbox_group.command("clean")
@click.option("--json", "json_mode", is_flag=True)
def sandbox_clean_cmd(json_mode: bool) -> None:
    """Delete every sandbox's copied app and private home."""
    from oyst_core.app_sandbox import sandbox_dir

    base = sandbox_dir("x").parent
    removed = sorted(p.name for p in base.iterdir()) if base.is_dir() else []
    if base.is_dir():
        shutil.rmtree(base)
    emit({"ok": True, "removed": removed}, json_mode=json_mode)


__all__ = ["sandbox_group"]
