"""Alerts as desktop notifications with choices: what happened, and what can be done about it.

Each notification is one small ``notify-send`` that waits for a click and then runs
``oyst-cli alerts do``; oysterAV itself does not stay running for it.
"""

from __future__ import annotations

import html
import logging
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import alerts

_logger = logging.getLogger(__name__)
Button = tuple[str, str]  # action, label
DETAILS: Button = ("details", "Open Security")
MOVE: Button = ("quarantine", "Quarantine")
SAFE: Button = ("approve", "It's safe")
_SEPARATE = 2  # more alerts of one kind than this become one notification
_OLD = timedelta(days=14)  # not worth interrupting a login for any more

# "$@" is the notify-send command line; its output is the button that was clicked.
_WAIT = (
    'id=$1; shift; pick=$("$@") || exit 1; [ -z "$pick" ] || exec oyst-cli alerts do "$pick" "$id"'
)


def _name(path: str) -> str:
    clean = "".join(c if c.isprintable() else "?" for c in Path(path).name)
    return clean if len(clean) <= 60 else clean[:57] + "…"


def _place(path: str) -> str:
    folder = str(Path(path).parent)
    home = str(Path.home())
    return "~" + folder[len(home) :] if folder == home or folder.startswith(home + "/") else folder


def _keep_days() -> int:
    from oyst_core.config import load_config

    return load_config().quarantine.keep_days


def buttons(row: dict[str, Any]) -> list[Button]:
    from oyst_core.sysvault import system_vault_active
    from oyst_core.threat_response import HELD_SYSTEM

    kind = row.get("kind")
    if kind == alerts.QUARANTINED:
        out: list[Button] = [("undo", "It's safe, put it back")]
        if system_vault_active():  # the password prompt is the "are you sure"
            out.append(("delete", "Delete now"))
        return [*out, DETAILS]
    if kind == alerts.FAILED:
        return [MOVE, DETAILS]
    if kind in (alerts.HELD, alerts.SUSPICIOUS):
        return [DETAILS] if row.get("why") == HELD_SYSTEM else [MOVE, SAFE, DETAILS]
    return [DETAILS]


def describe(row: dict[str, Any]) -> tuple[str, str]:
    """(title, text) for one alert, in plain words."""
    path, threat = str(row.get("path") or ""), str(row.get("threat") or "")
    name, by, why = _name(path), str(row.get("source") or "scan"), str(row.get("why") or "")
    found = f"{threat} was found in {_place(path)} by the {by}"
    if by == "real-time protection":
        found = f"{threat} was found in {_place(path)} by real-time protection"
    if row.get("kind") == alerts.QUARANTINED:
        closed = " The program running from it was closed." if row.get("stopped") else ""
        days = _keep_days()
        end = f" and is deleted after {days} days" if days else ""
        return (
            f"Threat removed: {name}",
            f"{found} and moved to quarantine.{closed} It can't run there{end}.",
        )
    if row.get("kind") == alerts.STOPPED:
        return (
            f"Threat stopped: {name}",
            f"{threat} was running without a file on disk, found by the {by}. It was closed. "
            "Restart the computer and run a full scan to be sure nothing else is left.",
        )
    if row.get("kind") == alerts.FAILED:
        return (
            f"Threat still here: {name}",
            f"{found}, but could not be moved to quarantine: {why or 'unknown reason'}. "
            "Don't open it.",
        )
    if row.get("kind") == alerts.HELD:
        return f"Threat found, your choice: {name}", f"{found}. {why}."
    if row.get("kind") == alerts.SUSPICIOUS:
        return (
            f"Suspicious file: {name}",
            f"{found}. This rule can misfire, so nothing was moved. "
            "Quarantine it unless you know where it came from.",
        )
    return "Security check needs a look", str(row.get("text") or "")


def describe_many(kind: str, rows: list[dict[str, Any]]) -> tuple[str, str]:
    names = ", ".join(_name(str(r.get("path") or "")) for r in rows[:3])
    more = f" and {len(rows) - 3} more" if len(rows) > 3 else ""
    if kind == alerts.QUARANTINED:
        return f"{len(rows)} threats removed", f"Moved to quarantine: {names}{more}."
    if kind == alerts.STOPPED:
        return f"{len(rows)} threats stopped", f"Closed: {names}{more}."
    if kind == alerts.FAILED:
        return f"{len(rows)} threats still here", f"Could not be moved: {names}{more}."
    if kind == alerts.HELD:
        why = str(rows[0].get("why") or "They were left where they are")
        return f"{len(rows)} files need your choice", f"{names}{more}. {why}."
    if kind == alerts.SUSPICIOUS:
        return f"{len(rows)} suspicious files", f"Nothing was moved: {names}{more}."
    return "Security check needs a look", " ".join(str(r.get("text") or "") for r in rows[:3])


def pending() -> list[dict[str, Any]]:
    """Alerts nobody has been shown yet and that still mean something."""
    now = datetime.now()
    return [
        r
        for r in alerts.listing()
        if not r["shown"]
        and not r["done"]
        and (r["open"] or r.get("kind") not in alerts.NEEDS_YOU)
        and now - alerts.when(r) < _OLD
    ]


def _batches(rows: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    kinds: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        kinds.setdefault(str(row.get("kind")), []).append(row)
    out: list[list[dict[str, Any]]] = []
    for group in kinds.values():
        out += [group] if len(group) > _SEPARATE else [[r] for r in group]
    return out


def _command(batch: list[dict[str, Any]], *, actions: bool) -> list[str]:
    kind = str(batch[0].get("kind"))
    title, text = describe(batch[0]) if len(batch) == 1 else describe_many(kind, batch)
    calm = kind in (alerts.SUSPICIOUS, alerts.SYSTEM)
    handled = kind in (alerts.QUARANTINED, alerts.STOPPED)
    argv = [
        "notify-send",
        "--app-name=oysterAV",
        f"--icon=security-{'high' if handled else 'low'}",
        f"--urgency={'normal' if calm else 'critical'}",
        "--category=device.error" if kind == alerts.FAILED else "--category=device",
    ]
    if not calm:  # uQ's sound packs have a threat sound; other themes fall back
        argv.append("--hint=string:sound-name:uq-security-threat")
    if actions:
        shown = [DETAILS]
        if len(batch) == 1:
            shown = buttons(batch[0])
        elif kind in (alerts.HELD, alerts.FAILED):
            shown = [("quarantine-all", "Quarantine all"), DETAILS]
        argv += [f"--action={key}={label}" for key, label in shown]
    return [*argv, "--", title[:200], html.escape(text[:600], quote=False)]


def _can_click() -> bool:
    try:
        done = subprocess.run(
            ["notify-send", "--help"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return "--action" in done.stdout


def _send(argv: list[str], alert_id: str, *, actions: bool) -> bool:
    """True once the notification is on screen (or was accepted)."""
    try:
        if not actions:
            done = subprocess.run(argv, capture_output=True, timeout=15, check=False)
            return done.returncode == 0
        proc = subprocess.Popen(
            ["/bin/sh", "-c", _WAIT, "oysterav-alert", alert_id, *argv],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    try:
        return proc.wait(timeout=1.5) == 0  # no notification service: it fails at once
    except subprocess.TimeoutExpired:
        return True  # on screen, waiting for a click


def show(*, wait_s: float = 0) -> dict[str, Any]:
    """Send every pending alert. ``wait_s``: how long to wait for a desktop that is starting."""
    rows = pending()
    if not rows:
        return {"ok": True, "shown": 0}
    if shutil.which("notify-send") is None:
        return {"ok": False, "shown": 0, "error": "notify-send is not installed"}
    clickable = _can_click()
    end = time.monotonic() + wait_s
    shown = 0
    for batch in _batches(rows):
        argv = _command(batch, actions=clickable)
        while not _send(argv, str(batch[0]["id"]), actions=clickable):
            if time.monotonic() >= end:
                _logger.warning("[OYSTERAV-014] a threat alert could not be shown")
                return {"ok": False, "shown": shown, "error": "no notification service"}
            time.sleep(3)
        alerts.mark(batch, shown=True)
        shown += len(batch)
    return {"ok": True, "shown": shown}


def say(title: str, text: str = "") -> None:
    """A plain notification, for the result of a click."""
    argv = ["notify-send", "--app-name=oysterAV", "--icon=security-medium", "--", title]
    try:
        subprocess.run(
            [*argv, html.escape(text, quote=False)], capture_output=True, timeout=15, check=False
        )
    except (OSError, subprocess.SubprocessError):
        _logger.warning("[OYSTERAV-014] the result of a choice could not be shown")


__all__ = ["buttons", "describe", "describe_many", "pending", "say", "show"]
