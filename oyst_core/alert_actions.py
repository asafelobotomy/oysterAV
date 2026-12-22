"""Doing what a person picked for an alert, from its notification, the uQ page or the terminal."""

from __future__ import annotations

import shutil
import subprocess
from datetime import timedelta
from typing import Any

from oyst_core import alerts

PUT_BACK = "You put it back. The next scan removes it again unless you say it's safe"
ACTIONS = ("undo", "delete", "quarantine", "quarantine-all", "approve", "details", "dismiss")


def _vault() -> Any:
    from oyst_core.quarantine import QuarantineVault
    from oyst_core.vaults import open_vault

    return open_vault(QuarantineVault)


def open_security() -> bool:
    """Open the Security page in uQ Settings, or oysterAV's own window."""
    for argv in (["uq-settings", "--page", "oysterav-security"], ["oysterav"]):
        if shutil.which(argv[0]):
            subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return True
    return False


def as_findings() -> list[dict[str, Any]]:
    """Open alerts in the shape of a scan's findings, so every screen can offer the same buttons."""
    from oyst_core.alerts_show import describe
    from oyst_core.threat_response import HELD_SYSTEM

    out = []
    for row in alerts.listing():
        if not row["open"]:
            continue
        threat = row["kind"] != alerts.SUSPICIOUS
        out.append(
            {
                "pack": str(row.get("pack") or "clamav"),
                "path": row["path"],
                "threat_name": row["threat"],
                "severity": "high" if threat else "medium",
                "message": "",
                "note": describe(row)[1],
                "ref": row["id"],
                "can_quarantine": row.get("why") != HELD_SYSTEM,
                "repair_package": "",
                # Stamped in whole seconds, so a file written in that second isn't "changed since".
                "at": (alerts.when(row) + timedelta(seconds=1)).isoformat(),
            }
        )
    return out


def close_for(path: str) -> None:
    """The file was dealt with elsewhere: its alerts need nobody any more."""
    rows = [r for r in alerts.listing() if r["open"] and r.get("path") == path]
    if rows:
        alerts.mark(rows, done=True, shown=True)


def act(action: str, alert_id: str) -> dict[str, Any]:
    """``{"ok", "message"}`` or ``{"ok": False, "error"}``."""
    if action not in ACTIONS:
        return {"ok": False, "error": f"unknown action: {action}"}
    if action == "quarantine-all":
        from oyst_core.finding_actions import THREATS, run_action

        return run_action("quarantine", THREATS)
    row = alerts.get(alert_id)
    if row is None:
        return {"ok": False, "error": "That alert is no longer there."}
    if action == "details":
        opened = open_security()
        return {"ok": opened, "message": "Opened."} if opened else {"ok": False, "error": "no app"}
    path, threat = str(row.get("path") or ""), str(row.get("threat") or "")
    try:
        if action in ("undo", "delete"):
            entry = int(row.get("entry") or 0)
            if not entry:
                return {"ok": False, "error": "That file isn't in quarantine."}
            if action == "undo":
                # One click puts it back; it never also approves known malware for good. That
                # is its own, deliberate answer to the alert this leaves behind.
                back = _vault().restore(entry, allow_detected=True)
                source = str(row.get("source") or "scan")
                alerts.add(
                    [
                        alerts.make(
                            alerts.HELD, path=str(back), threat=threat, source=source, why=PUT_BACK
                        )
                    ]
                )
                message = (
                    "It is back where it was. It still counts as a threat until you say it's safe."
                )
            else:
                _vault().delete(entry)
                message = "Deleted for good."
        elif action in ("quarantine", "approve"):
            if not row["open"]:
                return {"ok": False, "error": "The file changed or is gone, so nothing was done."}
            if action == "quarantine":
                from oyst_core.quarantine_meta import found_context

                _vault().add(path, threat, context=found_context("clamav", "", "you"))
                message = "Moved to quarantine."
            else:
                from oyst_core.quarantine_allow import approve_file

                approve_file(path, threat)
                message = "Approved. It isn't flagged again unless it changes."
        else:
            message = "Dismissed."
    except KeyError:
        return {"ok": False, "error": "That file is no longer in quarantine."}
    except (OSError, ValueError, RuntimeError) as exc:
        return {"ok": False, "error": str(exc) or "that didn't work"}
    alerts.mark([row], done=True, shown=True)
    if action in ("quarantine", "approve"):
        from oyst_core.finding_actions import settle_path

        settle_path(path)
    return {"ok": True, "message": message}


__all__ = ["ACTIONS", "act", "as_findings", "close_for", "open_security"]
