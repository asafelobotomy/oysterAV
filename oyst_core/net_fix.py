"""The Firewall check-up's buttons: ``hardening set fw-defaults``, ``ssh-limit`` and the privacy
fixes (``oyst_core.net_privacy``).

The plan is worked out here from what the user can read (UFW's files, the overview's rules,
``firewall-cmd`` reads); the root helper (``oyst-helper net-fix``) works the same steps out again
from the firewall itself and only then acts. One password prompt per fix.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core.net_fix_steps import (
    FIXES,
    Step,
    firewalld_default_steps,
    ufw_default_steps,
    ufw_ssh_steps,
)
from oyst_core.net_privacy import DONE as PRIVACY_DONE
from oyst_core.net_privacy import FIXES as PRIVACY_FIXES
from oyst_core.net_privacy import privacy_plan
from oyst_core.plan import change, plan_doc, refused

ALL_FIXES = FIXES + PRIVACY_FIXES

_DONE = {
    "fw-defaults": "The firewall now uses the safe defaults.",
    "ssh-limit": "SSH is now rate-limited.",
    **PRIVACY_DONE,
}


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _show_added(view: dict[str, Any]) -> str:
    """``ufw show added`` lines rebuilt from the overview's rules (that command needs root)."""
    lines = []
    for row in view.get("rules") or []:
        if row.get("action") != "allow" or row.get("source") != "anywhere":
            continue
        port, proto = str(row.get("port") or ""), str(row.get("proto") or "any")
        lines.append(f"ufw allow {port if proto == 'any' else f'{port}/{proto}'}")
    return "\n".join(lines)


def planned_steps(fix: str, view: dict[str, Any], root: Path = Path("/")) -> list[Step]:
    backend = view.get("backend") if view.get("on") else ""
    if backend == "ufw":
        if fix == "fw-defaults":
            return ufw_default_steps(
                _read(root / "etc/default/ufw"), _read(root / "etc/ufw/ufw.conf"), active=True
            )
        if not view.get("ssh_in_use"):
            return []
        return ufw_ssh_steps(_show_added(view))
    if backend == "firewalld" and fix == "fw-defaults":
        zone = next((z for z in view.get("zones") or [] if z.get("default")), None)
        if zone is None:
            return []
        from oyst_core.privileged.runner import run_command

        try:
            log = run_command(["firewall-cmd", "--get-log-denied"], timeout=15).stdout
        except (ValueError, OSError):
            log = ""
        return firewalld_default_steps(
            str(zone.get("name")), str(zone.get("target")), list(zone.get("ports") or []), log
        )
    return []


def net_fix_plan(fix: str, view: dict[str, Any] | None = None) -> dict[str, Any]:
    if fix in PRIVACY_FIXES:
        return privacy_plan(fix)
    if fix not in FIXES:
        return refused(f"Unknown fix {fix!r}.")
    if view is None:
        from oyst_core.packs.firewall_view import firewall_overview

        view = firewall_overview(checks=False)
    if not view.get("on"):
        return refused("Turn the firewall on first.")
    if fix == "ssh-limit" and view.get("backend") != "ufw":
        return refused("SSH rate limiting is offered for UFW only.")
    steps = planned_steps(fix, view)
    if not steps:
        return refused("Nothing to change: the firewall already does this.")
    group = "Firewall"
    changes = [change(label, group=group, reversible=True) for label, _ in steps]
    summary = f"Change {len(steps)} firewall setting(s). Asks for your password."
    return plan_doc(summary, changes)


def run_net_fix(fix: str) -> dict[str, Any]:
    """Run ``oyst-helper net-fix <fix>`` (one polkit prompt)."""
    from oyst_core.audit import SecurityAudit
    from oyst_core.packs.firewall import invalidate_firewall_detect_cache
    from oyst_core.privileged.helper import run_privileged_helper

    if fix not in ALL_FIXES:
        return {"ok": False, "error": "unknown fix"}
    res = run_privileged_helper("net-fix", [fix], timeout=300)
    ok = res.returncode == 0
    SecurityAudit().log("net-fix", fix, success=ok)
    invalidate_firewall_detect_cache()
    lines = res.stdout.strip().splitlines()
    if not ok:
        error = what_failed(lines) or (res.stderr or res.stdout or "").strip()
        error = error or f"oyst-helper stopped with code {res.returncode} and said nothing."
        # ``message`` too: oysterAV's own window reads that key.
        return {"ok": False, "error": error[:500], "message": error[:500], "steps": lines}
    notes = [line.removeprefix("note: ") + "." for line in lines if line.startswith("note: ")]
    message = " ".join([_DONE[fix], *notes])
    return {"ok": True, "message": message, "notes": notes, "steps": lines}


def what_failed(lines: list[str]) -> str:
    """The helper's ``FAILED: step (why)`` lines as a sentence, without the steps that worked."""
    bad = [line.removeprefix("FAILED: ") for line in lines if line.startswith("FAILED: ")]
    return "This step failed: " + "; ".join(bad) if bad else ""


__all__ = ["ALL_FIXES", "net_fix_plan", "planned_steps", "run_net_fix", "what_failed"]
