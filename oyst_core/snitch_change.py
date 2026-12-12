"""The OpenSnitch changes uQ Settings can make (``oyst-cli firewall apps change CHANGE``).

Each change has a plan for its confirmation sheet (``dry_run``) and then runs as
``oyst-helper net-fix snitch-...`` (one password prompt); see ``helper_snitch`` for the root side.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core import snitch_rules as sr
from oyst_core.plan import change, plan_doc, refused
from oyst_core.privileged.helper_snitch import is_snitch
from oyst_core.snitch_view import snitch_overview

G = "Apps going online"


def _others_first(view: dict[str, Any]) -> list[str]:
    return [
        r["name"]
        for r in view["rules"]
        if r["enabled"] and r["action"] == "allow" and not r["ours"] and not r["first"]
    ]


def _essential_changes() -> list[dict[str, Any]]:
    return [
        change(f"Allow {item['label']}", group=G, detail=item["why"], reversible=True)
        for item in sr.ESSENTIALS.values()
    ]


def _problem(what: str, view: dict[str, Any]) -> str:
    if not view["installed"]:
        return "OpenSnitch isn't installed. Bindle's Security group has it."
    if what == "on" and view["active"]:
        return "OpenSnitch is already on."
    if what == "off" and not view["active"] and not view["enabled"]:
        return "OpenSnitch is already off."
    if what in ("on", "off"):
        return ""
    if not view["active"]:
        return "Turn OpenSnitch on first."
    if not view["read"]["ok"] and what != "essentials":
        return view["read"]["message"] or "oysterAV can't read OpenSnitch's rules right now."
    if what == "mode-block" and view["mode"] == "block":
        return "Apps you haven't allowed are already blocked."
    if what == "mode-watch" and view["mode"] != "block":
        return "OpenSnitch already lets apps out unless a rule blocks them."
    if what.startswith("rule-"):
        name = what.partition(":")[2]
        if not any(r["name"] == name for r in view["rules"]):
            return f"There's no rule called {name}."
    if what.startswith("app-"):
        path = what.partition(":")[2]
        if not Path(path).is_file():
            return f"{path} isn't an app on this computer."
    return ""


def _plan(what: str, view: dict[str, Any]) -> dict[str, Any]:
    head, _, arg = what.partition(":")
    if what == "on":
        return plan_doc(
            "Turn OpenSnitch on, now and at every start. Asks for your password.",
            [change("Start OpenSnitch and start it at boot", group=G, reversible=True)],
        )
    if what == "off":
        return plan_doc(
            "Turn OpenSnitch off. Every app can go online until you turn it on again.",
            [change("Stop OpenSnitch and don't start it at boot", group=G, reversible=True)],
        )
    if what == "essentials":
        return plan_doc("Make sure these always get online.", _essential_changes())
    if what == "mode-block":
        changes = _essential_changes()
        changes += [
            change(f"Let your rule {n} decide first", group="Your rules", reversible=False)
            for n in _others_first(view)
        ]
        changes.append(
            change(
                "Block every other app",
                group=G,
                detail="Blocked apps are listed under Recently blocked, with Allow next to each.",
                reversible=True,
            )
        )
        return plan_doc(
            "Block apps you haven't allowed. There are no pop-ups: a new app stays offline "
            "until you allow it here. Your VPN, Tailscale, Claude and updates stay allowed.",
            changes,
        )
    if what == "mode-watch":
        return plan_doc(
            "Let apps go online unless a rule blocks them.",
            [change("Remove oysterAV's block-everything-else rule", group=G, reversible=True)],
        )
    if head.startswith("app-"):
        verb = "Allow" if head == "app-allow" else "Block"
        return plan_doc(
            f"{verb} {Path(arg).name} from going online.",
            [change(f"{verb} {arg}", group=G, detail="Rule " + sr.slug(arg), reversible=True)],
        )
    verb = {"rule-on": "Turn on", "rule-off": "Turn off", "rule-delete": "Delete"}[head]
    return plan_doc(
        f"{verb} the rule {arg}.",
        [change(f"{verb} rule {arg}", group=G, reversible=head != "rule-delete")],
    )


DONE = {
    "on": "OpenSnitch is on.",
    "off": "OpenSnitch is off.",
    "essentials": "Your essentials are allowed.",
    "mode-block": "Apps you haven't allowed are blocked now.",
    "mode-watch": "Apps can go online unless a rule blocks them.",
}


def apps_change(what: str, *, dry_run: bool = False) -> dict[str, Any]:
    """Plan (``dry_run``) or make one OpenSnitch change."""
    if not is_snitch(f"snitch-{what}"):
        reason = "That isn't an OpenSnitch change oysterAV knows."
        return refused(reason) if dry_run else {"ok": False, "message": reason}
    view = snitch_overview(do_peek=what not in ("on", "off"))
    problem = _problem(what, view)
    if dry_run:
        return refused(problem) if problem else _plan(what, view)
    if problem:
        return {"ok": False, "message": problem}
    from oyst_core.audit import SecurityAudit
    from oyst_core.net_fix import what_failed
    from oyst_core.privileged.helper import run_privileged_helper

    res = run_privileged_helper("net-fix", [f"snitch-{what}"], timeout=120)
    ok = res.returncode == 0
    SecurityAudit().log("opensnitch", what, success=ok)
    lines = res.stdout.strip().splitlines()
    if not ok:
        error = what_failed(lines) or (res.stderr or res.stdout or "").strip()
        return {"ok": False, "message": (error or "The change failed.")[:500], "steps": lines}
    head = what.partition(":")[0]
    message = DONE.get(head) or "Done. OpenSnitch picks up the change in a moment."
    return {"ok": True, "message": message, "steps": lines}
