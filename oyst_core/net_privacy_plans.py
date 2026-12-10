"""Plans for the newer privacy fixes: what networks learn (``netid-*``), announcing on the
network (``announce-*``) and the browser policy packs (``browser-dns-*``, ``browser-privacy-*``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core import browser_privacy as bp
from oyst_core import net_identity as nid
from oyst_core import net_quiet as nq
from oyst_core.plan import change, plan_doc, refused
from oyst_core.webrtc_policy import browsers_found

GROUP = "Privacy"


def _plan(summary: str, labels: list[str]) -> dict[str, Any]:
    steps = [change(label, group=GROUP, reversible=True) for label in labels]
    return plan_doc(summary + " Asks for your password.", steps)


def more_plan(fix: str, root: Path = Path("/")) -> dict[str, Any]:
    if fix in nid.FIXES:
        if not nid.uses_networkmanager(root):
            return refused("This computer doesn't use NetworkManager.")
        if fix == "netid-off":
            if not nid.ours(root):
                return refused("Nothing to change: oysterAV's network settings aren't there.")
            return _plan(
                "Put NetworkManager's own defaults back.",
                ["Remove oysterAV's NetworkManager settings", "Reload NetworkManager's settings"],
            )
        return _plan(
            "Change what networks learn about this computer. Each network takes it at its next "
            "connection; routers that reserve an address for this computer see a new one.",
            [
                "Use random addresses while scanning for Wi-Fi",
                "Give each Wi-Fi network its own fixed address",
                "Keep the computer's name out of DHCP",
                "Use short-lived IPv6 addresses",
                "Reload NetworkManager's settings",
            ],
        )
    if fix in nq.FIXES:
        if fix == "announce-on":
            if not nq.quiet_on(root):
                return refused("Nothing to change: oysterAV hasn't stopped announcing.")
            return _plan(
                "Announce this computer on the network again.",
                [
                    "Remove oysterAV's setting",
                    "Start Avahi again if it was on",
                    "Restart systemd-resolved",
                ],
            )
        if nq.quiet_on(root):
            return refused("Nothing to change: this computer already doesn't announce itself.")
        return _plan(
            "Stop announcing this computer on the network. Printers and shares found by name "
            "stop showing up until you undo it.",
            [
                "Turn mDNS and LLMNR off in systemd-resolved",
                "Stop Avahi",
                "Restart systemd-resolved",
            ],
        )
    pack, on = bp.pack_of(fix)
    browsers = browsers_found(root)
    if on and not browsers:
        return refused("No Firefox, Chromium, Chrome or Brave found.")
    if not on and not bp.pack_on(pack, root):
        return refused("Nothing to change: oysterAV's browser policy isn't there.")
    what = "use this computer's DNS" if pack == "dns" else "send no telemetry and block trackers"
    verb = "Make" if on else "Stop making"
    labels = [f"{verb} {b} {what}" for b in browsers or ["your browsers"]]
    return _plan("Change a policy every browser profile reads.", labels)


__all__ = ["more_plan"]
