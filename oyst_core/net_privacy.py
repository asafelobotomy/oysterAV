"""The check-up's privacy rows and their buttons: Private DNS, browser WebRTC policy, protecting
NetworkManager VPNs, and the VPN kill switch.

Rows and plans are read as the user (no password). Each button is ``hardening set <fix>``: a plan
first, then ``oyst-helper net-fix <fix>``, which works the changes out again as root.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core import browser_privacy as bp
from oyst_core import killswitch as ks
from oyst_core import net_identity as nid
from oyst_core import net_quiet as nq
from oyst_core import private_dns as pdns
from oyst_core import vpn_protect as vp
from oyst_core import webrtc_policy as wr
from oyst_core.net_check import NetCheck
from oyst_core.plan import change, plan_doc, refused

Runner = Callable[[list[str]], str | None]
# What a person can ask for (killswitch-refresh is NetworkManager's, through the dispatcher).
FIXES = (
    pdns.FIXES
    + wr.FIXES
    + vp.FIXES
    + ("killswitch-on", "killswitch-off")
    + nid.FIXES
    + nq.FIXES
    + bp.FIXES
)
DONE = {
    **{f"dns-{p}": f"Lookups now go only to {v[0]}, encrypted." for p, v in pdns.PROVIDERS.items()},
    "dns-network": "Lookups go to your network's DNS again.",
    "webrtc-on": "Browsers now keep your addresses to themselves. Restart them to apply it.",
    "webrtc-off": "oysterAV's browser policy is removed. Restart browsers to apply it.",
    "vpn-protect": "Your VPNs now keep DNS inside, and their routes are checked first.",
    "vpn-unprotect": "Your VPNs are back to NetworkManager's defaults.",
    "killswitch-on": "The kill switch is on: only VPN traffic leaves this computer.",
    "killswitch-off": "The kill switch is off.",
    "netid-on": "Networks now learn less about this computer, from each network's next connection.",
    "netid-off": "NetworkManager's own defaults are back, from each network's next connection.",
    "announce-off": "This computer no longer announces itself on the network.",
    "announce-on": "This computer announces itself on the network again.",
    "browser-dns-on": "Browsers now use this computer's DNS. Restart them to apply it.",
    "browser-dns-off": "Browsers choose their own DNS again. Restart them to apply it.",
    "browser-privacy-on": "Browser telemetry is off and trackers are blocked. Restart browsers.",
    "browser-privacy-off": "oysterAV's browser privacy policy is removed. Restart browsers.",
}


def privacy_checks(run: Runner, root: Path = Path("/")) -> list[NetCheck]:
    status = run(["resolvectl", "status", "--no-pager"])
    rows: list[NetCheck] = list(pdns.dns_checks(status, root))
    if pdns.resolved_in_use(root):
        current = pdns.current_provider(root)
        rows[0] = _with_action(rows[0], "dns-network" if current in pdns.PROVIDERS else "dns-quad9")
    rows += wr.webrtc_check(root)
    private = rows[0].state == "ok" and rows[0].id == "dns:private"
    rows += bp.browser_checks(private, root)
    rows += nid.identity_checks(root)
    rows += nq.announce_check(status, root)
    rows += nq.time_check(root)
    return rows


def vpn_checks(run: Runner, root: Path = Path("/")) -> list[NetCheck]:
    """The kill switch and VPN profile rows, after the leak checks."""
    return [*ks.killswitch_check(root), *vp.protect_check(run)]


def _with_action(row: NetCheck, action: str) -> NetCheck:
    from dataclasses import replace

    return replace(row, action=action)


def _vpn_conns() -> list[dict[str, Any]]:
    from oyst_core.packs.firewall_view import capture

    argv = ["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"]
    return vp.parse_connections(capture(argv) or "")


def privacy_plan(fix: str, root: Path = Path("/")) -> dict[str, Any]:
    group = "Privacy"
    if fix.startswith("dns-"):
        if not pdns.resolved_in_use(root):
            return refused("This computer doesn't use systemd-resolved.")
        if fix == "dns-network":
            if not pdns.current_provider(root):  # a retired one is still ours to remove
                return refused("Nothing to change: oysterAV hasn't set private DNS.")
            labels = ["Remove oysterAV's DNS settings", "Restart systemd-resolved"]
        else:
            name = pdns.PROVIDERS[fix.removeprefix("dns-")][0]
            if pdns.current_provider(root) == fix.removeprefix("dns-"):
                return refused(f"Nothing to change: lookups already go to {name}.")
            labels = [
                f"Send lookups only to {name}, encrypted (DNS-over-TLS)",
                "Turn LLMNR off",
                "Restart systemd-resolved",
            ]
        steps = [change(label, group=group, reversible=True) for label in labels]
        return plan_doc("Change how this computer looks names up. Asks for your password.", steps)
    if fix in wr.FIXES:
        browsers = wr.browsers_found(root)
        if fix == "webrtc-on" and not browsers:
            return refused("No Firefox, Chromium, Chrome or Brave found.")
        if fix == "webrtc-off" and not wr.policy_on(root):
            return refused("Nothing to change: oysterAV's browser policy isn't there.")
        verb = "Set" if fix == "webrtc-on" else "Remove"
        steps = [
            change(f"{verb} the WebRTC policy for {b}", group=group, reversible=True)
            for b in browsers or ["your browsers"]
        ]
        return plan_doc(
            "Change a policy every browser profile reads. Asks for your password.", steps
        )
    if fix in vp.FIXES:
        conns = _vpn_conns()
        if not conns:
            return refused("No VPN profiles in NetworkManager.")
        steps = [
            change(label, group="VPN", reversible=True)
            for label, _ in vp.protect_steps(conns, routes_ok=True, on=fix == "vpn-protect")
        ]
        return plan_doc(f"Change {len(conns)} VPN profile(s). Asks for your password.", steps)
    if fix in nid.FIXES + nq.FIXES + bp.FIXES:
        from oyst_core.net_privacy_plans import more_plan

        return more_plan(fix, root)
    if fix == "killswitch-on":
        if ks.is_on(root):
            return refused("Nothing to change: the kill switch is already on.")
        labels = [
            "Block everything that doesn't go through a VPN",
            "Still allow your local network, joining a network and name lookups",
            "Allow your VPN servers (connect your VPN first, so oysterAV can find them)",
            "Load it at every boot, and add a VPN's server each time one connects",
        ]
        steps = [change(label, group="Kill switch", reversible=True) for label in labels]
        return plan_doc(
            "Turn the kill switch on. Networks with a sign-in page won't work until you turn it "
            "off. Asks for your password.",
            steps,
        )
    if fix == "killswitch-off":
        if not ks.is_on(root):
            return refused("Nothing to change: the kill switch is off.")
        labels = ["Stop blocking traffic outside the VPN", "Remove the kill switch's files"]
        steps = [change(label, group="Kill switch", reversible=True) for label in labels]
        return plan_doc("Turn the kill switch off. Asks for your password.", steps)
    return refused(f"Unknown fix {fix!r}.")


__all__ = ["DONE", "FIXES", "privacy_checks", "privacy_plan", "vpn_checks"]
