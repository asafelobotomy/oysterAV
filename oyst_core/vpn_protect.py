"""Protect the VPN: NetworkManager VPN and WireGuard profiles keep their traffic and DNS inside.

For each VPN profile (``vpn`` or ``wireguard``):

- TunnelVision (CVE-2024-3661): the VPN's routes go in their own table (75), looked up before
  ``main`` (rule priority 32000), as NetworkManager's own advice says. A rogue network's DHCP
  routes then land in ``main`` and can't pull traffic out of the tunnel. NetworkManager ignored
  this for VPNs before 1.48.16 / 1.50.2 / 1.51.6, so older versions get only the DNS part. While
  the VPN is on, local network devices are reached through it too (most VPNs can't reach them).
- DNS: ``dns-priority -1``, so only the VPN's DNS servers are asked while it is up.

``vpn-unprotect`` puts the defaults back. A WireGuard profile that is on takes the change at once
(``nmcli device reapply``). NetworkManager can't do that for a VPN plugin's connection (OpenVPN
and the like), and bringing one up again as root would lose the secrets the user's session holds,
so those take it at their next connection and the answer says so. Pure functions here; the root
helper runs the argv lists (an empty one is a note, nothing to run).
"""

from __future__ import annotations

import re
from typing import Any

Step = tuple[str, list[str]]
TABLE = "75"
RULE = f"priority 32000 from all table {TABLE}"
FIXES = ("vpn-protect", "vpn-unprotect")
_UUID_RE = re.compile(r"^[0-9a-fA-F-]{36}$")


def parse_connections(text: str) -> list[dict[str, Any]]:
    """``nmcli -t -f NAME,UUID,TYPE,DEVICE connection show``: the VPN and WireGuard profiles."""
    out = []
    for line in text.splitlines():
        # nmcli -t escapes ':' in values as '\:'.
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 4:
            continue
        name, uuid, kind, device = (p.replace("\\:", ":") for p in parts[:4])
        if kind not in {"vpn", "wireguard"} or not _UUID_RE.match(uuid):
            continue
        out.append(
            {
                "name": name[:60],
                "uuid": uuid,
                "type": kind,
                "active": device != "",
                "device": device,
            }
        )
    return out


def nm_version(text: str) -> tuple[int, int, int]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in match.groups()) if match else (0, 0, 0)  # type: ignore[return-value]


def route_table_honoured(version: tuple[int, int, int]) -> bool:
    """NetworkManager honours a VPN's route table (fixed in 1.48.16, 1.50.2, 1.51.6)."""
    major, minor, patch = version
    if (major, minor) >= (1, 52) or major > 1:
        return True
    return {(1, 51): 6, (1, 50): 2, (1, 48): 16}.get((major, minor), 999) <= patch


def protect_steps(conns: list[dict[str, Any]], *, routes_ok: bool, on: bool) -> list[Step]:
    steps: list[Step] = []
    for conn in conns:
        args = ["nmcli", "connection", "modify", conn["uuid"]]
        if on:
            dns = ["ipv4.dns-priority", "-1", "ipv6.dns-priority", "-1"]
            routes = [
                "ipv4.route-table", TABLE, "ipv4.routing-rules", RULE,
                "ipv6.route-table", TABLE, "ipv6.routing-rules", RULE,
            ]  # fmt: skip
            label = f"{conn['name']}: DNS only through the VPN"
            if routes_ok:
                label += ", its routes checked first"
            steps.append((label, [*args, *dns, *(routes if routes_ok else [])]))
        else:
            steps.append(
                (
                    f"{conn['name']}: back to NetworkManager's defaults",
                    [
                        *args,
                        "ipv4.dns-priority",
                        "0",
                        "ipv6.dns-priority",
                        "0",
                        "ipv4.route-table",
                        "0",
                        "ipv4.routing-rules",
                        "",
                        "ipv6.route-table",
                        "0",
                        "ipv6.routing-rules",
                        "",
                    ],  # fmt: skip
                )
            )
    for conn in conns:
        if not conn["active"]:
            continue
        device = str(conn.get("device") or "")
        if conn["type"] == "wireguard" and device:
            steps.append(
                (f"Apply it to {conn['name']} now", ["nmcli", "device", "reapply", device])
            )
        else:
            steps.append((later_note(conn["name"]), []))
    return steps


def later_note(name: str) -> str:
    return f"{name} is on: turn it off and on again to apply this"


def is_reapply(argv: list[str]) -> bool:
    """A step that may fail without undoing anything: the profile is already changed."""
    return argv[1:3] == ["device", "reapply"]


def protect_check(run: Any) -> list[Any]:
    """One row: are the NetworkManager VPN profiles protected? ``run``: argv -> stdout or None."""
    from oyst_core.net_check import NetCheck

    conns = parse_connections(
        run(["nmcli", "-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show"]) or ""
    )
    if not conns:
        return []
    done = 0
    for conn in conns[:16]:
        text = run(["nmcli", "-t", "-g", "ipv4.dns-priority", "connection", "show", conn["uuid"]])
        done += (text or "").strip() == "-1"
    names = ", ".join(c["name"] for c in conns[:3]) + (" ..." if len(conns) > 3 else "")
    if done == len(conns[:16]):
        return [
            NetCheck(
                "vpn:protect",
                "VPN leaks",
                "VPN profiles",
                "ok",
                f"Protected ({names}): lookups go only to the VPN, and its routes are checked "
                "first.",
                action="vpn-unprotect",
            )
        ]
    return [
        NetCheck(
            "vpn:protect",
            "VPN leaks",
            "VPN profiles",
            "info",
            f"Your NetworkManager VPNs ({names}) can send lookups outside the VPN, and a rogue "
            "router can pull traffic out of them (TunnelVision).",
            "Protect my VPNs keeps their DNS inside and checks their routes first. While a VPN "
            "is on, printers and other computers nearby are reached through it too, so some "
            "may not answer.",
            action="vpn-protect",
        )
    ]


__all__ = [
    "FIXES",
    "is_reapply",
    "later_note",
    "nm_version",
    "parse_connections",
    "protect_check",
    "protect_steps",
    "route_table_honoured",
]
