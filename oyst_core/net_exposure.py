"""Programs open to the network, and whether the firewall lets other machines reach them.

Ports come from ``/proc/net`` (``oyst_core.listening``), so every listening socket shows up,
but only your own programs can be named without a password; system services are named by the
weekly integrity check. Whether a port is reachable is read from the firewall overview: with no
firewall every port is; with UFW, its default for incoming traffic and its allow and limit
rules decide; with firewalld the zone decides and the row says so.

DHCP clients' ports (68, 546) and mDNS (5353, the "Announcing" row) are left out.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core import listening
from oyst_core.net_check import NetCheck

GROUP = "Open to the network"
SKIP = {"udp/68", "udp/546", "udp/5353"}
MAX_ROWS = 6


def _in_rule(port: str, rule: dict[str, Any]) -> bool:
    proto, number = port.split("/")
    if rule.get("action") not in ("allow", "limit") or rule.get("direction", "in") != "in":
        return False
    if rule.get("proto") not in ("any", proto, "", None):
        return False
    spec = str(rule.get("port") or "")
    for part in spec.replace("/" + proto, "").split(","):
        lo, _, hi = part.partition(":")
        if lo.isdigit() and int(lo) <= int(number) <= int(hi if hi.isdigit() else lo):
            return True
    return False


def reachable(port: str, view: dict[str, Any]) -> str:
    """ "open" (no firewall, or it lets everything in), "rule" (a rule you added lets it in),
    "blocked", or "unknown" (firewalld: the zone decides)."""
    if not view.get("on"):
        return "open"
    if view.get("backend") != "ufw":
        return "unknown"
    if (view.get("defaults") or {}).get("incoming") == "allow":
        return "open"
    return "rule" if any(_in_rule(port, r) for r in view.get("rules") or []) else "blocked"


def programs(proc: Path = listening.PROC) -> dict[str, str]:
    """port -> program for every listening port (program "" when it isn't yours)."""
    inodes = listening.listening_inodes(proc)
    out = {port: "" for port in inodes.values() if port not in SKIP}
    for pid, ports in listening.owners(inodes, proc).items():
        try:
            name = (proc / str(pid) / "comm").read_text(encoding="utf-8").strip()
        except OSError:
            continue
        for port in ports:
            if port in out:
                out[port] = name
    return out


def exposure_checks(view: dict[str, Any], proc: Path = listening.PROC) -> list[NetCheck]:
    found = programs(proc)
    if not found:
        return []
    open_rows, blocked = [], []
    for port in sorted(found, key=lambda p: (p.split("/")[0], int(p.split("/")[1]))):
        who = found[port] or "a system service"
        verdict = reachable(port, view)
        if verdict == "blocked":
            blocked.append(f"{port} ({who})")
            continue
        detail = {
            "open": f"{who} listens on {port} and any machine on the network can reach it"
            + (" (the firewall lets everything in)." if view.get("on") else " (no firewall)."),
            "rule": f"{who} listens on {port}, and a firewall rule lets other machines reach it.",
            "unknown": f"{who} listens on {port}; firewalld's zone decides who can reach it.",
        }[verdict]
        open_rows.append(
            NetCheck(
                f"open:{port}",
                GROUP,
                f"{who} ({port})",
                "warn" if verdict == "open" else "info",
                detail[0].upper() + detail[1:],
                "Close the program if you don't use it, or allow it only from your own network.",
            )
        )
    rows = open_rows[:MAX_ROWS]
    if len(open_rows) > MAX_ROWS:
        rest = ", ".join(r.title for r in open_rows[MAX_ROWS:])
        rows.append(NetCheck("open:more", GROUP, "More open ports", "warn", rest[:400]))
    if blocked:
        rows.append(
            NetCheck(
                "open:blocked",
                GROUP,
                "Listening, blocked by the firewall",
                "ok",
                "The firewall keeps other machines away from: " + ", ".join(blocked)[:400] + ".",
            )
        )
    return rows


__all__ = ["exposure_checks", "programs", "reachable"]
