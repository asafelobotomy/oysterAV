"""VPN leak checks: IPv6 around the tunnel, DNS around the tunnel, TunnelVision (CVE-2024-3661).

All reads, as the user, no password: ``ip -j`` (routes and routing rules) and ``resolvectl status``.
They only mean something while a VPN carries the default route, so without one there is a single
``info`` row. The parsing is pure (``analyse``) so tests feed it recorded output.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core.net_check import NetCheck

GROUP = "VPN leaks"
# Addresses that are only routed (``ip route get``), never contacted: Cloudflare's resolvers.
PROBE_V4 = "1.1.1.1"
PROBE_V6 = "2606:4700:4700::1111"
_VPN_NAME_RE = re.compile(
    r"^(tun|tap|wg|ppp|ipsec|vti|proton|pvpn|nordlynx|mullvad|tailscale|zt|utun|cscotun|gpd|vpn)"
)
_MAIN_PRIO = 32766

Runner = Callable[[list[str]], str | None]


def is_vpn_iface(name: str, sys_net: Path = Path("/sys/class/net")) -> bool:
    """A tunnel: tun/tap (``tun_flags``), WireGuard (``DEVTYPE=wireguard``) or a VPN-ish name."""
    if not name:
        return False
    base = sys_net / name
    if (base / "tun_flags").exists():
        return True
    try:
        if "DEVTYPE=wireguard" in (base / "uevent").read_text(encoding="utf-8"):
            return True
    except OSError:
        pass
    return bool(_VPN_NAME_RE.match(name))


def _json(text: str | None) -> Any:
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def route_dev(text: str | None) -> str:
    """The device of ``ip -j route get ADDR`` ("" when there is no route)."""
    data = _json(text)
    if isinstance(data, list) and data and isinstance(data[0], dict):
        return str(data[0].get("dev") or "")
    return ""


def dns_servers(status: str | None) -> list[str]:
    """Servers resolved sends ordinary lookups to.

    Sections (Global, each link) with a ``~.`` routing domain win; without one, the global servers
    and those of every default-route link (resolved's fallback) are asked.
    """
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] = {"servers": [], "catch_all": False, "default_route": True}
    for raw in (status or "").splitlines():
        line = raw.strip()
        # Section heads; keys are right-aligned, so "Current DNS Server:" starts a line too.
        if raw.startswith("Global") or re.match(r"Link \d+ \(", raw):
            current = {"servers": [], "catch_all": False, "default_route": raw.startswith("Global")}
            sections.append(current)
            continue
        if "+DefaultRoute" in line or re.match(r"DefaultRoute setting:\s*yes", line):
            current["default_route"] = True
        elif "-DefaultRoute" in line or re.match(r"DefaultRoute setting:\s*no", line):
            current["default_route"] = False
        key, sep, value = line.partition(":")
        if not sep:
            continue
        if key.strip() == "DNS Servers":
            current["servers"].extend(v.split("#")[0] for v in value.split())
        elif key.strip() == "DNS Domain" and "~." in value.split():
            current["catch_all"] = True
    chosen = [s for s in sections if s["catch_all"]] or [s for s in sections if s["default_route"]]
    seen: list[str] = []
    for section in chosen:
        for server in section["servers"]:
            if server and server not in seen:
                seen.append(server)
    return seen


def resolv_conf_servers(text: str) -> list[str]:
    return [
        parts[1]
        for line in text.splitlines()
        if len(parts := line.split()) >= 2 and parts[0] == "nameserver"
    ]


def tunnel_first(rules: Any, routes: Any, vpn: Callable[[str], bool]) -> bool | None:
    """True when a VPN routing table is consulted before ``main`` for ordinary traffic.

    That is NetworkManager's TunnelVision fix (VPN routes in their own table, rule below 32766):
    a rogue DHCP server's routes land in ``main`` and can't beat the tunnel. wg-quick's
    ``lookup main suppress_prefixlength 0`` lets any more specific ``main`` route win, so it
    doesn't count. None when the rules can't be read.
    """
    if not isinstance(rules, list) or not isinstance(routes, list):
        return None
    vpn_tables = {
        str(r.get("table") or "main")
        for r in routes
        if isinstance(r, dict) and r.get("dst") == "default" and vpn(str(r.get("dev") or ""))
    }
    for rule in sorted(
        (r for r in rules if isinstance(r, dict)), key=lambda r: int(r.get("priority", 0))
    ):
        table = str(rule.get("table") or "")
        if table in {"local", "255"} or rule.get("action", "") not in ("", "lookup"):
            continue
        # A rule that only matches marked packets (the tunnel's own) isn't ordinary traffic.
        if rule.get("fwmark") and "not" not in rule:
            continue
        if rule.get("src", "all") not in ("all", None) or rule.get("dst"):
            continue
        if table in {"main", "254"}:
            return False
        if table in vpn_tables:
            return True
        if int(rule.get("priority", 0)) >= _MAIN_PRIO:
            break
    return False


def analyse(
    *,
    v4_dev: str,
    v6_dev: str,
    servers: list[str],
    server_devs: dict[str, str],
    rules: Any,
    routes: Any,
    vpn: Callable[[str], bool],
    killswitch: bool = False,
) -> list[NetCheck]:
    if not vpn(v4_dev):
        return [
            NetCheck(
                "leak:vpn",
                GROUP,
                "VPN",
                "info",
                "No VPN carries your traffic right now. These checks run while one does.",
            )
        ]
    out = [NetCheck("leak:vpn", GROUP, "VPN", "ok", f"Your traffic goes through {v4_dev}.")]
    if not v6_dev:
        out.append(NetCheck("leak:ipv6", GROUP, "IPv6", "ok", "IPv6 has no way out but the VPN."))
    elif vpn(v6_dev):
        out.append(NetCheck("leak:ipv6", GROUP, "IPv6", "ok", f"IPv6 goes through {v6_dev} too."))
    elif killswitch:
        out.append(
            NetCheck(
                "leak:ipv6", GROUP, "IPv6", "ok", "The kill switch stops IPv6 going around it."
            )
        )
    else:
        out.append(
            NetCheck(
                "leak:ipv6",
                GROUP,
                "IPv6",
                "warn",
                f"IPv6 goes around the VPN through {v6_dev}: sites that offer IPv6 see your real "
                "address.",
                "The kill switch blocks it. Or turn IPv6 off for your network connection, or use "
                "a VPN that carries IPv6.",
                action="killswitch-on",
            )
        )
    outside = [s for s in servers if server_devs.get(s) and not vpn(server_devs[s])]
    if not servers:
        out.append(
            NetCheck("leak:dns", GROUP, "DNS", "unknown", "Can't tell which DNS servers are used.")
        )
    elif outside:
        out.append(
            NetCheck(
                "leak:dns",
                GROUP,
                "DNS",
                "warn",
                "Lookups also go to "
                + ", ".join(f"{s} ({server_devs[s]})" for s in outside[:4])
                + " outside the VPN: your network can see every site you visit.",
                "Protect my VPNs makes the VPN the only place lookups go (NetworkManager VPNs: "
                "DNS priority -1).",
                action="vpn-protect",
            )
        )
    else:
        out.append(NetCheck("leak:dns", GROUP, "DNS", "ok", "Every lookup goes through the VPN."))
    first = tunnel_first(rules, routes, vpn)
    if killswitch and not first:
        out.append(
            NetCheck(
                "leak:tunnelvision",
                GROUP,
                "Rogue-router routes",
                "ok",
                "A rogue router's routes can't pull traffic out of the VPN: the kill switch "
                "blocks it.",
            )
        )
    elif first is None:
        out.append(
            NetCheck("leak:tunnelvision", GROUP, "Rogue-router routes", "unknown", "Can't read.")
        )
    else:
        out.append(
            NetCheck(
                "leak:tunnelvision",
                GROUP,
                "Rogue-router routes",
                "ok" if first else "warn",
                "The VPN's routes are checked first, so a network's own routes can't pull "
                "traffic out of it."
                if first
                else "A rogue Wi-Fi router can push routes that pull traffic out of the VPN "
                "(TunnelVision, CVE-2024-3661), unless your VPN app blocks that itself.",
                ""
                if first
                else "Protect my VPNs gives NetworkManager VPNs their own routing table "
                "(NetworkManager 1.48.16 or later). The kill switch blocks it for any VPN.",
                action="" if first else "vpn-protect",
            )
        )
    return out


def leak_checks(run: Runner, root: Path = Path("/")) -> list[NetCheck]:
    """Gather with ``run`` (argv -> stdout, None on failure) and analyse."""
    sys_net = root / "sys/class/net"

    def vpn(dev: str) -> bool:
        return is_vpn_iface(dev, sys_net)

    from oyst_core.killswitch import is_on

    v4_dev = route_dev(run(["ip", "-j", "route", "get", PROBE_V4]))
    if not vpn(v4_dev):
        return analyse(
            v4_dev=v4_dev, v6_dev="", servers=[], server_devs={}, rules=[], routes=[], vpn=vpn
        )
    v6_dev = route_dev(run(["ip", "-j", "-6", "route", "get", PROBE_V6]))
    servers = dns_servers(run(["resolvectl", "status", "--no-pager"]))
    if not servers:
        try:
            text = (root / "etc/resolv.conf").read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        servers = [s for s in resolv_conf_servers(text) if not s.startswith("127.")]
    server_devs: dict[str, str] = {}
    for server in servers[:8]:
        family = "-6" if ":" in server else "-4"
        server_devs[server] = route_dev(run(["ip", "-j", family, "route", "get", server]))
    # TunnelVision pushes IPv4 routes (DHCP option 121), so the IPv4 rules are the ones that count.
    rules = _json(run(["ip", "-j", "rule", "list"]))
    routes = _json(run(["ip", "-j", "route", "show", "table", "all"]))
    return analyse(
        v4_dev=v4_dev,
        v6_dev=v6_dev,
        servers=servers,
        server_devs=server_devs,
        rules=rules,
        routes=routes,
        vpn=vpn,
        killswitch=is_on(root),
    )


__all__ = ["analyse", "dns_servers", "is_vpn_iface", "leak_checks", "tunnel_first"]
