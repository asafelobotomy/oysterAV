"""The VPN kill switch: while it is on, nothing leaves this computer except through a VPN.

One nftables table, ``inet oysterav_killswitch``, with an output chain that lets out only: the
loopback, VPN interfaces (tun, wg, ppp, ...), the VPN servers themselves (so the VPN can connect),
DHCP and IPv6 neighbour discovery (to join a network), name lookups (so a VPN given by host name
can find its server; with Private DNS they are encrypted), and the local network (printers, other
computers). Everything else is dropped and logged, IPv6 around the VPN included.

It is off unless the person turns it on. Turning it on writes three files, each marked as
oysterAV's: the ruleset (``/etc/oysterav/killswitch.nft``), a system unit that loads it at boot
before the network starts, and a NetworkManager dispatcher script that adds a VPN's server to the
allowed list each time a VPN comes up. Turning it off removes all three and the table.
Works with NetworkManager VPNs, WireGuard and OpenVPN. Tailscale counts as a VPN too: its
interface (tailscale0) and its own encrypted WireGuard traffic (marked 0x80000 by tailscaled) are
let out, so Tailscale devices stay reachable beside another VPN and an exit node works with the
kill switch on. scale_tail's VPN guard sends that traffic through the other VPN while one is up.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

TABLE = "oysterav_killswitch"
RULESET = Path("/etc/oysterav/killswitch.nft")
UNIT = Path("/etc/systemd/system/oysterav-killswitch.service")
DISPATCHER = Path("/etc/NetworkManager/dispatcher.d/90-oysterav-killswitch")
MARK = "# Written by oysterAV (Security page > Firewall > VPN kill switch)."
FIXES = ("killswitch-on", "killswitch-off", "killswitch-refresh")
VPN_IFACES = ("tun*", "tap*", "wg*", "ppp*", "ipsec*", "vti*", "proton*", "nordlynx*", "mullvad*")
# Tailscale: its interface, and tailscaled's own packets (fwmark 0x80000/0xff0000).
TAILSCALE_RULES = (
    '        oifname "tailscale*" accept',
    "        meta mark & 0x00ff0000 == 0x00080000 accept",
)
LAN4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4")
LAN6 = ("fe80::/10", "fc00::/7", "ff00::/8")
_ENDPOINT_RE = re.compile(r"(?:^|[\s=,])\[?([0-9a-fA-F:.]{3,45})\]?(?::\d{1,5})?(?=$|[\s,;])")


def endpoints_from_text(text: str) -> tuple[list[str], list[str]]:
    """IPv4 and IPv6 addresses in ``wg show all endpoints`` / nmcli remote and endpoint lines."""
    v4: list[str] = []
    v6: list[str] = []
    for match in _ENDPOINT_RE.finditer(text):
        raw = match.group(1)
        if raw.count(":") == 1:  # IPv4 with its port (the class above also takes ':' and digits)
            raw = raw.split(":", 1)[0]
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified:
            continue
        bucket = v4 if addr.version == 4 else v6
        if str(addr) not in bucket:
            bucket.append(str(addr))
    return v4[:64], v6[:64]


def ruleset_text(v4: list[str], v6: list[str], *, lan: bool = True) -> str:
    """The whole table, replaced in one transaction (``nft -f``)."""

    def addr_set(name: str, kind: str, addrs: list[str]) -> list[str]:
        elements = f"        elements = {{ {', '.join(addrs)} }}" if addrs else None
        body = [f"    set {name} {{", f"        type {kind}"]
        return [*body, *([elements] if elements else []), "    }"]

    vpn_rules = [f'        oifname "{name}" accept' for name in VPN_IFACES]
    lan_rules = (
        [
            f"        ip daddr {{ {', '.join(LAN4)} }} accept",
            f"        ip6 daddr {{ {', '.join(LAN6)} }} accept",
        ]
        if lan
        else []
    )
    lines = [
        MARK,
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        *addr_set("servers4", "ipv4_addr", v4),
        *addr_set("servers6", "ipv6_addr", v6),
        "    chain output {",
        "        type filter hook output priority filter; policy accept;",
        '        oifname "lo" accept',
        *vpn_rules,
        *TAILSCALE_RULES,
        "        ip daddr @servers4 accept",
        "        ip6 daddr @servers6 accept",
        "        udp sport 68 udp dport 67 accept",
        "        udp sport 546 udp dport 547 accept",
        "        icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept",
        "        meta l4proto { tcp, udp } th dport { 53, 853 } accept",
        *lan_rules,
        '        limit rate 10/minute log prefix "oysterAV kill switch: " level info',
        "        drop",
        "    }",
        "}",
        "",
    ]
    return "\n".join(lines)


def unit_text() -> str:
    return "\n".join(
        [
            MARK,
            "[Unit]",
            "Description=oysterAV VPN kill switch (only VPN traffic leaves this computer)",
            "DefaultDependencies=no",
            "Before=network-pre.target",
            "Wants=network-pre.target",
            "",
            "[Service]",
            "Type=oneshot",
            "RemainAfterExit=yes",
            f"ExecStart=/usr/bin/nft -f {RULESET}",
            f"ExecStop=/usr/bin/nft delete table inet {TABLE}",
            "",
            "[Install]",
            "WantedBy=sysinit.target",
            "",
        ]
    )


def dispatcher_text(helper: str = "/usr/lib/oysterav/oyst-helper") -> str:
    """NetworkManager runs this as root on each event; a VPN coming up adds its server."""
    return "\n".join(
        [
            "#!/bin/sh",
            MARK,
            'case "$2" in',
            f"    vpn-up|up) [ -x {helper} ] && exec {helper} net-fix killswitch-refresh ;;",
            "esac",
            "exit 0",
            "",
        ]
    )


def written_by_us(path: Path) -> bool:
    try:
        head = path.read_text(encoding="utf-8", errors="replace")[:400]
    except OSError:
        return False
    return MARK in head


def is_on(root: Path = Path("/")) -> bool:
    return written_by_us(root / UNIT.relative_to("/"))


def killswitch_check(root: Path = Path("/")) -> list[Any]:
    from oyst_core.net_check import NetCheck

    if is_on(root):
        return [
            NetCheck(
                "killswitch",
                "VPN leaks",
                "Kill switch",
                "ok",
                "On: nothing leaves this computer except through a VPN, your local network and "
                "name lookups.",
                action="killswitch-off",
            )
        ]
    return [
        NetCheck(
            "killswitch",
            "VPN leaks",
            "Kill switch",
            "info",
            "Off: if the VPN drops, apps carry on over your normal connection.",
            "Turn the kill switch on to block everything but the VPN. Turn it off before "
            "using a network that needs a sign-in page without the VPN.",
            action="killswitch-on",
        )
    ]


__all__ = [
    "DISPATCHER",
    "FIXES",
    "RULESET",
    "TABLE",
    "UNIT",
    "dispatcher_text",
    "endpoints_from_text",
    "is_on",
    "killswitch_check",
    "ruleset_text",
    "unit_text",
    "written_by_us",
]
