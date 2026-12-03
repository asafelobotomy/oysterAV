"""VPN leak checks over recorded `ip -j` and `resolvectl status` output."""

from __future__ import annotations

import json
from pathlib import Path

from oyst_core import net_leaks as nl

WG_QUICK_RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 32764, "src": "all", "table": "main", "suppress_prefixlen": 0},
    {"priority": 32765, "not": None, "src": "all", "fwmark": "0xca6c", "table": "51820"},
    {"priority": 32766, "src": "all", "table": "main"},
    {"priority": 32767, "src": "all", "table": "default"},
]
NM_FIXED_RULES = [
    {"priority": 0, "src": "all", "table": "local"},
    {"priority": 32000, "src": "all", "table": "75"},
    {"priority": 32766, "src": "all", "table": "main"},
]
ROUTES = [
    {"dst": "default", "dev": "wg0", "table": "51820"},
    {"dst": "default", "dev": "wg0", "table": "75"},
    {"dst": "default", "gateway": "192.168.1.1", "dev": "wlan0"},
]
RESOLVECTL = """Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 2 (wlan0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1

Link 5 (wg0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 10.64.0.1
        DNS Domain: ~.
"""


def vpn(dev: str) -> bool:
    return dev.startswith("wg")


def test_wg_quick_suppress_rule_is_not_tunnel_first() -> None:
    assert nl.tunnel_first(WG_QUICK_RULES, ROUTES, vpn) is False


def test_networkmanager_table_rule_is_tunnel_first() -> None:
    assert nl.tunnel_first(NM_FIXED_RULES, ROUTES, vpn) is True
    assert nl.tunnel_first(None, ROUTES, vpn) is None


def test_dns_servers_follow_resolved_routing() -> None:
    # wg0's "~." catches every lookup, so wlan0's router isn't asked.
    assert nl.dns_servers(RESOLVECTL) == ["10.64.0.1"]
    no_catch_all = RESOLVECTL.replace("        DNS Domain: ~.\n", "")
    assert nl.dns_servers(no_catch_all) == ["192.168.1.1", "10.64.0.1"]
    off = no_catch_all.replace(
        "+DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\nCurrent",
        "-DefaultRoute\nCurrent",
    )
    assert nl.dns_servers(off) == ["10.64.0.1"]
    global_dot = (
        "Global\n       DNS Servers: 9.9.9.9#dns.quad9.net\n        DNS Domain: ~.\n\n"
        + no_catch_all.split("\n\n", 1)[1]
    )
    assert nl.dns_servers(global_dot) == ["9.9.9.9"]


def test_no_vpn_is_one_info_row() -> None:
    rows = nl.analyse(
        v4_dev="wlan0", v6_dev="wlan0", servers=[], server_devs={}, rules=[], routes=[], vpn=vpn
    )
    assert [(r.id, r.state) for r in rows] == [("leak:vpn", "info")]


def test_leaks_found_with_wg_quick_and_router_dns() -> None:
    rows = nl.analyse(
        v4_dev="wg0",
        v6_dev="wlan0",
        servers=["192.168.1.1", "10.64.0.1"],
        server_devs={"192.168.1.1": "wlan0", "10.64.0.1": "wg0"},
        rules=WG_QUICK_RULES,
        routes=ROUTES,
        vpn=vpn,
    )
    states = {r.id: (r.state, r.action) for r in rows}
    assert states == {
        "leak:vpn": ("ok", ""),
        "leak:ipv6": ("warn", "killswitch-on"),
        "leak:dns": ("warn", "vpn-protect"),
        "leak:tunnelvision": ("warn", "vpn-protect"),
    }


def test_protected_vpn_is_all_ok() -> None:
    rows = nl.analyse(
        v4_dev="wg0",
        v6_dev="",
        servers=["10.64.0.1"],
        server_devs={"10.64.0.1": "wg0"},
        rules=NM_FIXED_RULES,
        routes=ROUTES,
        vpn=vpn,
    )
    assert {r.state for r in rows} == {"ok"}


def test_leak_checks_gathers_with_the_runner(tmp_path: Path) -> None:
    (tmp_path / "sys/class/net/wg0").mkdir(parents=True)
    (tmp_path / "sys/class/net/wg0/uevent").write_text("DEVTYPE=wireguard\nINTERFACE=wg0\n")
    (tmp_path / "sys/class/net/wlan0").mkdir(parents=True)
    (tmp_path / "sys/class/net/wlan0/uevent").write_text("DEVTYPE=wlan\n")
    answers = {
        "ip -j route get 1.1.1.1": [{"dst": "1.1.1.1", "dev": "wg0"}],
        f"ip -j -6 route get {nl.PROBE_V6}": [],
        "ip -j -4 route get 192.168.1.1": [{"dev": "wlan0"}],
        "ip -j -4 route get 10.64.0.1": [{"dev": "wg0"}],
        "ip -j rule list": NM_FIXED_RULES,
        "ip -j route show table all": ROUTES,
    }

    def run(argv: list[str]) -> str | None:
        key = " ".join(argv)
        if argv[0] == "resolvectl":
            return RESOLVECTL.replace("        DNS Domain: ~.\n", "")
        return json.dumps(answers[key]) if key in answers else None

    states = {r.id: r.state for r in nl.leak_checks(run, tmp_path)}
    assert states == {
        "leak:vpn": "ok",
        "leak:ipv6": "ok",
        "leak:dns": "warn",
        "leak:tunnelvision": "ok",
    }
    assert nl.is_vpn_iface("wlan0", tmp_path / "sys/class/net") is False
