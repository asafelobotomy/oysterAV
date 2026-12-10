"""The VPN kill switch: its ruleset, server discovery, and the root helper's privacy fixes."""

from __future__ import annotations

from pathlib import Path

import pytest

from oyst_core import killswitch as ks
from oyst_core import net_leaks as nl
from oyst_core import private_dns as pdns
from oyst_core.privileged import helper_privacy as hp

WG_SHOW = "wg0\tpeerkey=\t185.65.135.10:51820\nwg1\tother=\t[2a03:1b20:3:f011::a01f]:51820\n"
ROUTES = (
    "default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n"
    "185.65.200.2 via 192.168.1.1 dev wlan0\n"
    "10.8.0.1 via 192.168.1.1 dev wlan0\n"
    "8.8.8.8 dev tun0 scope link\n"
    "192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.20\n"
    "local 127.0.0.1 dev lo table local proto kernel scope host src 127.0.0.1\n"
)


def test_endpoints_from_text() -> None:
    v4, v6 = ks.endpoints_from_text(WG_SHOW + "vpn.data: remote = 203.0.113.9, port = 1194\n")
    assert v4 == ["185.65.135.10", "203.0.113.9"]
    assert v6 == ["2a03:1b20:3:f011::a01f"]
    assert ks.endpoints_from_text("127.0.0.1 0.0.0.0 1.2.3 nope") == ([], [])


def test_ruleset_lets_out_only_the_vpn() -> None:
    text = ks.ruleset_text(["185.65.135.10"], [])
    assert text.startswith(ks.MARK)
    assert "table inet oysterav_killswitch\ndelete table inet oysterav_killswitch\n" in text
    assert "elements = { 185.65.135.10 }" in text
    assert "set servers6 {\n        type ipv6_addr\n    }" in text
    for rule in ('oifname "lo" accept', 'oifname "wg*" accept', "udp sport 68 udp dport 67"):
        assert rule in text
    assert text.rstrip().endswith("drop\n    }\n}")
    # Tailscale beside the VPN: its interface and tailscaled's own marked traffic.
    assert 'oifname "tailscale*" accept' in text
    assert "meta mark & 0x00ff0000 == 0x00080000 accept" in text
    assert "192.168.0.0/16" not in ks.ruleset_text([], [], lan=False)


def test_unit_and_dispatcher() -> None:
    unit = ks.unit_text()
    assert "Before=network-pre.target" in unit and f"ExecStart=/usr/bin/nft -f {ks.RULESET}" in unit
    assert "net-fix killswitch-refresh" in ks.dispatcher_text()


def test_is_on_only_with_our_unit(tmp_path: Path) -> None:
    assert not ks.is_on(tmp_path)
    unit = tmp_path / ks.UNIT.relative_to("/")
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\n")
    assert not ks.is_on(tmp_path)
    unit.write_text(ks.unit_text())
    assert ks.is_on(tmp_path)
    assert ks.killswitch_check(tmp_path)[0].action == "killswitch-off"


def test_leaks_with_the_kill_switch_on() -> None:
    rows = nl.analyse(
        v4_dev="wg0",
        v6_dev="wlan0",
        servers=["10.64.0.1"],
        server_devs={"10.64.0.1": "wg0"},
        rules=[],
        routes=[],
        vpn=lambda dev: dev.startswith("wg"),
        killswitch=True,
    )
    states = {r.id: r.state for r in rows}
    assert states["leak:ipv6"] == "ok" and states["leak:tunnelvision"] == "ok"


def test_host_routes_find_servers_around_the_vpn() -> None:
    assert hp._host_routes(ROUTES) == "185.65.200.2"


class FakeSystem:
    def __init__(self, tmp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[list[str]] = []
        self.outputs: dict[str, str] = {"wg show": "", "ip -4": "", "nmcli -t": ""}
        for name in ("RULESET", "UNIT", "DISPATCHER"):
            monkeypatch.setattr(ks, name, tmp / getattr(ks, name).name)
        monkeypatch.setattr(pdns, "DROPIN", tmp / "dns.conf")

    def __call__(self, argv: list[str]) -> tuple[int, str]:
        self.calls.append(argv)
        key = next((k for k in self.outputs if " ".join(argv).startswith(k)), "")
        return 0, self.outputs.get(key, "")


def test_killswitch_on_refresh_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeSystem(tmp_path, monkeypatch)
    out = hp.run_privacy_fix("killswitch-on", run)
    assert out[0][1] == 2 and "connect your VPN first" in out[0][2]
    assert not ks.RULESET.exists()

    run.outputs["wg show"] = WG_SHOW
    run.outputs["ip -4"] = ROUTES
    out = hp.run_privacy_fix("killswitch-on", run)
    assert all(rc == 0 for _, rc, _ in out), out
    text = ks.RULESET.read_text()
    assert "185.65.135.10, 185.65.200.2" in text and "2a03:1b20:3:f011::a01f" in text
    assert ks.written_by_us(ks.UNIT) and ks.written_by_us(ks.DISPATCHER)
    assert ["nft", "-f", str(ks.RULESET)] in run.calls
    assert ["systemctl", "enable", ks.UNIT.name] in run.calls

    # A refresh keeps the servers already allowed and adds new ones.
    monkeypatch.setattr(ks, "is_on", lambda root=Path("/"): True)
    run.outputs["wg show"] = "wg0\tk=\t198.51.100.7:51820\n"
    run.outputs["ip -4"] = ""
    hp.run_privacy_fix("killswitch-refresh", run)
    assert "198.51.100.7, 185.65.135.10, 185.65.200.2" in ks.RULESET.read_text()

    out = hp.run_privacy_fix("killswitch-off", run)
    assert ["systemctl", "disable", "--now", ks.UNIT.name] in run.calls
    assert ["nft", "delete", "table", "inet", ks.TABLE] in run.calls
    assert not ks.UNIT.exists() and not ks.RULESET.exists() and not ks.DISPATCHER.exists()


def test_killswitch_off_keeps_files_that_are_not_ours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = FakeSystem(tmp_path, monkeypatch)
    ks.UNIT.write_text("[Unit]\nDescription=someone else's\n")
    hp.run_privacy_fix("killswitch-off", run)
    assert ks.UNIT.exists()


def test_refresh_does_nothing_while_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = FakeSystem(tmp_path, monkeypatch)
    assert hp.run_privacy_fix("killswitch-refresh", run) == []
    assert run.calls == []


def test_dns_fix_writes_and_removes_only_ours(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = FakeSystem(tmp_path, monkeypatch)
    hp.run_privacy_fix("dns-quad9", run)
    assert pdns.DROPIN.read_text() == pdns.dropin_text("quad9")
    assert ["systemctl", "restart", "systemd-resolved"] in run.calls
    hp.run_privacy_fix("dns-network", run)
    assert not pdns.DROPIN.exists()
    pdns.DROPIN.write_text("[Resolve]\nDNS=1.1.1.1\n")
    out = hp.run_privacy_fix("dns-network", run)
    assert pdns.DROPIN.exists() and out[0][2] == "none"


def test_unknown_fix() -> None:
    assert hp.run_privacy_fix("nope", lambda argv: (0, ""))[0][1] == 2
