"""Firewall check-up: checks, the fixes' steps (plan and helper agree), the blocked log."""

from __future__ import annotations

from pathlib import Path

import pytest

from oyst_core import net_fix
from oyst_core import net_fix_steps as steps
from oyst_core.net_fw_checks import firewall_checks, port_span
from oyst_core.packs.firewall_blocked import blocked_summary, parse_blocked

UFW_DEFAULTS_WEAK = 'IPV6=no\nDEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_FORWARD_POLICY="ACCEPT"\n'
SSH_ROW = {"action": "allow", "port": "22", "proto": "tcp", "direction": "in", "source": "anywhere"}


def _ufw_root(tmp_path: Path, defaults: str, loglevel: str = "low") -> Path:
    (tmp_path / "etc/default").mkdir(parents=True)
    (tmp_path / "etc/ufw").mkdir(parents=True)
    (tmp_path / "etc/default/ufw").write_text(defaults)
    (tmp_path / "etc/ufw/ufw.conf").write_text(f"ENABLED=yes\nLOGLEVEL={loglevel}\n")
    return tmp_path


def _ufw_view(**extra: object) -> dict[str, object]:
    view: dict[str, object] = {
        "on": True,
        "backend": "ufw",
        "defaults": {"incoming": "allow", "outgoing": "allow", "routed": "allow"},
        "rules": [SSH_ROW],
        "ssh_in_use": True,
    }
    view.update(extra)
    return view


def test_weak_ufw_is_flagged_with_fix_buttons(tmp_path: Path) -> None:
    root = _ufw_root(tmp_path, UFW_DEFAULTS_WEAK, "off")
    got = {c.id: (c.state, c.action) for c in firewall_checks(_ufw_view(), root)}
    assert got == {
        "fw:ipv6": ("warn", "fw-defaults"),
        "fw:incoming": ("warn", "fw-defaults"),
        "fw:routed": ("warn", "fw-defaults"),
        "fw:logging": ("info", "fw-defaults"),
        "fw:open": ("info", ""),
        "fw:ssh": ("warn", "ssh-limit"),
    }


def test_safe_ufw_on_a_desktop_is_quiet(tmp_path: Path) -> None:
    root = _ufw_root(tmp_path, "IPV6=yes\n")
    (tmp_path / "run").mkdir()
    (tmp_path / "run/docker.sock").touch()
    view = _ufw_view(defaults={"incoming": "deny", "routed": "deny"}, rules=[], ssh_in_use=False)
    got = {c.id: c.state for c in firewall_checks(view, root)}
    assert got == {
        "fw:ipv6": "ok",
        "fw:incoming": "ok",
        "fw:routed": "ok",
        "fw:logging": "ok",
        "fw:docker": "info",
    }
    assert [c.id for c in firewall_checks({"on": False}, root)] == ["fw:on", "fw:docker"]


def test_firewalld_wide_open_zone() -> None:
    assert port_span("1025-65535/tcp") == 64511
    assert port_span("22/tcp") == 1
    view = {
        "on": True,
        "backend": "firewalld",
        "zones": [
            {
                "name": "FedoraWorkstation",
                "default": True,
                "target": "default",
                "ports": ["1025-65535/tcp", "1025-65535/udp"],
            }
        ],
    }
    (check,) = firewall_checks(view, Path("/nonexistent"))
    assert (check.id, check.state, check.action) == ("fw:zone", "warn", "fw-defaults")
    got = steps.firewalld_default_steps(
        "FedoraWorkstation", "default", ["1025-65535/tcp", "8080/tcp"], "off"
    )
    assert [s[1] for s in got] == [
        ["firewall-cmd", "--permanent", "--zone=FedoraWorkstation", "--remove-port=1025-65535/tcp"],
        ["firewall-cmd", "--reload"],
        ["firewall-cmd", "--set-log-denied=unicast"],
    ]
    trusted = steps.firewalld_default_steps("trusted", "ACCEPT", [], "unicast")
    assert [s[1] for s in trusted] == [["firewall-cmd", "--set-default-zone=public"]]
    assert steps.firewalld_default_steps("bad zone;", "ACCEPT", [], "off") == []


def test_ufw_default_steps_and_ipv6_edit() -> None:
    got = steps.ufw_default_steps(UFW_DEFAULTS_WEAK, "LOGLEVEL=off\n", active=True)
    assert [s[1] for s in got] == [
        ["edit-ipv6"],
        ["ufw", "default", "deny", "incoming"],
        ["ufw", "default", "deny", "routed"],
        ["ufw", "logging", "low"],
        ["ufw", "reload"],
        ["readd-rules"],
    ]
    added = "Added user rules:\nufw allow 22/tcp\nufw allow 80/tcp comment 'web server'\nnoise\n"
    assert steps.readd_argvs(added) == [
        ["ufw", "allow", "22/tcp"],
        ["ufw", "allow", "80/tcp", "comment", "web server"],
    ]
    assert steps.ufw_default_steps("IPV6=yes\n", "LOGLEVEL=low\n", active=True) == []
    assert steps.set_ipv6_yes("# x\nIPV6=no\nA=1\n") == "# x\nIPV6=yes\nA=1\n"
    assert steps.set_ipv6_yes("A=1\n") == "A=1\nIPV6=yes\n"


def test_ssh_limit_never_closes_ssh_first() -> None:
    added = (
        "Added user rules (see 'ufw status' for running firewall):\n"
        "ufw allow 22\nufw allow in 22/tcp\n"
        "ufw allow from 10.0.0.0/8 to any port 22\nufw allow 80/tcp\n"
    )
    assert steps.ssh_allow_specs(added) == ["22", "22/tcp"]
    got = [s[1] for s in steps.ufw_ssh_steps(added)]
    assert got == [["ufw", "limit", "22/tcp"], ["ufw", "delete", "allow", "22"]]
    assert steps.ufw_ssh_steps("ufw allow 80/tcp\n") == []


def test_plan_matches_what_the_helper_would_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _ufw_root(tmp_path, UFW_DEFAULTS_WEAK)
    view = _ufw_view()
    planned = net_fix.planned_steps("ssh-limit", view, root)
    assert [s[1] for s in planned] == [["ufw", "limit", "22/tcp"]]
    assert net_fix.planned_steps("ssh-limit", _ufw_view(ssh_in_use=False), root) == []
    monkeypatch.setattr(
        net_fix,
        "planned_steps",
        lambda fix, v: steps.ufw_default_steps(UFW_DEFAULTS_WEAK, "", active=True),
    )
    doc = net_fix.net_fix_plan("fw-defaults", view)
    assert doc["would_refuse"] is False
    assert doc["changes"][0]["label"].startswith("Filter IPv6")
    assert net_fix.net_fix_plan("ssh-limit", {"on": True, "backend": "firewalld"})["would_refuse"]
    assert net_fix.net_fix_plan("fw-defaults", {"on": False})["would_refuse"]
    assert net_fix.net_fix_plan("rm -rf", view)["would_refuse"]


def test_helper_takes_only_known_fixes_and_edits_ipv6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core.privileged import helper_netfix as hn

    defaults = tmp_path / "ufw"
    defaults.write_text(UFW_DEFAULTS_WEAK)
    conf = tmp_path / "ufw.conf"
    conf.write_text("ENABLED=yes\nLOGLEVEL=low\n")
    monkeypatch.setattr(hn, "UFW_DEFAULTS", defaults)
    monkeypatch.setattr(hn, "UFW_CONF", conf)
    ran: list[list[str]] = []

    def fake_run(argv: list[str]) -> tuple[int, str]:
        ran.append(argv)
        return (3, "inactive") if argv[0] == "systemctl" else (0, "")

    monkeypatch.setattr(hn, "_run", fake_run)
    assert hn.run_net_fix(["fw-defaults", "x"]) == 2
    assert hn.run_net_fix(["../../etc/shadow"]) == 2
    assert hn.run_net_fix(["fw-defaults"]) == 0
    assert "IPV6=yes" in defaults.read_text()
    assert ["ufw", "default", "deny", "incoming"] in ran
    assert ["ufw", "reload"] in ran
    assert ran[-1] == ["ufw", "show", "added"]  # then each saved rule again (none here)


def test_blocked_log_summary() -> None:
    k = "2026-12-03T00:01:0{}+0000 host kernel: "
    text = (
        k.format(2) + "[UFW BLOCK] IN=wlan0 OUT= MAC=aa SRC=203.0.113.9 DST=192.168.1.5 "
        "LEN=60 PROTO=TCP SPT=5555 DPT=22 WINDOW=1\n"
        + k.format(3)
        + "filter_IN_public_REJECT: IN=wlan0 OUT= SRC=203.0.113.9 "
        "DST=192.168.1.5 PROTO=UDP SPT=1 DPT=5353\n"
        + k.format(4)
        + "[UFW BLOCK] IN=wlan0 SRC=198.51.100.7 PROTO=TCP DPT=22\n"
        + k.format(5)
        + "usb 1-1: new device\n"
    )
    entries = parse_blocked(text)
    assert len(entries) == 3
    assert entries[0] == {
        "time": "2026-12-03T00:01:02+0000",
        "src": "203.0.113.9",
        "port": "22",
        "proto": "tcp",
        "iface": "wlan0",
    }
    summary = blocked_summary(lambda argv: text)
    assert summary["count"] == 3
    assert summary["top_ports"][0] == {"port": "22/tcp", "count": 2}
    assert summary["recent"][0]["src"] == "198.51.100.7"
    assert blocked_summary(lambda argv: None) == {
        "readable": False,
        "count": 0,
        "top_ports": [],
        "top_sources": [],
        "recent": [],
    }
