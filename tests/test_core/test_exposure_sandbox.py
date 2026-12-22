"""0.20.0: open ports vs the firewall, the opt-in self-test, and the app sandbox."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from oyst_core import app_sandbox as sb
from oyst_core import net_exposure as ne
from oyst_core import net_selftest as st

TAIL = " 00000000:00000000 00:00000000 00000000  1000        0"


def _proc(tmp_path: Path) -> Path:
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    head = "  sl  local rem st tx_rx tr retr uid timeout inode\n"
    (proc / "net/tcp").write_text(
        head
        + f"   0: 00000000:06B4 00000000:0000 0A{TAIL} 111 1\n"
        + f"   1: 00000000:0016 00000000:0000 0A{TAIL} 222 1\n"
        + f"   2: 00000000:1F90 00000000:0000 0A{TAIL} 333 1\n"
    )
    (proc / "net/udp").write_text(head + f"   0: 00000000:0044 00000000:0000 07{TAIL} 444 1\n")
    (proc / "42/fd").mkdir(parents=True)
    os.symlink("socket:[111]", proc / "42/fd/3")
    (proc / "42/comm").write_text("kdeconnectd\n")
    return proc


def test_reachable_follows_ufw() -> None:
    assert ne.reachable("tcp/22", {"on": False}) == "open"
    assert ne.reachable("tcp/22", {"on": True, "backend": "firewalld"}) == "unknown"
    ufw = {"on": True, "backend": "ufw", "defaults": {"incoming": "deny"}, "rules": []}
    assert ne.reachable("tcp/22", ufw) == "blocked"
    ufw["rules"] = [{"action": "limit", "port": "22", "proto": "tcp", "direction": "in"}]
    assert ne.reachable("tcp/22", ufw) == "rule"
    ufw["rules"] = [{"action": "allow", "port": "1714:1764", "proto": "any", "direction": "in"}]
    assert ne.reachable("tcp/1716", ufw) == "rule" and ne.reachable("tcp/1765", ufw) == "blocked"
    assert ne.reachable("tcp/22", {**ufw, "defaults": {"incoming": "allow"}}) == "open"


def test_exposure_rows(tmp_path: Path) -> None:
    proc = _proc(tmp_path)
    assert ne.programs(proc) == {"tcp/1716": "kdeconnectd", "tcp/22": "", "tcp/8080": ""}
    rows = ne.exposure_checks({"on": False}, proc)
    assert [(r.id, r.state) for r in rows] == [
        ("open:tcp/22", "warn"),
        ("open:tcp/1716", "warn"),
        ("open:tcp/8080", "warn"),
    ]
    assert rows[1].title == "kdeconnectd (tcp/1716)"
    ufw = {
        "on": True,
        "backend": "ufw",
        "defaults": {"incoming": "deny"},
        "rules": [{"action": "allow", "port": "1716", "proto": "tcp", "direction": "in"}],
    }
    rows = ne.exposure_checks(ufw, proc)
    assert [(r.id, r.state) for r in rows] == [("open:tcp/1716", "info"), ("open:blocked", "ok")]
    assert "tcp/22 (a system service)" in rows[1].detail


def test_selftest_rows_and_cache(tmp_path: Path) -> None:
    calls: list[str] = []

    def fetch(url: str) -> str:
        calls.append(url)
        return json.dumps({"ip": "203.0.113.7", "country": "Sweden", "organization": "VPN AB"})

    cache = tmp_path / "selftest.json"
    first = st.cached_test(cache, fetch, lambda host: "198.51.100.1")
    again = st.cached_test(cache, fetch, lambda host: "x")
    assert first == again and calls == [st.URL]
    (row,) = st.selftest_checks(first, vpn_up=True)
    assert "203.0.113.7 (VPN AB, Sweden)" in row.detail and "198.51.100.1" in row.detail
    assert "VPN is up" in row.fix

    def broken(url: str) -> str:
        raise OSError("blocked")

    (row,) = st.selftest_checks(st.run_test(broken, lambda h: ""), vpn_up=False)
    assert row.state == "unknown" and "blocked" in row.detail


def test_selftest_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_core.packs import firewall_view

    monkeypatch.setattr(st, "cached_test", lambda: pytest.fail("contacted a site while off"))
    assert firewall_view._selftest_rows() == []


def test_kind_and_bwrap_argv(tmp_path: Path) -> None:
    app = tmp_path / "app"
    app.write_bytes(b"\x7fELF\x02\x01\x01\x00AI\x02" + b"\0" * 8)
    assert sb.kind_of(app) == "appimage"
    app.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\0" * 8)
    assert sb.kind_of(app) == "program"
    app.write_text("#!/bin/sh\n")
    assert sb.kind_of(app) == "script"
    app.write_text("hello")
    assert sb.kind_of(app) == ""
    env = {"HOME": "/home/me", "XDG_RUNTIME_DIR": "/run/user/1000", "WAYLAND_DISPLAY": "wayland-1"}
    argv = sb.bwrap_argv(app, tmp_path / "home", "appimage", network=False, env=env, args=["-v"])
    assert argv[:2] == ["bwrap", "--unshare-all"] and "--share-net" not in argv
    assert "--clearenv" in argv and argv[-2:] == [f"{sb.INSIDE}/app", "-v"]
    assert ["--bind", str(tmp_path / "home"), "/home/me"] == argv[
        argv.index("--bind") : argv.index("--bind") + 3
    ]
    assert "/run/user/1000/wayland-1" in argv and "APPIMAGE_EXTRACT_AND_RUN" in argv
    assert "DBUS_SESSION_BUS_ADDRESS" not in argv
    assert "/etc" not in [argv[i + 1] for i, a in enumerate(argv) if a == "--ro-bind"]
    held = sb.bwrap_argv(
        app, tmp_path / "home", "script", network=False, env=env, display=tmp_path / "sock"
    )
    at = held.index(str(tmp_path / "sock"))
    assert held[at - 1 : at + 2] == [
        "--ro-bind",
        str(tmp_path / "sock"),
        "/run/user/1000/wayland-0",
    ]
    assert "/run/user/1000/wayland-1" not in held  # the real display stays outside
    net = sb.bwrap_argv(app, tmp_path, "script", network=True, env={})
    assert "--share-net" in net and "APPIMAGE_EXTRACT_AND_RUN" not in net


def test_sandbox_cli_refuses_without_a_clean_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_cli.commands import sandbox_cmd
    from oyst_cli.main import cli

    monkeypatch.setattr(sb, "sandbox_dir", lambda name: tmp_path / "sb" / name)
    monkeypatch.setattr(sandbox_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
    text = tmp_path / "notes.txt"
    text.write_text("hello")
    out = CliRunner().invoke(cli, ["sandbox", "run", str(text), "--json"])
    assert out.exit_code == 2 and "isn't an app" in out.output
    script = tmp_path / "run.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    out = CliRunner().invoke(cli, ["sandbox", "run", str(script), "--dry-run", "--json"])
    assert json.loads(out.output)["kind"] == "script"
    monkeypatch.setattr(sandbox_cmd, "_scan", lambda path: (1, "Eicar-Test"))
    out = CliRunner().invoke(cli, ["sandbox", "run", str(script), "--json"])
    assert out.exit_code == 1 and "Eicar-Test" in out.output
    assert not list((tmp_path / "sb").glob("*/app/*")), "a flagged copy is deleted"
    monkeypatch.setattr(sandbox_cmd, "_scan", lambda path: (3, "busy"))
    assert CliRunner().invoke(cli, ["sandbox", "run", str(script)]).exit_code == 3
