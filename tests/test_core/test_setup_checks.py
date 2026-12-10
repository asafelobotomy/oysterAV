"""0.19.0 user-side checks: file permissions, Flatpak access, listening services; root sweep."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from oyst_core import checkup_rows, flatpak_check, listening, perm_check
from oyst_core.privileged import account_sweep


@pytest.fixture(autouse=True)
def _data(tmp_path: Path):
    with (
        patch.object(perm_check, "data_dir", return_value=tmp_path / "data"),
        patch.object(flatpak_check, "data_dir", return_value=tmp_path / "data"),
    ):
        yield


def _put(path: Path, text: str = "", mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)  # noqa: PTH101
    return path


def test_permissions_found_fixed_and_put_back(tmp_path: Path) -> None:
    home = tmp_path / "home"
    key = _put(home / ".ssh/id_ed25519", "k", 0o644)
    _put(home / ".ssh/id_ed25519.pub", "p", 0o644)
    os.chmod(home / ".ssh", 0o700)  # noqa: PTH101
    loose = _put(home / ".config/autostart/x.desktop", "", 0o666)
    env = _put(home / "Projects/app/.env", "SECRET=1", 0o644)
    _put(home / "Projects/app/node_modules/.env", "", 0o644)
    quick = {x.path for x in perm_check.scan(home)}
    assert quick == {str(key), str(loose)}
    deep = {x.path for x in perm_check.scan(home, deep=True)}
    assert deep == {str(key), str(loose), str(env)}
    item = next(x for x in perm_check.scan(home) if x.path == str(key))
    assert perm_check.plan(item.id, home)["ok"]
    assert perm_check.apply(item.id, home)["ok"]
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert [r["id"] for r in perm_check.fixed_list()] == [item.id]
    assert perm_check.apply(item.id, home, undo=True)["ok"]
    assert stat.S_IMODE(key.stat().st_mode) == 0o644
    assert not perm_check.apply("0" * 12, home)["ok"]


def _app(base: Path, app_id: str, context: str) -> None:
    _put(
        base / "app" / app_id / "current/active/metadata",
        f"[Application]\nname={app_id}\n\n[Context]\n{context}\n",
    )


def test_flatpak_access_with_overrides(tmp_path: Path) -> None:
    home, system = tmp_path / "home", tmp_path / "sys"
    _app(system, "org.emu.A", "filesystems=host;\ndevices=all;\nsockets=wayland;")
    _app(home / ".local/share/flatpak", "org.ok.B", "filesystems=xdg-download;")
    _app(system, "org.home.C", "filesystems=home:ro;\nsockets=session-bus;")
    _put(home / ".local/share/flatpak/overrides/org.home.C", "[Context]\nfilesystems=!home;\n")
    apps = {a.app_id: a for a in flatpak_check.scan(home, system)}
    assert set(apps) == {"org.emu.A", "org.home.C"}
    assert apps["org.emu.A"].state == "warn" and apps["org.emu.A"].devices_all
    assert apps["org.home.C"].files == [] and apps["org.home.C"].session_bus


def test_flatpak_fix_and_undo(tmp_path: Path) -> None:
    home, system = tmp_path / "home", tmp_path / "sys"
    _app(system, "org.emu.A", "filesystems=host;")
    app = flatpak_check.scan(home, system)[0]
    calls: list[list[str]] = []

    def fake_run(argv, **_kw):  # type: ignore[no-untyped-def]
        calls.append(argv)
        _put(home / ".local/share/flatpak/overrides/org.emu.A", "[Context]\nfilesystems=!host;\n")
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    with (
        patch.object(flatpak_check, "SYSTEM", system),
        patch.object(flatpak_check.shutil, "which", return_value="/usr/bin/flatpak"),
        patch.object(flatpak_check.subprocess, "run", side_effect=fake_run),
    ):
        assert flatpak_check.plan(app.id, home)["ok"]
        assert flatpak_check.apply(app.id, home)["ok"]
    assert calls[0][-2:] == ["--nofilesystem=host", "org.emu.A"]
    assert [t["app"] for t in flatpak_check.tightened()] == ["org.emu.A"]
    assert flatpak_check.apply(app.id, home, undo=True)["ok"]
    assert not (home / ".local/share/flatpak/overrides/org.emu.A").exists()


def test_listening_sockets_and_units(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    header = "  sl  local_address rem_address   st tx_rx tr retr uid timeout inode\n"
    tail = " 00000000:00000000 00:00000000 00000000     0        0"
    zeros = "0" * 32
    _put(
        proc / "net/tcp",
        header
        + f"   0: 00000000:0016 00000000:0000 0A{tail} 111 1\n"
        + f"   1: 0100007F:0277 00000000:0000 0A{tail} 222 1\n",
    )
    _put(proc / "net/udp6", header + f"   0: {zeros}:14E9 {zeros}:0000 07{tail} 333 1\n")
    assert listening.listening_inodes(proc) == {"111": "tcp/22", "333": "udp/5353"}
    (proc / "42/fd").mkdir(parents=True)
    os.symlink("socket:[111]", proc / "42/fd/3")
    _put(proc / "42/cgroup", "0::/system.slice/sshd.service\n")
    _put(proc / "42/comm", "sshd\n")
    _put(
        proc / "43/cgroup",
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/kdeconnect.service\n",
    )
    assert listening.unit_of(43, proc) == ("kdeconnect.service", True)
    with patch.object(listening, "score", return_value=9.6):
        (svc,) = listening.listeners(proc=proc)
    assert (svc.unit, svc.ports, svc.program, svc.score) == (
        "sshd.service",
        {"tcp/22"},
        "sshd",
        9.6,
    )


def test_root_account_sweep(tmp_path: Path) -> None:
    _put(
        tmp_path / "etc/passwd",
        "root:x:0:0::/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/zsh\n"
        "svc:x:900:900::/:/usr/bin/nologin\n",
    )
    _put(tmp_path / "etc/shadow", "root:!*:1::::::\nme::1::::::\nsvc::1::::::\n")
    _put(tmp_path / "etc/sudoers", "root ALL=(ALL) ALL\n# %wheel ALL=(ALL) NOPASSWD: ALL\n")
    _put(tmp_path / "etc/sudoers.d/10-me", "me ALL=(ALL) NOPASSWD: ALL\n")
    assert account_sweep.empty_passwords(tmp_path) == ["me"]
    assert account_sweep.nopasswd_rules(tmp_path) == [
        "/etc/sudoers.d/10-me:1: me ALL=(ALL) NOPASSWD: ALL"
    ]


def test_integrity_rows_show_accounts_and_exposure() -> None:
    from oyst_core.privileged import integrity_sweep

    doc = {
        "at": "2099-01-01T00:00:00",
        "accounts": {
            "empty_passwords": ["me"],
            "nopasswd": ["/etc/sudoers.d/x:1: me ALL=(ALL) NOPASSWD: ALL"],
            "exposed": [{"unit": "cups.service", "ports": ["tcp/631"], "score": 9.6}],
        },
    }
    with patch.object(integrity_sweep, "read_result", return_value=doc):
        rows = checkup_rows.integrity_rows()
    assert [r["state"] for r in rows] == ["warn"] * 3
    assert "9.6" in rows[2]["detail"]


def test_setup_rows_and_undo(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _put(home / ".ssh/id_rsa", "k", 0o640)
    with (
        patch.object(listening, "listeners", return_value=[]),
        patch.object(flatpak_check, "SYSTEM", tmp_path / "none"),
    ):
        rows, undo = checkup_rows.setup_rows(home)
        item = rows[-1]
        assert item["group"] == "permissions" and item["action"].startswith("perm-fix-")
        perm_check.apply(item["action"].rsplit("-", 1)[1], home)
        _rows, undo = checkup_rows.setup_rows(home)
    assert undo[0]["action"].startswith("perm-undo-")
    assert json.dumps(undo)
