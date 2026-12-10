"""The scan engine's sandbox and priority (systemd-run transient unit)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from oyst_core.packs import engine_unit


def test_sandbox_properties_are_strict() -> None:
    props = engine_unit.sandbox_properties(Path("/home/u/.local/share/oysterav/engine"))
    for want in (
        "PrivateNetwork=yes",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "MemoryDenyWriteExecute=yes",
        "Slice=background.slice",
        "ReadWritePaths=/home/u/.local/share/oysterav/engine",
    ):
        assert want in props
    assert any(p.startswith("MemoryHigh=") for p in props)


def test_unmanaged_without_user_manager(monkeypatch) -> None:
    monkeypatch.setenv("OYST_ENGINE_NO_SYSTEMD", "1")
    assert engine_unit.managed() is False
    assert engine_unit.start("/usr/bin/clamd", Path("/x"), Path("/y")) is False


def test_set_background_switches_weight(monkeypatch) -> None:
    monkeypatch.delenv("OYST_ENGINE_NO_SYSTEMD", raising=False)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    calls: list[list[str]] = []

    def fake_run(argv, timeout=15.0):
        calls.append(argv)
        return MagicMock(returncode=0, stdout="")

    with (
        patch.object(engine_unit, "_run", side_effect=fake_run),
        patch.object(engine_unit.shutil, "which", return_value="/usr/bin/systemctl"),
    ):
        engine_unit.set_background(True)
        engine_unit.set_background(False)
    weights = [a[-1] for a in calls if "set-property" in a]
    assert weights == ["CPUWeight=idle", "CPUWeight=50"]
