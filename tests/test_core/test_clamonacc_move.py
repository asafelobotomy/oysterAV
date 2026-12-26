"""ClamAV's own clamonacc unit moves threats to a folder nothing creates, and then won't start."""

from __future__ import annotations

from pathlib import Path

import pytest

from oyst_core import system_paths
from oyst_core.privileged import helper_clamd_unit as unit

PACKAGED = [
    "/usr/sbin/clamonacc",
    "-F",
    "--log=/var/log/clamav/clamonacc.log",
    "--move=/root/quarantine",
]
KEPT = PACKAGED[:3]


@pytest.mark.parametrize("tail", [["--move=/root/quarantine/"], ["--copy", "/no/such/folder"]])
def test_dead_folders_are_dropped(tail: list[str]) -> None:
    assert unit.without_dead_move([*KEPT, *tail, "--fdpass"]) == [*KEPT, "--fdpass"]


def test_a_folder_the_administrator_made_is_kept(tmp_path: Path) -> None:
    argv = [*KEPT, "--move", str(tmp_path), f"--copy={tmp_path}"]
    assert unit.without_dead_move(argv) == argv


def test_dropin_for_the_packaged_unit_starts() -> None:
    body = unit.build_fdpass_dropin_body(PACKAGED)
    assert body.endswith(f"ExecStart={' '.join(KEPT)} --fdpass\n")


def _systemctl(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> list[list[str]]:
    ran: list[list[str]] = []
    shown = f"{{ path={argv[0]} ; argv[]={' '.join(argv)} ; ignore_errors=no }}"
    monkeypatch.setattr(unit, "_systemctl_show", lambda *_a: shown)
    monkeypatch.setattr(unit, "_run_systemctl", ran.append)
    return ran


def test_repair_rewrites_an_older_dropin(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = _systemctl(monkeypatch, [*PACKAGED, "--fdpass"])
    assert unit.repair_dead_move("clamav-clamonacc.service")
    dropin = system_paths.SYSTEMD_DIR / "clamav-clamonacc.service.d" / unit.FDPASS_DROPIN_NAME
    text = dropin.read_text(encoding="utf-8")
    assert "--move" not in text and "--fdpass" in text
    assert ran == [["daemon-reload"], ["reset-failed", "clamav-clamonacc"]]


def test_repair_leaves_a_working_command_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = _systemctl(monkeypatch, [*KEPT, "--fdpass"])
    assert not unit.repair_dead_move("clamav-clamonacc.service")
    assert ran == []
