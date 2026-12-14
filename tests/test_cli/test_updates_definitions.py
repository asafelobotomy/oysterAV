"""`oyst-cli updates definitions`: every definition set, no packages, no file record."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from oyst_cli.main import cli
from oyst_core import updates


def _steps(monkeypatch: pytest.MonkeyPatch, yara_ok: bool = True) -> list[str]:
    ran: list[str] = []

    def step(name: str, ok: bool = True, skipped: bool = False):
        def run() -> dict[str, object]:
            ran.append(name)
            return {"step": name, "ok": ok, "skipped": skipped, "message": "boom" if not ok else ""}

        return run

    monkeypatch.setattr(updates, "_step_freshclam_or_runtime", step("freshclam"))
    monkeypatch.setattr(updates, "_step_fangfrisch", step("fangfrisch"))
    monkeypatch.setattr(updates, "_step_yara", step("yara", ok=yara_ok))
    monkeypatch.setattr(updates, "_step_maldet_sigs", step("maldet-sigs", skipped=True))
    for never in ("_step_rkhunter_propupd", "run_privilege_concert", "check_available_updates"):
        monkeypatch.setattr(updates, never, lambda *a, n=never, **k: pytest.fail(f"{n} ran"))
    monkeypatch.setattr(updates.EventLog, "log", lambda *a, **k: None)
    return ran


def test_definitions_run_every_set_and_nothing_else(monkeypatch: pytest.MonkeyPatch) -> None:
    ran = _steps(monkeypatch)
    result = CliRunner().invoke(cli, ["updates", "definitions", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert ran == ["freshclam", "fangfrisch", "yara", "maldet-sigs"]
    assert data["ok"] is True and "3 of 3" in data["message"]


def test_a_failed_set_is_named_and_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    _steps(monkeypatch, yara_ok=False)
    result = CliRunner().invoke(cli, ["updates", "definitions"])
    assert result.exit_code == 2
    assert "did not update: yara" in result.output and "yara: FAILED — boom" in result.output
