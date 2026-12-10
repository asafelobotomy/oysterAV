"""oyst-cli yara on/off/status/update."""

from __future__ import annotations

import json
from unittest.mock import patch

from click.testing import CliRunner

from oyst_cli.main import cli


def test_yara_on_off_status(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "c"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "d"))
    runner = CliRunner()
    with (
        patch("oyst_core.yara_rules.ready", return_value=False),
        patch("oyst_core.yara_rules.update", return_value={"ok": False, "message": "no"}),
    ):
        res = runner.invoke(cli, ["yara", "on", "--json"])
    assert res.exit_code == 1 and json.loads(res.output)["enabled"] is False
    with (
        patch("oyst_core.yara_rules.ready", return_value=True),
    ):
        res = runner.invoke(cli, ["yara", "on", "--json"])
    assert res.exit_code == 0, res.output
    status = json.loads(runner.invoke(cli, ["yara", "status", "--json"]).output)
    assert status["enabled"] is True
    assert runner.invoke(cli, ["yara", "off", "--json"]).exit_code == 0
    status = json.loads(runner.invoke(cli, ["yara", "status", "--json"]).output)
    assert status["enabled"] is False
