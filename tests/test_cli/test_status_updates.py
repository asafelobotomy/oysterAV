"""``oyst-cli status updates``: the JSON document and the plain lines."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from oyst_cli.main import cli

DOC = {
    "ok": True,
    "supported": True,
    "state": "warn",
    "summary": "2 updates are waiting, 1 of them security-sensitive.",
    "pending": 2,
    "sensitive": [{"name": "linux", "old": "1-1", "new": "2-1", "group": "Kernel and firmware"}],
    "known_issues": [
        {"package": "clamav", "installed": "1-1", "fixed": "2-1", "issues": ["CVE-2025-20260"]}
    ],
}


def test_status_updates_json_and_text(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[bool] = []

    def fake(refresh: bool = False) -> dict[str, object]:
        seen.append(refresh)
        return DOC

    monkeypatch.setattr("oyst_core.updates_check.assess_updates", fake)
    out = CliRunner().invoke(cli, ["status", "updates", "--json"])
    assert out.exit_code == 0, out.output
    assert json.loads(out.output)["pending"] == 2
    text = CliRunner().invoke(cli, ["status", "updates", "--refresh"])
    assert text.exit_code == 0, text.output
    assert "[warn] 2 updates are waiting" in text.output
    assert "clamav 1-1: fixed in 2-1 (CVE-2025-20260)" in text.output
    assert "linux 1-1 -> 2-1 (Kernel and firmware)" in text.output
    assert seen == [False, True]


def test_status_updates_without_pacman(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "oyst_core.updates_check.assess_updates",
        lambda refresh=False: {"ok": True, "supported": False, "state": "unknown", "summary": ""},
    )
    out = CliRunner().invoke(cli, ["status", "updates"])
    assert out.exit_code == 0
    assert "needs pacman" in out.output
