"""Quarantine reads when the vault can't be reached: one clean line, no traceback."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from oyst_cli.main import cli
from oyst_core.models import ExitCode


class _LockedVault:
    """A system vault whose helper could not be started (no polkit, password dismissed)."""

    def _refuse(self, *_args: object) -> None:
        raise PermissionError("an administrator's password is needed for this")

    list_entries = get = purge = verify = list_orphans = _refuse


@pytest.fixture
def locked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("oyst_cli.commands.quarantine.open_vault", lambda _fallback: _LockedVault())


@pytest.mark.parametrize(
    "args",
    [["list"], ["show", "1"], ["purge"], ["verify"]],
)
def test_a_vault_that_cannot_be_read_fails_cleanly(locked: None, args: list[str]) -> None:
    result = CliRunner().invoke(cli, ["quarantine", *args, "--json"])
    assert result.exit_code == int(ExitCode.ERROR)
    assert "Traceback" not in result.output
    reply = json.loads(result.output)
    assert reply == {"ok": False, "error": "an administrator's password is needed for this"}


def test_the_plain_text_error_is_one_line(locked: None) -> None:
    result = CliRunner().invoke(cli, ["quarantine", "list"])
    assert result.exit_code == int(ExitCode.ERROR)
    assert result.output.strip() == "Error: an administrator's password is needed for this"


@pytest.mark.parametrize("command", ["restore", "delete"])
def test_a_preview_fails_cleanly_too(locked: None, command: str) -> None:
    result = CliRunner().invoke(cli, ["quarantine", command, "7", "--dry-run", "--json"])
    assert result.exit_code == int(ExitCode.ERROR)
    assert "Traceback" not in result.output
    reply = json.loads(result.output)
    assert reply["ok"] is False and reply["entry_id"] == 7
    assert reply["error"] == "an administrator's password is needed for this"
