"""`oysterav --version` / `--help` answer in a terminal without GTK or a display."""

from __future__ import annotations

import sys

import pytest

from oysterav import __version__
from oysterav.main import main


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_version_is_printed_without_opening_a_window(
    flag: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Importing the GTK app would fail the test: the answer must come first.
    monkeypatch.setitem(sys.modules, "oysterav.gui.app", None)
    main(["oysterav", flag])
    assert capsys.readouterr().out.strip() == f"oysterAV {__version__}"


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_names_the_flags(
    flag: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "oysterav.gui.app", None)
    main(["oysterav", flag])
    out = capsys.readouterr().out
    assert "--minimized" in out and "oyst-cli" in out
