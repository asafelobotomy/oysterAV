"""The Quarantine tab's offer to give back files a withdrawn rule flagged."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

from oysterav.gui.widgets import quarantine_withdrawn as mod  # noqa: E402

GONE = {"id": 1, "threat_name": "X.UNOFFICIAL", "rule_withdrawn": True}
REAL = {"id": 2, "threat_name": "Win.Trojan.Agent-1", "rule_withdrawn": False}


def test_words() -> None:
    assert mod.withdrawn_count([GONE, REAL, {"id": 3}]) == 1
    assert mod.bar_title(1).startswith("1 file was flagged by a rule")
    assert mod.bar_title(68).startswith("68 files were flagged by a rule")
    assert mod.row_subtitle(REAL, "Win.Trojan.Agent-1", "today") == "Win.Trojan.Agent-1 · today"
    assert mod.row_subtitle(GONE, "X", "today") == f"{mod.WITHDRAWN_MARK} · today · X"
    assert mod.result_text({"restored": 68, "failed": []}) == (
        "Restored 68 files to where they were",
        False,
    )
    text, error = mod.result_text({"restored": 1, "failed": [{"error": "still detected as Y"}]})
    assert error and text == "Restored 1; 1 stayed in quarantine (still detected as Y)"


class _Client:
    def __init__(self) -> None:
        self.calls = 0

    def quarantine_restore_withdrawn(self) -> dict[str, Any]:
        self.calls += 1
        return {"ok": True, "restored": 2, "failed": []}


def test_the_bar_shows_only_for_withdrawn_entries_and_restores_after_a_yes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gi

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gtk

    if not Gtk.init_check():
        pytest.skip("no display")
    client = _Client()
    asked: list[tuple[str, str, str]] = []
    said: list[tuple[str, bool]] = []

    def confirm(heading: str, body: str, label: str, go: Any) -> None:
        asked.append((heading, body, label))
        go()

    def after(text: str, *, error: bool = False) -> bool:
        said.append((text, error))
        return False

    monkeypatch.setattr(mod, "run_in_thread", lambda work, done, failed: done(work()))
    bar = mod.WithdrawnBar(client, confirm, after)  # type: ignore[arg-type]
    bar.update([REAL])
    assert not bar.widget.get_revealed()
    bar.widget.emit("button-clicked")
    assert client.calls == 0, "nothing to restore, nothing asked"
    bar.update([GONE, dict(GONE, id=3), REAL])
    assert bar.widget.get_revealed() and bar.widget.get_title() == mod.bar_title(2)
    bar.widget.emit("button-clicked")
    assert client.calls == 1 and asked[0][2] == "Restore"
    assert "2 files go back" in asked[0][1] and "checked against today's signatures" in asked[0][1]
    assert said == [("Restored 2 files to where they were", False)]
