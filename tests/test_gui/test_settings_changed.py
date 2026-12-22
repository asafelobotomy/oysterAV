"""Settings rows that are not at their default are marked, and the button puts them back."""

from __future__ import annotations

from pathlib import Path

import pytest

gi = pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
except ValueError:  # pragma: no cover — typelibs missing
    pytest.skip("GTK4 / libadwaita typelibs not installed", allow_module_level=True)

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui.theme.uq_tokens import highlight_changed_setting  # noqa: E402
from oysterav.gui.widgets import plain_rows, settings_changed  # noqa: E402


@pytest.fixture(autouse=True)
def _display(monkeypatch: pytest.MonkeyPatch) -> None:
    from gi.repository import Gdk

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        pytest.skip("no display for GTK")
    Adw.init()
    monkeypatch.setattr(settings_changed, "highlight_changed", lambda: True)


def test_a_switch_is_marked_and_put_back() -> None:
    row = plain_rows.switch_row(title="Security news ticker")
    mark = settings_changed.ChangedRow(row, True, "On")
    mark.refresh()
    assert row.has_css_class("oyster-changed") and mark.button.get_visible()
    assert "(On)" in (mark.button.get_tooltip_text() or "")
    mark.button.emit("clicked")
    assert row.get_active() is True
    assert not row.has_css_class("oyster-changed") and not mark.button.get_visible()


def test_a_choice_and_a_text_are_put_back() -> None:
    combo = plain_rows.combo_row(title="Scanner")
    combo.set_model(Gtk.StringList.new(["Automatic", "One-off"]))
    mark = settings_changed.ChangedRow(combo, 0, "Automatic")
    combo.set_selected(1)
    assert combo.has_css_class("oyster-changed")
    mark.put_back()
    assert combo.get_selected() == 0 and not combo.has_css_class("oyster-changed")

    entry = plain_rows.entry_row(title="Time")
    saved: list[str] = []
    entry.connect("apply", lambda row: saved.append(row.get_text()))
    text = settings_changed.ChangedRow(entry, "02:00", "02:00")
    entry.set_text("04:30")
    assert entry.has_css_class("oyster-changed")
    text.put_back()
    assert saved == ["02:00"] and not entry.has_css_class("oyster-changed")


def test_nothing_is_marked_while_uq_has_it_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings_changed, "highlight_changed", lambda: False)
    row = plain_rows.switch_row(title="Security news ticker")
    mark = settings_changed.ChangedRow(row, True, "On")
    mark.refresh()
    assert not row.has_css_class("oyster-changed") and not mark.button.get_visible()


def test_without_uq_the_highlight_is_on(tmp_path: Path) -> None:
    assert highlight_changed_setting(tmp_path / "tokens.json") is True
