"""Every list row says what it is to a screen reader."""

from __future__ import annotations

from pathlib import Path

import pytest

import oysterav.gui

GUI = Path(oysterav.gui.__file__).parent


def test_plain_rows_are_built_with_a_name() -> None:
    """GTK leaves a bare ListBoxRow unnamed, so only ``list_row`` may make one."""
    bare = [
        path.name
        for path in GUI.rglob("*.py")
        if "Gtk.ListBoxRow()" in path.read_text(encoding="utf-8")
    ]
    assert bare == ["plain_rows.py"]


def test_list_row_has_a_name() -> None:
    gi = pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)
    try:
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
    except ValueError:  # pragma: no cover — typelibs missing
        pytest.skip("GTK4 / libadwaita typelibs not installed")
    from gi.repository import Gdk, Gtk

    from oysterav.gui.widgets.plain_rows import list_row

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        pytest.skip("no display for GTK")
    row = list_row("Quick scan", "", "today")
    assert Gtk.test_accessible_has_property(row, Gtk.AccessibleProperty.LABEL)
