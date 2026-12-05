"""A status line that says something failed gets uQ's "Copy to clipboard" button (uq-copy)."""

from __future__ import annotations

import pytest

gi = pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
except ValueError:  # pragma: no cover — typelibs missing
    pytest.skip("GTK4 / libadwaita typelibs not installed", allow_module_level=True)

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui.widgets.status_bar import StatusBar  # noqa: E402


def _require_display() -> None:
    from gi.repository import Gdk

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        pytest.skip("no display for GTK")
    Adw.init()


def test_status_bar_offers_copy_only_for_failures() -> None:
    _require_display()
    bar = StatusBar(load_headlines=dict, load_updates=dict, news_enabled=lambda: False)
    assert not bar._op_copy.get_visible()
    bar.set_status("Couldn't save that choice: permission denied")
    assert bar._op_copy.get_visible()
    assert bar._op_copy.get_tooltip_text() == "Copy to clipboard"
    bar.set_status("Scan complete — no threats found")
    assert not bar._op_copy.get_visible()
