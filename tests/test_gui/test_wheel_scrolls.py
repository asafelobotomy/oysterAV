"""The mouse wheel only scrolls: a number row never changes under it."""

from __future__ import annotations

import pytest

gi = pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
except ValueError:  # pragma: no cover — typelibs missing
    pytest.skip("GTK4 / libadwaita typelibs not installed", allow_module_level=True)

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui.widgets import plain_rows  # noqa: E402


def _require_display() -> None:
    """Skip on a runner with no display (libadwaita widgets segfault without one)."""
    from gi.repository import Gdk

    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        pytest.skip("no display for GTK")
    Adw.init()


def _page_with_row() -> tuple[Gtk.ScrolledWindow, Adw.SpinRow, Gtk.Adjustment]:
    value = Gtk.Adjustment(value=50, lower=0, upper=100, step_increment=1)
    row = plain_rows.spin_row(title="Days to keep", adjustment=value)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
    box.append(row)
    page = Gtk.ScrolledWindow()
    page.set_child(box)
    # What a laid-out page has: 1000 px of rows in a 400 px view.
    page.get_vadjustment().configure(0, 0, 1000, 10, 100, 400)
    return page, row, value


def test_spin_row_takes_the_wheel_before_its_number_box() -> None:
    _require_display()
    _, row, _ = _page_with_row()
    wheels = [
        c
        for c in row.observe_controllers()
        if isinstance(c, Gtk.EventControllerScroll)
        and c.get_propagation_phase() == Gtk.PropagationPhase.CAPTURE
    ]
    assert len(wheels) == 1


def test_wheel_over_a_spin_row_scrolls_the_page_and_keeps_the_value() -> None:
    _require_display()
    page, row, value = _page_with_row()
    assert plain_rows.wheel_scrolls_page(row, 0.0, 1.0) is True
    moved = page.get_vadjustment().get_value()
    assert moved == pytest.approx(400 ** (2 / 3))
    assert value.get_value() == 50
    # Never past either end.
    for _ in range(40):
        plain_rows.wheel_scrolls_page(row, 0.0, 1.0)
    assert page.get_vadjustment().get_value() == 600
    for _ in range(40):
        plain_rows.wheel_scrolls_page(row, 0.0, -1.0)
    assert page.get_vadjustment().get_value() == 0
    assert value.get_value() == 50


def test_wheel_over_a_row_outside_any_page_does_nothing() -> None:
    _require_display()
    row = plain_rows.spin_row(
        title="Alone", adjustment=Gtk.Adjustment(value=5, lower=0, upper=9, step_increment=1)
    )
    assert plain_rows.wheel_scrolls_page(row, 0.0, 1.0) is True
    assert row.get_value() == 5
