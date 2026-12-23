"""Markup-safe constructors for Adw rows and banners.

Adw.PreferencesRow subclasses (and Adw.Banner on some libadwaita releases) parse
their title/subtitle as Pango markup by default. oysterAV interpolates file
paths, audit messages, exception text, firewall rules and news headlines into
those strings, so a ``&`` or ``<`` either blanks the row or lets a crafted
directory name spoof the displayed text. Every row/banner in the GUI is built
through these helpers so ``use_markup`` is always ``False`` and later
``set_title`` / ``set_subtitle`` calls display text literally.

For widgets that have no ``use-markup`` switch (Adw.PreferencesGroup title and
description, Adw.StatusPage description) escape dynamic text with
:func:`escape_markup`.
"""

from __future__ import annotations

from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, GLib, Gtk  # noqa: E402


# Text properties set only after ``use_markup`` is off: GObject does not set construct
# properties in the order given, so a title or subtitle passed to the constructor can
# still be parsed as markup first ("Failed to set text ... from markup" for a ``<``).
_TEXT_PROPS = ("title", "subtitle")


def _plain(cls: Any, kwargs: dict[str, Any]) -> Any:
    text = {k: kwargs.pop(k) for k in _TEXT_PROPS if k in kwargs}
    kwargs["use_markup"] = False
    widget = cls(**kwargs)
    for name, value in text.items():
        widget.set_property(name, value)
    return widget


def action_row(**kwargs: Any) -> Adw.ActionRow:
    return _plain(Adw.ActionRow, kwargs)


def expander_row(**kwargs: Any) -> Adw.ExpanderRow:
    return _plain(Adw.ExpanderRow, kwargs)


def switch_row(**kwargs: Any) -> Adw.SwitchRow:
    return _plain(Adw.SwitchRow, kwargs)


def combo_row(**kwargs: Any) -> Adw.ComboRow:
    return _plain(Adw.ComboRow, kwargs)


def entry_row(**kwargs: Any) -> Adw.EntryRow:
    return _plain(Adw.EntryRow, kwargs)


def wheel_scrolls_page(widget: Gtk.Widget, _dx: float, dy: float) -> bool:
    """Scroll the page ``widget`` sits in by ``dy`` wheel notches; never ``widget`` itself.

    Returns True (the wheel is dealt with) so the widget never sees it.
    """
    page = widget.get_ancestor(Gtk.ScrolledWindow)
    if page is not None:
        adj = page.get_vadjustment()
        # The distance GTK's own scrolled window moves for one notch.
        step = adj.get_page_size() ** (2 / 3)
        top = max(adj.get_lower(), adj.get_upper() - adj.get_page_size())
        adj.set_value(min(top, max(adj.get_lower(), adj.get_value() + dy * step)))
    return True


def spin_row(**kwargs: Any) -> Adw.SpinRow:
    """A number row the mouse wheel cannot change: over it the wheel scrolls the page.

    GTK gives the wheel to the number box, so scrolling a page with the pointer passing over the
    row changed the setting.
    """
    row = _plain(Adw.SpinRow, kwargs)
    wheel = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
    wheel.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
    wheel.connect("scroll", lambda _c, dx, dy: wheel_scrolls_page(row, dx, dy))
    row.add_controller(wheel)
    return row


def preferences_row(**kwargs: Any) -> Adw.PreferencesRow:
    return _plain(Adw.PreferencesRow, kwargs)


def list_row(*said: object) -> Gtk.ListBoxRow:
    """An empty list row that a screen reader reads as *said*, joined with commas.

    GTK does not name a plain row after the labels inside it, so it is announced as "list item".
    """
    row = Gtk.ListBoxRow()
    name = ", ".join(str(part) for part in said if part)
    row.update_property([Gtk.AccessibleProperty.LABEL], [name])
    return row


def banner(**kwargs: Any) -> Adw.Banner:
    return _plain(Adw.Banner, kwargs)


def escape_markup(text: object) -> str:
    """Escape *text* for widgets that always parse Pango markup."""
    return str(GLib.markup_escape_text(str(text), -1))
