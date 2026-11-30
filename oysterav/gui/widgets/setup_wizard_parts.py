"""Small layout pieces every setup wizard page shares."""

from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")

from gi.repository import Gtk  # noqa: E402


def page_box() -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    box.set_margin_top(18)
    box.set_margin_bottom(18)
    box.set_margin_start(18)
    box.set_margin_end(18)
    return box


def page_intro(box: Gtk.Box, title: str, text: str) -> None:
    """A page's heading and the one or two sentences that say what the step is for."""
    heading = Gtk.Label(label=title, xalign=0)
    heading.add_css_class("title-2")
    box.append(heading)
    box.append(note(text))


def note(text: str = "") -> Gtk.Label:
    label = Gtk.Label(label=text, xalign=0, wrap=True)
    label.add_css_class("dim-label")
    return label
