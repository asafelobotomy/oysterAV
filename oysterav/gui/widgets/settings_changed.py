"""Marks the settings rows that are not at their default, as uQ Settings and KDE do.

A changed row is tinted (``oyster-changed`` in theme/css.py) and gets a button that says what the
default is and puts it back. uQ's "Highlight changed settings" switch turns this off everywhere;
theme/manager.py says when it changes.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oyst_core.config_models import OysterConfig
from oysterav.gui.theme.manager import highlight_changed, on_highlight_changed
from oysterav.gui.widgets import settings_const as const

if TYPE_CHECKING:
    from oysterav.gui.widgets.settings import SettingsPage


class ChangedRow:
    """One row and its default: a switch's bool, a combo's index or an entry's text."""

    def __init__(self, row: Adw.PreferencesRow, default: bool | int | str, words: str) -> None:
        self.row = row
        self.default = default
        button = Gtk.Button(icon_name="edit-undo-symbolic", valign=Gtk.Align.CENTER, visible=False)
        button.add_css_class("flat")
        button.set_tooltip_text(f"Changed. Put back the default ({words})")
        button.update_property(
            [Gtk.AccessibleProperty.LABEL], [f"Put {row.get_title()} back to {words}"]
        )
        button.connect("clicked", lambda *_: self.put_back())
        self.button = button
        row.add_suffix(button)
        signal = {bool: "notify::active", int: "notify::selected", str: "changed"}[type(default)]
        row.connect(signal, lambda *_: self.refresh())

    def value(self) -> bool | int | str:
        if isinstance(self.default, bool):
            return bool(self.row.get_active())
        if isinstance(self.default, int):
            return int(self.row.get_selected())
        return str(self.row.get_text()).strip()

    def refresh(self) -> None:
        marked = highlight_changed() and self.value() != self.default
        self.button.set_visible(marked)
        if marked:
            self.row.add_css_class("oyster-changed")
        else:
            self.row.remove_css_class("oyster-changed")

    def put_back(self) -> None:
        """Set the control to the default; its own handler saves it, as if the person had."""
        if isinstance(self.default, bool):
            self.row.set_active(self.default)
        elif isinstance(self.default, int):
            self.row.set_selected(self.default)
        else:
            self.row.set_text(self.default)
            self.row.emit("apply")


def _switch(value: Any) -> tuple[bool, str]:
    return bool(value), "On" if value else "Off"


def _choice(options: list[str], labels: list[str]) -> Callable[[Any], tuple[int, str]]:
    def of(value: Any) -> tuple[int, str]:
        index = options.index(str(value))
        return index, labels[index]

    return of


def _text(value: Any) -> tuple[str, str]:
    text = ", ".join(value) if isinstance(value, list) else str(value)
    return text, text or "empty"


def mark_changed_rows(page: SettingsPage) -> list[ChangedRow]:
    """Mark every row of the Settings page that holds a setting of oysterAV's own.

    Left out: the watched folders (yours to pick) and what needs the password to switch.
    """
    config = OysterConfig()
    profile = _choice(const.SCHEDULE_PROFILE_OPTIONS, const.SCHEDULE_PROFILE_LABELS)
    ui, schedule = config.ui, config.schedule
    rows: list[tuple[Adw.PreferencesRow, tuple[bool | int | str, str]]] = [
        (page.security_news_row, _switch(ui.security_news)),
        (
            page.news_max_age_row,
            _choice(const.NEWS_MAX_AGE_OPTIONS, const.NEWS_MAX_AGE_LABELS)(
                ui.security_news_max_age_days
            ),
        ),
        *(
            (row, _switch(sid in ui.security_news_sources))
            for sid, row in page._news_source_rows.items()
        ),
        (page.auto_quarantine_row, _switch(config.quarantine.auto)),
        (page.profile_row, profile(config.scan.profile)),
        (
            page.backend_row,
            _choice(const.BACKEND_OPTIONS, const.BACKEND_LABELS)(config.scan.backend),
        ),
        (page.theme_row, _choice(const.THEME_OPTIONS, const.THEME_LABELS)(ui.theme)),
        (page.run_at_startup_row, _switch(ui.run_at_startup)),
        (page.start_minimized_row, _switch(ui.start_minimized)),
        (page.minimize_to_tray_row, _switch(ui.minimize_to_tray)),
        (page.terminal_show_raw_row, _switch(ui.terminal_show_raw)),
        (page.sched_enabled_row, _switch(schedule.enabled)),
        (page.sched_profile_row, profile(schedule.profile)),
        (
            page.sched_frequency_row,
            _choice(const.FREQUENCY_OPTIONS, const.FREQUENCY_LABELS)(schedule.frequency),
        ),
        (page.sched_time_row, _text(schedule.time)),
        (
            page.sched_weekday_row,
            _choice(const.WEEKDAY_OPTIONS, const.WEEKDAY_LABELS)(schedule.weekday),
        ),
        (page.sched_packs_row, _text(schedule.packs)),
        (page.sched_paths_row, _text(schedule.paths)),
        (
            page.sched_quarantine_row,
            _choice(const.QUARANTINE_OPTIONS, const.QUARANTINE_LABELS)(schedule.quarantine),
        ),
        (
            page.sched_backend_row,
            _choice(const.SCHED_BACKEND_OPTIONS, const.SCHED_BACKEND_LABELS)(schedule.backend),
        ),
        (page.sched_persistent_row, _switch(schedule.persistent)),
    ]
    marks = [ChangedRow(row, default, words) for row, (default, words) in rows]

    def refresh() -> None:
        for mark in marks:
            mark.refresh()

    on_highlight_changed(refresh)
    return marks
