"""Scheduling Settings section widget builders."""

from __future__ import annotations

from typing import TYPE_CHECKING

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw  # noqa: E402

from oysterav.gui.widgets.plain_rows import action_row, combo_row, entry_row, switch_row
from oysterav.gui.widgets.common import bind_string_combo_row, make_button
from oysterav.gui.widgets.settings_const import (
    FREQUENCY_LABELS,
    QUARANTINE_LABELS,
    SCHED_BACKEND_LABELS,
    SCHEDULE_PROFILE_LABELS,
    WEEKDAY_LABELS,
)
from oysterav.gui.widgets.settings_schedule_apply import (
    on_sched_backend_saved,
    on_sched_calendar_saved,
    on_sched_enabled_saved,
    on_sched_frequency_saved,
    on_sched_packs_saved,
    on_sched_paths_saved,
    on_sched_persistent_saved,
    on_sched_profile_saved,
    on_sched_quarantine_saved,
    on_sched_time_saved,
    on_sched_weekday_saved,
)

if TYPE_CHECKING:
    from oysterav.gui.widgets.settings import SettingsPage


def build_schedule_group(page: SettingsPage) -> None:
    prefs = Adw.PreferencesPage()
    schedule = Adw.PreferencesGroup(title="Scheduled scans")
    schedule.set_description(
        "Choose when oysterAV scans on its own and what it checks. Changes are saved as you go.",
    )

    page.schedule_status_row = action_row(title="Right now")
    page.schedule_status_row.set_subtitle("Loading…")
    schedule.add(page.schedule_status_row)

    page.sched_enabled_row = switch_row(title="Scan on a schedule")
    page.sched_enabled_row.set_subtitle("Run a scan automatically at the time below")
    page.sched_enabled_row.connect(
        "notify::active",
        lambda *a: on_sched_enabled_saved(page, *a),
    )
    schedule.add(page.sched_enabled_row)

    page.sched_profile_row = combo_row(title="Scan type")
    page.sched_profile_row.set_subtitle(
        "Quick checks Downloads and Desktop. Full checks your whole home folder."
    )
    bind_string_combo_row(page.sched_profile_row, SCHEDULE_PROFILE_LABELS)
    page.sched_profile_row.connect(
        "notify::selected",
        lambda *a: on_sched_profile_saved(page, *a),
    )
    schedule.add(page.sched_profile_row)

    page.sched_frequency_row = combo_row(title="How often")
    page.sched_frequency_row.set_subtitle("Daily suits most people")
    bind_string_combo_row(page.sched_frequency_row, FREQUENCY_LABELS)
    page.sched_frequency_row.connect(
        "notify::selected",
        lambda *a: on_sched_frequency_saved(page, *a),
    )
    schedule.add(page.sched_frequency_row)

    page.sched_time_row = entry_row(title="Time (24-hour, like 02:00)")
    page.sched_time_row.set_tooltip_text("Your local time. Used for daily and weekly scans.")
    page.sched_time_row.set_show_apply_button(True)
    page.sched_time_row.connect("apply", lambda *a: on_sched_time_saved(page, *a))
    schedule.add(page.sched_time_row)

    page.sched_weekday_row = combo_row(title="Day of the week")
    page.sched_weekday_row.set_subtitle("Used for weekly scans")
    bind_string_combo_row(page.sched_weekday_row, WEEKDAY_LABELS)
    page.sched_weekday_row.connect(
        "notify::selected",
        lambda *a: on_sched_weekday_saved(page, *a),
    )
    schedule.add(page.sched_weekday_row)

    page.sched_calendar_row = entry_row(title="Custom timing (systemd calendar format)")
    page.sched_calendar_row.set_tooltip_text(
        "Only used when How often is Custom. Example: *-*-* 03:30:00. Press the tick to save.",
    )
    page.sched_calendar_row.set_show_apply_button(True)
    page.sched_calendar_row.connect(
        "apply",
        lambda *a: on_sched_calendar_saved(page, *a),
    )
    schedule.add(page.sched_calendar_row)

    page.sched_packs_row = entry_row(title="Tools to use (blank for the usual ones)")
    page.sched_packs_row.set_tooltip_text(
        "Tool names separated by commas, for example clamav, rkhunter. Press the tick to save.",
    )
    page.sched_packs_row.set_show_apply_button(True)
    page.sched_packs_row.connect("apply", lambda *a: on_sched_packs_saved(page, *a))
    schedule.add(page.sched_packs_row)

    page.sched_paths_row = entry_row(title="Folders to scan (blank for the usual ones)")
    page.sched_paths_row.set_tooltip_text(
        "Folders separated by commas, like ~/Downloads, ~/Documents. Press the tick to save.",
    )
    page.sched_paths_row.set_show_apply_button(True)
    page.sched_paths_row.connect("apply", lambda *a: on_sched_paths_saved(page, *a))
    schedule.add(page.sched_paths_row)

    page.sched_quarantine_row = combo_row(title="Quarantine what it finds")
    page.sched_quarantine_row.set_subtitle(
        "Whether a scheduled scan locks away threats on its own",
    )
    bind_string_combo_row(page.sched_quarantine_row, QUARANTINE_LABELS)
    page.sched_quarantine_row.connect(
        "notify::selected",
        lambda *a: on_sched_quarantine_saved(page, *a),
    )
    schedule.add(page.sched_quarantine_row)

    page.sched_backend_row = combo_row(title="Scanner")
    page.sched_backend_row.set_subtitle(
        "Which scanner scheduled scans use",
    )
    bind_string_combo_row(page.sched_backend_row, SCHED_BACKEND_LABELS)
    page.sched_backend_row.connect(
        "notify::selected",
        lambda *a: on_sched_backend_saved(page, *a),
    )
    schedule.add(page.sched_backend_row)

    page.sched_persistent_row = switch_row(title="Catch up after a missed scan")
    page.sched_persistent_row.set_subtitle(
        "If the computer was off at scan time, scan soon after it next starts",
    )
    page.sched_persistent_row.connect(
        "notify::active",
        lambda *a: on_sched_persistent_saved(page, *a),
    )
    schedule.add(page.sched_persistent_row)

    run_row = action_row(title="Try it now")
    run_row.set_subtitle(
        "Runs the scheduled scan once, right away. The schedule stays as it is.",
    )
    page._schedule_run_btn = make_button("Run now", suggested=True, row_suffix=True)
    page._schedule_run_btn.connect("clicked", page._on_schedule_run_now)
    run_row.add_suffix(page._schedule_run_btn)
    schedule.add(run_row)

    prefs.add(schedule)
    page._add_section_page("scheduling", prefs)
