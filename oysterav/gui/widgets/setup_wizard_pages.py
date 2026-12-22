"""Page builders for the first-time setup wizard."""

from __future__ import annotations

from typing import TYPE_CHECKING

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui import uq_copy
from oysterav.gui.widgets.plain_rows import banner, combo_row, entry_row, switch_row
from oysterav.gui.widgets.common import (
    bind_string_combo_row,
    make_button,
    make_section_heading,
)
from oysterav.gui.widgets.packs import PackListWidget
from oysterav.gui.widgets.setup_wizard_firewall import build_firewall_page
from oysterav.gui.widgets.setup_wizard_harden_page import build_harden_page
from oysterav.gui.widgets.setup_wizard_parts import note, page_box, page_intro
from oysterav.gui.widgets.setup_wizard_text import (
    CHECKING,
    SCHEDULE_FREQUENCY_LABELS,
    SCHEDULE_PROFILE_LABELS,
    SCHEDULE_PROFILE_NOTES,
)

if TYPE_CHECKING:
    from oysterav.gui.widgets.setup_wizard import SetupWizard

# The steps "Set up now" runs: (key, title, what it means for the person).
RECOMMENDED_STEPS: tuple[tuple[str, str, str], ...] = (
    ("packs", "Install the security tools", "Any that are missing, with the latest definitions"),
    ("schedule", "Scan every day", "A quick scan at 02:00, or when the computer is next on"),
    ("linger", "Scan while signed out", "Lets the daily scan run when you are not logged in"),
    ("harden", "Apply safe scanner settings", "Keeps ClamAV running and reports what it finds"),
    ("firewall", "Turn on the firewall", "Blocks incoming connections; SSH stays open if in use"),
)


def _build_welcome(wizard: SetupWizard) -> Gtk.Box:
    box = page_box()
    page_intro(
        box,
        "Set up oysterAV",
        "oysterAV checks this computer for viruses, rootkits and weak settings with trusted "
        "open-source scanners. Setup takes a few minutes and asks for your password once.",
    )
    wizard.welcome_status = note(CHECKING)
    wizard.welcome_spinner = Gtk.Spinner()
    wizard.welcome_spinner.set_visible(False)
    status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    status_row.append(wizard.welcome_spinner)
    status_row.append(wizard.welcome_status)
    status_row.append(uq_copy.gtk_follow(wizard.welcome_status))
    box.append(status_row)

    group = Adw.PreferencesGroup(
        title="Recommended setup",
        description="Switch off anything you don't want, or press Next to go step by step.",
    )
    wizard.auto_recipe_switches = {}
    for key, title, subtitle in RECOMMENDED_STEPS:
        row = switch_row(title=title, subtitle=subtitle)
        row.set_active(True)
        wizard.auto_recipe_switches[key] = row
        group.add(row)
    wizard.recommended_group = group
    box.append(group)

    wizard.auto_install_btn = make_button("Set up now", suggested=True)
    wizard.auto_install_btn.connect("clicked", wizard._on_auto_install)
    box.append(wizard.auto_install_btn)
    return box


def _build_tools(wizard: SetupWizard) -> Gtk.Box:
    box = page_box()
    page_intro(
        box,
        "Security tools",
        "oysterAV runs these scanners for you. Install any that are missing; "
        "ClamAV is the only one it cannot work without.",
    )
    wizard.check_spinner = Gtk.Spinner()
    wizard.check_label = note(CHECKING)
    status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    status_row.append(wizard.check_spinner)
    status_row.append(wizard.check_label)
    status_row.append(uq_copy.gtk_follow(wizard.check_label))
    box.append(status_row)

    wizard.install_warning = banner(title="A tool oysterAV needs is still missing.")
    wizard.install_warning.set_button_label("Continue anyway")
    wizard.install_warning.set_revealed(False)
    wizard.install_warning.connect("button-clicked", wizard._on_install_skip)
    box.append(wizard.install_warning)

    wizard.pack_list = PackListWidget(
        wizard.client,
        window=wizard._parent_window,
        dialog_parent=wizard.dialog,
        on_status=wizard._on_status,
        on_changed=wizard._on_packs_changed,
        full_mode=wizard._full_mode,
    )
    box.append(wizard.pack_list.as_container())
    refresh_btn = make_button("Check again")
    refresh_btn.connect("clicked", wizard._on_recheck_clicked)
    box.append(refresh_btn)

    box.append(make_section_heading("Virus definitions"))
    box.append(
        note(
            "Downloads the latest virus definitions and records what this system looks like "
            "now, so later rootkit checks can spot changes. Definitions then update on their own.",
        ),
    )
    wizard.runtime_status_label = note()
    box.append(wizard.runtime_status_label)
    box.append(uq_copy.gtk_follow(wizard.runtime_status_label))
    wizard.bootstrap_label = note()
    box.append(wizard.bootstrap_label)
    wizard.bootstrap_primary_btn = make_button(
        "Install tools and update definitions",
        suggested=True,
    )
    wizard.bootstrap_primary_btn.connect("clicked", wizard._on_full_bootstrap)
    box.append(wizard.bootstrap_primary_btn)
    wizard.bootstrap_secondary_btn = make_button("Update definitions only")
    wizard.bootstrap_secondary_btn.connect("clicked", wizard._on_bootstrap_only)
    box.append(wizard.bootstrap_secondary_btn)
    return box


def _build_scans(wizard: SetupWizard) -> Gtk.Box:
    box = page_box()
    page_intro(
        box,
        "Scans",
        "Choose when oysterAV scans on its own and what it does with a threat. "
        "Both can be changed later in Settings.",
    )
    sched_group = Adw.PreferencesGroup(title="Scheduled scan")
    wizard.wizard_sched_profile = combo_row(
        title="What to scan",
        subtitle=SCHEDULE_PROFILE_NOTES[0],
    )
    bind_string_combo_row(wizard.wizard_sched_profile, list(SCHEDULE_PROFILE_LABELS))
    wizard.wizard_sched_profile.connect(
        "notify::selected",
        lambda *_: wizard._on_schedule_prefs_changed(),
    )
    sched_group.add(wizard.wizard_sched_profile)
    wizard.wizard_sched_frequency = combo_row(title="How often")
    bind_string_combo_row(wizard.wizard_sched_frequency, list(SCHEDULE_FREQUENCY_LABELS))
    wizard.wizard_sched_frequency.set_selected(1)
    wizard.wizard_sched_frequency.connect(
        "notify::selected",
        lambda *_: wizard._on_schedule_prefs_changed(),
    )
    sched_group.add(wizard.wizard_sched_frequency)
    wizard.wizard_sched_time = entry_row(title="Time of day (24-hour, like 02:00)")
    wizard.wizard_sched_time.set_text("02:00")
    wizard.wizard_sched_time.set_show_apply_button(False)
    wizard.wizard_sched_time.connect("changed", lambda *_: wizard._on_schedule_prefs_changed())
    sched_group.add(wizard.wizard_sched_time)
    box.append(sched_group)
    wizard.schedule_label = note()
    box.append(wizard.schedule_label)
    wizard.schedule_btn = make_button("Turn on the scheduled scan", suggested=True)
    wizard.schedule_btn.connect("clicked", wizard._on_schedule_install)
    box.append(wizard.schedule_btn)

    threat_group = Adw.PreferencesGroup(title="When a threat is found")
    wizard.auto_quarantine = switch_row(
        title="Move it to quarantine automatically",
        subtitle="Only known malware, and you can undo it. Off: oysterAV tells you and you decide",
    )
    wizard.auto_quarantine.connect(
        "notify::active",
        lambda *_: wizard._refresh_ready_summary(),
    )
    threat_group.add(wizard.auto_quarantine)
    box.append(threat_group)
    return box


def _build_finish(wizard: SetupWizard) -> Gtk.Box:
    box = page_box()
    page_intro(
        box,
        "Ready",
        "Here is what is in place. Anything left open can be done later; "
        "Settings → Updates opens this setup again.",
    )
    wizard.ready_summary = Gtk.Label(label="", xalign=0, wrap=True)
    box.append(wizard.ready_summary)
    scan_btn = make_button("Finish and open Scan", suggested=True)
    scan_btn.connect("clicked", wizard._on_open_scan)
    box.append(scan_btn)
    return box


def build_pages(wizard: SetupWizard) -> None:
    firewall_box = page_box()
    build_firewall_page(wizard, firewall_box)
    harden_box = page_box()
    build_harden_page(wizard, harden_box)
    pages = (
        _build_welcome(wizard),
        _build_tools(wizard),
        _build_scans(wizard),
        firewall_box,
        harden_box,
        _build_finish(wizard),
    )
    for index, page in enumerate(pages):
        wizard._stack.add_named(wizard._wrap_scrolled(page), f"page-{index}")
    wizard._go_to_page(0)
