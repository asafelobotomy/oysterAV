"""Hardening page of the setup wizard: safe scanner settings, one switch each."""

from __future__ import annotations

from typing import TYPE_CHECKING

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui.widgets.plain_rows import switch_row
from oysterav.gui.widgets.common import make_button
from oysterav.gui.widgets.setup_wizard_parts import note, page_intro

if TYPE_CHECKING:
    from oysterav.gui.widgets.setup_wizard import SetupWizard

# (switch key, setup step id, title, what it does for the person)
HARDEN_STEPS: tuple[tuple[str, str, str, str], ...] = (
    (
        "harden_clamd",
        "harden-clamd",
        "Keep the ClamAV scanner running",
        "Scans start faster, and real-time protection needs it",
    ),
    (
        "harden_fdpass",
        "harden-fdpass",
        "Let real-time protection read every file",
        "Hands each file to the scanner directly, so file permissions can't hide it",
    ),
    (
        "harden_virusevent",
        "harden-virusevent",
        "Report real-time detections",
        "A detection shows a notification and appears in oysterAV",
    ),
    (
        "harden_disable_cache",
        "harden-disable-cache",
        "Re-scan files every time on older ClamAV",
        "Only applied before ClamAV 1.5; newer versions don't need it",
    ),
    (
        "harden_rkhunter",
        "harden-rkhunter-defaults",
        "Quieter rootkit checks",
        "Turns off the rkhunter test that raises the most false alarms",
    ),
    (
        "harden_checks",
        "harden-checks",
        "Background threat checks",
        "A monthly rootkit check and a weekly check of every system file, at idle on mains power",
    ),
)


def build_harden_page(wizard: SetupWizard, harden_box: Gtk.Box) -> None:
    page_intro(
        harden_box,
        "Hardening",
        "Safe settings for the scanners, applied with one password prompt. Nothing here blocks "
        "files: blocking is chosen later, per folder, in Settings → Real-time protection.",
    )
    group = Adw.PreferencesGroup(title="Scanner settings")
    wizard.harden_switches = {}
    for key, _step, title, subtitle in HARDEN_STEPS:
        row = switch_row(title=title, subtitle=subtitle)
        row.set_active(True)
        wizard.harden_switches[key] = row
        group.add(row)
    harden_box.append(group)

    wizard.harden_label = note()
    harden_box.append(wizard.harden_label)
    wizard.harden_btn = make_button("Apply these settings", suggested=True)
    wizard.harden_btn.connect("clicked", wizard._on_apply_harden)
    harden_box.append(wizard.harden_btn)


def enabled_harden_step_ids(wizard: SetupWizard) -> list[str]:
    switches = getattr(wizard, "harden_switches", {})
    return [
        step
        for key, step, _title, _subtitle in HARDEN_STEPS
        if switches.get(key) is None or switches[key].get_active()
    ]


__all__ = ["HARDEN_STEPS", "build_harden_page", "enabled_harden_step_ids"]
