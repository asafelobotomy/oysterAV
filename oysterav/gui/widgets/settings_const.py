"""Shared option/label tuples for the Settings page."""

from __future__ import annotations

from oyst_core.models import ScanProfile
from oyst_core.ui_theme import UI_THEME_IDS, UI_THEME_LABELS

SCHEDULE_PROFILE_OPTIONS = [p.value for p in ScanProfile]
SCHEDULE_PROFILE_LABELS = [
    {
        ScanProfile.QUICK: "Quick",
        ScanProfile.FULL: "Full",
        ScanProfile.INTEGRITY: "Integrity",
        ScanProfile.SUITE: "Suite",
        ScanProfile.CUSTOM: "Custom",
    }.get(p, p.value)
    for p in ScanProfile
]
BACKEND_OPTIONS = ["auto", "clamd", "clamscan"]
BACKEND_LABELS = ["Automatic", "Background scanner (faster)", "One-off scanner (slower)"]
SCHED_BACKEND_OPTIONS = ["inherit", "auto", "clamd", "clamscan"]
SCHED_BACKEND_LABELS = [
    "Same as General",
    "Automatic",
    "Background scanner (faster)",
    "One-off scanner (slower)",
]
THEME_OPTIONS: list[str] = list(UI_THEME_IDS)
THEME_LABELS = [UI_THEME_LABELS[t] for t in UI_THEME_IDS]
NEWS_MAX_AGE_OPTIONS = ["7", "14", "30"]
NEWS_MAX_AGE_LABELS = ["7 days", "14 days", "30 days"]
FREQUENCY_OPTIONS = ["hourly", "daily", "weekly", "custom"]
FREQUENCY_LABELS = ["Hourly", "Daily", "Weekly", "Custom"]
WEEKDAY_OPTIONS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
WEEKDAY_LABELS = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
]
QUARANTINE_OPTIONS = ["auto", "on", "off"]
QUARANTINE_LABELS = ["Same as General", "Always on", "Always off"]
SCHEDULE_APPLY_DEBOUNCE_MS = 700

# Sidebar section id → label (order is navigation order).
SETTINGS_SECTIONS: tuple[tuple[str, str], ...] = (
    ("general", "General"),
    ("services", "Background services"),
    ("realtime", "Real-time protection"),
    ("scheduling", "Scheduled scans"),
    ("host_audit", "Change history"),
    ("terminal", "Activity log"),
    ("maintenance", "Updates"),
    ("packs", "Security tools"),
)
SETTINGS_SECTION_IDS = {section_id for section_id, _ in SETTINGS_SECTIONS}
