"""Tests for setup wizard helpers."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

from oysterav.gui.widgets.schedule_ui import format_timer_status  # noqa: E402
from oysterav.gui.widgets.setup_wizard import (  # noqa: E402
    PAGE_TITLES,
    format_check_summary,
    format_ready_checklist,
    schedule_timer_button_label,
    should_show_wizard,
)
from oysterav.gui.widgets.setup_wizard_firewall import (  # noqa: E402
    firewall_status_text,
    selected_firewall_backend,
)
from oysterav.gui.widgets.setup_wizard_text import (  # noqa: E402
    CHECKING,
    PAGE_LAST,
    PAGE_TOOLS,
    SCHEDULE_PROFILE_NOTES,
    format_issue_lines,
    runtime_note,
    step_name,
    valid_time_of_day,
)


def test_page_titles_are_six_plain_steps() -> None:
    assert PAGE_TITLES == (
        "Welcome",
        "Security tools",
        "Scans",
        "Firewall",
        "Hardening",
        "Finish",
    )
    assert PAGE_TITLES[PAGE_TOOLS] == "Security tools"
    assert PAGE_LAST == 5


def test_format_check_summary_lists_names() -> None:
    setup = {
        "missing_required": ["clamav"],
        "missing_recommended": ["lynis"],
    }
    text = format_check_summary(setup)
    assert "clamav" in text
    assert "lynis" in text
    assert format_check_summary({}, running=True) == CHECKING


def test_format_check_summary_attention_flags() -> None:
    text = format_check_summary(
        {
            "missing_required": [],
            "missing_recommended": [],
            "missing_signatures": True,
            "helper_missing": True,
            "install_mismatch": True,
        },
    )
    assert "Virus definitions have not been downloaded" in text
    assert "admin helper" in text
    assert "installed somewhere else" in text


def test_format_check_summary_all_installed() -> None:
    setup = {"missing_required": [], "missing_recommended": []}
    assert format_check_summary(setup) == "Every security tool is installed."


def test_wizard_text_has_no_internal_jargon() -> None:
    """Nothing a person reads in the wizard names a unit, an option or a step id."""
    setup = {
        "missing_required": ["clamav"],
        "missing_recommended": ["lynis"],
        "missing_signatures": True,
        "helper_missing": True,
        "install_mismatch": True,
    }
    shown = [
        format_check_summary(setup),
        format_ready_checklist(
            setup,
            bootstrap_ran=False,
            schedule_installed=False,
            auto_quarantine=False,
            full_mode=True,
        ),
        runtime_note({"mode": "full", "disk_bytes": 3 * 1024 * 1024}),
        runtime_note({"mode": "lite"}),
        *(step_name(s) for s in ("harden-fdpass", "firewall-select", "linger", "install-maldet")),
        *SCHEDULE_PROFILE_NOTES,
    ]
    jargon = ("doctor", "bootstrap", "linger", "fdpass", "systemd", "polkit", "soft", "concert")
    for text in shown:
        assert not any(word in text.lower() for word in jargon), text


def test_format_ready_checklist() -> None:
    open_text = format_ready_checklist(
        {"missing_required": ["clamav"]},
        bootstrap_ran=False,
        schedule_installed=False,
        auto_quarantine=False,
        full_mode=True,
    )
    assert "Still missing: clamav" in open_text
    assert "✓" not in open_text
    assert open_text.count("–") == 5
    done_text = format_ready_checklist(
        {"missing_required": []},
        bootstrap_ran=True,
        schedule_installed=True,
        auto_quarantine=True,
        full_mode=True,
        harden_ran=True,
    )
    assert done_text.count("✓") == 5
    assert "–" not in done_text


def test_lite_mode_counts_host_definitions() -> None:
    text = format_ready_checklist(
        {"missing_required": [], "missing_signatures": False},
        bootstrap_ran=False,
        schedule_installed=False,
        auto_quarantine=False,
        full_mode=False,
    )
    assert "✓  Virus definitions are up to date" in text


def test_schedule_timer_button_label() -> None:
    assert (
        schedule_timer_button_label(present=False, profile="full", frequency="weekly")
        == "Turn on the scheduled scan"
    )
    assert (
        schedule_timer_button_label(present=True, profile="quick", frequency="daily")
        == "Update the scheduled scan"
    )


@pytest.mark.parametrize(
    ("text", "ok"),
    [
        ("02:00", True),
        ("2:05", True),
        ("23:59", True),
        ("24:00", False),
        ("12:60", False),
        ("noon", False),
        ("12", False),
        ("12:5", False),
        ("", False),
    ],
)
def test_valid_time_of_day(text: str, ok: bool) -> None:
    assert valid_time_of_day(text) is ok


def test_issue_lines_use_plain_step_names() -> None:
    lines = format_issue_lines(
        [
            {"step": "firewall-select", "message": "ufw  failed\nbadly"},
            {"step": "install-chkrootkit"},
        ],
    )
    assert lines == [
        "Turning on the firewall: ufw failed badly",
        "Installing chkrootkit did not finish",
    ]


def test_leave_firewall_as_it_is_changes_nothing() -> None:
    """ "Leave it as it is" must not reach the backend as ``none``, which turns a firewall off."""
    wizard = MagicMock()
    wizard.firewall_backend_row.get_selected.return_value = 2
    assert selected_firewall_backend(wizard) is None
    wizard.firewall_backend_row.get_selected.return_value = 1
    assert selected_firewall_backend(wizard) == "firewalld"


def test_firewall_status_text() -> None:
    assert "is on (UFW)" in firewall_status_text({"active": "ufw", "ufw": True})
    assert "off. Installed: UFW" in firewall_status_text({"active": "none", "ufw": True})
    assert "no firewall is installed" in firewall_status_text({"active": "none"})
    assert "both on" in firewall_status_text({"conflict": True, "active": "ufw"})


def test_should_show_wizard_when_needs_attention() -> None:
    client = MagicMock()
    client.setup_status.return_value = {"needs_attention": True}
    assert should_show_wizard(client) is True


def test_should_show_wizard_false_when_complete() -> None:
    client = MagicMock()
    client.setup_status.return_value = {"needs_attention": False}
    assert should_show_wizard(client) is False


def test_should_show_wizard_on_backend_error() -> None:
    client = MagicMock()
    client.setup_status.side_effect = RuntimeError("offline")
    assert should_show_wizard(client) is True


def test_format_timer_status() -> None:
    assert "is on" in format_timer_status({"enabled": True, "active": True})
    # The raw systemd calendar string is never shown.
    assert "*-*-*" not in format_timer_status(
        {"enabled": True, "active": True, "on_calendar": "*-*-* 02:00:00"},
    )
    assert format_timer_status({"installed": False}) == "No scheduled scan yet"
    assert "not switched on yet" in format_timer_status(
        {"installed": True, "enabled": False, "active": False},
    )
    assert "not switched on yet" in format_timer_status(
        {"ok": True, "timer": "/tmp/oyst-scan.timer", "enabled": False},
    )
    assert "pauses while you are signed out" in format_timer_status(
        {"enabled": True, "active": True, "linger": {"linger": False}},
    )


def test_timer_is_present_from_install_result() -> None:
    from oysterav.gui.widgets.schedule_ui import schedule_action_label, timer_is_present

    install_result = {
        "ok": True,
        "installed": True,
        "enabled": True,
        "active": True,
        "timer": "/home/user/.config/systemd/user/oyst-scan-quick.timer",
    }
    assert timer_is_present(install_result)
    assert schedule_action_label(install_result) == "Set up again…"
    assert schedule_action_label({"installed": False}) == "Set up…"
