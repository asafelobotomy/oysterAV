"""Pure text / gate helpers for the first-time setup wizard.

Everything a person reads in the wizard is worded here or in the page builders, in plain
language: no unit names, option names or internal step ids.
"""

from __future__ import annotations

from typing import Any

from oyst_core.client import OystClient

PAGE_TITLES = (
    "Welcome",
    "Security tools",
    "Scans",
    "Firewall",
    "Hardening",
    "Finish",
)
PAGE_TOOLS = 1
PAGE_LAST = len(PAGE_TITLES) - 1

SCHEDULE_PROFILES = ("quick", "full", "integrity", "suite")
SCHEDULE_PROFILE_LABELS = ("Quick", "Full", "Rootkit checks", "Everything")
SCHEDULE_PROFILE_NOTES = (
    "Your Downloads and Desktop folders",
    "Your whole home folder",
    "The system itself, for rootkits and hidden processes",
    "Your home folder, rootkit checks and a hardening audit",
)
SCHEDULE_FREQUENCIES = ("hourly", "daily", "weekly")
SCHEDULE_FREQUENCY_LABELS = ("Every hour", "Every day", "Every week")

CHECKING = "Checking which security tools are installed…"

# What each setup step is called when a result is shown to a person.
_STEP_NAMES = {
    "packs-gate": "Installing the required tools",
    "signatures": "Downloading virus definitions",
    "maintenance": "First update",
    "maintenance-bootstrap": "First update",
    "signature-timer": "Automatic definition updates",
    "schedule": "Scheduled scan",
    "linger": "Scanning while signed out",
    "firewall-install": "Installing the firewall",
    "firewall-select": "Turning on the firewall",
    "firewall-ensure": "Turning on the firewall",
    "harden-clamd": "Keeping the ClamAV scanner running",
    "harden-fdpass": "Letting real-time protection read every file",
    "harden-virusevent": "Reporting real-time detections",
    "harden-realtime": "Turning on real-time protection",
    "harden-disable-cache": "Re-scanning files every time",
    "harden-rkhunter-defaults": "Quieter rootkit checks",
    "harden-checks": "Turning on the background threat checks",
    "harden-restart-stack": "Restarting the scanner",
    "rkhunter-propupd": "Recording this system's known-good state",
}


def runtime_note(runtime: dict[str, Any]) -> str:
    """Where the tools live and how much room they take; empty when unknown."""
    if not runtime:
        return ""
    megabytes = int(runtime.get("disk_bytes", 0) or 0) // (1024 * 1024)
    if str(runtime.get("mode", "full")) != "full":
        return "oysterAV uses the security tools your system's package manager installs."
    return (
        "Tools that your system doesn't provide are kept in your home folder "
        f"(currently {megabytes} MB)."
    )


def valid_time_of_day(text: str) -> bool:
    """True for a 24-hour ``HH:MM`` time such as ``02:00`` or ``18:30``."""
    hours, sep, minutes = text.strip().partition(":")
    if not sep or not (hours.isdigit() and minutes.isdigit()) or len(minutes) != 2:
        return False
    return len(hours) <= 2 and int(hours) < 24 and int(minutes) < 60


def step_name(step: str) -> str:
    """Plain name for a setup step id (``install-clamav`` -> ``Installing clamav``)."""
    if step in _STEP_NAMES:
        return _STEP_NAMES[step]
    if step.startswith("install-"):
        return f"Installing {step.removeprefix('install-')}"
    return step.replace("-", " ").capitalize()


def format_issue_lines(steps: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
    """One plain line per step that did not work."""
    lines: list[str] = []
    for step in steps[:limit]:
        name = step_name(str(step.get("step", "?")))
        message = " ".join(str(step.get("message", "")).split())
        lines.append(f"{name}: {message[:200]}" if message else f"{name} did not finish")
    return lines


def format_check_summary(setup: dict[str, Any], *, running: bool = False) -> str:
    if running:
        return CHECKING
    missing_required = list(setup.get("missing_required") or [])
    missing_recommended = list(setup.get("missing_recommended") or [])
    lines: list[str] = []
    if missing_required:
        lines.append(f"Missing and needed: {', '.join(missing_required)}.")
    elif missing_recommended:
        lines.append("The essential tools are installed.")
    else:
        lines.append("Every security tool is installed.")
    if missing_recommended:
        lines.append(f"Recommended extras not installed: {', '.join(missing_recommended)}.")
    if setup.get("missing_signatures"):
        lines.append("Virus definitions have not been downloaded yet.")
    if setup.get("helper_missing"):
        lines.append(
            "oysterAV's admin helper is missing or out of date. Reinstall the oysterAV package.",
        )
    if setup.get("install_mismatch"):
        lines.append(
            "oysterAV was installed somewhere else since setup last ran, so setup runs again.",
        )
    return "\n".join(lines)


def _line(done: bool, yes: str, no: str) -> str:
    return f"✓  {yes}" if done else f"–  {no}"


def format_ready_checklist(
    setup: dict[str, Any],
    *,
    bootstrap_ran: bool,
    schedule_installed: bool,
    auto_quarantine: bool,
    full_mode: bool,
    harden_ran: bool = False,
) -> str:
    """Finish-page summary: what is in place, and where to do the rest."""
    missing = list(setup.get("missing_required") or [])
    lines = [
        _line(
            not missing,
            "The essential security tools are installed",
            f"Still missing: {', '.join(missing)} (Security tools step)",
        ),
    ]
    definitions_ok = bootstrap_ran or (not full_mode and not setup.get("missing_signatures"))
    lines.append(
        _line(
            definitions_ok,
            "Virus definitions are up to date",
            "Virus definitions were not updated here (Security tools step)",
        ),
    )
    lines.append(
        _line(
            schedule_installed,
            "A scheduled scan is on",
            "No scheduled scan (Scans step)",
        ),
    )
    lines.append(
        _line(
            harden_ran,
            "Safe scanner settings are applied",
            "Scanner settings were not applied (Hardening step)",
        ),
    )
    lines.append(
        "✓  Threats are moved to quarantine automatically"
        if auto_quarantine
        else "–  You decide what happens to each threat that is found",
    )
    return "\n".join(lines)


def schedule_timer_button_label(
    *,
    present: bool,
    profile: str,
    frequency: str,
) -> str:
    del profile, frequency  # the rows above the button already show them
    return "Update the scheduled scan" if present else "Turn on the scheduled scan"


def should_show_wizard(client: OystClient) -> bool:
    try:
        return bool(client.setup_status().get("needs_attention", True))
    except RuntimeError:
        return True
