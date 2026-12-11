"""Ask systemd whether a unit file exists, the way ``systemctl list-unit-files`` matches.

``list-unit-files`` takes glob patterns and adds no suffix, so ``clamav-clamonacc`` lists
nothing even when ``clamav-clamonacc.service`` is installed (setup then said "this ClamAV
has no clamonacc service" on Arch). Instances are never listed on their own either: for
``clamd@scan`` the template ``clamd@.service`` is the file to look for.
"""

from __future__ import annotations

_SUFFIXES = (".service", ".socket", ".timer", ".path", ".target", ".slice", ".mount")


def list_pattern(unit: str) -> str:
    """The unit file name ``list-unit-files`` shows for *unit* (short names get .service)."""
    name = unit.strip()
    suffix = next((s for s in _SUFFIXES if name.endswith(s)), "")
    stem = name[: -len(suffix)] if suffix else name
    if "@" in stem:
        stem = stem.split("@", 1)[0] + "@"
    return stem + (suffix or ".service")


def listed(stdout: str, unit: str) -> bool:
    """True when *unit*'s file is a row of ``list-unit-files`` output (first column)."""
    want = list_pattern(unit)
    for line in (stdout or "").splitlines():
        first = line.split(None, 1)[0] if line.strip() else ""
        if first == want:
            return True
    return False


def list_argv(unit: str) -> list[str]:
    return ["systemctl", "list-unit-files", "--no-legend", list_pattern(unit)]


__all__ = ["list_argv", "list_pattern", "listed"]
