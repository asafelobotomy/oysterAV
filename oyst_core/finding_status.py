"""Open vs handled finding status helpers (no models import — avoid cycles)."""

from __future__ import annotations

from typing import Any

MALWARE_PACKS = frozenset({"clamav", "maldet"})
FILE_PACKS = MALWARE_PACKS | {"yara"}  # their findings are files, not system settings
# Grades that turn the status red; medium and low are "to check", info is a note (finding_grade.py).
THREAT_SEVERITIES = frozenset({"high", "critical"})


def _get(finding: Any, key: str, default: Any = None) -> Any:
    if isinstance(finding, dict):
        return finding.get(key, default)
    return getattr(finding, key, default)


def _severity(finding: Any) -> str:
    """The finding's grade; one saved without any counts as a threat for a malware scanner."""
    fallback = "high" if str(_get(finding, "pack", "")) in MALWARE_PACKS else "medium"
    value = _get(finding, "severity", None) or fallback
    return str(getattr(value, "value", value)).lower()


def _own_data(finding: Any) -> bool:
    """A malware hit on oysterAV's own signature files (scans from before 0.26.0 kept them)."""
    path = str(_get(finding, "path", "") or "")
    if str(_get(finding, "pack", "")) not in MALWARE_PACKS or not path.startswith("/"):
        return False
    from oyst_core.config import data_dir

    return path.startswith(str(data_dir()) + "/")


def finding_is_open(finding: Any) -> bool:
    """Still needs someone: not quarantined, not resolved, and more than a note."""
    if bool(_get(finding, "quarantined", False)) or bool(_get(finding, "resolved", False)):
        return False
    return _severity(finding) != "info" and not _own_data(finding)


def finding_is_threat(finding: Any) -> bool:
    return finding_is_open(finding) and _severity(finding) in THREAT_SEVERITIES


def open_findings_count(findings: list[Any]) -> int:
    return sum(1 for f in findings if finding_is_open(f))


def open_threats_count(findings: list[Any]) -> int:
    return sum(1 for f in findings if finding_is_threat(f))


def handled_findings_count(findings: list[Any]) -> int:
    return len(findings) - open_findings_count(findings)


def scan_is_clean(findings: list[Any], pack_errors: list[Any] | None = None) -> bool:
    """True when there are no open (unhandled) findings and every pack ran.

    A scan where a pack failed (denied polkit prompt, scanner error) is
    incomplete, not clean: no findings from a pack that never ran proves nothing.
    """
    if pack_errors:
        return False
    return open_findings_count(findings) == 0


def summarize_report_badge(findings: list[Any], *, clean: bool | None = None) -> str:
    """Badge text for history list / report summary."""
    _ = clean
    total = len(findings)
    if total == 0:
        return "Clean"
    open_n = open_findings_count(findings)
    threats = open_threats_count(findings)
    if open_n == 0:
        return f"{total} handled" if total != 1 else "1 handled"
    if threats:
        return f"{threats} threat(s)"
    return f"{open_n} to check"
