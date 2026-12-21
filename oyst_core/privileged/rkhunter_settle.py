"""Settle the rkhunter warnings that installed packages explain, so they don't come back.

Runs as root right after an rkhunter check, under the password that check already asked for.
Only what the package manager vouches for is settled:

- a changed program whose owner, mode, size and SHA-256 match its package (``pacman -Qkk``)
  has *its own* entry in rkhunter's snapshot refreshed (``rkhunter --propupd FILE,...``);
- a script or hidden file that matches its package goes on oysterAV's rkhunter whitelist;
- so does the SSH protocol option, which OpenSSH no longer has.

A blanket ``--propupd`` would also accept a tampered file, so it is never used here: a file that
no package explains, or that differs from its package, keeps its old entry and is reported on
every check until somebody deals with it.
"""

from __future__ import annotations

import re
import subprocess  # nosec B404 - fixed rkhunter argv, no shell
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from oyst_core.finding_grade_system import SSH_PROTOCOL_NOTE, grade_system_findings
from oyst_core.models import Finding, FindingSeverity
from oyst_core.packs.rkhunter import RKHunterPack
from oyst_core.packs.rkhunter_overlay import apply_overlay_lines
from oyst_core.packs.rkhunter_resolve_plan import _is_safe_abs_path
from oyst_core.privileged.helper_validate import resolve_trusted_argv

SNAPSHOT = Path("/var/lib/rkhunter/db/rkhunter.dat")
_ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C", "HOME": "/root"}
_ENTRY = re.compile(r"^File:0:([^:]+):")
_WHITELIST = {
    "rkhunter-script-replacement": "SCRIPTWHITELIST",
    "rkhunter-hidden": "ALLOWHIDDENFILE",
}


@dataclass
class Settled:
    findings: list[Finding] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    error: str = ""


def snapshot_paths() -> set[str]:
    try:
        text = SNAPSHOT.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    return {m.group(1) for line in text.splitlines() if (m := _ENTRY.match(line))}


def _is_new(finding: Finding) -> bool:
    return "is not present in the 'rkhunter.dat'" in finding.message


def refreshable(findings: list[Finding]) -> list[str]:
    """The changed files whose snapshot entries may be refreshed.

    ``--propupd FILE`` also adds every program the snapshot doesn't know yet, so nothing is
    refreshed while one of those is unexplained.
    """
    changed = [f for f in findings if f.threat_name == "rkhunter-warning" and f.path != "system"]
    if any(_is_new(f) and f.severity != FindingSeverity.INFO for f in changed):
        return []
    known = snapshot_paths()
    return sorted(
        {
            f.path
            for f in changed
            if f.severity == FindingSeverity.INFO and f.path in known and _is_safe_abs_path(f.path)
        }
    )


def whitelistable(findings: list[Finding]) -> list[tuple[str, str]]:
    lines: list[tuple[str, str]] = []
    for finding in findings:
        if finding.severity != FindingSeverity.INFO:
            continue
        option = _WHITELIST.get(finding.threat_name)
        if option and _is_safe_abs_path(finding.path) and Path(finding.path).exists():
            lines.append((option, finding.path))
        elif finding.note == SSH_PROTOCOL_NOTE:
            lines.append(("ALLOW_SSH_PROT_V1", "2"))
    return lines


def refresh_snapshot(paths: list[str]) -> str:
    """Refresh only these files' entries; returns why it failed, or ""."""
    argv = resolve_trusted_argv(["rkhunter", "--nocolors", "--propupd", ",".join(paths)])
    res = subprocess.run(  # nosec B603  # noqa: S603 - root-owned binary, checked paths
        argv, capture_output=True, text=True, env=_ENV, timeout=900, check=False
    )
    if res.returncode == 0:
        return ""
    return ((res.stdout or "") + (res.stderr or "")).strip()[:200] or f"exit {res.returncode}"


def settle(output: str) -> Settled:
    """Grade what an rkhunter check printed and settle what packages explain."""
    result = Settled(findings=RKHunterPack().parse_findings(output))
    grade_system_findings(result.findings)
    try:
        lines = whitelistable(result.findings)
        if lines:
            apply_overlay_lines(lines)
            result.paths += [value for _option, value in lines if value.startswith("/")]
    except (OSError, ValueError) as exc:
        result.error = str(exc)[:200]
    try:
        paths = refreshable(result.findings)
        if paths:
            why = refresh_snapshot(paths)
            result.error = why or result.error
            result.paths += [] if why else paths
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result.error = str(exc)[:200]
    result.paths = sorted(set(result.paths))
    return result


def settle_step(output: str) -> dict[str, Any]:
    """`settle` as a scan-concert step; a failure never spoils the scan it follows."""
    done = settle(output)
    return {
        "step": "rkhunter-settle",
        "ok": not done.error,
        "soft_fail": bool(done.error),
        "message": done.error or f"settled {len(done.paths)} file(s)",
        "settled": done.paths,
    }


__all__ = [
    "Settled",
    "refresh_snapshot",
    "refreshable",
    "settle",
    "settle_step",
    "snapshot_paths",
    "whitelistable",
]
