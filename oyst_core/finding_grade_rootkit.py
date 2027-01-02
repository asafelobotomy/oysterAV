"""Grade chkrootkit alarms that are known to fire on ordinary systems.

chkrootkit tests for some malware by looking for anything at all in a place that malware
once used. Its Linux.Xor.DDoS test reports "INFECTED" for any program file in /tmp, where
installers, build tools and app updaters put theirs every day. Such an alarm is a thing to
check, named with the files it found, not a threat. The one part of that test that is
specific (the start-up scripts this malware installs) stays a threat, and is looked for
here as well: chkrootkit skips that part whenever /tmp holds a program file.
"""

from __future__ import annotations

import os

from oyst_core.models import Finding, FindingSeverity

XOR_DDOS = "Linux.Xor.DDoS"
_XOR_DDOS_SCRIPTS = ("/etc/cron.hourly/udev.sh", "/etc/cron.hourly/gcc.sh")
_SHOWN = 5
_TMP = "/tmp/"  # noqa: S108  # nosec B108 - a prefix compared with, never written to

TMP_NOTE = (
    "chkrootkit raises this for any program file in /tmp, and many apps and installers put "
    "theirs there. It found: {files}. If you know what these are, nothing needs doing; "
    "they go away at the next restart."
)
SCRIPT_NOTE = (
    "chkrootkit found {files}, a start-up script this malware installs. Treat this as real: "
    "disconnect from the network and look at that file."
)
UNNAMED_NOTE = (
    "chkrootkit raises this for any program file in /tmp, and many apps and installers put "
    "theirs there. It did not say which file. Run the scan again to see the names."
)


def _files(finding: Finding) -> list[str]:
    return [ln.strip() for ln in finding.raw_line.splitlines()[1:] if ln.startswith("/")]


def _exists(path: str) -> bool:
    return os.path.lexists(path)


def _listed(files: list[str]) -> str:
    text = ", ".join(files[:_SHOWN])
    return text + (f" and {len(files) - _SHOWN} more" if len(files) > _SHOWN else "")


def grade_chkrootkit(finding: Finding) -> None:
    """Grade one chkrootkit alarm in place; alarms it does not know stay as they are."""
    if finding.note or XOR_DDOS not in finding.message:
        return
    files = _files(finding)
    # chkrootkit stops looking once /tmp has a program file, so the scripts are looked for here.
    scripts = [s for s in _XOR_DDOS_SCRIPTS if s in files or _exists(s)]
    if scripts:
        finding.severity = FindingSeverity.HIGH
        finding.note = SCRIPT_NOTE.format(files=_listed(scripts))
    elif files and all(f.startswith(_TMP) for f in files):
        finding.severity = FindingSeverity.LOW
        finding.note = TMP_NOTE.format(files=_listed(files))
    elif not files:
        finding.severity = FindingSeverity.MEDIUM
        finding.note = UNNAMED_NOTE


__all__ = ["XOR_DDOS", "grade_chkrootkit"]
