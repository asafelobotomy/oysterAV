"""Is a community rule still in use, and did one rule flag suspiciously many files?

Community (third-party) ClamAV rules are patterns, not samples of known malware, and their
publishers withdraw the ones that misfire. On 1 January 2027 one such rule matched 68
ordinary programs on one machine (libsystemd, libavformat, gdb, cmake, adb) and was gone from
its feed a day later, after the files had been quarantined. Two things follow from that:

- a quarantined file whose rule no longer exists in any signature file was flagged by a
  rule that was withdrawn, so it is very likely a false alarm and can be offered back;
- one community rule matching many files in one scan says more about the rule than the
  files.

ClamAV marks every name from a third-party file with ``.UNOFFICIAL``. Those files are text,
so "is this rule still there" is a search for its name, with nothing to run.
"""

from __future__ import annotations

import mmap
import os
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

UNOFFICIAL = ".UNOFFICIAL"
# Not where a rule lives: ClamAV's own packed databases, and ignore lists (.ign, .ign2),
# which name the rules that are switched off.
_OFFICIAL = (".cvd", ".cld", ".cud", ".sign", ".dat", ".ign", ".ign2")
# This many files under one community rule in one scan is called out.
MASS_HITS = 10

WITHDRAWN_NOTE = (
    "The rule that flagged this file is no longer in use: its publisher withdrew it, which "
    "they do when a rule raises false alarms."
)


def community_rule(threat_name: str) -> str:
    """The rule's name as its signature file spells it; "" when it is not a community rule."""
    name = threat_name.removeprefix("{CAV}")
    if not name.endswith(UNOFFICIAL):
        return ""
    return name[: -len(UNOFFICIAL)].removeprefix("YARA.")


def signature_dirs() -> list[Path]:
    """Every folder a scan on this machine may have loaded community rules from."""
    from oyst_core.packs.clamd_engine import HOST_DB_DIR
    from oyst_core.runtime.bundles.clamav import clamav_db_dir

    out: list[Path] = []
    for folder in (clamav_db_dir(), HOST_DB_DIR):
        try:
            if folder.is_dir() and folder not in out:
                out.append(folder)
        except OSError:
            continue
    return out


def _signature_files(dirs: Iterable[Path]) -> list[Path] | None:
    """The community signature files; None when no folder could be read at all."""
    files: list[Path] = []
    read_any = False
    for folder in dirs:
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        read_any = True
        files.extend(e for e in entries if e.suffix not in _OFFICIAL and e.is_file())
    return files if read_any else None


def _in_file(path: Path, needles: list[bytes]) -> set[bytes]:
    """Which ``needles`` the file holds. Raises OSError when it can't be read."""
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size == 0:
            return set()
        with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as text:
            return {needle for needle in needles if text.find(needle) != -1}


def withdrawn_rules(threat_names: Iterable[str], dirs: Iterable[Path] | None = None) -> set[str]:
    """The names among ``threat_names`` whose community rule is in no signature file now.

    Empty when the signature folders can't be read: "withdrawn" is only ever said with the
    files in hand.
    """
    rules = {name: community_rule(name) for name in set(threat_names)}
    rules = {name: rule for name, rule in rules.items() if rule}
    if not rules:
        return set()
    files = _signature_files(signature_dirs() if dirs is None else dirs)
    if files is None:
        return set()
    missing = {rule.encode() for rule in rules.values()}
    try:
        for path in files:
            if not missing:
                break
            missing -= _in_file(path, sorted(missing))
    except (OSError, ValueError):
        return set()  # a file that can't be read might hold the rule: don't guess
    return {name for name, rule in rules.items() if rule.encode() in missing}


def mass_rules(threat_names: Iterable[str]) -> dict[str, int]:
    """Community rules that matched ``MASS_HITS`` files or more: {threat name: files}."""
    counts = Counter(name for name in threat_names if community_rule(name))
    return {name: n for name, n in counts.items() if n >= MASS_HITS}


def mass_note(count: int) -> str:
    return (
        f" {count} files matched this same rule in this scan. One rule matching that many "
        "ordinary files nearly always means the rule is wrong, not the files: wait a day for "
        "the rule to be corrected before you quarantine them."
    )


def mass_warning(threat_names: Iterable[str]) -> str:
    """One sentence for a "quarantine all of these?" question; "" when no rule stands out."""
    mass = mass_rules(threat_names)
    if not mass:
        return ""
    name, count = max(mass.items(), key=lambda item: item[1])
    return (
        f"{count} of these files matched one and the same community rule ({name}). That "
        "nearly always means the rule is wrong, not the files. Waiting a day for the rule "
        "to be corrected is safer than quarantining them."
    )


__all__ = [
    "MASS_HITS",
    "WITHDRAWN_NOTE",
    "community_rule",
    "mass_note",
    "mass_rules",
    "mass_warning",
    "signature_dirs",
    "withdrawn_rules",
]
