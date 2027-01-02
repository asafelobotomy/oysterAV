"""Grade scan findings so warnings say what they are: a threat, something to check, or a note.

Every scanner used to report at one level: ClamAV and maldet hits were all ``high``, and
rkhunter's notes that a package update changed a file or added a service user were ``medium``,
so a routine system looked infected. This sorts each finding into one of four grades, kept in
the existing ``severity`` field:

- ``high``: a malware signature matched a file you can act on. The only grade that turns the
  status red.
- ``medium`` (Suspicious): a community or heuristic rule matched, or a system change nothing
  explains. Worth looking at; rules like these can misfire.
- ``low`` (Check): a change you probably made yourself, such as adding a user to a group.
- ``info`` (Note): explained by installed software (a package update, a service user that a
  package creates), or oysterAV's own signature data. Shown, never counted as open.

Each finding also gets ``note`` (what it means and what to do, in plain words) and
``can_quarantine``, so no screen offers Quarantine for a file oysterAV would refuse to move.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from oyst_core.config import data_dir
from oyst_core.finding_status import FILE_PACKS, MALWARE_PACKS
from oyst_core.models import Finding, FindingSeverity

# Signature families that are rules of thumb rather than a sample of known malware.
HEURISTIC_PREFIXES = ("Heuristics.", "PUA.", "{YARA}", "YARA.", "Sanesecurity.", "SecuriteInfo.")
# maldet names that mean "looks like obfuscated code", not a known piece of malware.
VAGUE_MALDET = (".generic", ".unclassed", "gzbase64", ".mailer")
TEST_PREFIXES = ("Eicar", "Clamav.Test", "Win.Test.EICAR", "Rig.Eicar")

OWN_DATA_NOTE = (
    "This is oysterAV's own signature data, which contains the patterns it looks for, so a "
    "scanner matched it. It is not a threat and needs nothing from you."
)
HEURISTIC_NOTE = (
    "Matched a community or heuristic rule, not a known malware sample. Rules like this can "
    "misfire: if you know where this file came from, it is probably fine. Quarantine keeps it "
    "safe while you decide."
)
LYNIS_NOTE = (
    "Lynis scores how hardened this system is, out of 100. Hardening lists what to improve."
)
LYNIS_LOW_NOTE = "Lynis scores this system's hardening low. Hardening lists what to improve."
TEST_NOTE = "A harmless test file used to check that virus scanners work."
THREAT_NOTE = "Matched known malware. Quarantine it, then delete it once you're sure."

OFFICIAL_NOTE = (
    "Almost certainly a false alarm: this file is exactly what your distribution's {pkg} package "
    "ships. It stays where it is, because programs need it."
)

# What quarantine_refuse_reason() says, in words for people.
_REFUSE_WORDS = (
    ("oysterAV runtime path", "it is part of oysterAV's own scanners"),
    ("trusted bindir path", "it is a system program; reinstall its package instead"),
    ("scanner binary", "it is one of oysterAV's scanners"),
    ("maldet signature pack path", "it is maldet's own signature data"),
)


def is_own_data(path: str) -> bool:
    """True for files under oysterAV's data folder (runtime, engine, signatures, vault)."""
    if not path or not path.startswith("/"):
        return False
    try:
        return Path(path).is_relative_to(data_dir())
    except (OSError, ValueError):
        return False


def _signature_grade(name: str) -> tuple[FindingSeverity, str]:
    name = name.removeprefix("{CAV}")  # maldet passing on ClamAV's own name
    if name.startswith(TEST_PREFIXES):
        return FindingSeverity.LOW, TEST_NOTE
    if name.endswith(".UNOFFICIAL") or name.startswith(HEURISTIC_PREFIXES):
        return FindingSeverity.MEDIUM, HEURISTIC_NOTE
    if name.startswith("{HEX}") and any(word in name for word in VAGUE_MALDET):
        return FindingSeverity.MEDIUM, HEURISTIC_NOTE
    return FindingSeverity.HIGH, THREAT_NOTE


def confirmed_name(name: str) -> bool:
    """True when a signature names known malware, not a rule of thumb or a test file."""
    return bool(name) and _signature_grade(name)[0] == FindingSeverity.HIGH


def is_confirmed(finding: Finding) -> bool:
    """A threat oysterAV may act on by itself: known malware by name, still graded a threat
    (not a file the distribution ships, not approved), in a file it is allowed to move."""
    return (
        finding.pack in MALWARE_PACKS
        and finding.severity in (FindingSeverity.HIGH, FindingSeverity.CRITICAL)
        and confirmed_name(finding.threat_name)
        and not finding.quarantined
        and not finding.resolved
    )


def refuse_words(reason: str) -> str:
    for needle, words in _REFUSE_WORDS:
        if needle in reason:
            return words
    return "oysterAV won't move it"


def grade_malware(finding: Finding) -> None:
    """Grade one ClamAV / maldet / yara hit in place."""
    from oyst_core.packs.clamav_output import NOT_CHECKED
    from oyst_core.quarantine_guards import quarantine_refuse_reason

    if finding.threat_name == NOT_CHECKED:
        return  # a note about skipped files, already worded; nothing to grade or move
    if is_own_data(finding.path):
        finding.severity = FindingSeverity.INFO
        finding.note = OWN_DATA_NOTE
        finding.resolved = True
        finding.can_quarantine = False
        return
    finding.severity, finding.note = _signature_grade(finding.threat_name)
    try:
        exists = Path(finding.path).expanduser().is_file()
    except OSError:
        exists = False
    reason = quarantine_refuse_reason(finding.path) if exists else None
    finding.can_quarantine = exists and finding.pack in FILE_PACKS and reason is None
    if not exists and not finding.quarantined:
        finding.note += " The file is no longer there."
    elif reason:
        finding.note = f"Can't be quarantined: {refuse_words(reason)}. " + finding.note


def _clear_official(findings: list[Finding]) -> None:
    """A hit on a file that is byte for byte what the distribution ships is a false alarm for a
    heuristic rule, and only a Check for a named signature. Moving it would break the system."""
    from oyst_core.finding_grade_system import official_files

    system = [f for f in findings if f.path.startswith(("/usr/", "/etc/", "/opt/", "/var/lib/"))]
    shipped = official_files(sorted({f.path for f in system}))
    for finding in system:
        pkg = shipped.get(finding.path)
        if not pkg:
            continue
        rule = finding.severity != FindingSeverity.HIGH
        finding.severity = FindingSeverity.INFO if rule else FindingSeverity.LOW
        finding.note = OFFICIAL_NOTE.format(pkg=pkg)
        finding.can_quarantine = False


def _note_mass_rules(findings: list[Finding]) -> None:
    """Say so on each file when one community rule flagged many of them (rule_check.py)."""
    from oyst_core.rule_check import mass_note, mass_rules

    mass = mass_rules(f.threat_name for f in findings)
    for finding in findings:
        count = mass.get(finding.threat_name)
        if count and finding.severity != FindingSeverity.INFO:
            finding.note = (finding.note.rstrip() + mass_note(count)).strip()


def grade_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Grade every finding in place and return them as a list."""
    from oyst_core.finding_grade_rootkit import grade_chkrootkit
    from oyst_core.finding_grade_system import grade_system_findings

    out = list(findings)
    for finding in out:
        if finding.pack in FILE_PACKS:
            grade_malware(finding)
        elif finding.pack == "lynis" and not finding.note:
            # A low score (under 65) is worth a look, never a threat; otherwise just a note.
            low = finding.severity != FindingSeverity.INFO
            finding.severity = FindingSeverity.LOW if low else FindingSeverity.INFO
            finding.note = LYNIS_LOW_NOTE if low else LYNIS_NOTE
        elif finding.pack == "chkrootkit":
            grade_chkrootkit(finding)
    _clear_official([f for f in out if f.pack in FILE_PACKS])
    _note_mass_rules([f for f in out if f.pack in FILE_PACKS])
    grade_system_findings([f for f in out if f.pack == "rkhunter"])
    return out


__all__ = [
    "HEURISTIC_PREFIXES",
    "confirmed_name",
    "grade_findings",
    "grade_malware",
    "is_confirmed",
    "is_own_data",
    "refuse_words",
]
