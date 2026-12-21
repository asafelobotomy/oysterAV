"""Grade rkhunter's warnings by what explains them (see finding_grade.py for the grades).

rkhunter compares the system with a snapshot. On a rolling distribution most of its warnings
are the package manager at work: an update replaced /usr/bin/ls, a package created the ``tor``
user. Those are checked here, cheaply and read-only:

- a changed, hidden or script file that a package owns and that still matches the package
  (``pacman -Qkk`` compares the SHA256 the package recorded) is a Note;
- a user or group that an installed package declares in sysusers.d is a Note;
- SSH options are a Note when no SSH server is installed.

Anything left keeps rkhunter's grade, with words on what to look at.
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - fixed pacman argv, no shell
from pathlib import Path

from oyst_core.finding_dev import explain_dev
from oyst_core.models import Finding, FindingSeverity

SYSUSERS_DIRS = (Path("/usr/lib/sysusers.d"), Path("/etc/sysusers.d"), Path("/run/sysusers.d"))
SSHD_PATHS = (Path("/usr/bin/sshd"), Path("/usr/sbin/sshd"))
# systemd's ConditionNeedsUpdate= stamps (systemd-update-done.service), owned by no package.
KNOWN_STAMPS = frozenset({"/etc/.updated", "/var/.updated"})
PRIVILEGED_GROUPS = frozenset({"root", "wheel", "sudo", "adm", "docker", "disk", "shadow"})
_BATCH = 40
# pacman translates its messages; the patterns below are the English ones.
_C_ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C"}
_OWNED = re.compile(r"^(/.+) is owned by (\S+) \S+$")
_ALTERED = re.compile(r"^warning: (\S+): (/.+?) \((.+)\)$")
_CHECKED = re.compile(r"^(\S+): \d+ total files")
_NAMED = re.compile(r"(User|Group) '([^']+)' has been (added|removed)")
_MEMBER = re.compile(r"User '([^']+)' has been (?:added to|removed from) the group")
_GROUP_CHANGED = re.compile(r"Changes found in the group file for group '([^']+)'")

PACKAGE_NOTE = (
    "Changed by a package update ({pkg}). The file matches what the package installed, so "
    "nothing needs doing."
)
ALTERED_NOTE = (
    "This file belongs to {pkg} but no longer matches what the package installed ({why}). If "
    "you didn't change it, Repair reinstalls {pkg}."
)
ALTERED_CONFIG_NOTE = (
    "This file belongs to {pkg} and was edited after it was installed ({why}). Fine if you or an "
    "app changed a setting. pacman keeps edited settings, so reinstalling won't undo it."
)
# Where a reinstall puts the package's own copy back; edited files in /etc are kept by pacman.
REPAIRABLE = ("/usr/", "/opt/")
UNCHECKED_NOTE = (
    "This file belongs to {pkg}, but oysterAV couldn't check it against the package. If you "
    "didn't change it, run the check again or reinstall {pkg}."
)
UNOWNED_NOTE = (
    "No installed package explains this change. If you didn't make it, look at the file. "
    "Malware files can't be moved to quarantine from here: system files are fixed by reinstalling."
)
REMOVED_NOTE = "This program was here before and is gone. Fine if you uninstalled it."
SYSUSER_NOTE = "Created by installed software ({src}), which is normal for system services."
NEW_ACCOUNT_NOTE = "No installed package declares this account. If you didn't add it, look into it."
MEMBER_NOTE = "Someone was added to or removed from the {group} group. Fine if it was you."
SSH_OFF_NOTE = "No SSH server is installed, so this setting has no effect."
SSH_PROTOCOL_NOTE = "OpenSSH dropped the old protocol 1 years ago, so this needs no setting."
SSH_ON_NOTE = "Your SSH server uses its default for this option. Set it in /etc/ssh/sshd_config."
STAMP_NOTE = "systemd writes this file after an update to note that it ran. It is harmless."
ROOTKIT_NOTE = "rkhunter matched a known rootkit. Run a full scan and keep this computer offline."
STRINGS_NOTE = (
    "rkhunter found text that some rootkits use inside a system program. This often misfires; "
    "/var/log/rkhunter.log names the file. Run the rootkit check again after updating."
)
UNEXPLAINED_NOTE = (
    "rkhunter flagged this and oysterAV can't tell what caused it. Right after installing or "
    "updating software it is usually harmless; look into it if nothing changed."
)
DEV_NOTE = (
    "Programs keep shared memory and runtime files under /dev. Usually harmless; look only if "
    "a name means nothing to you."
)


def _pacman() -> str | None:
    return shutil.which("pacman")


def _run(argv: list[str]) -> str:
    try:
        res = subprocess.run(  # nosec B603 - fixed argv
            argv, capture_output=True, text=True, timeout=120, check=False, env=_C_ENV
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return (res.stdout or "") + "\n" + (res.stderr or "")


def package_owners(paths: list[str]) -> dict[str, str]:
    """{path: package} for the paths a package owns (pacman only; {} elsewhere)."""
    pacman = _pacman()
    if not pacman or not paths:
        return {}
    owners: dict[str, str] = {}
    for line in _run([pacman, "-Qo", "--", *paths]).splitlines():
        match = _OWNED.match(line.strip())
        if match:
            owners[match.group(1)] = match.group(2)
    return owners


def altered_files(packages: set[str]) -> tuple[dict[str, str], set[str]]:
    """({path: why} for files that no longer match their package, the packages pacman
    actually checked). ``pacman -Qkk`` ends each package with "pkg: N total files"; a package
    without that line (timeout, pacman error) was not verified, so its files prove nothing."""
    pacman = _pacman()
    if not pacman or not packages:
        return {}, set()
    altered: dict[str, str] = {}
    checked: set[str] = set()
    names = sorted(packages)
    for start in range(0, len(names), _BATCH):
        for line in _run([pacman, "-Qkk", "--", *names[start : start + _BATCH]]).splitlines():
            line = line.strip()
            if match := _ALTERED.match(line):
                path, why = match.group(2), match.group(3)
                # A content change also changes the time and size: name the one that matters.
                if path not in altered or why.startswith("SHA256"):
                    altered[path] = why
            elif match := _CHECKED.match(line):
                checked.add(match.group(1))
    return altered, checked


def official_files(paths: list[str]) -> dict[str, str]:
    """{path: package} for files that are exactly what a repository package ships.

    Packages built from the AUR or by hand don't count: nobody but their author vouches for them.
    """
    pacman = _pacman()
    owners = package_owners(paths)
    if not pacman or not owners:
        return {}
    native = set(_run([pacman, "-Qqn", "--", *sorted(set(owners.values()))]).split())
    altered, checked = altered_files(native & set(owners.values()))
    return {p: pkg for p, pkg in owners.items() if pkg in checked and p not in altered}


def sysusers_names() -> dict[str, str]:
    """{name: sysusers.d file} for every user, group and membership ("user:group") a package
    declares."""
    names: dict[str, str] = {}
    for folder in SYSUSERS_DIRS:
        try:
            files = sorted(folder.glob("*.conf"))
        except OSError:
            continue
        for conf in files:
            try:
                text = conf.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("u", "u!", "g"):
                    names.setdefault(parts[1], conf.name)
                elif len(parts) >= 3 and parts[0] == "m":
                    names.setdefault(f"{parts[1]}:{parts[2]}", conf.name)
    return names


def _grade_file(
    finding: Finding, owners: dict[str, str], altered: dict[str, str], checked: set[str]
) -> None:
    pkg = owners.get(finding.path)
    if pkg and pkg not in checked:
        finding.severity = max(finding.severity, FindingSeverity.MEDIUM, key=_rank)
        finding.note = UNCHECKED_NOTE.format(pkg=pkg)
        return
    if finding.path in KNOWN_STAMPS:
        finding.severity = FindingSeverity.INFO
        finding.note = STAMP_NOTE
    elif pkg and finding.path not in altered:
        finding.severity = FindingSeverity.INFO
        finding.note = PACKAGE_NOTE.format(pkg=pkg)
    elif pkg:
        finding.severity = FindingSeverity.MEDIUM
        repairs = finding.path.startswith(REPAIRABLE)
        note = ALTERED_NOTE if repairs else ALTERED_CONFIG_NOTE
        finding.note = note.format(pkg=pkg, why=altered[finding.path])
        finding.repair_package = pkg if repairs else ""
    elif "does not exist on the system" in finding.message:
        finding.severity = FindingSeverity.LOW
        finding.note = REMOVED_NOTE
    elif finding.path != "system":
        finding.severity = max(finding.severity, FindingSeverity.MEDIUM, key=_rank)
        finding.note = UNOWNED_NOTE


def _grade_account(finding: Finding, declared: dict[str, str]) -> bool:
    named = _NAMED.search(finding.message)
    if named:
        src = declared.get(named.group(2))
        if src or named.group(3) == "removed":
            finding.severity = FindingSeverity.INFO
            finding.note = SYSUSER_NOTE.format(src=src) if src else "An account was removed."
        else:
            finding.severity = FindingSeverity.MEDIUM
            finding.note = NEW_ACCOUNT_NOTE
        return True
    changed = _GROUP_CHANGED.search(finding.message)
    if changed:
        group = changed.group(1)
        members = [m for m in _MEMBER.findall(finding.raw_line) if m]
        sources = [declared.get(f"{name}:{group}") for name in members]
        if sources and all(sources):
            finding.severity = FindingSeverity.INFO
            finding.note = SYSUSER_NOTE.format(src=sources[0])
            return True
        finding.severity = (
            FindingSeverity.MEDIUM if group in PRIVILEGED_GROUPS else FindingSeverity.LOW
        )
        finding.note = MEMBER_NOTE.format(group=group)
        return True
    return False


def _grade_ssh(finding: Finding) -> None:
    finding.severity = FindingSeverity.INFO
    if not any(p.exists() for p in SSHD_PATHS):
        finding.note = SSH_OFF_NOTE
    elif "'protocol'" in finding.message.lower() and "has not been set" in finding.message:
        finding.note = SSH_PROTOCOL_NOTE
    else:
        finding.severity = FindingSeverity.LOW
        finding.note = SSH_ON_NOTE


def _rank(severity: FindingSeverity) -> int:
    return ["info", "low", "medium", "high", "critical"].index(severity.value)


def grade_system_findings(findings: list[Finding]) -> None:
    """Grade rkhunter findings in place."""
    if not findings:
        return
    file_kinds = ("rkhunter-warning", "rkhunter-hidden", "rkhunter-script-replacement")
    files = [f for f in findings if f.threat_name in file_kinds and f.path.startswith("/")]
    owners = package_owners(sorted({f.path for f in files}))
    altered, checked = altered_files(set(owners.values()))
    declared = sysusers_names()
    file_ids = {id(f) for f in files}
    for finding in findings:
        if "possible rootkit strings" in finding.message.lower():
            finding.severity = FindingSeverity.MEDIUM
            finding.note = STRINGS_NOTE
        elif finding.threat_name == "rkhunter-rootkit":
            finding.note = ROOTKIT_NOTE
        elif finding.threat_name == "rkhunter-ssh":
            _grade_ssh(finding)
        elif finding.threat_name == "rkhunter-advisory":
            finding.note = "rkhunter's snapshot needs refreshing; Update definitions does it."
        elif _grade_account(finding, declared):
            continue
        elif "found in /dev" in finding.message:
            programs = explain_dev(finding.raw_line)
            known = programs is not None
            finding.severity = FindingSeverity.INFO if known else FindingSeverity.LOW
            finding.note = DEV_NOTE
            if known:
                who = f"Shared memory of {', '.join(programs or [])}, which is normal."
                finding.note = who if programs else "Plain data that is already gone again."
        elif id(finding) in file_ids:
            _grade_file(finding, owners, altered, checked)
        if not finding.note:
            finding.note = UNEXPLAINED_NOTE


__all__ = [
    "REPAIRABLE",
    "altered_files",
    "grade_system_findings",
    "official_files",
    "package_owners",
    "sysusers_names",
]
