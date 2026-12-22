"""Findings are graded threat / suspicious / check / note, with plain advice (0.26.0)."""

from __future__ import annotations

from pathlib import Path

import pytest

from oyst_core import finding_grade, finding_grade_system
from oyst_core.finding_grade import grade_findings
from oyst_core.finding_status import finding_is_open, open_threats_count
from oyst_core.models import Finding, FindingSeverity
from oyst_core.packs.rkhunter import RKHunterPack

# solon64's 2026-12-20 suite scan, trimmed (rkhunter --check --sk --rwo output shape).
RKHUNTER_OUTPUT = """\
Warning: The file properties have changed:
         File: /usr/bin/ls
         Current hash: 468b
         Stored hash : 2726
Warning: The file properties have changed:
         File: /usr/bin/tampered
         Current hash: aaaa
Warning: The command '/usr/bin/egrep' has been replaced by a script: /usr/bin/egrep: POSIX
Warning: User 'tor' has been added to the passwd file.
Warning: User 'mallory' has been added to the passwd file.
Warning: Group 'libvirt' has been added to the group file.
Warning: Changes found in the group file for group 'kvm':
         User 'solon' has been added to the group
Warning: Changes found in the group file for group 'wheel':
         User 'mallory' has been added to the group
Warning: The SSH configuration option 'PermitRootLogin' has not been set.
Warning: Suspicious file types found in /dev:
         /dev/shm/pulse-shm-1: data
Warning: Hidden file found: /etc/.updated: ASCII text
Warning: Checking for possible rootkit strings    [ Warning ]
"""


@pytest.fixture()
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A pacman that owns ls, egrep and /etc/.updated (tampered is unowned), a sysusers.d."""
    sysusers = tmp_path / "sysusers.d"
    sysusers.mkdir()
    (sysusers / "tor.conf").write_text('u tor - "Tor" /var/lib/tor\n', encoding="utf-8")
    (sysusers / "libvirt.conf").write_text("g libvirt - -\nm qemu kvm\n", encoding="utf-8")
    monkeypatch.setattr(finding_grade_system, "SYSUSERS_DIRS", (sysusers,))
    monkeypatch.setattr(finding_grade_system, "SSHD_PATHS", (tmp_path / "no-sshd",))
    monkeypatch.setattr(finding_grade_system, "_pacman", lambda: "/usr/bin/pacman")
    owned = {"/usr/bin/ls": "coreutils", "/usr/bin/egrep": "grep"}

    def fake_run(argv: list[str]) -> str:
        if argv[1] == "-Qo":
            lines = [f"{p} is owned by {owned[p]} 1.0-1" for p in argv[3:] if p in owned]
            lines += [f"error: No package owns {p}" for p in argv[3:] if p not in owned]
            return "\n".join(lines)
        assert argv[1] == "-Qkk"
        out = [f"{pkg}: 9 total files, 0 altered files" for pkg in argv[3:] if pkg != "grep"]
        return "\n".join(
            [
                *out,
                "warning: grep: /usr/bin/egrep (SHA256 checksum mismatch)",
                "grep: 9 total files, 1 altered file",
            ]
        )

    monkeypatch.setattr(finding_grade_system, "_run", fake_run)
    return tmp_path


def _by_message(findings: list[Finding], needle: str) -> Finding:
    return next(f for f in findings if needle in f.message)


def test_rkhunter_keeps_detail_lines_and_file_path() -> None:
    findings = RKHunterPack().parse_findings(RKHUNTER_OUTPUT)
    assert len(findings) == 12
    assert findings[0].path == "/usr/bin/ls"
    assert "Current hash: 468b" in findings[0].raw_line
    assert findings[1].path == "/usr/bin/tampered"
    dev = _by_message(findings, "/dev")
    assert "/dev/shm/pulse-shm-1" in dev.raw_line and dev.path == "system"


def test_rkhunter_grades_by_what_explains_the_change(host: Path) -> None:
    findings = grade_findings(RKHunterPack().parse_findings(RKHUNTER_OUTPUT))
    ls, tampered = findings[0], findings[1]
    assert ls.severity == FindingSeverity.INFO and "coreutils" in ls.note
    assert tampered.severity == FindingSeverity.MEDIUM and "No installed package" in tampered.note
    egrep = _by_message(findings, "egrep")
    assert egrep.severity == FindingSeverity.MEDIUM and "reinstalls grep" in egrep.note
    assert _by_message(findings, "'tor'").severity == FindingSeverity.INFO
    assert _by_message(findings, "'libvirt'").severity == FindingSeverity.INFO
    assert _by_message(findings, "'mallory' has been added to the passwd").severity == "medium"
    assert _by_message(findings, "group 'kvm'").severity == FindingSeverity.LOW
    assert _by_message(findings, "group 'wheel'").severity == FindingSeverity.MEDIUM
    ssh = _by_message(findings, "PermitRootLogin")
    assert ssh.severity == FindingSeverity.INFO and "No SSH server" in ssh.note
    dev = _by_message(findings, "/dev")
    assert dev.severity == FindingSeverity.INFO and "already gone" in dev.note
    stamp = _by_message(findings, ".updated")
    assert stamp.severity == FindingSeverity.INFO and "systemd" in stamp.note
    assert _by_message(findings, "rootkit strings").severity == FindingSeverity.MEDIUM
    assert all(f.note for f in findings)
    assert not any(f.can_quarantine for f in findings)
    assert open_threats_count(findings) == 0


def test_without_pacman_nothing_is_called_explained(host: Path, monkeypatch) -> None:
    monkeypatch.setattr(finding_grade_system, "_pacman", lambda: None)
    findings = grade_findings(RKHunterPack().parse_findings(RKHUNTER_OUTPUT))
    assert findings[0].severity == FindingSeverity.MEDIUM


def _hit(path: str, name: str, pack: str = "clamav") -> Finding:
    return Finding(pack=pack, path=path, threat_name=name, severity=FindingSeverity.HIGH)


def test_own_signature_data_is_a_resolved_note(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(finding_grade, "data_dir", lambda: tmp_path)
    sigs = tmp_path / "runtime/x86_64/maldetect/sigs.old"
    sigs.mkdir(parents=True)
    (sigs / "rfxn.yara").write_text("rule x {}", encoding="utf-8")
    hit = _hit(str(sigs / "rfxn.yara"), "Html.Downloader.Satan-6249582-1")
    grade_findings([hit])
    assert hit.severity == FindingSeverity.INFO and hit.resolved
    assert not hit.can_quarantine and "own signature data" in hit.note
    assert not finding_is_open(hit)


@pytest.mark.parametrize(
    ("name", "grade"),
    [
        ("Win.Trojan.Agent-1", FindingSeverity.HIGH),
        ("{HEX}php.inject.generic.565", FindingSeverity.MEDIUM),
        ("{HEX}php.cmdshell.c99.247", FindingSeverity.HIGH),
        ("{MD5}Win.Trojan.Zbot-1", FindingSeverity.HIGH),
        ("{CAV}Heuristics.Phishing.Email", FindingSeverity.MEDIUM),
        ("Sanesecurity.Badmacro.Doc.123.UNOFFICIAL", FindingSeverity.MEDIUM),
        ("Heuristics.Encrypted.PDF", FindingSeverity.MEDIUM),
        ("PUA.Win.Packer.Upx", FindingSeverity.MEDIUM),
        ("{YARA}ARKBIRD_SOLG_TA505_Maldoc_21Nov_2", FindingSeverity.MEDIUM),
        ("Win.Test.EICAR_HDB-1", FindingSeverity.LOW),
    ],
)
def test_signature_families(tmp_path: Path, name: str, grade: FindingSeverity) -> None:
    sample = tmp_path / "Downloads" / "sample.bin"
    sample.parent.mkdir()
    sample.write_bytes(b"x")
    hit = _hit(str(sample), name)
    grade_findings([hit])
    assert hit.severity == grade
    assert hit.can_quarantine


def test_refused_or_missing_files_never_offer_quarantine(tmp_path: Path, monkeypatch) -> None:
    gone = _hit(str(tmp_path / "gone.bin"), "Win.Trojan.Agent-1")
    sample = tmp_path / "kept.bin"
    sample.write_bytes(b"x")
    refused = _hit(str(sample), "Win.Trojan.Agent-1")
    monkeypatch.setattr(
        "oyst_core.quarantine_guards.quarantine_refuse_reason",
        lambda p: f"refusing to quarantine trusted bindir path: {p}",
    )
    grade_findings([gone, refused])
    assert not gone.can_quarantine and "no longer there" in gone.note
    assert not refused.can_quarantine
    assert refused.note.startswith("Can't be quarantined: it is a system program")


def test_a_package_pacman_did_not_check_is_not_a_note(host: Path, monkeypatch) -> None:
    monkeypatch.setattr(finding_grade_system, "_run", _without_checks(finding_grade_system._run))
    findings = grade_findings(RKHunterPack().parse_findings(RKHUNTER_OUTPUT))
    assert findings[0].severity == FindingSeverity.MEDIUM
    assert "couldn't check it" in findings[0].note


def _without_checks(run):
    """pacman -Qkk that timed out: ownership answers, but no package reports a total."""

    def fake(argv: list[str]) -> str:
        return run(argv) if argv[1] == "-Qo" else ""

    return fake


@pytest.mark.parametrize(("given", "grade"), [("info", "info"), ("medium", "low")])
def test_lynis_score_is_a_note_or_a_check(given: str, grade: str) -> None:
    score = Finding(pack="lynis", path="system", threat_name="hardening-index:50", severity=given)
    grade_findings([score])
    assert score.severity == grade and score.note


def test_an_edited_setting_is_not_offered_a_repair(monkeypatch: pytest.MonkeyPatch) -> None:
    path = "/etc/ssh/ssh_config"
    monkeypatch.setattr(finding_grade_system, "package_owners", lambda _p: {path: "openssh"})
    monkeypatch.setattr(
        finding_grade_system, "altered_files", lambda _p: ({path: "Size mismatch"}, {"openssh"})
    )
    edited = Finding(
        pack="rkhunter",
        path=path,
        threat_name="rkhunter-warning",
        severity=FindingSeverity.HIGH,
        message="Warning: The file properties have changed:",
    )
    grade_findings([edited])
    assert edited.repair_package == "" and "reinstalling won't undo it" in edited.note


def test_the_note_names_the_content_change_before_the_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finding_grade_system, "_pacman", lambda: "/usr/bin/pacman")
    monkeypatch.setattr(
        finding_grade_system,
        "_run",
        lambda _argv: (
            "warning: coreutils: /usr/bin/cat (Modification time mismatch)\n"
            "warning: coreutils: /usr/bin/cat (Size mismatch)\n"
            "warning: coreutils: /usr/bin/cat (SHA256 checksum mismatch)\n"
            "coreutils: 444 total files, 3 altered files\n"
        ),
    )
    altered, checked = finding_grade_system.altered_files({"coreutils"})
    assert altered == {"/usr/bin/cat": "SHA256 checksum mismatch"}
    assert checked == {"coreutils"}
