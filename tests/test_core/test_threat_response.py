"""What oysterAV does by itself about a threat, and what it leaves to the person."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from oyst_core import alerts, threat_response
from oyst_core.finding_grade import grade_findings
from oyst_core.models import Finding
from oyst_core.threat_procs import file_id, stop_running


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "Downloads").mkdir()
    return tmp_path


class Vault:
    def __init__(self, error: Exception | None = None, entries: list[Any] | None = None) -> None:
        self.taken: list[str] = []
        self.error, self.entries = error, entries or []

    def add(self, path: str, threat: str, *, context: dict[str, str]) -> Any:
        if self.error:
            raise self.error
        self.taken.append(path)
        os.unlink(path)
        return MagicMock(id=len(self.taken))

    def list_entries(self) -> list[Any]:
        return self.entries


def _hit(path: Path, name: str = "Win.Trojan.Agent-1", body: bytes = b"x") -> Finding:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    return Finding(pack="clamav", path=str(path), threat_name=name)


def _respond(findings: list[Finding], vault: Vault, **options: Any) -> list[dict[str, Any]]:
    grade_findings(findings)
    return threat_response.respond(findings, vault_factory=lambda: vault, **options)


def test_known_malware_goes_and_a_rule_of_thumb_stays(home: Path) -> None:
    sure = _hit(home / "Downloads/bad.exe")
    odd = _hit(home / "Downloads/odd.doc", "Sanesecurity.Badmacro.1.UNOFFICIAL")
    test = _hit(home / "Downloads/eicar.com", "Win.Test.EICAR_HDB-1")
    vault = Vault()
    told = _respond([sure, odd, test], vault, unattended=True)
    assert vault.taken == [sure.path] and sure.quarantined
    assert Path(odd.path).exists() and Path(test.path).exists()
    assert [(r["kind"], r["path"]) for r in told] == [
        (alerts.QUARANTINED, sure.path),
        (alerts.SUSPICIOUS, odd.path),
    ]
    assert [r["kind"] for r in alerts.listing() if r["open"]] == [alerts.SUSPICIOUS]


def test_one_rule_hitting_many_files_is_held(home: Path) -> None:
    many = [_hit(home / f"cache/{n}", "Bad.Rule-1") for n in range(20)]
    other = _hit(home / "Downloads/bad.exe")
    vault = Vault()
    told = _respond([*many, other], vault)
    assert vault.taken == [other.path], "a real threat beside them still goes"
    held = [r for r in told if r["kind"] == alerts.HELD]
    assert len(held) == 20 and "20 files at once" in held[0]["why"]


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("vm.qcow2", b"x"),
        (".thunderbird/p/ImapMail/Inbox", b"x"),
        ("history", b"SQLite format 3\0rest"),
        ("box", b"From someone@example.org Mon"),
    ],
)
def test_a_file_that_holds_other_things_is_held(home: Path, name: str, body: bytes) -> None:
    vault = Vault()
    told = _respond([_hit(home / name, body=body)], vault)
    assert vault.taken == [] and told[0]["kind"] == alerts.HELD


def test_off_only_tells(home: Path) -> None:
    vault = Vault()
    told = _respond([_hit(home / "Downloads/a")], vault, act=False)
    assert vault.taken == [] and told[0]["why"] == threat_response.HELD_OFF


def test_a_failure_is_loud_and_the_threat_stays_open(home: Path) -> None:
    finding = _hit(home / "Downloads/a")
    told = _respond([finding], Vault(error=ValueError("the vault is full")))
    assert told[0]["kind"] == alerts.FAILED and told[0]["why"] == "the vault is full"
    assert not finding.quarantined and "Couldn't be moved" in finding.note
    assert alerts.listing()[0]["open"]


def test_a_file_real_time_protection_took_first_counts_as_handled(home: Path) -> None:
    from datetime import datetime

    finding = _hit(home / "Downloads/a")
    entry = MagicMock(id=3, original_path=finding.path, quarantined_at=datetime.now())
    grade_findings([finding])
    os.unlink(finding.path)
    vault = Vault(entries=[entry])
    assert threat_response.respond([finding], vault_factory=lambda: vault) == []
    assert finding.quarantined, "told once already, by real-time protection"


@pytest.mark.skipif(not hasattr(os, "pidfd_open"), reason="needs pidfd")
def test_what_runs_from_the_file_is_stopped_and_nothing_else(home: Path) -> None:
    program = home / "Downloads/sleeper"
    # Not sleep itself: Arch's coreutils is one program that goes by the name it was started with.
    shutil.copy(shutil.which("bash") or "/bin/bash", program)
    script = home / "Downloads/loop.py"
    script.write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
    bad = subprocess.Popen([str(program), "-c", "read"], stdin=subprocess.PIPE)
    scripted = subprocess.Popen([sys.executable, str(script)])
    fine = subprocess.Popen(["sleep", "60"])
    try:
        time.sleep(0.5)
        assert stop_running(file_id(str(program)), uid=os.getuid()) == [bad.pid]
        assert stop_running(file_id(str(script))) == [scripted.pid]
        assert bad.wait(5) == -9 and scripted.wait(5) == -9
        assert fine.poll() is None
    finally:
        for proc in (bad, scripted, fine):
            proc.kill()
            proc.communicate()


def test_a_scan_that_removed_a_threat_never_reads_clean(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An app checking its download must hear about the threat although it is already gone."""
    from oyst_core import orchestrator_helpers
    from oyst_core.models import ExitCode
    from oyst_core.orchestrator import JobOrchestrator

    finding = _hit(home / "Downloads/bad.exe")
    vault = Vault()
    monkeypatch.setattr(orchestrator_helpers, "open_vault", lambda _fallback: vault)
    pack = MagicMock(supports_cancel=False, supports_progress=False)
    pack.scan_paths.return_value = [finding]
    orch = JobOrchestrator()
    orch.registry = MagicMock(get=lambda _name: pack)
    result, code = orch.run_scan(paths=[finding.path], packs=["clamav"])
    assert code == ExitCode.THREATS_FOUND and result.clean is False
    assert result.findings[0].quarantined and vault.taken == [finding.path]
    assert orch.events.history(limit=1)[0]["open_findings_count"] == 0

    finding = _hit(home / "Downloads/bad2.exe")
    pack.scan_paths.return_value = [finding]
    _result, code = orch.run_scan(paths=[finding.path], packs=["clamav"], auto=False)
    assert code == ExitCode.THREATS_FOUND and Path(finding.path).exists()
