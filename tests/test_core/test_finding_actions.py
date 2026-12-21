"""oysterAV deals with findings itself: approve, repair, quarantine, and take it back (0.27.0)."""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from oyst_core import approvals, finding_actions
from oyst_core.events import EventLog
from oyst_core.finding_actions import approved_list, open_findings, plan_action, run_action
from oyst_core.models import Finding, FindingSeverity
from oyst_core.quarantine_allow import drop_allowed

LOW, MEDIUM, HIGH = FindingSeverity.LOW, FindingSeverity.MEDIUM, FindingSeverity.HIGH


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def rkh(message: str, path: str = "system", raw: str = "", **extra: Any) -> Finding:
    extra.setdefault("severity", LOW)
    return Finding(
        pack="rkhunter",
        path=path,
        threat_name="rkhunter-warning",
        message=message,
        raw_line=raw or message,
        **extra,
    )


def save(*findings: Finding, job: str = "job-1", at: datetime | None = None) -> Any:
    approvals.apply_approvals(list(findings))
    when = (at or datetime.now()).isoformat()
    EventLog().save_scan(
        {
            "job_id": job,
            "profile": "integrity",
            "paths": [],
            "started_at": when,
            "finished_at": when,
            "clean": False,
            "findings": [f.model_dump(mode="json") for f in findings],
        }
    )
    return open_findings(job)


def test_an_approved_finding_stays_quiet_until_its_file_changes(home: Path) -> None:
    odd = home / "odd"
    odd.write_text("one")
    [row] = save(rkh("Hidden file found", str(odd)))
    assert run_action("approve", row["ref"])["ok"]
    assert open_findings("job-1") == [], "handled in the scan it came from"
    assert save(rkh("Hidden file found", str(odd)), job="job-2") == []
    odd.write_text("two")
    assert len(save(rkh("Hidden file found", str(odd)), job="job-3")) == 1, "a change is news"


def test_a_group_change_is_settled_once_so_a_repeat_is_reported() -> None:
    raw = "Warning: Changes found in the group file for group 'wheel':\nUser 'x' has been added to"
    [row] = save(rkh("Warning: Changes found in the group file for group 'wheel':", raw=raw))
    assert run_action("approve", row["ref"])["ok"]
    assert approved_list() == []
    again = rkh("Warning: Changes found in the group file for group 'wheel':", raw=raw)
    assert len(save(again, job="job-2", at=datetime.now() + timedelta(minutes=1))) == 1


def test_a_named_rootkit_without_a_file_is_never_approved_for_good() -> None:
    assert not approvals.keeps({"severity": "high", "path": "system", "message": "Rootkit X"})
    assert approvals.keeps({"severity": "high", "path": "/usr/lib/x", "message": "Rootkit X"})


def test_what_was_found_is_part_of_the_name() -> None:
    first = rkh("Suspicious file types found in /dev:", raw="w\n/dev/shm/a: data")
    other = rkh("Suspicious file types found in /dev:", raw="w\n/dev/shm/b: data")
    assert approvals.finding_ref(first.model_dump()) != approvals.finding_ref(other.model_dump())


def test_all_checks_at_once_leaves_the_suspicious_and_the_threats() -> None:
    save(
        rkh("a"),
        rkh("b"),
        rkh("b"),
        rkh("odd", severity=MEDIUM),
        rkh("bad", severity=HIGH),
    )
    assert len(plan_action("approve", "checks")["changes"]) == 3
    assert run_action("approve", "checks") == {
        "ok": True,
        "handled": 3,
        "message": "Approved 3 checks.",
    }
    assert [r["message"] for r in open_findings("job-1")] == ["bad", "odd"], "worst first"
    assert plan_action("approve", "checks")["would_refuse"]


def test_a_malware_hit_is_approved_by_its_content(home: Path) -> None:
    file = home / "tool.bin"
    file.write_text("mine")
    hit = Finding(pack="clamav", path=str(file), threat_name="PUA.Tool", severity=MEDIUM)
    [row] = save(hit)
    assert run_action("approve", row["ref"])["ok"]
    packs = frozenset({"clamav"})
    assert drop_allowed([hit], packs) == []
    [approved] = approved_list()
    assert approved["title"] == "PUA.Tool"
    assert plan_action("unapprove", approved["ref"])["changes"]
    assert run_action("unapprove", approved["ref"])["ok"]
    assert drop_allowed([hit], packs) == [hit]
    assert not run_action("unapprove", approved["ref"])["ok"]


@pytest.mark.parametrize("action", ["approve", "quarantine"])
def test_a_file_that_changed_after_the_scan_is_left_alone(home: Path, action: str) -> None:
    file = home / "tool.bin"
    file.write_text("mine")
    hit = Finding(pack="clamav", path=str(file), threat_name="PUA.Tool", severity=MEDIUM)
    hit.can_quarantine = True
    [row] = save(hit, at=datetime.now() - timedelta(hours=1))
    assert "changed after the scan" in run_action(action, row["ref"])["error"]
    assert file.read_text() == "mine"
    file.unlink()
    assert "no longer there" in plan_action(action, row["ref"])["reason"]


def test_quarantine_only_what_may_move(home: Path) -> None:
    file = home / "bad.bin"
    file.write_text("bad")
    hit = Finding(pack="clamav", path=str(file), threat_name="Win.X", severity=HIGH)
    [row] = save(hit)
    assert run_action("quarantine", row["ref"])["error"] == "oysterAV won't move this file."
    hit.can_quarantine = True
    [row] = save(hit, job="job-2", at=datetime.now() + timedelta(minutes=1))
    assert plan_action("quarantine", row["ref"])["changes"][0]["label"] == str(file)
    assert run_action("quarantine", row["ref"])["ok"]
    assert not file.exists()
    assert open_findings("job-2") == []


def test_repair_reinstalls_the_package_and_says_why_it_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    answer = [{"step": "reinstall", "ok": False, "message": "pacman is busy"}]

    def concert(plan: Any, timeout: int = 0) -> list[dict[str, Any]]:
        calls.append([plan.argv1, *plan.helper_argv])
        return answer

    monkeypatch.setattr(finding_actions, "run_privilege_concert", concert)
    [row, other] = save(
        rkh("changed", "/usr/bin/cat", severity=MEDIUM, repair_package="coreutils"), rkh("x")
    )
    assert "coreutils" in plan_action("repair", row["ref"])["summary"]
    assert run_action("repair", row["ref"])["error"] == "pacman is busy"
    assert len(open_findings("job-1")) == 2
    answer[:] = [{"step": "reinstall", "ok": True}]
    assert run_action("repair", row["ref"])["message"] == "Repaired."
    assert calls[-1] == ["update-concert", "--reinstall=coreutils"]
    assert [r["message"] for r in open_findings("job-1")] == ["x"]
    assert not run_action("repair", other["ref"])["ok"]
    assert not run_action("delete", other["ref"])["ok"]


def test_the_newest_scan_decides_whether_a_finding_is_still_open() -> None:
    save(rkh("a"), job="old", at=datetime.now() - timedelta(days=1))
    [row] = save(rkh("a"), job="new")
    assert run_action("approve", row["ref"])["ok"]
    assert not run_action("approve", row["ref"])["ok"], "the older scan doesn't bring it back"


def test_the_list_is_private_and_a_broken_one_is_empty(home: Path) -> None:
    [row] = save(rkh("a"))
    run_action("approve", row["ref"])
    path = approvals._path()
    assert os.stat(path).st_mode & 0o777 == 0o600
    path.write_text("{broken")
    assert approved_list() == []
