"""Files flagged by a community rule that was then withdrawn: marked, and given back in one go.

1 January 2027: one third-party rule matched 68 ordinary programs, all were quarantined, and
the rule was gone from its feed the next day.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from oyst_core import quarantine_withdrawn, rule_check, sysvault
from oyst_core.finding_actions import plan_action
from oyst_core.finding_grade import grade_findings
from oyst_core.models import Finding, FindingSeverity
from oyst_core.rule_check import community_rule, mass_rules, mass_warning, withdrawn_rules
from tests.test_core.test_quarantine import _vault
from tests.test_core.test_system_vault import _bad, system  # noqa: F401 - the fixture

GONE = "Sanesecurity.Shelter.Malware.Linux.BPFDoor.UNOFFICIAL"
KEPT = "Sanesecurity.Shelter.Malware.Linux.Kept.UNOFFICIAL"


@pytest.fixture
def sigs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A signature folder holding one community rule (KEPT) and no GONE."""
    db = tmp_path / "sigs"
    db.mkdir()
    (db / "shelter.ldb").write_text("Sanesecurity.Shelter.Malware.Linux.Kept;Engine:51-255;0;aa\n")
    (db / "main.cvd").write_bytes(b"packed official database")
    monkeypatch.setattr(rule_check, "signature_dirs", lambda: [db])
    return db


def test_community_rule_names() -> None:
    assert community_rule(GONE) == "Sanesecurity.Shelter.Malware.Linux.BPFDoor"
    assert community_rule("YARA.Php_Shell.UNOFFICIAL") == "Php_Shell"
    assert community_rule("Win.Trojan.Agent-1") == "", "ClamAV's own names are never judged"


def test_withdrawn_means_in_no_signature_file(sigs: Path) -> None:
    names = [GONE, KEPT, "Win.Trojan.Agent-1", "Eicar-Test-Signature"]
    assert withdrawn_rules(names) == {GONE}
    (sigs / "sigwhitelist.ign2").write_text("Sanesecurity.Shelter.Malware.Linux.BPFDoor\n")
    assert withdrawn_rules(names) == {GONE}, "an ignore list names rules that are switched off"
    (sigs / "extra.ndb").write_text("Sanesecurity.Shelter.Malware.Linux.BPFDoor:0:*:aa\n")
    assert withdrawn_rules(names) == set(), "the rule is back, so nothing is withdrawn"


def test_nothing_is_called_withdrawn_without_the_files(tmp_path: Path) -> None:
    assert withdrawn_rules([GONE], dirs=[]) == set()
    assert withdrawn_rules([GONE], dirs=[tmp_path / "missing"]) == set()
    assert withdrawn_rules([GONE], dirs=[tmp_path]) == {GONE}, "readable, and the rule is not in it"


def test_an_unreadable_signature_file_means_no_verdict(sigs: Path) -> None:
    import os

    (sigs / "empty.ndb").write_text("")
    assert withdrawn_rules([GONE]) == {GONE}, "an empty file holds no rule"
    locked = sigs / "locked.ldb"
    locked.write_text("something")
    locked.chmod(0)
    if os.geteuid() != 0:  # root reads mode-000 files
        assert withdrawn_rules([GONE]) == set(), "the rule may be in the file nobody can read"


def _hits(count: int, threat: str = GONE) -> list[Finding]:
    return [
        Finding(pack="clamav", path=f"/nowhere/lib{i}.so", threat_name=threat, message="FOUND")
        for i in range(count)
    ]


def test_many_files_under_one_rule_are_called_out() -> None:
    assert mass_rules([GONE] * 9) == {} and mass_rules([GONE] * 10) == {GONE: 10}
    assert mass_rules(["Win.Trojan.Agent-1"] * 50) == {}, "only community rules"
    graded = grade_findings(_hits(12) + _hits(1, KEPT))
    assert all("12 files matched this same rule" in f.note for f in graded[:12])
    assert "matched this same rule" not in graded[12].note
    assert "12 of these files matched one and the same community rule" in mass_warning(
        f.threat_name for f in graded
    )
    assert mass_warning([KEPT, GONE]) == ""


def test_the_quarantine_plan_carries_the_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [("job", {"path": f"/h/f{i}", "threat_name": GONE}, "") for i in range(11)]
    monkeypatch.setattr("oyst_core.finding_actions._targets", lambda ref: rows)
    monkeypatch.setattr("oyst_core.finding_actions._refusal", lambda action, targets: "")
    plan = plan_action("quarantine", "threats")
    assert plan["summary"].startswith("Move 11 files to quarantine. 11 of these files matched")
    monkeypatch.setattr("oyst_core.finding_actions._targets", lambda ref: rows[:2])
    assert plan_action("quarantine", "threats")["summary"] == "Move 2 files to quarantine"


def _checked_clean(monkeypatch: pytest.MonkeyPatch, threat: str | None = None) -> None:
    def rescan(vault_dir: Path, chunks: object) -> dict[str, object]:
        list(chunks)  # type: ignore[call-overload]
        return {"checked": True, "threat": threat, "note": ""}

    monkeypatch.setattr("oyst_core.quarantine.rescan_chunks", rescan)


def _program(tmp_path: Path, name: str) -> Path:
    path = tmp_path / name
    path.write_bytes(b"\x7fELF a program")
    path.chmod(0o755)
    return path


def test_user_vault_gives_withdrawn_files_back_able_to_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sigs: Path
) -> None:
    vault = _vault(tmp_path, monkeypatch)
    _checked_clean(monkeypatch)
    gdb, cmake, real = (_program(tmp_path, n) for n in ("gdb", "cmake", "dropper"))
    vault.add(str(gdb), GONE)
    vault.add(str(cmake), GONE)
    kept = vault.add(str(real), KEPT)
    listed = quarantine_withdrawn.flag_withdrawn(vault.list_entries())
    assert sorted(e.rule_withdrawn for e in listed) == [False, True, True]

    result = quarantine_withdrawn.restore_withdrawn(vault)

    assert result == {"ok": True, "restored": 2, "failed": [], "entry_id": "withdrawn"}
    assert gdb.stat().st_mode & 0o777 == 0o755 and cmake.exists(), "a program comes back runnable"
    assert not real.exists() and [e.id for e in vault.list_entries()] == [kept.id]
    assert quarantine_withdrawn.restore_withdrawn(vault)["restored"] == 0


def test_execute_bits_stay_off_unless_the_check_really_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sigs: Path
) -> None:
    vault = _vault(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "oyst_core.quarantine.rescan_chunks",
        lambda d, c: (list(c), {"checked": False, "threat": None, "note": "no engine"})[1],
    )
    tool = _program(tmp_path, "tool")
    tool.chmod(0o4755)
    vault.add(str(tool), GONE)
    assert quarantine_withdrawn.restore_withdrawn(vault)["restored"] == 1
    assert tool.stat().st_mode & 0o7777 == 0o644, "unchecked: no execute, never setuid"


def test_a_file_still_detected_stays_and_the_rest_go_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sigs: Path
) -> None:
    vault = _vault(tmp_path, monkeypatch)
    _checked_clean(monkeypatch, threat="Other.Rule")
    bad = _program(tmp_path, "bad")
    entry = vault.add(str(bad), GONE)
    result = quarantine_withdrawn.restore_withdrawn(vault)
    assert not result["ok"] and result["restored"] == 0 and not bad.exists()
    assert result["failed"][0]["id"] == entry.id and "Other.Rule" in result["failed"][0]["error"]


def _helper_says(threats: dict[str, str | None]) -> None:
    """Make the stand-in helper's rescan answer by file content: {marker: threat or None}."""
    script = Path(sysvault.helper_argv("x", [])[1])
    patch = (
        "from oyst_core.privileged import helper_vault\n"
        f"_T = {threats!r}\n"
        "def _rescan(d, c):\n"
        "    body = b''.join(c)\n"
        "    hit = next((t for m, t in _T.items() if m.encode() in body), None)\n"
        "    return {'checked': True, 'threat': hit}\n"
        "helper_vault.rescan_chunks = _rescan\n"
        "from oyst_core.privileged.oyst_helper"
    )
    script.write_text(script.read_text().replace("from oyst_core.privileged.oyst_helper", patch))


def test_system_vault_restores_many_in_one_helper_call(
    system: Path,  # noqa: F811
    sigs: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _helper_says({"still-bad": "Other.Rule"})
    vault = sysvault.SystemVault()
    good = [_bad(system, f"tool{i}", f"program {i}".encode() * 40000) for i in range(3)]
    bad = _bad(system, "evil", b"still-bad bytes")
    blocked = _bad(system, "blocked", b"fine")
    ids = [vault.add(str(p), GONE).id for p in (good[0], bad, good[1], blocked, good[2])]
    other = vault.add(str(_bad(system, "real", b"real malware")), KEPT)
    blocked.write_text("a new file took its place")
    calls: list[list[str]] = []
    real = sysvault.helper_argv

    def counting(subcommand: str, args: list[str]) -> list[str]:
        calls.append(args)
        return real(subcommand, args)

    monkeypatch.setattr(sysvault, "helper_argv", counting)

    result = quarantine_withdrawn.restore_withdrawn(vault)

    restores = [a for a in calls if a and a[0].startswith("restore")]
    assert restores == [["restore-many", ",".join(str(i) for i in sorted(ids))]], "one prompt"
    assert result["restored"] == 3 and not result["ok"]
    for i, path in enumerate(good):
        assert path.read_bytes() == f"program {i}".encode() * 40000
        assert path.stat().st_mode & 0o777 == 0o755
    errors = {f["path"]: f["error"] for f in result["failed"]}
    assert "Other.Rule" in errors[str(bad)] and "refuse overwrite" in errors[str(blocked)]
    assert not bad.exists() and blocked.read_text() == "a new file took its place"
    left = sorted(e.id for e in vault.list_entries())
    assert left == sorted([ids[1], ids[3], other.id]), "what failed is still in the vault"


def test_restore_many_refuses_strangers_entries_and_bad_lists(system: Path) -> None:  # noqa: F811
    vault = sysvault.SystemVault()
    entry = vault.add(str(_bad(system)), GONE)
    results = vault.restore_many([entry.id, 9999], keep_exec=True)
    by_id = {r["id"]: r for r in results}
    assert by_id[entry.id]["ok"] and not by_id[9999]["ok"]
    from oyst_core.privileged.helper_vault import run_vault_admin

    assert run_vault_admin(["restore-many", "1,x"]) != 0
    assert run_vault_admin(["restore-many", ""]) != 0


def test_cli_lists_the_flag_previews_and_restores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sigs: Path
) -> None:
    from oyst_cli.main import cli

    vault = _vault(tmp_path, monkeypatch)
    _checked_clean(monkeypatch)
    monkeypatch.setattr("oyst_cli.commands.quarantine.open_vault", lambda cls: vault)
    monkeypatch.setattr("oyst_cli.commands.quarantine_withdrawn.open_vault", lambda cls: vault)
    gdb = _program(tmp_path, "gdb")
    vault.add(str(gdb), GONE)
    vault.add(str(_program(tmp_path, "dropper")), KEPT)
    run = CliRunner().invoke

    listed = json.loads(run(cli, ["quarantine", "list", "--json"]).output)
    assert sorted(e["rule_withdrawn"] for e in listed) == [False, True]
    plan = json.loads(
        run(cli, ["quarantine", "restore", "withdrawn", "--dry-run", "--json"]).output
    )
    assert plan["summary"] == "Restore 1 file flagged by a rule that was withdrawn"
    assert [c["label"] for c in plan["changes"]] == ["gdb"] and not gdb.exists()
    assert run(cli, ["quarantine", "restore", "withdrawn"]).exit_code != 0, "needs --confirm"
    done = run(cli, ["quarantine", "restore", "withdrawn", "--confirm", "--json"])
    assert done.exit_code == 0 and json.loads(done.output)["restored"] == 1 and gdb.exists()
    again = json.loads(
        run(cli, ["quarantine", "restore", "withdrawn", "--dry-run", "--json"]).output
    )
    assert again["would_refuse"] and "withdrawn" in again["reason"]
    assert run(cli, ["quarantine", "restore", "nonsense", "--confirm"]).exit_code == 2


def test_grading_keeps_severity_words_for_small_counts() -> None:
    graded = grade_findings(_hits(3))
    assert all(f.severity is not FindingSeverity.INFO for f in graded)
    assert all("matched this same rule" not in f.note for f in graded)
