"""What a file manager is told about a folder."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from click.testing import CliRunner

from oyst_core.folder_state import flagged_in, last_scan_of, watched


def _scan(
    job: str, paths: list[str], findings: list[dict[str, Any]], **over: Any
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "job_id": job,
        "paths": paths,
        "findings": findings,
        "pack_errors": [],
        "state": "completed",
        "finished_at": "2026-12-04T10:00:00",
        "clean": not findings,
    }
    base.update(over)
    return base


def _finding(path: Path, **over: Any) -> dict[str, Any]:
    base = {"pack": "clamav", "path": str(path), "threat_name": "Eicar-Test", "quarantined": False}
    base.update(over)
    return base


def test_an_open_finding_flags_the_file(tmp_path: Path) -> None:
    bad = tmp_path / "Downloads" / "bad.exe"
    bad.parent.mkdir()
    bad.write_text("x")
    scans = [_scan("a", [str(tmp_path)], [_finding(bad)])]
    rows = flagged_in(scans, str(tmp_path / "Downloads"))
    assert rows == [{"path": str(bad), "threat": "Eicar-Test", "pack": "clamav"}]
    # Another folder is not told about it; a parent folder is.
    assert flagged_in(scans, str(tmp_path / "Music")) == []
    assert len(flagged_in(scans, str(tmp_path))) == 1


def test_handled_gone_or_cleared_files_are_not_flagged(tmp_path: Path) -> None:
    a, b, c, d = (tmp_path / n for n in "abcd")
    for f in (a, b, d):
        f.write_text("x")
    old = _scan(
        "old",
        [str(tmp_path)],
        [_finding(a, quarantined=True), _finding(b), _finding(c), _finding(d, resolved=True)],
    )
    assert [r["path"] for r in flagged_in([old], str(tmp_path))] == [str(b)]  # c is gone
    # A later whole scan over the folder without a finding for b clears it.
    assert flagged_in([_scan("new", [str(tmp_path)], []), old], str(tmp_path)) == []
    # A later scan that failed part-way, or looked elsewhere, clears nothing.
    failed = _scan("new", [str(tmp_path)], [], pack_errors=[{"pack": "clamav", "error": "x"}])
    assert len(flagged_in([failed, old], str(tmp_path))) == 1
    assert len(flagged_in([_scan("new", ["/elsewhere"], []), old], str(tmp_path))) == 1
    # The newest word on a file wins: handled later stays handled.
    newer = _scan("new", [str(tmp_path)], [_finding(b, quarantined=True)])
    assert flagged_in([newer, old], str(tmp_path)) == []


def test_last_scan_is_the_newest_whole_scan_over_the_folder() -> None:
    scans = [
        _scan("cancelled", ["/home/u"], [], state="cancelled"),
        _scan("other", ["/home/u/Music"], []),
        _scan("hit", ["/home/u"], [], finished_at="2026-12-03T09:00:00"),
        _scan("older", ["/"], []),
    ]
    last = last_scan_of(scans, "/home/u/Downloads")
    assert last == {"job_id": "hit", "finished_at": "2026-12-03T09:00:00", "clean": True}
    assert last_scan_of(scans[:2], "/home/u/Downloads") is None
    # "/home/user2" is not inside "/home/u".
    assert last_scan_of([_scan("x", ["/home/u"], [])], "/home/user2") is None


def test_watched_needs_the_service_and_a_covering_path() -> None:
    assert watched("/home/u/Downloads/new", ["/home/u/Downloads"], [], True)
    assert not watched("/home/u/Downloads", ["/home/u/Downloads"], [], False)
    assert not watched("/home/u/Music", ["/home/u/Downloads"], [], True)
    assert not watched(
        "/home/u/Downloads/iso", ["/home/u/Downloads"], ["/home/u/Downloads/iso"], True
    )


def test_the_command_answers_in_json(tmp_path: Path, monkeypatch: Any) -> None:
    import json

    from oyst_cli.main import cli

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    res = CliRunner().invoke(cli, ["status", "folder", str(tmp_path), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["folder"] == str(tmp_path)
    assert data["flagged"] == [] and data["last_scan"] is None and data["watched"] is False
