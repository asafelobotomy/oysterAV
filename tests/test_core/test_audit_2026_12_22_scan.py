"""2026-12-22 audit: skipped-for-size files are named, and root never runs the scanner as root."""

from __future__ import annotations

import os
from pathlib import Path

from oyst_core import quarantine_rescan as rescan
from oyst_core.finding_grade import grade_findings
from oyst_core.finding_status import scan_is_clean
from oyst_core.models import FindingSeverity
from oyst_core.packs import clamd_engine
from oyst_core.packs.clamav_output import (
    NOT_CHECKED,
    fold_not_checked,
    only_limit_errors,
    parse_clamscan_stdout,
)

LIMIT = "Heuristics.Limits.Exceeded.MaxFileSize"
OUT = (
    f"/d/big.iso: {LIMIT} FOUND\n/d/big.iso: Virus(es) detected ERROR\n"
    f"/d/film.mkv: {LIMIT} FOUND\n/d/film.mkv: Virus(es) detected ERROR\n"
)


def test_skipped_files_become_one_note_not_threats() -> None:
    found = parse_clamscan_stdout("clamav", OUT + "/d/x: Win.Trojan.Agent-1 FOUND\n")
    folded = fold_not_checked("clamav", found)
    assert [f.threat_name for f in folded] == ["Win.Trojan.Agent-1", NOT_CHECKED]
    note = folded[-1]
    assert note.path == "2 files" and note.severity == FindingSeverity.INFO and note.resolved
    assert "/d/big.iso" in note.message and "/d/film.mkv" in note.raw_line


def test_a_scan_with_only_skipped_files_is_clean_but_says_so() -> None:
    folded = grade_findings(fold_not_checked("clamav", parse_clamscan_stdout("clamav", OUT)))
    assert len(folded) == 1 and folded[0].threat_name == NOT_CHECKED
    assert folded[0].severity == FindingSeverity.INFO and not folded[0].can_quarantine
    assert "not checked" in folded[0].note and scan_is_clean(folded)


def test_nothing_skipped_changes_nothing() -> None:
    found = parse_clamscan_stdout("clamav", "/d/x: Win.Trojan.Agent-1 FOUND\n")
    assert fold_not_checked("clamav", found) == found


def test_exit_2_is_forgiven_only_for_limit_alerts() -> None:
    assert only_limit_errors(OUT, "")
    assert not only_limit_errors(OUT + "/d/secret: Can't access file ERROR\n", "")
    assert not only_limit_errors(OUT, "ERROR: Can't open database\n")
    assert not only_limit_errors("/d/x: Virus(es) detected ERROR\n", "")  # no limit line for it
    assert not only_limit_errors("", "")


def test_both_scanners_are_told_to_name_what_they_skip(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(clamd_engine, "_db_dir", lambda: tmp_path)
    assert "AlertExceedsMax yes\n" in clamd_engine.build_conf([], [])


def test_root_scanner_reads_stdin_as_another_account(tmp_path) -> None:
    target = tmp_path / "copy.tmp"
    open_db, shut_db = tmp_path / "db", tmp_path / "private"
    open_db.mkdir(mode=0o755)
    shut_db.mkdir(mode=0o700)
    argv = ["/usr/bin/clamscan", "--no-summary", f"--database={shut_db}", str(target)]
    made = rescan._as_root_argv(argv, target)
    assert made is not None
    command, options = made
    assert command == ["/usr/bin/clamscan", "--no-summary", "-"]  # no path, no private folder
    assert options["user"] != 0 and options["extra_groups"] == []
    argv[2] = f"--database={open_db}"
    made = rescan._as_root_argv(argv, target)
    assert made is not None and f"--database={open_db}" in made[0]


def test_no_unprivileged_account_means_no_scan(monkeypatch, tmp_path) -> None:
    def missing(_name: str) -> None:
        raise KeyError

    monkeypatch.setattr(rescan.pwd, "getpwnam", missing)
    assert rescan._as_root_argv(["clamscan", "x"], Path("x")) is None
    monkeypatch.setattr(rescan.os, "geteuid", lambda: 0)
    monkeypatch.setattr(rescan, "_clamscan_argv", lambda t: ["/bin/true", str(t)])
    verdict = rescan.rescan_chunks(tmp_path, [b"x"])
    assert verdict["checked"] is False and "account" in verdict["note"]


def test_clamd_is_asked_only_through_a_real_socket(monkeypatch, tmp_path) -> None:
    from oyst_core.packs import base, clamd_client

    conf = tmp_path / "clamd.conf"
    conf.write_text("x")
    endpoint = clamd_client.ClamdEndpoint(conf=conf, local_socket=str(tmp_path / "ctl"))
    monkeypatch.setattr(clamd_client, "discover_endpoint", lambda: endpoint)
    monkeypatch.setattr(base, "resolve_pack_binary", lambda *_a: ("/usr/bin/clamdscan", "system"))
    assert rescan._clamd_argv() is None  # nothing listening
    os.mkfifo(tmp_path / "ctl")
    assert rescan._clamd_argv() is None  # not a socket
    (tmp_path / "ctl").unlink()
    import socket

    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(tmp_path / "ctl"))
        argv = rescan._clamd_argv()
    assert argv is not None and argv[-2:] == ["--fdpass", "-"]
