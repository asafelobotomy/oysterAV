"""Weekly integrity sweep: pacman -Qkk parsing, SUID finds, eBPF maps, and the check-up rows."""

from __future__ import annotations

import os
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from oyst_core import checkup_rows
from oyst_core.privileged import integrity_sweep as sweep

QKK = """\
warning: coreutils: /usr/bin/ls (SHA256 checksum mismatch)
warning: coreutils: /usr/bin/ls (Modification time mismatch)
warning: pacman: /etc/pacman.conf (SHA256 checksum mismatch)
warning: sudo: /usr/bin/sudo (Permissions mismatch)
warning: gone: /usr/lib/gone.so (No such file or directory)
filesystem: 1234 total files, 0 altered files
"""


def test_parse_qkk_splits_programs_from_notes() -> None:
    changed, notes = sweep.parse_qkk(QKK)
    assert [c["path"] for c in changed] == ["/usr/bin/ls"]
    assert changed[0]["why"] == "SHA256 checksum mismatch, Modification time mismatch"
    assert {n["path"] for n in notes} == {"/etc/pacman.conf", "/usr/bin/sudo", "/usr/lib/gone.so"}


def test_suid_gained(tmp_path: Path) -> None:
    prog = tmp_path / "p"
    prog.write_text("x")
    os.chmod(prog, 0o4755)  # noqa: PTH101
    plain = tmp_path / "q"
    plain.write_text("x")
    notes = [
        {"package": "a", "path": str(prog), "why": "Permissions mismatch"},
        {"package": "b", "path": str(plain), "why": "Permissions mismatch"},
    ]
    gained, rest = sweep.suid_gained(notes)
    assert [g["path"] for g in gained] == [str(prog)] and "SUID" in gained[0]["why"]
    assert [r["path"] for r in rest] == [str(plain)]


def test_stray_suid_and_unowned(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    owned_suid = tmp_path / "bin/passwd"
    stray = tmp_path / "bin/sneaky"
    for f in (owned_suid, stray):
        f.write_text("x")
        os.chmod(f, 0o4755)  # noqa: PTH101
    (tmp_path / "bin/zz").write_text("x")
    owned = {str(owned_suid)}
    found, finished = sweep.stray_suid(owned, (str(tmp_path),))
    assert found == [str(stray)] and finished
    unowned = sweep.unowned_programs(owned, (str(tmp_path / "bin"),))
    assert unowned == [str(stray), str(tmp_path / "bin/zz")]
    with patch.object(sweep, "WALK_BUDGET_S", -1):
        assert sweep.stray_suid(owned, (str(tmp_path),)) == ([], False)


def test_bpf_maps(tmp_path: Path) -> None:
    (tmp_path / "hidden_pids").write_text("")
    (tmp_path / "other").write_text("")
    assert sweep.bpf_rootkit(tmp_path) == ["hidden_pids"]
    assert sweep.bpf_rootkit(tmp_path / "missing") == []


def test_sweep_without_pacman_is_marked_unsupported() -> None:
    with patch.object(sweep, "PACMAN", "/nonexistent/pacman"):
        doc = sweep.sweep()
    assert doc["supported"] is False and doc["changed"] == []


def test_main_refuses_outside_the_unit() -> None:
    with patch.object(sweep.os, "geteuid", return_value=1000):
        assert sweep.main() == 2


def test_integrity_rows() -> None:
    now = datetime(2026, 12, 10)
    with patch.object(sweep, "read_result", return_value=None):
        (row,) = checkup_rows.integrity_rows(now)
    assert row["state"] == "info" and "Hasn't run" in row["detail"]
    doc = {
        "at": (now - timedelta(days=30)).isoformat(),
        "complete": False,
        "bpf_rootkit": ["hidden_pids"],
        "changed": [{"package": "coreutils", "path": "/usr/bin/ls", "why": "SHA256 mismatch"}],
        "suid": ["/tmp/x"],
        "unowned": ["/usr/bin/zz"],
    }
    with patch.object(sweep, "read_result", return_value=doc):
        rows = checkup_rows.integrity_rows(now)
    assert [r["state"] for r in rows] == ["warn", "warn", "warn", "info", "info", "info"]
    assert rows[-1]["id"] == "stale" and rows[-2]["id"] == "incomplete"
    fresh = {"at": now.isoformat(), "complete": True}
    with patch.object(sweep, "read_result", return_value=fresh):
        assert checkup_rows.integrity_rows(now) == []


def test_other_system_trees_are_reported_not_walked(tmp_path: Path) -> None:
    tree = tmp_path / "srv/chroot"
    (tree / "usr/bin").mkdir(parents=True)
    (tree / "etc").mkdir()
    (tree / "etc/os-release").write_text("ID=arch\n")
    prog = tree / "usr/bin/su"
    prog.write_text("x")
    os.chmod(prog, 0o4755)  # noqa: PTH101
    others: list[str] = []
    found, _ = sweep.stray_suid(set(), (str(tmp_path),), others)
    assert found == [] and others == [str(tree)]


def test_setup_turns_the_check_timers_on(tmp_path: Path) -> None:
    from oyst_core import setup_harden
    from oyst_core.privileged import helper_setup_harden as helper

    local: list = []
    argv: list[str] = []
    with patch.object(setup_harden, "Path", return_value=tmp_path):
        setup_harden._prepare_checks(argv, local)
    assert argv == [] and local[0]["skipped"]
    for t in setup_harden.CHECK_TIMERS:
        (tmp_path / t).write_text("")
    with patch.object(setup_harden, "Path", return_value=tmp_path):
        setup_harden._prepare_checks(argv, local)
    assert argv == ["--checks-on"]
    calls: list[list[str]] = []
    with patch.object(helper, "_run_cmd", side_effect=lambda c: calls.append(c) or (0, "")):
        steps = [s for s in helper.collect_harden_steps(argv) if s["step"] == "harden-checks"]
    assert steps[0]["ok"] and calls[-1] == [
        "systemctl",
        "enable",
        "--now",
        "oysterav-integrity.timer",
    ]
    with patch.object(helper, "_run_cmd", return_value=(1, "no such unit")):
        (step,) = [s for s in helper.collect_harden_steps(argv) if s["step"] == "harden-checks"]
    assert not step["ok"] and step["soft_fail"]
