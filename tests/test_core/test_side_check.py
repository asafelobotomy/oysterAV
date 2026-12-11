"""Side checks: app file checks run beside a long job without disturbing it."""

from __future__ import annotations

import fcntl
import os
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from oyst_core import side_check
from oyst_core.events import EventLog
from oyst_core.models import ExitCode, ScanProfile
from oyst_core.orchestrator import JobOrchestrator
from oyst_core.packs import clamd_engine
from oyst_core.privileged.runner import CommandResult

QUICK = ["--max-filesize=25M", "--max-recursion=8", "--max-files=10000"]

# --- rules -----------------------------------------------------------------------------


def test_eligible_only_for_a_plain_virus_look_at_named_paths() -> None:
    ok = {"paths": ["/d/f"], "quarantine": False, "path_packs": ["clamav"], "audit_packs": []}
    assert side_check.eligible(**ok)  # type: ignore[arg-type]
    assert side_check.eligible(**{**ok, "path_packs": ["clamav", "yara"]})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "paths": None})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "quarantine": True})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "path_packs": ["clamav", "maldet"]})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "path_packs": ["rkhunter"]})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "audit_packs": ["lynis"]})  # type: ignore[arg-type]
    assert not side_check.eligible(**{**ok, "path_packs": []})  # type: ignore[arg-type]


def test_covers_deeper_or_equal_engines_only() -> None:
    base = "DatabaseDirectory /db\nLocalSocket /s\n"
    quick = base + "MaxFileSize 25M\nMaxRecursion 8\nMaxFiles 10000\n"
    full = base  # no limits: clamd's defaults (100M, 17, 10000)
    assert side_check.covers(full, quick)
    assert side_check.covers(quick, quick)
    assert not side_check.covers(quick, full)  # running engine looks less deep
    assert side_check.covers(base + "MaxFileSize 0\n", quick)  # 0 = no limit
    assert not side_check.covers(quick, base + "MaxFileSize 0\n")
    assert not side_check.covers(full + "ScanPE no\n", quick)  # other settings differ
    assert not side_check.covers(full + "ExcludePath ^/x\n", quick)


# --- orchestrator ----------------------------------------------------------------------


def _orch(tmp_path: Path) -> tuple[JobOrchestrator, MagicMock]:
    events = EventLog(db_path=tmp_path / "events.db")
    orch = JobOrchestrator(events)
    pack = MagicMock()
    pack.doctor.return_value = MagicMock(installed=True)
    pack.supports_cancel = True
    pack.supports_progress = False
    seen: dict[str, object] = {}

    def scan_paths(paths: list[str], **kw: object) -> list[object]:
        seen["side"] = side_check.active()
        cancel = kw["should_cancel"]
        seen["cancel"] = cancel() if callable(cancel) else None
        return []

    pack.scan_paths.side_effect = scan_paths
    pack.seen = seen
    orch.registry = MagicMock()
    orch.registry.get.return_value = pack
    return orch, pack


def test_app_check_runs_beside_a_long_job(tmp_path: Path) -> None:
    orch, pack = _orch(tmp_path)
    events = orch.events
    assert events.acquire_job_lock("long-scan")
    events.set_job_progress("long-scan", pack="clamav", message="Running", percent=40.0)
    events.request_cancel("long-scan")  # the long job's Cancel is not for the side check
    with patch("oyst_core.orchestrator._yara_on", return_value=False):
        result, code = orch.run_scan(profile=ScanProfile.QUICK, paths=[str(tmp_path)])
    assert code == ExitCode.SUCCESS
    assert result.clean
    assert pack.seen == {"side": True, "cancel": False}
    status = events.get_job_progress()  # the long job's lock and progress are untouched
    assert status["job_id"] == "long-scan"
    assert status["percent"] == 40.0
    assert side_check.active() is False


@pytest.mark.parametrize(
    ("named", "kwargs"),
    [
        (False, {"profile": ScanProfile.QUICK}),  # no named paths: a whole-profile scan
        (True, {"profile": ScanProfile.QUICK, "quarantine": True}),
        (True, {"profile": ScanProfile.CUSTOM, "packs": ["clamav", "maldet"]}),
        (True, {"profile": ScanProfile.CUSTOM, "packs": ["rkhunter"]}),
    ],
)
def test_other_scans_still_wait_their_turn(
    tmp_path: Path, named: bool, kwargs: dict[str, object]
) -> None:
    orch, pack = _orch(tmp_path)
    assert orch.events.acquire_job_lock("long-scan")
    paths = [str(tmp_path)] if named else None
    with patch("oyst_core.orchestrator._yara_on", return_value=False):
        _, code = orch.run_scan(paths=paths, **kwargs)  # type: ignore[arg-type]
    assert code == ExitCode.JOB_BUSY
    pack.scan_paths.assert_not_called()


def test_main_scan_marks_not_side_and_releases_lock(tmp_path: Path) -> None:
    orch, pack = _orch(tmp_path)
    with patch("oyst_core.orchestrator._yara_on", return_value=False):
        _, code = orch.run_scan(profile=ScanProfile.QUICK, paths=[str(tmp_path)])
    assert code == ExitCode.SUCCESS
    assert pack.seen["side"] is False
    assert orch.events.active_job() is None


# --- shared engine ---------------------------------------------------------------------


@pytest.fixture
def engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data, db = tmp_path / "d", tmp_path / "db"
    data.mkdir()
    db.mkdir()
    (db / "main.cvd").write_bytes(b"x")
    monkeypatch.setattr(clamd_engine, "data_dir", lambda: data)
    monkeypatch.setattr(clamd_engine, "clamav_db_dir", lambda: db)
    monkeypatch.setattr(clamd_engine, "is_full_mode", lambda: True)
    monkeypatch.setattr(clamd_engine, "clamd_binary", lambda: "/usr/bin/clamd")
    monkeypatch.setattr(clamd_engine, "running", lambda: True)
    monkeypatch.setattr(clamd_engine.engine_unit, "start", lambda *a: False)
    return db


def _hold_busy() -> int:
    """Another process's scan: a shared hold on busy.lock through its own open file."""
    fd = os.open(clamd_engine.engine_dir() / "busy.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_SH)
    return fd


def _started(run: MagicMock) -> int:
    return run.call_count


def test_side_check_reuses_a_busy_deeper_engine_without_restart(engine: Path) -> None:
    ok = CommandResult(0, "", "")
    with (
        patch.object(clamd_engine, "run_command", return_value=ok) as run,
        patch.object(clamd_engine, "stop") as stop,
        patch.object(clamd_engine.engine_unit, "set_background") as weight,
    ):
        with clamd_engine.session([], [], background=True) as sock:  # the long full scan
            assert sock is not None
            weight.assert_called_once_with(True)
            fd = _hold_busy()  # (stands in for the long scan's process)
        token = side_check.mark(True)
        try:
            with clamd_engine.session(QUICK, [], background=True) as side_sock:
                assert side_sock == sock
        finally:
            side_check.unmark(token)
            os.close(fd)
    assert _started(run) == 1  # no restart under the long scan
    assert stop.call_count == 1  # only the first start's clean-up
    assert weight.call_args_list[-1].args == (False,)  # the long scan's own reset only
    assert weight.call_count == 2


def test_side_check_falls_back_when_busy_engine_looks_less_deep(engine: Path) -> None:
    with (
        patch.object(clamd_engine, "run_command", return_value=CommandResult(0, "", "")) as run,
        patch.object(clamd_engine, "stop"),
    ):
        with clamd_engine.session(QUICK, []):
            pass
        fd = _hold_busy()
        token = side_check.mark(True)
        try:
            with clamd_engine.session([], []) as sock:
                assert sock is None  # this one check goes the slow way instead
        finally:
            side_check.unmark(token)
            os.close(fd)
    assert _started(run) == 1


def test_main_scan_waits_for_side_checks_then_restarts(
    engine: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(clamd_engine, "SHARE_WAIT_S", 10)
    with (
        patch.object(clamd_engine, "run_command", return_value=CommandResult(0, "", "")) as run,
        patch.object(clamd_engine, "stop"),
    ):
        with clamd_engine.session(QUICK, []):
            pass
        fd = _hold_busy()  # a side check using the quick engine
        threading.Timer(0.6, os.close, args=(fd,)).start()
        began = time.monotonic()
        with clamd_engine.session([], []) as sock:  # full scan needs deeper settings
            assert sock is not None
        assert time.monotonic() - began >= 0.5
    assert _started(run) == 2


def test_idle_engine_restarts_on_new_settings(engine: Path) -> None:
    with (
        patch.object(clamd_engine, "run_command", return_value=CommandResult(0, "", "")) as run,
        patch.object(clamd_engine, "stop"),
    ):
        with clamd_engine.session([], []):
            pass
        token = side_check.mark(True)
        try:
            with clamd_engine.session(QUICK, []) as sock:
                assert sock is not None
        finally:
            side_check.unmark(token)
    assert _started(run) == 2
