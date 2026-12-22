"""Problems reach uQ: coded lines from scans, the guard and the backend."""

from __future__ import annotations

import logging
import socket
from datetime import datetime
from pathlib import Path

import pytest

from oyst_cli.cli_group import OystGroup
from oyst_core import logging_util, system_paths, uq_diag
from oyst_core.models import ExitCode, PackError, ScanProfile, ScanResult
from oyst_core.orchestrator_helpers import OPTIONAL_MISSING, log_pack_errors
from oyst_core.privileged import guard, tamper_log


@pytest.fixture
def journal(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """What the root helper writes when its stderr is the journal."""
    lines: list[str] = []
    monkeypatch.setattr(uq_diag, "is_journal", lambda: True)
    monkeypatch.setattr(uq_diag, "problem", lambda _p, m, level=logging.WARNING: lines.append(m))
    return lines


def test_a_scanner_that_failed_is_logged_but_not_one_never_installed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    result = ScanResult(
        job_id="j",
        profile=ScanProfile.QUICK,
        paths=[],
        started_at=datetime.now(),
        pack_errors=[
            PackError(pack="clamav", error="clamscan: out of memory"),
            PackError(pack="maldet", error=OPTIONAL_MISSING),
        ],
    )
    log_pack_errors(result)
    assert [r.getMessage() for r in caplog.records] == [
        "[OYSTERAV-007] clamav: clamscan: out of memory"
    ]


def test_tampering_is_a_problem_and_a_changed_setting_is_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, journal: list[str]
) -> None:
    monkeypatch.setattr(system_paths, "TAMPER_LOG", tmp_path / "tamper.jsonl")
    tamper_log.record("guard.fixed", "The virus scanner was off: started again")
    tamper_log.record("policy.change", "someone changed schedule")
    assert journal == ["[OYSTERAV-009] The virus scanner was off: started again"]


def test_the_guard_says_a_problem_once(monkeypatch: pytest.MonkeyPatch, journal: list[str]) -> None:
    monkeypatch.setattr(guard, "read_guard_state", lambda: {"problems": ["old"]})
    monkeypatch.setattr(guard, "run_guard", lambda: {"problems": ["old", "new"]})
    guard.main()
    assert journal == ["[OYSTERAV-010] new"]


def test_the_backends_warnings_go_to_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "log"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as journald:
        journald.bind(str(path))
        journald.settimeout(5)
        real = logging_util.SysLogHandler
        monkeypatch.setattr(
            logging_util, "SysLogHandler", type("H", (real,), {"__init__": _at(real, str(path))})
        )
        root = logging.getLogger()
        before = list(root.handlers)
        try:
            assert logging_util.log_to_journal()
            logging.getLogger("oyst.scan").warning("[OYSTERAV-007] clamav: %s", "gone")
            assert journald.recv(500) == b"<12>oyst-cli: [OYSTERAV-007] clamav: gone"
            # The root helper, whose stderr the window reads.
            logging_util.journal_problem("oyst-helper", "[OYSTERAV-012] the vault is full")
            assert journald.recv(500) == b"<12>oyst-helper: [OYSTERAV-012] the vault is full"
        finally:
            for handler in [h for h in root.handlers if h not in before]:
                root.removeHandler(handler)
                handler.close()


def test_an_error_the_command_line_catches_leaves_a_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(uq_diag, "_recorded", set())
    group = OystGroup("t")

    @group.command()
    def boom() -> None:
        raise KeyError("nope")

    assert group._run(["boom"], "t", None) == ExitCode.ERROR
    (saved,) = tmp_path.glob("uq/crashes/oyst-cli-*/crash.json")
    assert "KeyError" in saved.read_text()


def _at(real: type, path: str):  # type: ignore[no-untyped-def]
    def init(self, _address: str, **kw: object) -> None:  # type: ignore[no-untyped-def]
        real.__init__(self, path, **kw)

    return init
