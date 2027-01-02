"""A scan that outlasts its connection, honest tool cards, one file sent once, named /tmp alarms.

On 2 January 2027 a suite scan ran for two hours: the window gave up at its own limit five
minutes before the scan saved its result, and painted three finished tools as Failed.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from oyst_core import client_job
from oyst_core.client import OystClient
from oyst_core.client_job import RpcSendError, recovered_result, wait_for_scan
from oyst_core.config import OysterConfig
from oyst_core.config_access import set_config_value
from oyst_core.finding_grade import grade_findings
from oyst_core.models import FindingSeverity
from oyst_core.orchestrator_scan_concert import _watch_reports
from oyst_core.packs import clamav_scan
from oyst_core.packs.chkrootkit import ChkrootkitPack
from oyst_core.packs.clamd_session import scan_session
from oysterav.gui.scan_helpers import PackCardState, advance_pack_card_states, run_order
from tests.test_core.test_clamd_engine import EICAR_NAME, FakeClamd, fake_clamd  # noqa: F401

SCAN = {"job_id": "j1", "clean": True, "findings": [], "state": "done"}


def test_a_scan_that_outlives_its_call_is_waited_for_and_read_from_history() -> None:
    states = iter(
        [{"active": True, "job_id": "j1"}, {"active": True, "job_id": "j1"}, {"active": False}]
    )
    naps: list[float] = []
    scan = wait_for_scan("j1", lambda: next(states), lambda job: dict(SCAN), sleep=naps.append)
    assert scan == SCAN and naps == [client_job.POLL_SEC] * 2
    assert recovered_result(SCAN) == {"scan": SCAN, "exit_code": 0}


def test_waiting_gives_up_when_the_server_is_gone_or_saved_nothing() -> None:
    def dead() -> dict[str, Any]:
        raise RuntimeError("no server")

    naps: list[float] = []
    assert wait_for_scan("j1", dead, lambda job: dict(SCAN), sleep=naps.append) is None
    assert len(naps) == client_job.MAX_MISSES - 1
    other = {"job_id": "someone-else"}
    assert wait_for_scan("j1", lambda: {"active": False}, lambda job: other) is None


@pytest.mark.parametrize(
    ("scan", "code"),
    [
        ({"job_id": "j", "clean": False, "findings": [{"path": "/a"}]}, 1),
        ({"job_id": "j", "clean": True, "findings": [{"quarantined": True}]}, 1),
        ({"job_id": "j", "state": "cancelled", "findings": []}, 2),
        ({"job_id": "j", "pack_errors": {"clamav": "x"}, "findings": []}, 2),
    ],
)
def test_recovered_exit_codes(scan: dict[str, Any], code: int) -> None:
    assert recovered_result(scan)["exit_code"] == code


def test_start_scan_recovers_from_a_timed_out_call(monkeypatch: pytest.MonkeyPatch) -> None:
    client = OystClient(Path("/nonexistent.sock"), local_fallback=False)
    sent: dict[str, Any] = {}

    def request(method: str, params: dict[str, Any] | None = None) -> Any:
        sent.update(params or {})
        raise RpcSendError("RPC failed after send (job.start): timed out")

    monkeypatch.setattr(client, "_request", request)
    monkeypatch.setattr(client, "job_status", lambda: {"active": False})
    monkeypatch.setattr(
        client,
        "history_get",
        lambda job: {"job_id": job, "clean": False, "findings": [{"path": "/x"}]},
    )
    result = client.start_scan("suite")
    assert sent["job_id"], "the scan is always named, so it can be found again"
    assert result["scan"]["job_id"] == sent["job_id"] and result["exit_code"] == 1

    monkeypatch.setattr(client, "history_get", lambda job: {})
    with pytest.raises(RpcSendError, match="timed out"):
        client.start_scan("suite")


def test_each_privileged_tool_is_announced_as_its_report_appears(tmp_path: Path) -> None:
    packs = ["rkhunter", "chkrootkit", "lynis"]
    seen: list[tuple[str, int]] = []
    stop = threading.Event()
    watcher = threading.Thread(
        target=_watch_reports, args=(tmp_path, packs, lambda n, d: seen.append((n, d)), stop)
    )
    from oyst_core import orchestrator_scan_concert as concert

    old, concert._WATCH_EVERY_S = concert._WATCH_EVERY_S, 0.02
    try:
        watcher.start()
        (tmp_path / "rkhunter.out").write_text("x")
        deadline = time.time() + 5
        while seen != [("chkrootkit", 1)] and time.time() < deadline:
            time.sleep(0.02)
        (tmp_path / "chkrootkit.out").write_text("x")
        (tmp_path / "lynis.out").write_text("x")
        watcher.join(timeout=5)
    finally:
        stop.set()
        concert._WATCH_EVERY_S = old
    assert seen[0] == ("chkrootkit", 1) and not watcher.is_alive()
    assert seen[-1][0] in ("chkrootkit", "lynis"), "the last report ends the watch"


def test_cards_of_tools_that_ran_earlier_are_done_not_waiting() -> None:
    expected = ["clamav", "rkhunter", "chkrootkit", "lynis"]
    assert run_order(expected) == ["rkhunter", "chkrootkit", "lynis", "clamav"]
    states = {
        "clamav": PackCardState.PENDING,
        "rkhunter": PackCardState.RUNNING,
        "chkrootkit": PackCardState.PENDING,
        "lynis": PackCardState.PENDING,
    }
    # The window looked once during rkhunter and next during ClamAV.
    updated = advance_pack_card_states(expected, "clamav", states)
    assert updated == {
        "clamav": PackCardState.RUNNING,
        "rkhunter": PackCardState.DONE,
        "chkrootkit": PackCardState.DONE,
        "lynis": PackCardState.DONE,
    }


def test_a_file_with_two_names_is_sent_once_and_found_under_both(
    fake_clamd: FakeClamd,  # noqa: F811
    tmp_path: Path,
) -> None:
    root = tmp_path / "home"
    (root / "store").mkdir(parents=True)
    (root / "app").mkdir()
    (root / "store" / "lib.so").write_text("EICAR in a library")
    os.link(root / "store" / "lib.so", root / "app" / "lib.so")
    (root / "store" / "ok.so").write_text("fine")
    os.link(root / "store" / "ok.so", root / "app" / "ok.so")
    (root / "app" / "alone.txt").write_text("fine")
    ticks: list[int] = []
    res = scan_session(
        str(fake_clamd.path), [str(root)], [], timeout=30, on_file=lambda: ticks.append(1)
    )
    assert len(fake_clamd.scanned) == 3 and res.same_file == 2
    assert res.files + res.same_file == len(ticks) == 5
    assert sorted(res.found) == [
        (str(root / "app" / "lib.so"), EICAR_NAME),
        (str(root / "store" / "lib.so"), EICAR_NAME),
    ]


def test_the_scan_time_limit_is_a_setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = OysterConfig()
    assert cfg.scan.time_limit_hours == 8
    monkeypatch.setattr(clamav_scan, "load_config", lambda: cfg)
    assert clamav_scan.scan_time_limit_s() == 8 * 3600
    cfg.scan.time_limit_hours = 3
    assert clamav_scan.scan_time_limit_s() == 3 * 3600
    assert "3 hour limit" in clamav_scan.time_limit_words()
    for bad in ("0", "73", "soon"):
        with pytest.raises((KeyError, ValueError)):
            set_config_value("scan.time_limit_hours", bad, dry_run=True)


XOR = "Searching for Linux.Xor.DDoS ... INFECTED: Possible Malicious Linux.Xor.DDoS installed"


def _chk(output: str) -> Any:
    findings = ChkrootkitPack().parse_findings(output)
    assert len(findings) == 1
    return grade_findings(findings)[0]


def test_a_tmp_alarm_names_its_files_and_is_a_check_not_a_threat() -> None:
    finding = _chk(f"Checking `bindshell'... not infected\n{XOR}\n/tmp/.mount_app/AppRun\n/tmp/x\n")
    assert finding.severity is FindingSeverity.LOW
    assert "/tmp/.mount_app/AppRun, /tmp/x" in finding.message
    assert "any program file in /tmp" in finding.note and "/tmp/x" in finding.note


def test_the_malware_start_up_script_stays_a_threat() -> None:
    finding = _chk(f"{XOR}\n/tmp/x\n/etc/cron.hourly/gcc.sh\n")
    assert finding.severity is FindingSeverity.HIGH and "/etc/cron.hourly/gcc.sh" in finding.note


def test_the_start_up_script_is_looked_for_even_when_chkrootkit_did_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from oyst_core import finding_grade_rootkit as mod

    monkeypatch.setattr(mod, "_exists", lambda path: path.endswith("udev.sh"))
    finding = _chk(f"{XOR}\n/tmp/x\n")
    assert finding.severity is FindingSeverity.HIGH and "/etc/cron.hourly/udev.sh" in finding.note


def test_debian_wording_is_read_and_not_found_is_no_alarm() -> None:
    out = (
        "Searching for Linux.Xor.DDoS...                             WARNING\n\n"
        "WARNING: Possible Linux.Xor.DDoS installed:\n/tmp/a.sh\n"
        "Searching for suspect PHP files...                          not found\n"
    )
    finding = _chk(out)
    assert finding.severity is FindingSeverity.LOW and "/tmp/a.sh" in finding.note


def test_an_alarm_without_file_names_asks_for_another_look() -> None:
    finding = _chk(f"{XOR}\n")
    assert finding.severity is FindingSeverity.MEDIUM and "did not say which file" in finding.note


def test_many_files_are_counted_not_listed() -> None:
    files = "".join(f"/tmp/f{i}\n" for i in range(9))
    finding = _chk(f"{XOR}\n{files}")
    assert "and 4 more" in finding.message and finding.raw_line.count("\n") == 9
