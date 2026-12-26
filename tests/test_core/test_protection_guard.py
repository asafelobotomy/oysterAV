"""The guard: puts stopped scanners back, writes the scan timer, reports what it cannot fix."""

from __future__ import annotations

import getpass
import json
from datetime import datetime
from pathlib import Path

import pytest

from oyst_core import policy, system_paths
from oyst_core.policy import Policy, policy_text
from oyst_core.privileged import guard


class FakeSystemd:
    """Units with enabled/active flags; records every systemctl call."""

    def __init__(self, units: dict[str, list[bool]]) -> None:
        self.units = units
        self.calls: list[tuple[str, ...]] = []
        self.fail_start: set[str] = set()

    def sc(self, *args: str) -> tuple[int, str]:
        self.calls.append(args)
        verb, unit = args[0], args[-1]
        state = self.units.get(unit)
        if verb == "list-unit-files":
            return (0, f"{unit} enabled\n") if state is not None else (0, "")
        if verb == "is-enabled":
            return (0, "enabled") if state and state[0] else (1, "disabled")
        if verb == "is-active":
            return (0, "active") if state and state[1] else (3, "inactive")
        if verb == "enable" and state is not None:
            state[0] = True
            if "--now" in args:
                state[1] = True
        if verb in ("start", "restart") and state is not None:
            if unit in self.fail_start:
                return 1, "failed"
            state[1] = True
        if verb == "disable" and state is not None:
            state[0] = False
            if "--now" in args:
                state[1] = False
        return 0, ""


@pytest.fixture
def systemd(monkeypatch: pytest.MonkeyPatch) -> FakeSystemd:
    fake = FakeSystemd(
        {
            "clamav-daemon.service": [True, True],
            "clamav-clamonacc.service": [True, True],
            "clamav-freshclam.service": [True, True],
        }
    )
    monkeypatch.setattr(guard, "_sc", fake.sc)
    monkeypatch.setattr(guard, "altered_files", lambda: [])
    monkeypatch.setattr(guard.helper_clamd_unit, "stays_up", lambda _u: True)
    monkeypatch.setattr(guard.helper_clamd_unit, "repair_dead_move", lambda _u: False)
    monkeypatch.setattr(guard, "_signature_problem", lambda units, policy: None)
    return fake


def _policy(protection: str = "on", **locked: object) -> Policy:
    keys = {key.replace("__", "."): value for key, value in locked.items()}
    pol = Policy(exists=True, protection=protection, locked=keys, scan_user=getpass.getuser())
    system_paths.POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    system_paths.POLICY_FILE.write_text(policy_text(pol), encoding="utf-8")
    return pol


def test_nothing_to_fix_is_quiet(systemd: FakeSystemd) -> None:
    fixed, problems = guard.enforce(_policy(clamonacc__enabled=True))
    assert fixed == [] and problems == []
    assert policy.read_events() == []


def test_a_stopped_and_disabled_scanner_is_put_back_and_recorded(systemd: FakeSystemd) -> None:
    systemd.units["clamav-clamonacc.service"] = [False, False]
    fixed, problems = guard.enforce(_policy(clamonacc__enabled=True))
    assert systemd.units["clamav-clamonacc.service"] == [True, True]
    assert problems == []
    assert fixed == [
        "Real-time protection (clamav-clamonacc) was off: "
        "switched back on at start-up, started again"
    ]
    assert policy.read_events()[0]["kind"] == "guard.fixed"
    dropin = system_paths.SYSTEMD_DIR / "clamav-clamonacc.service.d" / "oysterav-guard.conf"
    assert "Restart=on-failure" in dropin.read_text()


def test_a_scanner_that_will_not_start_is_a_problem(systemd: FakeSystemd) -> None:
    systemd.units["clamav-daemon.service"] = [True, False]
    systemd.fail_start.add("clamav-daemon.service")
    _fixed, problems = guard.enforce(_policy(clamonacc__enabled=True))
    assert problems == ["clamav-daemon.service is not running and could not be started"]


def test_a_scanner_that_dies_at_once_is_a_problem_not_a_fix(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    systemd.units["clamav-clamonacc.service"] = [True, False]
    monkeypatch.setattr(guard.helper_clamd_unit, "stays_up", lambda _u: False)
    fixed, problems = guard.enforce(_policy(clamonacc__enabled=True))
    assert fixed == [] and policy.read_events() == []
    assert len(problems) == 1 and "stops right after it starts" in problems[0]


def test_a_dead_move_folder_is_repaired_only_when_down(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []
    monkeypatch.setattr(guard.helper_clamd_unit, "repair_dead_move", lambda u: not asked.append(u))
    guard.enforce(_policy(clamonacc__enabled=True))
    assert asked == []
    systemd.units["clamav-clamonacc.service"] = [True, False]
    fixed, problems = guard.enforce(_policy(clamonacc__enabled=True))
    assert asked == ["clamav-clamonacc.service"] and problems == []
    assert "folder that does not exist" in fixed[0] and "started again" in fixed[1]


def test_realtime_left_alone_when_the_policy_has_it_off(systemd: FakeSystemd) -> None:
    systemd.units["clamav-clamonacc.service"] = [False, False]
    fixed, _ = guard.enforce(_policy(clamonacc__enabled=False))
    assert fixed == [] and systemd.units["clamav-clamonacc.service"] == [False, False]


def test_an_administrators_change_is_applied_not_reported(systemd: FakeSystemd) -> None:
    guard.enforce(_policy(clamonacc__enabled=False), apply=True)
    assert systemd.units["clamav-clamonacc.service"] == [False, False]
    systemd.units["clamav-freshclam.service"] = [False, False]
    fixed, _ = guard.enforce(_policy(clamonacc__enabled=True), apply=True)
    assert systemd.units["clamav-clamonacc.service"] == [True, True]
    assert fixed == [] and policy.read_events() == []


def test_protection_off_enforces_nothing(systemd: FakeSystemd) -> None:
    systemd.units["clamav-clamonacc.service"] = [False, False]
    assert guard.enforce(_policy("off", clamonacc__enabled=True)) == ([], [])
    assert systemd.units["clamav-clamonacc.service"] == [False, False]
    guard.enforce(_policy("off", clamonacc__enabled=True), apply=True)
    assert ("disable", "--now", "clamav-clamonacc.service") in systemd.calls


def test_the_scan_timer_is_a_system_unit_that_runs_as_the_user(systemd: FakeSystemd) -> None:
    systemd.units[system_paths.SCAN_TIMER] = [False, False]
    pol = _policy(schedule__enabled=True, schedule__frequency="daily", schedule__time="03:30")
    fixed, problems = guard.enforce(pol, apply=True)
    assert problems == [] and fixed == []
    service = (system_paths.SYSTEMD_DIR / system_paths.SCAN_SERVICE).read_text()
    timer = (system_paths.SYSTEMD_DIR / system_paths.SCAN_TIMER).read_text()
    assert f"User={getpass.getuser()}" in service
    assert "ExecStart=/usr/bin/oyst-cli schedule run --json" in service
    assert "OnCalendar=*-*-* 03:30:00" in timer
    # uQ's background-job settings, in the system slice that is idle as a whole.
    for line in (
        "Slice=background.slice",
        "CPUWeight=idle",
        "OYST_SCAN_BACKGROUND=1",
        "MemoryHigh=",
    ):
        assert line in service, line
    assert systemd.units[system_paths.SCAN_TIMER] == [True, True]
    # Someone disables it: the next guard run puts it back and says so.
    systemd.units[system_paths.SCAN_TIMER] = [False, False]
    fixed, _ = guard.enforce(pol)
    assert fixed and fixed[0].startswith("Scheduled scans (oysterav-scan) was off")
    # Schedule switched off in the policy: the units go.
    guard.enforce(_policy(schedule__enabled=False), apply=True)
    assert not (system_paths.SYSTEMD_DIR / system_paths.SCAN_TIMER).exists()


def test_scan_units_need_a_real_user() -> None:
    pol = Policy(exists=True, protection="on", locked={"schedule.enabled": True}, scan_user="")
    assert guard.scan_units(pol) is None
    ghost = Policy(
        exists=True, protection="on", locked={"schedule.enabled": True}, scan_user="no-such-user-x"
    )
    assert guard.scan_units(ghost) is None


def test_altered_package_files_are_filtered(monkeypatch: pytest.MonkeyPatch) -> None:
    out = "\n".join(
        [
            "warning: clamav: /usr/share/doc (No such file or directory)",
            "backup file: clamav: /etc/clamav/clamd.conf (SHA256 checksum mismatch)",
            "warning: oysterav: /usr/lib/oysterav/oyst-helper (SHA256 checksum mismatch)",
            "warning: clamav: /usr/bin/clamd (No such file or directory)",
            "warning: clamav: /usr/bin/clamscan (Modification time mismatch)",
            "clamav: 120 total files, 4 altered files",
        ]
    )
    monkeypatch.setattr(guard, "_run", lambda argv, timeout=120: (1, out))
    monkeypatch.setattr(Path, "exists", lambda self: str(self) == "/usr/bin/pacman")
    assert guard.altered_files() == [
        "warning: oysterav: /usr/lib/oysterav/oyst-helper (SHA256 checksum mismatch)",
        "warning: clamav: /usr/bin/clamd (No such file or directory)",
    ]


def test_run_guard_writes_state_and_reports_altered_files_once(
    systemd: FakeSystemd, monkeypatch: pytest.MonkeyPatch
) -> None:
    _policy(clamonacc__enabled=True)
    monkeypatch.setattr(guard, "altered_files", lambda: ["warning: clamav: /usr/bin/clamd (x)"])
    now = datetime(2026, 12, 3, 12, 0, 0)
    state = guard.run_guard(now=now)
    assert state["protection"] == "on" and state["ok"] is False
    assert state["problems"] == ["1 oysterAV or ClamAV program files were changed"]
    assert json.loads(system_paths.GUARD_STATE.read_text())["altered"]
    assert [e["kind"] for e in policy.read_events()] == ["guard.altered"]
    guard.run_guard(now=now.replace(hour=13))
    assert len(policy.read_events()) == 1, "the same finding is not logged again"


def test_run_guard_with_protection_off_or_unset(systemd: FakeSystemd) -> None:
    assert guard.run_guard()["protection"] == "unset"
    _policy("off")
    state = guard.run_guard()
    assert state["protection"] == "off" and state["ok"] is False and state["problems"] == []
