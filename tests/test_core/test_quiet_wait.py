"""Heavy background jobs wait for start-up to settle and take turns (quiet_wait)."""

from __future__ import annotations

from oyst_core import quiet_wait


def _clock():
    slept: list[float] = []
    return slept, slept.append


def test_nothing_to_wait_for() -> None:
    slept, sleep = _clock()
    why = quiet_wait.wait_for_quiet((), sleep=sleep, uptime=lambda: 9999.0, busy=lambda: [])
    assert why == "" and slept == []


def test_waits_for_start_up_to_settle() -> None:
    slept, sleep = _clock()
    ups = iter([120.0, 700.0])
    why = quiet_wait.wait_for_quiet((), sleep=sleep, uptime=lambda: next(ups), busy=lambda: [])
    assert why == "start-up" and slept == [quiet_wait.SETTLE_S - 120.0]


def test_waits_while_a_scrub_runs_then_goes() -> None:
    slept, sleep = _clock()
    states = iter([["btrfs-scrub.service"], ["btrfs-scrub.service"], []])
    why = quiet_wait.wait_for_quiet(
        (), sleep=sleep, uptime=lambda: 9999.0, busy=lambda: next(states)
    )
    assert why == "btrfs-scrub.service" and slept == [quiet_wait.POLL_S, quiet_wait.POLL_S]


def test_never_waits_longer_than_allowed() -> None:
    slept, sleep = _clock()
    why = quiet_wait.wait_for_quiet(
        (), max_wait_s=150, sleep=sleep, uptime=lambda: 9999.0, busy=lambda: ["x.service"]
    )
    assert why == "x.service" and sum(slept) == 150


def test_the_scan_never_waits_for_the_sweeps() -> None:
    # The sweeps wait for the scan; if the scan waited for them too, both would wait out the cap.
    assert "oysterav-scan.service" in quiet_wait.SWEEP_WAITS_FOR
    assert not any(u.startswith("oysterav-") for u in quiet_wait.SCAN_WAITS_FOR)


def test_busy_units_reads_systemctl(monkeypatch, tmp_path) -> None:
    ctl = tmp_path / "systemctl"
    ctl.write_text("#!/bin/sh\nprintf 'inactive\\nactive\\nactivating\\n'\n")
    ctl.chmod(0o755)
    monkeypatch.setattr(quiet_wait.shutil, "which", lambda _n: str(ctl))
    assert quiet_wait.busy_units(["a.service", "b.service", "c.service"]) == [
        "b.service",
        "c.service",
    ]


def test_turn_lock(tmp_path) -> None:
    with quiet_wait.turn_lock(tmp_path / "sweep.lock"):
        assert (tmp_path / "sweep.lock").exists()
