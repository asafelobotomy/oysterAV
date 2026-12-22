"""The guard keeps one signature updater and parks an unused system clamd (guard_upkeep)."""

from __future__ import annotations

from oyst_core.policy import Policy
from oyst_core.privileged import guard_upkeep as up


def _policy(realtime: bool | None = False) -> Policy:
    locked = {} if realtime is None else {"clamonacc.enabled": realtime}
    return Policy(protection="on", scan_user="solon", locked=locked)


def test_enabled_daemon_wins_and_the_once_timer_is_the_extra() -> None:
    every = set(up.UPDATERS)
    on = {"clamav-freshclam.service", "clamav-freshclam-once.timer"}
    chosen, extra = up.pick_updater(lambda u: u in every, lambda u: u in on)
    assert chosen == "clamav-freshclam.service"
    assert extra == ["clamav-freshclam-once.timer"]


def test_none_on_picks_the_once_timer_as_before() -> None:
    every = set(up.UPDATERS)
    assert up.pick_updater(lambda u: u in every, lambda _u: False) == (
        "clamav-freshclam-once.timer",
        [],
    )


def test_no_updater_installed() -> None:
    assert up.pick_updater(lambda _u: False, lambda _u: False) == ("", [])


def _park(policy, mode, previous=None, enabled=True):
    state: dict = {}
    notes: list[str] = []
    disabled: list[str] = []
    up.park_idle_clamd(
        policy,
        "clamav-daemon.service",
        state,
        previous or {},
        enabled=lambda _u: enabled,
        disable=lambda u: disabled.append(u) or True,
        note=notes.append,
        mode=lambda _user: mode,
    )
    return state, notes, disabled


def test_full_mode_without_realtime_parks_clamd_once() -> None:
    state, notes, disabled = _park(_policy(False), "full")
    assert disabled == ["clamav-daemon.service"] and state["clamd_parked"] and notes
    state, notes, disabled = _park(_policy(False), "full", previous={"clamd_parked": True})
    assert disabled == [] and state["clamd_parked"] and not notes


def test_lite_mode_scans_with_clamd_so_it_stays() -> None:
    assert _park(_policy(False), "lite")[2] == []
    assert _park(_policy(False), "")[2] == []  # config unreadable: leave it


def test_realtime_needs_clamd_and_forgets_the_park() -> None:
    state, _, disabled = _park(_policy(True), "full", previous={"clamd_parked": True})
    assert disabled == [] and "clamd_parked" not in state


def test_user_runtime_mode_reads_the_config(monkeypatch, tmp_path) -> None:
    cfg = tmp_path / ".config/oysterav"
    cfg.mkdir(parents=True)
    (cfg / "config.toml").write_text('[runtime]\nmode = "full"\n')

    class Pw:
        pw_dir = str(tmp_path)
        pw_uid = tmp_path.stat().st_uid

    monkeypatch.setattr(up.pwd, "getpwnam", lambda _u: Pw)
    assert up.user_runtime_mode("solon") == "full"


def _dbs(tmp_path, user_hours, host_hours, now=1_000_000.0):
    import os

    user, host = tmp_path / "user", tmp_path / "host"
    for folder, hours in ((user, user_hours), (host, host_hours)):
        folder.mkdir()
        if hours is not None:
            db = folder / "daily.cld"
            db.write_bytes(b"x")
            os.utime(db, (now - hours * 3600, now - hours * 3600))
    return user, host, now


def _age(policy, mode, user, host, now):
    return up.signature_age(
        policy, now=now, mode=lambda _u: mode, user_db=lambda _u: user, host_db=host
    )


def test_unused_system_copy_is_not_judged(tmp_path) -> None:
    # solon64 2026-12-13: own copy 11 h old, system copy 3 days, full mode, clamd parked.
    user, host, now = _dbs(tmp_path, 11, 75)
    age, host_stale = _age(_policy(False), "full", user, host, now)
    assert round(age) == 11 and not host_stale


def test_system_copy_counts_when_clamd_loads_it(tmp_path) -> None:
    user, host, now = _dbs(tmp_path, 11, 75)
    assert _age(_policy(True), "full", user, host, now) == (75.0, True)
    assert _age(_policy(False), "lite", user, host, now) == (75.0, True)


def test_no_own_copy_falls_back_to_the_system_copy(tmp_path) -> None:
    user, host, now = _dbs(tmp_path, None, 80)
    assert _age(_policy(False), "full", user, host, now) == (80.0, True)
    assert _age(Policy(protection="on"), "full", user, host, now) == (80.0, True)


def test_stale_own_copy_is_reported_without_blaming_the_system(tmp_path) -> None:
    user, host, now = _dbs(tmp_path, 100, 2)
    assert _age(_policy(False), "full", user, host, now) == (100.0, False)
    assert _age(_policy(False), "", None, tmp_path / "none", now) == (None, True)
