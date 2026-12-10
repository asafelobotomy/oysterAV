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

    monkeypatch.setattr(up.pwd, "getpwnam", lambda _u: Pw)
    assert up.user_runtime_mode("solon") == "full"
