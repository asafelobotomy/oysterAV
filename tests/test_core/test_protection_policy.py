"""Protection policy: locked settings, the helper's writers, status for the desktop."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from oyst_core import config as config_mod
from oyst_core import policy, protection, system_paths
from oyst_core.policy import Policy, load_policy, policy_text
from oyst_core.privileged import helper_policy, tamper_log


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setattr(config_mod, "config_dir", lambda: cfg)
    monkeypatch.setattr(config_mod, "config_path", lambda: cfg / "config.toml")
    return tmp_path


def _write_policy(**fields: object) -> Policy:
    pol = Policy(exists=True, protection="on", **fields)  # type: ignore[arg-type]
    system_paths.POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    system_paths.POLICY_FILE.write_text(policy_text(pol), encoding="utf-8")
    return pol


def test_no_policy_means_nothing_is_locked(home: Path) -> None:
    pol = load_policy()
    assert not pol.exists and not pol.on and pol.locked == {}
    assert config_mod.load_config().quarantine.auto is True  # confirmed threats only


def test_policy_text_round_trips_every_kind_of_value() -> None:
    locked = {
        "clamonacc.enabled": True,
        "quarantine.keep_days": 30,
        "scan.exclude_dirs": ['/home/al/"odd"\\dir', "~/x"],
        "schedule.time": "03:30",
    }
    _write_policy(locked=locked, changed_by="al", scan_user="al")
    pol = load_policy()
    assert pol.on and pol.locked == locked and pol.scan_user == "al"


def test_unknown_keys_in_the_file_are_ignored() -> None:
    system_paths.POLICY_FILE.parent.mkdir(parents=True)
    system_paths.POLICY_FILE.write_text(
        'protection = "on"\n[locked]\n"ui.theme" = "x"\n"quarantine.auto" = true\n'
    )
    assert load_policy().locked == {"quarantine.auto": True}


def test_a_policy_others_can_write_is_not_trusted() -> None:
    _write_policy(locked={"quarantine.auto": True})
    system_paths.POLICY_FILE.chmod(0o666)
    assert not load_policy().exists


def test_a_damaged_policy_keeps_protection_on() -> None:
    system_paths.POLICY_FILE.parent.mkdir(parents=True)
    system_paths.POLICY_FILE.write_text("protection = [broken")
    pol = load_policy()
    assert pol.on and pol.locked == {}


def test_locked_values_win_over_the_users_file(home: Path) -> None:
    cfg = config_mod.load_config()
    cfg.quarantine.auto = False
    cfg.scan.exclude_dirs = ["/home/al/everything"]
    config_mod.save_config(cfg)
    _write_policy(locked={"quarantine.auto": True, "scan.exclude_dirs": []})
    loaded = config_mod.load_config()
    assert loaded.quarantine.auto is True
    assert loaded.scan.exclude_dirs == []
    assert loaded.scan.max_files == cfg.scan.max_files, "unlocked settings stay the user's"


def test_saving_a_changed_locked_value_asks_the_helper(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_mod.load_config()
    _write_policy(locked={"quarantine.auto": True})
    asked: list[dict[str, object]] = []
    monkeypatch.setattr(protection, "set_locked", lambda values: asked.append(values))
    cfg = config_mod.load_config()
    cfg.scan.max_files = 5000
    config_mod.save_config(cfg)
    assert asked == [], "an unlocked change needs nobody's leave"
    cfg.quarantine.auto = False
    config_mod.save_config(cfg)
    assert asked == [{"quarantine.auto": False}]


def test_a_refused_change_raises_and_is_both_error_types(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_mod.load_config()
    _write_policy(locked={"quarantine.auto": True})
    monkeypatch.setattr(protection, "_helper", lambda *_a: {"ok": False, "error": "dismissed"})
    with pytest.raises(ValueError, match="quarantine.auto is locked") as info:
        config_mod.set_config_value("quarantine.auto", "false")
    assert isinstance(info.value, PermissionError)
    assert config_mod.load_config().quarantine.auto is True


def test_validate_locked_refuses_what_is_not_a_protection_setting() -> None:
    with pytest.raises(ValueError, match="not a protected setting"):
        helper_policy.validate_locked({"ui.theme": "uq"})
    with pytest.raises(ValueError):
        helper_policy.validate_locked({"quarantine.keep_days": -1})
    with pytest.raises(ValueError, match="absolute"):
        helper_policy.validate_locked({"scan.exclude_dirs": ["relative"]})
    with pytest.raises(ValueError, match="plain paths"):
        helper_policy.validate_locked({"scan.exclude_dirs": ["/home/.*"]})
    with pytest.raises(ValueError):
        helper_policy.validate_locked({"schedule.time": "25:99"})
    clean = helper_policy.validate_locked({"quarantine.auto": True, "schedule.time": "03:30"})
    assert clean == {"quarantine.auto": True, "schedule.time": "03:30"}


@pytest.fixture
def quiet_system(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(helper_policy, "_sc", lambda *a: (calls.append(a), (0, ""))[1])
    monkeypatch.setattr(helper_policy, "enforce", lambda pol, apply=False: ([], []))
    monkeypatch.setattr(tamper_log, "caller_name", lambda: "al")
    monkeypatch.setattr(helper_policy, "caller_name", lambda: "al")
    monkeypatch.setattr(helper_policy, "caller_uid", lambda: 1000)
    return calls


def _events() -> list[dict[str, object]]:
    return policy.read_events(50)


def test_protection_on_seeds_but_never_loosens(
    quiet_system: list[tuple[str, ...]], capsys: pytest.CaptureFixture[str]
) -> None:
    seed = json.dumps({"quarantine.auto": False, "clamonacc.enabled": True})
    assert helper_policy.run_protection(["on", "--seed", seed]) == 0
    pol = load_policy()
    assert pol.on and pol.scan_user == "al" and pol.changed_by == "al"
    assert pol.locked == {"quarantine.auto": False, "clamonacc.enabled": True}
    assert ("enable", "--now", system_paths.GUARD_TIMER) in quiet_system
    assert _events()[0]["kind"] == "protection.on"
    # A second "on" with a looser seed changes nothing that is already locked.
    assert helper_policy.run_protection(["on", "--seed", '{"clamonacc.enabled": false}']) == 0
    assert load_policy().locked["clamonacc.enabled"] is True
    capsys.readouterr()


def test_protection_off_records_who_and_why(
    quiet_system: list[tuple[str, ...]], capsys: pytest.CaptureFixture[str]
) -> None:
    helper_policy.run_protection(["on"])
    assert helper_policy.run_protection(["off", "--reason", "testing\x07 a game"]) == 0
    pol = load_policy()
    assert pol.exists and not pol.on and pol.off_reason == "testing a game"
    assert _events()[0]["message"] == "al turned protection off: testing a game"
    assert helper_policy.run_protection(["sideways"]) == 2
    capsys.readouterr()


def test_policy_set_changes_only_valid_protected_settings(
    quiet_system: list[tuple[str, ...]], capsys: pytest.CaptureFixture[str]
) -> None:
    helper_policy.run_protection(["on", "--seed", '{"quarantine.auto": true}'])
    assert helper_policy.run_policy_set(['{"ui.theme": "x"}']) == 2
    assert helper_policy.run_policy_set(["not json"]) == 2
    assert helper_policy.run_policy_set(['{"quarantine.auto": false}']) == 0
    assert load_policy().locked["quarantine.auto"] is False
    assert _events()[0]["message"] == "al changed quarantine.auto"
    capsys.readouterr()


def test_status_and_summary_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(protection, "available", lambda: False)
    assert protection.protection_check() is None, "no guard on this install: say nothing"
    monkeypatch.setattr(protection, "available", lambda: True)
    assert protection.protection_check()["state"] == "warning"
    now = datetime.now()
    _write_policy(changed_at=policy.now_iso(), changed_by="al")
    assert protection.protection_check()["state"] == "ok", "just turned on: the guard gets time"
    stale = (now - timedelta(hours=2)).isoformat(timespec="seconds")
    _write_policy(changed_at=stale)
    system_paths.GUARD_STATE.parent.mkdir(parents=True, exist_ok=True)
    system_paths.GUARD_STATE.write_text(json.dumps({"at": stale, "problems": []}))
    check = protection.protection_check()
    assert check["state"] == "warning" and "guard has not run" in check["detail"]
    fresh = now.isoformat(timespec="seconds")
    system_paths.GUARD_STATE.write_text(json.dumps({"at": fresh, "problems": ["clamd is down"]}))
    assert protection.protection_status()["problems"] == ["clamd is down"]
    system_paths.GUARD_STATE.write_text(json.dumps({"at": fresh, "problems": []}))
    assert protection.protection_status()["ok"] is True
    system_paths.POLICY_FILE.write_text(
        policy_text(Policy(exists=True, protection="off", changed_by="al", off_reason="x"))
    )
    assert protection.protection_check()["detail"] == "Protection was turned off by al"


def test_tamper_log_is_trimmed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tamper_log, "MAX_LINES", 3)
    for index in range(5):
        tamper_log.record("guard.fixed", f"event {index}")
    assert [e["message"] for e in _events()] == ["event 4", "event 3", "event 2"]
