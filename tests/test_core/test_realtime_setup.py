"""Real-time protection turned on by setup (one password): user side and root side."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from oyst_core import realtime_defaults
from oyst_core.privileged import helper_realtime
from oyst_core.setup_harden import prepare_harden_argv


def test_watch_paths_keeps_existing_allowed_dirs(tmp_path: Path, monkeypatch) -> None:
    home = tmp_path / "home"
    (home / "Desktop").mkdir(parents=True)
    (home / ".local/bin").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    with patch("oyst_core.packs.clamd_ensure._allowed_include", return_value=True):
        paths = realtime_defaults.watch_paths(["~/Desktop", "~/nope"])
    # Downloads is created so the most important folder is always watched.
    assert (home / "Downloads").is_dir()
    assert paths == [str(home / "Desktop"), str(home / "Downloads"), str(home / ".local/bin")]


def test_watch_paths_drops_denied(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    # tmp_path lives under /tmp, which clamonacc must never watch.
    assert realtime_defaults.watch_paths([]) == []


def test_realtime_args_skip_when_already_blocking() -> None:
    with patch(
        "oyst_core.packs.clamd_onaccess.probe_onaccess_prevention",
        return_value={"classification": "blocking"},
    ):
        args, skip = realtime_defaults.realtime_args()
    assert args == [] and "already" in skip


def test_realtime_args_flags() -> None:
    probe = {"classification": "off", "conf_path": "/etc/clamav/clamd.conf", "user": "clamav"}
    with (
        patch("oyst_core.packs.clamd_onaccess.probe_onaccess_prevention", return_value=probe),
        patch.object(realtime_defaults, "watch_paths", return_value=["/home/me/Downloads"]),
        patch(
            "oyst_core.packs.clamonacc.ClamonaccPack._systemd_unit",
            return_value="clamav-clamonacc",
        ),
    ):
        args, skip = realtime_defaults.realtime_args()
    assert skip == ""
    assert args == [
        "--rt-include=/home/me/Downloads",
        "--rt-conf=/etc/clamav/clamd.conf",
        "--rt-user=clamav",
        "--rt-unit=clamav-clamonacc",
    ]


def test_prepare_argv_skips_realtime_without_clamonacc() -> None:
    with patch("oyst_core.setup_harden.system_tool_path", return_value=None):
        local, argv = prepare_harden_argv(include=frozenset({"harden-realtime"}))
    assert not any(a.startswith("--rt-include") for a in argv)
    step = next(s for s in local if s["step"] == "harden-realtime")
    assert step["skipped"]


def test_record_enabled_sets_config() -> None:
    calls: list[tuple[str, str]] = []
    with patch("oyst_core.config.set_config_value", side_effect=lambda k, v: calls.append((k, v))):
        realtime_defaults.record_enabled(["/home/me/Downloads", "/home/me/Desktop"])
    assert ("clamonacc.paths", "/home/me/Downloads,/home/me/Desktop") in calls
    assert ("clamonacc.enabled", "true") in calls
    assert ("clamonacc.prevention", "true") in calls


# --- root side ---------------------------------------------------------------------------


def test_wanted() -> None:
    assert helper_realtime.wanted(["--rt-include=/home/me/Downloads"])
    assert not helper_realtime.wanted(["--rkh"])


def test_clamd_user_from_conf(tmp_path: Path) -> None:
    conf = tmp_path / "clamd.conf"
    conf.write_text("LocalSocket /run/clamav/clamd.ctl\nUser clamscan\n")
    assert helper_realtime._clamd_user(conf) == "clamscan"


def _prep(argv: list[str]) -> Any:
    with (
        patch.object(helper_realtime, "_validate_conf_path", side_effect=Path),
        patch.object(helper_realtime, "probe_clamonacc_unit", return_value="clamav-clamonacc"),
        patch.object(helper_realtime, "probe_clamd_conf", return_value=None),
    ):
        return helper_realtime.prepare(argv)


def test_prepare_drops_unsafe_includes() -> None:
    conf, user, includes, unit = _prep(
        [
            "--rt-conf=/etc/clamav/clamd.conf",
            "--rt-user=clamav",
            "--rt-include=/home/me/Downloads",
            "--rt-include=/etc",
            "--rt-include=/home/me/../../etc",
        ]
    )
    assert includes == ["/home/me/Downloads"]
    assert user == "clamav" and unit == "clamav-clamonacc"


def test_prepare_refuses_without_safe_folder() -> None:
    with pytest.raises(ValueError, match="no folder"):
        _prep(["--rt-conf=/etc/clamav/clamd.conf", "--rt-user=clamav", "--rt-include=/usr"])


def test_prepare_refuses_without_conf() -> None:
    with pytest.raises(ValueError, match="clamd.conf"):
        _prep(["--rt-include=/home/me/Downloads"])


def _apply(rc: int, up: bool = True) -> tuple[dict[str, Any], list[list[str]]]:
    ran: list[list[str]] = []

    def run(cmd: list[str]) -> tuple[int, str]:
        ran.append(cmd)
        return rc, "boom" if rc else ""

    prepared = (Path("/etc/clamav/clamd.conf"), "clamav", ["/home/me/Downloads"], "u.service")
    with (
        patch.object(helper_realtime, "prepare", return_value=prepared),
        patch.object(helper_realtime, "_ensure_prevention") as ensure,
        patch.object(helper_realtime, "ensure_fdpass_dropin") as fdpass,
        patch.object(helper_realtime, "stays_up", return_value=up),
    ):
        step = helper_realtime.apply([], run, lambda a: ["systemctl", *a])
    ensure.assert_called_once_with(*prepared[:3])
    fdpass.assert_called_once_with("u.service")
    return step, ran


def test_apply_enables_and_restarts() -> None:
    step, ran = _apply(0)
    assert step["ok"] and step["includes"] == ["/home/me/Downloads"]
    assert ran == [
        ["systemctl", "enable-now", "u.service"],
        ["systemctl", "restart", "u.service"],
    ]


def test_apply_soft_fails() -> None:
    step, ran = _apply(1)
    assert not step["ok"] and step["soft_fail"] and step["message"] == "boom"
    assert len(ran) == 1


def test_apply_says_when_the_scanner_dies_at_once() -> None:
    step, _ran = _apply(0, up=False)
    assert not step["ok"] and step["soft_fail"] and "stops right after" in step["message"]


def test_apply_reports_refusal() -> None:
    with patch.object(helper_realtime, "prepare", side_effect=ValueError("no folder")):
        step = helper_realtime.apply([], lambda c: (0, ""), lambda a: a)
    assert step == {
        "step": "harden-realtime",
        "ok": False,
        "message": "no folder",
        "soft_fail": True,
    }
