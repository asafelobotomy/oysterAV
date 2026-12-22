"""Regressions for the 2026-12-22 audit: nothing a person can plant may hang or bloat oysterAV."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from oyst_core import alerts
from oyst_core.config_access import set_config_value
from oyst_core.config_models import ScanDefaults, max_filesize_ok
from oyst_core.privileged import guard
from oyst_core.privileged import guard_upkeep as up
from oyst_core.quarantine_io import opened_source
from oyst_core.safe_read import read_small


def _home(monkeypatch, tmp_path: Path) -> Path:
    cfg = tmp_path / ".config/oysterav"
    cfg.mkdir(parents=True)

    class Pw:
        pw_dir = str(tmp_path)
        pw_uid = os.getuid()

    monkeypatch.setattr(up.pwd, "getpwnam", lambda _u: Pw)
    return cfg / "config.toml"


def test_guard_does_not_wait_on_a_pipe_as_config(monkeypatch, tmp_path) -> None:
    os.mkfifo(_home(monkeypatch, tmp_path))
    assert up.user_runtime_mode("solon") == ""  # returns at once: a plain read would hang


def test_guard_ignores_a_linked_or_endless_config(monkeypatch, tmp_path) -> None:
    path = _home(monkeypatch, tmp_path)
    path.symlink_to("/dev/zero")
    assert up.user_runtime_mode("solon") == ""
    path.unlink()
    path.write_text('[runtime]\nmode = "full"\n' + "#" * (300 * 1024))
    assert up.user_runtime_mode("solon") == ""


def test_guard_ignores_a_config_owned_by_someone_else(monkeypatch, tmp_path) -> None:
    path = _home(monkeypatch, tmp_path)
    path.write_text('[runtime]\nmode = "full"\n')
    assert up.user_runtime_mode("solon") == "full"
    with pytest.raises(ValueError, match="not owned"):
        read_small(path, owner=os.getuid() + 1)


def test_alert_file_that_is_a_pipe_or_huge_reads_as_empty(tmp_path) -> None:
    pipe = tmp_path / "1000.json"
    os.mkfifo(pipe)
    assert alerts.read_file(pipe) == []
    big = tmp_path / "big.json"
    big.write_bytes(b"[" + b" " * (alerts.MAX_FILE + 1) + b"]")
    assert alerts.read_file(big) == []


def test_quarantine_refuses_a_pipe_without_waiting(tmp_path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(ValueError, match="regular file"), opened_source(pipe):
        pass


@pytest.mark.parametrize("value", ["25M", "100K", "4G", "4096M", "0", "1048576"])
def test_max_filesize_accepts(value: str) -> None:
    assert max_filesize_ok(value)


@pytest.mark.parametrize("value", ["5G", "99999999999999999999M", "4097M", "-1", "1T", ""])
def test_max_filesize_refuses(value: str) -> None:
    assert not max_filesize_ok(value)
    with pytest.raises(KeyError):
        set_config_value("scan.max_filesize", value, dry_run=True)


def test_saved_oversize_setting_still_loads_at_the_ceiling() -> None:
    assert ScanDefaults(max_filesize="64G").max_filesize == "4G"


def test_guard_asks_about_each_unit_file_once(monkeypatch) -> None:
    asked: list[str] = []

    def fake(argv: list[str], timeout: int = 120) -> tuple[int, str]:
        if argv[1] == "list-unit-files":
            asked.append(argv[-1])
            return 0, f"{argv[-1]} enabled enabled\n"
        return 0, "enabled\n" if argv[1] == "is-enabled" else "active\n"

    monkeypatch.setattr(guard, "_run", fake)
    monkeypatch.setattr(guard, "_known", {})
    first = guard.unit_names()
    assert guard.unit_names() == first
    assert len(asked) == len(set(asked))
    monkeypatch.setattr(guard, "_known", None)
    guard.unit_names()
    assert len(asked) > len(set(asked))  # outside a run nothing is remembered
