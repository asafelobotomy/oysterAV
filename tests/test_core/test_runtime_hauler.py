"""Runtime downloads handed to Hauler (oyst_core.runtime.hauler)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from oyst_core.runtime import hauler
from oyst_core.runtime.download import download_file


def _fake(tmp_path: Path, body: str, code: int) -> str:
    """A stand-in `hauler`: saves its args, writes "ok" to --to ($4), runs body, exits code."""
    script = tmp_path / "hauler"
    script.write_text(
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > '{tmp_path / 'args'}'\nprintf ok > \"$4\"\n"
        f"{body}\nexit {code}\n"
    )
    script.chmod(0o755)
    return str(script)


def test_done_passes_the_pin_and_reports_bytes(tmp_path: Path) -> None:
    prog = _fake(tmp_path, """echo '{"event":"progress","received":1,"size":2,"speed":1}'""", 0)
    seen: list[tuple[int, int]] = []
    dest = tmp_path / "lynis.tar.gz"
    got = hauler.fetch("https://h/l.tgz", dest, "ab12", lambda d, t: seen.append((d, t)), prog)
    assert got is True
    assert seen == [(1, 2)]
    args = (tmp_path / "args").read_text().splitlines()
    assert args == [
        "fetch", "https://h/l.tgz", "--to", str(dest),
        "--from", "oysterav", "--json", "--checksum", "sha256:ab12",
    ]  # fmt: skip


def test_exit_codes(tmp_path: Path) -> None:
    dest = tmp_path / "f"
    assert hauler.fetch("https://h/f", dest, "00", None, _fake(tmp_path, "", 2)) is None
    with pytest.raises(OSError, match="HTTP 404"):
        failed = """echo '{"event":"failed","id":1,"error":"HTTP 404"}'"""
        hauler.fetch("https://h/f", dest, "00", None, _fake(tmp_path, failed, 1))
    with pytest.raises(OSError, match="removed in Hauler"):
        hauler.fetch("https://h/f", dest, "00", None, _fake(tmp_path, "", 3))
    assert hauler.fetch("https://h/f", dest, "00", None, str(tmp_path / "missing")) is None


def test_off_in_tests_and_for_root(monkeypatch: pytest.MonkeyPatch) -> None:
    assert hauler.fetch("https://h/f", Path("/tmp/x"), "00") is None
    monkeypatch.delenv(hauler.ENV)
    monkeypatch.setattr(hauler.os, "geteuid", lambda: 0)
    assert hauler._program() is None


def test_download_file_still_verifies_what_hauler_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(hauler.ENV, _fake(tmp_path, "", 0))
    good = hashlib.sha256(b"ok").hexdigest()
    download_file("https://h/f", tmp_path / "a", expected_sha256=good)
    assert (tmp_path / "a").read_bytes() == b"ok"
    with pytest.raises(OSError, match="SHA-256"):
        download_file("https://h/f", tmp_path / "b", expected_sha256="00" * 32)
    assert not (tmp_path / "b").exists()
